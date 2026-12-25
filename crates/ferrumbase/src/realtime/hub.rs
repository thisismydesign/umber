//! Who is in which topic, who is present there, and getting a message to all of them.
//!
//! Delivery never waits: each connection has a queue of its own with an end to it, and one that does not keep up is
//! cut off. It comes back and is told the state anew, where a message left out would go unnoticed.

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::json;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use super::frames::{Payload, Protocol};

/// What a message costs beside its contents, so that many small ones count too.
const OVERHEAD: usize = 64;

/// The end of a connection's queue that others write to.
pub struct Outbox {
    pub protocol: Protocol,
    queue: UnboundedSender<Message>,
    /// Bytes in the queue.
    waiting: AtomicUsize,
    max_bytes: usize,
    /// Cancelled when the connection has to end.
    pub over: CancellationToken,
}

/// The end a connection reads.
pub struct Inbox(UnboundedReceiver<Message>);

impl Outbox {
    pub fn new(protocol: Protocol, max_bytes: usize, over: CancellationToken) -> (Self, Inbox) {
        let (queue, waiting) = unbounded_channel();
        (Self { protocol, queue, waiting: AtomicUsize::new(0), max_bytes, over }, Inbox(waiting))
    }

    fn put(&self, message: Message) {
        let size = size(&message);
        if self.waiting.fetch_add(size, Ordering::Relaxed) + size > self.max_bytes {
            self.over.cancel();
        }
        if !self.over.is_cancelled() {
            // Nobody reads it any more when the connection has just ended.
            let _ = self.queue.send(message);
        }
    }
}

impl Inbox {
    /// Waits for a message, and takes whatever else waits already.
    pub async fn take(&mut self, outbox: &Outbox) -> Vec<Message> {
        let first = self.0.recv().await;
        outbox.waiting.fetch_sub(first.as_ref().map_or(0, size), Ordering::Relaxed);
        first.into_iter().chain(self.take_waiting(outbox)).collect()
    }

    pub fn take_waiting(&mut self, outbox: &Outbox) -> Vec<Message> {
        let messages: Vec<_> = std::iter::from_fn(|| self.0.try_recv().ok()).collect();
        outbox.waiting.fetch_sub(messages.iter().map(size).sum(), Ordering::Relaxed);
        messages
    }
}

fn size(message: &Message) -> usize {
    OVERHEAD + message.len()
}

/// Tells one stay in a topic from another, also of the same connection.
pub type Member = u64;

pub struct Hub {
    rooms: Mutex<HashMap<String, Room>>,
    members: AtomicU64,
    /// Bytes of presence in a topic: everyone who joins is told all of it.
    max_presence: usize,
}

#[derive(Default)]
struct Room {
    members: HashMap<Member, Arc<Outbox>>,
    /// By the key each chose; several may share one, as a user's devices do.
    present: BTreeMap<String, Vec<Present>>,
}

struct Present {
    member: Member,
    /// Names this state of theirs, so that clients can tell it from the one before.
    reference: String,
    previous: Option<String>,
    /// A JSON object.
    payload: Box<str>,
}

impl Present {
    /// About as long as it is when written.
    fn size(&self, key: &str) -> usize {
        OVERHEAD + key.len() + self.payload.len()
    }

    fn write(&self, into: &mut String) {
        let Self { reference, previous, payload, .. } = self;
        *into += &format!(r#"{{"phx_ref":"{reference}""#);
        if let Some(previous) = previous {
            *into += &format!(r#","phx_ref_prev":"{previous}""#);
        }
        if payload.len() > "{}".len() {
            into.push(',');
        }
        *into += &payload[1..];
    }
}

/// `{key: {"metas": […]}, …}`
fn presence_json<'a>(entries: impl Iterator<Item = (&'a String, &'a [Present])>) -> String {
    let mut whole = String::from("{");
    for (key, metas) in entries {
        let comma = if whole.len() > 1 { "," } else { "" };
        whole += &format!(r#"{comma}{}:{{"metas":["#, json!(key));
        for (at, one) in metas.iter().enumerate() {
            whole += if at > 0 { "," } else { "" };
            one.write(&mut whole);
        }
        whole += "]}";
    }
    whole + "}"
}

impl Room {
    /// Written once for each protocol, however many get it.
    fn deliver(&self, except: Option<Member>, message: impl Fn(Protocol) -> Option<Message>) {
        let written = [OnceCell::new(), OnceCell::new()];
        for (member, outbox) in &self.members {
            if Some(*member) == except {
                continue;
            }
            let once = &written[usize::from(outbox.protocol == Protocol::V2)];
            if let Some(message) = once.get_or_init(|| message(outbox.protocol)) {
                outbox.put(message.clone());
            }
        }
    }

    fn deliver_change(&self, topic: &str, key: &String, left: &[Present], joined: &[Present]) {
        let side = |metas: &[Present]| match metas {
            [] => "{}".to_owned(),
            metas => presence_json([(key, metas)].into_iter()),
        };
        let change = format!(r#"{{"joins":{},"leaves":{}}}"#, side(joined), side(left));
        self.deliver(None, |protocol| {
            Some(protocol.message("null", "null", topic, "presence_diff", &change))
        });
    }

    fn untrack(&mut self, topic: &str, key: &String, member: Member) {
        let Some(metas) = self.present.get_mut(key) else { return };
        let Some(at) = metas.iter().position(|one| one.member == member) else { return };
        let left = metas.swap_remove(at);
        if metas.is_empty() {
            self.present.remove(key);
        }
        self.deliver_change(topic, key, &[left], &[]);
    }
}

impl Hub {
    pub fn new(max_presence: usize) -> Self {
        Self { rooms: Mutex::default(), members: AtomicU64::new(0), max_presence }
    }

    fn rooms(&self) -> MutexGuard<'_, HashMap<String, Room>> {
        self.rooms.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn join(&self, topic: &str, outbox: Arc<Outbox>) -> Member {
        let member = self.members.fetch_add(1, Ordering::Relaxed);
        let mut rooms = self.rooms();
        rooms.entry(topic.to_owned()).or_default().members.insert(member, outbox);
        member
    }

    pub fn leave(&self, topic: &str, key: &String, member: Member) {
        let mut rooms = self.rooms();
        let Some(room) = rooms.get_mut(topic) else { return };
        room.members.remove(&member);
        room.untrack(topic, key, member);
        if room.members.is_empty() {
            rooms.remove(topic);
        }
    }

    pub fn broadcast(&self, topic: &str, except: Option<Member>, broadcast: &Payload) {
        if let Some(room) = self.rooms().get(topic) {
            room.deliver(except, |protocol| protocol.delivery(topic, broadcast));
        }
    }

    /// Everyone present in a topic, as clients keep it.
    pub fn presence(&self, topic: &str) -> String {
        let rooms = self.rooms();
        let present = rooms.get(topic).into_iter().flat_map(|room| &room.present);
        presence_json(present.map(|(key, metas)| (key, &metas[..])))
    }

    /// Makes `payload`, a JSON object, the member's state under `key`, which MUST be the same every time. False when
    /// the topic holds too much already.
    pub fn track(&self, topic: &str, key: &String, member: Member, payload: String) -> bool {
        let mut rooms = self.rooms();
        let Some(room) = rooms.get_mut(topic) else { return true };
        let mut now = Present {
            member,
            reference: format!("{:016x}", rand::random::<u64>()),
            previous: None,
            payload: payload.into(),
        };
        let all = room.present.iter().flat_map(|(key, metas)| metas.iter().map(move |m| (key, m)));
        let others = all.filter(|(_, one)| one.member != member);
        let held: usize = others.map(|(key, one)| one.size(key)).sum();
        if held + now.size(key) > self.max_presence {
            return false;
        }
        let metas = room.present.entry(key.clone()).or_default();
        let before = metas.iter().position(|one| one.member == member);
        if before.is_some_and(|at| metas[at].payload == now.payload) {
            return true;
        }
        let left = before.map(|at| metas.remove(at));
        now.previous = left.as_ref().map(|one| one.reference.clone());
        metas.push(now);
        let joined = &room.present[key];
        let joined = &joined[joined.len() - 1..];
        room.deliver_change(topic, key, left.as_slice(), joined);
        true
    }

    pub fn untrack(&self, topic: &str, key: &String, member: Member) {
        if let Some(room) = self.rooms().get_mut(topic) {
            room.untrack(topic, key, member);
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.rooms().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::super::frames::Content;
    use super::*;

    #[tokio::test]
    async fn leaves_out_who_cannot_be_told() {
        let hub = Hub::new(1000);
        let member = |protocol| {
            let (outbox, inbox) = Outbox::new(protocol, 1000, CancellationToken::new());
            let outbox = Arc::new(outbox);
            (hub.join("t", outbox.clone()), outbox, inbox)
        };
        let (_, old, mut to_old) = member(Protocol::V1);
        let (_, new, mut to_new) = member(Protocol::V2);
        hub.broadcast("t", None, &Payload::Broadcast("e", Content::Bytes(b"x")));
        hub.broadcast("t", None, &Payload::Json("{}"));
        assert_eq!((to_old.take(&old).await.len(), to_new.take(&new).await.len()), (1, 2));
        assert_eq!(new.waiting.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn holds_no_more_presence_than_it_may() {
        let hub = Hub::new(100_000);
        let state = format!(r#"{{"x":"{}"}}"#, "x".repeat(6000));
        for n in 0..20 {
            let over = CancellationToken::new();
            let (outbox, _inbox) = Outbox::new(Protocol::V2, usize::MAX, over);
            let member = hub.join("t", Arc::new(outbox));
            let key = "k".to_owned();
            assert_eq!(hub.track("t", &key, member, state.clone()), n < 16);
            // What is there already does not count against its own replacement.
            assert_eq!(hub.track("t", &key, member, state.clone()), n < 16);
        }
        assert_eq!(hub.presence("t").matches("phx_ref").count(), 16);
    }

    #[test]
    fn knows_nothing_of_a_topic_nobody_is_in() {
        let (hub, key) = (Hub::new(1000), "k".to_owned());
        hub.broadcast("t", None, &Payload::Json("{}"));
        hub.track("t", &key, 0, "{}".into());
        hub.untrack("t", &key, 0);
        hub.leave("t", &key, 0);
        assert_eq!((hub.presence("t"), hub.is_empty()), ("{}".into(), true));
    }
}
