//! Shares channels with the other servers on a database, by its notifications: what clients of one say, and who is
//! present there.
//!
//! PostgreSQL gives every notification to every server in the order they were made. What is lost with a connection is
//! lost; who is present is told anew with each. A server that says nothing for long is gone, and its clients with it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Error;
use sqlx::postgres::PgListener;
use tokio::sync::Notify;
use tokio::time::{Instant, interval, sleep, timeout};

use super::frames::{Content, Payload};
use super::hub::{Hub, Member, Present, Topic};
use crate::db;

/// Bytes of a notification's text; PostgreSQL takes less than 8000.
const PIECE: usize = 7900;
const BEAT: Duration = Duration::from_secs(5);
const SILENCE: Duration = Duration::from_secs(20);
const PATIENCE: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(1);

/// What one server tells the others.
#[derive(Serialize, Deserialize)]
pub enum Word {
    Here,
    /// Everybody present with it, and whether it wants to hear the same of the others.
    All {
        present: Vec<(Topic, String, Present)>,
        ask: bool,
    },
    Track {
        topic: Topic,
        key: String,
        now: Present,
    },
    Untrack {
        topic: Topic,
        key: String,
        member: Member,
    },
    Broadcast {
        topic: Topic,
        transaction: Option<u64>,
        event: Option<String>,
        json: Option<String>,
        /// In base64.
        bytes: Option<String>,
    },
}

impl Word {
    pub fn broadcast(topic: &Topic, transaction: Option<u64>, payload: &Payload<'_>) -> Self {
        let (event, content) = match payload {
            Payload::Json(whole) => (None, Content::Json(whole)),
            Payload::Broadcast(event, content) => (Some((*event).to_owned()), *content),
        };
        let (json, bytes) = match content {
            Content::Json(json) => (Some(json.to_owned()), None),
            Content::Bytes(bytes) => (None, Some(STANDARD.encode(bytes))),
        };
        Self::Broadcast { topic: topic.clone(), transaction, event, json, bytes }
    }
}

/// What waits to be told to the other servers.
#[derive(Default)]
pub struct Share {
    waiting: Mutex<Waiting>,
    wake: Notify,
    max_bytes: usize,
}

#[derive(Default)]
struct Waiting {
    /// Lines of JSON.
    text: String,
    /// Bytes of it that count: all but who is present, which is always told.
    counted: usize,
    /// Something did not fit.
    is_partial: bool,
    /// What was here before is on its way.
    leaves: bool,
}

impl Share {
    pub fn new(max_bytes: usize) -> Self {
        Self { max_bytes, ..Self::default() }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn put(&self, word: &Word) {
        let line = serde_json::to_string(word).expect("plain fields");
        let mut waiting = self.waiting();
        let is_whole = matches!(word, Word::All { .. });
        if !is_whole {
            if waiting.counted + line.len() > self.max_bytes {
                waiting.is_partial = true;
                return;
            }
            waiting.counted += line.len();
        }
        waiting.text += &line;
        waiting.text.push('\n');
        self.wake.notify_one();
    }

    /// What there is to tell, and whether that is not all.
    fn take(&self) -> (String, bool) {
        let mut waiting = self.waiting();
        waiting.leaves = !waiting.text.is_empty();
        waiting.counted = 0;
        (std::mem::take(&mut waiting.text), std::mem::take(&mut waiting.is_partial))
    }

    /// Waits until the others have been told everything. Callers MUST bound the time.
    pub async fn told(&self) {
        let is_told = || {
            let waiting = self.waiting();
            waiting.text.is_empty() && !waiting.leaves
        };
        while !is_told() {
            sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Another server, as far as it has been heard.
struct Peer {
    last: Instant,
    /// The beginning of a line.
    begun: String,
    /// Who is present with it is still to be asked.
    is_new: bool,
}

pub struct Peers {
    hub: Arc<Hub>,
    share: Arc<Share>,
    /// Logs in for it.
    url: String,
    /// Anybody with a login may listen to a channel, so only who knows the project's secret can name this one.
    channel: String,
    own: u64,
    known: HashMap<u64, Peer>,
    /// The connection before, and since when it was there.
    session: Option<(i32, String)>,
}

/// Cuts text into notifications: who says it, which piece it is, and the piece.
fn pieces(own: u64, text: &str) -> Vec<String> {
    let mut pieces = vec![];
    let mut rest = text;
    while !rest.is_empty() {
        let (piece, more) = rest.split_at(rest.floor_char_boundary(PIECE));
        pieces.push(format!("{own:x}:{}:{piece}", pieces.len()));
        rest = more;
    }
    pieces
}

impl Peers {
    pub fn new(hub: Arc<Hub>, share: Arc<Share>, url: &str, secret: &str) -> Self {
        let name = Sha256::digest(format!("{secret} realtime"));
        let name: String = name[..16].iter().map(|byte| format!("{byte:02x}")).collect();
        let (url, own) = (url.into(), rand::random());
        let (channel, known) = (format!("umber_{name}"), HashMap::new());
        Self { hub, share, url, channel, own, known, session: None }
    }

    pub async fn run(mut self) {
        loop {
            let Err(error) = self.follow().await;
            tracing::warn!(%error, "cannot reach the other servers; trying again");
            sleep(RETRY).await;
        }
    }

    async fn follow(&mut self) -> Result<std::convert::Infallible, Error> {
        let late = |_| Error::PoolTimedOut;
        let own = db::pool(&self.url, 1, &Default::default())?;
        let listener = async {
            let mut listener = PgListener::connect_with(&own).await?;
            // It would not know what it has missed.
            listener.eager_reconnect(false);
            listener.listen(&self.channel).await?;
            // What the last connection still had to say would come after what this one says.
            let (process, since) = self.session.clone().unzip();
            let last = "select count(pg_terminate_backend(pid, 1000)) from pg_stat_activity
                        where pid = $1 and backend_start::text = $2 and pid <> pg_backend_pid()";
            sqlx::query(last).bind(process).bind(since).execute(&mut listener).await?;
            let this = "select pid, backend_start::text from pg_stat_activity
                        where pid = pg_backend_pid()";
            self.session = Some(sqlx::query_as(this).fetch_one(&mut listener).await?);
            Ok::<_, Error>(listener)
        };
        let mut listener = timeout(PATIENCE, listener).await.map_err(late)??;
        self.begin(Instant::now());
        let mut beat = interval(BEAT);
        loop {
            tokio::select! {
                heard = listener.try_recv() => {
                    self.hear(heard?.ok_or(Error::PoolClosed)?.payload(), Instant::now());
                }
                () = self.share.wake.notified() => {
                    let text = self.next();
                    let told = sqlx::query(
                        "select pg_notify($1, piece) from unnest($2::text[]) with ordinality it (piece, at)
                         order by at",
                    );
                    let told = told.bind(&self.channel).bind(pieces(self.own, &text));
                    let told = timeout(PATIENCE, told.execute(&mut listener)).await;
                    self.share.waiting().leaves = false;
                    told.map_err(late)??;
                }
                _ = beat.tick() => {
                    self.leave_out(Instant::now());
                    self.share.put(&Word::Here);
                }
            }
        }
    }

    /// On a new connection, what waited for one is too old to be told, and nobody could be heard.
    fn begin(&mut self, now: Instant) {
        *self.share.waiting() = Waiting::default();
        self.known.values_mut().for_each(|peer| peer.last = now);
        self.hub.tell_all(true);
    }

    /// What there is to tell.
    fn next(&self) -> String {
        let (text, is_partial) = self.share.take();
        if is_partial {
            tracing::warn!("too much for the other servers to be told all of it");
            self.hub.tell_all(false);
        }
        text
    }

    /// Forgets those that have been silent for too long.
    fn leave_out(&mut self, now: Instant) {
        let gone = self.known.extract_if(|_, peer| now - peer.last > SILENCE);
        for (server, _) in gone {
            self.hub.replace(server, vec![]);
        }
    }

    fn hear(&mut self, said: &str, now: Instant) {
        let mut parts = said.splitn(3, ':');
        let server = parts.next().and_then(|text| u64::from_str_radix(text, 16).ok());
        let (Some(server), Some(piece), Some(text)) = (server, parts.next(), parts.next()) else {
            return;
        };
        if server == self.own {
            return;
        }
        let new = || Peer { last: now, begun: String::new(), is_new: true };
        let peer = self.known.entry(server).or_insert_with(new);
        peer.last = now;
        if piece == "0" {
            peer.begun.clear();
        }
        peer.begun += text;
        let Some(end) = text.rfind('\n') else { return };
        let rest = peer.begun.split_off(peer.begun.len() - text.len() + end + 1);
        let whole = std::mem::replace(&mut peer.begun, rest);
        let mut asks = std::mem::take(&mut peer.is_new);
        for line in whole.lines() {
            match serde_json::from_str(line) {
                Ok(Word::All { present, ask }) => {
                    self.hub.replace(server, present);
                    asks = false;
                    if ask {
                        self.hub.tell_all(false);
                    }
                }
                Ok(word) => self.hub.hear(server, word),
                Err(error) => {
                    tracing::warn!(%error, "another server says what this one does not know")
                }
            }
        }
        if asks {
            self.hub.tell_all(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio_util::sync::CancellationToken;

    use super::super::frames::Protocol;
    use super::super::hub::{Inbox, Listener, Outbox};
    use super::*;

    const NOWHERE: &str = "postgres://a:b@127.0.0.1:1/none";

    /// A server with somebody in a topic, and the pieces it would send.
    struct Server {
        peers: Peers,
        member: Member,
        outbox: Arc<Outbox>,
        inbox: Inbox,
    }

    fn topic() -> Topic {
        Topic { private: false, name: "t".into() }
    }

    impl Server {
        fn new(max_bytes: usize) -> Self {
            let share = Arc::new(Share::new(max_bytes));
            let hub = Arc::new(Hub::new(1000, Some(share.clone())));
            let (outbox, inbox) = Outbox::new(Protocol::V2, 1 << 20, CancellationToken::new());
            let outbox = Arc::new(outbox);
            let listener = Listener { outbox: outbox.clone(), broadcasts: true, presence: true };
            let member = hub.join(&topic(), listener);
            Self { peers: Peers::new(hub, share, NOWHERE, "s"), member, outbox, inbox }
        }

        fn is_here(&self, key: &str) -> bool {
            self.peers.hub.track(&topic(), &key.into(), self.member, "{}".into())
        }

        fn says(&self) -> Vec<String> {
            let said = pieces(self.peers.own, &self.peers.next());
            self.peers.share.waiting().leaves = false;
            said
        }

        fn hears(&mut self, pieces: &[String]) {
            pieces.iter().for_each(|piece| self.peers.hear(piece, Instant::now()));
        }

        fn sees(&self) -> usize {
            self.peers.hub.presence(&topic()).matches("phx_ref").count()
        }

        fn told(&mut self) -> String {
            let told = self.inbox.take_waiting(&self.outbox);
            told.iter()
                .map(|one| String::from_utf8_lossy(&one.message.clone().into_data()).into_owned())
                .collect()
        }
    }

    #[tokio::test]
    async fn tells_each_other_who_is_there() {
        let (mut ada, mut bob) = (Server::new(1 << 20), Server::new(1 << 20));
        ada.is_here("ada");
        // Unheard of, it is asked who is there with it, and says so to whoever asks.
        ada.peers.share.put(&Word::Here);
        ada.says();
        bob.peers.share.put(&Word::Here);
        bob.is_here("bob");
        let begun = bob.says();
        ada.hears(&begun);
        assert_eq!((ada.sees(), bob.sees()), (2, 1));
        bob.hears(&ada.says());
        ada.hears(&bob.says());
        assert_eq!((ada.sees(), bob.sees()), (2, 2));
        assert_eq!((ada.says().len(), bob.says().len()), (0, 0));

        // Told again, nobody is told of what they know.
        ada.told();
        bob.told();
        ada.peers.hub.tell_all(false);
        bob.hears(&ada.says());
        assert_eq!(bob.told(), "");
        let key = "ada".to_owned();
        ada.peers.hub.track(&topic(), &key, ada.member, r#"{"at":2}"#.into());
        bob.hears(&ada.says());
        let told = bob.told();
        assert!(told.contains(r#""at":2"#) && told.contains(r#""leaves":{"ada""#), "{told}");
        ada.peers.hub.untrack(&topic(), &key, ada.member);
        bob.hears(&ada.says());
        assert!(bob.told().contains(r#""joins":{},"leaves":{"ada""#));
        assert_eq!(bob.sees(), 1);

        // One that is silent is gone.
        bob.peers.hub.leave(&topic(), &"bob".into(), bob.member);
        ada.peers.hub.leave(&topic(), &key, ada.member);
        ada.peers.leave_out(Instant::now());
        assert_eq!(ada.sees(), 1);
        assert!(ada.peers.hub.is_empty());
        ada.peers.leave_out(Instant::now() + SILENCE + BEAT);
        assert_eq!(ada.sees(), 0);
        let said = tokio::join!(bob.peers.share.told(), async { bob.says() }).1;
        ada.hears(&said);
    }

    #[tokio::test]
    async fn puts_long_words_together_again() {
        let (mut ada, mut bob) = (Server::new(100_000), Server::new(100_000));
        let long = "é\u{0}\n".repeat(5000);
        let long = serde_json::json!({ "text": long }).to_string();
        let say = |server: &Server, content| {
            server.peers.hub.broadcast(&topic(), None, &Payload::Broadcast("e", content));
        };
        say(&ada, Content::Json(&long));
        say(&ada, Content::Bytes(b"\0bytes"));
        ada.peers.hub.broadcast(&topic(), None, &Payload::Json(r#"{"whole":1}"#));
        let pieces = ada.says();
        assert!(pieces.len() > 3 && pieces.iter().all(|piece| piece.len() < 8000));
        // What began before it listened is not for it.
        bob.hears(&pieces[2..]);
        bob.says();
        bob.told();
        bob.hears(&pieces);
        let told = bob.told();
        assert!(
            told.contains(&long) && told.contains("\0bytes") && told.contains(r#"{"whole":1}"#)
        );
        let own = ada.told().len();
        ada.hears(&pieces);
        assert_eq!((own > long.len(), ada.told().len()), (true, 0));
        for nonsense in ["", "z:0:x", "1:0", "1:0:{}\n"] {
            bob.peers.hear(nonsense, Instant::now());
        }
        assert_eq!(bob.told(), "");

        // One that was forgotten is asked who is there, also when what it says first is long.
        ada.is_here("ada");
        ada.says();
        say(&ada, Content::Json(&long));
        let pieces = ada.says();
        bob.peers.leave_out(Instant::now() + SILENCE + BEAT);
        bob.says();
        bob.hears(&pieces[..1]);
        assert_eq!(bob.peers.next(), "");
        bob.hears(&pieces[1..]);
        assert!(bob.peers.next().contains(r#""ask":true"#));

        // Past what may wait, all are told anew who is there.
        for _ in 0..3 {
            say(&ada, Content::Json(&long));
        }
        assert_eq!(ada.peers.next().lines().count(), 1);
        let after = ada.peers.next();
        assert!(after.contains("present") && ada.peers.next().is_empty(), "{after}");
    }

    #[tokio::test]
    async fn tells_what_is_said_beside_much_presence() {
        let ada = Server::new(300);
        let state = format!(r#"{{"about":"{}"}}"#, "x".repeat(500));
        ada.peers.hub.track(&topic(), &"ada".into(), ada.member, state);
        ada.peers.hub.tell_all(false);
        ada.peers.hub.broadcast(&topic(), None, &Payload::Json(r#"{"hi":1}"#));
        let text = ada.peers.next();
        assert!(text.contains(r#"{\"hi\":1}"#), "{text}");
    }

    #[tokio::test]
    async fn begins_anew_with_each_connection() {
        let (mut ada, bob) = (Server::new(1 << 20), Server::new(1 << 20));
        bob.is_here("bob");
        ada.hears(&bob.says());
        ada.says();
        // Nobody could be heard meanwhile, and what was said is no news any more.
        ada.peers.hub.broadcast(&topic(), None, &Payload::Json(r#"{"hi":1}"#));
        let later = Instant::now() + SILENCE + BEAT;
        ada.peers.begin(later);
        ada.peers.leave_out(later);
        assert_eq!(ada.sees(), 1);
        let text = ada.peers.next();
        assert!(text.contains("present") && !text.contains("hi"), "{text}");
    }

    #[tokio::test]
    async fn takes_a_state_that_is_none() {
        let (ada, mut bob) = (Server::new(1 << 20), Server::new(1 << 20));
        ada.peers.hub.track(&topic(), &"ada".into(), ada.member, "".into());
        bob.hears(&ada.says());
        assert!(bob.told().contains("phx_ref"));
    }
}
