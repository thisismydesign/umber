//! What travels over a socket: Phoenix's two JSON framings, and the binary one supabase-js broadcasts with.

use bytes::Bytes;
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::Frame as Piece;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};

/// `vsn`, which the client chooses when it connects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// Objects; cannot carry binary contents.
    V1,
    /// Arrays, and [`Content`] in frames of its own.
    V2,
}

/// From a client. Its references come back in replies as they were, so they stay JSON text.
#[derive(Debug, PartialEq)]
pub struct Frame<'a> {
    pub join_ref: String,
    pub reference: String,
    pub topic: String,
    pub event: String,
    pub payload: Payload<'a>,
}

#[derive(Debug, PartialEq)]
pub enum Payload<'a> {
    Json(&'a str),
    /// A broadcast whose contents nobody here has to read.
    Broadcast(&'a str, Content<'a>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Content<'a> {
    Json(&'a str),
    Bytes(&'a [u8]),
}

/// Phoenix's own, for any event, with bytes for a payload.
const BYTES: u8 = 0;
const PUSH: u8 = 3;
const DELIVERY: u8 = 4;
const JSON: u8 = 1;
const MAX_REFERENCE: usize = 64;

/// Kept for as long as a channel is, so it stays short.
fn reference(raw: Option<&RawValue>) -> Option<String> {
    let text = raw.map_or("null", RawValue::get);
    (text.len() <= MAX_REFERENCE && !text.starts_with(['[', '{'])).then(|| text.to_owned())
}

impl Protocol {
    /// None for what is not a frame, which the reference ignores too.
    pub fn read(self, message: &Message) -> Option<Frame<'_>> {
        match (self, message) {
            (Self::V1, Message::Text(text)) => {
                #[derive(Deserialize)]
                struct Named<'a> {
                    #[serde(borrow, default)]
                    join_ref: Option<&'a RawValue>,
                    #[serde(borrow, default, rename = "ref")]
                    reference: Option<&'a RawValue>,
                    topic: String,
                    event: String,
                    #[serde(borrow)]
                    payload: &'a RawValue,
                }
                let frame: Named = serde_json::from_str(text).ok()?;
                Some(Frame {
                    join_ref: reference(frame.join_ref)?,
                    reference: reference(frame.reference)?,
                    topic: frame.topic,
                    event: frame.event,
                    payload: Payload::Json(frame.payload.get()),
                })
            }
            (Self::V2, Message::Text(text)) => {
                type Listed<'a> =
                    (Option<&'a RawValue>, Option<&'a RawValue>, String, String, &'a RawValue);
                let (join_ref, own, topic, event, payload): Listed =
                    serde_json::from_str(text).ok()?;
                Some(Frame {
                    join_ref: reference(join_ref)?,
                    reference: reference(own)?,
                    topic,
                    event,
                    payload: Payload::Json(payload.get()),
                })
            }
            (Self::V2, Message::Binary(bytes)) => read_push(bytes).or_else(|| read_bytes(bytes)),
            _ => None,
        }
    }

    /// `payload` MUST be JSON.
    pub fn message(
        self,
        join_ref: &str,
        reference: &str,
        topic: &str,
        event: &str,
        payload: &str,
    ) -> Message {
        let (topic, event) = (json!(topic), json!(event));
        let text = match self {
            Self::V1 => format!(
                r#"{{"ref":{reference},"topic":{topic},"event":{event},"payload":{payload}}}"#
            ),
            Self::V2 => format!("[{join_ref},{reference},{topic},{event},{payload}]"),
        };
        Message::Text(text.into())
    }

    /// A broadcast as subscribers get it; none for one this protocol cannot carry. `meta` is JSON, or empty.
    pub fn delivery(self, topic: &str, broadcast: &Payload, meta: &str) -> Option<Message> {
        let (event, content) = match broadcast {
            Payload::Json(whole) => {
                return Some(self.message("null", "null", topic, "broadcast", whole));
            }
            Payload::Broadcast(event, content) => (*event, *content),
        };
        match (self, content) {
            (Self::V1, Content::Bytes(_)) => None,
            (Self::V1, Content::Json(payload)) => {
                let event = json!(event);
                let meta =
                    if meta.is_empty() { String::new() } else { format!(r#","meta":{meta}"#) };
                let whole =
                    format!(r#"{{"event":{event},"payload":{payload},"type":"broadcast"{meta}}}"#);
                Some(self.message("null", "null", topic, "broadcast", &whole))
            }
            (Self::V2, content) => {
                let (kind, contents) = match content {
                    Content::Json(text) => (JSON, text.as_bytes()),
                    Content::Bytes(bytes) => (0, bytes),
                };
                let length = |text: &str| u8::try_from(text.len()).ok();
                let head = [DELIVERY, length(topic)?, length(event)?, length(meta)?, kind];
                let whole = [&head, topic.as_bytes(), event.as_bytes(), meta.as_bytes(), contents];
                let whole = whole.concat();
                Some(Message::Binary(whole.into()))
            }
        }
    }
}

/// What writes to a socket keeps room for the longest piece it ever wrote, so none is long.
const PIECE: usize = 16 * 1024;

/// A message as the frames it goes out in, which the other end puts together again.
pub fn pieces(message: Message) -> Vec<Message> {
    let (kind, contents) = match message {
        short if short.len() <= PIECE => return vec![short],
        Message::Text(text) => (Data::Text, Bytes::from(text)),
        other => (Data::Binary, other.into_data()),
    };
    let piece = |from: usize| {
        let to = (from + PIECE).min(contents.len());
        let kind = if from == 0 { kind } else { Data::Continue };
        let last = to == contents.len();
        Message::Frame(Piece::message(contents.slice(from..to), OpCode::Data(kind), last))
    };
    (0..contents.len()).step_by(PIECE).map(piece).collect()
}

/// As one whose payload is no object, which is how the reference answers all of them.
fn read_bytes(bytes: &[u8]) -> Option<Frame<'_>> {
    let (&[BYTES, join_ref, reference, topic, event], mut rest) = bytes.split_first_chunk()? else {
        return None;
    };
    let mut text = |length: u8| {
        let (text, left) = rest.split_at_checked(length.into())?;
        rest = left;
        std::str::from_utf8(text).ok()
    };
    Some(Frame {
        join_ref: json!(text(join_ref)?).to_string(),
        reference: json!(text(reference)?).to_string(),
        topic: text(topic)?.to_owned(),
        event: text(event)?.to_owned(),
        payload: Payload::Json("null"),
    })
}

/// Six lengths and a kind, then what they measure: references, topic, event, metadata nobody uses, contents.
fn read_push(bytes: &[u8]) -> Option<Frame<'_>> {
    let (&[PUSH, join_ref, reference, topic, event, metadata, kind], mut rest) =
        bytes.split_first_chunk()?
    else {
        return None;
    };
    let mut text = |length: u8| {
        let (text, left) = rest.split_at_checked(length.into())?;
        rest = left;
        std::str::from_utf8(text).ok()
    };
    let (join_ref, reference) = (text(join_ref)?, text(reference)?);
    let (topic, event, _) = (text(topic)?, text(event)?, text(metadata)?);
    let content = match kind {
        // What it says is passed on inside other JSON, so it has to be some.
        JSON => Content::Json(serde_json::from_slice::<&RawValue>(rest).ok()?.get()),
        _ => Content::Bytes(rest),
    };
    Some(Frame {
        join_ref: json!(join_ref).to_string(),
        reference: json!(reference).to_string(),
        topic: topic.to_owned(),
        event: "broadcast".into(),
        payload: Payload::Broadcast(event, content),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(parts: [&str; 5], kind: u8, contents: &[u8]) -> Vec<u8> {
        let lengths: Vec<u8> = parts.iter().map(|part| part.len() as u8).collect();
        [&[PUSH], &lengths[..], &[kind], parts.concat().as_bytes(), contents].concat()
    }

    #[test]
    fn ignores_what_is_not_a_frame() {
        let long = format!(r#"["{}",null,"t","e",{{}}]"#, "x".repeat(70));
        for text in ["", "{}", "[1]", r#"[null,null,"t","e"]"#, r#"[{},null,"t","e",{}]"#, &long] {
            assert_eq!(Protocol::V2.read(&Message::Text(text.into())), None, "{text}");
        }
        assert_eq!(Protocol::V1.read(&Message::Text("[]".into())), None);
        let good = push(["1", "2", "topic", "é", "{}"], JSON, b" {\"a\": 1}");
        assert!(Protocol::V2.read(&Message::Binary(good.clone().into())).is_some());
        assert_eq!(Protocol::V1.read(&Message::Binary(good.clone().into())), None);
        for end in 0..17 {
            let part = Message::Binary(good[..end].to_vec().into());
            assert_eq!(Protocol::V2.read(&part), None, "{end}");
        }
        let other = [&[9], &good[1..]].concat();
        assert_eq!(Protocol::V2.read(&Message::Binary(other.into())), None);
        // Two values where one belongs would let a sender write the rest of somebody else's frame.
        let forged = push(["1", "2", "t", "e", ""], JSON, br#"{},"topic":"other""#);
        assert_eq!(Protocol::V2.read(&Message::Binary(forged.into())), None);
    }

    #[test]
    fn takes_bytes_for_no_payload() {
        let sent = [&[BYTES, 1, 1, 1, 9][..], b"12tbroadcast", &[255]].concat();
        for end in 0..17 {
            let part = Message::Binary(sent[..end].to_vec().into());
            assert_eq!(Protocol::V2.read(&part), None, "{end}");
        }
        let sent = Message::Binary(sent.into());
        let frame = Protocol::V2.read(&sent).unwrap();
        assert_eq!([frame.join_ref, frame.reference], ["\"1\"", "\"2\""]);
        assert_eq!([frame.topic, frame.event], ["t", "broadcast"]);
        assert_eq!(frame.payload, Payload::Json("null"));
    }

    #[test]
    fn leaves_contents_as_they_are() {
        let sent = push(["", "2", "t", "e", ""], 0, &[255]).into();
        let sent = Message::Binary(sent);
        let frame = Protocol::V2.read(&sent).unwrap();
        assert_eq!((&frame.join_ref[..], &frame.reference[..]), ("\"\"", "\"2\""));
        assert_eq!(frame.payload, Payload::Broadcast("e", Content::Bytes(&[255])));
    }

    #[test]
    fn breaks_long_messages_up() {
        let short = Message::Text("x".repeat(PIECE).into());
        assert_eq!(pieces(short.clone()), [short]);
        let long = "0123456789".repeat(PIECE / 4);
        for (message, kind) in [
            (Message::Text(long.clone().into()), Data::Text),
            (Message::Binary(long.clone().into()), Data::Binary),
        ] {
            let pieces = pieces(message);
            assert_eq!(pieces.len(), 3);
            let mut whole = vec![];
            for (at, piece) in pieces.into_iter().enumerate() {
                let Message::Frame(piece) = piece else { panic!("not a piece") };
                let kind = if at == 0 { kind } else { Data::Continue };
                assert_eq!(piece.header().opcode, OpCode::Data(kind));
                assert_eq!(piece.header().is_final, at == 2);
                assert!(piece.payload().len() <= PIECE);
                whole.extend_from_slice(piece.payload());
            }
            assert_eq!(whole, long.as_bytes());
        }
    }

    #[test]
    fn delivers_what_each_protocol_can_carry() {
        let text = |message: Option<Message>| message.unwrap().into_text().unwrap().to_string();
        let json = Payload::Broadcast("a\"b", Content::Json("{}"));
        assert_eq!(
            text(Protocol::V1.delivery("t", &json, "")),
            r#"{"ref":null,"topic":"t","event":"broadcast","payload":{"event":"a\"b","payload":{},"type":"broadcast"}}"#
        );
        let bytes = Payload::Broadcast("e", Content::Bytes(&[1, 2]));
        assert_eq!(Protocol::V1.delivery("t", &bytes, ""), None);
        let whole = Protocol::V2.delivery("t", &bytes, "").unwrap().into_data();
        assert_eq!(&whole[..], [4, 1, 1, 0, 0, b't', b'e', 1, 2]);
        let long = "e".repeat(256);
        assert_eq!(
            Protocol::V2.delivery("t", &Payload::Broadcast(&long, Content::Json("{}")), ""),
            None
        );
    }
}
