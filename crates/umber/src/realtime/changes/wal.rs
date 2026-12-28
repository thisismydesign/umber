//! What logical decoding tells, in the messages of PostgreSQL's own `pgoutput`, version 1.

/// A table as it was when the changes after it were made.
#[derive(Debug, PartialEq)]
pub struct Relation {
    pub oid: u32,
    pub schema: String,
    pub table: String,
    pub columns: Vec<Column>,
}

#[derive(Debug, PartialEq)]
pub struct Column {
    pub name: String,
    pub type_oid: u32,
    /// Part of what identifies a row to subscribers of changes: its `replica identity`.
    pub identifies: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    Null,
    /// Large, and left as it was, so it is not told.
    Unchanged,
    /// As PostgreSQL writes it.
    Text(String),
}

impl Cell {
    pub fn text(&self) -> Option<&str> {
        if let Self::Text(text) = self { Some(text) } else { None }
    }
}

pub type Row = Vec<Cell>;

#[derive(Debug, PartialEq)]
pub enum Message {
    Begin {
        committed: i64,
        transaction: u32,
    },
    Relation(Relation),
    Insert {
        relation: u32,
        new: Row,
    },
    Update {
        relation: u32,
        old: Option<Row>,
        new: Row,
    },
    Delete {
        relation: u32,
        old: Row,
    },
    /// Too long to be read any further, of which kind it is.
    Cut {
        relation: u32,
        kind: u8,
    },
    /// The end of a transaction, a truncation, a type, an origin.
    Other,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    fn u16(&mut self) -> Option<usize> {
        self.array().map(u16::from_be_bytes).map(usize::from)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn i64(&mut self) -> Option<i64> {
        self.array().map(i64::from_be_bytes)
    }

    fn string(&mut self) -> Option<String> {
        let end = self.0.iter().position(|byte| *byte == 0)?;
        let text = self.bytes(end + 1)?;
        Some(String::from_utf8_lossy(&text[..end]).into_owned())
    }

    fn row(&mut self) -> Option<Row> {
        let count = self.u16()?;
        (0..count)
            .map(|_| match self.byte()? {
                b'n' => Some(Cell::Null),
                b'u' => Some(Cell::Unchanged),
                b't' => {
                    let length = self.u32()?;
                    let text = self.bytes(length.try_into().ok()?)?;
                    Some(Cell::Text(String::from_utf8_lossy(text).into_owned()))
                }
                _ => None,
            })
            .collect()
    }

    fn relation(&mut self) -> Option<Relation> {
        let oid = self.u32()?;
        let (schema, table) = (self.string()?, self.string()?);
        let _identity = self.byte()?;
        let count = self.u16()?;
        let columns = (0..count).map(|_| {
            let identifies = self.byte()? & 1 == 1;
            let (name, type_oid, _modifier) = (self.string()?, self.u32()?, self.u32()?);
            Some(Column { name, type_oid, identifies })
        });
        Some(Relation { oid, schema, table, columns: columns.collect::<Option<_>>()? })
    }
}

/// What `realtime.read_changes` leaves of a change that is too long.
const CUT: usize = 5;

/// None for what is not a message, or cut short.
pub fn read(message: &[u8]) -> Option<Message> {
    let mut reader = Reader(message);
    let kind = reader.byte()?;
    if message.len() == CUT && b"IUD".contains(&kind) {
        return Some(Message::Cut { relation: reader.u32()?, kind });
    }
    Some(match kind {
        b'B' => {
            let _end = reader.i64()?;
            Message::Begin { committed: reader.i64()?, transaction: reader.u32()? }
        }
        b'R' => Message::Relation(reader.relation()?),
        b'I' => {
            let (relation, _new) = (reader.u32()?, reader.byte()?);
            Message::Insert { relation, new: reader.row()? }
        }
        b'U' => {
            let relation = reader.u32()?;
            let old = match reader.byte()? {
                b'N' => None,
                _ => {
                    let old = reader.row()?;
                    let _new = reader.byte()?;
                    Some(old)
                }
            };
            Message::Update { relation, old, new: reader.row()? }
        }
        b'D' => {
            let (relation, _kind) = (reader.u32()?, reader.byte()?);
            Message::Delete { relation, old: reader.row()? }
        }
        _ => Message::Other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELATION: &[u8] = b"R\0\0\0\x09public\0t\0d\0\x02\x01id\0\0\0\0\x17\xff\xff\xff\xff\0x\0\0\0\0\x19\xff\xff\xff\xff";
    const UPDATE: &[u8] = b"U\0\0\0\x09K\0\x02t\0\0\0\x011nN\0\x02t\0\0\0\x012u";

    #[test]
    fn reads_what_pgoutput_writes() {
        let column =
            |name: &str, type_oid, identifies| Column { name: name.into(), type_oid, identifies };
        let columns = vec![column("id", 23, true), column("x", 25, false)];
        let relation = Relation { oid: 9, schema: "public".into(), table: "t".into(), columns };
        assert_eq!(read(RELATION), Some(Message::Relation(relation)));
        let begin = b"B\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\x02\0\0\0\x03";
        assert_eq!(read(begin), Some(Message::Begin { committed: 2, transaction: 3 }));
        let text = |text: &str| Cell::Text(text.into());
        let (old, new) = (vec![text("1"), Cell::Null], vec![text("2"), Cell::Unchanged]);
        let update = Message::Update { relation: 9, old: Some(old.clone()), new: new.clone() };
        assert_eq!(read(UPDATE), Some(update));
        let update = Message::Update { relation: 9, old: None, new: new.clone() };
        assert_eq!(read(b"U\0\0\0\x09N\0\x02t\0\0\0\x012u"), Some(update));
        assert_eq!(
            read(b"I\0\0\0\x09N\0\x02t\0\0\0\x012u"),
            Some(Message::Insert { relation: 9, new })
        );
        assert_eq!(
            read(b"D\0\0\0\x09K\0\x02t\0\0\0\x011n"),
            Some(Message::Delete { relation: 9, old })
        );
        assert_eq!(read(b"C\0"), Some(Message::Other));
    }

    #[test]
    fn makes_nothing_of_what_is_cut_short() {
        for message in [RELATION, UPDATE] {
            for end in 0..message.len() {
                let cut = Message::Cut { relation: 9, kind: b'U' };
                let cut = (message == UPDATE && end == CUT).then_some(cut);
                assert_eq!(read(&message[..end]), cut, "{end}");
            }
        }
        assert_eq!(read(b"D\0\0\0\x09K\0\x01?"), None);
    }
}
