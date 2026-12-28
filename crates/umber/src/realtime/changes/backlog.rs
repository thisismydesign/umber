//! Changes read but not told yet. A large transaction lets others go ahead, but for those that change the same tables: of a
//! row, the last state told has to be the last there was.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

use super::wal::{Relation, Row};
use super::watch::Event;

pub struct Change {
    pub relation: Arc<Relation>,
    pub event: Event,
    /// Neither, for changes that had to be left out from here on.
    pub new: Option<Row>,
    pub old: Option<Row>,
    /// When its transaction was: microseconds from the first moment of 2000.
    pub committed: i64,
    /// Bytes, about.
    pub size: usize,
}

struct Transaction {
    id: u32,
    /// Whose changes are in it.
    tables: Vec<u32>,
    changes: VecDeque<Change>,
    /// Bytes of them.
    bytes: usize,
    /// When it last had a turn.
    turn: u64,
}

#[derive(Default)]
struct Waiting {
    /// In the order of their commits.
    transactions: VecDeque<Transaction>,
    bytes: usize,
    turns: u64,
}

pub struct Backlog {
    waiting: Mutex<Waiting>,
    more: Notify,
    /// There is room for more.
    room: Notify,
    max_bytes: usize,
    page_bytes: usize,
}

const PAGE: usize = 100;
/// Transactions that are looked at for a page.
const LOOK: usize = 1000;

impl Backlog {
    /// Holds as much as 256 of the longest messages, 64 MiB as it comes.
    pub fn new(max_message_size: usize) -> Self {
        Self {
            waiting: Mutex::default(),
            more: Notify::new(),
            room: Notify::new(),
            max_bytes: max_message_size.saturating_mul(256),
            page_bytes: max_message_size.saturating_mul(4),
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds what a transaction did next, when there is room.
    pub async fn add(&self, id: u32, change: Change) {
        while self.waiting().bytes > self.max_bytes {
            self.room.notified().await;
        }
        let mut waiting = self.waiting();
        waiting.bytes += change.size;
        // They come one after another.
        let last = waiting.transactions.pop_back_if(|last| last.id == id);
        let (tables, changes) = (vec![], VecDeque::new());
        let mut last = last.unwrap_or(Transaction { id, tables, changes, bytes: 0, turn: 0 });
        last.bytes += change.size;
        last.tables.extend(Some(change.relation.oid).filter(|oid| !last.tables.contains(oid)));
        last.changes.push_back(change);
        waiting.transactions.push_back(last);
        drop(waiting);
        self.more.notify_one();
    }

    /// Waits for something to tell.
    pub async fn some(&self) {
        while self.waiting().transactions.is_empty() {
            self.more.notified().await;
        }
    }

    /// The next changes to tell, of transactions that `can` be told already and are behind no other that has something left
    /// to tell of the same tables. Small ones are told whole. A part of the page is for the large ones, of which that goes
    /// first whose last turn was longest ago.
    pub fn take(&self, can: impl Fn(u32) -> bool) -> Vec<Change> {
        let waiting = &mut *self.waiting();
        let (mut page, mut bytes) = (vec![], 0);
        let (mut busy, mut large, mut done) = (HashSet::new(), vec![], vec![]);
        for (at, one) in waiting.transactions.iter_mut().enumerate().take(LOOK) {
            let is_free = can(one.id) && !one.tables.iter().any(|table| busy.contains(table));
            let share = if large.is_empty() { 1 } else { 2 };
            let is_small = page.len() + one.changes.len() <= PAGE / share
                && bytes + one.bytes <= self.page_bytes / share;
            if is_free && is_small {
                bytes += one.bytes;
                page.extend(one.changes.drain(..));
                done.push(at);
                continue;
            }
            busy.extend(one.tables.iter().copied());
            large.extend(is_free.then_some((one.turn, at)));
            if page.len() >= PAGE || bytes >= self.page_bytes {
                break;
            }
        }
        large.sort_unstable();
        waiting.turns += 1;
        for (_, at) in large {
            let one = &mut waiting.transactions[at];
            while page.len() < PAGE && bytes < self.page_bytes && !one.changes.is_empty() {
                one.turn = waiting.turns;
                page.extend(one.changes.pop_front().inspect(|change| {
                    one.bytes -= change.size;
                    bytes += change.size;
                }));
            }
            done.extend(one.changes.is_empty().then_some(at));
        }
        done.sort_unstable();
        for at in done.into_iter().rev() {
            waiting.transactions.remove(at);
        }
        waiting.bytes -= bytes;
        self.room.notify_one();
        page
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;

    use super::*;

    fn change(table: u32, committed: i64, size: usize) -> Change {
        let (schema, columns) = ("s".into(), vec![]);
        let relation = Relation { oid: table, schema, table: "t".into(), columns };
        let (relation, event) = (Arc::new(relation), Event::Insert);
        Change { relation, event, new: None, old: None, committed, size }
    }

    /// Whose changes were in a page, and how many of each.
    fn page(backlog: &Backlog, can: impl Fn(u32) -> bool) -> Vec<(i64, usize)> {
        let page = backlog.take(can);
        let same = page.chunk_by(|one, next| one.committed == next.committed);
        same.map(|changes| (changes[0].committed, changes.len())).collect()
    }

    /// With transactions, by their number, table and count of changes.
    async fn filled(transactions: &[(u32, u32, usize)]) -> Backlog {
        let backlog = Backlog::new(1000);
        for (id, table, count) in transactions {
            for _ in 0..*count {
                backlog.add(*id, change(*table, (*id).into(), 1)).await;
            }
        }
        backlog.some().await;
        backlog
    }

    fn pages(backlog: &Backlog) -> Vec<Vec<(i64, usize)>> {
        let pages = std::iter::from_fn(|| Some(page(backlog, |_| true)));
        pages.take_while(|page| !page.is_empty()).collect()
    }

    #[tokio::test]
    async fn lets_others_ahead_of_a_large_transaction() {
        let backlog = filled(&[(1, 1, 230), (2, 2, 150), (3, 3, 10), (4, 4, 10)]).await;
        assert_eq!(page(&backlog, |_| false), []);
        assert_eq!(page(&backlog, |id| id == 3), [(3, 10)]);
        let expected: [&[_]; 4] =
            [&[(4, 10), (1, 90)], &[(2, 100)], &[(2, 50), (1, 50)], &[(1, 90)]];
        assert_eq!(pages(&backlog), expected);
        // Those that fill a page to its last place leave none for whatever follows.
        let backlog = filled(&[(1, 1, 100), (2, 2, 1), (3, 3, 1)]).await;
        let expected: [&[_]; 2] = [&[(1, 100)], &[(2, 1), (3, 1)]];
        assert_eq!(pages(&backlog), expected);
    }

    #[tokio::test]
    async fn keeps_the_order_of_what_changes_the_same_table() {
        let backlog = filled(&[(1, 1, 150), (2, 1, 1), (2, 2, 1), (3, 2, 1), (4, 3, 1)]).await;
        // One that nobody sees yet holds up the rest of its table as well.
        assert_eq!(page(&backlog, |id| id != 1), [(4, 1)]);
        let expected: [&[_]; 2] = [&[(1, 100)], &[(1, 50), (2, 2), (3, 1)]];
        assert_eq!(pages(&backlog), expected);
        let backlog = filled(&[(1, 1, 1), (2, 1, 1), (3, 1, 1)]).await;
        assert_eq!(pages(&backlog), [[(1, 1), (2, 1), (3, 1)]]);
    }

    #[tokio::test]
    async fn keeps_only_so_much() {
        let backlog = Backlog::new(10);
        backlog.add(1, change(1, 1, 2561)).await;
        assert!(backlog.add(1, change(1, 1, 1)).now_or_never().is_none());
        assert_eq!(page(&backlog, |_| true), [(1, 1)]);
        for id in [1, 2, 3] {
            backlog.add(id, change(1, id.into(), 30)).await;
        }
        assert_eq!(page(&backlog, |_| true), [(1, 1), (2, 1)]);
        assert_eq!(page(&backlog, |_| true), [(3, 1)]);
    }
}
