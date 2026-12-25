//! What stands between a wrong code from an authenticator and the next.
//!
//! Three of a million codes are right at any moment. Whoever has only the password must not guess one, nor use up the
//! owner's chances: so sessions opened by password and those opened another way, such as by a link in a mail, are
//! counted apart. Per person and way that leaves `FREE` guesses a day and one every `SPACING` after them, 100 + 2880,
//! from however many addresses: a chance of 2980 × 3 / 1,000,000, under 1% a day. GoTrue lets each address have 15 a
//! minute, over 6% a day for one address and as many times that as there are addresses.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::WINDOW;
use super::limiter::{CROWD, Limiter};

/// Wrong codes from one session in five minutes.
const PER_SESSION: u32 = 10;
/// Wrong codes a day before the rest wait their turn.
const FREE: u32 = 100;
const DAY: Duration = Duration::from_secs(24 * 3600);
const SPACING: Duration = Duration::from_secs(30);

/// Whose codes, and how their session was opened.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guesser {
    pub user: Uuid,
    pub by_password: bool,
}

struct Tally {
    since: Instant,
    wrong: u32,
    /// When the next may be checked, once they wait.
    next: Instant,
}

pub struct Guesses {
    sessions: Limiter<Uuid>,
    people: Mutex<HashMap<Guesser, Tally>>,
}

impl Guesses {
    pub fn new() -> Self {
        Self { sessions: Limiter::new(PER_SESSION, WINDOW), people: Mutex::default() }
    }

    /// Counts a code as wrong until [`Guesses::refund`], and says how long to wait before looking at it; none when too
    /// many wait already, or the session has had its share.
    pub fn admit(&self, who: Guesser, session: Uuid, now: Instant) -> Option<Duration> {
        if !self.sessions.allows(session, now) {
            return None;
        }
        let mut people = self.people.lock().unwrap_or_else(PoisonError::into_inner);
        if people.len() >= CROWD {
            people.retain(|_, tally| now.duration_since(tally.since) < DAY);
        }
        let tally = people.entry(who).or_insert(Tally { since: now, wrong: 0, next: now });
        if now.duration_since(tally.since) >= DAY {
            *tally = Tally { since: now, wrong: 0, next: now };
        }
        tally.wrong = tally.wrong.saturating_add(1);
        if tally.wrong <= FREE {
            return Some(Duration::ZERO);
        }
        let turn = tally.next.max(now);
        let wait = turn - now;
        // A code would be out of date by the time of a later turn.
        if wait > SPACING {
            self.sessions.refund(&session);
            return None;
        }
        tally.next = turn + SPACING;
        Some(wait)
    }

    /// It was right after all, or no code was looked at.
    pub fn refund(&self, who: Guesser, session: Uuid) {
        self.sessions.refund(&session);
        let mut people = self.people.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tally) = people.get_mut(&who) {
            tally.wrong = tally.wrong.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guesser(by_password: bool) -> Guesser {
        Guesser { user: Uuid::from_u128(1), by_password }
    }

    #[test]
    fn slows_a_crowd_of_sessions_and_leaves_the_other_way_in_alone() {
        let guesses = Guesses::new();
        let start = Instant::now();
        let guess = |by_password: bool, after: u64| {
            guesses.admit(guesser(by_password), Uuid::new_v4(), start + Duration::from_secs(after))
        };
        let taken = (0..100).filter(|_| guess(true, 0) == Some(Duration::ZERO)).count();
        assert_eq!(taken, 100);
        // From here on they take turns, and two at most know when theirs is.
        let waits: Vec<_> = (0..4).map(|_| guess(true, 1).map(|wait| wait.as_secs())).collect();
        assert_eq!(waits, [Some(0), Some(30), None, None]);
        assert_eq!(guess(false, 1), Some(Duration::ZERO));
        // A day of asking every second, from as many sessions as it takes.
        let day = 24 * 3600;
        let checked = (2..day).filter(|after| guess(true, *after).is_some()).count();
        assert!((2870..=2880).contains(&checked), "{checked}");
        assert_eq!(guess(true, day), Some(Duration::ZERO));
    }

    #[test]
    fn counts_only_wrong_codes() {
        let guesses = Guesses::new();
        let (who, session, now) = (guesser(true), Uuid::new_v4(), Instant::now());
        for _ in 0..500 {
            assert_eq!(guesses.admit(who, session, now), Some(Duration::ZERO));
            guesses.refund(who, session);
        }
        for _ in 0..10 {
            assert!(guesses.admit(who, session, now).is_some());
        }
        assert_eq!(guesses.admit(who, session, now), None);
        assert!(guesses.admit(who, Uuid::new_v4(), now).is_some());
        assert!(guesses.admit(who, session, now + WINDOW).is_some());
        guesses.refund(guesser(false), session);
    }

    #[test]
    fn costs_a_session_nothing_to_find_the_queue_full() {
        let guesses = Guesses::new();
        let (who, session, start) = (guesser(true), Uuid::new_v4(), Instant::now());
        for _ in 0..FREE + 2 {
            guesses.admit(who, Uuid::new_v4(), start);
        }
        for _ in 0..PER_SESSION {
            assert_eq!(guesses.admit(who, session, start), None);
        }
        let later = start + Duration::from_secs(120);
        assert_eq!(guesses.admit(who, session, later), Some(Duration::ZERO));
    }

    #[test]
    fn forgets_people_who_stopped() {
        let guesses = Guesses::new();
        let start = Instant::now();
        for n in 0..CROWD as u128 {
            let who = Guesser { user: Uuid::from_u128(n), by_password: true };
            guesses.admit(who, Uuid::nil(), start);
            guesses.sessions.refund(&Uuid::nil());
        }
        guesses.admit(guesser(false), Uuid::nil(), start + DAY);
        assert_eq!(guesses.people.lock().unwrap().len(), 1);
    }
}
