//! Whom something is on its way to, so that two requests at once do not send it twice.

use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

#[derive(Default)]
pub struct Underway(Mutex<HashSet<String>>);

/// Holds off others until what is on its way is recorded.
pub struct Claim<'a> {
    all: &'a Underway,
    whose: String,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.all.known().remove(&self.whose);
    }
}

impl Underway {
    fn known(&self) -> MutexGuard<'_, HashSet<String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// None when somebody else has it.
    pub fn claim(&self, whose: &str) -> Option<Claim<'_>> {
        let free = self.known().insert(whose.to_owned());
        free.then(|| Claim { all: self, whose: whose.into() })
    }
}
