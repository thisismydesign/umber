//! How fast a caller may go: so many messages a second, with ten seconds' worth to spend at once.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use tokio::time::Instant;

use crate::auth::network;

/// A client that comes back joins all its channels at once.
const BURST_SECONDS: f64 = 10.0;
/// Past this many addresses, those that have been quiet are forgotten.
const CROWD: usize = 10_000;

pub struct Allowance {
    left: f64,
    since: Instant,
}

impl Allowance {
    pub fn full(rate: u32, now: Instant) -> Self {
        Self { left: f64::from(rate) * BURST_SECONDS, since: now }
    }

    /// Spends `count` messages of the allowance if it holds them; a `rate` of 0 is no limit.
    pub fn take(&mut self, rate: u32, count: usize, now: Instant) -> bool {
        let earned = now.duration_since(self.since).as_secs_f64() * f64::from(rate);
        self.left = (self.left + earned).min(f64::from(rate) * BURST_SECONDS);
        self.since = now;
        let enough = self.left >= count as f64;
        if enough {
            self.left -= count as f64;
        }
        enough || rate == 0
    }
}

/// An allowance for each address.
#[derive(Default)]
pub struct Allowances(Mutex<HashMap<IpAddr, Allowance>>);

impl Allowances {
    pub fn take(&self, address: IpAddr, rate: u32, count: usize, now: Instant) -> bool {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= CROWD {
            all.retain(|_, one| now.duration_since(one.since).as_secs_f64() < BURST_SECONDS);
        }
        let one = all.entry(network(address)).or_insert_with(|| Allowance::full(rate, now));
        one.take(rate, count, now)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn spends_a_burst_and_earns_it_back() {
        let start = Instant::now();
        let mut allowance = Allowance::full(2, start);
        assert!(allowance.take(2, 20, start));
        assert!(!allowance.take(2, 1, start));
        assert!(allowance.take(2, 2, start + Duration::from_secs(1)));
        let later = start + Duration::from_secs(1000);
        assert!(!allowance.take(2, 21, later));
        assert!(allowance.take(2, 20, later));
        assert!(Allowance::full(0, start).take(0, 1_000_000, start));
    }

    #[test]
    fn forgets_quiet_addresses() {
        let start = Instant::now();
        let all = Allowances::default();
        for n in 0..CROWD as u32 {
            assert!(all.take(IpAddr::V4(n.into()), 1, 10, start));
        }
        assert!(!all.take(IpAddr::V4(1.into()), 1, 10, start + Duration::from_secs(9)));
        assert!(all.take(IpAddr::V4(9.into()), 1, 10, start + Duration::from_secs(10)));
        assert!(all.0.lock().unwrap().len() < 3);
    }
}
