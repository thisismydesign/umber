//! Slows down guessing: so many attempts per address in a window.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Past this many addresses, those whose window is over are forgotten.
const CROWD: usize = 10_000;

pub struct Limiter {
    /// 0 is no limit.
    max: u32,
    window: Duration,
    attempts: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Limiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self { max, window, attempts: Mutex::default() }
    }

    /// Counts an attempt at `now`; false when it is one too many.
    pub fn allows(&self, address: IpAddr, now: Instant) -> bool {
        if self.max == 0 {
            return true;
        }
        let mut attempts = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        if attempts.len() >= CROWD {
            attempts.retain(|_, (since, _)| now.duration_since(*since) < self.window);
        }
        let (since, count) = attempts.entry(network(address)).or_insert((now, 0));
        if now.duration_since(*since) >= self.window {
            (*since, *count) = (now, 0);
        }
        *count = count.saturating_add(1);
        *count <= self.max
    }
}

/// One subscriber holds a whole IPv6 /64, so it counts as one address.
pub fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) >> 64 << 64).into()),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(300);

    #[test]
    fn counts_each_address_within_its_window() {
        let limiter = Limiter::new(2, WINDOW);
        let start = Instant::now();
        let ask = |address: &str, after: u64| {
            limiter.allows(address.parse().unwrap(), start + Duration::from_secs(after))
        };
        assert!(ask("10.0.0.1", 0) && ask("10.0.0.1", 1) && !ask("10.0.0.1", 2));
        assert!(ask("10.0.0.2", 2));
        assert!(ask("10.0.0.1", 300));
        assert!(ask("2001:db8::1", 0) && ask("2001:db8::2", 0) && !ask("2001:db8::3", 0));
        assert!(!ask("::ffff:10.0.0.2", 3) || !ask("10.0.0.2", 3));
        let none = Limiter::new(0, WINDOW);
        assert!((0..1000).all(|_| none.allows("10.0.0.1".parse().unwrap(), start)));
    }

    #[test]
    fn forgets_addresses_that_stopped_asking() {
        let limiter = Limiter::new(1, WINDOW);
        let start = Instant::now();
        for n in 0..CROWD as u32 {
            limiter.allows(IpAddr::V4(n.into()), start);
        }
        limiter.allows("10.0.0.1".parse().unwrap(), start + WINDOW);
        assert_eq!(limiter.attempts.lock().unwrap().len(), 1);
    }
}
