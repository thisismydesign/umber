//! Slows down guessing: so many attempts per address, or whoever else, in a window.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Past this many addresses, those whose window is over are forgotten.
pub const CROWD: usize = 10_000;

pub struct Limiter<K = IpAddr> {
    /// 0 is no limit.
    max: u32,
    window: Duration,
    attempts: Mutex<HashMap<K, (Instant, u32)>>,
}

impl<K: Eq + Hash> Limiter<K> {
    pub fn new(max: u32, window: Duration) -> Self {
        Self { max, window, attempts: Mutex::default() }
    }

    /// Counts an attempt at `now`; false when it is one too many.
    pub fn allows(&self, who: K, now: Instant) -> bool {
        self.count(who, now, self.max)
    }

    fn count(&self, who: K, now: Instant, max: u32) -> bool {
        if self.max == 0 {
            return true;
        }
        let mut attempts = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        if attempts.len() >= CROWD {
            attempts.retain(|_, (since, _)| now.duration_since(*since) < self.window);
        }
        let (since, count) = attempts.entry(who).or_insert((now, 0));
        if now.duration_since(*since) >= self.window {
            (*since, *count) = (now, 0);
        }
        *count = count.saturating_add(1);
        *count <= max
    }

    /// Takes back an attempt that does not count after all.
    pub fn refund(&self, who: &K) {
        let mut attempts = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, count)) = attempts.get_mut(who) {
            *count = count.saturating_sub(1);
        }
    }
}

impl Limiter {
    /// Counts an attempt from an address, and against its site: an IPv6 /48, which is easy to come by, holds 65,536
    /// networks. Together they get ten times as much as one.
    pub fn allows_from(&self, address: IpAddr, now: Instant) -> bool {
        self.allows(network(address), now)
            && site(address).is_none_or(|site| self.count(site, now, self.max.saturating_mul(10)))
    }

    /// Whether one more would be allowed, which is not counted.
    pub fn has_room_for(&self, address: IpAddr, now: Instant) -> bool {
        let attempts = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        let below = |who: IpAddr, max: u32| {
            attempts.get(&who).is_none_or(|(since, count)| {
                *count < max || now.duration_since(*since) >= self.window
            })
        };
        self.max == 0
            || below(network(address), self.max)
                && site(address).is_none_or(|site| below(site, self.max.saturating_mul(10)))
    }
}

fn site(address: IpAddr) -> Option<IpAddr> {
    match address.to_canonical() {
        // The last bit tells it from the first of its networks.
        IpAddr::V6(v6) => Some(IpAddr::V6((u128::from(v6) >> 80 << 80 | 1).into())),
        IpAddr::V4(_) => None,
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
            let address = network(address.parse().unwrap());
            limiter.allows(address, start + Duration::from_secs(after))
        };
        assert!(ask("10.0.0.1", 0) && ask("10.0.0.1", 1) && !ask("10.0.0.1", 2));
        assert!(ask("10.0.0.2", 2));
        assert!(ask("10.0.0.1", 300));
        assert!(ask("2001:db8::1", 0) && ask("2001:db8::2", 0) && !ask("2001:db8::3", 0));
        assert!(!ask("::ffff:10.0.0.2", 3) || !ask("10.0.0.2", 3));
        let none = Limiter::new(0, WINDOW);
        assert!((0..1000).all(|_| none.allows((), start)));
        let one = Limiter::new(1, WINDOW);
        one.refund(&());
        assert!(one.allows((), start) && !one.allows((), start));
        one.refund(&());
        one.refund(&());
        assert!(one.allows((), start) && !one.allows((), start));
    }

    #[test]
    fn counts_the_networks_of_one_site_together() {
        let limiter = Limiter::new(2, WINDOW);
        let now = Instant::now();
        let ask = |address: String| limiter.allows_from(address.parse().unwrap(), now);
        assert!((0..20).all(|network| ask(format!("2001:db8:1:{network}::1"))));
        assert!(!ask("2001:db8:1:20::1".into()) && ask("2001:db8:2::1".into()));
        assert!((0..100).all(|host| ask(format!("10.0.0.{host}"))));
        assert!(ask("10.0.0.1".into()));
        let room = |address: &str, now| limiter.has_room_for(address.parse().unwrap(), now);
        assert!(!room("2001:db8:1:99::1", now) && room("2001:db8:2:99::1", now));
        assert!(room("2001:db8:1:99::1", now + WINDOW) && !room("10.0.0.1", now));
        assert!(Limiter::new(0, WINDOW).has_room_for("10.0.0.1".parse().unwrap(), now));
    }

    #[test]
    fn forgets_addresses_that_stopped_asking() {
        let limiter = Limiter::new(1, WINDOW);
        let start = Instant::now();
        for n in 0..CROWD as u32 {
            limiter.allows(n, start);
        }
        limiter.allows(0, start + WINDOW);
        assert_eq!(limiter.attempts.lock().unwrap().len(), 1);
    }
}
