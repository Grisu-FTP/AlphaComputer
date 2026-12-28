//! How often somebody may do something: a few at once, then one every so often.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

/// Join codes that led nowhere from one address, and transfer codes, each
/// counted by itself. A code is all that keeps a stranger out of a locked world
/// or a shared one, and six characters can be guessed at the speed of a network.
/// Room for a household that mistypes and resends.
pub const WRONG_CODES_PER_ADDRESS: (u32, Duration) = (30, Duration::from_secs(5));
pub const TOO_MANY_WRONG_CODES: &str = "too many wrong codes from your network; wait a minute";

/// One allowance per key, all of the same size.
///
/// What is kept for a key is only the moment its allowance is whole again, and
/// nothing is kept for one that is: [`Allowances::sweep`] forgets it.
pub struct Allowances<K> {
    whole_at: HashMap<K, Instant>,
    /// How many may be spent at once.
    burst: u32,
    /// How long one takes to come back.
    every: Duration,
}

impl<K: Eq + Hash> Allowances<K> {
    pub fn new(burst: u32, every: Duration) -> Self {
        Self { whole_at: HashMap::new(), burst, every }
    }

    pub fn has(&self, key: &K, now: Instant) -> bool {
        self.whole_at
            .get(key)
            .is_none_or(|at| at.saturating_duration_since(now) <= self.every * (self.burst - 1))
    }

    /// Takes one. False when there is none, and then nothing is taken: somebody
    /// who keeps asking does not wait any longer for it.
    pub fn spend(&mut self, key: K, now: Instant) -> bool {
        if !self.has(&key, now) {
            return false;
        }
        let at = self.whole_at.entry(key).or_insert(now);
        *at = (*at).max(now) + self.every;
        true
    }

    /// Gives one back that turned out not to count.
    pub fn refund(&mut self, key: &K) {
        if let Some(at) = self.whole_at.get_mut(key) {
            *at = at.checked_sub(self.every).unwrap_or(*at);
        }
    }

    pub fn sweep(&mut self, now: Instant) {
        self.whole_at.retain(|_, at| *at > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_is_allowed_and_then_a_trickle() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut a = Allowances::new(3, s(10));
        for _ in 0..3 {
            assert!(a.spend("x", t0));
        }
        for _ in 0..100 {
            assert!(!a.spend("x", t0 + s(9)));
        }
        assert!(a.spend("y", t0), "everybody has their own");
        assert!(a.spend("x", t0 + s(10)), "asking did not push it back");
        assert!(!a.spend("x", t0 + s(10)));
        a.refund(&"x");
        assert!(a.spend("x", t0 + s(10)));
        a.sweep(t0 + s(1000));
        assert!(a.whole_at.is_empty());
        for _ in 0..3 {
            assert!(a.spend("x", t0 + s(1000)));
        }
        assert!(!a.spend("x", t0 + s(1000)), "it never holds more than the burst");
    }
}
