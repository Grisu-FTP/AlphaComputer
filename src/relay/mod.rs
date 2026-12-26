//! The fallback for the connections a hole punch cannot make.
//!
//! **This is the only part of AlphaComputer that touches game traffic, and it
//! is deliberately blind.** A relayed datagram is forwarded byte for byte to
//! the other end of its allocation. This module does not parse it, does not
//! know it is Minecraft, and would forward the same bytes for any port. It is
//! plumbing, not a server: the simulation stays on the consoles.
//!
//! **It costs real bandwidth**, which is why every allocation carries a byte
//! budget and an idle timer, and why a punch is always tried first. On a
//! symmetric or carrier-grade NAT there is no alternative -- that is the case
//! this exists for.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rand::RngCore;

use crate::identity::platform_id::PlatformId;
use crate::net::network_of;
use crate::wire::msg::TOKEN_LEN;

/// An allocation with no traffic for this long is released. A live session
/// sends constantly, so silence means someone closed a lid.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// A hard ceiling on how long one allocation may live, so a forgotten session
/// cannot relay forever.
pub const MAX_LIFETIME: Duration = Duration::from_secs(6 * 60 * 60);

/// How much one allocation may carry before it is cut off. Alpha's protocol is
/// chunk-heavy at join and quiet afterwards; this is generous for an evening
/// and still bounds what one pair can cost.
pub const DEFAULT_BYTE_BUDGET: u64 = 2 * 1024 * 1024 * 1024;

/// How many relays one address may be an end of. **Any two logins can have one
/// for the asking**, by saying their punch failed, and there are few: it is the
/// players behind carrier-grade NAT who then cannot connect at all.
pub const MAX_PER_ADDRESS: usize = 4;

/// What one allocation may carry a second, both ways together. **Not less than a
/// console sends**: AlphaCore's link lets twelve datagrams go a frame, a megabyte
/// a second at 60, and what is dropped here is sent again.
pub const BYTES_PER_SECOND: u64 = 1 << 20;

/// How far ahead of that rate it may run for a moment.
const RATE_BURST: Duration = Duration::from_secs(2);

/// Payloads above this are not plausible console traffic and are dropped
/// without being forwarded.
pub const MAX_PAYLOAD: usize = 1400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Host,
    Guest,
}

impl Side {
    pub fn other(self) -> Self {
        match self {
            Side::Host => Side::Guest,
            Side::Guest => Side::Host,
        }
    }
}

/// Why a datagram was not forwarded. Counted rather than logged per packet --
/// on a busy relay the log would be the bottleneck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The token matched nothing. The overwhelmingly common case on a public
    /// port: scanners.
    UnknownToken,
    /// The other end has not been heard from yet, so there is nowhere to send.
    PeerUnknown,
    /// Over the byte budget.
    BudgetSpent,
    /// Faster than one allocation may be.
    TooFast,
    /// Too short to contain a token, or a payload larger than any console sends.
    Malformed,
    /// The allocation has expired.
    Expired,
    /// A good token, from an address its console has not logged in at.
    WrongAddress,
}

/// What the caller should do with a datagram that arrived on the relay port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send `len` bytes (the payload, already located by `offset`) to `to`.
    Forward { to: SocketAddr, offset: usize, len: usize },
    Drop(DropReason),
}

#[derive(Debug, Clone)]
pub struct Allocation {
    pub session_id: u64,
    pub host_token: [u8; TOKEN_LEN],
    pub guest_token: [u8; TOKEN_LEN],
    /// Who the guest side is. **One allocation per session**, so this is what
    /// tells a guest asking again from another one that would take its place.
    pub guest: PlatformId,
    /// Where each side proved it is, by logging in from there.
    pub host_ip: IpAddr,
    pub guest_ip: IpAddr,
    /// Learned from the datagrams each side sends, on its proven address only.
    /// **The port is not taken from the rendezvous**: a NAT gives a console
    /// another one for the relay than it did for the control port.
    pub host_addr: Option<SocketAddr>,
    pub guest_addr: Option<SocketAddr>,
    pub bytes: u64,
    pub budget: u64,
    /// When what it has carried is paid for, at the rate it is allowed.
    paid_until: Instant,
    pub created: Instant,
    pub last_activity: Instant,
}

impl Allocation {
    pub fn addr(&self, side: Side) -> Option<SocketAddr> {
        match side {
            Side::Host => self.host_addr,
            Side::Guest => self.guest_addr,
        }
    }

    fn ip(&self, side: Side) -> IpAddr {
        match side {
            Side::Host => self.host_ip,
            Side::Guest => self.guest_ip,
        }
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now.duration_since(self.last_activity) > IDLE_TIMEOUT
            || now.duration_since(self.created) > MAX_LIFETIME
            || self.bytes >= self.budget
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub forwarded: u64,
    pub bytes: u64,
    pub dropped_unknown: u64,
    pub dropped_other: u64,
}

pub struct Relay {
    allocations: HashMap<u64, Allocation>,
    /// Token to (session, side). The token *is* the authorisation -- 16 random
    /// bytes handed only to the two consoles that were introduced.
    tokens: HashMap<[u8; TOKEN_LEN], (u64, Side)>,
    capacity: usize,
    max_per_address: usize,
    bytes_per_second: u64,
    pub stats: Stats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    #[error("the relay is at capacity")]
    AtCapacity,
    #[error("one address has as many relays as it may")]
    TooManyFromOne,
}

impl Relay {
    pub fn new(capacity: usize) -> Self {
        Self {
            allocations: HashMap::new(),
            tokens: HashMap::new(),
            capacity,
            max_per_address: MAX_PER_ADDRESS,
            bytes_per_second: BYTES_PER_SECOND,
            stats: Stats::default(),
        }
    }

    pub fn set_limits(&mut self, max_per_address: usize, bytes_per_second: u64) {
        self.max_per_address = max_per_address;
        self.bytes_per_second = bytes_per_second.max(1);
    }

    /// Whether `ip` is an end of as many as it may be, `except` apart.
    fn has_its_share(&self, ip: IpAddr, except: u64) -> bool {
        let network = network_of(ip);
        let its_own = self
            .allocations
            .values()
            .filter(|a| a.session_id != except)
            .filter(|a| network_of(a.host_ip) == network || network_of(a.guest_ip) == network);
        its_own.count() >= self.max_per_address
    }

    pub fn len(&self) -> usize {
        self.allocations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.allocations.is_empty()
    }

    pub fn get(&self, session_id: u64) -> Option<&Allocation> {
        self.allocations.get(&session_id)
    }

    /// Reserves a pair of tokens for a session whose punch failed. Re-allocating
    /// for a session that already has one replaces it, invalidating the old
    /// tokens.
    pub fn allocate(
        &mut self,
        session_id: u64,
        host_ip: IpAddr,
        guest: PlatformId,
        guest_ip: IpAddr,
        now: Instant,
    ) -> Result<(&Allocation, [u8; TOKEN_LEN], [u8; TOKEN_LEN]), RelayError> {
        self.release(session_id);
        if self.allocations.len() >= self.capacity {
            return Err(RelayError::AtCapacity);
        }
        if [host_ip, guest_ip].into_iter().any(|ip| self.has_its_share(ip, session_id)) {
            return Err(RelayError::TooManyFromOne);
        }
        let mut rng = rand::thread_rng();
        let mut host_token = [0u8; TOKEN_LEN];
        let mut guest_token = [0u8; TOKEN_LEN];
        rng.fill_bytes(&mut host_token);
        rng.fill_bytes(&mut guest_token);

        self.tokens.insert(host_token, (session_id, Side::Host));
        self.tokens.insert(guest_token, (session_id, Side::Guest));
        self.allocations.insert(
            session_id,
            Allocation {
                session_id,
                host_token,
                guest_token,
                guest,
                host_ip,
                guest_ip,
                host_addr: None,
                guest_addr: None,
                bytes: 0,
                budget: DEFAULT_BYTE_BUDGET,
                paid_until: now,
                created: now,
                last_activity: now,
            },
        );
        Ok((
            self.allocations.get(&session_id).expect("just inserted"),
            host_token,
            guest_token,
        ))
    }

    pub fn release(&mut self, session_id: u64) -> Option<Allocation> {
        let alloc = self.allocations.remove(&session_id)?;
        self.tokens.remove(&alloc.host_token);
        self.tokens.remove(&alloc.guest_token);
        Some(alloc)
    }

    /// The hot path. `datagram` is `token || payload`.
    ///
    /// **The sender's port is learned**, and re-learned on every packet, so a
    /// NAT rebind mid-session does not kill the link. **Its address is not**:
    /// what this relay is given goes to wherever the other side last wrote
    /// from, and a source address is whatever its sender writes there, so one
    /// forged packet would aim two gigabytes at a stranger. It must be the one
    /// the console logged in at, which it answered a challenge from; a console
    /// that changes networks logs in again and is moved ([`Relay::move_side`]).
    pub fn handle(&mut self, from: SocketAddr, datagram: &[u8], now: Instant) -> Action {
        if datagram.len() <= TOKEN_LEN || datagram.len() - TOKEN_LEN > MAX_PAYLOAD {
            self.stats.dropped_other += 1;
            return Action::Drop(DropReason::Malformed);
        }
        let token: [u8; TOKEN_LEN] = datagram[..TOKEN_LEN].try_into().expect("checked above");
        let Some(&(session_id, side)) = self.tokens.get(&token) else {
            self.stats.dropped_unknown += 1;
            return Action::Drop(DropReason::UnknownToken);
        };
        let Some(alloc) = self.allocations.get_mut(&session_id) else {
            self.stats.dropped_unknown += 1;
            return Action::Drop(DropReason::UnknownToken);
        };
        if alloc.is_expired(now) {
            let reason = if alloc.bytes >= alloc.budget {
                DropReason::BudgetSpent
            } else {
                DropReason::Expired
            };
            self.stats.dropped_other += 1;
            return Action::Drop(reason);
        }

        if from.ip() != alloc.ip(side) {
            self.stats.dropped_other += 1;
            return Action::Drop(DropReason::WrongAddress);
        }

        match side {
            Side::Host => alloc.host_addr = Some(from),
            Side::Guest => alloc.guest_addr = Some(from),
        }
        alloc.last_activity = now;

        let Some(to) = alloc.addr(side.other()) else {
            // Normal at the start: one side always arrives first.
            self.stats.dropped_other += 1;
            return Action::Drop(DropReason::PeerUnknown);
        };

        let len = datagram.len() - TOKEN_LEN;
        let paid_until = alloc.paid_until.max(now);
        if paid_until.duration_since(now) > RATE_BURST {
            self.stats.dropped_other += 1;
            return Action::Drop(DropReason::TooFast);
        }
        alloc.paid_until =
            paid_until + Duration::from_nanos(len as u64 * 1_000_000_000 / self.bytes_per_second);
        alloc.bytes += len as u64;
        self.stats.forwarded += 1;
        self.stats.bytes += len as u64;
        Action::Forward { to, offset: TOKEN_LEN, len }
    }

    /// One side has logged in from somewhere else. What was learned there is
    /// forgotten with it, so nothing more is sent to the address it left.
    ///
    /// **An address it moves to counts it like any other**, and one with its
    /// share already ends it: two addresses could otherwise take every relay by
    /// getting them at one and moving them to the other.
    pub fn move_side(&mut self, session_id: u64, side: Side, ip: IpAddr) {
        let Some(alloc) = self.allocations.get(&session_id) else {
            return;
        };
        if alloc.ip(side) == ip {
            return;
        }
        if self.has_its_share(ip, session_id) {
            self.release(session_id);
            return;
        }
        let Some(alloc) = self.allocations.get_mut(&session_id) else {
            return;
        };
        match side {
            Side::Host => (alloc.host_ip, alloc.host_addr) = (ip, None),
            Side::Guest => (alloc.guest_ip, alloc.guest_addr) = (ip, None),
        }
    }

    /// Releases allocations that have gone idle, run out of budget or outlived
    /// the ceiling. Returns how many went.
    pub fn sweep(&mut self, now: Instant) -> usize {
        let dead: Vec<u64> = self
            .allocations
            .values()
            .filter(|a| a.is_expired(now))
            .map(|a| a.session_id)
            .collect();
        for id in &dead {
            self.release(*id);
        }
        dead.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// For the two consoles every test here uses.
    fn allocate(
        relay: &mut Relay,
        session_id: u64,
        now: Instant,
    ) -> Result<(&Allocation, [u8; TOKEN_LEN], [u8; TOKEN_LEN]), RelayError> {
        let guest = "wiiu:0123456789".parse().unwrap();
        let (host, at) = (addr("203.0.113.1:0").ip(), addr("198.51.100.2:0").ip());
        relay.allocate(session_id, host, guest, at, now)
    }

    fn packet(token: &[u8; TOKEN_LEN], payload: &[u8]) -> Vec<u8> {
        let mut out = token.to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn a_datagram_crosses_once_both_ends_are_known() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        let (_, host_token, guest_token) = allocate(&mut relay, 1, now).unwrap();
        let (host, guest) = (addr("203.0.113.1:5000"), addr("198.51.100.2:6000"));

        // The host arrives first; there is nowhere to send yet.
        assert_eq!(
            relay.handle(host, &packet(&host_token, b"hello"), now),
            Action::Drop(DropReason::PeerUnknown)
        );
        // The guest arrives and its packet reaches the host.
        assert_eq!(
            relay.handle(guest, &packet(&guest_token, b"hi"), now),
            Action::Forward { to: host, offset: TOKEN_LEN, len: 2 }
        );
        // And now the reverse works too.
        assert_eq!(
            relay.handle(host, &packet(&host_token, b"hello"), now),
            Action::Forward { to: guest, offset: TOKEN_LEN, len: 5 }
        );
        assert_eq!(relay.stats.forwarded, 2);
        assert_eq!(relay.stats.bytes, 7);
    }

    /// The token is the only credential, so it must actually gate.
    #[test]
    fn an_unknown_token_forwards_nothing() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        allocate(&mut relay, 1, now).unwrap();
        assert_eq!(
            relay.handle(addr("203.0.113.9:1234"), &packet(&[0xAB; TOKEN_LEN], b"x"), now),
            Action::Drop(DropReason::UnknownToken)
        );
        assert_eq!(relay.stats.dropped_unknown, 1);
        assert_eq!(relay.stats.forwarded, 0);
    }

    /// A NAT rebind mid-session must not end the call.
    #[test]
    fn a_peer_that_changes_address_keeps_working() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        let (_, host_token, guest_token) = allocate(&mut relay, 1, now).unwrap();
        let host = addr("203.0.113.1:5000");
        relay.handle(host, &packet(&host_token, b"a"), now);
        relay.handle(addr("198.51.100.2:6000"), &packet(&guest_token, b"b"), now);

        let moved = addr("198.51.100.2:7777");
        assert_eq!(
            relay.handle(moved, &packet(&guest_token, b"c"), now),
            Action::Forward { to: host, offset: TOKEN_LEN, len: 1 }
        );
        assert_eq!(
            relay.handle(host, &packet(&host_token, b"d"), now),
            Action::Forward { to: moved, offset: TOKEN_LEN, len: 1 },
            "the host's traffic must follow the guest to its new address"
        );
    }

    #[test]
    fn malformed_datagrams_are_dropped() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        let (_, host_token, _) = allocate(&mut relay, 1, now).unwrap();
        // Token but no payload.
        assert_eq!(
            relay.handle(addr("203.0.113.1:5000"), &host_token, now),
            Action::Drop(DropReason::Malformed)
        );
        // Shorter than a token.
        assert_eq!(
            relay.handle(addr("203.0.113.1:5000"), b"abc", now),
            Action::Drop(DropReason::Malformed)
        );
        // Implausibly large.
        let huge = packet(&host_token, &vec![0u8; MAX_PAYLOAD + 1]);
        assert_eq!(
            relay.handle(addr("203.0.113.1:5000"), &huge, now),
            Action::Drop(DropReason::Malformed)
        );
    }

    #[test]
    fn the_byte_budget_cuts_a_session_off() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        let (_, host_token, guest_token) = allocate(&mut relay, 1, now).unwrap();
        relay.allocations.get_mut(&1).unwrap().budget = 4;

        relay.handle(addr("203.0.113.1:5000"), &packet(&host_token, b"ab"), now);
        let guest = addr("198.51.100.2:6000");
        assert!(matches!(
            relay.handle(guest, &packet(&guest_token, b"abcd"), now),
            Action::Forward { .. }
        ));
        assert_eq!(
            relay.handle(guest, &packet(&guest_token, b"e"), now),
            Action::Drop(DropReason::BudgetSpent)
        );
        assert_eq!(relay.sweep(now), 1, "a spent allocation is swept");
    }

    #[test]
    fn idle_and_overlong_allocations_are_swept() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        allocate(&mut relay, 1, now).unwrap();
        assert_eq!(relay.sweep(now + Duration::from_secs(5)), 0);
        assert_eq!(relay.sweep(now + IDLE_TIMEOUT + Duration::from_secs(1)), 1);
        assert!(relay.is_empty());

        allocate(&mut relay, 2, now).unwrap();
        // Busy, but too old.
        relay.allocations.get_mut(&2).unwrap().last_activity = now + MAX_LIFETIME;
        assert_eq!(relay.sweep(now + MAX_LIFETIME + Duration::from_secs(1)), 1);
    }

    #[test]
    fn releasing_invalidates_both_tokens() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        let (_, host_token, guest_token) = allocate(&mut relay, 1, now).unwrap();
        relay.release(1);
        for t in [host_token, guest_token] {
            assert_eq!(
                relay.handle(addr("203.0.113.1:5000"), &packet(&t, b"x"), now),
                Action::Drop(DropReason::UnknownToken)
            );
        }
        assert!(relay.tokens.is_empty());
    }

    #[test]
    fn reallocating_replaces_the_old_tokens() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        let (_, old_host, _) = allocate(&mut relay, 1, now).unwrap();
        let (_, new_host, _) = allocate(&mut relay, 1, now).unwrap();
        assert_ne!(old_host, new_host);
        assert_eq!(relay.len(), 1);
        assert_eq!(
            relay.handle(addr("203.0.113.1:5000"), &packet(&old_host, b"x"), now),
            Action::Drop(DropReason::UnknownToken)
        );
    }

    #[test]
    fn capacity_is_enforced() {
        let now = Instant::now();
        let mut relay = Relay::new(2);
        allocate(&mut relay, 1, now).unwrap();
        allocate(&mut relay, 2, now).unwrap();
        assert_eq!(allocate(&mut relay, 3, now).map(|_| ()), Err(RelayError::AtCapacity));
    }

    /// Any two logins can have a relay by saying their punch failed.
    #[test]
    fn one_address_cannot_hold_every_relay() {
        let now = Instant::now();
        let mut relay = Relay::new(64);
        let ip = |s: &str| addr(&format!("{s}:0")).ip();
        let (a, b, c) = (ip("198.51.100.1"), ip("198.51.100.2"), ip("198.51.100.3"));
        let get = |relay: &mut Relay, id: u64, host, guest| {
            let who = "wiiu:0123456789".parse().unwrap();
            relay.allocate(id, host, who, guest, now).map(|_| ())
        };
        for id in 0..MAX_PER_ADDRESS as u64 {
            get(&mut relay, id, a, a).unwrap();
        }
        assert_eq!(get(&mut relay, 10, a, b), Err(RelayError::TooManyFromOne));
        assert_eq!(get(&mut relay, 10, b, a), Err(RelayError::TooManyFromOne));
        // Asking again for one it has is not one more.
        get(&mut relay, 0, a, a).unwrap();
        get(&mut relay, 10, b, c).unwrap();

        // Nor by getting them somewhere else and moving them there.
        for id in 11..14 {
            get(&mut relay, id, b, c).unwrap();
        }
        relay.move_side(11, Side::Host, a);
        assert!(relay.get(11).is_none());
        assert_eq!(relay.tokens.len(), relay.len() * 2);
    }

    #[test]
    fn one_relay_cannot_take_the_whole_line() {
        let now = Instant::now();
        let mut relay = Relay::new(8);
        let (_, host_token, guest_token) = allocate(&mut relay, 1, now).unwrap();
        let (host, guest) = (addr("203.0.113.1:5000"), addr("198.51.100.2:6000"));
        relay.handle(guest, &packet(&guest_token, b"x"), now);
        let full = packet(&host_token, &[0; MAX_PAYLOAD]);
        let mut send = |at: Instant| matches!(relay.handle(host, &full, at), Action::Forward { .. });

        // A console's own pace, twelve datagrams a frame at 60, for a minute.
        let frame = Duration::from_micros(16_667);
        let sent = (0..3600).flat_map(|n| [n; 12]).filter(|n| send(now + frame * *n)).count();
        assert!(sent * 100 >= 3600 * 12 * 99, "only {sent} of {} crossed", 3600 * 12);

        // And as fast as they come, for ten seconds.
        let later = now + Duration::from_secs(120);
        let sent = (0..100_000u32).filter(|n| send(later + Duration::from_micros(100) * *n)).count();
        let most = BYTES_PER_SECOND as usize * 13;
        assert!(sent * MAX_PAYLOAD < most, "{} bytes in ten seconds", sent * MAX_PAYLOAD);
    }
}
