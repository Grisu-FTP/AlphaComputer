//! Coordinated hole punching, and the decision to give up on it.
//!
//! **Why coordination is the whole trick.** A console can discover its own
//! public address from this server for free -- the server simply reports the
//! source address it saw. What it cannot do alone is get the *other* side's
//! NAT to accept its packets. Most NATs will forward an inbound datagram from
//! an address the host has recently sent to, so if both ends fire at each other
//! at roughly the same moment, each one's outbound packet opens the pinhole the
//! other's inbound packet needs. Fired one-sidedly it fails on everything but
//! a full-cone NAT; fired together it works on most of the rest.
//!
//! **What still fails.** Symmetric NAT allocates a fresh external port per
//! destination, so the address this server observed is not the address the peer
//! will see. Carrier-grade NAT usually behaves this way. That case is why
//! [`crate::relay`] exists, and it is the reason this server cannot be a pure
//! introducer.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::wire::msg::{Candidate, CandidateKind};

/// How long both consoles keep firing before reporting failure. Long enough for
/// a dozen attempts at the 250 ms cadence a 3DS can sustain, short enough that a
/// player does not sit on a "Connecting" screen wondering.
pub const PUNCH_WINDOW: Duration = Duration::from_millis(3000);

/// After the window closes we allow this much slack for the two result reports
/// to arrive before deciding without them.
pub const REPORT_GRACE: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Host,
    Guest,
}

/// Where an introduction has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchState {
    /// Both sides have been told to fire; nobody has reported yet.
    Punching,
    /// At least one side reported a direct link. Done, and this server is out
    /// of the path.
    Direct,
    /// The window closed without success. The caller allocates a relay.
    Failed,
}

/// One introduction between two peers.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub session_id: u64,
    pub started: Instant,
    pub host_reported: Option<bool>,
    pub guest_reported: Option<bool>,
}

impl Attempt {
    pub fn new(session_id: u64, now: Instant) -> Self {
        Self {
            session_id,
            started: now,
            host_reported: None,
            guest_reported: None,
        }
    }

    pub fn report(&mut self, side: Side, connected: bool) {
        let slot = match side {
            Side::Host => &mut self.host_reported,
            Side::Guest => &mut self.guest_reported,
        };
        // **Success is sticky.** A later failure report from the other side
        // must not tear down a link that one side already has working -- the
        // two reports race, and one of them is often simply late.
        if *slot == Some(true) {
            return;
        }
        *slot = Some(connected);
    }

    /// **Either side reporting success is enough.** A punch is symmetric: if
    /// one console has the other's packets, the path exists in both directions
    /// for the mapping's lifetime.
    pub fn state(&self, now: Instant) -> PunchState {
        if self.host_reported == Some(true) || self.guest_reported == Some(true) {
            return PunchState::Direct;
        }
        // Both said no: no reason to wait out the window.
        if self.host_reported == Some(false) && self.guest_reported == Some(false) {
            return PunchState::Failed;
        }
        if now.duration_since(self.started) > PUNCH_WINDOW + REPORT_GRACE {
            return PunchState::Failed;
        }
        PunchState::Punching
    }

    pub fn is_settled(&self, now: Instant) -> bool {
        self.state(now) != PunchState::Punching
    }
}

/// The addresses to hand a peer, best first.
///
/// **The local address comes first on purpose.** Two consoles on the same
/// wireless network should talk across the room rather than out to the internet
/// and back -- many home routers will not hairpin that traffic at all, so the
/// reflexive address can simply fail where the local one always works.
/// Duplicates are dropped, and a local candidate identical to the reflexive one
/// is not sent twice.
pub fn candidates_for(
    peer_reflexive: SocketAddr,
    peer_local: Option<SocketAddr>,
) -> Vec<Candidate> {
    let mut out = Vec::with_capacity(2);
    if let Some(local) = peer_local {
        if local != peer_reflexive && is_plausible_local(local) {
            out.push(Candidate { addr: local, kind: CandidateKind::Local });
        }
    }
    out.push(Candidate { addr: peer_reflexive, kind: CandidateKind::Reflexive });
    out
}

/// A console reports its own local address, so it is attacker-controlled. This
/// refuses the values that would make the field useful for pointing other
/// people's consoles at something that is not a game.
///
/// **A private address is the only thing we want here** -- it is only ever
/// tried by a peer on the same network, where it is harmless. A public one
/// would have every console introduced to this one fire at whoever it names,
/// and a console that really has a public address was seen on it.
fn is_plausible_local(addr: SocketAddr) -> bool {
    use std::net::IpAddr;
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(ip) => {
            // `100.64/10` is what a carrier's NAT hands out, and two consoles
            // behind the same one may reach each other on it.
            let shared = ip.octets()[0] == 100 && ip.octets()[1] & 0xC0 == 64;
            ip.is_private() || ip.is_link_local() || shared
        }
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn one_side_reporting_success_is_enough() {
        let now = Instant::now();
        let mut a = Attempt::new(1, now);
        assert_eq!(a.state(now), PunchState::Punching);
        a.report(Side::Guest, true);
        assert_eq!(a.state(now), PunchState::Direct);
    }

    /// The race that would otherwise tear down a working link.
    #[test]
    fn a_late_failure_does_not_undo_a_success() {
        let now = Instant::now();
        let mut a = Attempt::new(1, now);
        a.report(Side::Host, true);
        a.report(Side::Host, false);
        a.report(Side::Guest, false);
        assert_eq!(a.state(now), PunchState::Direct);
    }

    #[test]
    fn both_sides_failing_settles_immediately() {
        let now = Instant::now();
        let mut a = Attempt::new(1, now);
        a.report(Side::Host, false);
        assert_eq!(a.state(now), PunchState::Punching, "one report is not a verdict");
        a.report(Side::Guest, false);
        assert_eq!(a.state(now), PunchState::Failed);
    }

    /// A console that drops off mid-punch must not hold a slot forever.
    #[test]
    fn silence_settles_once_the_window_and_grace_have_passed() {
        let now = Instant::now();
        let a = Attempt::new(1, now);
        assert_eq!(a.state(now + PUNCH_WINDOW), PunchState::Punching);
        assert_eq!(
            a.state(now + PUNCH_WINDOW + REPORT_GRACE + Duration::from_millis(1)),
            PunchState::Failed
        );
        assert!(a.is_settled(now + Duration::from_secs(30)));
    }

    #[test]
    fn a_local_candidate_is_offered_first() {
        let got = candidates_for(addr("203.0.113.5:40000"), Some(addr("192.168.1.9:7717")));
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].kind, CandidateKind::Local);
        assert_eq!(got[1].kind, CandidateKind::Reflexive);
    }

    #[test]
    fn a_missing_or_redundant_local_candidate_is_omitted() {
        let reflexive = addr("203.0.113.5:40000");
        assert_eq!(candidates_for(reflexive, None).len(), 1);
        // A console not behind NAT reports the same address twice.
        assert_eq!(candidates_for(reflexive, Some(reflexive)).len(), 1);
    }

    /// The local address is attacker-controlled; it must not be usable to aim
    /// other consoles at arbitrary things.
    #[test]
    fn implausible_local_addresses_are_dropped() {
        let reflexive = addr("203.0.113.5:40000");
        for bad in [
            "127.0.0.1:7717",
            "0.0.0.0:7717",
            "224.0.0.1:7717",
            "255.255.255.255:7717",
            "192.168.1.9:0",
            "[::1]:7717",
            "[::]:7717",
            // Somebody else's, which every console introduced would fire at.
            "8.8.8.8:53",
            "[2606:4700::1]:53",
        ] {
            let got = candidates_for(reflexive, Some(addr(bad)));
            assert_eq!(got.len(), 1, "{bad} should have been refused");
            assert_eq!(got[0].kind, CandidateKind::Reflexive);
        }
    }
}
