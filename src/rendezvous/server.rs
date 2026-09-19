//! The control plane: one UDP socket, every console on it.
//!
//! **Connectionless by design.** A console is a token and a last-seen time, not
//! a socket. That is what lets a 3DS close its lid, come back on a different
//! NAT mapping, and keep its session -- the keepalive re-learns the address.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use rand::RngCore;

use crate::db::{Db, StatColumn};
use crate::directory::{Directory, DirectoryError};
use crate::identity::account::{resolve_display_name, Identity};
use crate::identity::auth::{AuthError, Challenge, Outcome, PublicKey};
use crate::identity::platform_id::PlatformId;
use crate::relay::Relay;
use crate::rendezvous::punch::{candidates_for, Attempt, PunchState, Side, PUNCH_WINDOW};
use crate::web::linkcode;
use crate::wire::msg::{ClientMsg, ServerMsg, TOKEN_LEN};
use crate::wire::{WireError, MAGIC};

/// A console that has not been heard from in this long is forgotten.
pub const PEER_TIMEOUT: Duration = Duration::from_secs(60);

/// Unanswered challenges are dropped after this.
pub const CHALLENGE_SWEEP: Duration = Duration::from_secs(60);

/// An authenticated console.
#[derive(Debug, Clone)]
pub struct Peer {
    pub identity: PlatformId,
    pub display_name: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
    /// The session this console is a guest in, for cleanup when it goes quiet.
    pub joined: Option<u64>,
}

/// One datagram to send. The loop does the sending; the handler stays testable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub to: SocketAddr,
    pub msg: ServerMsg,
}

pub struct Rendezvous {
    db: Arc<Db>,
    pub directory: Directory,
    pub relay: Relay,
    relay_public: Option<SocketAddr>,
    relay_enabled: bool,
    /// What `AuthOk` tells a console about world sharing. 0 until
    /// `set_transfer_port` says otherwise, which is "this server does not".
    transfer_port: u16,
    peers: HashMap<[u8; TOKEN_LEN], Peer>,
    /// Keyed by the address the Hello came from -- there is no token yet.
    challenges: HashMap<SocketAddr, (Challenge, PublicKey, Instant)>,
    attempts: HashMap<u64, Attempt>,
}

impl Rendezvous {
    pub fn new(
        db: Arc<Db>,
        max_sessions: usize,
        max_relays: usize,
        relay_enabled: bool,
        relay_public: Option<SocketAddr>,
    ) -> Self {
        Self {
            db,
            directory: Directory::new(max_sessions),
            relay: Relay::new(max_relays),
            relay_public,
            relay_enabled,
            transfer_port: 0,
            peers: HashMap::new(),
            challenges: HashMap::new(),
            attempts: HashMap::new(),
        }
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// The port `AuthOk` advertises for world sharing; 0 for none. A setter
    /// rather than a constructor argument because only a server that bound the
    /// transfer port has one to give.
    pub fn set_transfer_port(&mut self, port: u16) {
        self.transfer_port = port;
    }

    /// Who a login token belongs to, for the transfer port, which takes the
    /// same token rather than a login of its own.
    pub fn identity_for(&self, token: &[u8; TOKEN_LEN]) -> Option<PlatformId> {
        self.peers.get(token).map(|p| p.identity.clone())
    }

    fn peer(&self, token: &[u8; TOKEN_LEN]) -> Option<&Peer> {
        self.peers.get(token)
    }

    /// Decodes and dispatches one datagram, returning what to send back.
    ///
    /// **A malformed or unauthorised datagram produces at most one reply**, and
    /// never an amplified one: every response here is smaller than a plausible
    /// request or is refused outright.
    pub fn handle(&mut self, from: SocketAddr, datagram: &[u8], now: Instant) -> Vec<Outgoing> {
        // **Nothing without our magic gets a reply, ever.** A public UDP port
        // is a reflector otherwise: four bytes of junk would buy an attacker an
        // error message aimed at a spoofed source. The length check is part of
        // the same rule -- a datagram too short to hold the magic cannot have
        // carried it, and `decode` would report that as `Truncated` rather than
        // `BadMagic`.
        if datagram.len() < MAGIC.len() + 1 || datagram[..MAGIC.len()] != MAGIC {
            return Vec::new();
        }
        let msg = match ClientMsg::decode(datagram) {
            Ok(msg) => msg,
            Err(WireError::BadMagic) => return Vec::new(),
            Err(e) => {
                return vec![Outgoing {
                    to: from,
                    msg: ServerMsg::Error { reason: e.to_string() },
                }]
            }
        };
        match msg {
            ClientMsg::Hello { identity, public_key, .. } => {
                self.on_hello(from, &identity, &public_key, now)
            }
            ClientMsg::Auth { signature, platform_name } => {
                self.on_auth(from, &signature, platform_name.as_deref(), now)
            }
            ClientMsg::Keepalive { token } => self.on_keepalive(from, &token, now),
            ClientMsg::HostSession {
                token, world_name, game, max_players, locked, local_addr,
            } => self.on_host(from, &token, world_name, game, max_players, locked, local_addr, now),
            ClientMsg::CloseSession { token } => self.on_close(from, &token, now),
            ClientMsg::ListSessions { token, game } => {
                self.on_list(from, &token, game.as_deref(), now)
            }
            ClientMsg::JoinRequest { token, join_code, session_id, local_addr } => {
                self.on_join(from, &token, join_code.as_deref(), session_id, local_addr, now)
            }
            ClientMsg::PunchResult { token, session_id, connected } => {
                self.on_punch_result(from, &token, session_id, connected, now)
            }
            ClientMsg::RequestLinkCode { token } => self.on_link_code(from, &token, now),
            ClientMsg::Unlink { token } => self.on_unlink(from, &token, now),
        }
    }

    fn error(to: SocketAddr, reason: impl Into<String>) -> Vec<Outgoing> {
        vec![Outgoing { to, msg: ServerMsg::Error { reason: reason.into() } }]
    }

    fn on_hello(
        &mut self,
        from: SocketAddr,
        identity: &str,
        public_key: &[u8; 32],
        now: Instant,
    ) -> Vec<Outgoing> {
        let Ok(identity) = identity.parse::<PlatformId>() else {
            return vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail { reason: "that is not a valid identity".into() },
            }];
        };
        let Ok(key) = PublicKey::from_bytes(public_key) else {
            return vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail { reason: "that is not a valid public key".into() },
            }];
        };
        let challenge = Challenge::issue(identity, SystemTime::now());
        let nonce = challenge.nonce;
        self.challenges.insert(from, (challenge, key, now));
        vec![Outgoing {
            to: from,
            msg: ServerMsg::Challenge { nonce, reflexive: from },
        }]
    }

    fn on_auth(
        &mut self,
        from: SocketAddr,
        signature: &[u8; 64],
        platform_name: Option<&str>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let Some((challenge, key, _)) = self.challenges.remove(&from) else {
            return vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail { reason: "say hello first".into() },
            }];
        };
        let bound = match self.db.bound_key(&challenge.identity) {
            Ok(bound) => bound,
            Err(e) => {
                tracing::error!(error = %e, "reading the bound key");
                return Self::error(from, "the server could not read its database");
            }
        };
        let outcome = match challenge.verify(&key, signature, bound.as_ref(), SystemTime::now()) {
            Ok(outcome) => outcome,
            Err(e) => {
                // A key mismatch is the interesting one: either a squatted
                // identity or a console that lost its key.
                if matches!(e, AuthError::KeyMismatch { .. }) {
                    tracing::warn!(identity = %challenge.identity, "refused: key mismatch");
                }
                return vec![Outgoing {
                    to: from,
                    msg: ServerMsg::AuthFail { reason: e.to_string() },
                }];
            }
        };
        let first_claim = outcome == Outcome::Claimed;
        let login = match self
            .db
            .record_login(&challenge.identity, &key, platform_name, first_claim)
        {
            Ok(login) => login,
            Err(e) => {
                tracing::error!(error = %e, "recording a login");
                return Self::error(from, "the server could not record the login");
            }
        };
        // Re-check after the write: if a racing console won the claim, our key
        // is not the bound one and this login must not stand.
        if first_claim && self.db.bound_key(&challenge.identity).ok().flatten() != Some(key) {
            return vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail {
                    reason: "that identity was claimed a moment ago".into(),
                },
            }];
        }

        let display = resolve_display_name(&login.identity, login.account.as_ref());
        let mut token = [0u8; TOKEN_LEN];
        rand::thread_rng().fill_bytes(&mut token);
        // **A login supersedes the one before it.** The introduction finds a
        // host by identity, and a stale entry from a console that left the
        // online menu and came back would otherwise be found as often as the
        // live one -- its PunchNow sent to a socket that no longer exists.
        self.peers.retain(|_, p| p.identity != challenge.identity);
        self.peers.insert(
            token,
            Peer {
                identity: challenge.identity.clone(),
                display_name: display.label(),
                addr: from,
                last_seen: now,
                joined: None,
            },
        );
        if first_claim {
            tracing::info!(identity = %challenge.identity, "new identity claimed");
        }
        vec![Outgoing {
            to: from,
            msg: ServerMsg::AuthOk {
                token,
                display_name: display.label(),
                account_handle: login.account.map(|a| a.handle.as_str().to_string()),
                first_claim,
                key_fingerprint: key.fingerprint(),
                transfer_port: self.transfer_port,
            },
        }]
    }

    /// Refreshes a peer's address and returns it, or produces the refusal.
    fn touch(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        now: Instant,
    ) -> Result<PlatformId, Vec<Outgoing>> {
        let Some(peer) = self.peers.get_mut(token) else {
            return Err(vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail { reason: "unknown or expired session".into() },
            }]);
        };
        peer.addr = from;
        peer.last_seen = now;
        let identity = peer.identity.clone();
        self.directory.touch(&identity, from, now);
        Ok(identity)
    }

    fn on_keepalive(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        now: Instant,
    ) -> Vec<Outgoing> {
        match self.touch(from, token, now) {
            Ok(_) => vec![Outgoing { to: from, msg: ServerMsg::KeepaliveAck { reflexive: from } }],
            Err(out) => out,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_host(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        world_name: String,
        game: String,
        max_players: u8,
        locked: bool,
        local_addr: Option<SocketAddr>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let identity = match self.touch(from, token, now) {
            Ok(id) => id,
            Err(out) => return out,
        };
        let host_name = self.peer(token).map(|p| p.display_name.clone()).unwrap_or_default();
        match self.directory.open(
            identity.clone(), host_name, world_name, game, max_players, locked, from, local_addr,
            now,
        ) {
            Ok(session) => {
                let (id, code) = (session.id, session.join_code.clone());
                let _ = self.db.bump_stat(&identity, StatColumn::SessionsHosted, 1);
                vec![Outgoing {
                    to: from,
                    msg: ServerMsg::SessionOpened { session_id: id, join_code: code },
                }]
            }
            Err(e) => Self::error(from, e.to_string()),
        }
    }

    fn on_close(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        now: Instant,
    ) -> Vec<Outgoing> {
        let identity = match self.touch(from, token, now) {
            Ok(id) => id,
            Err(out) => return out,
        };
        if let Some(session) = self.directory.close_for_host(&identity) {
            self.relay.release(session.id);
            self.attempts.remove(&session.id);
        }
        Vec::new()
    }

    fn on_list(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        game: Option<&str>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let identity = match self.touch(from, token, now) {
            Ok(id) => id,
            Err(out) => return out,
        };
        let sessions = self
            .directory
            .browsable(game, &identity)
            .into_iter()
            .map(|s| crate::wire::msg::SessionInfo {
                id: s.id,
                join_code: s.join_code.clone(),
                host_name: s.host_name.clone(),
                world_name: s.world_name.clone(),
                game: s.game.clone(),
                players: s.player_count(),
                max_players: s.max_players,
                locked: s.locked,
            })
            .collect();
        vec![Outgoing { to: from, msg: ServerMsg::SessionList { sessions } }]
    }

    /// The introduction. **Both consoles are told to fire at the same moment**,
    /// which is the entire reason this server exists for NAT purposes.
    fn on_join(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        join_code: Option<&str>,
        session_id: u64,
        local_addr: Option<SocketAddr>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let joiner = match self.touch(from, token, now) {
            Ok(id) => id,
            Err(out) => return out,
        };
        let target = match join_code {
            Some(code) => self.directory.by_code(code).map(|s| s.id),
            None => Some(session_id),
        };
        let Some(target) = target else {
            return Self::error(from, DirectoryError::NoSuchSession.to_string());
        };
        // **A code is what a locked session is joined with.** Locked means
        // unlisted, not sealed: it is kept out of the browser so that a world
        // is not walked into by strangers, and the six characters the host
        // reads out are the invitation. A join that named the session by id
        // could only have got that id from the browser, so it is refused.
        let session = match self.directory.may_join(target, &joiner, join_code.is_some()) {
            Ok(session) => session.clone(),
            Err(e) => return Self::error(from, e.to_string()),
        };

        let Some(host_peer) = self
            .peers
            .values()
            .find(|p| p.identity == session.host)
            .cloned()
        else {
            return Self::error(from, "the host is not connected");
        };
        let guest_name = self.peer(token).map(|p| p.display_name.clone()).unwrap_or_default();

        if let Some(peer) = self.peers.get_mut(token) {
            peer.joined = Some(target);
        }
        let _ = self.directory.add_player(target, joiner.clone());
        let _ = self.db.bump_stat(&joiner, StatColumn::SessionsJoined, 1);
        self.attempts.insert(target, Attempt::new(target, now));

        let mut punch_token = [0u8; TOKEN_LEN];
        rand::thread_rng().fill_bytes(&mut punch_token);
        let window_ms = PUNCH_WINDOW.as_millis() as u16;

        vec![
            Outgoing {
                to: host_peer.addr,
                msg: ServerMsg::PunchNow {
                    session_id: target,
                    peer_name: guest_name,
                    candidates: candidates_for(from, local_addr),
                    punch_token,
                    window_ms,
                },
            },
            Outgoing {
                to: from,
                msg: ServerMsg::PunchNow {
                    session_id: target,
                    peer_name: host_peer.display_name.clone(),
                    candidates: candidates_for(session.host_reflexive, session.host_local),
                    punch_token,
                    window_ms,
                },
            },
        ]
    }

    fn on_punch_result(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        session_id: u64,
        connected: bool,
        now: Instant,
    ) -> Vec<Outgoing> {
        let identity = match self.touch(from, token, now) {
            Ok(id) => id,
            Err(out) => return out,
        };
        let Some(session) = self.directory.get(session_id) else {
            return Self::error(from, DirectoryError::NoSuchSession.to_string());
        };
        let side = if session.host == identity { Side::Host } else { Side::Guest };
        let Some(attempt) = self.attempts.get_mut(&session_id) else {
            return Vec::new();
        };
        attempt.report(side, connected);
        match attempt.state(now) {
            PunchState::Punching => Vec::new(),
            PunchState::Direct => {
                self.attempts.remove(&session_id);
                let _ = self.db.bump_stat(&identity, StatColumn::DirectLinks, 1);
                tracing::debug!(session_id, "direct link");
                Vec::new()
            }
            PunchState::Failed => {
                self.attempts.remove(&session_id);
                self.fall_back_to_relay(session_id, now)
            }
        }
    }

    /// The punch failed -- almost always symmetric or carrier-grade NAT on one
    /// side. Allocate a relay and tell both ends where to send.
    ///
    /// **When there is no relay to give, the guests are told so.** They are
    /// waiting on a link that is not coming, and silence here left a console on
    /// "Connecting..." until its own timeout blamed the server.
    fn fall_back_to_relay(&mut self, session_id: u64, now: Instant) -> Vec<Outgoing> {
        let Some(session) = self.directory.get(session_id).cloned() else {
            return Vec::new();
        };
        let guests: Vec<SocketAddr> = self
            .peers
            .values()
            .filter(|p| p.joined == Some(session_id))
            .map(|p| p.addr)
            .collect();
        let refuse = |reason: &str| -> Vec<Outgoing> {
            guests
                .iter()
                .map(|&to| Outgoing { to, msg: ServerMsg::Error { reason: reason.into() } })
                .collect()
        };

        if !self.relay_enabled {
            tracing::info!(session_id, "punch failed and relaying is off");
            return refuse("could not reach the host, and this server does not relay");
        }
        // Checked before allocating, so a server missing it does not fill its
        // relay table with allocations nobody was told about.
        let Some(relay_addr) = self.relay_public else {
            tracing::error!("relay_public_addr is not configured");
            return refuse("could not reach the host, and this server's relay is not set up");
        };
        let (host_token, guest_token) = match self.relay.allocate(session_id, now) {
            Ok((_, host, guest)) => (host, guest),
            Err(e) => {
                tracing::warn!(session_id, error = %e, "cannot relay");
                return refuse("could not reach the host, and the relay is full");
            }
        };

        let host_addr = self
            .peers
            .values()
            .find(|p| p.identity == session.host)
            .map(|p| p.addr);

        let _ = self.db.bump_stat(&session.host, StatColumn::RelayedLinks, 1);
        tracing::info!(session_id, "falling back to the relay");

        let mut out = Vec::new();
        if let Some(addr) = host_addr {
            out.push(Outgoing {
                to: addr,
                msg: ServerMsg::RelayAllocated {
                    session_id,
                    relay: relay_addr,
                    token: host_token,
                },
            });
        }
        for addr in guests {
            out.push(Outgoing {
                to: addr,
                msg: ServerMsg::RelayAllocated {
                    session_id,
                    relay: relay_addr,
                    token: guest_token,
                },
            });
        }
        out
    }

    /// **Leaving an account, from the console that is on it.** The token proves
    /// possession of this console -- it was issued against an Ed25519 signature
    /// -- and a console may only ever unlink itself, so there is nothing else
    /// to authorise. A console that is not linked is told so rather than being
    /// given a silent success, because the button that sent this says "Unlink"
    /// and the player is entitled to know it did nothing.
    fn on_unlink(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        now: Instant,
    ) -> Vec<Outgoing> {
        let identity = match self.touch(from, token, now) {
            Ok(id) => id,
            Err(out) => return out,
        };
        let record = match self.db.identity(&identity) {
            Ok(Some(record)) => record,
            Ok(None) => return Self::error(from, "this console has no identity here"),
            Err(e) => {
                tracing::error!(error = %e, "reading an identity to unlink");
                return Self::error(from, "could not unlink this console");
            }
        };
        let Some(account) = record.account else {
            return Self::error(from, "this console is not linked to an account");
        };
        if let Err(e) = self.db.unlink_identity(&identity, account) {
            tracing::error!(error = %e, "unlinking a console");
            return Self::error(from, "could not unlink this console");
        }

        // The name reverts to the friend-list one, and every screen showing
        // this console has to be told at once -- including the peer record this
        // server introduces it under. `resolve_display_name` is asked rather
        // than guessed at: what an unlinked console is called is the server's
        // rule, and there is more to it than dropping the handle.
        let unlinked = Identity { account: None, ..record };
        let display = resolve_display_name(&unlinked, None).label();
        if let Some(peer) = self.peers.get_mut(token) {
            peer.display_name = display.clone();
        }
        tracing::info!(identity = %identity, "console unlinked from its account");
        vec![Outgoing { to: from, msg: ServerMsg::Unlinked { display_name: display } }]
    }

    fn on_link_code(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        now: Instant,
    ) -> Vec<Outgoing> {
        let identity = match self.touch(from, token, now) {
            Ok(id) => id,
            Err(out) => return out,
        };
        match linkcode::issue(&self.db, &identity) {
            Ok((code, ttl)) => vec![Outgoing {
                to: from,
                msg: ServerMsg::LinkCode { code, expires_in_s: ttl as u16 },
            }],
            Err(e) => {
                tracing::error!(error = %e, "issuing a link code");
                Self::error(from, "could not issue a link code")
            }
        }
    }

    /// Housekeeping. Run on a timer: drops silent consoles, dead sessions,
    /// stale relays and unanswered challenges, and settles punches nobody
    /// reported on.
    pub fn sweep(&mut self, now: Instant) -> Vec<Outgoing> {
        self.peers.retain(|_, p| now.duration_since(p.last_seen) <= PEER_TIMEOUT);
        self.challenges
            .retain(|_, (_, _, at)| now.duration_since(*at) <= CHALLENGE_SWEEP);
        self.directory.sweep(now);
        self.relay.sweep(now);

        let settled: Vec<u64> = self
            .attempts
            .iter()
            .filter(|(_, a)| a.is_settled(now))
            .map(|(id, _)| *id)
            .collect();
        let mut out = Vec::new();
        for id in settled {
            let failed = self
                .attempts
                .get(&id)
                .map(|a| a.state(now) == PunchState::Failed)
                .unwrap_or(false);
            self.attempts.remove(&id);
            if failed {
                out.extend(self.fall_back_to_relay(id, now));
            }
        }
        out
    }
}
