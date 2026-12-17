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
use crate::directory::{Directory, DirectoryError, Session};
use crate::identity::account::{resolve_display_name, Identity};
use crate::identity::auth::{AuthError, Challenge, Outcome, PublicKey};
use crate::identity::platform_id::{Platform, PlatformId};
use crate::identity::port::Port;
use crate::relay::Relay;
use crate::rendezvous::punch::{candidates_for, Attempt, PunchState, Side, PUNCH_WINDOW};
use crate::web::linkcode;
use crate::wire::msg::{Beside, ClientMsg, ServerMsg, TOKEN_LEN};
use crate::wire::{WireError, GUEST_SAVES_SINCE, MAGIC};

/// A console that has not been heard from in this long is forgotten.
pub const PEER_TIMEOUT: Duration = Duration::from_secs(60);

/// Unanswered challenges are dropped after this.
pub const CHALLENGE_SWEEP: Duration = Duration::from_secs(60);

/// The most one `StillPlaying` can ever be worth.
///
/// **This is the ceiling, not the rate.** A console pings every 5-10 s, so a
/// ping is normally worth the 5-10 s since the last one; this caps what a gap
/// can buy, so a lid closed for an hour credits half a minute rather than an
/// hour of not playing. It cannot be used to *gain* time -- the credit is
/// always the smaller of this and the seconds that really passed.
pub const PLAYTIME_MAX_STEP: Duration = Duration::from_secs(30);

/// How many seconds pile up in memory before they are written.
///
/// Playtime is credited a handful of seconds at a time by every console at
/// once; one `UPDATE` per ping per console would be a write every few seconds
/// each, for a number nobody reads in real time. A minute's worth is one write
/// and a crash costs at most a minute per player.
pub const PLAYTIME_FLUSH: u32 = 60;

/// An authenticated console.
#[derive(Debug, Clone)]
pub struct Peer {
    pub identity: PlatformId,
    /// The build this login came from. Its playtime is filed under it.
    pub port: Port,
    /// What its `Hello` said it speaks, which decides the messages it is sent.
    pub protocol: u16,
    pub display_name: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
    /// The session this console is a guest in, for cleanup when it goes quiet.
    pub joined: Option<u64>,
    /// When this console last said it was playing, and `None` between
    /// stretches. **The only clock playtime is measured against** -- it is this
    /// server's, so nothing a console sends can move it.
    pub last_play_ping: Option<Instant>,
    /// Who plays on this console beside its first player, as of its last ping.
    /// Only while `last_play_ping` is set, and never written down.
    pub beside: Vec<Beside>,
    /// Whole seconds credited but not yet written. See [`PLAYTIME_FLUSH`].
    pub owed_seconds: u32,
    /// The player's lifetime seconds, read once at login and carried forward,
    /// so a `PlaytimeAck` can answer without a query per ping.
    pub total_seconds: u32,
}

/// A `Hello` waiting for its `Auth`.
struct PendingLogin {
    challenge: Challenge,
    key: PublicKey,
    port: Port,
    protocol: u16,
    at: Instant,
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
    challenges: HashMap<SocketAddr, PendingLogin>,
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

    /// Who is playing beside `identity`'s player at this moment; empty when
    /// they play alone, and `None` when that console is in no world. For its
    /// owner's own profile page.
    pub fn playing_with(&self, identity: &PlatformId) -> Option<&[Beside]> {
        self.peers
            .values()
            .find(|p| p.identity == *identity && p.last_play_ping.is_some())
            .map(|p| p.beside.as_slice())
    }

    /// Everybody in a session: its consoles, and whoever plays beside the
    /// first player of each. **A console's guests are in one session only**: the
    /// one it hosts, or else the one it joined last.
    fn people_in(&self, session: &Session) -> u8 {
        let beside: usize = self
            .peers
            .values()
            .filter(|p| match self.directory.by_host(&p.identity) {
                Some(hosted) => hosted.id == session.id,
                None => p.joined == Some(session.id),
            })
            .map(|p| p.beside.len())
            .sum();
        session.player_count().saturating_add(beside.min(u8::MAX as usize) as u8)
    }

    fn peer(&self, token: &[u8; TOKEN_LEN]) -> Option<&Peer> {
        self.peers.get(token)
    }

    /// Writes out whatever a peer has accrued and clears it. Called at the
    /// flush threshold, when a stretch of play ends, and whenever a peer is
    /// about to be dropped -- **every path that loses a `Peer` has to come
    /// through here**, or its last minute is lost.
    fn flush_playtime(db: &Db, peer: &mut Peer) {
        let owed = std::mem::take(&mut peer.owed_seconds);
        Self::credit(db, &peer.identity, peer.port, owed);
    }

    fn credit(db: &Db, identity: &PlatformId, port: Port, seconds: u32) {
        if seconds == 0 {
            return;
        }
        if let Err(e) = db.add_playtime(identity, port, seconds as i64) {
            tracing::error!(error = %e, %identity, "crediting playtime");
        }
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
            ClientMsg::Hello { protocol, identity, public_key, port } => {
                self.on_hello(from, protocol, &identity, &public_key, port.as_deref(), now)
            }
            ClientMsg::Auth { signature, platform_name } => {
                self.on_auth(from, &signature, platform_name.as_deref(), now)
            }
            ClientMsg::HelloPassword { protocol, handle, password, port } => {
                self.on_hello_password(from, protocol, &handle, &password, port.as_deref(), now)
            }
            ClientMsg::Keepalive { token } => self.on_keepalive(from, &token, now),
            ClientMsg::StillPlaying { token } => {
                self.on_still_playing(from, &token, Vec::new(), now)
            }
            ClientMsg::StillPlayingWith { token, beside } => {
                self.on_still_playing(from, &token, beside, now)
            }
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
        protocol: u16,
        identity: &str,
        public_key: &[u8; 32],
        port: Option<&str>,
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
        // Decided now, from the namespace that was just validated, and never
        // refused: see `Port::for_login`.
        let port = Port::for_login(identity.platform(), port);
        let challenge = Challenge::issue(identity, SystemTime::now());
        let nonce = challenge.nonce;
        self.challenges.insert(from, PendingLogin { challenge, key, port, protocol, at: now });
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
        let Some(PendingLogin { challenge, key, port, protocol, .. }) = self.challenges.remove(&from)
        else {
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
            Err(e @ AuthError::KeyMismatch { .. }) => {
                match self.try_rebind(&challenge, &key, signature) {
                    Some(outcome) => outcome,
                    None => {
                        tracing::warn!(identity = %challenge.identity, "refused: key mismatch");
                        return vec![Outgoing {
                            to: from,
                            msg: ServerMsg::AuthFail { reason: e.to_string() },
                        }];
                    }
                }
            }
            Err(e) => {
                return vec![Outgoing {
                    to: from,
                    msg: ServerMsg::AuthFail { reason: e.to_string() },
                }];
            }
        };
        // A rebind already wrote its key; only a fresh claim inserts a row. The
        // console is still told `first_claim` after a rebind, so it shows the
        // new fingerprint once -- the old one no longer means anything.
        let first_claim = outcome != Outcome::Returning;
        let login = match self.db.record_login(
            &challenge.identity,
            &key,
            platform_name,
            outcome == Outcome::Claimed,
            port,
        )
        {
            Ok(login) => login,
            Err(e) => {
                tracing::error!(error = %e, "recording a login");
                return Self::error(from, "the server could not record the login");
            }
        };
        // Re-check after the write: if a racing console won the claim, our key
        // is not the bound one and this login must not stand.
        if outcome == Outcome::Claimed && self.db.bound_key(&challenge.identity).ok().flatten() != Some(key) {
            return vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail {
                    reason: "that identity was claimed a moment ago".into(),
                },
            }];
        }

        let display = resolve_display_name(&login.identity, login.account.as_ref());
        let account_handle = login.account.map(|a| a.handle.as_str().to_string());
        self.finish_login(
            from,
            challenge.identity,
            port,
            protocol,
            display.label(),
            account_handle,
            first_claim,
            Some(key.fingerprint()),
            now,
        )
    }

    /// **A console that lost its key takes its identity back.** Reached only
    /// when the bound key differs from the offered one. The one requirement is
    /// that the offered key signs this login's nonce, the same check a first
    /// claim gets. There is no account condition, on purpose: see
    /// `Db::rebind_key`, which also cuts the account link. The login that
    /// follows supersedes every session the old key had (`finish_login`).
    ///
    /// `None` means "refuse as a key mismatch".
    fn try_rebind(
        &self,
        challenge: &Challenge,
        key: &PublicKey,
        signature: &[u8; 64],
    ) -> Option<Outcome> {
        // The same check a first claim gets: a mismatch skipped the signature.
        challenge.verify(key, signature, None, SystemTime::now()).ok()?;
        match self.db.rebind_key(&challenge.identity, key) {
            Ok(true) => {
                tracing::warn!(
                    identity = %challenge.identity,
                    "identity rebound to a new key; old sessions are dropped"
                );
                Some(Outcome::Rebound)
            }
            Ok(false) => None,
            Err(e) => {
                tracing::error!(error = %e, "rebinding a key");
                None
            }
        }
    }

    /// **The `pc` build's whole login.** No public key, no `Challenge`, no
    /// separate `Auth` -- the account's password is the credential, checked
    /// fresh right here exactly as the website checks it, so a wrong guess
    /// costs the same Argon2 verification whether or not the username exists
    /// (`Db::verify_password_login`). A desktop identity's namespace is the
    /// account's own handle -- see `docs/identity.md` -- so there is no key to
    /// stake and no link code to type: a successful password check *is* the
    /// link, every time.
    fn on_hello_password(
        &mut self,
        from: SocketAddr,
        protocol: u16,
        handle: &str,
        password: &str,
        port: Option<&str>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let account = match self.db.verify_password_login(handle, password) {
            Ok(Some(account)) => account,
            Ok(None) => {
                return vec![Outgoing {
                    to: from,
                    msg: ServerMsg::AuthFail {
                        reason: "that username and password do not match".into(),
                    },
                }];
            }
            Err(e) => {
                tracing::error!(error = %e, "verifying a pc login");
                return Self::error(from, "the server could not verify that login");
            }
        };
        // A stored handle was validated by `Handle::new` when the account was
        // registered, and that charset is a subset of what a `pc` id accepts,
        // so this can never fail.
        let identity = PlatformId::new(Platform::Pc, account.handle.folded())
            .expect("a registered account handle is always a valid pc identity");
        let port = Port::for_login(Platform::Pc, port);
        let login = match self.db.record_password_login(&identity, account.id, port) {
            Ok(login) => login,
            Err(e) => {
                tracing::error!(error = %e, "recording a pc login");
                return Self::error(from, "the server could not record the login");
            }
        };
        let display = resolve_display_name(&login.identity, login.account.as_ref());
        let account_handle = login.account.map(|a| a.handle.as_str().to_string());
        self.finish_login(
            from,
            identity,
            port,
            protocol,
            display.label(),
            account_handle,
            login.first_claim,
            None,
            now,
        )
    }

    /// The tail of every successful login, `pc` or console alike: a fresh
    /// token, the peer entry it names, and the `AuthOk` that carries it back.
    ///
    /// **A login supersedes the one before it.** The introduction finds a host
    /// by identity, and a stale entry from a console that left the online
    /// menu and came back would otherwise be found as often as the live one --
    /// its `PunchNow` sent to a socket that no longer exists. The old peer is
    /// flushed rather than dropped: it may be holding seconds this player has
    /// already played.
    #[allow(clippy::too_many_arguments)]
    fn finish_login(
        &mut self,
        from: SocketAddr,
        identity: PlatformId,
        port: Port,
        protocol: u16,
        display_name: String,
        account_handle: Option<String>,
        first_claim: bool,
        key_fingerprint: Option<String>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let mut token = [0u8; TOKEN_LEN];
        rand::thread_rng().fill_bytes(&mut token);
        let stale: Vec<[u8; TOKEN_LEN]> = self
            .peers
            .iter()
            .filter(|(_, p)| p.identity == identity)
            .map(|(token, _)| *token)
            .collect();
        for token in stale {
            if let Some(mut peer) = self.peers.remove(&token) {
                Self::flush_playtime(&self.db, &mut peer);
            }
        }
        // Read after the flush, so a console that reconnects is told a total
        // that includes the seconds its previous login was still holding.
        let total_seconds = self
            .db
            .playtime_for(&identity)
            .unwrap_or(0)
            .clamp(0, u32::MAX as i64) as u32;
        self.peers.insert(
            token,
            Peer {
                identity: identity.clone(),
                port,
                protocol,
                display_name: display_name.clone(),
                addr: from,
                last_seen: now,
                joined: None,
                last_play_ping: None,
                beside: Vec::new(),
                owed_seconds: 0,
                total_seconds,
            },
        );
        if first_claim {
            tracing::info!(%identity, %port, "new identity claimed");
        }
        vec![Outgoing {
            to: from,
            msg: ServerMsg::AuthOk {
                token,
                display_name,
                account_handle,
                first_claim,
                key_fingerprint,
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

    /// **Playtime, and the one rule that makes it worth recording.**
    ///
    /// A console says only "I am still playing". How much that is worth is
    /// decided here, from this server's own clock: the seconds since the same
    /// console's previous ping, capped at [`PLAYTIME_MAX_STEP`].
    ///
    /// The invariant, which `pinging_faster_does_not_buy_a_single_second`
    /// defends: **the seconds credited over a login can never exceed the
    /// seconds that have actually passed since its first ping.** The mark moves
    /// forward by exactly what was credited and never past `now`, so two pings
    /// a millisecond apart credit the millisecond between them -- which rounds
    /// to nothing -- and a thousand of them credit no more than one would have.
    /// There is nothing to gain by sending more of these, which is why there is
    /// no throttle on them.
    ///
    /// The first ping of a stretch is worth zero. There is no earlier mark to
    /// measure from, and inventing one would be inventing playtime.
    ///
    /// `beside` buys nothing either: four players at one console are credited
    /// the seconds of the one who is logged in.
    fn on_still_playing(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        beside: Vec<Beside>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let identity = match self.touch(from, token, now) {
            Ok(identity) => identity,
            Err(out) => return out,
        };
        let Some(peer) = self.peers.get_mut(token) else {
            return Vec::new();
        };
        peer.beside = beside;
        let (credited, mark) = match peer.last_play_ping {
            Some(previous) => {
                let elapsed = now.saturating_duration_since(previous);
                if elapsed > PLAYTIME_MAX_STEP {
                    // Too long a gap to have been play. Cap it, and measure
                    // the next one from *now* -- carrying the remainder
                    // forward would let a console drain an hour of absence
                    // thirty seconds at a time.
                    (PLAYTIME_MAX_STEP.as_secs() as u32, now)
                } else {
                    // Whole seconds only, and the mark moves by exactly what
                    // was credited rather than to `now`. **The fraction left
                    // over is not lost** -- the next ping measures it again.
                    // Rounding it away every time would quietly discard most
                    // of a second per ping, which at this cadence is several
                    // percent of a player's hours.
                    let whole = elapsed.as_secs() as u32;
                    (whole, previous + Duration::from_secs(whole as u64))
                }
            }
            None => (0, now),
        };
        // The mark never moves past `now`, which is what makes a burst of
        // pings worthless: each measures from the one before it, and a
        // sub-second gap is zero whole seconds.
        peer.last_play_ping = Some(mark);
        peer.owed_seconds = peer.owed_seconds.saturating_add(credited);
        peer.total_seconds = peer.total_seconds.saturating_add(credited);
        let total = peer.total_seconds;
        let owed = if peer.owed_seconds >= PLAYTIME_FLUSH {
            std::mem::take(&mut peer.owed_seconds)
        } else {
            0
        };
        let port = peer.port;
        Self::credit(&self.db, &identity, port, owed);
        vec![Outgoing {
            to: from,
            msg: ServerMsg::PlaytimeAck {
                // Capped at `PLAYTIME_MAX_STEP`, which is far inside a `u16`.
                credited_s: credited.min(u16::MAX as u32) as u16,
                total_s: total,
            },
        }]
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
                players: self.people_in(s),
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
        // **No introduction without it.** A host told nothing would open a
        // fresh save for a player who has one there.
        let guest = if host_peer.protocol >= GUEST_SAVES_SINCE {
            match self.db.save_profile(&joiner) {
                Ok(profile) => Some(profile),
                Err(e) => {
                    tracing::error!(error = %e, identity = %joiner, "reading a save profile");
                    return Self::error(from, "the server could not read its database");
                }
            }
        } else {
            None
        };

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
                    guest,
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
                    // The guest has no use for whose console the host is.
                    guest: None,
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
        // A `pc` identity *is* the account's handle -- there is no separate
        // console binding to remove, and unlinking it would only be undone by
        // the next password login.
        if identity.platform() == Platform::Pc {
            return Self::error(from, "a pc login has no console binding to unlink");
        }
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
        // A `pc` login already signed in as its account; a link code exists to
        // prove possession of a console that has no password of its own, which
        // is not this case.
        if identity.platform() == Platform::Pc {
            return Self::error(from, "a pc login is already signed in to its account");
        }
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

    /// Writes out every second every console is still holding. **For a clean
    /// shutdown**, which would otherwise lose up to [`PLAYTIME_FLUSH`] seconds
    /// per player -- a crash is allowed to cost that, an orderly stop is not.
    pub fn flush_all_playtime(&mut self) {
        let owed: Vec<(PlatformId, Port, u32)> = self
            .peers
            .values_mut()
            .filter(|p| p.owed_seconds > 0)
            .map(|p| (p.identity.clone(), p.port, std::mem::take(&mut p.owed_seconds)))
            .collect();
        for (identity, port, seconds) in owed {
            Self::credit(&self.db, &identity, port, seconds);
        }
    }

    /// Housekeeping. Run on a timer: drops silent consoles, dead sessions,
    /// stale relays and unanswered challenges, and settles punches nobody
    /// reported on.
    pub fn sweep(&mut self, now: Instant) -> Vec<Outgoing> {
        // **Playtime before peers**, so a console that has just timed out is
        // credited the seconds it was still holding rather than losing them
        // with its row. The same pass closes a stretch of play that has gone
        // quiet -- the player stopped, so the remainder is written now and the
        // next ping starts a fresh stretch measuring from itself.
        let mut stale = Vec::new();
        for peer in self.peers.values_mut() {
            let gone = now.duration_since(peer.last_seen) > PEER_TIMEOUT;
            let stopped = peer
                .last_play_ping
                .is_some_and(|at| now.duration_since(at) > PLAYTIME_MAX_STEP);
            if gone || stopped {
                peer.last_play_ping = None;
                peer.beside.clear();
                let owed = std::mem::take(&mut peer.owed_seconds);
                if owed > 0 {
                    stale.push((peer.identity.clone(), peer.port, owed));
                }
            }
        }
        for (identity, port, owed) in stale {
            Self::credit(&self.db, &identity, port, owed);
        }
        self.peers.retain(|_, p| now.duration_since(p.last_seen) <= PEER_TIMEOUT);
        self.challenges
            .retain(|_, pending| now.duration_since(pending.at) <= CHALLENGE_SWEEP);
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
