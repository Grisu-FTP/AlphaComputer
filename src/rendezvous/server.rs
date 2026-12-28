//! The control plane: one UDP socket, every console on it.
//!
//! **Connectionless by design.** A console is a token and a last-seen time, not
//! a socket. That is what lets a 3DS close its lid, come back on a different
//! NAT mapping, and keep its session -- the keepalive re-learns the address.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use rand::RngCore;

use crate::db::{Db, StatColumn};
use crate::directory::{Directory, DirectoryError, Session};
use crate::friends;
use crate::identity::account::{resolve_display_name, AccountId, Identity};
use crate::identity::auth::{AuthError, Challenge, Outcome, PublicKey};
use crate::identity::platform_id::{Platform, PlatformId};
use crate::identity::port::Port;
use crate::identity::version::{play_together, GameVersion};
use crate::net::network_of;
use crate::relay::{self, Relay, RelayError};
use crate::rendezvous::desktop::{Checked, DesktopLogins, PasswordLogin, NOT_FOR_US};
use crate::rendezvous::peers::Peers;
use crate::rendezvous::punch::{candidates_for, Attempt, PunchState, Side, PUNCH_WINDOW};
use crate::throttle::{Allowances, TOO_MANY_WRONG_CODES, WRONG_CODES_PER_ADDRESS};
use crate::web::linkcode;
use crate::wire::msg::{
    friends_state, Activity, Beside, ClientMsg, FriendInfo, ServerMsg, Standing, WorldKind,
    MAX_SESSIONS, TOKEN_LEN,
};
use crate::wire::{WireError, GUEST_SAVES_SINCE, MAGIC};

/// A console that has not been heard from in this long is forgotten.
pub const PEER_TIMEOUT: Duration = Duration::from_secs(60);

/// Unanswered challenges are dropped after this.
pub const CHALLENGE_SWEEP: Duration = Duration::from_secs(60);

/// How many challenges may be out at once. **A `Hello` costs its sender one
/// datagram with any source on it**, so what is kept for one has to be bounded
/// by something other than how many arrive. Past this the oldest goes: a flood
/// then shortens the time a console has to answer, where refusing new ones
/// would shut every console out until the flood's expired.
pub const MAX_CHALLENGES: usize = 65_536;

/// How many consoles may be logged in from one address unless the operator says
/// otherwise. **A login costs a key pair and an address does not come so
/// easily**, so this is what keeps one person from filling the session list.
/// Far above a household, for the addresses many players share.
pub const MAX_LOGINS_PER_ADDRESS: usize = 32;

/// Logins from one address, whoever they are for: enough for every console it may
/// have to come back at once, then one every two seconds. A login is several
/// writes with the control plane locked, and this is what bounds them.
const LOGINS_PER_ADDRESS: (u32, Duration) = (64, Duration::from_secs(2));

/// Questions about friends from one console. **Each reads the whole list from
/// the database** with the control plane locked, so they are not free as a
/// keepalive is: enough at once for every part of a full list, then one a
/// second, where a console wants one every ten or more.
const FRIENDS_PER_LOGIN: (u32, Duration) = (30, Duration::from_secs(1));

/// Joins by one console, and worlds opened by one. **Each is written to the
/// database with the control plane locked, and a join sends its host several
/// times what was asked with**, so a login must not be worth a flood of either.
/// Out of them a console is not answered, as if the datagram was lost: a refusal
/// would end a join whose answer is on its way.
const JOINS_PER_LOGIN: (u32, Duration) = (20, Duration::from_secs(2));
const HOSTS_PER_LOGIN: (u32, Duration) = (20, Duration::from_secs(2));

/// What a token this server does not know is told, and one that is known but
/// came from somewhere its console has not logged in. **No longer than the
/// shortest message that can earn it**, see [`unproven`]; a console's answer to
/// either is to log in again.
const LOGIN_EXPIRED: &str = "login expired";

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
    /// The version of the game it plays, when it said.
    pub version: Option<GameVersion>,
    pub display_name: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
    /// Its player is offline to everybody else, whatever they do. `SetStatus`.
    pub hidden: bool,
    /// The session this console is a guest in, for cleanup when it goes quiet.
    pub joined: Option<u64>,
    /// When this console last said it was playing, and `None` between
    /// stretches. **The only clock playtime is measured against** -- it is this
    /// server's, so nothing a console sends can move it.
    pub last_play_ping: Option<Instant>,
    /// The kind of world its last ping said it is in, `None` from one that does
    /// not say. Read through `Rendezvous::activity_of`.
    pub world: Option<WorldKind>,
    /// Who plays on this console beside its first player, as of its last ping.
    /// Only while `last_play_ping` is set, and never written down.
    pub beside: Vec<Beside>,
    /// Whole seconds credited but not yet written. See [`PLAYTIME_FLUSH`].
    pub owed_seconds: u32,
    /// The player's lifetime seconds, read once at login and carried forward,
    /// so a `PlaytimeAck` can answer without a query per ping.
    pub total_seconds: u32,
}

/// What a player is doing right now, for whoever may know. **Never from the
/// database and never written to it.**
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Presence {
    pub activity: Activity,
    pub port: Option<Port>,
    pub version: Option<GameVersion>,
}

/// A `Hello` waiting for its `Auth`.
struct PendingLogin {
    challenge: Challenge,
    key: PublicKey,
    port: Port,
    protocol: u16,
    version: Option<GameVersion>,
    at: Instant,
}

/// The challenges that are out, oldest first.
#[derive(Default)]
struct Challenges {
    /// Keyed by the address the Hello came from -- there is no token yet.
    by_addr: HashMap<SocketAddr, (u64, PendingLogin)>,
    /// Every one ever issued, in order, until it is dropped from the front.
    /// One that was answered or replaced since is still here, under a number
    /// the map no longer holds.
    order: VecDeque<(u64, SocketAddr, Instant)>,
    next: u64,
}

impl Challenges {
    fn insert(&mut self, from: SocketAddr, login: PendingLogin) {
        while self.order.len() >= MAX_CHALLENGES {
            self.drop_oldest();
        }
        self.order.push_back((self.next, from, login.at));
        self.by_addr.insert(from, (self.next, login));
        self.next += 1;
    }

    fn take(&mut self, from: &SocketAddr) -> Option<PendingLogin> {
        self.by_addr.remove(from).map(|(_, login)| login)
    }

    fn drop_oldest(&mut self) {
        if let Some((number, from, _)) = self.order.pop_front() {
            if self.by_addr.get(&from).is_some_and(|(n, _)| *n == number) {
                self.by_addr.remove(&from);
            }
        }
    }

    fn sweep(&mut self, now: Instant) {
        while self.order.front().is_some_and(|(_, _, at)| now.duration_since(*at) > CHALLENGE_SWEEP) {
            self.drop_oldest();
        }
    }
}

/// **What goes to an address nobody has proved is theirs is never longer than
/// what came from it.** The magic is in every console, so anybody can send this
/// port a datagram with a stranger's address on it, and the reply must not be
/// worth aiming. A reason is cut to fit; one with no room for a word is not
/// sent.
fn unproven(asked: usize, mut replies: Vec<Outgoing>) -> Vec<Outgoing> {
    /// The magic, the id and the string's length.
    const HEADER: usize = MAGIC.len() + 3;
    const SHORTEST: usize = 12;
    replies.retain_mut(|out| {
        // An IPv6 address makes it longer than the shortest `Hello`, which no
        // console sends: their identities are written out in full.
        if matches!(out.msg, ServerMsg::Challenge { .. }) {
            return out.msg.encode().is_ok_and(|bytes| bytes.len() <= asked);
        }
        let (ServerMsg::Error { reason } | ServerMsg::AuthFail { reason }) = &mut out.msg else {
            return true;
        };
        let room = asked.saturating_sub(HEADER);
        if reason.len() > room {
            let mut end = room;
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            reason.truncate(end);
            return room >= SHORTEST;
        }
        true
    });
    replies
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
    max_logins_per_address: usize,
    peers: Peers,
    logins: Allowances<IpAddr>,
    friend_asks: Allowances<PlatformId>,
    joins: Allowances<PlatformId>,
    hosts: Allowances<PlatformId>,
    wrong_codes: Allowances<IpAddr>,
    desktop: Arc<DesktopLogins>,
    challenges: Challenges,
    /// Keyed by the session **and the guest**: two may be trying the same host
    /// at once, and one must not settle or replace the other's.
    attempts: HashMap<(u64, PlatformId), Attempt>,
}

impl Rendezvous {
    pub fn new(
        db: Arc<Db>,
        max_sessions: usize,
        max_relays: usize,
        relay_enabled: bool,
        relay_public: Option<SocketAddr>,
    ) -> Self {
        // Desktop builds remember this key, so making one up instead would have
        // every one of them refuse this server.
        let secret = db.login_secret().expect("the database holds the login key");
        Self {
            db,
            directory: Directory::new(max_sessions),
            relay: Relay::new(max_relays),
            relay_public,
            relay_enabled,
            transfer_port: 0,
            max_logins_per_address: MAX_LOGINS_PER_ADDRESS,
            peers: Peers::default(),
            logins: Allowances::new(LOGINS_PER_ADDRESS.0, LOGINS_PER_ADDRESS.1),
            friend_asks: Allowances::new(FRIENDS_PER_LOGIN.0, FRIENDS_PER_LOGIN.1),
            joins: Allowances::new(JOINS_PER_LOGIN.0, JOINS_PER_LOGIN.1),
            hosts: Allowances::new(HOSTS_PER_LOGIN.0, HOSTS_PER_LOGIN.1),
            wrong_codes: Allowances::new(WRONG_CODES_PER_ADDRESS.0, WRONG_CODES_PER_ADDRESS.1),
            desktop: Arc::new(DesktopLogins::new(secret)),
            challenges: Challenges::default(),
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

    /// The password logins, which the control port reads and checks without
    /// holding this server.
    pub fn desktop(&self) -> Arc<DesktopLogins> {
        Arc::clone(&self.desktop)
    }

    pub fn set_max_logins_per_address(&mut self, max: usize) {
        self.max_logins_per_address = max;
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
            .of(identity)
            .filter(|p| p.last_play_ping.is_some())
            .map(|p| p.beside.as_slice())
    }

    /// What a player is doing, over all of their consoles: the most there is to
    /// say about any of them. **For their friends**; whoever calls this has
    /// checked that. A console that hides is not there.
    pub fn presence<'a>(&self, consoles: impl IntoIterator<Item = &'a PlatformId>) -> Presence {
        consoles
            .into_iter()
            .filter_map(|id| self.peers.of(id))
            .filter(|peer| !peer.hidden)
            .map(|peer| self.presence_of(peer))
            .max_by_key(|p| p.activity)
            .unwrap_or_default()
    }

    /// What one console is doing, **for its own player**, who is told even while
    /// it hides from everybody else.
    pub fn own_presence(&self, console: &PlatformId) -> Presence {
        self.peers.of(console).map(|peer| self.presence_of(peer)).unwrap_or_default()
    }

    fn presence_of(&self, peer: &Peer) -> Presence {
        Presence {
            activity: self.activity_of(peer),
            port: Some(peer.port),
            version: peer.version.clone(),
        }
    }

    fn activity_of(&self, peer: &Peer) -> Activity {
        if peer.last_play_ping.is_none() {
            return Activity::Online;
        }
        match peer.world {
            Some(WorldKind::Singleplayer) => Activity::Singleplayer,
            Some(WorldKind::Multiplayer) => Activity::Multiplayer,
            // An older console does not say. What this server knows is whether
            // it introduced it to anybody.
            None if peer.joined.is_some() || self.directory.by_host(&peer.identity).is_some() => {
                Activity::Multiplayer
            }
            None => Activity::Singleplayer,
        }
    }

    /// Everybody in a session: its consoles, and whoever plays beside the
    /// first player of each. **A console's guests are in one session only**: the
    /// one it hosts, or else the one it joined last.
    fn people_in(&self, session: &Session) -> u8 {
        let guests = session
            .players
            .iter()
            .filter(|id| self.directory.by_host(id).is_none())
            .filter_map(|id| self.peers.of(id))
            .filter(|p| p.joined == Some(session.id));
        let beside: usize =
            self.peers.of(&session.host).into_iter().chain(guests).map(|p| p.beside.len()).sum();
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
    /// never a longer one than it was ([`unproven`]).
    ///
    /// A `SealedLogin` is answered here like the rest, but **the control port
    /// never brings one**: it would hold the lock for a whole Argon2 check. It
    /// does the same two steps with the lock released between them.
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
        if let Some(login) = PasswordLogin::read(&self.desktop, from, datagram, now) {
            let checked = login.check(&self.db, now);
            return self.finish_password_login(from, &login, checked, now);
        }
        let msg = match ClientMsg::decode(datagram) {
            Ok(msg) => msg,
            Err(WireError::BadMagic) => return Vec::new(),
            Err(e) => {
                return unproven(datagram.len(), Self::error(from, e.to_string()));
            }
        };
        match msg {
            ClientMsg::Hello { protocol, identity, public_key, port, version } => {
                let version = version.as_deref().and_then(GameVersion::read);
                let out = self.on_hello(
                    from,
                    protocol,
                    &identity,
                    &public_key,
                    port.as_deref(),
                    version,
                    now,
                );
                unproven(datagram.len(), out)
            }
            ClientMsg::Auth { signature, platform_name } => {
                let out = self.on_auth(from, &signature, platform_name.as_deref(), now);
                unproven(datagram.len(), out)
            }
            // As long as its answer, so there is nothing in it for a forged
            // source. See `wire::msg::ASK_PADDING`.
            ClientMsg::AskLoginKey { client, .. } => {
                vec![Outgoing { to: from, msg: self.desktop.offer(from, &client, now) }]
            }
            // One that was good has been read above.
            ClientMsg::SealedLogin { .. } => unproven(
                datagram.len(),
                vec![Outgoing { to: from, msg: ServerMsg::AuthFail { reason: NOT_FOR_US.into() } }],
            ),
            ClientMsg::Keepalive { token } => self.on_keepalive(from, &token, now),
            ClientMsg::StillPlaying { token } => {
                self.on_still_playing(from, &token, None, Vec::new(), now)
            }
            ClientMsg::StillPlayingWith { token, beside } => {
                self.on_still_playing(from, &token, None, beside, now)
            }
            ClientMsg::StillPlayingIn { token, world, beside } => {
                self.on_still_playing(from, &token, Some(world), beside, now)
            }
            ClientMsg::Goodbye { token } => self.on_goodbye(from, &token),
            ClientMsg::SetStatus { token, shown } => self.on_set_status(from, &token, shown, now),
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
            ClientMsg::AskFriends { token, known, from: first } => {
                self.on_ask_friends(from, &token, known, first, now)
            }
            ClientMsg::AddFriend { token, name } => {
                self.on_change_friend(from, &token, &name, true, now)
            }
            ClientMsg::RemoveFriend { token, handle } => {
                self.on_change_friend(from, &token, &handle, false, now)
            }
        }
    }

    fn error(to: SocketAddr, reason: impl Into<String>) -> Vec<Outgoing> {
        vec![Outgoing { to, msg: ServerMsg::Error { reason: reason.into() } }]
    }

    /// The refusal for a login from an address that has all it may. **Before
    /// anything is written for it**, so what this bounds is rows as well. The
    /// login an identity already has there is one it replaces.
    fn too_many_from(&self, from: SocketAddr, identity: &PlatformId) -> Option<Vec<Outgoing>> {
        let its_own = self
            .peers
            .of(identity)
            .is_some_and(|p| network_of(p.addr.ip()) == network_of(from.ip()));
        let others = self.peers.on_network(from.ip()) - usize::from(its_own);
        (others >= self.max_logins_per_address).then(|| {
            vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail {
                    reason: "too many players are online from your network".into(),
                },
            }]
        })
    }

    /// The refusal for an address that has logged in too often. **Only once the
    /// login was good**: before that its source may be forged, and somebody
    /// else's allowance would be what is spent.
    fn too_often(to: SocketAddr) -> Vec<Outgoing> {
        vec![Outgoing {
            to,
            msg: ServerMsg::AuthFail {
                reason: "too many logins from your network; wait a minute".into(),
            },
        }]
    }

    #[allow(clippy::too_many_arguments)]
    fn on_hello(
        &mut self,
        from: SocketAddr,
        protocol: u16,
        identity: &str,
        public_key: &[u8; 32],
        port: Option<&str>,
        version: Option<GameVersion>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let Ok(identity) = identity.parse::<PlatformId>() else {
            return vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail { reason: "that is not a valid identity".into() },
            }];
        };
        // **A `pc` identity is an account's handle**, and the only credential
        // for one is the account's password. A key staked here would be a login
        // to that account for whoever got to it first.
        if identity.platform() == Platform::Pc {
            return vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail { reason: "a pc login needs its password".into() },
            }];
        }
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
        self.challenges
            .insert(from, PendingLogin { challenge, key, port, protocol, version, at: now });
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
        let Some(PendingLogin { challenge, key, port, protocol, version, .. }) =
            self.challenges.take(&from)
        else {
            return vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail { reason: "say hello first".into() },
            }];
        };
        if let Some(refusal) = self.too_many_from(from, &challenge.identity) {
            return refusal;
        }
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
                match self.try_rebind(from, &challenge, &key, signature, now) {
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
        if !self.logins.spend(network_of(from.ip()), now) {
            return Self::too_often(from);
        }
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
            version,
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
        from: SocketAddr,
        challenge: &Challenge,
        key: &PublicKey,
        signature: &[u8; 64],
        now: Instant,
    ) -> Option<Outcome> {
        // The same check a first claim gets: a mismatch skipped the signature.
        challenge.verify(key, signature, None, SystemTime::now()).ok()?;
        // Not written for a login that is about to be refused.
        if !self.logins.has(&network_of(from.ip()), now) {
            return None;
        }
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

    /// **The end of the `pc` build's login.** No public key and nothing signed
    /// -- the account's password is the credential, checked
    /// fresh right here exactly as the website checks it, so a wrong guess
    /// costs the same Argon2 verification whether or not the username exists
    /// (`Db::verify_password_login`). A desktop identity's namespace is the
    /// account's own handle -- see `docs/identity.md` -- so there is no key to
    /// stake and no link code to type: a successful password check *is* the
    /// link, every time.
    ///
    /// `checked` is [`PasswordLogin::check`]'s answer, which the control port
    /// waits for without holding this server.
    pub fn finish_password_login(
        &mut self,
        from: SocketAddr,
        login: &PasswordLogin,
        checked: Checked,
        now: Instant,
    ) -> Vec<Outgoing> {
        let protocol = login.protocol;
        let version = GameVersion::read(&login.version);
        let (account, port) = match checked {
            Checked::Right { account, port } => (account, port),
            Checked::Refused(reason) => {
                return vec![Outgoing {
                    to: from,
                    msg: ServerMsg::AuthFail { reason: reason.into() },
                }];
            }
            Checked::Failed(e) => {
                tracing::error!(error = %e, "verifying a pc login");
                return Self::error(from, "the server could not verify that login");
            }
        };
        // A stored handle was validated by `Handle::new` when the account was
        // registered, and that charset is a subset of what a `pc` id accepts,
        // so this can never fail.
        let identity = PlatformId::new(Platform::Pc, account.handle.folded())
            .expect("a registered account handle is always a valid pc identity");
        if let Some(refusal) = self.too_many_from(from, &identity) {
            return refusal;
        }
        if !self.logins.spend(network_of(from.ip()), now) {
            return Self::too_often(from);
        }
        let port = Port::for_login(Platform::Pc, Some(&port));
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
            version,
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
    /// already played. **The place it holds as a guest carries over**, since a
    /// console that changed networks logs in again in the middle of a game.
    #[allow(clippy::too_many_arguments)]
    fn finish_login(
        &mut self,
        from: SocketAddr,
        identity: PlatformId,
        port: Port,
        protocol: u16,
        version: Option<GameVersion>,
        display_name: String,
        account_handle: Option<String>,
        first_claim: bool,
        key_fingerprint: Option<String>,
        now: Instant,
    ) -> Vec<Outgoing> {
        let mut token = [0u8; TOKEN_LEN];
        rand::thread_rng().fill_bytes(&mut token);
        let mut joined = None;
        if let Some(mut peer) = self.peers.token_of(&identity).and_then(|t| self.peers.remove(&t)) {
            Self::flush_playtime(&self.db, &mut peer);
            joined = peer.joined;
        }
        // Its session is reached where it is now, from this moment rather than
        // from its next keepalive.
        self.directory.touch(&identity, from, now);
        // And so does its end of a relay, which only takes it from where it has
        // logged in.
        if let Some(hosted) = self.directory.by_host(&identity) {
            self.relay.move_side(hosted.id, relay::Side::Host, from.ip());
        }
        if let Some(session) = joined {
            if self.relay.get(session).is_some_and(|a| a.guest == identity) {
                self.relay.move_side(session, relay::Side::Guest, from.ip());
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
                version,
                display_name: display_name.clone(),
                addr: from,
                last_seen: now,
                hidden: false,
                joined,
                last_play_ping: None,
                world: None,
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

    /// Refreshes a peer's port and returns who it is, or produces the refusal.
    ///
    /// **A token moves a login to another port and never to another address.**
    /// A NAT that forgets a mapping gives the console a new port on the same
    /// address, and that is followed. An address is whatever the sender writes
    /// in the datagram, so following one would let anybody with a login -- a
    /// key pair -- have this server send a stranger its longest replies, and
    /// send the stranger every guest of a session. A console really on another
    /// network is refused once, logs in again as they all do, and proves the
    /// new address by answering the challenge sent there.
    fn touch(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        now: Instant,
    ) -> Result<PlatformId, Vec<Outgoing>> {
        let Some(peer) = self.peers.get_mut(token).filter(|p| p.addr.ip() == from.ip()) else {
            return Err(vec![Outgoing {
                to: from,
                msg: ServerMsg::AuthFail { reason: LOGIN_EXPIRED.into() },
            }]);
        };
        peer.addr = from;
        peer.last_seen = now;
        let identity = peer.identity.clone();
        self.directory.touch(&identity, from, now);
        Ok(identity)
    }

    /// Gives back the place a console holds as a guest, wherever it is, and the
    /// relay it was playing through.
    fn leave(&mut self, token: &[u8; TOKEN_LEN]) {
        let Some(peer) = self.peers.get_mut(token) else {
            return;
        };
        let Some(session) = peer.joined.take() else {
            return;
        };
        let identity = peer.identity.clone();
        self.directory.remove_player(session, &identity);
        if self.relay.get(session).is_some_and(|a| a.guest == identity) {
            self.relay.release(session);
        }
        self.attempts.remove(&(session, identity));
    }

    /// Ends whatever login an identity has, for when the credential behind it
    /// stopped being good, or its console said goodbye. Its seconds are written first.
    pub fn end_login(&mut self, identity: &PlatformId) {
        if let Some(token) = self.peers.token_of(identity) {
            self.leave(&token);
            if let Some(mut peer) = self.peers.remove(&token) {
                Self::flush_playtime(&self.db, &mut peer);
            }
        }
        self.close_hosted(identity);
    }

    fn close_hosted(&mut self, host: &PlatformId) {
        if let Some(session) = self.directory.close_for_host(host) {
            self.relay.release(session.id);
            self.attempts.retain(|(id, _), _| *id != session.id);
        }
    }

    /// **From the address the login is at, like everything else said with a
    /// token**, and by the token rather than the identity: one that arrives late
    /// must not end the login that came after it. Never answered, or a goodbye
    /// that was sent for a login already gone would be.
    fn on_goodbye(&mut self, from: SocketAddr, token: &[u8; TOKEN_LEN]) -> Vec<Outgoing> {
        let identity = self
            .peers
            .get(token)
            .filter(|p| p.addr.ip() == from.ip())
            .map(|p| p.identity.clone());
        if let Some(identity) = identity {
            self.end_login(&identity);
        }
        Vec::new()
    }

    fn on_set_status(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        shown: bool,
        now: Instant,
    ) -> Vec<Outgoing> {
        if let Err(out) = self.touch(from, token, now) {
            return out;
        }
        if let Some(peer) = self.peers.get_mut(token) {
            peer.hidden = !shown;
        }
        vec![Outgoing { to: from, msg: ServerMsg::StatusSet { shown } }]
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
    /// the seconds of the one who is logged in. Nor does `world`, which is for
    /// the player's friends to see: a second in singleplayer is a second.
    fn on_still_playing(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        world: Option<WorldKind>,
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
        peer.world = world;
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
        if !self.hosts.spend(identity.clone(), now) {
            return Vec::new();
        }
        let (host_name, version) = self
            .peer(token)
            .map(|p| (p.display_name.clone(), p.version.clone()))
            .unwrap_or_default();
        match self.directory.open(
            identity.clone(), host_name, world_name, game, version, max_players, locked, from,
            local_addr, now,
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

    /// **From a host this closes its world, and from a guest it is leaving
    /// one**: the consoles send it for both.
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
        self.leave(token);
        self.close_hosted(&identity);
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
        let version = self.peer(token).and_then(|p| p.version.as_ref());
        let sessions = self
            .directory
            .browsable(game, &identity)
            .into_iter()
            // One it could not play in is not worth a row. So the list needs no
            // column for the version either.
            .filter(|s| play_together(s.version.as_ref(), version))
            // No more than are sent: counting the people in one costs a look
            // at each of its players.
            .take(MAX_SESSIONS)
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
        if !self.joins.spend(joiner.clone(), now) {
            return Vec::new();
        }
        let network = network_of(from.ip());
        // **Before the code is looked at**, or a guess that is right would still
        // be told apart from the others.
        if join_code.is_some() && !self.wrong_codes.has(&network, now) {
            return Self::error(from, TOO_MANY_WRONG_CODES);
        }
        let target = match join_code {
            Some(code) => {
                let found = self.directory.by_code(code).map(|s| s.id);
                if found.is_none() {
                    self.wrong_codes.spend(network, now);
                }
                found
            }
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

        // Told apart from "no such session", because the player was given a code
        // that is right.
        let version = self.peer(token).and_then(|p| p.version.as_ref());
        if !play_together(session.version.as_ref(), version) {
            let named = |v: Option<&GameVersion>| v.map(ToString::to_string).unwrap_or_default();
            return Self::error(
                from,
                format!(
                    "that world is on {}, and you play {}",
                    named(session.version.as_ref()),
                    named(version)
                ),
            );
        }

        let Some(host_peer) = self.peers.of(&session.host).cloned() else {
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

        // A console is a guest in one world, so asking for another is leaving
        // the one it is in.
        if self.peer(token).is_some_and(|p| p.joined != Some(target)) {
            self.leave(token);
        }
        if let Some(peer) = self.peers.get_mut(token) {
            peer.joined = Some(target);
        }
        let _ = self.directory.add_player(target, joiner.clone());
        let _ = self.db.bump_stat(&joiner, StatColumn::SessionsJoined, 1);
        self.attempts.insert((target, joiner), Attempt::new(target, now));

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
        let (side, guest) = if session.host == identity {
            // A host names the session and not the guest. With two trying at
            // once its word could be about either, so it settles neither: the
            // guests report for themselves, and the clock does otherwise.
            let mut trying = self.attempts.keys().filter(|(id, _)| *id == session_id);
            let (Some((_, guest)), None) = (trying.next(), trying.next()) else {
                return Vec::new();
            };
            (Side::Host, guest.clone())
        } else {
            (Side::Guest, identity.clone())
        };
        // **Keyed by who was introduced**, so a console that was not has no
        // attempt to settle. Session ids are counted up from one, and any login
        // could otherwise answer for all of them.
        let key = (session_id, guest);
        let Some(attempt) = self.attempts.get_mut(&key) else {
            return Vec::new();
        };
        attempt.report(side, connected);
        match attempt.state(now) {
            PunchState::Punching => Vec::new(),
            PunchState::Direct => {
                self.attempts.remove(&key);
                let _ = self.db.bump_stat(&identity, StatColumn::DirectLinks, 1);
                tracing::debug!(session_id, "direct link");
                Vec::new()
            }
            PunchState::Failed => {
                self.attempts.remove(&key);
                self.fall_back_to_relay(session_id, &key.1, now)
            }
        }
    }

    /// The punch failed -- almost always symmetric or carrier-grade NAT on one
    /// side. Allocate a relay and tell both ends where to send.
    ///
    /// **When there is no relay to give, the guest is told so.** It is waiting
    /// on a link that is not coming, and silence here left a console on
    /// "Connecting..." until its own timeout blamed the server. It is not coming
    /// in either, so its place goes back.
    fn fall_back_to_relay(
        &mut self,
        session_id: u64,
        guest: &PlatformId,
        now: Instant,
    ) -> Vec<Outgoing> {
        let Some(session) = self.directory.get(session_id).cloned() else {
            return Vec::new();
        };
        let Some(guest_token) = self.peers.token_of(guest) else {
            return Vec::new();
        };
        let Some(guest_addr) =
            self.peer(&guest_token).filter(|p| p.joined == Some(session_id)).map(|p| p.addr)
        else {
            return Vec::new();
        };
        let refuse = |this: &mut Self, reason: &str| -> Vec<Outgoing> {
            this.leave(&guest_token);
            Self::error(guest_addr, reason)
        };

        if !self.relay_enabled {
            tracing::info!(session_id, "punch failed and relaying is off");
            return refuse(self, "could not reach the host, and this server does not relay");
        }
        // Checked before allocating, so a server missing it does not fill its
        // relay table with allocations nobody was told about.
        let Some(relay_addr) = self.relay_public else {
            tracing::error!("relay_public_addr is not configured");
            return refuse(self, "could not reach the host, and this server's relay is not set up");
        };
        // **A session has one relay, and whoever is playing through it keeps
        // it.** Allocating again takes the tokens in use with it, so a second
        // guest whose punch failed -- or who said it did -- would end the
        // first one's game.
        if self.relay.get(session_id).is_some_and(|a| a.guest != *guest && !a.is_expired(now)) {
            return refuse(self, "could not reach the host, and its relay is in use");
        }
        let Some(host_addr) = self.peers.of(&session.host).map(|p| p.addr) else {
            return refuse(self, "the host is not connected");
        };
        let allocated = self.relay.allocate(
            session_id,
            host_addr.ip(),
            guest.clone(),
            guest_addr.ip(),
            now,
        );
        let (host_token, guest_token) = match allocated {
            Ok((_, host, guest)) => (host, guest),
            Err(e) => {
                tracing::warn!(session_id, error = %e, "cannot relay");
                return refuse(self, match e {
                    RelayError::AtCapacity => "could not reach the host, and the relay is full",
                    RelayError::TooManyFromOne => {
                        "could not reach the host, and too many relayed games share its address or yours"
                    }
                });
            }
        };

        let _ = self.db.bump_stat(&session.host, StatColumn::RelayedLinks, 1);
        tracing::info!(session_id, "falling back to the relay");

        [(host_addr, host_token), (guest_addr, guest_token)]
            .into_iter()
            .map(|(to, token)| Outgoing {
                to,
                msg: ServerMsg::RelayAllocated { session_id, relay: relay_addr, token },
            })
            .collect()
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

    /// The account behind a login, for what only an account has. **Read each
    /// time**, because a console is linked on the website while it is logged in
    /// here. A console that asks too often gets no answer, and asks again.
    fn account_asking(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        now: Instant,
    ) -> Result<AccountId, Vec<Outgoing>> {
        let identity = self.touch(from, token, now)?;
        if !self.friend_asks.spend(identity.clone(), now) {
            return Err(Vec::new());
        }
        match self.db.identity(&identity) {
            Ok(Some(Identity { account: Some(account), .. })) => Ok(account),
            Ok(_) => Err(Self::error(from, "link this console to an account to have friends")),
            Err(e) => Err(Self::error(from, friends::reason(&e))),
        }
    }

    /// **The whole list is made and then mostly not sent**: a console that holds
    /// it already is told so, whoever came online in between included, and that
    /// is what makes asking often cheap for it.
    fn on_ask_friends(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        known: u32,
        first: u8,
        now: Instant,
    ) -> Vec<Outgoing> {
        let account = match self.account_asking(from, token, now) {
            Ok(account) => account,
            Err(out) => return out,
        };
        let list = match friends::list(&self.db, account) {
            Ok(list) => list,
            Err(e) => return Self::error(from, friends::reason(&e)),
        };
        let mut rows: Vec<FriendInfo> = list
            .into_iter()
            .map(|f| {
                let presence = self.presence(&f.consoles);
                FriendInfo {
                    handle: f.player.handle,
                    name: f.player.name,
                    standing: f.standing,
                    activity: presence.activity,
                    port: presence.port.map(|p| p.tag().to_string()).unwrap_or_default(),
                    version: presence.version.map(|v| v.tag().to_string()).unwrap_or_default(),
                }
            })
            .collect();
        let Ok(state) = friends_state(&rows) else {
            return Vec::new();
        };
        let msg = if known == state {
            ServerMsg::FriendsSame { state }
        } else {
            // Within a `u8` by the limits in `friends`.
            let total = rows.len().min(u8::MAX as usize) as u8;
            let friends = rows.split_off((first as usize).min(rows.len()));
            ServerMsg::Friends { state, total, from: first, friends }
        };
        vec![Outgoing { to: from, msg }]
    }

    fn on_change_friend(
        &mut self,
        from: SocketAddr,
        token: &[u8; TOKEN_LEN],
        name: &str,
        add: bool,
        now: Instant,
    ) -> Vec<Outgoing> {
        let account = match self.account_asking(from, token, now) {
            Ok(account) => account,
            Err(out) => return out,
        };
        let changed = if add {
            friends::find_one(&self.db, name)
                .and_then(|p| Ok((friends::add(&self.db, account, p.id)?, p)))
        } else {
            // By username only: a console removes a row it was sent.
            friends::by_handle(&self.db, name)
                .and_then(|p| p.ok_or_else(|| friends::FriendError::Nobody.into()))
                .and_then(|p| {
                    friends::remove(&self.db, account, p.id)?;
                    Ok((Standing::None, p))
                })
        };
        match changed {
            Ok((standing, p)) => vec![Outgoing {
                to: from,
                msg: ServerMsg::FriendStanding { handle: p.handle, name: p.name, standing },
            }],
            Err(e) => Self::error(from, friends::reason(&e)),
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
        // The place in a session goes with the login. **Not the relay**: that
        // has an idle clock of its own, and a game still crossing it is a game.
        let gone: Vec<[u8; TOKEN_LEN]> = self
            .peers
            .iter()
            .filter(|(_, p)| now.duration_since(p.last_seen) > PEER_TIMEOUT)
            .map(|(token, _)| *token)
            .collect();
        for token in gone {
            if let Some(Peer { identity, joined: Some(session), .. }) = self.peers.remove(&token) {
                self.directory.remove_player(session, &identity);
            }
        }
        self.challenges.sweep(now);
        self.logins.sweep(now);
        self.friend_asks.sweep(now);
        self.joins.sweep(now);
        self.hosts.sweep(now);
        self.wrong_codes.sweep(now);
        self.desktop.sweep(now);
        self.directory.sweep(now);
        self.relay.sweep(now);

        let settled: Vec<(u64, PlatformId)> = self
            .attempts
            .iter()
            .filter(|(_, a)| a.is_settled(now))
            .map(|(key, _)| key.clone())
            .collect();
        let mut out = Vec::new();
        for key in settled {
            let failed = self
                .attempts
                .get(&key)
                .map(|a| a.state(now) == PunchState::Failed)
                .unwrap_or(false);
            self.attempts.remove(&key);
            if failed {
                out.extend(self.fall_back_to_relay(key.0, &key.1, now));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `Hello` can carry any source address, so what is kept for them must
    /// not grow with how many are sent.
    #[test]
    fn a_flood_of_hellos_is_kept_to_a_bound_and_the_newest_still_answer() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let key = PublicKey::from_bytes(key.verifying_key().as_bytes()).unwrap();
        let identity: PlatformId = "wiiu:0123456789".parse().unwrap();
        let mut challenges = Challenges::default();
        let mut ask = |n: u32, at: Instant| {
            let from = SocketAddr::from((n.to_be_bytes(), 9));
            let challenge = Challenge::issue(identity.clone(), SystemTime::now());
            let port = Port::for_login(Platform::Cafe, None);
            challenges.insert(from, PendingLogin { challenge, key, port, protocol: 8, version: None, at });
            (challenges.by_addr.len(), challenges.order.len())
        };
        // The same address over and over is held to it too.
        for n in 0..MAX_CHALLENGES as u32 + 500 {
            ask(n, now);
            let (held, queued) = ask(7, now);
            assert!(held <= MAX_CHALLENGES && queued <= MAX_CHALLENGES);
        }
        let newest = SocketAddr::from(((MAX_CHALLENGES as u32 + 499).to_be_bytes(), 9));
        assert!(challenges.take(&newest).is_some());
        challenges.sweep(now + CHALLENGE_SWEEP + Duration::from_secs(1));
        assert!(challenges.by_addr.is_empty() && challenges.order.is_empty());
    }
}
