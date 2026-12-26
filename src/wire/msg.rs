//! The message set. Every variant encodes and decodes here and nowhere else.

use std::net::SocketAddr;

use super::codec::{Reader, WireError, Writer};
use super::{MAX_DATAGRAM, OLDEST_PROTOCOL, PORT_SINCE, PROTOCOL, SEALED_SINCE};

pub const MAX_NAME: usize = 32;
pub const MAX_ID: usize = 64;
pub const MAX_REASON: usize = 128;
pub const MAX_SESSIONS: usize = 16;
pub const MAX_CANDIDATES: usize = 4;
pub const JOIN_CODE_LEN: usize = 6;
pub const LINK_CODE_LEN: usize = 8;
pub const TOKEN_LEN: usize = 16;
pub const SAVE_ID_LEN: usize = 16;
/// The consoles an introduction may name as one account's. Above
/// `identity::account::MAX_LINKED_IDENTITIES` plus the account's own `pc` row.
pub const MAX_ACCOUNT_CONSOLES: usize = 16;
/// Long enough for any password `identity::password` will hash -- see its
/// `MAX_LEN` -- while keeping a login datagram nowhere near `MAX_DATAGRAM`.
/// A player typing more than this into a game client is not the case this
/// bound is for.
pub const MAX_PASSWORD: usize = 128;
/// What a `LoginKey` hands out and a `SealedLogin` brings back.
pub const COOKIE_LEN: usize = 16;
/// The encrypted part of a `SealedLogin`: a handle, a password and a port at their
/// longest, filled up to 200, and the 16 bytes that show it was not touched.
/// **One size for all of them.** See `identity::sealed`.
pub const SEALED_LEN: usize = 200 + SEALED_OVERHEAD;
pub const SEALED_OVERHEAD: usize = 16;
/// Zeroes at the end of an `AskLoginKey`, which make it as long as its answer: it
/// is answered to whatever address it says it came from.
const ASK_PADDING: usize = 46;
/// The players one console may name beside its first. A console seats three at
/// most today; the rest is room for a port that seats more.
pub const MAX_BESIDE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgId {
    Hello = 0x01,
    Challenge = 0x02,
    Auth = 0x03,
    AuthOk = 0x04,
    AuthFail = 0x05,
    // 0x06 was `HelloPassword`, protocols 5 to 8: the password as it was typed.
    // Not to be used again.
    /// The `pc` build's login, in three messages. **No Ed25519 key**: a desktop
    /// identity has nothing else to stake, so its account's password is the
    /// credential, and it is encrypted on the way. Protocol 9. See
    /// `identity::sealed`.
    AskLoginKey = 0x07,
    LoginKey = 0x08,
    SealedLogin = 0x09,
    Keepalive = 0x10,
    KeepaliveAck = 0x11,
    StillPlaying = 0x12,
    PlaytimeAck = 0x13,
    StillPlayingWith = 0x14,
    HostSession = 0x20,
    SessionOpened = 0x21,
    CloseSession = 0x22,
    ListSessions = 0x24,
    SessionList = 0x25,
    JoinRequest = 0x26,
    PunchNow = 0x27,
    PunchResult = 0x28,
    RelayAllocated = 0x29,
    RequestLinkCode = 0x2A,
    LinkCode = 0x2B,
    Unlink = 0x2C,
    Unlinked = 0x2D,
    /// `PunchNow` as a protocol-7 host gets it: the same fields, then whose
    /// save the guest plays. **An id of its own rather than a longer
    /// `PunchNow`**, so the id alone decides the layout and an older host is
    /// still sent the message it can read.
    PunchNowGuest = 0x2E,
    Error = 0xFF,
}

impl MsgId {
    fn from_u8(v: u8) -> Result<Self, WireError> {
        use MsgId::*;
        Ok(match v {
            0x01 => Hello,
            0x02 => Challenge,
            0x03 => Auth,
            0x04 => AuthOk,
            0x05 => AuthFail,
            0x07 => AskLoginKey,
            0x08 => LoginKey,
            0x09 => SealedLogin,
            0x10 => Keepalive,
            0x11 => KeepaliveAck,
            0x12 => StillPlaying,
            0x13 => PlaytimeAck,
            0x14 => StillPlayingWith,
            0x20 => HostSession,
            0x21 => SessionOpened,
            0x22 => CloseSession,
            0x24 => ListSessions,
            0x25 => SessionList,
            0x26 => JoinRequest,
            0x27 => PunchNow,
            0x28 => PunchResult,
            0x29 => RelayAllocated,
            0x2A => RequestLinkCode,
            0x2B => LinkCode,
            0x2C => Unlink,
            0x2D => Unlinked,
            0x2E => PunchNowGuest,
            0xFF => Error,
            other => return Err(WireError::UnknownMessage(other)),
        })
    }
}

/// One way a peer might be reachable. **The LAN address is sent as well as the
/// reflexive one** so that two consoles on the same wireless network connect
/// directly instead of hairpinning out to the internet and back -- which many
/// home routers refuse to do at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub kind: CandidateKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CandidateKind {
    /// The address the peer believes it has locally.
    Local = 0,
    /// The address this server saw the peer's packets come from.
    Reflexive = 1,
}

impl CandidateKind {
    fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(CandidateKind::Local),
            1 => Ok(CandidateKind::Reflexive),
            other => Err(WireError::BadEnum(other)),
        }
    }
}

fn write_candidate(w: &mut Writer, c: &Candidate) {
    w.u8(c.kind as u8).addr(c.addr);
}

fn read_candidate(r: &mut Reader) -> Result<Candidate, WireError> {
    let kind = CandidateKind::from_u8(r.u8()?)?;
    Ok(Candidate { addr: r.addr()?, kind })
}

/// What a host files a guest's save under. Random, and opaque to everybody but
/// this server: see docs/identity.md, "Save ids".
pub type SaveId = [u8; SAVE_ID_LEN];

/// Whose save a guest plays in somebody else's world.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveProfile {
    /// The console itself, which is what it plays under while it is on no
    /// account.
    pub console: SaveId,
    pub account: Option<AccountSave>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSave {
    pub save_id: SaveId,
    /// Every console on the account, the guest's own included. **The host needs
    /// them all**: the account's save starts as the newest one any of them left
    /// there, and that need not be the console that happens to join first.
    pub consoles: Vec<SaveId>,
}

fn write_save_profile(w: &mut Writer, p: &SaveProfile) {
    w.bytes(&p.console).bool(p.account.is_some());
    if let Some(account) = &p.account {
        let shown = account.consoles.len().min(MAX_ACCOUNT_CONSOLES);
        w.bytes(&account.save_id).u8(shown as u8);
        for console in &account.consoles[..shown] {
            w.bytes(console);
        }
    }
}

fn read_save_profile(r: &mut Reader) -> Result<SaveProfile, WireError> {
    let console = r.array()?;
    let account = if r.bool()? {
        Some(AccountSave {
            save_id: r.array()?,
            consoles: r.list(MAX_ACCOUNT_CONSOLES, |r| r.array())?,
        })
    } else {
        None
    };
    Ok(SaveProfile { console, account })
}

/// A session as it appears in the browser list. Deliberately small: this is a
/// directory entry, not a world.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: u64,
    pub join_code: String,
    pub host_name: String,
    pub world_name: String,
    /// Which port -- `3ds`, `wiiu`, `switch`. Cross-play is allowed, but a player should
    /// see what they are joining.
    pub game: String,
    /// Everybody in the world, the players beside each console's first
    /// included. **May be more than `max_players`**, which counts consoles.
    pub players: u8,
    pub max_players: u8,
    pub locked: bool,
}

fn write_session(w: &mut Writer, s: &SessionInfo) {
    w.u64(s.id)
        .string(&s.join_code, JOIN_CODE_LEN)
        .string(&s.host_name, MAX_NAME)
        .string(&s.world_name, MAX_NAME)
        .string(&s.game, MAX_NAME)
        .u8(s.players)
        .u8(s.max_players)
        .bool(s.locked);
}

/// Somebody playing on a console beside its first player, in split screen.
/// **A name and nothing else**: they have no login, so this server has no
/// identity for them, credits them no time and stores nothing about them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beside {
    pub name: String,
    /// Playing as a guest of the first player's, on a profile that exists on
    /// that console only. False is somebody with a user of their own there.
    pub guest: bool,
}

fn write_beside(w: &mut Writer, beside: &[Beside]) {
    let shown = beside.len().min(MAX_BESIDE);
    w.u8(shown as u8);
    for b in &beside[..shown] {
        w.string(&b.name, MAX_NAME).bool(b.guest);
    }
}

fn read_beside(r: &mut Reader) -> Result<Vec<Beside>, WireError> {
    r.list(MAX_BESIDE, |r| Ok(Beside { name: r.string(MAX_NAME)?, guest: r.bool()? }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMsg {
    Hello {
        protocol: u16,
        identity: String,
        public_key: [u8; 32],
        /// Which build is logging in (`identity::port`). Present from
        /// [`PORT_SINCE`]; `None` is an older console, which named none.
        port: Option<String>,
    },
    Auth {
        signature: [u8; 64],
        platform_name: Option<String>,
    },
    /// The `pc` build's first message. Answered with a `LoginKey`.
    AskLoginKey {
        protocol: u16,
        /// An X25519 key made for this one login.
        client: [u8; 32],
    },
    /// **The `pc` build's login itself.** The account's password is the
    /// credential, checked exactly as `verify_password_login` checks it on the
    /// website, and the reply is `AuthOk` or `AuthFail`. The handle, the password
    /// and the port are inside `sealed`: see `identity::sealed`.
    SealedLogin {
        protocol: u16,
        client: [u8; 32],
        cookie: [u8; COOKIE_LEN],
        sealed: [u8; SEALED_LEN],
    },
    Keepalive {
        token: [u8; TOKEN_LEN],
    },
    /// **"I am in a world right now."** Sent every few seconds while the player
    /// is actually playing, which is what separates playtime from sitting in
    /// the online menu -- a `Keepalive` says the console is reachable, this
    /// says it is being played.
    ///
    /// It carries no duration, and that is the point: **the server times it.**
    /// A console cannot ask to be credited an hour, because nothing it sends
    /// says how long. See `Rendezvous::on_still_playing`.
    StillPlaying {
        token: [u8; TOKEN_LEN],
    },
    /// **`StillPlaying` from a console with more than one player at it**, sent
    /// in its place and worth exactly the same. Protocol 8.
    ///
    /// The whole list every time rather than who came and who went: a lost
    /// datagram is then put right by the next one, and a plain `StillPlaying`
    /// says that nobody is beside the first player any more.
    StillPlayingWith {
        token: [u8; TOKEN_LEN],
        beside: Vec<Beside>,
    },
    HostSession {
        token: [u8; TOKEN_LEN],
        world_name: String,
        game: String,
        max_players: u8,
        locked: bool,
        local_addr: Option<SocketAddr>,
    },
    CloseSession {
        token: [u8; TOKEN_LEN],
    },
    ListSessions {
        token: [u8; TOKEN_LEN],
        game: Option<String>,
    },
    JoinRequest {
        token: [u8; TOKEN_LEN],
        /// Either a code typed by the player or an id picked from the list.
        join_code: Option<String>,
        session_id: u64,
        local_addr: Option<SocketAddr>,
    },
    /// Whether the hole punch worked. **The server needs to be told**, because
    /// it cannot observe a direct link it is not part of, and a failure is what
    /// triggers the relay.
    PunchResult {
        token: [u8; TOKEN_LEN],
        session_id: u64,
        connected: bool,
    },
    RequestLinkCode {
        token: [u8; TOKEN_LEN],
    },
    /// **Leave the account this console is linked to.** The console already
    /// passed the Ed25519 challenge, so the token is the whole authorisation:
    /// it proves possession of the console whose binding is being removed, and
    /// a console can only ever remove its own.
    Unlink {
        token: [u8; TOKEN_LEN],
    },
}

/// The first field of both `Hello`s, checked before anything after it is read.
/// See [`OLDEST_PROTOCOL`] for why more than one version is accepted.
fn read_protocol(r: &mut Reader) -> Result<u16, WireError> {
    let protocol = r.u16()?;
    if !(OLDEST_PROTOCOL..=PROTOCOL).contains(&protocol) {
        return Err(WireError::ProtocolMismatch { ours: PROTOCOL, theirs: protocol });
    }
    Ok(protocol)
}

/// The same for the password login, which has only one layout.
fn read_sealed_protocol(r: &mut Reader) -> Result<u16, WireError> {
    let protocol = read_protocol(r)?;
    if protocol < SEALED_SINCE {
        return Err(WireError::ProtocolMismatch { ours: PROTOCOL, theirs: protocol });
    }
    Ok(protocol)
}

/// A `Hello`'s port, which **the protocol decides the presence of**, never the
/// bytes left over: a protocol-5 `Hello` with a string after it is trailing
/// junk and refused as such, not read as a port.
fn read_port(r: &mut Reader, protocol: u16) -> Result<Option<String>, WireError> {
    if protocol >= PORT_SINCE {
        Ok(Some(r.string(MAX_NAME)?))
    } else {
        Ok(None)
    }
}

/// The encoder's half of [`read_port`]. A missing port at a protocol that
/// carries one is sent empty, which the server files as `other`.
fn write_port(w: &mut Writer, protocol: u16, port: Option<&str>) {
    if protocol >= PORT_SINCE {
        w.string(port.unwrap_or(""), MAX_NAME);
    }
}

impl ClientMsg {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut w = match self {
            ClientMsg::Hello { protocol, identity, public_key, port } => {
                let mut w = Writer::open(MsgId::Hello as u8);
                w.u16(*protocol).string(identity, MAX_ID).bytes(public_key);
                write_port(&mut w, *protocol, port.as_deref());
                w
            }
            ClientMsg::Auth { signature, platform_name } => {
                let mut w = Writer::open(MsgId::Auth as u8);
                w.bytes(signature).opt_string(platform_name.as_deref(), MAX_NAME);
                w
            }
            ClientMsg::AskLoginKey { protocol, client } => {
                let mut w = Writer::open(MsgId::AskLoginKey as u8);
                w.u16(*protocol).bytes(client).bytes(&[0; ASK_PADDING]);
                w
            }
            ClientMsg::SealedLogin { protocol, client, cookie, sealed } => {
                let mut w = Writer::open(MsgId::SealedLogin as u8);
                w.u16(*protocol).bytes(client).bytes(cookie).bytes(sealed);
                w
            }
            ClientMsg::Keepalive { token } => {
                let mut w = Writer::open(MsgId::Keepalive as u8);
                w.bytes(token);
                w
            }
            ClientMsg::StillPlaying { token } => {
                let mut w = Writer::open(MsgId::StillPlaying as u8);
                w.bytes(token);
                w
            }
            ClientMsg::StillPlayingWith { token, beside } => {
                let mut w = Writer::open(MsgId::StillPlayingWith as u8);
                w.bytes(token);
                write_beside(&mut w, beside);
                w
            }
            ClientMsg::HostSession { token, world_name, game, max_players, locked, local_addr } => {
                let mut w = Writer::open(MsgId::HostSession as u8);
                w.bytes(token)
                    .string(world_name, MAX_NAME)
                    .string(game, MAX_NAME)
                    .u8(*max_players)
                    .bool(*locked)
                    .opt_addr(*local_addr);
                w
            }
            ClientMsg::CloseSession { token } => {
                let mut w = Writer::open(MsgId::CloseSession as u8);
                w.bytes(token);
                w
            }
            ClientMsg::ListSessions { token, game } => {
                let mut w = Writer::open(MsgId::ListSessions as u8);
                w.bytes(token).opt_string(game.as_deref(), MAX_NAME);
                w
            }
            ClientMsg::JoinRequest { token, join_code, session_id, local_addr } => {
                let mut w = Writer::open(MsgId::JoinRequest as u8);
                w.bytes(token)
                    .opt_string(join_code.as_deref(), JOIN_CODE_LEN)
                    .u64(*session_id)
                    .opt_addr(*local_addr);
                w
            }
            ClientMsg::PunchResult { token, session_id, connected } => {
                let mut w = Writer::open(MsgId::PunchResult as u8);
                w.bytes(token).u64(*session_id).bool(*connected);
                w
            }
            ClientMsg::RequestLinkCode { token } => {
                let mut w = Writer::open(MsgId::RequestLinkCode as u8);
                w.bytes(token);
                w
            }
            ClientMsg::Unlink { token } => {
                let mut w = Writer::open(MsgId::Unlink as u8);
                w.bytes(token);
                w
            }
        };
        std::mem::take(&mut w).finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::open(bytes)?;
        let id = MsgId::from_u8(r.u8()?)?;
        let msg = match id {
            MsgId::Hello => {
                // Refused here rather than deeper in: a version mismatch must
                // not be parsed with this version's field layout.
                let protocol = read_protocol(&mut r)?;
                ClientMsg::Hello {
                    protocol,
                    identity: r.string(MAX_ID)?,
                    public_key: r.array::<32>()?,
                    port: read_port(&mut r, protocol)?,
                }
            }
            MsgId::Auth => ClientMsg::Auth {
                signature: r.array::<64>()?,
                platform_name: r.opt_string(MAX_NAME)?,
            },
            MsgId::AskLoginKey => {
                let protocol = read_sealed_protocol(&mut r)?;
                let client = r.array()?;
                r.array::<ASK_PADDING>()?;
                ClientMsg::AskLoginKey { protocol, client }
            }
            MsgId::SealedLogin => ClientMsg::SealedLogin {
                protocol: read_sealed_protocol(&mut r)?,
                client: r.array()?,
                cookie: r.array()?,
                sealed: r.array()?,
            },
            MsgId::Keepalive => ClientMsg::Keepalive { token: r.array()? },
            MsgId::StillPlaying => ClientMsg::StillPlaying { token: r.array()? },
            MsgId::StillPlayingWith => ClientMsg::StillPlayingWith {
                token: r.array()?,
                beside: read_beside(&mut r)?,
            },
            MsgId::HostSession => ClientMsg::HostSession {
                token: r.array()?,
                world_name: r.string(MAX_NAME)?,
                game: r.string(MAX_NAME)?,
                max_players: r.u8()?,
                locked: r.bool()?,
                local_addr: r.opt_addr()?,
            },
            MsgId::CloseSession => ClientMsg::CloseSession { token: r.array()? },
            MsgId::ListSessions => ClientMsg::ListSessions {
                token: r.array()?,
                game: r.opt_string(MAX_NAME)?,
            },
            MsgId::JoinRequest => ClientMsg::JoinRequest {
                token: r.array()?,
                join_code: r.opt_string(JOIN_CODE_LEN)?,
                session_id: r.u64()?,
                local_addr: r.opt_addr()?,
            },
            MsgId::PunchResult => ClientMsg::PunchResult {
                token: r.array()?,
                session_id: r.u64()?,
                connected: r.bool()?,
            },
            MsgId::RequestLinkCode => ClientMsg::RequestLinkCode { token: r.array()? },
            MsgId::Unlink => ClientMsg::Unlink { token: r.array()? },
            other => return Err(WireError::UnknownMessage(other as u8)),
        };
        r.finish()?;
        Ok(msg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMsg {
    Challenge {
        nonce: [u8; 32],
        /// What this server saw as the sender's address. The console shows it
        /// on the debug page and offers it as a candidate.
        reflexive: SocketAddr,
    },
    /// The answer to `AskLoginKey`: what to encrypt a password to.
    LoginKey {
        /// This server's own key, the same for as long as its database is. **A
        /// client remembers it** and sends nothing to a server that has another.
        lasting: [u8; 32],
        /// A key that is gone in minutes.
        passing: [u8; 32],
        /// Proof that the client is where it says, for it to send back.
        cookie: [u8; COOKIE_LEN],
    },
    AuthOk {
        token: [u8; TOKEN_LEN],
        display_name: String,
        account_handle: Option<String>,
        /// True when this login *created* the binding. The console shows the
        /// key fingerprint once, so a player has something to compare against
        /// if the identity is ever disputed.
        first_claim: bool,
        /// `None` for a `pc` login: there is no key to fingerprint when the
        /// password itself was the credential just checked.
        key_fingerprint: Option<String>,
        /// The TCP port world sharing listens on, on the same host the console
        /// reached this one at; 0 when this server does not share worlds.
        /// Protocol 3. See `docs/transfer.md`.
        transfer_port: u16,
    },
    AuthFail {
        reason: String,
    },
    KeepaliveAck {
        reflexive: SocketAddr,
    },
    /// The answer to `StillPlaying`. `credited_s` is what that ping was worth
    /// -- **the server's number, not the console's** -- and `total_s` is the
    /// player's lifetime seconds, across every console on their account, so a
    /// port can show "total hours played" without asking a second question.
    ///
    /// `credited_s` is zero for the first ping of a stretch, and after a gap
    /// long enough that the console was clearly not playing through it.
    PlaytimeAck {
        credited_s: u16,
        total_s: u32,
    },
    SessionOpened {
        session_id: u64,
        join_code: String,
    },
    SessionList {
        sessions: Vec<SessionInfo>,
    },
    /// Both peers get this at the same moment and start sending to each other.
    PunchNow {
        session_id: u64,
        peer_name: String,
        candidates: Vec<Candidate>,
        /// A shared secret both ends put in their punch packets, so each can
        /// tell a real peer from a stray datagram.
        punch_token: [u8; TOKEN_LEN],
        /// How long to keep trying before reporting failure.
        window_ms: u16,
        /// Whose save the peer plays, for a host that reads it (protocol 7).
        /// `None` to a guest, and to an older host; it picks the message id.
        guest: Option<SaveProfile>,
    },
    RelayAllocated {
        session_id: u64,
        relay: SocketAddr,
        token: [u8; TOKEN_LEN],
    },
    LinkCode {
        code: String,
        expires_in_s: u16,
    },
    /// The binding is gone. `display_name` is what this console is called now,
    /// which is the friend-list name it came in under -- the console shows it
    /// rather than guessing, because `resolve_display_name` is the server's
    /// rule and not the console's.
    Unlinked {
        display_name: String,
    },
    Error {
        reason: String,
    },
}

impl ServerMsg {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut w = match self {
            ServerMsg::Challenge { nonce, reflexive } => {
                let mut w = Writer::open(MsgId::Challenge as u8);
                w.bytes(nonce).addr(*reflexive);
                w
            }
            ServerMsg::LoginKey { lasting, passing, cookie } => {
                let mut w = Writer::open(MsgId::LoginKey as u8);
                w.bytes(lasting).bytes(passing).bytes(cookie);
                w
            }
            ServerMsg::AuthOk {
                token,
                display_name,
                account_handle,
                first_claim,
                key_fingerprint,
                transfer_port,
            } => {
                let mut w = Writer::open(MsgId::AuthOk as u8);
                w.bytes(token)
                    .string(display_name, MAX_NAME)
                    .opt_string(account_handle.as_deref(), MAX_NAME)
                    .bool(*first_claim)
                    .opt_string(key_fingerprint.as_deref(), 32)
                    .u16(*transfer_port);
                w
            }
            ServerMsg::AuthFail { reason } => {
                let mut w = Writer::open(MsgId::AuthFail as u8);
                w.string(reason, MAX_REASON);
                w
            }
            ServerMsg::KeepaliveAck { reflexive } => {
                let mut w = Writer::open(MsgId::KeepaliveAck as u8);
                w.addr(*reflexive);
                w
            }
            ServerMsg::PlaytimeAck { credited_s, total_s } => {
                let mut w = Writer::open(MsgId::PlaytimeAck as u8);
                w.u16(*credited_s).u32(*total_s);
                w
            }
            ServerMsg::SessionOpened { session_id, join_code } => {
                let mut w = Writer::open(MsgId::SessionOpened as u8);
                w.u64(*session_id).string(join_code, JOIN_CODE_LEN);
                w
            }
            ServerMsg::SessionList { sessions } => {
                let mut w = Writer::open(MsgId::SessionList as u8);
                // **As many as fit.** Sixteen sessions with long names are more
                // than a datagram, and a list that does not encode is a list
                // nobody gets.
                let mut rows = Writer::new();
                let mut shown = 0u8;
                for s in sessions.iter().take(MAX_SESSIONS) {
                    let mut row = Writer::new();
                    write_session(&mut row, s);
                    let row = row.finish()?;
                    if w.len() + 1 + rows.len() + row.len() > MAX_DATAGRAM {
                        break;
                    }
                    rows.bytes(&row);
                    shown += 1;
                }
                w.u8(shown).bytes(&rows.finish()?);
                w
            }
            ServerMsg::PunchNow {
                session_id,
                peer_name,
                candidates,
                punch_token,
                window_ms,
                guest,
            } => {
                let id = if guest.is_some() { MsgId::PunchNowGuest } else { MsgId::PunchNow };
                let mut w = Writer::open(id as u8);
                w.u64(*session_id).string(peer_name, MAX_NAME);
                let shown = candidates.len().min(MAX_CANDIDATES);
                w.u8(shown as u8);
                for c in &candidates[..shown] {
                    write_candidate(&mut w, c);
                }
                w.bytes(punch_token).u16(*window_ms);
                if let Some(guest) = guest {
                    write_save_profile(&mut w, guest);
                }
                w
            }
            ServerMsg::RelayAllocated { session_id, relay, token } => {
                let mut w = Writer::open(MsgId::RelayAllocated as u8);
                w.u64(*session_id).addr(*relay).bytes(token);
                w
            }
            ServerMsg::LinkCode { code, expires_in_s } => {
                let mut w = Writer::open(MsgId::LinkCode as u8);
                w.string(code, LINK_CODE_LEN).u16(*expires_in_s);
                w
            }
            ServerMsg::Unlinked { display_name } => {
                let mut w = Writer::open(MsgId::Unlinked as u8);
                w.string(display_name, MAX_NAME);
                w
            }
            ServerMsg::Error { reason } => {
                let mut w = Writer::open(MsgId::Error as u8);
                w.string(reason, MAX_REASON);
                w
            }
        };
        std::mem::take(&mut w).finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::open(bytes)?;
        let id = MsgId::from_u8(r.u8()?)?;
        let msg = match id {
            MsgId::Challenge => ServerMsg::Challenge {
                nonce: r.array()?,
                reflexive: r.addr()?,
            },
            MsgId::LoginKey => ServerMsg::LoginKey {
                lasting: r.array()?,
                passing: r.array()?,
                cookie: r.array()?,
            },
            MsgId::AuthOk => ServerMsg::AuthOk {
                token: r.array()?,
                display_name: r.string(MAX_NAME)?,
                account_handle: r.opt_string(MAX_NAME)?,
                first_claim: r.bool()?,
                key_fingerprint: r.opt_string(32)?,
                transfer_port: r.u16()?,
            },
            MsgId::AuthFail => ServerMsg::AuthFail { reason: r.string(MAX_REASON)? },
            MsgId::KeepaliveAck => ServerMsg::KeepaliveAck { reflexive: r.addr()? },
            MsgId::PlaytimeAck => ServerMsg::PlaytimeAck {
                credited_s: r.u16()?,
                total_s: r.u32()?,
            },
            MsgId::SessionOpened => ServerMsg::SessionOpened {
                session_id: r.u64()?,
                join_code: r.string(JOIN_CODE_LEN)?,
            },
            MsgId::SessionList => ServerMsg::SessionList {
                sessions: r.list(MAX_SESSIONS, |r| {
                    Ok(SessionInfo {
                        id: r.u64()?,
                        join_code: r.string(JOIN_CODE_LEN)?,
                        host_name: r.string(MAX_NAME)?,
                        world_name: r.string(MAX_NAME)?,
                        game: r.string(MAX_NAME)?,
                        players: r.u8()?,
                        max_players: r.u8()?,
                        locked: r.bool()?,
                    })
                })?,
            },
            MsgId::PunchNow | MsgId::PunchNowGuest => ServerMsg::PunchNow {
                session_id: r.u64()?,
                peer_name: r.string(MAX_NAME)?,
                candidates: r.list(MAX_CANDIDATES, read_candidate)?,
                punch_token: r.array()?,
                window_ms: r.u16()?,
                guest: match id {
                    MsgId::PunchNowGuest => Some(read_save_profile(&mut r)?),
                    _ => None,
                },
            },
            MsgId::RelayAllocated => ServerMsg::RelayAllocated {
                session_id: r.u64()?,
                relay: r.addr()?,
                token: r.array()?,
            },
            MsgId::LinkCode => ServerMsg::LinkCode {
                code: r.string(LINK_CODE_LEN)?,
                expires_in_s: r.u16()?,
            },
            MsgId::Unlinked => ServerMsg::Unlinked { display_name: r.string(MAX_NAME)? },
            MsgId::Error => ServerMsg::Error { reason: r.string(MAX_REASON)? },
            other => return Err(WireError::UnknownMessage(other as u8)),
        };
        r.finish()?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Every client message survives the round trip unchanged.
    #[test]
    fn client_messages_round_trip() {
        let cases = vec![
            ClientMsg::Hello {
                protocol: PROTOCOL,
                identity: "3ds:000123456789".into(),
                public_key: [7; 32],
                port: Some("3dalpha".into()),
            },
            ClientMsg::Hello {
                protocol: OLDEST_PROTOCOL,
                identity: "switch:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40".into(),
                public_key: [7; 32],
                port: None,
            },
            ClientMsg::Auth { signature: [9; 64], platform_name: Some("Grisu".into()) },
            ClientMsg::Auth { signature: [0; 64], platform_name: None },
            ClientMsg::AskLoginKey { protocol: PROTOCOL, client: [7; 32] },
            ClientMsg::SealedLogin {
                protocol: PROTOCOL,
                client: [7; 32],
                cookie: [6; COOKIE_LEN],
                sealed: [5; SEALED_LEN],
            },
            ClientMsg::Keepalive { token: [1; TOKEN_LEN] },
            ClientMsg::StillPlaying { token: [1; TOKEN_LEN] },
            ClientMsg::StillPlayingWith { token: [1; TOKEN_LEN], beside: two_beside() },
            ClientMsg::StillPlayingWith { token: [1; TOKEN_LEN], beside: vec![] },
            ClientMsg::HostSession {
                token: [2; TOKEN_LEN],
                world_name: "New World".into(),
                game: "3ds".into(),
                max_players: 4,
                locked: true,
                local_addr: Some(addr("192.168.1.50:7717")),
            },
            ClientMsg::CloseSession { token: [3; TOKEN_LEN] },
            ClientMsg::ListSessions { token: [4; TOKEN_LEN], game: None },
            ClientMsg::JoinRequest {
                token: [5; TOKEN_LEN],
                join_code: Some("ABC123".into()),
                session_id: 42,
                local_addr: None,
            },
            ClientMsg::PunchResult { token: [6; TOKEN_LEN], session_id: 42, connected: false },
            ClientMsg::RequestLinkCode { token: [8; TOKEN_LEN] },
            ClientMsg::Unlink { token: [9; TOKEN_LEN] },
        ];
        for case in cases {
            let bytes = case.encode().unwrap();
            assert_eq!(ClientMsg::decode(&bytes).unwrap(), case, "{case:?}");
        }
    }

    #[test]
    fn server_messages_round_trip() {
        let cases = vec![
            ServerMsg::Challenge { nonce: [3; 32], reflexive: addr("203.0.113.7:51000") },
            ServerMsg::LoginKey { lasting: [1; 32], passing: [2; 32], cookie: [3; COOKIE_LEN] },
            ServerMsg::AuthOk {
                token: [4; TOKEN_LEN],
                display_name: "Grisu".into(),
                account_handle: Some("grisu".into()),
                first_claim: true,
                key_fingerprint: Some("abcd-ef01-2345-6789".into()),
                transfer_port: 7719,
            },
            ServerMsg::AuthOk {
                token: [4; TOKEN_LEN],
                display_name: "Grisu the Builder".into(),
                account_handle: Some("Grisu".into()),
                first_claim: false,
                // A `pc` login: no key, so nothing to fingerprint.
                key_fingerprint: None,
                transfer_port: 0,
            },
            ServerMsg::AuthFail { reason: "already bound to a different key".into() },
            ServerMsg::KeepaliveAck { reflexive: addr("[2001:db8::5]:9000") },
            ServerMsg::PlaytimeAck { credited_s: 8, total_s: 123_456 },
            ServerMsg::SessionOpened { session_id: 7, join_code: "PIGLIN".into() },
            ServerMsg::SessionList {
                sessions: vec![SessionInfo {
                    id: 1,
                    join_code: "ABC123".into(),
                    host_name: "Grisu".into(),
                    world_name: "New World".into(),
                    game: "3ds".into(),
                    players: 2,
                    max_players: 4,
                    locked: false,
                }],
            },
            ServerMsg::PunchNow {
                session_id: 9,
                peer_name: "Steve#A1B2".into(),
                candidates: vec![
                    Candidate { addr: addr("192.168.1.9:7717"), kind: CandidateKind::Local },
                    Candidate { addr: addr("203.0.113.9:40000"), kind: CandidateKind::Reflexive },
                ],
                punch_token: [5; TOKEN_LEN],
                window_ms: 3000,
                guest: None,
            },
            ServerMsg::PunchNow {
                session_id: 9,
                peer_name: "Steve#A1B2".into(),
                candidates: vec![],
                punch_token: [5; TOKEN_LEN],
                window_ms: 3000,
                guest: Some(SaveProfile { console: [7; SAVE_ID_LEN], account: None }),
            },
            ServerMsg::PunchNow {
                session_id: 9,
                peer_name: "Grisu".into(),
                candidates: vec![],
                punch_token: [5; TOKEN_LEN],
                window_ms: 3000,
                guest: Some(linked_profile()),
            },
            ServerMsg::RelayAllocated {
                session_id: 9,
                relay: addr("203.0.113.1:7720"),
                token: [6; TOKEN_LEN],
            },
            ServerMsg::LinkCode { code: "K7P2M4QX".into(), expires_in_s: 600 },
            ServerMsg::Unlinked { display_name: "Steve#A1B2".into() },
            ServerMsg::Error { reason: "no such session".into() },
        ];
        for case in cases {
            let bytes = case.encode().unwrap();
            assert_eq!(ServerMsg::decode(&bytes).unwrap(), case, "{case:?}");
        }
    }

    /// A build that speaks another protocol is refused at Hello, before any
    /// field of it is interpreted.
    #[test]
    fn a_protocol_mismatch_is_refused_at_hello() {
        let mut w = Writer::open(MsgId::Hello as u8);
        w.u16(PROTOCOL + 1).string("3ds:000123456789", MAX_ID).bytes(&[0u8; 32]);
        let bytes = w.finish().unwrap();
        assert_eq!(
            ClientMsg::decode(&bytes),
            Err(WireError::ProtocolMismatch { ours: PROTOCOL, theirs: PROTOCOL + 1 })
        );
    }

    /// Too old is refused the same way as too new.
    #[test]
    fn a_protocol_older_than_the_oldest_read_is_refused_at_hello() {
        let mut w = Writer::open(MsgId::Hello as u8);
        w.u16(OLDEST_PROTOCOL - 1).string("3ds:000123456789", MAX_ID).bytes(&[0u8; 32]);
        let bytes = w.finish().unwrap();
        assert_eq!(
            ClientMsg::decode(&bytes),
            Err(WireError::ProtocolMismatch { ours: PROTOCOL, theirs: OLDEST_PROTOCOL - 1 })
        );
    }

    /// The bytes a protocol-5 console sends today, written by hand rather than
    /// by this encoder, so a change that broke them could not also "fix" the
    /// test. 3DAlpha and AlphaU are still at 5 and must keep logging in.
    #[test]
    fn a_protocol_5_console_still_logs_in_and_names_no_port() {
        let mut w = Writer::open(MsgId::Hello as u8);
        w.u16(5).string("wiiu:0123456789", MAX_ID).bytes(&[1u8; 32]);
        let bytes = w.finish().unwrap();
        assert_eq!(
            ClientMsg::decode(&bytes),
            Ok(ClientMsg::Hello {
                protocol: 5,
                identity: "wiiu:0123456789".into(),
                public_key: [1; 32],
                port: None,
            })
        );
    }

    /// The protocol says whether a port is there, not the length: a
    /// protocol-5 `Hello` with a string after it is refused, not read as one.
    #[test]
    fn a_port_on_a_protocol_that_has_none_is_trailing_junk() {
        let mut w = Writer::open(MsgId::Hello as u8);
        w.u16(5).string("switch:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40", MAX_ID).bytes(&[1u8; 32]);
        w.string("alphaswitch2", MAX_NAME);
        let bytes = w.finish().unwrap();
        assert!(ClientMsg::decode(&bytes).is_err());

        // And a protocol-6 one without it is short.
        let mut w = Writer::open(MsgId::Hello as u8);
        w.u16(6).string("switch:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40", MAX_ID).bytes(&[1u8; 32]);
        let bytes = w.finish().unwrap();
        assert!(ClientMsg::decode(&bytes).is_err());
    }

    /// The `pc` build's login follows the same rule, and has no older layout.
    #[test]
    fn a_protocol_mismatch_is_refused_at_a_password_login() {
        for id in [MsgId::AskLoginKey, MsgId::SealedLogin] {
            for theirs in [SEALED_SINCE - 1, PROTOCOL + 1] {
                let mut w = Writer::open(id as u8);
                w.u16(theirs).bytes(&[0; 300]);
                assert_eq!(
                    ClientMsg::decode(&w.finish().unwrap()),
                    Err(WireError::ProtocolMismatch { ours: PROTOCOL, theirs })
                );
            }
        }
    }

    /// Whatever a client was built to send, this server does not read a
    /// password that anybody on the way could have.
    #[test]
    fn a_password_in_the_clear_is_not_a_message() {
        let mut w = Writer::open(0x06);
        w.u16(8).string("Grisu", MAX_NAME).string("hunter2", MAX_PASSWORD).string("", MAX_NAME);
        assert_eq!(
            ClientMsg::decode(&w.finish().unwrap()),
            Err(WireError::UnknownMessage(0x06))
        );
    }

    fn two_beside() -> Vec<Beside> {
        vec![
            Beside { name: "Guest 1".into(), guest: true },
            Beside { name: "Jos\u{e9}".into(), guest: false },
        ]
    }

    /// More players than a console can seat is a refusal, before any of them
    /// is read.
    #[test]
    fn a_console_cannot_name_more_players_than_the_ceiling() {
        let mut w = Writer::open(MsgId::StillPlayingWith as u8);
        w.bytes(&[1; TOKEN_LEN]).u8(MAX_BESIDE as u8 + 1);
        for _ in 0..=MAX_BESIDE {
            w.string("Guest", MAX_NAME).bool(true);
        }
        assert!(ClientMsg::decode(&w.finish().unwrap()).is_err());
    }

    /// The list comes off the open internet like everything else.
    #[test]
    fn every_truncation_and_corruption_of_a_player_list_is_handled() {
        let full = ClientMsg::StillPlayingWith { token: [1; TOKEN_LEN], beside: two_beside() }
            .encode()
            .unwrap();
        for n in 0..full.len() {
            assert!(ClientMsg::decode(&full[..n]).is_err(), "{n} bytes");
        }
        for i in 0..full.len() {
            let mut bad = full.clone();
            bad[i] ^= 0xFF;
            let _ = ClientMsg::decode(&bad);
        }
        let mut long = full;
        long.push(0);
        assert_eq!(ClientMsg::decode(&long), Err(WireError::Trailing));
    }

    fn linked_profile() -> SaveProfile {
        SaveProfile {
            console: [7; SAVE_ID_LEN],
            account: Some(AccountSave {
                save_id: [8; SAVE_ID_LEN],
                consoles: vec![[7; SAVE_ID_LEN], [9; SAVE_ID_LEN]],
            }),
        }
    }

    /// Fuzzing the decoders with truncations of valid messages: none may panic.
    #[test]
    fn every_truncation_of_a_valid_message_is_handled() {
        let full = ServerMsg::PunchNow {
            session_id: 9,
            peer_name: "Steve".into(),
            candidates: vec![Candidate {
                addr: addr("203.0.113.9:40000"),
                kind: CandidateKind::Reflexive,
            }],
            punch_token: [5; TOKEN_LEN],
            window_ms: 3000,
            guest: Some(linked_profile()),
        }
        .encode()
        .unwrap();
        for n in 0..full.len() {
            let _ = ServerMsg::decode(&full[..n]);
            let _ = ClientMsg::decode(&full[..n]);
        }

        // And every single-byte corruption.
        for i in 0..full.len() {
            let mut bad = full.clone();
            bad[i] ^= 0xFF;
            let _ = ServerMsg::decode(&bad);
        }
    }

    #[test]
    fn a_client_cannot_be_decoded_as_a_server_message() {
        let bytes = ClientMsg::Keepalive { token: [1; TOKEN_LEN] }.encode().unwrap();
        assert!(ServerMsg::decode(&bytes).is_err());
    }

    /// An oversized session list is truncated to what fits rather than failing
    /// to encode -- a browser showing sixteen worlds is fine, a server that
    /// cannot answer at all is not.
    #[test]
    fn a_long_session_list_is_truncated_not_refused() {
        let many: Vec<SessionInfo> = (0..64)
            .map(|i| SessionInfo {
                id: i,
                join_code: "ABC123".into(),
                host_name: "Host".into(),
                world_name: "World".into(),
                game: "3ds".into(),
                players: 1,
                max_players: 4,
                locked: false,
            })
            .collect();
        let bytes = ServerMsg::SessionList { sessions: many }.encode().unwrap();
        let ServerMsg::SessionList { sessions } = ServerMsg::decode(&bytes).unwrap() else {
            panic!("wrong variant");
        };
        assert_eq!(sessions.len(), MAX_SESSIONS);
    }
}
