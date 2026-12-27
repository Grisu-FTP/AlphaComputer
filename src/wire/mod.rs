//! The packets a console and AlphaComputer exchange.
//!
//! **Big-endian, no length prefix on the datagram itself** -- UDP already
//! delivers a whole frame or none of it, so framing is the transport's job and
//! not ours. The shape deliberately echoes `core/net/link.hpp` in 3DAlpha: this
//! is a control channel, it is small, and it must be decodable by a C++ reader
//! on an ARM11 without an allocator in the hot path.
//!
//! **Nothing here carries world data.** The largest message is a session list.
//! Once two consoles are introduced they talk to each other, and this server
//! stops being in the path -- unless a relay was needed, which is a different
//! socket and a different module. A shared world is the same: its own TCP port,
//! in `transfer`.

pub mod codec;
pub mod msg;

pub use codec::{Reader, Writer, WireError};
pub use msg::{ClientMsg, ServerMsg, MsgId};

/// Bumped when any message changes shape. A console and a server that disagree
/// refuse each other at `Hello` rather than misreading each other's bytes --
/// the same rule `link::kProtocol` follows on the console side.
///
/// 2 added `Unlink`/`Unlinked`, so that a console can leave an account from the
/// console that is on it rather than only from the website. 3 added
/// `transfer_port` to `AuthOk`, so a console learns where world sharing is --
/// and that it is off -- from the server it logged in to rather than guessing.
/// 4 added `StillPlaying`/`PlaytimeAck`, which is how playtime is counted:
/// the console says it is still in a world and the *server* decides what that
/// is worth in seconds. 5 added `HelloPassword`, the `pc` build's login: a
/// desktop identity has no Ed25519 key to stake, so it signs in with its
/// account's username and password instead, straight through and with no
/// link code. `AuthOk.key_fingerprint` became optional at the same time,
/// since that login has none to show. 6 added the port to `Hello` and
/// `HelloPassword` (see `identity::port`): one namespace has more than one
/// build now -- AlphaSwitch and AlphaSwitch² both send `switch:` -- and the
/// identity cannot say which. 7 added `PunchNowGuest`: a host is told whose
/// save the guest it is being introduced to plays. 8 added `StillPlayingWith`:
/// a console with more than one player at it says who the others are. 9 took
/// `HelloPassword` away, which carried the password as it was typed, and put
/// `AskLoginKey`, `LoginKey` and `SealedLogin` in its place. 10 added the version
/// of the game to `Hello` and `SealedLogin` (see `identity::version`),
/// `StillPlayingIn`, which says what kind of world it is, and friends. 11 added
/// `Goodbye` and `SetStatus`.
pub const PROTOCOL: u16 = 11;

/// **The oldest protocol this server still reads.** Protocol 6 changed only
/// the two `Hello`s, and only by appending a field, so a protocol-5 console is
/// read exactly as it was and filed under its console's default port.
/// Nothing is misread: the version is the first field of both `Hello`s and
/// picks their layout before anything after it is interpreted, and every
/// other message is byte-for-byte the same in both. A server older than 6
/// still refuses a protocol-6 console at `Hello`, which is the rule.
///
/// 7 changed no message at all: it added one, and only a login at
/// [`GUEST_SAVES_SINCE`] is ever sent it. 8 likewise only added one, which an
/// older console never sends: its `StillPlaying` still means one player.
///
/// 9 changed only the login of the `pc` build, which nothing had shipped with:
/// a console signs in as it did and never sees any of it.
///
/// 10 appended a field to the `Hello`s, as 6 did, and otherwise only added
/// messages: the server speaks none of them to a console that has not asked. 11
/// only added messages.
///
/// Raise it together with `PROTOCOL` the next time any message *other* than
/// the `Hello`s changes shape; a decoder that needs a login's version to read
/// a later message is a decoder this one is not.
pub const OLDEST_PROTOCOL: u16 = 5;

/// The first protocol whose `Hello`s carry a port.
pub const PORT_SINCE: u16 = 6;

/// The first protocol whose `Hello`s carry the version of the game.
pub const VERSION_SINCE: u16 = 10;

/// The first protocol a password may be sent with, and it is encrypted. **9 had
/// it too, without a version**, and nothing was ever built that sent that.
pub const SEALED_SINCE: u16 = 10;

/// The first protocol whose hosts are sent `PunchNowGuest`. An older host gets
/// a plain `PunchNow` and keeps its guests' saves by name, as it always did.
pub const GUEST_SAVES_SINCE: u16 = 7;

/// Every datagram starts with this, so a stray packet on the port is dropped
/// without being parsed. Four bytes: "ACMP".
pub const MAGIC: [u8; 4] = *b"ACMP";

/// A control datagram is never large. Well under any plausible path MTU, so
/// these are not fragmented and a lost one is a lost message rather than a
/// lost half of one.
pub const MAX_DATAGRAM: usize = 1200;
