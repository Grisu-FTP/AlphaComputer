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
/// since that login has none to show.
pub const PROTOCOL: u16 = 5;

/// Every datagram starts with this, so a stray packet on the port is dropped
/// without being parsed. Four bytes: "ACMP".
pub const MAGIC: [u8; 4] = *b"ACMP";

/// A control datagram is never large. Well under any plausible path MTU, so
/// these are not fragmented and a lost one is a lost message rather than a
/// lost half of one.
pub const MAX_DATAGRAM: usize = 1200;
