//! World sharing: one console uploads a compressed world and hands out a code,
//! and any number of others download it with that code.
//!
//! **The bytes are opaque.** This module stores and forwards a blob. It never
//! decompresses, parses or validates a world, and nothing should make it --
//! that is the same line the relay keeps, drawn around a file instead of a
//! datagram. What the blob is and whether it is a world is the consoles'
//! business, checked by the receiver the way a local-wireless copy already is.
//!
//! **A share lives as long as its owner's login.** When the uploading console
//! stops keepalives, logs in again or asks to stop, the file is deleted.
//! Nothing here survives a restart, and nothing here is backed up.
//!
//! **The code is handed out before the first byte arrives**, so the console
//! can show it while it is still compressing. A download that starts early
//! follows the upload: it is sent what has arrived and waits for the rest.
//!
//! TCP, not the control port: a world is megabytes, and reliable ordered
//! delivery is exactly what a UDP control channel does not have. The framing
//! is in [`frame`]; the wire format is written down in `docs/transfer.md`.

pub mod conn;
pub mod frame;
pub mod store;

pub use conn::{serve, Service};
pub use store::{Limits, Store};
