//! The transfer port's framing: `ACWT`, a `u16` version, then frames of
//! `u8 kind, u32 len, [len] payload`, big-endian.
//!
//! Control payloads (everything but `Data`) use the same codec as the control
//! port, so the console reads them with the reader it already has.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::wire::{Reader, WireError, Writer};

pub const MAGIC: [u8; 4] = *b"ACWT";

/// Separate from `wire::PROTOCOL`: the two ports are versioned by different
/// things, and a change here should not refuse consoles at `Hello` that never
/// share a world.
pub const TRANSFER_PROTOCOL: u16 = 1;

/// The largest payload either side may send. The reader's buffer is this size
/// and is allocated once per connection, before any length has been read.
pub const MAX_FRAME: usize = 64 * 1024;

/// What the server puts in one download `Data` frame. Smaller than
/// `MAX_FRAME` so the console can read with a small buffer.
pub const DOWNLOAD_CHUNK: usize = 16 * 1024;

pub const MAX_WORLD_NAME: usize = crate::wire::msg::MAX_NAME;
pub const MAX_CODE: usize = 16;
pub const MAX_REASON: usize = crate::wire::msg::MAX_REASON;

pub mod kind {
    // Console to server, first frame on a connection.
    pub const UPLOAD: u8 = 0x01;
    pub const DOWNLOAD: u8 = 0x02;
    pub const STOP: u8 = 0x03;
    // Both directions: the upload's body, and the download's.
    pub const DATA: u8 = 0x10;
    pub const END: u8 = 0x11;
    // Server to console.
    pub const CODE: u8 = 0x81;
    pub const STORED: u8 = 0x82;
    pub const FOUND: u8 = 0x83;
    pub const STOPPED: u8 = 0x84;
    pub const ERROR: u8 = 0xFF;
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("the connection closed")]
    Closed,
    #[error("a frame of {0} bytes is over the {MAX_FRAME}-byte limit")]
    TooLong(u32),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads one frame into `buf`. **The length is checked before any payload is
/// read**, and `buf` was sized by the caller, so no attacker-supplied count
/// ever sizes an allocation.
pub async fn read_frame<'b, R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &'b mut [u8],
) -> Result<(u8, &'b [u8]), FrameError> {
    let mut head = [0u8; 5];
    read_exact(r, &mut head).await?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    if len as usize > buf.len().min(MAX_FRAME) {
        return Err(FrameError::TooLong(len));
    }
    let payload = &mut buf[..len as usize];
    read_exact(r, payload).await?;
    Ok((head[0], payload))
}

async fn read_exact<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Result<(), FrameError> {
    match r.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(FrameError::Closed),
        Err(e) => Err(e.into()),
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    kind: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    debug_assert!(payload.len() <= MAX_FRAME);
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&head).await?;
    w.write_all(payload).await?;
    w.flush().await
}

/// The first frame on a connection, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Upload { token: [u8; 16], world_name: String },
    Download { token: [u8; 16], code: String },
    Stop { token: [u8; 16] },
}

impl Request {
    pub fn decode(kind: u8, payload: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(payload);
        let req = match kind {
            kind::UPLOAD => Request::Upload {
                token: r.array()?,
                world_name: r.string(MAX_WORLD_NAME)?,
            },
            kind::DOWNLOAD => Request::Download { token: r.array()?, code: r.string(MAX_CODE)? },
            kind::STOP => Request::Stop { token: r.array()? },
            other => return Err(WireError::UnknownMessage(other)),
        };
        r.finish()?;
        Ok(req)
    }

    /// The console's half, for tests and for the vectors the C++ side checks
    /// itself against.
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let mut w = Writer::new();
        let kind = match self {
            Request::Upload { token, world_name } => {
                w.bytes(token).string(world_name, MAX_WORLD_NAME);
                kind::UPLOAD
            }
            Request::Download { token, code } => {
                w.bytes(token).string(code, MAX_CODE);
                kind::DOWNLOAD
            }
            Request::Stop { token } => {
                w.bytes(token);
                kind::STOP
            }
        };
        (kind, w.finish().expect("a request is far under a datagram"))
    }
}

pub fn string_payload(s: &str, max: usize) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(s, max);
    w.finish().expect("a bounded string fits")
}

pub fn u64_payload(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

pub fn decode_string(payload: &[u8], max: usize) -> Result<String, WireError> {
    let mut r = Reader::new(payload);
    let s = r.string(max)?;
    r.finish()?;
    Ok(s)
}

pub fn decode_u64(payload: &[u8]) -> Result<u64, WireError> {
    let mut r = Reader::new(payload);
    let v = r.u64()?;
    r.finish()?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_length_over_the_limit_is_refused_before_any_payload_is_read() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[kind::DATA, 0xFF, 0xFF, 0xFF, 0xFF]).await.unwrap();
        let mut buf = vec![0u8; MAX_FRAME];
        assert!(matches!(
            read_frame(&mut b, &mut buf).await,
            Err(FrameError::TooLong(0xFFFF_FFFF))
        ));
    }

    #[tokio::test]
    async fn a_frame_cut_short_is_a_close_not_a_panic() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[kind::DATA, 0, 0, 0, 9, 1, 2]).await.unwrap();
        drop(a);
        let mut buf = vec![0u8; MAX_FRAME];
        assert!(matches!(read_frame(&mut b, &mut buf).await, Err(FrameError::Closed)));
    }

    #[test]
    fn requests_round_trip_and_trailing_bytes_are_refused() {
        for req in [
            Request::Upload { token: [7; 16], world_name: "New World".into() },
            Request::Download { token: [8; 16], code: "ABC234".into() },
            Request::Stop { token: [9; 16] },
        ] {
            let (kind, mut payload) = req.encode();
            assert_eq!(Request::decode(kind, &payload).unwrap(), req);
            payload.push(0);
            assert_eq!(Request::decode(kind, &payload), Err(WireError::Trailing));
        }
        assert_eq!(Request::decode(0x42, &[]), Err(WireError::UnknownMessage(0x42)));
    }
}
