//! Bounds-checked big-endian reading and writing.
//!
//! **Every read is fallible and every read is checked.** This parses bytes
//! from the open internet; a decoder that can panic is a decoder that can be
//! used to stop the server.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{MAGIC, MAX_DATAGRAM};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("datagram ended mid-field")]
    Truncated,
    #[error("datagram would exceed {MAX_DATAGRAM} bytes")]
    TooLong,
    #[error("not an AlphaComputer datagram")]
    BadMagic,
    #[error("unknown message id {0:#04x}")]
    UnknownMessage(u8),
    #[error("protocol {theirs} is not protocol {ours}")]
    ProtocolMismatch { ours: u16, theirs: u16 },
    #[error("string is not valid UTF-8")]
    BadUtf8,
    #[error("string is longer than the {max} bytes this field allows")]
    StringTooLong { max: usize },
    #[error("value {0} is not valid for this field")]
    BadEnum(u8),
    #[error("trailing bytes after the message")]
    Trailing,
}

#[derive(Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Checks and consumes the magic. Returns `BadMagic` for anything else on
    /// the port, which is the common case on a public UDP socket.
    pub fn open(bytes: &'a [u8]) -> Result<Self, WireError> {
        let mut reader = Self::new(bytes);
        if reader.take(4)? != MAGIC {
            return Err(WireError::BadMagic);
        }
        Ok(reader)
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    /// Call at the end of a message. Trailing bytes mean the sender and this
    /// decoder disagree about the shape, which is worth refusing rather than
    /// ignoring.
    pub fn finish(&self) -> Result<(), WireError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(WireError::Trailing)
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Truncated)?;
        if end > self.bytes.len() {
            return Err(WireError::Truncated);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn bool(&mut self) -> Result<bool, WireError> {
        Ok(self.u8()? != 0)
    }

    pub fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    /// `u16` byte length then UTF-8. Plain UTF-8, *not* Java's modified form --
    /// this is our protocol, not Minecraft's, and the console encodes it with
    /// its own writer.
    pub fn string(&mut self, max: usize) -> Result<String, WireError> {
        let len = self.u16()? as usize;
        if len > max {
            return Err(WireError::StringTooLong { max });
        }
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| WireError::BadUtf8)
    }

    /// An optional string, as a presence byte then the string.
    pub fn opt_string(&mut self, max: usize) -> Result<Option<String>, WireError> {
        if self.bool()? {
            Ok(Some(self.string(max)?))
        } else {
            Ok(None)
        }
    }

    /// A tagged socket address: `4` then 4 bytes, or `6` then 16, then a
    /// big-endian port.
    pub fn addr(&mut self) -> Result<SocketAddr, WireError> {
        let ip = match self.u8()? {
            4 => IpAddr::V4(Ipv4Addr::from(self.array::<4>()?)),
            6 => IpAddr::V6(Ipv6Addr::from(self.array::<16>()?)),
            other => return Err(WireError::BadEnum(other)),
        };
        Ok(SocketAddr::new(ip, self.u16()?))
    }

    pub fn opt_addr(&mut self) -> Result<Option<SocketAddr>, WireError> {
        if self.bool()? {
            Ok(Some(self.addr()?))
        } else {
            Ok(None)
        }
    }

    /// A `u8`-counted list, with the count checked against a ceiling before
    /// anything is allocated. **Never reserve from an attacker's number.**
    pub fn list<T, F>(&mut self, max: usize, mut item: F) -> Result<Vec<T>, WireError>
    where
        F: FnMut(&mut Self) -> Result<T, WireError>,
    {
        let count = self.u8()? as usize;
        if count > max {
            return Err(WireError::StringTooLong { max });
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(item(self)?);
        }
        Ok(out)
    }
}

#[derive(Debug, Default)]
pub struct Writer {
    bytes: Vec<u8>,
    overflow: bool,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a datagram: magic, then the message id.
    pub fn open(id: u8) -> Self {
        let mut w = Self::default();
        w.bytes.extend_from_slice(&MAGIC);
        w.u8(id);
        w
    }

    /// The finished datagram, or `TooLong` if it outgrew a control packet.
    /// **The overflow is carried rather than panicking**, so a too-large
    /// session list is an error at the send site instead of a crash mid-encode.
    pub fn finish(self) -> Result<Vec<u8>, WireError> {
        if self.overflow || self.bytes.len() > MAX_DATAGRAM {
            return Err(WireError::TooLong);
        }
        Ok(self.bytes)
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn push(&mut self, bytes: &[u8]) {
        if self.bytes.len() + bytes.len() > MAX_DATAGRAM {
            self.overflow = true;
            return;
        }
        self.bytes.extend_from_slice(bytes);
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.push(&[v]);
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(v as u8)
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.push(&v.to_be_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.push(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.push(&v.to_be_bytes());
        self
    }

    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.push(v);
        self
    }

    /// Truncates on a UTF-8 boundary rather than splitting a character, which
    /// is the bug the console side hit when it cut Mii names for the beacon.
    pub fn string(&mut self, v: &str, max: usize) -> &mut Self {
        let mut end = v.len().min(max);
        while end > 0 && !v.is_char_boundary(end) {
            end -= 1;
        }
        let slice = &v[..end];
        self.u16(slice.len() as u16);
        self.push(slice.as_bytes());
        self
    }

    pub fn opt_string(&mut self, v: Option<&str>, max: usize) -> &mut Self {
        match v {
            Some(s) => {
                self.bool(true);
                self.string(s, max)
            }
            None => self.bool(false),
        }
    }

    pub fn addr(&mut self, v: SocketAddr) -> &mut Self {
        match v.ip() {
            IpAddr::V4(ip) => {
                self.u8(4);
                self.push(&ip.octets());
            }
            IpAddr::V6(ip) => {
                self.u8(6);
                self.push(&ip.octets());
            }
        }
        self.u16(v.port())
    }

    pub fn opt_addr(&mut self, v: Option<SocketAddr>) -> &mut Self {
        match v {
            Some(a) => {
                self.bool(true);
                self.addr(a)
            }
            None => self.bool(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_round_trip() {
        let mut w = Writer::open(0x42);
        w.u8(1).u16(0x0203).u32(0x0405_0607).u64(8).bool(true);
        let bytes = w.finish().unwrap();

        let mut r = Reader::open(&bytes).unwrap();
        assert_eq!(r.u8().unwrap(), 0x42);
        assert_eq!(r.u8().unwrap(), 1);
        assert_eq!(r.u16().unwrap(), 0x0203);
        assert_eq!(r.u32().unwrap(), 0x0405_0607);
        assert_eq!(r.u64().unwrap(), 8);
        assert!(r.bool().unwrap());
        assert_eq!(r.finish(), Ok(()));
    }

    #[test]
    fn addresses_round_trip_in_both_families() {
        for addr in [
            "192.168.1.50:7717".parse::<SocketAddr>().unwrap(),
            "[2001:db8::1]:44444".parse::<SocketAddr>().unwrap(),
        ] {
            let mut w = Writer::open(1);
            w.addr(addr).opt_addr(None).opt_addr(Some(addr));
            let bytes = w.finish().unwrap();
            let mut r = Reader::open(&bytes).unwrap();
            assert_eq!(r.u8().unwrap(), 1);
            assert_eq!(r.addr().unwrap(), addr);
            assert_eq!(r.opt_addr().unwrap(), None);
            assert_eq!(r.opt_addr().unwrap(), Some(addr));
            r.finish().unwrap();
        }
    }

    #[test]
    fn strings_round_trip_and_truncate_on_a_char_boundary() {
        let mut w = Writer::open(1);
        w.string("Grisu", 64).opt_string(None, 64);
        // A 4-byte character cut at 2 bytes must vanish, not split.
        w.string("aa\u{1F600}", 4);
        let bytes = w.finish().unwrap();

        let mut r = Reader::open(&bytes).unwrap();
        r.u8().unwrap();
        assert_eq!(r.string(64).unwrap(), "Grisu");
        assert_eq!(r.opt_string(64).unwrap(), None);
        assert_eq!(r.string(64).unwrap(), "aa");
        r.finish().unwrap();
    }

    /// The decoder faces the open internet. None of this may panic.
    #[test]
    fn hostile_input_errors_rather_than_panicking() {
        assert_eq!(Reader::open(b"nope").unwrap_err(), WireError::BadMagic);
        assert_eq!(Reader::open(b"AC").unwrap_err(), WireError::Truncated);

        let mut r = Reader::new(&[0, 1]);
        assert_eq!(r.u32(), Err(WireError::Truncated));

        // A length header that promises far more than the datagram holds.
        let mut r = Reader::new(&[0xFF, 0xFF, b'a']);
        assert_eq!(r.string(65535), Err(WireError::Truncated));

        // A length past the field's own ceiling is refused before the read.
        let mut r = Reader::new(&[0x01, 0x00, b'a']);
        assert_eq!(r.string(8), Err(WireError::StringTooLong { max: 8 }));

        // Invalid UTF-8.
        let mut r = Reader::new(&[0x00, 0x01, 0xFF]);
        assert_eq!(r.string(8), Err(WireError::BadUtf8));

        // An unknown address family.
        let mut r = Reader::new(&[9, 0, 0, 0, 0, 0, 0]);
        assert_eq!(r.addr(), Err(WireError::BadEnum(9)));
    }

    /// A list header must not be trusted to size an allocation.
    #[test]
    fn a_huge_list_count_is_refused_before_allocating() {
        let mut r = Reader::new(&[0xFF]);
        let got: Result<Vec<u8>, _> = r.list(16, |r| r.u8());
        assert_eq!(got, Err(WireError::StringTooLong { max: 16 }));
    }

    #[test]
    fn lists_round_trip() {
        let mut w = Writer::open(1);
        w.u8(3);
        for i in 0..3u8 {
            w.u16(i as u16 * 100);
        }
        let bytes = w.finish().unwrap();
        let mut r = Reader::open(&bytes).unwrap();
        r.u8().unwrap();
        let got: Vec<u16> = r.list(16, |r| r.u16()).unwrap();
        assert_eq!(got, vec![0, 100, 200]);
        r.finish().unwrap();
    }

    #[test]
    fn overflow_is_an_error_at_finish_not_a_panic() {
        let mut w = Writer::open(1);
        for _ in 0..MAX_DATAGRAM {
            w.u64(0);
        }
        assert_eq!(w.finish(), Err(WireError::TooLong));
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut w = Writer::open(1);
        w.u8(2).u8(3);
        let bytes = w.finish().unwrap();
        let mut r = Reader::open(&bytes).unwrap();
        r.u8().unwrap();
        r.u8().unwrap();
        assert_eq!(r.finish(), Err(WireError::Trailing));
    }
}
