//! Who a player is, before any question of who they *claim* to be.
//!
//! **The friend code is an identifier, not a credential.** libctru exposes
//! `FRD_PrincipalIdToFriendCode` and `FRD_FriendCodeToPrincipalId` as a pure,
//! reversible pair: a friend code is a 32-bit principal ID plus a checksum
//! derived from it by SHA-1. Anyone can mint a syntactically perfect friend
//! code for any principal ID in about four lines of code, and a modded console
//! running our own homebrew can report whatever it likes to this server.
//! `PS_SignRsaSha256` does not help -- it signs with a key the *caller*
//! supplies, so it attests to nothing.
//!
//! So `verify` below checks a checksum and nothing more. It rejects typos and
//! line noise. It does not, and cannot, reject a liar. The thing that actually
//! establishes identity is the Ed25519 key bound to this ID on first claim --
//! see [`crate::identity::auth`].

use std::fmt;
use std::str::FromStr;

/// Which console family an ID came from. **This is the half that makes
/// cross-play safe**: `3ds:0001-2345-6789` and `wiiu:0001-2345-6789` are two
/// different players who happen to share a number, and the namespace is part
/// of the primary key rather than something a lookup has to remember to add.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Platform {
    /// Nintendo 3DS. The ID is a 12-digit friend code.
    Ctr,
    /// Wii U. Reserved: the port does not exist yet, but the namespace does,
    /// so that adding it later cannot retroactively collide with a 3DS row.
    Cafe,
    /// A desktop build. The ID is an account handle, not a console number.
    Pc,
}

impl Platform {
    /// The prefix as it appears on the wire and in the database.
    pub const fn tag(self) -> &'static str {
        match self {
            Platform::Ctr => "3ds",
            Platform::Cafe => "wiiu",
            Platform::Pc => "pc",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "3ds" => Some(Platform::Ctr),
            "wiiu" => Some(Platform::Cafe),
            "pc" => Some(Platform::Pc),
            _ => None,
        }
    }

    /// Every namespace, so that a migration or an admin page can enumerate
    /// them without a hand-maintained second list going stale.
    pub const ALL: [Platform; 3] = [Platform::Ctr, Platform::Cafe, Platform::Pc];
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    #[error("identity has no platform prefix (expected e.g. `3ds:000123456789`)")]
    NoPrefix,
    #[error("unknown platform namespace `{0}`")]
    UnknownPlatform(String),
    #[error("a 3DS friend code is 12 digits, got {0}")]
    FriendCodeLength(usize),
    #[error("a 3DS friend code is decimal digits only")]
    FriendCodeNotNumeric,
    #[error("friend code checksum does not match its principal ID")]
    FriendCodeChecksum,
    #[error("principal ID 0 is not a real account")]
    ZeroPrincipal,
    #[error("identity is empty")]
    Empty,
    #[error("identity is longer than {max} bytes")]
    TooLong { max: usize },
    #[error("identity contains a character that is not allowed")]
    BadCharacter,
}

/// The longest a non-console identity may be. Console IDs are fixed-width and
/// far shorter; this bounds the `pc` namespace so a row cannot be used as
/// storage.
pub const MAX_ID_LEN: usize = 64;

/// A player's platform-level identity: the namespace plus the console's own
/// number, canonicalised. This is the primary key everything else hangs off.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PlatformId {
    platform: Platform,
    /// Canonical form: digits only for `3ds`, lowercase for `pc`.
    id: String,
}

impl PlatformId {
    /// Validates and canonicalises. For `3ds` this verifies the checksum, which
    /// catches a mistyped code and *nothing else* -- see the module header.
    pub fn new(platform: Platform, raw: &str) -> Result<Self, IdError> {
        let id = match platform {
            Platform::Ctr | Platform::Cafe => canonical_friend_code(raw)?,
            Platform::Pc => canonical_handle(raw)?,
        };
        Ok(Self { platform, id })
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// The principal ID a console friend code carries, or `None` for a
    /// namespace whose IDs are not friend codes.
    pub fn principal_id(&self) -> Option<u32> {
        match self.platform {
            Platform::Ctr | Platform::Cafe => {
                let n: u64 = self.id.parse().ok()?;
                Some((n & 0xFFFF_FFFF) as u32)
            }
            Platform::Pc => None,
        }
    }

    /// `3ds:000123456789`. The form stored in the database and sent on the
    /// wire -- one string, so a caller cannot pass the namespace and the ID to
    /// separate arguments and get them the wrong way round.
    pub fn canonical(&self) -> String {
        format!("{}:{}", self.platform.tag(), self.id)
    }

    /// `0001-2345-6789`, how Nintendo prints it. Display only; never a key.
    pub fn pretty(&self) -> String {
        match self.platform {
            Platform::Ctr | Platform::Cafe => {
                format!("{}-{}-{}", &self.id[0..4], &self.id[4..8], &self.id[8..12])
            }
            Platform::Pc => self.id.clone(),
        }
    }
}

impl fmt::Display for PlatformId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.platform.tag(), self.id)
    }
}

impl FromStr for PlatformId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (tag, rest) = s.split_once(':').ok_or(IdError::NoPrefix)?;
        let platform =
            Platform::from_tag(tag).ok_or_else(|| IdError::UnknownPlatform(tag.to_string()))?;
        PlatformId::new(platform, rest)
    }
}

/// Accepts `0001-2345-6789`, `0001 2345 6789` and `000123456789` alike, and
/// returns the 12-digit form.
fn canonical_friend_code(raw: &str) -> Result<String, IdError> {
    let digits: String = raw
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '_'))
        .collect();
    if digits.is_empty() {
        return Err(IdError::Empty);
    }
    if digits.len() != 12 {
        return Err(IdError::FriendCodeLength(digits.len()));
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IdError::FriendCodeNotNumeric);
    }
    let value: u64 = digits.parse().map_err(|_| IdError::FriendCodeNotNumeric)?;
    let principal = (value & 0xFFFF_FFFF) as u32;
    if principal == 0 {
        return Err(IdError::ZeroPrincipal);
    }
    let claimed = (value >> 32) as u8;
    if claimed != friend_code_checksum(principal) {
        return Err(IdError::FriendCodeChecksum);
    }
    Ok(digits)
}

fn canonical_handle(raw: &str) -> Result<String, IdError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IdError::Empty);
    }
    if trimmed.len() > MAX_ID_LEN {
        return Err(IdError::TooLong { max: MAX_ID_LEN });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(IdError::BadCharacter);
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// The 3DS friend-code check byte: `sha1(principal_id as little-endian u32)[0] >> 1`.
///
/// A friend code is `(checksum << 32) | principal_id`, printed as 12 decimal
/// digits. Reproduced here so a typed code can be rejected at the door rather
/// than becoming a row nobody owns. **It is a checksum, not a signature.**
pub fn friend_code_checksum(principal_id: u32) -> u8 {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(principal_id.to_le_bytes());
    let digest = hasher.finalize();
    digest[0] >> 1
}

/// The friend code for a principal ID, as `FRD_PrincipalIdToFriendCode` would
/// build it. Used by the tests and by the `pc` client's fixture data.
pub fn friend_code_for(principal_id: u32) -> u64 {
    ((friend_code_checksum(principal_id) as u64) << 32) | principal_id as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The round trip that matters: every code we generate, we accept.
    #[test]
    fn generated_codes_validate() {
        for principal in [1u32, 2, 1000, 0x1234_5678, 0xFFFF_FFFF, 1799999999] {
            let code = format!("{:012}", friend_code_for(principal));
            let id = PlatformId::new(Platform::Ctr, &code)
                .unwrap_or_else(|e| panic!("principal {principal} -> {code}: {e}"));
            assert_eq!(id.principal_id(), Some(principal));
        }
    }

    #[test]
    fn separators_are_accepted_and_dropped() {
        let code = format!("{:012}", friend_code_for(0x0BAD_F00D));
        let spaced = format!("{}-{}-{}", &code[0..4], &code[4..8], &code[8..12]);
        let a = PlatformId::new(Platform::Ctr, &code).unwrap();
        let b = PlatformId::new(Platform::Ctr, &spaced).unwrap();
        assert_eq!(a, b);
        assert_eq!(b.pretty(), spaced);
    }

    #[test]
    fn a_wrong_checksum_is_refused() {
        let good = friend_code_for(0x1234_5678);
        // Flip the check byte to any other value.
        let bad = good ^ (1u64 << 32);
        let code = format!("{:012}", bad);
        assert_eq!(
            PlatformId::new(Platform::Ctr, &code),
            Err(IdError::FriendCodeChecksum)
        );
    }

    /// The whole point of the namespace.
    #[test]
    fn the_same_number_on_two_consoles_is_two_players() {
        let code = format!("{:012}", friend_code_for(0x0042_4242));
        let ctr = PlatformId::new(Platform::Ctr, &code).unwrap();
        let cafe = PlatformId::new(Platform::Cafe, &code).unwrap();
        assert_ne!(ctr, cafe);
        assert_ne!(ctr.canonical(), cafe.canonical());
    }

    #[test]
    fn canonical_round_trips_through_parsing() {
        let code = format!("{:012}", friend_code_for(0x0042_4242));
        let id = PlatformId::new(Platform::Ctr, &code).unwrap();
        assert_eq!(id.canonical().parse::<PlatformId>().unwrap(), id);
        assert_eq!("pc:Grisu".parse::<PlatformId>().unwrap().id(), "grisu");
    }

    #[test]
    fn junk_is_refused() {
        assert_eq!("".parse::<PlatformId>(), Err(IdError::NoPrefix));
        assert_eq!(
            "ps2:12".parse::<PlatformId>(),
            Err(IdError::UnknownPlatform("ps2".into()))
        );
        assert_eq!(
            "3ds:12345".parse::<PlatformId>(),
            Err(IdError::FriendCodeLength(5))
        );
        assert_eq!(
            "3ds:abcdefabcdef".parse::<PlatformId>(),
            Err(IdError::FriendCodeNotNumeric)
        );
        assert_eq!("3ds:000000000000".parse::<PlatformId>(), Err(IdError::ZeroPrincipal));
        assert!("pc:has spaces".parse::<PlatformId>().is_err());
        assert!(format!("pc:{}", "x".repeat(MAX_ID_LEN + 1))
            .parse::<PlatformId>()
            .is_err());
    }

    #[test]
    fn every_platform_tag_round_trips() {
        for p in Platform::ALL {
            assert_eq!(Platform::from_tag(p.tag()), Some(p));
        }
    }
}
