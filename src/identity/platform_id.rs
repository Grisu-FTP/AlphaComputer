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
//!
//! **The Wii U has no friend code at all**, which is why its namespace is not
//! simply the 3DS rule applied twice. Read off wut on this machine:
//! `nn/act/client_cpp.h` declares `PrincipalId = uint32_t` and
//! `nn::act::GetPrincipalId()`, `nn/fp/fp_cpp.h` declares
//! `nn::fp::GetMyPrincipalId()` and keys the whole friends API on
//! `nn::act::PrincipalId` -- and **nothing in wut converts one to a friend
//! code**, because the Wii U shows people an NNID string
//! (`nn::act::GetAccountId`, `AccountIdSize = 17`) rather than twelve digits.
//! So `wiiu:` carries the bare principal ID and there is no check byte to
//! verify. That costs nothing: the 3DS check byte never proved anything either.
//!
//! **A Wii U identity is a user, not a console**, and that is the API's own
//! grain: nearly every `nn::act` getter has an `Ex(..., SlotNo slot)` twin
//! (`GetPrincipalIdEx`, `GetMiiNameEx`, `GetPersistentIdEx`) alongside
//! `GetNumOfAccounts()` and `IsSlotOccupied(slot)`. Per console rather than per
//! user would mean two people sharing a Wii U could never both link it to their
//! own account, and their hours would pool into one number.
//!
//! **But a slot can be occupied with no NNID** -- that is what
//! `nn::act::IsNetworkAccountEx(slot)` is for -- and then there is no principal
//! ID to read. That is a normal state, not a broken one: NNIDs cannot be
//! created any more, so a Wii U user account made today has none. So `wiiu:`
//! takes [two shapes](canonical_wii_u_id), told apart by their first character
//! and unable to collide. Neither is a credential; as everywhere here, the
//! Ed25519 key is the identity and the id is only its label.
//!
//! **A Switch title cannot read its friend code**, so `switch:` has two shapes
//! and the common one is not a friend code. The AlphaSwitch port checked libnx
//! (`acc.h`, `friends.h`, `friends_la.h`): nothing returns the friend code or
//! the network service account id it comes from; that id appears only as an
//! *input* to applets. (`FriendsUserSetting.friend_code` is declared, but a
//! title is not given the service that fills it.) What a title can read is the
//! local `AccountUid`, 128 bits per user per console. So the port sends
//! `switch:u-<32 hex>`, a hash of that, and this server validates the shape and
//! nothing about where the bytes came from -- the derivation is the port's,
//! written up in AlphaSwitch's `docs/switch-identity.md`.
//!
//! Because an `AccountUid` is per console, **the same Nintendo account on two
//! Switches is two identities**, and two profiles on one Switch are two more.
//! Linking them to one account is the supported route, as for the Wii U.
//!
//! `switch:<12 digits>` is **reserved** for the day a title can read a friend
//! code. It is accepted now and carries no checksum, because nothing documents
//! one. The user can have a friend code reissued
//! (`friend_code_next_issuable_time`), so if it ever is used it is a label that
//! can change, never a key.

use std::fmt;
use std::str::FromStr;

use super::port::Port;

/// Which console family an ID came from. **This is the half that makes
/// cross-play safe**: `3ds:000123456789` and `wiiu:0123456789` are two
/// different players even when the same principal ID is inside both, and the
/// namespace is part of the primary key rather than something a lookup has to
/// remember to add.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Platform {
    /// Nintendo 3DS. The ID is a 12-digit friend code.
    Ctr,
    /// Wii U, for AlphaU. One **user**, not one console: the ID is a 10-digit
    /// `nn::act::PrincipalId`, or a device-scoped `u-...` for a slot that has
    /// no NNID to take one from. Never a friend code -- see the module header.
    /// The namespace existed before the port did, so adding it cannot
    /// retroactively collide with a 3DS row.
    Cafe,
    /// A desktop build. The ID is an account handle, not a console number.
    Pc,
    /// Nintendo Switch and Switch 2, for AlphaSwitch and AlphaSwitch² -- one
    /// namespace, two [`Port`]s, because both read the same kind of Nintendo
    /// account and send the same shape. One **user on one console**: the ID is
    /// a device-scoped `u-...` hash of the local account, or -- reserved, never
    /// sent yet -- a 12-digit friend code. See the module header.
    Nx,
    /// PlayStation Vita and PlayStation TV, for AlphaVita. One **console**: the
    /// ID is a device-scoped `u-...` hash of its OpenPSID, the only shape there
    /// is. Two players sharing a Vita share the identity.
    Vita,
    /// A console with no namespace of its own: anything not listed above. The
    /// ID is the device-scoped `u-<32 hex>` and nothing more -- this server
    /// cannot say what the console is, and does not need to. **A console that
    /// wants its own label, counters and ID shape gets a variant of its own**;
    /// this one is the catch-all so an unlisted console can still log in and be
    /// counted. Its port is whatever the login names, which is
    /// [`Port::Other`] unless one is added that runs here.
    Other,
}

impl Platform {
    /// The prefix as it appears on the wire and in the database.
    pub const fn tag(self) -> &'static str {
        match self {
            Platform::Ctr => "3ds",
            Platform::Cafe => "wiiu",
            Platform::Pc => "pc",
            Platform::Nx => "switch",
            Platform::Vita => "vita",
            Platform::Other => "other",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "3ds" => Some(Platform::Ctr),
            "wiiu" => Some(Platform::Cafe),
            "pc" => Some(Platform::Pc),
            "switch" => Some(Platform::Nx),
            "vita" => Some(Platform::Vita),
            "other" => Some(Platform::Other),
            _ => None,
        }
    }

    /// Every namespace, so that a migration or an admin page can enumerate
    /// them without a hand-maintained second list going stale.
    pub const ALL: [Platform; 6] = [
        Platform::Ctr,
        Platform::Cafe,
        Platform::Pc,
        Platform::Nx,
        Platform::Vita,
        Platform::Other,
    ];

    /// The console's name, for a page a person reads. The tag is the key and
    /// stays the key; this is the label beside it.
    pub const fn label(self) -> &'static str {
        match self {
            Platform::Ctr => "Nintendo 3DS",
            Platform::Cafe => "Wii U",
            Platform::Pc => "PC",
            Platform::Nx => "Nintendo Switch",
            Platform::Vita => "PlayStation Vita",
            Platform::Other => "Other",
        }
    }

    /// The port a login from this console is filed under when it names none:
    /// every login before protocol 6, which is when `Hello` began to carry
    /// one. Each console had exactly one port until then, so this is not a
    /// guess about the past. See [`Port`].
    pub const fn default_port(self) -> Port {
        match self {
            Platform::Ctr => Port::ThreeDAlpha,
            Platform::Cafe => Port::AlphaU,
            Platform::Pc => Port::Alphax64,
            Platform::Nx => Port::AlphaSwitch,
            Platform::Vita => Port::AlphaVita,
            Platform::Other => Port::Other,
        }
    }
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
    #[error("a Wii U principal ID is at most 10 digits, got {0}")]
    PrincipalLength(usize),
    #[error("a Wii U principal ID is decimal digits only")]
    PrincipalNotNumeric,
    #[error("principal ID {0} does not fit in the 32 bits nn::act::PrincipalId has")]
    PrincipalOutOfRange(u64),
    #[error(
        "a Wii U user id is `{WII_U_USER_PREFIX}` and exactly {WII_U_USER_HEX} hex characters"
    )]
    WiiUUserId,
    #[error(
        "a Switch id is `{WII_U_USER_PREFIX}` and exactly {WII_U_USER_HEX} hex characters, \
         or a 12-digit friend code optionally written SW-1234-5678-9012 (got {0} digits)"
    )]
    SwitchCodeLength(usize),
    #[error("a Switch user id is `{WII_U_USER_PREFIX}` and exactly {WII_U_USER_HEX} hex characters")]
    SwitchUserId,
    #[error("an `other` id is `{WII_U_USER_PREFIX}` and exactly {WII_U_USER_HEX} hex characters")]
    OtherUserId,
    #[error("a Vita id is `{WII_U_USER_PREFIX}` and exactly {WII_U_USER_HEX} hex characters")]
    VitaUserId,
    #[error("a Switch friend code is decimal digits only")]
    SwitchCodeNotNumeric,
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
    /// Canonical form: 12 digits for `3ds`, 10 for `wiiu`, lowercase for `pc`;
    /// `switch` is `u-<32 hex>` or 12 digits.
    id: String,
}

impl PlatformId {
    /// Validates and canonicalises. For `3ds` this verifies the checksum, which
    /// catches a mistyped code and *nothing else* -- see the module header.
    pub fn new(platform: Platform, raw: &str) -> Result<Self, IdError> {
        let id = match platform {
            Platform::Ctr => canonical_friend_code(raw)?,
            Platform::Cafe => canonical_wii_u_id(raw)?,
            Platform::Pc => canonical_handle(raw)?,
            Platform::Nx => canonical_switch_id(raw)?,
            Platform::Vita => canonical_device_id(raw).ok_or(IdError::VitaUserId)?,
            Platform::Other => canonical_device_id(raw).ok_or(IdError::OtherUserId)?,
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
            // A friend code is `(check << 32) | principal`, so the low word is
            // the ID; a Wii U ID is the principal on its own.
            Platform::Ctr => {
                let n: u64 = self.id.parse().ok()?;
                Some((n & 0xFFFF_FFFF) as u32)
            }
            // `None` for the device-scoped form, which has no principal ID
            // behind it -- that is the whole reason it exists.
            Platform::Cafe => self.id.parse().ok(),
            // Not a principal ID: neither Switch shape has a 32-bit number
            // behind it.
            Platform::Pc | Platform::Nx | Platform::Vita | Platform::Other => None,
        }
    }

    /// `3ds:000123456789`. The form stored in the database and sent on the
    /// wire -- one string, so a caller cannot pass the namespace and the ID to
    /// separate arguments and get them the wrong way round.
    pub fn canonical(&self) -> String {
        format!("{}:{}", self.platform.tag(), self.id)
    }

    /// `0001-2345-6789`, how Nintendo prints a 3DS friend code. Display only;
    /// never a key. A Wii U principal ID is printed as itself -- the console
    /// never shows one in groups, so neither does this.
    pub fn pretty(&self) -> String {
        match self.platform {
            Platform::Ctr => {
                format!("{}-{}-{}", &self.id[0..4], &self.id[4..8], &self.id[8..12])
            }
            // `SW-1234-5678-9012`, how the Switch prints a friend code. The
            // hashed form has no printed equivalent and is shown as itself.
            Platform::Nx if self.id.len() == 12 => {
                format!("SW-{}-{}-{}", &self.id[0..4], &self.id[4..8], &self.id[8..12])
            }
            Platform::Nx
            | Platform::Cafe
            | Platform::Pc
            | Platform::Vita
            | Platform::Other => self.id.clone(),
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

/// The only shape of `vita:` and `other:`: `u-<32 hex>`. Folded so `U-ABCD` and
/// `u-abcd` are one id, like the other device-scoped forms.
fn canonical_device_id(raw: &str) -> Option<String> {
    let folded = raw.trim().to_ascii_lowercase();
    let hex = folded.strip_prefix(WII_U_USER_PREFIX)?;
    let whole = hex.len() == WII_U_USER_HEX && hex.bytes().all(|b| b.is_ascii_hexdigit());
    whole.then_some(folded)
}

/// A Switch identity, in either of the two shapes `switch:` allows.
///
/// ```text
/// switch:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40   a hash of the local AccountUid
/// switch:123456789012                         reserved: a friend code
/// ```
///
/// Told apart by the first character, as `wiiu:`'s are, so they cannot collide.
fn canonical_switch_id(raw: &str) -> Result<String, IdError> {
    // Folded first so `U-ABCD` and `u-abcd` are one id.
    let folded = raw.trim().to_ascii_lowercase();
    match folded.strip_prefix(WII_U_USER_PREFIX) {
        Some(hex) => {
            if hex.len() != WII_U_USER_HEX || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(IdError::SwitchUserId);
            }
            Ok(folded)
        }
        None => canonical_switch_code(&folded),
    }
}

/// The reserved friend-code shape: accepts `SW-1234-5678-9012`,
/// `sw 1234 5678 9012` and `123456789012` alike, and returns the 12-digit form.
///
/// **No checksum, on purpose**: nothing documents one (see the module header)
/// and this server does not make one up. The `SW` is stripped only as a
/// prefix, so a letter in the middle of the digits is still an error.
fn canonical_switch_code(raw: &str) -> Result<String, IdError> {
    let trimmed = raw.trim();
    let body = match trimmed.get(..2) {
        Some(head) if head.eq_ignore_ascii_case("sw") => &trimmed[2..],
        _ => trimmed,
    };
    let digits: String = body
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '_'))
        .collect();
    if digits.is_empty() {
        return Err(IdError::Empty);
    }
    // Checked before the length so a long run of junk reports what is wrong
    // with it, and the length never reflects bytes that are not digits.
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IdError::SwitchCodeNotNumeric);
    }
    if digits.len() != 12 {
        return Err(IdError::SwitchCodeLength(digits.len()));
    }
    Ok(digits)
}

/// A Wii U identity, in either of the two shapes `wiiu:` allows.
///
/// ```text
/// wiiu:0123456789                        the slot's nn::act::PrincipalId
/// wiiu:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40 a slot with no NNID to take one from
/// ```
///
/// **They are told apart by the first character and cannot collide**: a
/// principal ID is decimal digits and the other form always begins `u-`, which
/// is not a digit. One namespace covers both, so a player who later links an
/// NNID does not change namespace -- they change identity, which is honest,
/// because the server has no way to know the two were the same person.
///
/// The principal ID is preferred where there is one: it is what `nn::fp` keys
/// on, and it follows the person through a system transfer to another Wii U.
/// The device-scoped form does not, and `docs/identity.md` says so.
///
/// **There is no checksum in either and none is missing.** wut exposes no
/// friend-code conversion for the Wii U (see the module header), and the 3DS's
/// check byte was only ever a typo guard anyway.
fn canonical_wii_u_id(raw: &str) -> Result<String, IdError> {
    // Folded before the shapes are told apart, so `U-ABCD` and `u-abcd` are one
    // id. Digits are unaffected by folding, so this is safe for both paths.
    let folded = raw.trim().to_ascii_lowercase();
    if folded.is_empty() {
        return Err(IdError::Empty);
    }
    // Checked before separators are stripped, or the prefix's own hyphen would
    // be eaten and the id would fall through to the digits path.
    match folded.strip_prefix(WII_U_USER_PREFIX) {
        Some(hex) => {
            if hex.len() != WII_U_USER_HEX || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(IdError::WiiUUserId);
            }
            Ok(folded)
        }
        None => canonical_principal_id(&folded),
    }
}

/// `nn::act::GetPrincipalId()` printed as decimal digits, zero-padded to the
/// width of `u32::MAX`. Shorter input is padded rather than refused, so an ID
/// typed without its leading zeros still lands on the same row as the one the
/// console sends.
fn canonical_principal_id(raw: &str) -> Result<String, IdError> {
    let digits: String = raw
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '_'))
        .collect();
    if digits.is_empty() {
        return Err(IdError::Empty);
    }
    if digits.len() > PRINCIPAL_DIGITS {
        return Err(IdError::PrincipalLength(digits.len()));
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IdError::PrincipalNotNumeric);
    }
    let value: u64 = digits.parse().map_err(|_| IdError::PrincipalNotNumeric)?;
    // Ten digits hold more than `u32::MAX`, so the width check above is not the
    // range check -- `nn::act::PrincipalId` is a `uint32_t`.
    let principal = u32::try_from(value).map_err(|_| IdError::PrincipalOutOfRange(value))?;
    if principal == 0 {
        return Err(IdError::ZeroPrincipal);
    }
    Ok(principal_id_string(principal))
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

/// How many digits a canonical `wiiu` ID has: the width of `u32::MAX`, so
/// every principal ID is the same length and sorts as it reads.
pub const PRINCIPAL_DIGITS: usize = 10;

/// A principal ID in the canonical `wiiu` form. The counterpart of
/// [`friend_code_for`] for a console that has no friend code.
pub fn principal_id_string(principal_id: u32) -> String {
    format!("{principal_id:0PRINCIPAL_DIGITS$}", PRINCIPAL_DIGITS = PRINCIPAL_DIGITS)
}

/// What a `wiiu` id starts with when it is device-scoped rather than a
/// principal ID. Not a digit, which is what keeps the two shapes apart.
pub const WII_U_USER_PREFIX: &str = "u-";

/// How many hex characters follow [`WII_U_USER_PREFIX`]: 16 bytes.
pub const WII_U_USER_HEX: usize = 32;

/// The `switch` user id has the same shape as the Wii U's, so it reuses these.
///
/// The device-scoped `wiiu` id for a slot with no NNID.
///
/// **This server does not say where the 16 bytes come from** -- it validates a
/// shape, and the derivation is AlphaU's. What it needs from them is what any
/// identity here needs: stable for a given user on a given console, so a
/// reinstall comes back to the same row, and not equal to any other user's.
/// `nn::act::GetDeviceHash` (8 bytes, per console) hashed together with
/// `nn::act::GetPersistentIdEx(slot)` (per user) is the obvious source and is
/// what docs/identity.md suggests.
pub fn wii_u_user_id(bytes: &[u8; WII_U_USER_HEX / 2]) -> String {
    format!("{WII_U_USER_PREFIX}{}", hex::encode(bytes))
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

    /// The whole point of the namespace: one principal ID, two players.
    #[test]
    fn the_same_principal_on_two_consoles_is_two_players() {
        let principal = 0x0042_4242;
        let ctr = PlatformId::new(Platform::Ctr, &format!("{:012}", friend_code_for(principal)))
            .unwrap();
        let cafe = PlatformId::new(Platform::Cafe, &principal_id_string(principal)).unwrap();
        assert_eq!(ctr.principal_id(), cafe.principal_id());
        assert_ne!(ctr, cafe);
        assert_ne!(ctr.canonical(), cafe.canonical());
    }

    /// The Wii U identity, as `nn::act::GetPrincipalId` hands it over: a bare
    /// `uint32_t`, with no friend code to check.
    /// Two people on one Wii U are two players. This is the case that rules
    /// out a per-console identity: otherwise only one of them could ever link
    /// the console to their own account, and their hours would pool.
    #[test]
    fn two_users_on_one_wii_u_are_two_players() {
        let brother = PlatformId::new(Platform::Cafe, &principal_id_string(0x1111_1111)).unwrap();
        let sister = PlatformId::new(Platform::Cafe, &principal_id_string(0x2222_2222)).unwrap();
        assert_ne!(brother, sister);
        assert_ne!(
            crate::identity::account::disambiguator(&brother),
            crate::identity::account::disambiguator(&sister),
            "and they are told apart on screen"
        );
    }

    #[test]
    fn a_wii_u_identity_is_its_principal_id() {
        for principal in [1u32, 1000, 0x1234_5678, u32::MAX] {
            let id = PlatformId::new(Platform::Cafe, &principal_id_string(principal)).unwrap();
            assert_eq!(id.principal_id(), Some(principal));
            assert_eq!(id.id().len(), PRINCIPAL_DIGITS);
            assert_eq!(id.canonical().parse::<PlatformId>().unwrap(), id);
            assert_eq!(id.pretty(), id.id());
        }
    }

    /// A Wii U slot with no NNID has no principal ID to take, which
    /// `nn::act::IsNetworkAccountEx` exists to report. It gets the
    /// device-scoped shape instead, and the two cannot be confused for each
    /// other because one starts with a digit and the other does not.
    #[test]
    fn a_wii_u_user_without_an_nnid_still_gets_an_identity() {
        let id = PlatformId::new(Platform::Cafe, &wii_u_user_id(&[0xAB; 16])).unwrap();
        assert_eq!(id.platform(), Platform::Cafe);
        assert_eq!(id.principal_id(), None, "there is no NNID behind it");
        assert_eq!(id.id(), &format!("u-{}", "ab".repeat(16)));
        assert_eq!(id.canonical().parse::<PlatformId>().unwrap(), id);
        assert_eq!(id.pretty(), id.id());

        // A user who later links an NNID is a different identity, and the two
        // shapes never land on the same row.
        let with_nnid =
            PlatformId::new(Platform::Cafe, &principal_id_string(0x1234_5678)).unwrap();
        assert_ne!(id, with_nnid);
        assert_ne!(id.canonical(), with_nnid.canonical());

        // Case and surrounding space are folded away, so one id is one row.
        let shouted = format!("  U-{}  ", "AB".repeat(16));
        assert_eq!(PlatformId::new(Platform::Cafe, &shouted).unwrap(), id);
    }

    /// The device-scoped shape is exact: a wrong width or a non-hex character
    /// is refused rather than stored as whatever was sent.
    #[test]
    fn a_malformed_wii_u_user_id_is_refused() {
        for bad in [
            "u-",
            "u-abc",
            &format!("u-{}", "ab".repeat(17)),
            &format!("u-{}", "zz".repeat(16)),
            &format!("u-{}-{}", "ab".repeat(8), "ab".repeat(8)),
        ] {
            assert_eq!(
                PlatformId::new(Platform::Cafe, bad),
                Err(IdError::WiiUUserId),
                "{bad} should be refused"
            );
        }
        // A tag that is not the prefix falls through to the principal path and
        // is reported as the number it is not, rather than as a bad user id.
        assert_eq!(
            PlatformId::new(Platform::Cafe, "x-abcd"),
            Err(IdError::PrincipalNotNumeric)
        );
    }

    /// A 3DS friend code carries a check byte above the principal ID, so it is
    /// too wide to be a Wii U identity -- and must not be quietly truncated
    /// into one, which would make two consoles share a row.
    #[test]
    fn a_friend_code_is_not_a_wii_u_identity() {
        let code = format!("{:012}", friend_code_for(0x1234_5678));
        assert_eq!(
            PlatformId::new(Platform::Cafe, &code),
            Err(IdError::PrincipalLength(12))
        );
        // Ten digits that overflow a `uint32_t` are refused on range, not width.
        assert_eq!(
            PlatformId::new(Platform::Cafe, "9999999999"),
            Err(IdError::PrincipalOutOfRange(9_999_999_999))
        );
        assert_eq!(
            PlatformId::new(Platform::Cafe, "0000000000"),
            Err(IdError::ZeroPrincipal)
        );
        assert_eq!(
            PlatformId::new(Platform::Cafe, "12345678ab"),
            Err(IdError::PrincipalNotNumeric)
        );
    }

    /// An ID typed without its leading zeros is the same row as the one the
    /// console sends.
    #[test]
    fn a_short_principal_id_is_padded_not_refused() {
        let typed = PlatformId::new(Platform::Cafe, "1234").unwrap();
        let sent = PlatformId::new(Platform::Cafe, "0000001234").unwrap();
        assert_eq!(typed, sent);
        assert_eq!(typed.id(), "0000001234");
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
        assert_eq!(
            "wiiu:000123456789".parse::<PlatformId>(),
            Err(IdError::PrincipalLength(12))
        );
        assert!("pc:has spaces".parse::<PlatformId>().is_err());
        assert!(format!("pc:{}", "x".repeat(MAX_ID_LEN + 1))
            .parse::<PlatformId>()
            .is_err());
    }

    #[test]
    fn an_unlisted_port_gets_the_other_namespace_and_only_the_device_shape() {
        let sent = format!("other:u-{}", "AB12".repeat(8));
        let id: PlatformId = sent.parse().unwrap();
        assert_eq!(id.platform(), Platform::Other);
        assert_eq!(id.canonical(), sent.to_lowercase());
        for bad in ["other:123456789012", "other:u-abc", "other:", "other:u-zz00zz00zz00zz00zz00zz00zz00zz00"] {
            assert_eq!(bad.parse::<PlatformId>(), Err(IdError::OtherUserId), "{bad}");
        }
        // The same bytes under another namespace are another player.
        let wiiu: PlatformId = format!("wiiu:u-{}", "ab12".repeat(8)).parse().unwrap();
        assert_ne!(id, wiiu);
    }

    #[test]
    fn every_platform_tag_round_trips() {
        for p in Platform::ALL {
            assert_eq!(Platform::from_tag(p.tag()), Some(p));
        }
    }

    /// Every namespace has a label and a default port, so a page that
    /// enumerates `ALL` cannot reach one that renders blank -- and the default
    /// runs on that console, or is the catch-all that runs on any.
    #[test]
    fn every_platform_has_something_to_call_itself() {
        for p in Platform::ALL {
            assert!(!p.label().is_empty(), "{p} has no label");
            assert!(!p.default_port().label().is_empty(), "{p} has no port");
            assert!(p.default_port().console().is_none_or(|c| c == p), "{p}");
        }
        assert_eq!(Platform::Cafe.default_port().label(), "AlphaU");
        assert_eq!(Platform::Nx.default_port().label(), "AlphaSwitch");
    }

    #[test]
    fn a_switch_friend_code_is_the_same_player_however_it_is_typed() {
        let canonical = PlatformId::new(Platform::Nx, "123456789012").unwrap();
        for typed in ["SW-1234-5678-9012", "sw 1234 5678 9012", " 1234-5678-9012 "] {
            assert_eq!(PlatformId::new(Platform::Nx, typed).unwrap(), canonical, "{typed}");
        }
        assert_eq!(canonical.canonical(), "switch:123456789012");
        assert_eq!(canonical.pretty(), "SW-1234-5678-9012");
        assert_eq!(canonical.canonical().parse::<PlatformId>().unwrap(), canonical);
        assert_eq!(canonical.principal_id(), None);
    }

    #[test]
    fn a_malformed_switch_friend_code_is_refused() {
        for (bad, why) in [
            ("", IdError::Empty),
            ("SW-", IdError::Empty),
            ("SW-1234-5678-901", IdError::SwitchCodeLength(11)),
            ("1234567890123", IdError::SwitchCodeLength(13)),
            ("SW-1234-56x8-9012", IdError::SwitchCodeNotNumeric),
            ("ZZ-1234-5678-9012", IdError::SwitchCodeNotNumeric),
        ] {
            assert_eq!(PlatformId::new(Platform::Nx, bad), Err(why), "{bad:?}");
        }
    }

    /// The shape AlphaSwitch actually sends, verbatim from its spec.
    #[test]
    fn a_switch_user_id_is_accepted_and_folded() {
        let sent = "u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40";
        let id = PlatformId::new(Platform::Nx, sent).unwrap();
        assert_eq!(id.canonical(), format!("switch:{sent}"));
        assert_eq!(id.canonical().parse::<PlatformId>().unwrap(), id);
        assert_eq!(PlatformId::new(Platform::Nx, &sent.to_uppercase()).unwrap(), id);
        assert_eq!(id.pretty(), sent, "the hash has no printed form");
        assert_eq!(id.principal_id(), None);
    }

    #[test]
    fn a_malformed_switch_user_id_is_refused() {
        for bad in [
            "u-",
            "u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e4",   // 31 hex
            "u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e400", // 33 hex
            "u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e4g",  // not hex
        ] {
            assert_eq!(PlatformId::new(Platform::Nx, bad), Err(IdError::SwitchUserId), "{bad}");
        }
    }

    /// Same bytes, different console family: different players.
    #[test]
    fn a_switch_user_id_and_a_wii_u_one_with_the_same_bytes_are_two_players() {
        let bytes = wii_u_user_id(&[0x5a; 16]);
        let nx = PlatformId::new(Platform::Nx, &bytes).unwrap();
        let cafe = PlatformId::new(Platform::Cafe, &bytes).unwrap();
        assert_eq!(nx.id(), cafe.id());
        assert_ne!(nx, cafe);
    }

    /// The same twelve digits on a 3DS and on a Switch are two players, and a
    /// Switch code is not held to the 3DS checksum.
    #[test]
    fn a_switch_code_and_a_3ds_code_with_the_same_digits_are_two_players() {
        let code = format!("{:012}", friend_code_for(0x0042_4242));
        let ctr = PlatformId::new(Platform::Ctr, &code).unwrap();
        let nx = PlatformId::new(Platform::Nx, &code).unwrap();
        assert_ne!(ctr, nx);
        assert_ne!(ctr.canonical(), nx.canonical());
        assert!(PlatformId::new(Platform::Nx, "123456789012").is_ok());
        assert!(PlatformId::new(Platform::Ctr, "123456789012").is_err());
    }
}
