//! The optional layer on top of a platform identity: a global account, the
//! several consoles linked to it, and the one question every player-facing
//! surface has to answer -- what do we call this person?
//!
//! **A platform identity is created for you; an account is something you make.**
//! A console that has never touched the website still plays, still has friends,
//! still shows up in a session list. It just shows up under the name its friend
//! list gave it. Creating an account and linking a console to it replaces that
//! with a name the player chose, on every platform at once.

use std::fmt;

use super::platform_id::PlatformId;
use super::port::Port;

/// A handle is globally unique and is how one player refers to another across
/// platforms. Compared case-insensitively so `Grisu` and `grisu` cannot both
/// exist, but stored as typed so the player keeps their capitals.
pub const MIN_HANDLE_LEN: usize = 3;
pub const MAX_HANDLE_LEN: usize = 20;

/// A display name is decoration and may collide freely. The cap is a database
/// and a bottom-screen constraint, not a uniqueness one.
pub const MAX_DISPLAY_NAME_LEN: usize = 24;

/// How many platform identities one account may hold. Generous enough for
/// every console a person owns, bounded so a single account cannot be used to
/// hoard namespace.
pub const MAX_LINKED_IDENTITIES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccountError {
    #[error("a handle is {MIN_HANDLE_LEN}-{MAX_HANDLE_LEN} characters")]
    HandleLength,
    #[error("a handle may use only letters, digits and underscores")]
    HandleCharacter,
    #[error("a handle must start with a letter")]
    HandleStart,
    #[error("the handle `{0}` is taken")]
    HandleTaken(String),
    #[error("that email address is already on another account")]
    EmailTaken,
    #[error("that handle is reserved")]
    HandleReserved,
    #[error("a display name is 1-{MAX_DISPLAY_NAME_LEN} characters")]
    DisplayNameLength,
    #[error("`{0}` is already linked to another account")]
    AlreadyLinked(String),
    #[error("an account may link at most {MAX_LINKED_IDENTITIES} consoles")]
    TooManyIdentities,
}

/// Names the server needs for itself, or that would let one player impersonate
/// a system message.
const RESERVED_HANDLES: &[&str] = &[
    "admin",
    "administrator",
    "alphacomputer",
    "console",
    "everyone",
    "here",
    "mod",
    "moderator",
    "notch",
    "null",
    "root",
    "server",
    "system",
    "undefined",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId(pub i64);

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// A validated, correctly-cased handle that also knows its own folded form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle {
    display: String,
    folded: String,
}

impl Handle {
    pub fn new(raw: &str) -> Result<Self, AccountError> {
        let trimmed = raw.trim();
        let len = trimmed.chars().count();
        if !(MIN_HANDLE_LEN..=MAX_HANDLE_LEN).contains(&len) {
            return Err(AccountError::HandleLength);
        }
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(AccountError::HandleCharacter);
        }
        if !trimmed.as_bytes()[0].is_ascii_alphabetic() {
            return Err(AccountError::HandleStart);
        }
        let folded = trimmed.to_ascii_lowercase();
        if RESERVED_HANDLES.contains(&folded.as_str()) {
            return Err(AccountError::HandleReserved);
        }
        Ok(Self {
            display: trimmed.to_string(),
            folded,
        })
    }

    /// As the player typed it.
    pub fn as_str(&self) -> &str {
        &self.display
    }

    /// The uniqueness key. **Every lookup and every UNIQUE index uses this**,
    /// never `as_str`, or two handles differing only in case would both insert.
    pub fn folded(&self) -> &str {
        &self.folded
    }
}

impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: AccountId,
    pub handle: Handle,
    /// What the player is called in game. Defaults to the handle.
    pub display_name: String,
    /// Optional, and nothing is sent to it yet -- it exists so that password
    /// recovery has somewhere to go when it is built.
    pub email: Option<String>,
}

/// Trims and bounds a display name. Control characters are stripped rather than
/// rejected: a console's name comes from a Mii and we would rather sanitise it
/// than refuse the login of someone who cannot easily change it.
pub fn clean_display_name(raw: &str) -> Result<String, AccountError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_DISPLAY_NAME_LEN)
        .collect::<String>()
        // Again, because the cut can land just after a space.
        .trim_end()
        .to_string();
    if cleaned.is_empty() {
        return Err(AccountError::DisplayNameLength);
    }
    Ok(cleaned)
}

/// Everything the server knows about one console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub platform_id: PlatformId,
    /// The friend list's screen name, as the console last reported it. This is
    /// the fallback display name and is refreshed on every login.
    pub platform_name: Option<String>,
    /// `None` until the player links this console to an account on the website.
    pub account: Option<AccountId>,
    /// The build this console last logged in with -- one console may run
    /// several. `None` for a row nobody has logged into since ports were
    /// recorded.
    pub last_port: Option<Port>,
}

/// The name shown beside a player, and where it came from. The provenance is
/// carried because the UI draws linked and unlinked players differently -- an
/// account handle is globally unique and worth trusting, a console's Mii name
/// is neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayName {
    /// The player has an account. Globally unique, no disambiguation needed.
    Account { handle: String, name: String },
    /// No account: the friend list's name, plus a short tag from the platform
    /// ID so that two players called "Steve" are still distinguishable.
    Platform { name: String, tag: String },
    /// No account and the console could not tell us a name either -- a common
    /// case, since `FRD_GetMyScreenName` fails when the friend service is not
    /// set up.
    Anonymous { tag: String },
}

impl DisplayName {
    /// The single string to draw when there is room for only one.
    pub fn label(&self) -> String {
        match self {
            DisplayName::Account { name, .. } => name.clone(),
            DisplayName::Platform { name, tag } => format!("{name}#{tag}"),
            DisplayName::Anonymous { tag } => format!("Player#{tag}"),
        }
    }

    pub fn is_account(&self) -> bool {
        matches!(self, DisplayName::Account { .. })
    }
}

/// **The rule from the design, in one function.** An account's name wins; a
/// console's own name is the fallback; a tag disambiguates when neither is
/// unique.
pub fn resolve_display_name(identity: &Identity, account: Option<&Account>) -> DisplayName {
    if let Some(account) = account {
        // Guard against a caller passing an unrelated account row.
        debug_assert_eq!(Some(account.id), identity.account);
        return DisplayName::Account {
            handle: account.handle.as_str().to_string(),
            name: account.display_name.clone(),
        };
    }
    let tag = disambiguator(&identity.platform_id);
    match identity
        .platform_name
        .as_deref()
        .and_then(|n| clean_display_name(n).ok())
    {
        Some(name) => DisplayName::Platform { name, tag },
        None => DisplayName::Anonymous { tag },
    }
}

/// Four hex characters derived from the canonical platform ID. Stable for a
/// given console, cheap to print, and enough to tell two Steves apart in a
/// session of at most a handful of players.
///
/// **It is not a hash for security purposes** -- it is a nametag suffix, and a
/// collision costs nothing worse than two similar labels.
pub fn disambiguator(platform_id: &PlatformId) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(b"alphacomputer/tag/v1\0");
    hasher.update(platform_id.canonical().as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[0..2]).to_uppercase()
}

/// Checks a link before it is written. The database's UNIQUE index is the real
/// guarantee; this exists so the website can say *why* rather than surfacing a
/// constraint violation.
pub fn can_link(
    identity: &Identity,
    target: AccountId,
    already_linked: usize,
) -> Result<(), AccountError> {
    match identity.account {
        Some(existing) if existing == target => Ok(()), // Idempotent.
        Some(_) => Err(AccountError::AlreadyLinked(
            identity.platform_id.canonical(),
        )),
        None if already_linked >= MAX_LINKED_IDENTITIES => {
            Err(AccountError::TooManyIdentities)
        }
        None => Ok(()),
    }
}

// **There is no `can_unlink`, and its absence is the decision.** It used to
// refuse the last console, from a design in which a console was the only way
// into an account; an account is reached with a username and a password now, so
// unlinking down to zero strands nothing. Keeping the old rule would have meant
// that the Unlink button on a player's only console could never work, which is
// the case it exists for.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::platform_id::{friend_code_for, principal_id_string, Platform};

    fn ctr(principal: u32) -> PlatformId {
        let code = format!("{:012}", friend_code_for(principal));
        PlatformId::new(Platform::Ctr, &code).unwrap()
    }

    fn account(handle: &str, name: &str) -> Account {
        Account {
            id: AccountId(1),
            handle: Handle::new(handle).unwrap(),
            display_name: name.to_string(),
            email: None,
        }
    }

    #[test]
    fn handles_are_case_insensitively_unique_but_keep_their_capitals() {
        let a = Handle::new("Grisu").unwrap();
        let b = Handle::new("GRISU").unwrap();
        assert_eq!(a.as_str(), "Grisu");
        assert_eq!(a.folded(), b.folded());
        assert_ne!(a.as_str(), b.as_str());
    }

    #[test]
    fn bad_handles_are_refused() {
        assert_eq!(Handle::new("ab"), Err(AccountError::HandleLength));
        assert_eq!(Handle::new(&"x".repeat(21)), Err(AccountError::HandleLength));
        assert_eq!(Handle::new("has space"), Err(AccountError::HandleCharacter));
        assert_eq!(Handle::new("1steve"), Err(AccountError::HandleStart));
        assert_eq!(Handle::new("_steve"), Err(AccountError::HandleStart));
        assert_eq!(Handle::new("Server"), Err(AccountError::HandleReserved));
        assert_eq!(Handle::new("admin"), Err(AccountError::HandleReserved));
    }

    /// The user's rule, tested directly.
    #[test]
    fn an_account_name_replaces_the_friend_list_name() {
        let unlinked = Identity {
            platform_id: ctr(0x1234_5678),
            platform_name: Some("Grisu".into()),
            account: None,
            last_port: None,
        };
        let name = resolve_display_name(&unlinked, None);
        assert!(matches!(name, DisplayName::Platform { .. }));
        assert!(name.label().starts_with("Grisu#"));
        assert!(!name.is_account());

        let linked = Identity {
            account: Some(AccountId(1)),
            ..unlinked
        };
        let acc = account("Grisu", "Grisu the Builder");
        let name = resolve_display_name(&linked, Some(&acc));
        assert_eq!(name.label(), "Grisu the Builder");
        assert!(name.is_account());
    }

    /// Two unlinked players with the same Mii name stay distinguishable.
    #[test]
    fn identical_names_get_different_tags() {
        let a = Identity {
            platform_id: ctr(0x1111_1111),
            platform_name: Some("Steve".into()),
            account: None,
            last_port: None,
        };
        let b = Identity {
            platform_id: ctr(0x2222_2222),
            platform_name: Some("Steve".into()),
            account: None,
            last_port: None,
        };
        assert_ne!(
            resolve_display_name(&a, None).label(),
            resolve_display_name(&b, None).label()
        );
    }

    /// A tag must depend on the namespace, not only the number -- otherwise a
    /// 3DS and a Wii U carrying the same principal ID would produce the same
    /// label.
    #[test]
    fn tags_differ_across_platforms_for_the_same_number() {
        let principal = 0x0042_4242;
        let ctr_id =
            PlatformId::new(Platform::Ctr, &format!("{:012}", friend_code_for(principal))).unwrap();
        let cafe_id = PlatformId::new(Platform::Cafe, &principal_id_string(principal)).unwrap();
        assert_eq!(ctr_id.principal_id(), cafe_id.principal_id());
        assert_ne!(disambiguator(&ctr_id), disambiguator(&cafe_id));
    }

    #[test]
    fn a_console_with_no_friend_name_is_still_a_player() {
        let anon = Identity {
            platform_id: ctr(0x3333_3333),
            platform_name: None,
            account: None,
            last_port: None,
        };
        let name = resolve_display_name(&anon, None);
        assert!(matches!(name, DisplayName::Anonymous { .. }));
        assert!(name.label().starts_with("Player#"));
    }

    #[test]
    fn a_mii_name_is_sanitised_rather_than_rejected() {
        assert_eq!(clean_display_name("  Steve\n ").unwrap(), "Steve");
        assert_eq!(clean_display_name("a\u{0}b").unwrap(), "ab");
        assert_eq!(
            clean_display_name(&"x".repeat(100)).unwrap().chars().count(),
            MAX_DISPLAY_NAME_LEN
        );
        assert_eq!(clean_display_name("   "), Err(AccountError::DisplayNameLength));
        assert_eq!(
            clean_display_name("Grisu the Builder of an End City").unwrap(),
            "Grisu the Builder of an"
        );
    }

    #[test]
    fn linking_rules_hold() {
        let free = Identity {
            platform_id: ctr(0x4444_4444),
            platform_name: None,
            account: None,
            last_port: None,
        };
        assert_eq!(can_link(&free, AccountId(1), 0), Ok(()));
        assert_eq!(
            can_link(&free, AccountId(1), MAX_LINKED_IDENTITIES),
            Err(AccountError::TooManyIdentities)
        );

        let taken = Identity {
            account: Some(AccountId(2)),
            ..free
        };
        // Re-linking to the same account is a no-op, not an error.
        assert_eq!(can_link(&taken, AccountId(2), 1), Ok(()));
        assert_eq!(
            can_link(&taken, AccountId(1), 1),
            Err(AccountError::AlreadyLinked(taken.platform_id.canonical()))
        );
    }
}
