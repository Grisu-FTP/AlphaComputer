//! Password hashing, and the rules a password has to pass.
//!
//! **Argon2id, with the crate's recommended parameters.** Memory-hard, so a
//! stolen database costs an attacker RAM per guess rather than just GPU cycles.
//! The stored value is a PHC string -- `$argon2id$v=19$m=...,t=...,p=...$salt$hash`
//! -- which carries its own salt and parameters, so raising the cost later does
//! not invalidate the hashes already stored.
//!
//! **Length is the rule, not composition.** Forcing a digit and a symbol pushes
//! people towards `Password1!` and buys nothing; a floor on length and a cap to
//! stop someone hashing a megabyte is what actually helps.

use argon2::password_hash::phc::PasswordHash;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};

/// Short enough not to be cruel on a 3DS-adjacent audience, long enough to be
/// worth hashing. NIST's guidance is a floor of 8 with no composition rules.
pub const MIN_LEN: usize = 8;

/// A cap so that a request cannot make the server hash an arbitrary amount of
/// data. Argon2 itself would accept far more; this is a denial-of-service bound,
/// not a cryptographic one.
pub const MAX_LEN: usize = 256;

pub const MAX_EMAIL_LEN: usize = 254;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("a password must be at least {MIN_LEN} characters")]
    TooShort,
    #[error("a password may be at most {MAX_LEN} characters")]
    TooLong,
    #[error("that password is too common — please pick another")]
    TooCommon,
    #[error("the two passwords do not match")]
    Mismatch,
    #[error("the password could not be hashed")]
    HashFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmailError {
    #[error("that does not look like an email address")]
    Malformed,
    #[error("an email address may be at most {MAX_EMAIL_LEN} characters")]
    TooLong,
}

/// A deliberately tiny blocklist. **This is not a security control** -- a real
/// one needs a breach corpus of millions, which is not worth shipping for a
/// server this size. It catches the handful of passwords that would otherwise
/// show up several times in the same small community.
const COMMON: &[&str] = &[
    "password", "password1", "password123", "12345678", "123456789", "1234567890",
    "qwertyuiop", "minecraft", "alphacomputer", "letmein1", "iloveyou", "administrator",
    "abc12345", "11111111", "00000000", "trustno1", "sunshine", "princess",
];

/// Checks a password before it is hashed.
pub fn validate(password: &str) -> Result<(), PasswordError> {
    // Counted in characters, because that is what a person typed; the byte cap
    // is enforced by MAX_LEN being small enough that no encoding explodes past
    // what Argon2 will take.
    let len = password.chars().count();
    if len < MIN_LEN {
        return Err(PasswordError::TooShort);
    }
    if len > MAX_LEN {
        return Err(PasswordError::TooLong);
    }
    let folded = password.to_ascii_lowercase();
    if COMMON.contains(&folded.as_str()) {
        return Err(PasswordError::TooCommon);
    }
    Ok(())
}

/// Validates, checks the confirmation, and hashes. One function so that a caller
/// cannot hash something it forgot to validate.
pub fn prepare(password: &str, confirm: &str) -> Result<String, PasswordError> {
    validate(password)?;
    // Compared after validation so a mismatch on a too-short password reports
    // the more useful of the two problems.
    if password != confirm {
        return Err(PasswordError::Mismatch);
    }
    hash(password)
}

/// The PHC string to store. A fresh random salt every time, so two accounts with
/// the same password do not share a hash.
pub fn hash(password: &str) -> Result<String, PasswordError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash: PasswordHash| hash.to_string())
        .map_err(|_| PasswordError::HashFailed)
}

/// Constant-time comparison, inside the crate. A stored hash that will not parse
/// returns `false` rather than erroring: a corrupt row must fail closed.
pub fn verify(password: &str, stored: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// A hash of a password nobody has, used to spend the same time on a login for
/// an account that does not exist as one that does.
///
/// **Without this, login is a username oracle**: a missing account answers
/// instantly while a real one takes an Argon2 verification, and the difference
/// is trivially measurable over the network.
pub fn verify_dummy(password: &str) {
    // Computed once per process rather than per request -- hashing here would
    // cost the *hashing* time, not the verification time, which is the wrong
    // amount.
    use std::sync::OnceLock;
    static DUMMY: OnceLock<String> = OnceLock::new();
    let dummy = DUMMY.get_or_init(|| {
        hash("a password that is not any account's").unwrap_or_default()
    });
    let _ = verify(password, dummy);
}

/// Email is optional everywhere and nothing is sent yet, so this checks shape
/// and length and no more. **Over-validating email addresses rejects real ones**
/// -- the grammar is far more permissive than most patterns allow.
pub fn clean_email(raw: &str) -> Result<Option<String>, EmailError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_EMAIL_LEN {
        return Err(EmailError::TooLong);
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(EmailError::Malformed);
    };
    // One `@`, something either side, a dot in the domain, no whitespace.
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(EmailError::Malformed);
    }
    // Stored folded: addresses are compared case-insensitively in practice, and
    // this column will carry a UNIQUE index.
    Ok(Some(trimmed.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_round_trips_through_a_hash() {
        let stored = hash("correct horse battery staple").unwrap();
        assert!(stored.starts_with("$argon2id$"), "{stored}");
        assert!(verify("correct horse battery staple", &stored));
        assert!(!verify("Correct horse battery staple", &stored));
        assert!(!verify("", &stored));
    }

    /// Two accounts with the same password must not share a stored value.
    #[test]
    fn the_same_password_hashes_differently_each_time() {
        let a = hash("the same password").unwrap();
        let b = hash("the same password").unwrap();
        assert_ne!(a, b, "the salt must be fresh");
        assert!(verify("the same password", &a));
        assert!(verify("the same password", &b));
    }

    #[test]
    fn a_corrupt_stored_hash_fails_closed() {
        assert!(!verify("anything", ""));
        assert!(!verify("anything", "not-a-phc-string"));
        assert!(!verify("anything", "$argon2id$v=19$broken"));
    }

    #[test]
    fn length_rules_are_enforced() {
        assert_eq!(validate("short"), Err(PasswordError::TooShort));
        assert_eq!(validate(&"x".repeat(MIN_LEN - 1)), Err(PasswordError::TooShort));
        assert_eq!(validate(&"x".repeat(MIN_LEN)), Ok(()));
        assert_eq!(validate(&"x".repeat(MAX_LEN)), Ok(()));
        assert_eq!(validate(&"x".repeat(MAX_LEN + 1)), Err(PasswordError::TooLong));
    }

    /// Length is counted in characters, not bytes, so a short non-ASCII
    /// password is not accidentally accepted or rejected on its encoding.
    #[test]
    fn length_counts_characters_not_bytes() {
        // Seven emoji: 28 bytes, but seven characters, so too short.
        assert_eq!(validate(&"😀".repeat(7)), Err(PasswordError::TooShort));
        assert_eq!(validate(&"😀".repeat(8)), Ok(()));
    }

    #[test]
    fn the_obvious_passwords_are_refused() {
        assert_eq!(validate("password"), Err(PasswordError::TooCommon));
        assert_eq!(validate("PASSWORD"), Err(PasswordError::TooCommon));
        assert_eq!(validate("Minecraft"), Err(PasswordError::TooCommon));
        assert_eq!(validate("12345678"), Err(PasswordError::TooCommon));
        // But something merely containing one is fine.
        assert_eq!(validate("my password is long"), Ok(()));
    }

    #[test]
    fn prepare_checks_the_confirmation() {
        assert_eq!(
            prepare("a good long password", "a different one"),
            Err(PasswordError::Mismatch)
        );
        // A bad password reports its own fault, not the mismatch.
        assert_eq!(prepare("short", "nope"), Err(PasswordError::TooShort));
        let stored = prepare("a good long password", "a good long password").unwrap();
        assert!(verify("a good long password", &stored));
    }

    #[test]
    fn the_dummy_verification_does_not_panic_and_is_reusable() {
        verify_dummy("anything");
        verify_dummy("");
        verify_dummy(&"x".repeat(1000));
    }

    #[test]
    fn emails_are_optional_and_loosely_checked() {
        assert_eq!(clean_email(""), Ok(None));
        assert_eq!(clean_email("   "), Ok(None));
        assert_eq!(clean_email("Spam@Grisu.app"), Ok(Some("spam@grisu.app".into())));
        // Real addresses that a stricter pattern would wrongly reject.
        assert!(clean_email("a+b.c-d_e@sub.example.co.uk").is_ok());
        assert!(clean_email("\"odd\"@example.com").is_ok());
    }

    #[test]
    fn malformed_emails_are_refused() {
        for bad in [
            "no-at-sign", "@example.com", "user@", "user@@example.com",
            "user@nodot", "user@.com", "user@example.", "user name@example.com",
        ] {
            assert_eq!(clean_email(bad), Err(EmailError::Malformed), "{bad}");
        }
        assert_eq!(
            clean_email(&format!("{}@example.com", "x".repeat(300))),
            Err(EmailError::TooLong)
        );
    }
}
