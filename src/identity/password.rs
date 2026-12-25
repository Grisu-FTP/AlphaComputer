//! Password hashing, and the rules a password has to pass.
//!
//! **Argon2id, with the crate's recommended parameters.** Memory-hard, so a
//! stolen database costs an attacker RAM per guess rather than just GPU cycles.
//! The stored value is a PHC string -- `$argon2id$v=19$m=...,t=...,p=...$salt$hash`
//! -- which carries its own salt and parameters, so raising the cost later does
//! not invalidate the hashes already stored.
//!
//! **There are no strength rules.** No minimum length, no composition
//! requirements, no blocklist -- any password a person is willing to type is
//! accepted, and only an empty one is refused. The single remaining bound is
//! [`MAX_LEN`], which is a denial-of-service guard rather than a policy: nobody
//! types it, and it exists so a request cannot hand Argon2 an unbounded amount
//! of data to hash.

use tokio::sync::{Semaphore, SemaphorePermit};

use argon2::password_hash::phc::PasswordHash;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};

/// A ceiling so that a request cannot make the server hash an arbitrary amount
/// of data. Argon2 itself would accept far more.
///
/// **This is not a rule a player is meant to meet** -- it is four times longer
/// than the longest passphrase anyone types, and it is here so the hash input is
/// bounded by something other than the HTTP body limit.
pub const MAX_LEN: usize = 1024;

pub const MAX_EMAIL_LEN: usize = 254;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("please enter a password")]
    Empty,
    #[error("a password may be at most {MAX_LEN} characters")]
    TooLong,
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

/// Checks a password before it is hashed.
///
/// **Only two things are refused**: nothing at all, and something longer than
/// [`MAX_LEN`]. A password is not judged on its strength -- see the module
/// header for why, and `docs/identity.md` for what that costs.
pub fn validate(password: &str) -> Result<(), PasswordError> {
    if password.is_empty() {
        return Err(PasswordError::Empty);
    }
    // Counted in characters, because that is what a person typed.
    if password.chars().count() > MAX_LEN {
        return Err(PasswordError::TooLong);
    }
    Ok(())
}

/// Validates, checks the confirmation, and hashes. One function so that a caller
/// cannot hash something it forgot to validate.
pub fn prepare(password: &str, confirm: &str) -> Result<String, PasswordError> {
    validate(password)?;
    // Compared after validation so a mismatch on an empty password reports the
    // more useful of the two problems.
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

/// How many passwords one [`Gate`] checks at a time, and how many may be there
/// at all, waiting included. A check is some 20 ms and 19 MiB, so the last in
/// line waits a few tenths of a second: less than a console's retry.
const CHECKED_AT_ONCE: usize = 2;
const IN_LINE: usize = 32;

/// **Where Argon2 runs, and the only place it may.** It is slow on purpose, so
/// anybody who can ask for it can ask for all of it: it stays off the threads
/// that serve everything else, away from every lock, and at a rate that leaves
/// the machine to the players however many are asking.
pub struct Gate {
    line: Semaphore,
    turn: Semaphore,
}

/// One each, so a flood of forged logins on the console port does not also shut
/// the website's form.
pub static CONSOLES: Gate = Gate::new();
pub static WEBSITE: Gate = Gate::new();

/// A place in a [`Gate`]'s line.
pub struct Place {
    gate: &'static Gate,
    held: SemaphorePermit<'static>,
}

impl Gate {
    const fn new() -> Self {
        Self { line: Semaphore::const_new(IN_LINE), turn: Semaphore::const_new(CHECKED_AT_ONCE) }
    }

    /// `None` when the line is full. The caller turns the login away.
    pub fn enter(&'static self) -> Option<Place> {
        self.line.try_acquire().ok().map(|held| Place { gate: self, held })
    }
}

impl Place {
    /// Waits for its turn, then runs `work` on a blocking thread. `None` only
    /// if it panicked.
    pub async fn run<T: Send + 'static>(
        self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let turn = self.gate.turn.acquire().await.ok()?;
        let held = self.held;
        tokio::task::spawn_blocking(move || {
            // **Held by the work, not by whoever waits for it.** A browser that
            // hangs up cancels the wait and not the hash, and would otherwise
            // free the turn for another one.
            let _held = (turn, held);
            work()
        })
        .await
        .ok()
    }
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

    /// The whole policy: anything but nothing, up to the safety ceiling.
    #[test]
    fn any_non_empty_password_is_accepted() {
        assert_eq!(validate(""), Err(PasswordError::Empty));
        for ok in ["a", "1", " ", "short", "password", "12345678", "correct horse"] {
            assert_eq!(validate(ok), Ok(()), "{ok:?} should be accepted");
        }
        assert_eq!(validate(&"x".repeat(MAX_LEN)), Ok(()));
        assert_eq!(validate(&"x".repeat(MAX_LEN + 1)), Err(PasswordError::TooLong));
    }

    /// A one-character password must still hash and verify like any other.
    #[test]
    fn a_short_password_still_round_trips() {
        let stored = prepare("a", "a").unwrap();
        assert!(stored.starts_with("$argon2id$"));
        assert!(verify("a", &stored));
        assert!(!verify("b", &stored));
        assert!(!verify("", &stored));
    }

    /// The ceiling counts characters, not bytes, so a multi-byte password is not
    /// rejected on its encoding.
    #[test]
    fn the_ceiling_counts_characters_not_bytes() {
        // MAX_LEN emoji is four times MAX_LEN bytes, and is still accepted.
        assert_eq!(validate(&"😀".repeat(MAX_LEN)), Ok(()));
        assert_eq!(validate(&"😀".repeat(MAX_LEN + 1)), Err(PasswordError::TooLong));
    }

    #[test]
    fn prepare_checks_the_confirmation() {
        assert_eq!(
            prepare("a good long password", "a different one"),
            Err(PasswordError::Mismatch)
        );
        // An empty password reports its own fault, not the mismatch.
        assert_eq!(prepare("", "nope"), Err(PasswordError::Empty));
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
