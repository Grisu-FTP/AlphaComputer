//! The bridge from a console to the website: link codes and browser sessions.
//!
//! **A link code proves possession of a console, not of an account.** A player
//! asks their 3DS for a code, the console shows eight characters, and typing
//! those in proves they hold a console that already passed the Ed25519
//! challenge. That is what links a console to an account, and -- once linked --
//! what lets them sign in from the console without a password.
//!
//! Accounts themselves are registered with a username and a password; see
//! [`crate::identity::password`]. The two paths meet here, in [`Viewer`]: a
//! browser session may know an account, a console, or both.

use anyhow::{Context, Result};
use rand::Rng;
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::db::{now_unix, Db};
use crate::identity::account::AccountId;
use crate::identity::platform_id::{Platform, PlatformId};

/// The same unambiguous alphabet the join codes use. A player reads this off a
/// 3DS screen and types it on a keyboard; `O` against `0` would cost support
/// time forever.
const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTVWXYZ23456789";

pub const CODE_LEN: usize = 8;

/// Ten minutes: long enough to walk to a computer, short enough that a code
/// left on a screen is not a standing invitation.
pub const TTL_SECONDS: i64 = 600;

/// A web session lasts a month. Re-authenticating means picking up a console,
/// so this should not be short.
pub const SESSION_TTL_SECONDS: i64 = 30 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("that code does not exist, or has expired")]
    Unknown,
    #[error("that code has already been used")]
    AlreadyUsed,
}

/// Below this much life left, a repeat gets a fresh code rather than the old
/// one. A player who comes back to the screen nine minutes later should not be
/// handed something that dies while they are typing it.
const REUSE_FLOOR_SECONDS: i64 = 60;

/// Issues a code for an authenticated console, or hands back the one it already
/// has.
///
/// **A repeated request is the same code, not a new one.** `RequestLinkCode`
/// arrives over UDP and the console resends it every 900 ms until an answer
/// lands, so an answer that was merely slow would otherwise retire the code
/// already on the screen and leave the player typing one this table no longer
/// holds. Retransmitting is the console being correct; treating the repeat as a
/// second request was this function being wrong.
pub fn issue(db: &Db, identity: &PlatformId) -> Result<(String, i64)> {
    let now = now_unix();
    db.raw(|conn| {
        let live: Option<(String, i64)> = conn
            .query_row(
                "SELECT code, expires_at FROM link_code
                 WHERE platform = ?1 AND platform_id = ?2
                   AND used_at IS NULL AND expires_at >= ?3
                 ORDER BY expires_at DESC LIMIT 1",
                params![
                    identity.platform().tag(),
                    identity.id(),
                    now + REUSE_FLOOR_SECONDS
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((code, expires_at)) = live {
            return Ok((code, expires_at - now));
        }
        conn.execute(
            "DELETE FROM link_code WHERE platform = ?1 AND platform_id = ?2 AND used_at IS NULL",
            params![identity.platform().tag(), identity.id()],
        )?;
        let mut rng = rand::thread_rng();
        for _ in 0..16 {
            let code: String = (0..CODE_LEN)
                .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
                .collect();
            let inserted = conn.execute(
                "INSERT INTO link_code (code, platform, platform_id, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
                params![
                    code,
                    identity.platform().tag(),
                    identity.id(),
                    now,
                    now + TTL_SECONDS
                ],
            )?;
            if inserted == 1 {
                return Ok((code, TTL_SECONDS));
            }
        }
        anyhow::bail!("could not find a free link code")
    })
}

/// Spends a code and returns the console it belongs to.
///
/// **Single use, checked in the same statement that marks it used.** A code
/// typed into two browsers at once must work exactly once, and the `used_at IS
/// NULL` predicate in the `UPDATE` is what guarantees that rather than a
/// read-then-write that could interleave.
pub fn redeem(db: &Db, code: &str) -> Result<PlatformId> {
    let folded: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    let now = now_unix();
    db.raw(|conn| {
        let changed = conn.execute(
            "UPDATE link_code SET used_at = ?2
             WHERE code = ?1 AND used_at IS NULL AND expires_at >= ?2",
            params![folded, now],
        )?;
        if changed == 0 {
            // Distinguish "used" from "never existed" only for the error text;
            // both are refusals.
            let used: Option<i64> = conn
                .query_row(
                    "SELECT used_at FROM link_code WHERE code = ?1",
                    params![folded],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            return Err(if used.is_some() {
                LinkError::AlreadyUsed.into()
            } else {
                LinkError::Unknown.into()
            });
        }
        let (platform, id): (String, String) = conn.query_row(
            "SELECT platform, platform_id FROM link_code WHERE code = ?1",
            params![folded],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let platform = Platform::from_tag(&platform).context("unknown platform in link_code")?;
        Ok(PlatformId::new(platform, &id)?)
    })
}

/// Who a browser cookie belongs to. Either half may be absent: a password login
/// knows an account and no console, a console that has not been linked yet
/// knows a console and no account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Viewer {
    pub account: Option<AccountId>,
    pub console: Option<PlatformId>,
}

impl Viewer {
    pub fn is_signed_in(&self) -> bool {
        self.account.is_some() || self.console.is_some()
    }
}

fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill(&mut bytes);
    hex::encode(bytes)
}

/// What the database holds in place of a session's token. **A copy of the file
/// must not sign anybody in**, and a backup is one. The token is 32 random bytes,
/// so there is nothing to guess and no salt or slow hash is needed.
fn hash_of(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Starts a browser session for an account that has just signed in with a
/// password, or just registered. No console is attached.
pub fn open_account_session(db: &Db, account: AccountId) -> Result<String> {
    let now = now_unix();
    let token = new_token();
    db.raw(|conn| {
        conn.execute(
            "INSERT INTO web_session (token_hash, account_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![hash_of(&token), account.0, now, now + SESSION_TTL_SECONDS],
        )?;
        Ok(())
    })?;
    Ok(token)
}

/// Starts a browser session for a console that has just redeemed a link code.
///
/// **If that console is already linked, this is also an account session** --
/// which is the whole convenience of the link code after the first use: a
/// player can sign in from their 3DS without typing a password into a browser.
pub fn open_console_session(db: &Db, identity: &PlatformId) -> Result<String> {
    let now = now_unix();
    let token = new_token();
    db.raw(|conn| {
        let account: Option<i64> = conn.query_row(
            "SELECT account_id FROM identity WHERE platform = ?1 AND platform_id = ?2",
            params![identity.platform().tag(), identity.id()],
            |row| row.get(0),
        )?;
        conn.execute(
            "INSERT INTO web_session (token_hash, account_id, platform, platform_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                hash_of(&token),
                account,
                identity.platform().tag(),
                identity.id(),
                now,
                now + SESSION_TTL_SECONDS
            ],
        )?;
        Ok(())
    })?;
    Ok(token)
}

/// Resolves a cookie.
///
/// **The account is re-read from the console's current row rather than taken
/// from the session**, so linking a console updates an open browser session
/// without a re-login -- and a console that is on no account any more opens
/// none, whatever the session was opened with.
pub fn whoami(db: &Db, token: &str) -> Result<Option<Viewer>> {
    let now = now_unix();
    db.raw(|conn| {
        let row: Option<(Option<i64>, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT account_id, platform, platform_id FROM web_session
                 WHERE token_hash = ?1 AND expires_at >= ?2",
                params![hash_of(token), now],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((account, platform, id)) = row else {
            return Ok(None);
        };

        let console = match (platform.as_deref().and_then(Platform::from_tag), id) {
            (Some(platform), Some(id)) => Some(PlatformId::new(platform, &id)?),
            _ => None,
        };
        let account = match &console {
            Some(console) => conn
                .query_row(
                    "SELECT account_id FROM identity WHERE platform = ?1 AND platform_id = ?2",
                    params![console.platform().tag(), console.id()],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten(),
            None => account,
        };
        Ok(Some(Viewer { account: account.map(AccountId), console }))
    })
}

/// Signs an account out of every browser but the one holding `keep`, those its
/// consoles signed in included. **For a password change**, which is what
/// somebody does when another person has got in.
pub fn end_other_sessions(db: &Db, account: AccountId, keep: &str) -> Result<()> {
    db.raw(|conn| {
        conn.execute(
            "DELETE FROM web_session
             WHERE token_hash != ?2
               AND (account_id = ?1
                    OR (platform, platform_id) IN
                       (SELECT platform, platform_id FROM identity WHERE account_id = ?1))",
            params![account.0, hash_of(keep)],
        )?;
        Ok(())
    })
}

pub fn end_web_session(db: &Db, token: &str) -> Result<()> {
    db.raw(|conn| {
        conn.execute("DELETE FROM web_session WHERE token_hash = ?1", params![hash_of(token)])?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::auth::PublicKey;
    use crate::identity::platform_id::friend_code_for;

    fn setup() -> (Db, PlatformId) {
        let db = Db::in_memory().unwrap();
        let code = format!("{:012}", friend_code_for(0x1111_1111));
        let id = PlatformId::new(Platform::Ctr, &code).unwrap();
        let key = {
            use ed25519_dalek::SigningKey;
            let s = SigningKey::from_bytes(&[1; 32]);
            PublicKey::from_bytes(s.verifying_key().as_bytes()).unwrap()
        };
        db.record_login(&id, &key, Some("Grisu"), true, id.platform().default_port()).unwrap();
        (db, id)
    }

    #[test]
    fn a_code_round_trips_from_console_to_browser() {
        let (db, id) = setup();
        let (code, ttl) = issue(&db, &id).unwrap();
        assert_eq!(code.len(), CODE_LEN);
        assert_eq!(ttl, TTL_SECONDS);
        assert_eq!(redeem(&db, &code).unwrap(), id);
    }

    /// Typed by a person, so case and stray separators must not matter.
    #[test]
    fn redemption_is_forgiving_about_how_it_was_typed() {
        let (db, id) = setup();
        let (code, _) = issue(&db, &id).unwrap();
        let typed = format!(" {}-{} ", &code[..4], &code[4..]).to_lowercase();
        assert_eq!(redeem(&db, &typed).unwrap(), id);
    }

    #[test]
    fn a_code_works_exactly_once() {
        let (db, id) = setup();
        let (code, _) = issue(&db, &id).unwrap();
        assert!(redeem(&db, &code).is_ok());
        let again = redeem(&db, &code);
        assert_eq!(
            again.unwrap_err().downcast::<LinkError>().unwrap(),
            LinkError::AlreadyUsed
        );
    }

    /// **The console resends `RequestLinkCode` until it is answered**, every
    /// 900 ms, because that is what an unacknowledged UDP request must do. Each
    /// repeat used to mint a new code and delete the previous one, so the code
    /// on the 3DS screen came from the first answer while the table held the
    /// one made by the second -- and every code a player typed was refused.
    #[test]
    fn a_repeated_request_returns_the_code_already_on_the_screen() {
        let (db, id) = setup();
        let (shown, ttl) = issue(&db, &id).unwrap();
        let (again, ttl_again) = issue(&db, &id).unwrap();
        assert_eq!(shown, again, "a retransmit must not retire the shown code");
        assert!(ttl_again <= ttl, "the reissued life counts down, it does not reset");
        assert_eq!(redeem(&db, &shown).unwrap(), id);
    }

    /// Reuse stops short of handing back something about to die, so coming back
    /// to the screen late gets a code with time to type it.
    #[test]
    fn a_nearly_expired_code_is_replaced_rather_than_reused() {
        let (db, id) = setup();
        let (old, _) = issue(&db, &id).unwrap();
        db.raw(|conn| {
            conn.execute(
                "UPDATE link_code SET expires_at = ?1",
                params![now_unix() + REUSE_FLOOR_SECONDS - 1],
            )?;
            Ok(())
        })
        .unwrap();
        let (fresh, ttl) = issue(&db, &id).unwrap();
        assert_ne!(old, fresh);
        assert_eq!(ttl, TTL_SECONDS);
        assert!(redeem(&db, &old).is_err(), "the replaced code must not work");
        assert_eq!(redeem(&db, &fresh).unwrap(), id);
    }

    #[test]
    fn an_unknown_code_is_refused() {
        let (db, _) = setup();
        let err = redeem(&db, "ZZZZZZZZ").unwrap_err();
        assert_eq!(err.downcast::<LinkError>().unwrap(), LinkError::Unknown);
    }

    #[test]
    fn an_expired_code_is_refused_and_swept() {
        let (db, id) = setup();
        let (code, _) = issue(&db, &id).unwrap();
        db.raw(|conn| {
            conn.execute(
                "UPDATE link_code SET expires_at = ?1",
                params![now_unix() - 1],
            )?;
            Ok(())
        })
        .unwrap();
        assert!(redeem(&db, &code).is_err());
        assert!(db.sweep_expired().unwrap() >= 1);
    }

    #[test]
    fn a_console_session_identifies_its_console_and_can_be_ended() {
        let (db, id) = setup();
        let token = open_console_session(&db, &id).unwrap();
        let viewer = whoami(&db, &token).unwrap().unwrap();
        assert_eq!(viewer.console, Some(id));
        assert_eq!(viewer.account, None, "an unlinked console has no account");
        assert!(viewer.is_signed_in());
        assert_eq!(whoami(&db, "not-a-token").unwrap(), None);
        end_web_session(&db, &token).unwrap();
        assert_eq!(whoami(&db, &token).unwrap(), None);
    }

    /// A password login knows an account and no console.
    #[test]
    fn an_account_session_has_no_console() {
        use crate::identity::account::Handle;
        let (db, _) = setup();
        let account = db
            .register_account(&Handle::new("Grisu").unwrap(), "Grisu", "$fake$hash")
            .unwrap();
        let token = open_account_session(&db, account.id).unwrap();
        let viewer = whoami(&db, &token).unwrap().unwrap();
        assert_eq!(viewer.account, Some(account.id));
        assert_eq!(viewer.console, None);
    }

    /// Linking a console must upgrade a session that is already open.
    #[test]
    fn linking_upgrades_an_open_console_session() {
        use crate::identity::account::Handle;
        let (db, id) = setup();
        let token = open_console_session(&db, &id).unwrap();
        assert_eq!(whoami(&db, &token).unwrap().unwrap().account, None);

        let account = db
            .register_account(&Handle::new("Grisu").unwrap(), "Grisu", "$fake$hash")
            .unwrap();
        db.link_identity(&id, account.id).unwrap();

        let viewer = whoami(&db, &token).unwrap().unwrap();
        assert_eq!(viewer.account, Some(account.id), "no re-login needed");
        assert_eq!(viewer.console, Some(id));
    }

    #[test]
    fn an_expired_web_session_stops_working() {
        let (db, id) = setup();
        let token = open_console_session(&db, &id).unwrap();
        db.raw(|conn| {
            conn.execute(
                "UPDATE web_session SET expires_at = ?1",
                params![now_unix() - 1],
            )?;
            Ok(())
        })
        .unwrap();
        assert_eq!(whoami(&db, &token).unwrap(), None);
    }

    #[test]
    fn codes_avoid_confusable_characters() {
        let (db, id) = setup();
        for _ in 0..50 {
            let (code, _) = issue(&db, &id).unwrap();
            for c in code.chars() {
                assert!(!matches!(c, 'O' | '0' | 'I' | '1' | 'U'), "confusable in {code}");
            }
        }
    }

    #[test]
    fn a_copy_of_the_database_signs_nobody_in() {
        let (db, id) = setup();
        let token = open_console_session(&db, &id).unwrap();
        let stored: String = db
            .raw(|conn| Ok(conn.query_row("SELECT token_hash FROM web_session", [], |r| r.get(0))?))
            .unwrap();
        assert_ne!(stored, token);
        assert_eq!(whoami(&db, &stored).unwrap(), None);
        assert!(whoami(&db, &token).unwrap().is_some());
    }
}
