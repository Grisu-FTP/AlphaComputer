//! SQLite persistence.
//!
//! **One file, no server.** A rendezvous holds a few thousand rows and writes
//! a handful a second; anything heavier would be a worse answer, not a better
//! one. The connection is behind a mutex because that is honest about what
//! SQLite does anyway, and because every query here is measured in microseconds.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

use crate::identity::account::{Account, AccountError, AccountId, Handle, Identity};
use crate::identity::auth::PublicKey;
use crate::identity::password;
use crate::identity::platform_id::{Platform, PlatformId};

pub const SCHEMA: &str = include_str!("../migrations/0001_initial.sql");

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub struct Db {
    conn: Mutex<Connection>,
}

/// What a login did, so the caller can tell the console whether it has just
/// taken ownership of this identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginResult {
    pub identity: Identity,
    pub account: Option<Account>,
    pub first_claim: bool,
}

impl Db {
    pub fn open(path: &str) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("opening the database at {path}"))?;
        Self::from_connection(conn)
    }

    pub fn in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.execute_batch(SCHEMA).context("applying the schema")?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.conn.lock().expect("database mutex poisoned");
        f(&conn)
    }

    /// The key bound to an identity, if anyone has claimed it.
    pub fn bound_key(&self, id: &PlatformId) -> Result<Option<PublicKey>> {
        self.with(|conn| {
            let raw: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT public_key FROM identity WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id()],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(match raw {
                Some(bytes) => Some(PublicKey::from_bytes(&bytes)?),
                None => None,
            })
        })
    }

    /// Writes a first claim, or refreshes an existing identity's name and
    /// `last_seen`. The caller must have verified the signature first --
    /// **this function does not check anything**, it records a decision already
    /// made in [`crate::identity::auth`].
    pub fn record_login(
        &self,
        id: &PlatformId,
        key: &PublicKey,
        platform_name: Option<&str>,
        first_claim: bool,
    ) -> Result<LoginResult> {
        let now = now_unix();
        self.with(|conn| {
            if first_claim {
                // `ON CONFLICT DO NOTHING` closes the race between two consoles
                // claiming the same free identity at once: the second one's
                // insert does nothing and the row it then reads is the winner's,
                // whose key will not match -- so it is refused rather than
                // silently rebinding.
                conn.execute(
                    "INSERT INTO identity
                       (platform, platform_id, public_key, platform_name, claimed_at, last_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5)
                     ON CONFLICT(platform, platform_id) DO NOTHING",
                    params![id.platform().tag(), id.id(), key.as_bytes().as_slice(), platform_name, now],
                )?;
                conn.execute(
                    "INSERT INTO play_stats (platform, platform_id) VALUES (?1, ?2)
                     ON CONFLICT DO NOTHING",
                    params![id.platform().tag(), id.id()],
                )?;
            } else {
                conn.execute(
                    "UPDATE identity SET last_seen = ?3, platform_name = COALESCE(?4, platform_name)
                     WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id(), now, platform_name],
                )?;
            }
            let identity = read_identity(conn, id)?
                .context("the identity vanished between the write and the read")?;
            let account = match identity.account {
                Some(account_id) => read_account(conn, account_id)?,
                None => None,
            };
            Ok(LoginResult { identity, account, first_claim })
        })
    }

    pub fn identity(&self, id: &PlatformId) -> Result<Option<Identity>> {
        self.with(|conn| read_identity(conn, id))
    }

    pub fn account(&self, id: AccountId) -> Result<Option<Account>> {
        self.with(|conn| read_account(conn, id))
    }

    pub fn account_by_handle(&self, handle: &str) -> Result<Option<Account>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, handle, display_name, email FROM account WHERE handle_folded = ?1",
                params![handle.to_ascii_lowercase()],
                map_account,
            )
            .optional()
            .map_err(Into::into)
        })
    }

    /// Registers an account from the website. **No console is involved** -- a
    /// player signs up with a username and a password, and links consoles
    /// afterwards.
    ///
    /// `password_hash` is already an Argon2id PHC string; this function never
    /// sees a plaintext password, which is what keeps the hashing decision in
    /// one place.
    pub fn register_account(
        &self,
        handle: &Handle,
        display_name: &str,
        password_hash: &str,
        email: Option<&str>,
    ) -> Result<Account> {
        let now = now_unix();
        self.with(|conn| {
            let taken: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM account WHERE handle_folded = ?1)",
                params![handle.folded()],
                |row| row.get(0),
            )?;
            if taken {
                return Err(AccountError::HandleTaken(handle.as_str().into()).into());
            }
            if let Some(email) = email {
                let used: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM account WHERE email = ?1)",
                    params![email],
                    |row| row.get(0),
                )?;
                if used {
                    return Err(AccountError::EmailTaken.into());
                }
            }
            conn.execute(
                "INSERT INTO account
                   (handle_folded, handle, display_name, password_hash, email, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    handle.folded(),
                    handle.as_str(),
                    display_name,
                    password_hash,
                    email,
                    now
                ],
            )?;
            Ok(Account {
                id: AccountId(conn.last_insert_rowid()),
                handle: handle.clone(),
                display_name: display_name.to_string(),
                email: email.map(str::to_string),
            })
        })
    }

    /// Checks a username and password.
    ///
    /// **The same work is done whether or not the account exists.** An early
    /// return on an unknown username would make this a username oracle, since a
    /// missing row answers instantly and a real one costs an Argon2
    /// verification.
    pub fn verify_password_login(&self, username: &str, password: &str) -> Result<Option<Account>> {
        let row: Option<(Account, String)> = self.with(|conn| {
            conn.query_row(
                "SELECT id, handle, display_name, email, password_hash
                 FROM account WHERE handle_folded = ?1",
                params![username.trim().to_ascii_lowercase()],
                |row| Ok((map_account(row)?, row.get::<_, String>(4)?)),
            )
            .optional()
            .map_err(Into::into)
        })?;
        Ok(match row {
            Some((account, stored)) if password::verify(password, &stored) => Some(account),
            Some(_) => None,
            None => {
                password::verify_dummy(password);
                None
            }
        })
    }

    /// Replaces an account's password. The caller has already checked the old
    /// one and hashed the new one.
    pub fn set_password_hash(&self, account: AccountId, password_hash: &str) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "UPDATE account SET password_hash = ?1 WHERE id = ?2",
                params![password_hash, account.0],
            )?;
            Ok(())
        })
    }

    /// The stored hash, for checking a password the caller was given.
    pub fn password_hash(&self, account: AccountId) -> Result<Option<String>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT password_hash FROM account WHERE id = ?1",
                params![account.0],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
        })
    }

    pub fn set_email(&self, account: AccountId, email: Option<&str>) -> Result<()> {
        self.with(|conn| {
            if let Some(email) = email {
                let used: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM account WHERE email = ?1 AND id != ?2)",
                    params![email, account.0],
                    |row| row.get(0),
                )?;
                if used {
                    return Err(AccountError::EmailTaken.into());
                }
            }
            conn.execute(
                "UPDATE account SET email = ?1 WHERE id = ?2",
                params![email, account.0],
            )?;
            Ok(())
        })
    }

    /// Points a console at an account. Refuses one that already belongs to a
    /// different account -- moving a console between accounts is an unlink then
    /// a link, so that it is always two deliberate steps.
    pub fn link_identity(&self, id: &PlatformId, account: AccountId) -> Result<()> {
        self.with(|conn| {
            let current: Option<Option<i64>> = conn
                .query_row(
                    "SELECT account_id FROM identity WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id()],
                    |row| row.get(0),
                )
                .optional()?;
            match current {
                None => anyhow::bail!("no such identity"),
                Some(Some(existing)) if existing != account.0 => {
                    return Err(AccountError::AlreadyLinked(id.canonical()).into())
                }
                Some(Some(_)) => return Ok(()), // Already there.
                Some(None) => {}
            }
            let linked = count_linked(conn, account)?;
            crate::identity::account::can_link(
                &read_identity(conn, id)?.context("no such identity")?,
                account,
                linked,
            )?;
            conn.execute(
                "UPDATE identity SET account_id = ?1 WHERE platform = ?2 AND platform_id = ?3",
                params![account.0, id.platform().tag(), id.id()],
            )?;
            Ok(())
        })
    }

    pub fn unlink_identity(&self, id: &PlatformId, account: AccountId) -> Result<()> {
        self.with(|conn| {
            crate::identity::account::can_unlink(count_linked(conn, account)?)?;
            conn.execute(
                "UPDATE identity SET account_id = NULL
                 WHERE platform = ?1 AND platform_id = ?2 AND account_id = ?3",
                params![id.platform().tag(), id.id(), account.0],
            )?;
            Ok(())
        })
    }

    pub fn identities_for(&self, account: AccountId) -> Result<Vec<Identity>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT platform, platform_id, platform_name, account_id
                 FROM identity WHERE account_id = ?1 ORDER BY claimed_at",
            )?;
            let rows = stmt.query_map(params![account.0], map_identity)?;
            let mut out = Vec::new();
            for row in rows {
                if let Some(identity) = row?? {
                    out.push(identity);
                }
            }
            Ok(out)
        })
    }

    pub fn set_display_name(&self, account: AccountId, name: &str) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "UPDATE account SET display_name = ?1 WHERE id = ?2",
                params![name, account.0],
            )?;
            Ok(())
        })
    }

    /// Counters for the website. Called once per session, not per packet.
    pub fn bump_stat(&self, id: &PlatformId, column: StatColumn, by: i64) -> Result<()> {
        self.with(|conn| {
            // The column name is from a closed enum, never from input.
            let sql = format!(
                "UPDATE play_stats SET {} = {} + ?3 WHERE platform = ?1 AND platform_id = ?2",
                column.as_str(),
                column.as_str()
            );
            conn.execute(&sql, params![id.platform().tag(), id.id(), by])?;
            Ok(())
        })
    }

    pub fn stats_for(&self, id: &PlatformId) -> Result<PlayStats> {
        self.with(|conn| {
            conn.query_row(
                "SELECT sessions_hosted, sessions_joined, direct_links, relayed_links, seconds_online
                 FROM play_stats WHERE platform = ?1 AND platform_id = ?2",
                params![id.platform().tag(), id.id()],
                |row| {
                    Ok(PlayStats {
                        sessions_hosted: row.get(0)?,
                        sessions_joined: row.get(1)?,
                        direct_links: row.get(2)?,
                        relayed_links: row.get(3)?,
                        seconds_online: row.get(4)?,
                    })
                },
            )
            .optional()
            .map(Option::unwrap_or_default)
            .map_err(Into::into)
        })
    }

    /// Server-wide totals for the front page.
    pub fn totals(&self) -> Result<Totals> {
        self.with(|conn| {
            conn.query_row(
                "SELECT
                   (SELECT COUNT(*) FROM identity),
                   (SELECT COUNT(*) FROM account),
                   (SELECT COALESCE(SUM(direct_links), 0) FROM play_stats),
                   (SELECT COALESCE(SUM(relayed_links), 0) FROM play_stats)",
                [],
                |row| {
                    Ok(Totals {
                        identities: row.get(0)?,
                        accounts: row.get(1)?,
                        direct_links: row.get(2)?,
                        relayed_links: row.get(3)?,
                    })
                },
            )
            .map_err(Into::into)
        })
    }

    /// Clears expired link codes and web sessions. Cheap; run on a timer.
    pub fn sweep_expired(&self) -> Result<usize> {
        let now = now_unix();
        self.with(|conn| {
            let a = conn.execute("DELETE FROM link_code WHERE expires_at < ?1", params![now])?;
            let b = conn.execute("DELETE FROM web_session WHERE expires_at < ?1", params![now])?;
            Ok(a + b)
        })
    }

    /// Exposed for the link-code module, which owns its own table's logic.
    pub(crate) fn raw<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.with(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatColumn {
    SessionsHosted,
    SessionsJoined,
    DirectLinks,
    RelayedLinks,
    SecondsOnline,
}

impl StatColumn {
    fn as_str(self) -> &'static str {
        match self {
            StatColumn::SessionsHosted => "sessions_hosted",
            StatColumn::SessionsJoined => "sessions_joined",
            StatColumn::DirectLinks => "direct_links",
            StatColumn::RelayedLinks => "relayed_links",
            StatColumn::SecondsOnline => "seconds_online",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlayStats {
    pub sessions_hosted: i64,
    pub sessions_joined: i64,
    pub direct_links: i64,
    pub relayed_links: i64,
    pub seconds_online: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub identities: i64,
    pub accounts: i64,
    pub direct_links: i64,
    pub relayed_links: i64,
}

fn count_linked(conn: &Connection, account: AccountId) -> Result<usize> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM identity WHERE account_id = ?1",
        params![account.0],
        |row| row.get(0),
    )?;
    Ok(n as usize)
}

fn map_account(row: &rusqlite::Row) -> rusqlite::Result<Account> {
    let handle: String = row.get(1)?;
    Ok(Account {
        id: AccountId(row.get(0)?),
        // Stored handles were validated on the way in; if one somehow is not,
        // fall back rather than fail a page load.
        handle: Handle::new(&handle).unwrap_or_else(|_| Handle::new("player").expect("valid")),
        display_name: row.get(2)?,
        email: row.get(3)?,
    })
}

type MappedIdentity = rusqlite::Result<Result<Option<Identity>>>;

fn map_identity(row: &rusqlite::Row) -> MappedIdentity {
    let platform: String = row.get(0)?;
    let id: String = row.get(1)?;
    let name: Option<String> = row.get(2)?;
    let account: Option<i64> = row.get(3)?;
    Ok((|| {
        let Some(platform) = Platform::from_tag(&platform) else {
            return Ok(None);
        };
        Ok(Some(Identity {
            platform_id: PlatformId::new(platform, &id)?,
            platform_name: name,
            account: account.map(AccountId),
        }))
    })())
}

fn read_identity(conn: &Connection, id: &PlatformId) -> Result<Option<Identity>> {
    let row: Option<MappedIdentity> = conn
        .query_row(
            "SELECT platform, platform_id, platform_name, account_id
             FROM identity WHERE platform = ?1 AND platform_id = ?2",
            params![id.platform().tag(), id.id()],
            |row| Ok(map_identity(row)),
        )
        .optional()?;
    match row {
        Some(inner) => inner?,
        None => Ok(None),
    }
}

fn read_account(conn: &Connection, id: AccountId) -> Result<Option<Account>> {
    conn.query_row(
        "SELECT id, handle, display_name, email FROM account WHERE id = ?1",
        params![id.0],
        map_account,
    )
    .optional()
    .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::platform_id::friend_code_for;

    fn id(principal: u32) -> PlatformId {
        let code = format!("{:012}", friend_code_for(principal));
        PlatformId::new(Platform::Ctr, &code).unwrap()
    }

    /// Registers and links in one step, which is what most of these tests want.
    fn account_with(db: &Db, handle: &str, name: &str, id: &PlatformId) -> Account {
        let account = db
            .register_account(&Handle::new(handle).unwrap(), name, "$argon2id$placeholder", None)
            .unwrap();
        db.link_identity(id, account.id).unwrap();
        account
    }

    fn key(seed: u8) -> PublicKey {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&[seed; 32]);
        PublicKey::from_bytes(signing.verifying_key().as_bytes()).unwrap()
    }

    #[test]
    fn a_first_claim_binds_a_key_that_survives_a_reload() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        assert_eq!(db.bound_key(&who).unwrap(), None);

        let result = db.record_login(&who, &key(1), Some("Grisu"), true).unwrap();
        assert!(result.first_claim);
        assert!(result.account.is_none());
        assert_eq!(db.bound_key(&who).unwrap(), Some(key(1)));
        assert_eq!(
            db.identity(&who).unwrap().unwrap().platform_name.as_deref(),
            Some("Grisu")
        );
    }

    /// Two consoles claiming the same free identity at the same instant: the
    /// second must not overwrite the first.
    #[test]
    fn a_racing_second_claim_does_not_rebind() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        db.record_login(&who, &key(1), None, true).unwrap();
        db.record_login(&who, &key(2), None, true).unwrap();
        assert_eq!(db.bound_key(&who).unwrap(), Some(key(1)));
    }

    #[test]
    fn a_later_login_refreshes_the_name_but_keeps_the_key() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        db.record_login(&who, &key(1), Some("Old"), true).unwrap();
        db.record_login(&who, &key(1), Some("New"), false).unwrap();
        assert_eq!(db.bound_key(&who).unwrap(), Some(key(1)));
        assert_eq!(
            db.identity(&who).unwrap().unwrap().platform_name.as_deref(),
            Some("New")
        );
        // A console that cannot report a name must not erase the stored one.
        db.record_login(&who, &key(1), None, false).unwrap();
        assert_eq!(
            db.identity(&who).unwrap().unwrap().platform_name.as_deref(),
            Some("New")
        );
    }

    #[test]
    fn an_account_gathers_several_consoles() {
        let db = Db::in_memory().unwrap();
        let ctr = id(0x1111_1111);
        let other = PlatformId::new(Platform::Cafe, &format!("{:012}", friend_code_for(0x2222_2222)))
            .unwrap();
        db.record_login(&ctr, &key(1), Some("Grisu"), true).unwrap();
        db.record_login(&other, &key(2), Some("G"), true).unwrap();

        let account = account_with(&db, "Grisu", "Grisu the Builder", &ctr);
        db.link_identity(&other, account.id).unwrap();

        let linked = db.identities_for(account.id).unwrap();
        assert_eq!(linked.len(), 2);

        // And a login now reports the account's name, not the console's.
        let login = db.record_login(&ctr, &key(1), Some("Grisu"), false).unwrap();
        assert_eq!(login.account.unwrap().display_name, "Grisu the Builder");
    }

    #[test]
    fn handles_are_unique_case_insensitively() {
        let db = Db::in_memory().unwrap();
        let a = id(0x1111_1111);
        let b = id(0x2222_2222);
        db.record_login(&a, &key(1), None, true).unwrap();
        db.record_login(&b, &key(2), None, true).unwrap();
        account_with(&db, "Grisu", "A", &a);
        let clash = db.register_account(
            &Handle::new("GRISU").unwrap(), "B", "$argon2id$placeholder", None);
        assert!(clash.is_err(), "a differently-cased handle must not be free");
        assert!(db.account_by_handle("grisu").is_ok_and(|o| o.is_some()));
    }

    #[test]
    fn a_console_cannot_belong_to_two_accounts() {
        let db = Db::in_memory().unwrap();
        let a = id(0x1111_1111);
        let b = id(0x2222_2222);
        db.record_login(&a, &key(1), None, true).unwrap();
        db.record_login(&b, &key(2), None, true).unwrap();
        let first = account_with(&db, "First", "A", &a);
        let second = account_with(&db, "Second", "B", &b);

        assert!(db.link_identity(&a, second.id).is_err());
        // Re-linking where it already is stays a no-op.
        assert!(db.link_identity(&a, first.id).is_ok());

        // Unlink then link is the supported route, and the last one is refused.
        assert!(db.unlink_identity(&a, first.id).is_err(), "it is the only console");
        db.link_identity(&b, first.id).unwrap_err();
    }

    #[test]
    fn unlinking_the_last_console_is_refused() {
        let db = Db::in_memory().unwrap();
        let a = id(0x1111_1111);
        let b = id(0x2222_2222);
        db.record_login(&a, &key(1), None, true).unwrap();
        db.record_login(&b, &key(2), None, true).unwrap();
        let account = account_with(&db, "Grisu", "A", &a);
        assert!(db.unlink_identity(&a, account.id).is_err());

        db.link_identity(&b, account.id).unwrap();
        db.unlink_identity(&a, account.id).unwrap();
        assert_eq!(db.identities_for(account.id).unwrap().len(), 1);
    }

    #[test]
    fn stats_accumulate_and_total() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        db.record_login(&who, &key(1), None, true).unwrap();
        db.bump_stat(&who, StatColumn::SessionsHosted, 1).unwrap();
        db.bump_stat(&who, StatColumn::DirectLinks, 3).unwrap();
        db.bump_stat(&who, StatColumn::RelayedLinks, 1).unwrap();

        let stats = db.stats_for(&who).unwrap();
        assert_eq!(stats.sessions_hosted, 1);
        assert_eq!(stats.direct_links, 3);

        let totals = db.totals().unwrap();
        assert_eq!(totals.identities, 1);
        assert_eq!(totals.direct_links, 3);
        assert_eq!(totals.relayed_links, 1);
    }

    /// Registration needs no console at all -- that is the whole point of the
    /// new flow.
    #[test]
    fn an_account_can_be_registered_with_no_console() {
        let db = Db::in_memory().unwrap();
        let hash = crate::identity::password::hash("a good long password").unwrap();
        let account = db
            .register_account(&Handle::new("Grisu").unwrap(), "Grisu", &hash, None)
            .unwrap();
        assert!(db.identities_for(account.id).unwrap().is_empty());
        assert_eq!(db.account(account.id).unwrap().unwrap().handle.as_str(), "Grisu");
    }

    #[test]
    fn a_password_login_accepts_the_right_password_and_nothing_else() {
        let db = Db::in_memory().unwrap();
        let hash = crate::identity::password::hash("a good long password").unwrap();
        db.register_account(&Handle::new("Grisu").unwrap(), "Grisu", &hash, None)
            .unwrap();

        assert!(db
            .verify_password_login("Grisu", "a good long password")
            .unwrap()
            .is_some());
        // The username is case-insensitive; the password is not.
        assert!(db
            .verify_password_login("GRISU", "a good long password")
            .unwrap()
            .is_some());
        assert!(db.verify_password_login("Grisu", "wrong").unwrap().is_none());
        assert!(db
            .verify_password_login("nobody", "a good long password")
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_password_can_be_changed_and_the_old_one_stops_working() {
        let db = Db::in_memory().unwrap();
        let first = crate::identity::password::hash("the first password").unwrap();
        let account = db
            .register_account(&Handle::new("Grisu").unwrap(), "Grisu", &first, None)
            .unwrap();
        let second = crate::identity::password::hash("the second password").unwrap();
        db.set_password_hash(account.id, &second).unwrap();

        assert!(db.verify_password_login("Grisu", "the first password").unwrap().is_none());
        assert!(db.verify_password_login("Grisu", "the second password").unwrap().is_some());
    }

    #[test]
    fn an_email_is_optional_and_unique_when_present() {
        let db = Db::in_memory().unwrap();
        let hash = "$argon2id$placeholder";
        // Any number of accounts may have none.
        db.register_account(&Handle::new("NoMailA").unwrap(), "A", hash, None).unwrap();
        db.register_account(&Handle::new("NoMailB").unwrap(), "B", hash, None).unwrap();

        let account = db
            .register_account(&Handle::new("Grisu").unwrap(), "G", hash, Some("a@b.com"))
            .unwrap();
        assert_eq!(account.email.as_deref(), Some("a@b.com"));

        let clash = db.register_account(&Handle::new("Other").unwrap(), "O", hash, Some("a@b.com"));
        assert!(clash.is_err(), "an address may be on only one account");

        // It can be changed and removed.
        db.set_email(account.id, Some("c@d.com")).unwrap();
        assert_eq!(db.account(account.id).unwrap().unwrap().email.as_deref(), Some("c@d.com"));
        db.set_email(account.id, None).unwrap();
        assert_eq!(db.account(account.id).unwrap().unwrap().email, None);
    }

    /// Setting an address another account already holds must be refused, but
    /// re-setting your own must not be.
    #[test]
    fn changing_an_email_respects_other_accounts() {
        let db = Db::in_memory().unwrap();
        let hash = "$argon2id$placeholder";
        let a = db
            .register_account(&Handle::new("Aaa").unwrap(), "A", hash, Some("a@b.com"))
            .unwrap();
        let b = db
            .register_account(&Handle::new("Bbb").unwrap(), "B", hash, Some("c@d.com"))
            .unwrap();
        assert!(db.set_email(b.id, Some("a@b.com")).is_err());
        assert!(db.set_email(a.id, Some("a@b.com")).is_ok(), "its own address");
    }

    #[test]
    fn stats_for_an_unknown_identity_are_zero_not_an_error() {
        let db = Db::in_memory().unwrap();
        assert_eq!(db.stats_for(&id(0x9999_9999)).unwrap(), PlayStats::default());
    }
}
