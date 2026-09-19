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

/// One schema version. **Never edit a migration that has shipped** -- add
/// another. `user_version` in the database file says which of these have run.
struct Migration {
    version: i32,
    sql: &'static str,
}

/// In order. The runner applies every entry above the database's current
/// version, each in its own transaction.
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: include_str!("../migrations/0001_initial.sql"),
    },
    Migration {
        version: 2,
        sql: include_str!("../migrations/0002_worlds_sent.sql"),
    },
    Migration {
        version: 3,
        sql: include_str!("../migrations/0003_display_name_24.sql"),
    },
];

/// The version a fresh database ends up at.
pub const SCHEMA_VERSION: i32 = 3;

/// Applies whatever is missing.
///
/// **`CREATE TABLE IF NOT EXISTS` is not a migration**, which is what this
/// function exists to fix: against a database whose `account` table already
/// existed, the initial schema silently skipped the table and then failed
/// creating an index on a column that had never been added. Versioning it means
/// a schema change reaches an existing file instead of erroring on it.
fn migrate(conn: &Connection) -> Result<()> {
    let mut version: i32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;

    if version == 0 && table_exists(conn, "account")? {
        // A database written before this runner existed. It has tables but no
        // stamp, so bring it up to v1 by hand and then stamp it.
        adopt_unversioned(conn)?;
        version = 1;
    }

    for migration in MIGRATIONS {
        if migration.version <= version {
            continue;
        }
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(migration.sql)
            .with_context(|| format!("applying migration {}", migration.version))?;
        // `user_version` takes no parameters, so it is formatted in -- from an
        // integer constant in this file, never from input.
        tx.execute_batch(&format!("PRAGMA user_version = {}", migration.version))?;
        tx.commit()?;
        tracing::info!(version = migration.version, "applied schema migration");
        version = migration.version;
    }
    Ok(())
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![name],
        |row| row.get(0),
    )?)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Brings a database written before `user_version` was stamped up to v1.
///
/// **This exists for the databases created between the first two commits of this
/// repository and nothing else.** Once no such file is in use it can be deleted
/// along with its call. It is deliberately additive: the only destructive step
/// is `web_session`, whose rows are browser sessions that cost nothing to lose
/// and whose columns changed nullability, which SQLite cannot alter in place.
fn adopt_unversioned(conn: &Connection) -> Result<()> {
    let tx = conn.unchecked_transaction()?;

    if !has_column(&tx, "account", "password_hash")? {
        // An empty hash can never verify -- `PasswordHash::new("")` fails and
        // `password::verify` returns false -- so an account that predates
        // passwords fails closed rather than being open.
        tx.execute_batch(
            "ALTER TABLE account ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''",
        )?;
        tracing::warn!(
            "this database predates passwords; existing accounts cannot sign in \
             until an operator sets a hash for them"
        );
    }
    if !has_column(&tx, "account", "email")? {
        tx.execute_batch("ALTER TABLE account ADD COLUMN email TEXT")?;
    }
    tx.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS account_email
           ON account(email) WHERE email IS NOT NULL",
    )?;

    // `platform`/`platform_id` went from NOT NULL to nullable and gained a
    // CHECK. Recreating is the only way; the rows are ephemeral.
    tx.execute_batch(
        "DROP TABLE IF EXISTS web_session;
         CREATE TABLE web_session (
             token       TEXT    PRIMARY KEY,
             account_id  INTEGER REFERENCES account(id) ON DELETE CASCADE,
             platform    TEXT,
             platform_id TEXT,
             created_at  INTEGER NOT NULL,
             expires_at  INTEGER NOT NULL,
             CHECK (account_id IS NOT NULL OR (platform IS NOT NULL AND platform_id IS NOT NULL))
         );
         CREATE INDEX IF NOT EXISTS web_session_expiry ON web_session(expires_at);",
    )?;

    // v1, not `SCHEMA_VERSION`: what this brings a file up to is the initial
    // schema, and every migration after it still has to run.
    tx.execute_batch("PRAGMA user_version = 1")?;
    tx.commit()?;
    tracing::info!("adopted a database that predates schema versioning");
    Ok(())
}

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
        // Connection-level pragmas, not schema. `journal_mode` in particular
        // cannot run inside the transaction a migration is applied in.
        conn.pragma_update(None, "journal_mode", "WAL")
            .context("enabling WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .context("enabling foreign keys")?;
        migrate(&conn).context("applying the schema")?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// The schema version this file is at. For tests and for `--version`-style
    /// reporting.
    pub fn schema_version(&self) -> Result<i32> {
        self.with(|conn| Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?))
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
                   (SELECT COALESCE(SUM(relayed_links), 0) FROM play_stats),
                   (SELECT COALESCE(SUM(sessions_hosted), 0) FROM play_stats),
                   (SELECT COALESCE(SUM(worlds_sent), 0) FROM play_stats)",
                [],
                |row| {
                    Ok(Totals {
                        identities: row.get(0)?,
                        accounts: row.get(1)?,
                        direct_links: row.get(2)?,
                        relayed_links: row.get(3)?,
                        worlds_hosted: row.get(4)?,
                        worlds_transferred: row.get(5)?,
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
    WorldsSent,
}

impl StatColumn {
    fn as_str(self) -> &'static str {
        match self {
            StatColumn::SessionsHosted => "sessions_hosted",
            StatColumn::SessionsJoined => "sessions_joined",
            StatColumn::DirectLinks => "direct_links",
            StatColumn::RelayedLinks => "relayed_links",
            StatColumn::SecondsOnline => "seconds_online",
            StatColumn::WorldsSent => "worlds_sent",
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
    /// Every `HostSession` that opened, ever. A count of times a world was put
    /// online, not of worlds stored here -- this server never holds one.
    pub worlds_hosted: i64,
    /// As reported by the sending console; see `migrations/0002_worlds_sent.sql`.
    pub worlds_transferred: i64,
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

        // Unlink then link is the supported route.
        db.unlink_identity(&a, first.id).unwrap();
        db.link_identity(&b, first.id).unwrap_err();
    }

    /// **An account may unlink down to zero consoles.** It used to keep the
    /// last one, from a design in which a console was the only way in; an
    /// account is reached with a username and a password now, so the rule only
    /// meant that the Unlink button on somebody's only console could never
    /// work. Nothing is stranded: the account is still there to log in to and
    /// still there to link a console back onto.
    #[test]
    fn an_account_can_unlink_its_last_console_and_link_one_again() {
        let db = Db::in_memory().unwrap();
        let a = id(0x1111_1111);
        let b = id(0x2222_2222);
        db.record_login(&a, &key(1), None, true).unwrap();
        db.record_login(&b, &key(2), None, true).unwrap();
        let account = account_with(&db, "Grisu", "A", &a);

        db.unlink_identity(&a, account.id).unwrap();
        assert!(db.identities_for(account.id).unwrap().is_empty());

        db.link_identity(&b, account.id).unwrap();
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
        db.bump_stat(&who, StatColumn::WorldsSent, 2).unwrap();

        let stats = db.stats_for(&who).unwrap();
        assert_eq!(stats.sessions_hosted, 1);
        assert_eq!(stats.direct_links, 3);

        let totals = db.totals().unwrap();
        assert_eq!(totals.identities, 1);
        assert_eq!(totals.direct_links, 3);
        assert_eq!(totals.relayed_links, 1);
        assert_eq!(totals.worlds_hosted, 1);
        assert_eq!(totals.worlds_transferred, 2);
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

    /// **The exact failure a stale database produced**: `CREATE TABLE IF NOT
    /// EXISTS account` was a no-op, so the following index referenced an `email`
    /// column that had never been added, and startup died with
    /// "no such column: email".
    ///
    /// The schema below is this repository's first commit, verbatim.
    const LEGACY_SCHEMA: &str = r##"-- AlphaComputer schema.
--
-- Two tables carry identity and they are deliberately separate: an `identity`
-- is a console, created for you the first time you connect; an `account` is
-- something you make on the website, and several consoles may point at one.
-- A player who never visits the website has identities and no account, which
-- works completely.


CREATE TABLE IF NOT EXISTS account (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Folded to lowercase. This is the uniqueness key; `handle` is decoration.
    handle_folded TEXT    NOT NULL UNIQUE,
    handle        TEXT    NOT NULL,
    display_name  TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    -- An admin flag, set by hand. There is no way to grant it from the website.
    is_admin      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS identity (
    -- `3ds`, `wiiu`, `pc`. The namespace is half the primary key, which is what
    -- stops the same friend code on two platforms being one player.
    platform      TEXT    NOT NULL,
    platform_id   TEXT    NOT NULL,
    -- 32 raw bytes, bound on first claim and never rebound automatically.
    public_key    BLOB    NOT NULL,
    -- The friend list's screen name, refreshed on each login. The display name
    -- when no account is linked.
    platform_name TEXT,
    account_id    INTEGER REFERENCES account(id) ON DELETE SET NULL,
    claimed_at    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    PRIMARY KEY (platform, platform_id)
);

CREATE INDEX IF NOT EXISTS identity_by_account ON identity(account_id);

-- A short code shown on a console and typed into the website. This is the only
-- way in: there are no passwords, because the console is the credential.
CREATE TABLE IF NOT EXISTS link_code (
    code        TEXT    PRIMARY KEY,
    platform    TEXT    NOT NULL,
    platform_id TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER,
    FOREIGN KEY (platform, platform_id) REFERENCES identity(platform, platform_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS link_code_expiry ON link_code(expires_at);

CREATE TABLE IF NOT EXISTS web_session (
    token      TEXT    PRIMARY KEY,
    account_id INTEGER REFERENCES account(id) ON DELETE CASCADE,
    -- A console may be logged in before it has an account, to create one.
    platform    TEXT   NOT NULL,
    platform_id TEXT   NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS web_session_expiry ON web_session(expires_at);

-- Friends are between accounts where both sides have one, and between
-- identities otherwise. Storing the pair ordered means one row per friendship.
CREATE TABLE IF NOT EXISTS friendship (
    low_platform   TEXT    NOT NULL,
    low_id         TEXT    NOT NULL,
    high_platform  TEXT    NOT NULL,
    high_id        TEXT    NOT NULL,
    created_at     INTEGER NOT NULL,
    PRIMARY KEY (low_platform, low_id, high_platform, high_id)
);

-- Aggregate play statistics, for the website. Counters only: AlphaComputer
-- never sees a world, so there is nothing here about one.
CREATE TABLE IF NOT EXISTS play_stats (
    platform       TEXT    NOT NULL,
    platform_id    TEXT    NOT NULL,
    sessions_hosted INTEGER NOT NULL DEFAULT 0,
    sessions_joined INTEGER NOT NULL DEFAULT 0,
    -- How connections were actually made, which is the number that says whether
    -- the punch strategy is working.
    direct_links    INTEGER NOT NULL DEFAULT 0,
    relayed_links   INTEGER NOT NULL DEFAULT 0,
    seconds_online  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (platform, platform_id),
    FOREIGN KEY (platform, platform_id) REFERENCES identity(platform, platform_id) ON DELETE CASCADE
);
"##;

    fn legacy_file() -> (tempdir::Handle, String) {
        let handle = tempdir::Handle::new();
        let path = handle.path();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(LEGACY_SCHEMA).unwrap();
        // A row from before the change, to prove nothing is lost.
        conn.execute(
            "INSERT INTO account (handle_folded, handle, display_name, created_at)
             VALUES ('grisu', 'Grisu', 'Grisu the Builder', 1)",
            [],
        )
        .unwrap();
        // A real friend code, checksum and all -- a fabricated one would not
        // parse back out and the test would be measuring the wrong thing.
        let code = format!("{:012}", friend_code_for(0x1234_5678));
        conn.execute(
            "INSERT INTO identity
               (platform, platform_id, public_key, platform_name, account_id, claimed_at, last_seen)
             VALUES ('3ds', ?1, X'00', 'Mii', 1, 1, 1)",
            params![code],
        )
        .unwrap();
        drop(conn);
        (handle, path)
    }

    #[test]
    fn a_database_from_before_versioning_is_upgraded_not_rejected() {
        let (_handle, path) = legacy_file();

        // This is the call that used to fail.
        let db = Db::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);

        // The account survived, and has the new columns.
        let account = db.account_by_handle("grisu").unwrap().unwrap();
        assert_eq!(account.display_name, "Grisu the Builder");
        assert_eq!(account.email, None);

        // Its console is still linked.
        assert_eq!(db.identities_for(account.id).unwrap().len(), 1);

        // An account that predates passwords cannot sign in, but also is not
        // open: an empty hash never verifies.
        assert!(db.verify_password_login("grisu", "").unwrap().is_none());
        assert!(db.verify_password_login("grisu", "anything").unwrap().is_none());

        // And the new columns work from here on.
        let hash = crate::identity::password::hash("a good long password").unwrap();
        db.set_password_hash(account.id, &hash).unwrap();
        assert!(db
            .verify_password_login("grisu", "a good long password")
            .unwrap()
            .is_some());
        db.set_email(account.id, Some("a@b.com")).unwrap();

        // Adoption stamps v1 and the later migrations still run on top of it.
        assert_eq!(db.totals().unwrap().worlds_transferred, 0);
    }

    /// Opening the same file twice must not try to migrate it again.
    #[test]
    fn migration_is_idempotent_across_reopens() {
        let (_handle, path) = legacy_file();
        for _ in 0..3 {
            let db = Db::open(&path).unwrap();
            assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
            assert!(db.account_by_handle("grisu").unwrap().is_some());
        }
    }

    #[test]
    fn a_display_name_stored_under_the_old_cap_is_cut_to_the_new_one() {
        let (_handle, path) = legacy_file();
        // The 24th character is a space, so the cut has something to trim.
        let long = "Grisu the Builder of an End City";
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE account SET display_name = ?1 WHERE handle_folded = 'grisu'",
            params![long],
        )
        .unwrap();
        drop(conn);

        let db = Db::open(&path).unwrap();
        let account = db.account_by_handle("grisu").unwrap().unwrap();
        assert_eq!(account.display_name, "Grisu the Builder of an");
        assert_eq!(
            account.display_name,
            crate::identity::account::clean_display_name(long).unwrap()
        );
    }

    #[test]
    fn a_fresh_file_is_stamped_with_the_current_version() {
        let handle = tempdir::Handle::new();
        let path = handle.path();
        let db = Db::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
        drop(db);
        // Reopening a fresh file is also a no-op.
        let db = Db::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
    }

    #[test]
    fn an_in_memory_database_is_migrated_too() {
        assert_eq!(Db::in_memory().unwrap().schema_version().unwrap(), SCHEMA_VERSION);
    }

    /// A scratch file that removes itself, so these tests leave nothing behind.
    mod tempdir {
        pub struct Handle(std::path::PathBuf);

        impl Handle {
            pub fn new() -> Self {
                let mut path = std::env::temp_dir();
                let unique = format!(
                    "alphacomputer-test-{}-{:?}.db",
                    std::process::id(),
                    std::thread::current().id()
                );
                path.push(unique);
                let _ = std::fs::remove_file(&path);
                Self(path)
            }

            pub fn path(&self) -> String {
                self.0.to_string_lossy().to_string()
            }
        }

        impl Drop for Handle {
            fn drop(&mut self) {
                for suffix in ["", "-wal", "-shm"] {
                    let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
                }
            }
        }
    }
}
