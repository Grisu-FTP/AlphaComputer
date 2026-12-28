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
use crate::identity::port::Port;
use crate::rendezvous::server::Presence;
use crate::wire::msg::Beside;
use crate::wire::msg::{AccountSave, SaveId, SaveProfile};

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
    Migration {
        version: 4,
        sql: include_str!("../migrations/0004_playtime.sql"),
    },
    Migration {
        version: 5,
        sql: include_str!("../migrations/0005_pc_password_login.sql"),
    },
    Migration {
        version: 6,
        sql: include_str!("../migrations/0006_ports.sql"),
    },
    Migration {
        version: 7,
        sql: include_str!("../migrations/0007_identity_port_playtime.sql"),
    },
    Migration {
        version: 8,
        sql: include_str!("../migrations/0008_save_ids.sql"),
    },
    Migration {
        version: 9,
        sql: include_str!("../migrations/0009_pc_has_no_key.sql"),
    },
    Migration {
        version: 10,
        sql: include_str!("../migrations/0010_login_key.sql"),
    },
    Migration {
        version: 11,
        sql: include_str!("../migrations/0011_friends.sql"),
    },
    Migration {
        version: 12,
        sql: include_str!("../migrations/0012_no_email.sql"),
    },
    Migration {
        version: 13,
        sql: include_str!("../migrations/0013_session_hashes.sql"),
    },
];

/// The version a fresh database ends up at.
pub const SCHEMA_VERSION: i32 = 13;

/// The migration that dropped the players' email addresses.
const EMAILS_DROPPED: i32 = 12;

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
    let had_emails = (1..EMAILS_DROPPED).contains(&version);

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

    if had_emails {
        // Not in the migration: `VACUUM` cannot run inside a transaction. The
        // checkpoint is what puts the rewritten pages in the file itself, and
        // empties the log of the old ones. The column is gone either way, so a
        // full disk here is not worth refusing to start over.
        let erased = conn
            .execute_batch("VACUUM")
            .and_then(|()| conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())));
        if let Err(e) = erased {
            tracing::warn!(
                error = %e,
                "old email addresses may remain in the database's free space; run VACUUM by hand"
            );
        }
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
        // **A commit does not wait for the disk.** A login is several, made
        // while the control plane is locked, so at `FULL` anybody with a key
        // generator could hold every console up on this machine's fsyncs. In
        // WAL mode this cannot corrupt the file; a power cut may lose the last
        // moments of it, which is a login that is made again.
        conn.pragma_update(None, "synchronous", "NORMAL")
            .context("relaxing fsync")?;
        // **Off while migrating, and said out loud**, because the bundled SQLite
        // starts with them on. A migration that rebuilds a table drops the old
        // one, and dropping a table with these on deletes its rows first: every
        // counter that cascades from an `identity` went with migration 5.
        conn.pragma_update(None, "foreign_keys", "OFF")
            .context("disabling foreign keys")?;
        migrate(&conn).context("applying the schema")?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .context("enabling foreign keys")?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// The secret half of the key passwords are encrypted to, made the first time
    /// it is asked for. See `identity::sealed`.
    pub fn login_secret(&self) -> Result<[u8; 32]> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO server_secret (name, value) VALUES ('login', ?1)
                 ON CONFLICT DO NOTHING",
                params![rand::random::<[u8; 32]>().as_slice()],
            )?;
            Ok(conn.query_row(
                "SELECT value FROM server_secret WHERE name = 'login'",
                [],
                |row| row.get(0),
            )?)
        })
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
    ///
    /// **Two kinds of "nothing" here**, told apart deliberately: no row at all
    /// (nobody has this identity), and a row whose `public_key` is `NULL` --
    /// which is every `pc` identity since protocol 5, because a desktop login
    /// checks a password fresh each time rather than staking a key. Reading
    /// the column as `Option<Vec<u8>>` rather than `Vec<u8>` is what keeps the
    /// second case from erroring as a malformed row.
    pub fn bound_key(&self, id: &PlatformId) -> Result<Option<PublicKey>> {
        self.with(|conn| {
            let raw: Option<Option<Vec<u8>>> = conn
                .query_row(
                    "SELECT public_key FROM identity WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id()],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(match raw.flatten() {
                Some(bytes) => Some(PublicKey::from_bytes(&bytes)?),
                None => None,
            })
        })
    }

    /// **Replaces the key of an identity, whoever holds it now.** This is how
    /// a console that lost its key (a reinstalled system, a wiped SD card) gets
    /// its identity back. The caller has already checked that the *new* key
    /// signed this login's nonce, and that is the only requirement: there is
    /// deliberately no ownership proof, because a stricter rule lets someone
    /// squat a pile of consoles that their owners then cannot recover. The
    /// cost is that a troll can be taken from as easily as they took; the
    /// worst case is a tug of war over a label that holds nothing but hours.
    ///
    /// **The account link is cut in the same `UPDATE`.** A new key proves
    /// nothing about the account behind the old one, so whoever takes an
    /// identity gets the bare console and never the account's name or session.
    /// The account keeps the hours it already counted (`account_console` has
    /// no foreign key to `identity`).
    ///
    /// `public_key IS NOT NULL` keeps a `pc` row (no key, ever) out of reach.
    /// Returns whether a row changed. Browser sessions signed in *by this
    /// console* are deleted with it; the playtime and stats stay.
    pub fn rebind_key(&self, id: &PlatformId, key: &PublicKey) -> Result<bool> {
        self.with(|conn| {
            let changed = conn.execute(
                "UPDATE identity SET public_key = ?3, account_id = NULL
                 WHERE platform = ?1 AND platform_id = ?2 AND public_key IS NOT NULL",
                params![id.platform().tag(), id.id(), key.as_bytes().as_slice()],
            )?;
            if changed == 1 {
                end_console_sessions(conn, id)?;
                conn.execute(
                    "DELETE FROM link_code WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id()],
                )?;
            }
            Ok(changed == 1)
        })
    }

    /// Writes a first claim, or refreshes an existing identity's name and
    /// `last_seen`. The caller must have verified the signature first --
    /// **this function does not check anything**, it records a decision already
    /// made in [`crate::identity::auth`].
    ///
    /// `port` is the build this login came from; it becomes `last_port` and
    /// gives its row on the front page a place to land.
    pub fn record_login(
        &self,
        id: &PlatformId,
        key: &PublicKey,
        platform_name: Option<&str>,
        first_claim: bool,
        port: Port,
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
                       (platform, platform_id, public_key, platform_name, claimed_at, last_seen,
                        last_port, save_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, randomblob(16))
                     ON CONFLICT(platform, platform_id) DO NOTHING",
                    params![
                        id.platform().tag(),
                        id.id(),
                        key.as_bytes().as_slice(),
                        platform_name,
                        now,
                        port.tag()
                    ],
                )?;
                conn.execute(
                    "INSERT INTO play_stats (platform, platform_id) VALUES (?1, ?2)
                     ON CONFLICT DO NOTHING",
                    params![id.platform().tag(), id.id()],
                )?;
            } else {
                conn.execute(
                    "UPDATE identity SET last_seen = ?3, platform_name = COALESCE(?4, platform_name),
                       last_port = ?5
                     WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id(), now, platform_name, port.tag()],
                )?;
            }
            touch_port(conn, id, port)?;
            let identity = read_identity(conn, id)?
                .context("the identity vanished between the write and the read")?;
            let account = match identity.account {
                Some(account_id) => read_account(conn, account_id)?,
                None => None,
            };
            Ok(LoginResult { identity, account, first_claim })
        })
    }

    /// Records (or refreshes) a `pc` login. **There is no key here to check**:
    /// the caller has already verified the account's password with
    /// [`Db::verify_password_login`], and that -- checked fresh, every login --
    /// is the whole credential, the way `docs/identity.md` explains a desktop
    /// build's identity is the account's own handle rather than a console
    /// staking a key of its own. `account_id` is always set to the account
    /// that just signed in; a `pc:` row can never point at any other one, so
    /// there is no separate link step the way a console has.
    ///
    /// **It clears the key too.** Nothing stakes one for a `pc` row any more,
    /// and a row that had one would let its holder in without the password.
    pub fn record_password_login(
        &self,
        id: &PlatformId,
        account: AccountId,
        port: Port,
    ) -> Result<LoginResult> {
        let now = now_unix();
        self.with(|conn| {
            let existed: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM identity WHERE platform = ?1 AND platform_id = ?2)",
                params![id.platform().tag(), id.id()],
                |row| row.get(0),
            )?;
            if existed {
                conn.execute(
                    "UPDATE identity SET last_seen = ?3, account_id = ?4, last_port = ?5,
                       public_key = NULL
                     WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id(), now, account.0, port.tag()],
                )?;
            } else {
                conn.execute(
                    "INSERT INTO identity
                       (platform, platform_id, public_key, platform_name, account_id, claimed_at, last_seen,
                        last_port, save_id)
                     VALUES (?1, ?2, NULL, NULL, ?3, ?4, ?4, ?5, randomblob(16))",
                    params![id.platform().tag(), id.id(), account.0, now, port.tag()],
                )?;
                conn.execute(
                    "INSERT INTO play_stats (platform, platform_id) VALUES (?1, ?2)
                     ON CONFLICT DO NOTHING",
                    params![id.platform().tag(), id.id()],
                )?;
            }
            touch_port(conn, id, port)?;
            let identity = read_identity(conn, id)?
                .context("the identity vanished between the write and the read")?;
            let account = read_account(conn, account)?;
            Ok(LoginResult { identity, account, first_claim: !existed })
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
                "SELECT id, handle, display_name FROM account WHERE handle_folded = ?1",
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
            conn.execute(
                "INSERT INTO account
                   (handle_folded, handle, display_name, password_hash, created_at, save_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, randomblob(16))",
                params![
                    handle.folded(),
                    handle.as_str(),
                    display_name,
                    password_hash,
                    now
                ],
            )?;
            Ok(Account {
                id: AccountId(conn.last_insert_rowid()),
                handle: handle.clone(),
                display_name: display_name.to_string(),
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
                "SELECT id, handle, display_name, password_hash
                 FROM account WHERE handle_folded = ?1",
                params![username.trim().to_ascii_lowercase()],
                |row| Ok((map_account(row)?, row.get::<_, String>(3)?)),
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
            // So a console that has just been linked appears under "Plays on"
            // straight away -- **carrying the hours it has already played**,
            // or linking would look like it reset them.
            claim_unclaimed_seconds(conn, account, id, now_unix())?;
            Ok(())
        })
    }

    /// Takes a console off an account, **and signs out every browser that
    /// console signed in**. A console is unlinked before it is sold, and a
    /// cookie follows the console: left alone, the seller's would open the
    /// buyer's account the day they linked it.
    pub fn unlink_identity(&self, id: &PlatformId, account: AccountId) -> Result<()> {
        self.with(|conn| {
            let changed = conn.execute(
                "UPDATE identity SET account_id = NULL
                 WHERE platform = ?1 AND platform_id = ?2 AND account_id = ?3",
                params![id.platform().tag(), id.id(), account.0],
            )?;
            if changed == 1 {
                end_console_sessions(conn, id)?;
            }
            Ok(())
        })
    }

    /// Whose save a console plays when it joins somebody's world: its own id,
    /// and -- when it is on an account -- the account's, with the ids of every
    /// console on it.
    ///
    /// **Read at each join rather than kept from the login**, because a console
    /// is linked on the website while it is logged in here, and the next world
    /// it joins must already know. See docs/identity.md, "Save ids".
    pub fn save_profile(&self, id: &PlatformId) -> Result<SaveProfile> {
        self.with(|conn| {
            let (console, account): (SaveId, Option<i64>) = conn
                .query_row(
                    "SELECT save_id, account_id FROM identity
                     WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .context("reading a console's save id")?;
            let Some(account) = account else {
                return Ok(SaveProfile { console, account: None });
            };
            let save_id: SaveId = conn
                .query_row("SELECT save_id FROM account WHERE id = ?1", params![account], |row| {
                    row.get(0)
                })
                .context("reading an account's save id")?;
            let mut stmt = conn.prepare(
                "SELECT save_id FROM identity WHERE account_id = ?1 ORDER BY claimed_at",
            )?;
            let consoles =
                stmt.query_map(params![account], |row| row.get(0))?.collect::<Result<_, _>>()?;
            Ok(SaveProfile { console, account: Some(AccountSave { save_id, consoles }) })
        })
    }

    pub fn identities_for(&self, account: AccountId) -> Result<Vec<Identity>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT platform, platform_id, platform_name, account_id, last_port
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

    /// Credits playtime to a console, and to the account it is linked to.
    ///
    /// **The caller has already measured the seconds against the server's own
    /// clock.** Nothing here comes from a console's report -- see
    /// `Rendezvous::on_still_playing`, which is the only place that decides how
    /// many seconds a "still playing" ping is worth.
    ///
    /// `port` is the login's: the build the seconds were played on.
    pub fn add_playtime(&self, id: &PlatformId, port: Port, seconds: i64) -> Result<()> {
        if seconds <= 0 {
            return Ok(());
        }
        let now = now_unix();
        self.with(|conn| {
            let tx = conn.unchecked_transaction()?;
            // An upsert, not an `UPDATE`: `record_login` only inserts a
            // `play_stats` row on a first claim, so an identity claimed before
            // this table did -- or by any path that skipped it -- would
            // otherwise have its seconds land on nothing at all.
            tx.execute(
                "INSERT INTO play_stats (platform, platform_id, seconds_online)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(platform, platform_id) DO UPDATE SET
                   seconds_online = seconds_online + excluded.seconds_online",
                params![id.platform().tag(), id.id(), seconds],
            )?;
            tx.execute(
                "INSERT INTO identity_port_playtime (platform, platform_id, port, seconds)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(platform, platform_id, port) DO UPDATE SET
                   seconds = seconds + excluded.seconds",
                params![id.platform().tag(), id.id(), port.tag(), seconds],
            )?;
            let account: Option<Option<i64>> = tx
                .query_row(
                    "SELECT account_id FROM identity WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id()],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(Some(account)) = account {
                touch_account_console(&tx, AccountId(account), id, seconds, now)?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// The lifetime seconds to show this player: the account's total across
    /// every console when there is an account, and this console's alone when
    /// there is not.
    ///
    /// **Summed from `account_console`, which is the history.** So a console
    /// the player has since unlinked still counts -- the hours were played,
    /// and a total that dropped when you took an old console off your account
    /// would be telling you that you had played less than you had. It is the
    /// same number the "Plays on" list adds up to, which is the point.
    pub fn playtime_for(&self, id: &PlatformId) -> Result<i64> {
        self.with(|conn| {
            let account: Option<Option<i64>> = conn
                .query_row(
                    "SELECT account_id FROM identity WHERE platform = ?1 AND platform_id = ?2",
                    params![id.platform().tag(), id.id()],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(match account {
                Some(Some(account)) => conn.query_row(
                    "SELECT COALESCE(SUM(seconds), 0) FROM account_console WHERE account_id = ?1",
                    params![account],
                    |row| row.get(0),
                )?,
                _ => conn
                    .query_row(
                        "SELECT seconds_online FROM play_stats
                         WHERE platform = ?1 AND platform_id = ?2",
                        params![id.platform().tag(), id.id()],
                        |row| row.get(0),
                    )
                    .optional()?
                    .unwrap_or(0),
            })
        })
    }

    /// Every console this account has ever played on, newest first.
    ///
    /// The `identity` join is a LEFT one on purpose: a row survives a console
    /// being unlinked, and `still_linked` is what the page shows instead of
    /// pretending the console is still there.
    pub fn consoles_played_on(&self, account: AccountId) -> Result<Vec<PlayedOn>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT c.platform, c.platform_id, i.platform_name, c.seconds,
                        c.first_played, c.last_played, i.account_id, i.last_port
                 FROM account_console c
                 LEFT JOIN identity i
                   ON i.platform = c.platform AND i.platform_id = c.platform_id
                 WHERE c.account_id = ?1
                 ORDER BY c.last_played DESC, c.first_played DESC",
            )?;
            let rows = stmt.query_map(params![account.0], |row| {
                let platform: String = row.get(0)?;
                let id: String = row.get(1)?;
                let linked: Option<i64> = row.get(6)?;
                Ok((
                    platform,
                    id,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    linked == Some(account.0),
                    row.get::<_, Option<String>>(7)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (platform, id, name, seconds, first, last, still_linked, port) = row?;
                // A namespace this build does not know is skipped rather than
                // failing the page -- a row written by a newer build is data,
                // not a reason to refuse to render a profile.
                let Some(platform) = Platform::from_tag(&platform) else {
                    continue;
                };
                let Ok(platform_id) = PlatformId::new(platform, &id) else {
                    continue;
                };
                out.push(PlayedOn {
                    platform_id,
                    platform_name: name,
                    port: port.as_deref().and_then(Port::from_tag),
                    seconds,
                    first_played: first,
                    last_played: last,
                    still_linked,
                });
            }
            Ok(out)
        })
    }

    /// Server-wide seconds played, per namespace, for the front page. Only
    /// namespaces that have a console in them appear -- so the Wii U shows up
    /// the day the first AlphaU console logs in, and not before.
    pub fn playtime_by_platform(&self) -> Result<Vec<(Platform, i64)>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT platform, COALESCE(SUM(seconds_online), 0)
                 FROM play_stats GROUP BY platform",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (tag, seconds) = row?;
                if let Some(platform) = Platform::from_tag(&tag) {
                    out.push((platform, seconds));
                }
            }
            // `Platform::ALL`'s order, so the table reads the same every time
            // rather than in whatever order SQLite grouped.
            out.sort_by_key(|(platform, _)| *platform);
            Ok(out)
        })
    }

    /// Server-wide seconds per namespace and port, for the front page: the
    /// sum of every console's [`Db::playtime_by_port_for`], so the two cannot
    /// disagree. A row appears the first time a port logs in on a namespace,
    /// so `other` on a Switch shows up the day an unlisted Switch build does
    /// and not before.
    pub fn playtime_by_port(&self) -> Result<Vec<(Platform, Port, i64)>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT platform, port, SUM(seconds) FROM identity_port_playtime
                 GROUP BY platform, port",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (platform, port, seconds) = row?;
                // A tag this build does not know is skipped, as
                // `playtime_by_platform` skips one: it is data a newer build
                // wrote, not a reason to fail the page.
                if let (Some(platform), Some(port)) =
                    (Platform::from_tag(&platform), Port::from_tag(&port))
                {
                    out.push((platform, port, seconds));
                }
            }
            out.sort_by_key(|(platform, port, _)| (*platform, *port));
            Ok(out)
        })
    }

    /// One console's seconds on each port it has logged in with, in
    /// [`Port::ALL`]'s order. In practice one port -- each build runs on one
    /// console -- plus `other` for anything unlisted.
    pub fn playtime_by_port_for(&self, id: &PlatformId) -> Result<Vec<(Port, i64)>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT port, seconds FROM identity_port_playtime
                 WHERE platform = ?1 AND platform_id = ?2",
            )?;
            let rows = stmt.query_map(params![id.platform().tag(), id.id()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (port, seconds) = row?;
                if let Some(port) = Port::from_tag(&port) {
                    out.push((port, seconds));
                }
            }
            out.sort_by_key(|(port, _)| *port);
            Ok(out)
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
                   (SELECT COALESCE(SUM(worlds_sent), 0) FROM play_stats),
                   (SELECT COALESCE(SUM(seconds_online), 0) FROM play_stats)",
                [],
                |row| {
                    Ok(Totals {
                        identities: row.get(0)?,
                        accounts: row.get(1)?,
                        direct_links: row.get(2)?,
                        relayed_links: row.get(3)?,
                        worlds_hosted: row.get(4)?,
                        worlds_transferred: row.get(5)?,
                        seconds_played: row.get(6)?,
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
    /// Every second this server has credited to anyone, on every platform.
    pub seconds_played: i64,
}

/// One console as the profile's console list shows it: who it is, its
/// counters, and its hours on each port, which the list opens to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleRow {
    pub identity: Identity,
    pub stats: PlayStats,
    pub ports: Vec<(Port, i64)>,
    /// Who plays beside its first player right now, and `None` while it is in
    /// no world. **Never from the database**: the control plane knows it and
    /// forgets it, see `Rendezvous::playing_with`.
    pub playing: Option<Vec<Beside>>,
    /// The same, for what it is playing.
    pub presence: Presence,
}

/// One console an account has played on, as the profile's "Plays on" list
/// shows it. A row outlives the link, so `still_linked` is part of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayedOn {
    pub platform_id: PlatformId,
    /// The friend-list name, when the console's `identity` row still exists.
    pub platform_name: Option<String>,
    /// The port it last logged in with, when the `identity` row still exists
    /// and has logged in since ports were recorded. What names a Switch 2.
    pub port: Option<Port>,
    pub seconds: i64,
    pub first_played: i64,
    pub last_played: i64,
    /// False once the console has been unlinked. The hours stay; the console
    /// no longer plays under this account.
    pub still_linked: bool,
}

/// Moves a console's hours onto an account when it is linked.
///
/// **The seed is the seconds no account has claimed yet** -- the console's
/// lifetime total minus whatever every `account_console` row for it already
/// holds. That one expression covers every case: a console's first link brings
/// its whole history with it, a re-link brings only what it played in between,
/// and a console moving to a second account cannot carry hours the first one
/// has already counted.
///
/// `last_played` is set only when the row is created, and a re-link never moves
/// it: **linking a console is not playing on it.**
fn claim_unclaimed_seconds(
    conn: &Connection,
    account: AccountId,
    id: &PlatformId,
    now: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO account_console
           (account_id, platform, platform_id, first_played, last_played, seconds)
         VALUES (?1, ?2, ?3, ?4, ?4,
                 MAX(0,
                     COALESCE((SELECT seconds_online FROM play_stats
                                WHERE platform = ?2 AND platform_id = ?3), 0)
                   - COALESCE((SELECT SUM(seconds) FROM account_console
                                WHERE platform = ?2 AND platform_id = ?3), 0)))
         ON CONFLICT(account_id, platform, platform_id) DO UPDATE SET
           seconds = seconds + excluded.seconds",
        params![account.0, id.platform().tag(), id.id(), now],
    )?;
    Ok(())
}

/// Creates or advances an account's record of a console. `seconds` is what to
/// add, which is zero when this is only a link being recorded.
fn touch_account_console(
    conn: &Connection,
    account: AccountId,
    id: &PlatformId,
    seconds: i64,
    now: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO account_console
           (account_id, platform, platform_id, first_played, last_played, seconds)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5)
         ON CONFLICT(account_id, platform, platform_id) DO UPDATE SET
           seconds     = seconds + excluded.seconds,
           -- Only moved by playtime: re-linking a console is not playing on it.
           last_played = CASE WHEN excluded.seconds > 0
                              THEN excluded.last_played ELSE last_played END",
        params![account.0, id.platform().tag(), id.id(), now, seconds],
    )?;
    Ok(())
}

/// Signs out every browser that signed in with a code from this console.
fn end_console_sessions(conn: &Connection, id: &PlatformId) -> Result<()> {
    conn.execute(
        "DELETE FROM web_session WHERE platform = ?1 AND platform_id = ?2",
        params![id.platform().tag(), id.id()],
    )?;
    Ok(())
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
    })
}

/// Gives a console's port its row, at zero, so the front page and the
/// console's profile show the port from its first login. A login is what makes
/// a port real; its seconds come later, from playtime.
fn touch_port(conn: &Connection, id: &PlatformId, port: Port) -> Result<()> {
    conn.execute(
        "INSERT INTO identity_port_playtime (platform, platform_id, port) VALUES (?1, ?2, ?3)
         ON CONFLICT DO NOTHING",
        params![id.platform().tag(), id.id(), port.tag()],
    )?;
    Ok(())
}

type MappedIdentity = rusqlite::Result<Result<Option<Identity>>>;

fn map_identity(row: &rusqlite::Row) -> MappedIdentity {
    let platform: String = row.get(0)?;
    let id: String = row.get(1)?;
    let name: Option<String> = row.get(2)?;
    let account: Option<i64> = row.get(3)?;
    let last_port: Option<String> = row.get(4)?;
    Ok((|| {
        let Some(platform) = Platform::from_tag(&platform) else {
            return Ok(None);
        };
        Ok(Some(Identity {
            platform_id: PlatformId::new(platform, &id)?,
            platform_name: name,
            account: account.map(AccountId),
            // A tag this build does not know reads as none, not as an error.
            last_port: last_port.as_deref().and_then(Port::from_tag),
        }))
    })())
}

fn read_identity(conn: &Connection, id: &PlatformId) -> Result<Option<Identity>> {
    let row: Option<MappedIdentity> = conn
        .query_row(
            "SELECT platform, platform_id, platform_name, account_id, last_port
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
        "SELECT id, handle, display_name FROM account WHERE id = ?1",
        params![id.0],
        map_account,
    )
    .optional()
    .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::platform_id::{friend_code_for, principal_id_string};

    /// **The upgrade from the database migration 6 left behind.** A Switch 2
    /// that has logged in since then has its earlier hours -- which migration 6
    /// could only file under AlphaSwitch -- moved to AlphaSwitch², because each
    /// build runs on one console. The front page and its profile then agree.
    #[test]
    fn a_switch_2s_hours_from_before_ports_move_to_its_own_port() {
        let conn = Connection::open_in_memory().unwrap();
        for migration in MIGRATIONS.iter().take_while(|m| m.version <= 6) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("PRAGMA user_version = 6").unwrap();
        let s1 = format!("u-{}", "11".repeat(16));
        let s2 = format!("u-{}", "22".repeat(16));
        let fresh = format!("u-{}", "33".repeat(16));
        // `fresh` has not logged in since migration 6, so it has no port.
        for (id, port, seconds) in [
            (&s1, Some("alphaswitch"), 600),
            (&s2, Some("alphaswitch2"), 900),
            (&fresh, None, 300),
        ] {
            conn.execute(
                "INSERT INTO identity (platform, platform_id, public_key, claimed_at, last_seen,
                                       last_port)
                 VALUES ('switch', ?1, x'00', 0, 0, ?2)",
                params![id, port],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO play_stats (platform, platform_id, seconds_online)
                 VALUES ('switch', ?1, ?2)",
                params![id, seconds],
            )
            .unwrap();
        }
        // What migration 6 had: every one of those hours on AlphaSwitch.
        conn.execute(
            "INSERT INTO port_playtime (platform, port, seconds) VALUES ('switch', 'alphaswitch', 1800)",
            [],
        )
        .unwrap();

        let db = Db::from_connection(conn).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(
            db.playtime_by_port().unwrap(),
            vec![(Platform::Nx, Port::AlphaSwitch, 900), (Platform::Nx, Port::AlphaSwitch2, 900)]
        );
        let s2 = PlatformId::new(Platform::Nx, &s2).unwrap();
        assert_eq!(db.playtime_by_port_for(&s2).unwrap(), vec![(Port::AlphaSwitch2, 900)]);
        assert!(
            !db.with(|conn| table_exists(conn, "port_playtime")).unwrap(),
            "the per-port-only table is gone"
        );
    }

    /// **Hours played before ports were recorded are not lost from the front
    /// page.** Each console had one port until protocol 6, so migration 6 files
    /// every existing second under it.
    #[test]
    fn hours_from_before_ports_land_on_each_consoles_only_port() {
        let conn = Connection::open_in_memory().unwrap();
        for migration in MIGRATIONS.iter().take_while(|m| m.version <= 5) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("PRAGMA user_version = 5").unwrap();
        let ctr_a = format!("{:012}", friend_code_for(0x1111_1111));
        let ctr_b = format!("{:012}", friend_code_for(0x2222_2222));
        let nx = format!("u-{}", "ab".repeat(16));
        for (platform, id, seconds) in
            [("3ds", &ctr_a, 300), ("3ds", &ctr_b, 100), ("switch", &nx, 600)]
        {
            conn.execute(
                "INSERT INTO identity (platform, platform_id, public_key, claimed_at, last_seen)
                 VALUES (?1, ?2, x'00', 0, 0)",
                params![platform, id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO play_stats (platform, platform_id, seconds_online) VALUES (?1, ?2, ?3)",
                params![platform, id, seconds],
            )
            .unwrap();
        }

        let db = Db::from_connection(conn).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(
            db.playtime_by_port().unwrap(),
            vec![(Platform::Ctr, Port::ThreeDAlpha, 400), (Platform::Nx, Port::AlphaSwitch, 600)]
        );
        // Nobody has logged in since, so no row claims to know its port.
        let nx = PlatformId::new(Platform::Nx, &nx).unwrap();
        assert_eq!(db.identity(&nx).unwrap().unwrap().last_port, None);

        // The next login says, and its seconds go where it played them.
        db.record_login(&nx, &key(1), None, false, Port::AlphaSwitch2).unwrap();
        db.add_playtime(&nx, Port::AlphaSwitch2, 60).unwrap();
        assert_eq!(db.identity(&nx).unwrap().unwrap().last_port, Some(Port::AlphaSwitch2));
        assert_eq!(
            db.playtime_by_port().unwrap(),
            vec![
                (Platform::Ctr, Port::ThreeDAlpha, 400),
                (Platform::Nx, Port::AlphaSwitch, 600),
                (Platform::Nx, Port::AlphaSwitch2, 60),
            ]
        );
    }

    /// A key on a `pc` row is a way past its password, so an upgrade must not
    /// leave one behind. A console's is its identity, and stays.
    #[test]
    fn upgrading_takes_the_keys_off_desktop_identities_only() {
        let conn = Connection::open_in_memory().unwrap();
        for migration in MIGRATIONS.iter().take_while(|m| m.version <= 8) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("PRAGMA user_version = 8").unwrap();
        let pc = PlatformId::new(Platform::Pc, "victim").unwrap();
        for who in [&pc, &id(1)] {
            conn.execute(
                "INSERT INTO identity
                   (platform, platform_id, public_key, claimed_at, last_seen, save_id)
                 VALUES (?1, ?2, ?3, 0, 0, randomblob(16))",
                params![who.platform().tag(), who.id(), key(1).as_bytes().as_slice()],
            )
            .unwrap();
        }
        let db = Db::from_connection(conn).unwrap();
        assert_eq!(db.bound_key(&pc).unwrap(), None);
        assert_eq!(db.bound_key(&id(1)).unwrap(), Some(key(1)));
    }

    /// Consoles and accounts from before save ids each get one of their own:
    /// one id shared by two consoles would be one player's save handed to
    /// another.
    #[test]
    fn everybody_from_before_save_ids_gets_one_of_their_own() {
        let conn = Connection::open_in_memory().unwrap();
        for migration in MIGRATIONS.iter().take_while(|m| m.version <= 7) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("PRAGMA user_version = 7").unwrap();
        for n in 1..=3u32 {
            conn.execute(
                "INSERT INTO identity (platform, platform_id, public_key, claimed_at, last_seen)
                 VALUES ('3ds', ?1, x'00', 0, 0)",
                params![format!("{:012}", friend_code_for(n))],
            )
            .unwrap();
        }
        let db = Db::from_connection(conn).unwrap();
        let ids: Vec<_> = (1..=3).map(|n| db.save_profile(&id(n)).unwrap().console).collect();
        assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
    }

    /// Linking adds the account's save and takes nothing from the console's
    /// own, which is what it goes back to.
    #[test]
    fn a_consoles_own_save_id_survives_linking_and_unlinking() {
        let db = Db::in_memory().unwrap();
        for (n, seed) in [(1, 1), (2, 2)] {
            db.record_login(&id(n), &key(seed), None, true, Port::ThreeDAlpha).unwrap();
        }
        let before = db.save_profile(&id(1)).unwrap();
        assert_eq!(before.account, None);

        let account = account_with(&db, "grisu", "Grisu", &id(1));
        db.link_identity(&id(2), account.id).unwrap();
        let first = db.save_profile(&id(1)).unwrap();
        let second = db.save_profile(&id(2)).unwrap();
        assert_eq!(first.console, before.console);
        assert_eq!(first.account, second.account, "one account, one save");
        let linked = first.account.unwrap();
        assert!(linked.consoles.contains(&first.console));
        assert!(linked.consoles.contains(&second.console));
        assert_eq!(linked.consoles.len(), 2);

        db.unlink_identity(&id(1), account.id).unwrap();
        assert_eq!(db.save_profile(&id(1)).unwrap(), before);
    }

    fn id(principal: u32) -> PlatformId {
        let code = format!("{:012}", friend_code_for(principal));
        PlatformId::new(Platform::Ctr, &code).unwrap()
    }

    /// Registers and links in one step, which is what most of these tests want.
    fn account_with(db: &Db, handle: &str, name: &str, id: &PlatformId) -> Account {
        let account = db
            .register_account(&Handle::new(handle).unwrap(), name, "$argon2id$placeholder")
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

        let result = db.record_login(&who, &key(1), Some("Grisu"), true, who.platform().default_port()).unwrap();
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
        db.record_login(&who, &key(1), None, true, who.platform().default_port()).unwrap();
        db.record_login(&who, &key(2), None, true, who.platform().default_port()).unwrap();
        assert_eq!(db.bound_key(&who).unwrap(), Some(key(1)));
    }

    #[test]
    fn a_later_login_refreshes_the_name_but_keeps_the_key() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        db.record_login(&who, &key(1), Some("Old"), true, who.platform().default_port()).unwrap();
        db.record_login(&who, &key(1), Some("New"), false, who.platform().default_port()).unwrap();
        assert_eq!(db.bound_key(&who).unwrap(), Some(key(1)));
        assert_eq!(
            db.identity(&who).unwrap().unwrap().platform_name.as_deref(),
            Some("New")
        );
        // A console that cannot report a name must not erase the stored one.
        db.record_login(&who, &key(1), None, false, who.platform().default_port()).unwrap();
        assert_eq!(
            db.identity(&who).unwrap().unwrap().platform_name.as_deref(),
            Some("New")
        );
    }

    #[test]
    fn an_account_gathers_several_consoles() {
        let db = Db::in_memory().unwrap();
        let ctr = id(0x1111_1111);
        let other =
            PlatformId::new(Platform::Cafe, &principal_id_string(0x2222_2222)).unwrap();
        db.record_login(&ctr, &key(1), Some("Grisu"), true, ctr.platform().default_port()).unwrap();
        db.record_login(&other, &key(2), Some("G"), true, other.platform().default_port()).unwrap();

        let account = account_with(&db, "Grisu", "Grisu the Builder", &ctr);
        db.link_identity(&other, account.id).unwrap();

        let linked = db.identities_for(account.id).unwrap();
        assert_eq!(linked.len(), 2);

        // And a login now reports the account's name, not the console's.
        let login = db.record_login(&ctr, &key(1), Some("Grisu"), false, ctr.platform().default_port()).unwrap();
        assert_eq!(login.account.unwrap().display_name, "Grisu the Builder");
    }

    #[test]
    fn handles_are_unique_case_insensitively() {
        let db = Db::in_memory().unwrap();
        let a = id(0x1111_1111);
        let b = id(0x2222_2222);
        db.record_login(&a, &key(1), None, true, a.platform().default_port()).unwrap();
        db.record_login(&b, &key(2), None, true, b.platform().default_port()).unwrap();
        account_with(&db, "Grisu", "A", &a);
        let clash = db.register_account(
            &Handle::new("GRISU").unwrap(), "B", "$argon2id$placeholder");
        assert!(clash.is_err(), "a differently-cased handle must not be free");
        assert!(db.account_by_handle("grisu").is_ok_and(|o| o.is_some()));
    }

    #[test]
    fn a_console_cannot_belong_to_two_accounts() {
        let db = Db::in_memory().unwrap();
        let a = id(0x1111_1111);
        let b = id(0x2222_2222);
        db.record_login(&a, &key(1), None, true, a.platform().default_port()).unwrap();
        db.record_login(&b, &key(2), None, true, b.platform().default_port()).unwrap();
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
        db.record_login(&a, &key(1), None, true, a.platform().default_port()).unwrap();
        db.record_login(&b, &key(2), None, true, b.platform().default_port()).unwrap();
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
        db.record_login(&who, &key(1), None, true, who.platform().default_port()).unwrap();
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

    /// Playtime lands on the console **and** on the account, and the account's
    /// total is the sum of its consoles.
    #[test]
    fn playtime_is_counted_per_console_and_per_account() {
        let db = Db::in_memory().unwrap();
        let ctr = id(0x1111_1111);
        let wiiu = PlatformId::new(Platform::Cafe, &principal_id_string(0x2222_2222)).unwrap();
        db.record_login(&ctr, &key(1), Some("Grisu"), true, ctr.platform().default_port()).unwrap();
        db.record_login(&wiiu, &key(2), Some("Grisu"), true, wiiu.platform().default_port()).unwrap();

        // Before any account, a console's total is its own.
        db.add_playtime(&ctr, ctr.platform().default_port(), 600).unwrap();
        assert_eq!(db.playtime_for(&ctr).unwrap(), 600);

        let account = account_with(&db, "Grisu", "Grisu the Builder", &ctr);
        db.link_identity(&wiiu, account.id).unwrap();
        db.add_playtime(&wiiu, wiiu.platform().default_port(), 1800).unwrap();

        assert_eq!(db.stats_for(&ctr).unwrap().seconds_online, 600);
        assert_eq!(db.stats_for(&wiiu).unwrap().seconds_online, 1800);
        // Either console asks and gets the player's number, not its own.
        assert_eq!(db.playtime_for(&ctr).unwrap(), 2400);
        assert_eq!(db.playtime_for(&wiiu).unwrap(), 2400);
        assert_eq!(db.totals().unwrap().seconds_played, 2400);

        // And the server-wide split is by namespace.
        assert_eq!(
            db.playtime_by_platform().unwrap(),
            vec![(Platform::Ctr, 600), (Platform::Cafe, 1800)]
        );

        // Nothing is credited for nothing.
        db.add_playtime(&ctr, ctr.platform().default_port(), 0).unwrap();
        db.add_playtime(&ctr, ctr.platform().default_port(), -5).unwrap();
        assert_eq!(db.stats_for(&ctr).unwrap().seconds_online, 600);
    }

    /// A console whose counter row was never written -- claimed before this
    /// table existed, or by any path that skipped the insert -- must still be
    /// credited, not have its seconds land on nothing.
    #[test]
    fn playtime_creates_the_counter_row_it_needs() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        db.record_login(&who, &key(1), None, true, who.platform().default_port()).unwrap();
        db.raw(|conn| {
            conn.execute(
                "DELETE FROM play_stats WHERE platform = ?1 AND platform_id = ?2",
                params![who.platform().tag(), who.id()],
            )?;
            Ok(())
        })
        .unwrap();

        db.add_playtime(&who, who.platform().default_port(), 90).unwrap();
        assert_eq!(db.stats_for(&who).unwrap().seconds_online, 90);
    }

    /// **"Every console they have ever played on"**, which is what the profile
    /// promises -- so unlinking one takes it off the account without erasing
    /// the hours it played there.
    #[test]
    fn plays_on_survives_a_console_being_unlinked() {
        let db = Db::in_memory().unwrap();
        let ctr = id(0x1111_1111);
        let wiiu = PlatformId::new(Platform::Cafe, &principal_id_string(0x2222_2222)).unwrap();
        db.record_login(&ctr, &key(1), Some("Grisu"), true, ctr.platform().default_port()).unwrap();
        db.record_login(&wiiu, &key(2), Some("Grisu on U"), true, wiiu.platform().default_port()).unwrap();

        let account = account_with(&db, "Grisu", "Grisu the Builder", &ctr);
        db.link_identity(&wiiu, account.id).unwrap();

        // A console appears as soon as it is linked, before it has played.
        let played = db.consoles_played_on(account.id).unwrap();
        assert_eq!(played.len(), 2);
        assert!(played.iter().all(|p| p.seconds == 0 && p.still_linked));

        db.add_playtime(&ctr, ctr.platform().default_port(), 600).unwrap();
        db.add_playtime(&wiiu, wiiu.platform().default_port(), 1800).unwrap();
        db.unlink_identity(&wiiu, account.id).unwrap();

        let played = db.consoles_played_on(account.id).unwrap();
        assert_eq!(played.len(), 2, "the unlinked console is still in the history");
        let gone = played
            .iter()
            .find(|p| p.platform_id == wiiu)
            .expect("the Wii U is still listed");
        assert_eq!(gone.seconds, 1800, "its hours are not erased");
        assert!(!gone.still_linked, "but it is marked as no longer linked");
        let kept = played.iter().find(|p| p.platform_id == ctr).unwrap();
        assert!(kept.still_linked);

        // **And the total still counts it.** Those hours were played; a total
        // that dropped when an old console came off the account would be
        // telling the player they had played less than they had. It is the sum
        // of the list above it, which is the whole point.
        assert_eq!(db.playtime_for(&ctr).unwrap(), 2400);
        assert_eq!(played.iter().map(|p| p.seconds).sum::<i64>(), 2400);

        // And the console it left keeps its own counter too, because that one
        // is the console's rather than the account's.
        assert_eq!(db.stats_for(&wiiu).unwrap().seconds_online, 1800);
    }

    /// An operator clearing an `identity` row -- the out-of-band recovery in
    /// docs/identity.md -- must not silently reduce someone's hours. The
    /// history has no foreign key to `identity` exactly so that it survives.
    #[test]
    fn hours_survive_the_console_row_being_deleted_outright() {
        let db = Db::in_memory().unwrap();
        let ctr = id(0x1111_1111);
        let wiiu = PlatformId::new(Platform::Cafe, &principal_id_string(0x2222_2222)).unwrap();
        db.record_login(&ctr, &key(1), None, true, ctr.platform().default_port()).unwrap();
        db.record_login(&wiiu, &key(2), None, true, wiiu.platform().default_port()).unwrap();
        let account = account_with(&db, "Grisu", "Grisu", &ctr);
        db.link_identity(&wiiu, account.id).unwrap();
        db.add_playtime(&ctr, ctr.platform().default_port(), 600).unwrap();
        db.add_playtime(&wiiu, wiiu.platform().default_port(), 1800).unwrap();

        db.raw(|conn| {
            conn.execute(
                "DELETE FROM identity WHERE platform = ?1 AND platform_id = ?2",
                params![wiiu.platform().tag(), wiiu.id()],
            )?;
            Ok(())
        })
        .unwrap();

        assert_eq!(db.playtime_for(&ctr).unwrap(), 2400, "the hours are still the player's");
        let played = db.consoles_played_on(account.id).unwrap();
        assert_eq!(played.len(), 2, "the deleted console is still listed");
        let gone = played.iter().find(|p| p.platform_id == wiiu).unwrap();
        assert_eq!(gone.seconds, 1800);
        assert!(!gone.still_linked);
        assert_eq!(gone.platform_name, None, "there is no row left to name it");
    }

    /// Linking a console must not look like it reset its hours: whatever it
    /// played before it had an account comes with it.
    #[test]
    fn linking_a_console_brings_the_hours_it_already_played() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        db.record_login(&who, &key(1), None, true, who.platform().default_port()).unwrap();
        db.add_playtime(&who, who.platform().default_port(), 3600).unwrap();
        assert_eq!(db.playtime_for(&who).unwrap(), 3600, "no account yet");

        let account = account_with(&db, "Grisu", "Grisu", &who);
        assert_eq!(db.playtime_for(&who).unwrap(), 3600, "linking changes nothing");
        assert_eq!(db.consoles_played_on(account.id).unwrap()[0].seconds, 3600);

        // Re-linking must not count them twice.
        db.unlink_identity(&who, account.id).unwrap();
        db.link_identity(&who, account.id).unwrap();
        assert_eq!(db.playtime_for(&who).unwrap(), 3600);

        // But hours played while it was off the account do come back with it.
        db.unlink_identity(&who, account.id).unwrap();
        db.add_playtime(&who, who.platform().default_port(), 900).unwrap();
        // Off an account, a console answers with its own lifetime.
        assert_eq!(db.playtime_for(&who).unwrap(), 4500);
        db.link_identity(&who, account.id).unwrap();
        assert_eq!(db.playtime_for(&who).unwrap(), 4500, "the 900 came back, once");
        assert_eq!(db.consoles_played_on(account.id).unwrap()[0].seconds, 4500);
    }

    /// A console cannot carry hours onto a second account that the first one
    /// has already counted.
    #[test]
    fn a_console_changing_hands_does_not_duplicate_its_hours() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        let other = id(0x3333_3333);
        db.record_login(&who, &key(1), None, true, who.platform().default_port()).unwrap();
        db.record_login(&other, &key(3), None, true, other.platform().default_port()).unwrap();

        let first = account_with(&db, "First", "First", &who);
        db.add_playtime(&who, who.platform().default_port(), 1200).unwrap();
        db.unlink_identity(&who, first.id).unwrap();

        let second = account_with(&db, "Second", "Second", &other);
        db.link_identity(&who, second.id).unwrap();

        assert_eq!(db.playtime_for(&other).unwrap(), 0, "it brought nothing over");
        let seller = db.consoles_played_on(first.id).unwrap();
        assert_eq!(seller[0].seconds, 1200, "the first account keeps them");
    }

    /// Re-linking a console is not playing on it, so it must not look like a
    /// session that just happened.
    #[test]
    fn relinking_a_console_does_not_backdate_when_it_last_played() {
        let db = Db::in_memory().unwrap();
        let who = id(0x1111_1111);
        db.record_login(&who, &key(1), None, true, who.platform().default_port()).unwrap();
        let account = account_with(&db, "Grisu", "Grisu", &who);
        db.add_playtime(&who, who.platform().default_port(), 60).unwrap();
        let before = db.consoles_played_on(account.id).unwrap()[0].clone();

        db.unlink_identity(&who, account.id).unwrap();
        db.link_identity(&who, account.id).unwrap();
        let after = db.consoles_played_on(account.id).unwrap()[0].clone();

        assert_eq!(after.seconds, before.seconds, "no seconds invented");
        assert_eq!(after.last_played, before.last_played);
        assert_eq!(after.first_played, before.first_played);
        assert!(after.still_linked);
    }

    /// Registration needs no console at all -- that is the whole point of the
    /// new flow.
    #[test]
    fn an_account_can_be_registered_with_no_console() {
        let db = Db::in_memory().unwrap();
        let hash = crate::identity::password::hash("a good long password").unwrap();
        let account = db
            .register_account(&Handle::new("Grisu").unwrap(), "Grisu", &hash)
            .unwrap();
        assert!(db.identities_for(account.id).unwrap().is_empty());
        assert_eq!(db.account(account.id).unwrap().unwrap().handle.as_str(), "Grisu");
    }

    #[test]
    fn a_password_login_accepts_the_right_password_and_nothing_else() {
        let db = Db::in_memory().unwrap();
        let hash = crate::identity::password::hash("a good long password").unwrap();
        db.register_account(&Handle::new("Grisu").unwrap(), "Grisu", &hash)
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
            .register_account(&Handle::new("Grisu").unwrap(), "Grisu", &first)
            .unwrap();
        let second = crate::identity::password::hash("the second password").unwrap();
        db.set_password_hash(account.id, &second).unwrap();

        assert!(db.verify_password_login("Grisu", "the first password").unwrap().is_none());
        assert!(db.verify_password_login("Grisu", "the second password").unwrap().is_some());
    }

    /// A `pc` identity has no key -- `record_password_login` never takes one --
    /// and `bound_key` must read that as "nothing bound" rather than error on a
    /// row whose `public_key` column is `NULL`.
    #[test]
    fn a_pc_login_has_no_key_and_bound_key_says_so() {
        let db = Db::in_memory().unwrap();
        let hash = crate::identity::password::hash("a good long password").unwrap();
        let account = db
            .register_account(&Handle::new("Grisu").unwrap(), "Grisu", &hash)
            .unwrap();
        let who = PlatformId::new(Platform::Pc, "grisu").unwrap();

        assert_eq!(db.bound_key(&who).unwrap(), None, "nobody has logged in yet");

        let first = db.record_password_login(&who, account.id, Port::Alphax64).unwrap();
        assert!(first.first_claim);
        assert_eq!(first.account.map(|a| a.id), Some(account.id));
        assert_eq!(
            db.bound_key(&who).unwrap(),
            None,
            "a row now exists, but its public_key is NULL, not a key"
        );

        // Logging in again refreshes the row rather than claiming it a second
        // time, and it stays pointed at the same account.
        let second = db.record_password_login(&who, account.id, Port::Alphax64).unwrap();
        assert!(!second.first_claim);
        assert_eq!(second.account.map(|a| a.id), Some(account.id));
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

        // Adoption stamps v1 and the later migrations still run on top of it.
        assert_eq!(db.totals().unwrap().worlds_transferred, 0);
    }

    /// The column going is not enough: SQLite leaves the old bytes in the file's
    /// free space and its log, where anybody handed a copy could read them.
    #[test]
    fn an_email_address_stored_before_they_were_dropped_is_nowhere_in_the_file() {
        const ADDRESS: &str = "somebody@example.com";
        let handle = tempdir::Handle::new();
        let path = handle.path();
        let holds_it = || {
            [path.clone(), format!("{path}-wal")].iter().any(|file| {
                std::fs::read(file)
                    .unwrap_or_default()
                    .windows(ADDRESS.len())
                    .any(|bytes| bytes == ADDRESS.as_bytes())
            })
        };

        let conn = Connection::open(&path).unwrap();
        for migration in MIGRATIONS.iter().take_while(|m| m.version < EMAILS_DROPPED) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("PRAGMA user_version = 11").unwrap();
        conn.execute(
            "INSERT INTO account (handle_folded, handle, display_name, password_hash, email,
                                  created_at, save_id)
             VALUES ('grisu', 'Grisu', 'Grisu the Builder', '', ?1, 1, randomblob(16))",
            params![ADDRESS],
        )
        .unwrap();
        drop(conn);
        assert!(holds_it(), "the test must start from a file with an address in it");

        let db = Db::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
        assert!(!db.with(|conn| has_column(conn, "account", "email")).unwrap());
        assert!(!holds_it(), "while the server runs");
        let account = db.account_by_handle("grisu").unwrap().unwrap();
        assert_eq!(account.display_name, "Grisu the Builder", "the account itself stays");
        drop(db);
        assert!(!holds_it(), "and after it stops");
    }

    /// Migration 5 rebuilds `identity`, which `play_stats` cascades from.
    #[test]
    fn hours_played_before_a_table_was_rebuilt_are_still_there() {
        let handle = tempdir::Handle::new();
        let path = handle.path();
        let id: PlatformId =
            format!("3ds:{:012}", friend_code_for(0x1234_5678)).parse().unwrap();
        let conn = Connection::open(&path).unwrap();
        for migration in MIGRATIONS.iter().take_while(|m| m.version < 5) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("PRAGMA user_version = 4").unwrap();
        conn.execute(
            "INSERT INTO identity
               (platform, platform_id, public_key, platform_name, claimed_at, last_seen)
             VALUES ('3ds', ?1, X'00', 'Mii', 1, 1)",
            params![id.id()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO play_stats (platform, platform_id, seconds_online)
             VALUES ('3ds', ?1, 7200)",
            params![id.id()],
        )
        .unwrap();
        drop(conn);

        let db = Db::open(&path).unwrap();
        assert_eq!(db.playtime_for(&id).unwrap(), 7200);
        assert_eq!(db.playtime_by_port_for(&id).unwrap(), [(Port::ThreeDAlpha, 7200)]);
        db.with(|conn| {
            let on: bool = conn.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
            assert!(on, "and they are enforced afterwards");
            assert!(!conn.prepare("PRAGMA foreign_key_check")?.exists([])?);
            Ok(())
        })
        .unwrap();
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
