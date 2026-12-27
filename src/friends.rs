//! Friends, and finding the player to ask.
//!
//! **Friends are accounts, never consoles.** A `3ds:` identity can be taken by
//! anybody who knows its friend code, so friends kept with it would go to
//! whoever took it -- and showing one to a friend would give them what they need
//! to do that. Nothing here hands an identity to another player: what they see
//! is a username, a display name and what is being played.
//!
//! Whether somebody is online is not here. The control plane knows it and
//! forgets it: `Rendezvous::presence`.

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

use crate::db::{now_unix, Db};
use crate::identity::account::AccountId;
use crate::identity::platform_id::{Platform, PlatformId};
use crate::wire::msg::Standing;

/// All three together fit the `u8` a friend list counts itself with, and bound
/// what one datagram asking for that list can cost.
pub const MAX_FRIENDS: usize = 100;
pub const MAX_ASKED: usize = 50;
pub const MAX_ASKING: usize = 100;

/// As many players of one display name as a page lists.
pub const MAX_FOUND: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FriendError {
    #[error("there is no player with that name")]
    Nobody,
    #[error("several players have that name; use the username instead")]
    Several,
    #[error("that is you")]
    Yourself,
    #[error("your friend list is full")]
    Full,
    #[error("their friend list is full")]
    TheirsFull,
    #[error("too many of your requests are unanswered")]
    TooManyAsked,
    #[error("that player has too many requests waiting")]
    TooManyAsking,
}

/// What a player is told. A [`FriendError`] is for them; anything else is ours.
pub fn reason(e: &anyhow::Error) -> String {
    match e.downcast_ref::<FriendError>() {
        Some(e) => e.to_string(),
        None => {
            tracing::error!(error = %e, "friends");
            "the server could not read its database".into()
        }
    }
}

/// An account as everybody may see it: **no email and no consoles**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Player {
    pub id: AccountId,
    pub handle: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Friend {
    pub player: Player,
    pub standing: Standing,
    /// Where to look for them being online. **Not to be shown**, and empty for
    /// somebody who is not a friend yet.
    pub consoles: Vec<PlatformId>,
}

/// Everybody a name may mean. **A username is one player and comes first**:
/// display names are free to collide, and somebody who takes another player's
/// username as theirs must not be found in their place.
pub fn find(db: &Db, name: &str) -> Result<Vec<Player>> {
    let name = name.trim();
    if let Some(player) = by_handle(db, name)? {
        return Ok(vec![player]);
    }
    db.raw(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, handle, display_name FROM account
             WHERE display_name = ?1 COLLATE NOCASE ORDER BY handle_folded LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![name, MAX_FOUND as i64], player)?;
        Ok(rows.collect::<Result<_, _>>()?)
    })
}

/// The one player a name means, for whoever cannot be shown a choice.
pub fn find_one(db: &Db, name: &str) -> Result<Player> {
    let mut found = find(db, name)?;
    match found.len() {
        0 => Err(FriendError::Nobody.into()),
        1 => Ok(found.remove(0)),
        _ => Err(FriendError::Several.into()),
    }
}

pub fn by_handle(db: &Db, handle: &str) -> Result<Option<Player>> {
    db.raw(|conn| {
        Ok(conn
            .query_row(
                "SELECT id, handle, display_name FROM account WHERE handle_folded = ?1",
                params![handle.trim().to_ascii_lowercase()],
                player,
            )
            .optional()?)
    })
}

fn player(row: &rusqlite::Row) -> rusqlite::Result<Player> {
    Ok(Player { id: AccountId(row.get(0)?), handle: row.get(1)?, name: row.get(2)? })
}

/// How `other` stands to `me`.
pub fn standing(db: &Db, me: AccountId, other: AccountId) -> Result<Standing> {
    db.raw(|conn| read_standing(conn, me, other))
}

fn read_standing(conn: &Connection, me: AccountId, other: AccountId) -> Result<Standing> {
    let (friends, they, you): (bool, bool, bool) = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM friend WHERE low = MIN(?1, ?2) AND high = MAX(?1, ?2)),
                EXISTS(SELECT 1 FROM friend_request WHERE sender = ?2 AND receiver = ?1),
                EXISTS(SELECT 1 FROM friend_request WHERE sender = ?1 AND receiver = ?2)",
        params![me.0, other.0],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    Ok(match (friends, they, you) {
        (true, _, _) => Standing::Friends,
        (_, true, _) => Standing::TheyAsked,
        (_, _, true) => Standing::YouAsked,
        _ => Standing::None,
    })
}

/// Asks `other` to be friends, **or accepts when they have already asked**.
/// Doing it again changes nothing, so a console whose answer was lost just sends
/// it again.
pub fn add(db: &Db, me: AccountId, other: AccountId) -> Result<Standing> {
    if me == other {
        return Err(FriendError::Yourself.into());
    }
    db.raw(|conn| {
        let tx = conn.unchecked_transaction()?;
        let count = |sql: &str, who: AccountId| -> Result<usize> {
            Ok(tx.query_row(sql, params![who.0], |row| row.get::<_, i64>(0))? as usize)
        };
        const FRIENDS: &str = "SELECT (SELECT COUNT(*) FROM friend WHERE low = ?1)
                                    + (SELECT COUNT(*) FROM friend WHERE high = ?1)";
        const ASKED: &str = "SELECT COUNT(*) FROM friend_request WHERE sender = ?1";
        const ASKING: &str = "SELECT COUNT(*) FROM friend_request WHERE receiver = ?1";

        let now = match read_standing(&tx, me, other)? {
            Standing::TheyAsked => {
                if count(FRIENDS, me)? >= MAX_FRIENDS {
                    return Err(FriendError::Full.into());
                }
                if count(FRIENDS, other)? >= MAX_FRIENDS {
                    return Err(FriendError::TheirsFull.into());
                }
                tx.execute(
                    "DELETE FROM friend_request WHERE sender = ?1 AND receiver = ?2",
                    params![other.0, me.0],
                )?;
                tx.execute(
                    "INSERT INTO friend (low, high, since) VALUES (MIN(?1, ?2), MAX(?1, ?2), ?3)",
                    params![me.0, other.0, now_unix()],
                )?;
                Standing::Friends
            }
            Standing::None => {
                if count(FRIENDS, me)? >= MAX_FRIENDS {
                    return Err(FriendError::Full.into());
                }
                if count(ASKED, me)? >= MAX_ASKED {
                    return Err(FriendError::TooManyAsked.into());
                }
                if count(ASKING, other)? >= MAX_ASKING {
                    return Err(FriendError::TooManyAsking.into());
                }
                tx.execute(
                    "INSERT INTO friend_request (sender, receiver, sent_at) VALUES (?1, ?2, ?3)",
                    params![me.0, other.0, now_unix()],
                )?;
                Standing::YouAsked
            }
            already => already,
        };
        tx.commit()?;
        Ok(now)
    })
}

/// Ends a friendship, declines a request or takes one back: whichever there is.
pub fn remove(db: &Db, me: AccountId, other: AccountId) -> Result<()> {
    db.raw(|conn| {
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM friend WHERE low = MIN(?1, ?2) AND high = MAX(?1, ?2)",
            params![me.0, other.0],
        )?;
        tx.execute(
            "DELETE FROM friend_request
             WHERE (sender = ?1 AND receiver = ?2) OR (sender = ?2 AND receiver = ?1)",
            params![me.0, other.0],
        )?;
        tx.commit()?;
        Ok(())
    })
}

/// Everybody on `me`'s list, by username: friends, and requests either way.
pub fn list(db: &Db, me: AccountId) -> Result<Vec<Friend>> {
    db.raw(|conn| {
        // Consoles are joined for friends only, so that nobody can watch a
        // player come online by asking to be their friend.
        let mut stmt = conn.prepare(
            "SELECT a.id, a.handle, a.display_name, s.standing, i.platform, i.platform_id
             FROM (SELECT high AS other, 1 AS standing FROM friend WHERE low = ?1
                   UNION ALL SELECT low, 1 FROM friend WHERE high = ?1
                   UNION ALL SELECT sender, 2 FROM friend_request WHERE receiver = ?1
                   UNION ALL SELECT receiver, 3 FROM friend_request WHERE sender = ?1) s
             JOIN account a ON a.id = s.other
             LEFT JOIN identity i ON i.account_id = a.id AND s.standing = 1
             ORDER BY a.handle_folded",
        )?;
        let mut rows = stmt.query(params![me.0])?;
        let mut out: Vec<Friend> = Vec::new();
        while let Some(row) = rows.next()? {
            let who = player(row)?;
            if out.last().is_none_or(|f| f.player.id != who.id) {
                let standing = match row.get(3)? {
                    1 => Standing::Friends,
                    2 => Standing::TheyAsked,
                    _ => Standing::YouAsked,
                };
                out.push(Friend { player: who, standing, consoles: Vec::new() });
            }
            let console = (row.get::<_, Option<String>>(4)?, row.get::<_, Option<String>>(5)?);
            if let (Some(platform), Some(id)) = console {
                let console =
                    Platform::from_tag(&platform).and_then(|p| PlatformId::new(p, &id).ok());
                out.last_mut().expect("pushed above").consoles.extend(console);
            }
        }
        Ok(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::account::Handle;

    fn account(db: &Db, handle: &str, name: &str) -> AccountId {
        db.register_account(&Handle::new(handle).unwrap(), name, "", None).unwrap().id
    }

    fn why<T: std::fmt::Debug>(r: Result<T>) -> FriendError {
        *r.unwrap_err().downcast_ref().expect("a friend error")
    }

    #[test]
    fn being_friends_takes_both_and_ending_it_takes_one() {
        let db = Db::in_memory().unwrap();
        let (a, b) = (account(&db, "anna", "Anna"), account(&db, "bert", "Bert"));
        // Both ways round, because the pair is stored in one order.
        for (first, second) in [(a, b), (b, a)] {
            assert_eq!(add(&db, first, second).unwrap(), Standing::YouAsked);
            assert_eq!(add(&db, first, second).unwrap(), Standing::YouAsked, "asked once");
            assert_eq!(standing(&db, second, first).unwrap(), Standing::TheyAsked);
            assert_eq!(add(&db, second, first).unwrap(), Standing::Friends);
            assert_eq!(add(&db, first, second).unwrap(), Standing::Friends);
            assert_eq!(list(&db, first).unwrap().len(), 1, "and no request is left over");
            remove(&db, second, first).unwrap();
            assert_eq!(standing(&db, first, second).unwrap(), Standing::None);
            assert!(list(&db, first).unwrap().is_empty());
        }
        assert_eq!(why(add(&db, a, a)), FriendError::Yourself);
    }

    #[test]
    fn a_request_can_be_declined_and_taken_back() {
        let db = Db::in_memory().unwrap();
        let (a, b) = (account(&db, "anna", "Anna"), account(&db, "bert", "Bert"));
        for who_ends_it in [(a, b), (b, a)] {
            add(&db, a, b).unwrap();
            remove(&db, who_ends_it.0, who_ends_it.1).unwrap();
            assert_eq!(standing(&db, b, a).unwrap(), Standing::None);
        }
    }

    #[test]
    fn a_display_name_does_not_stand_in_for_somebody_elses_username() {
        let db = Db::in_memory().unwrap();
        let real = account(&db, "Grisu", "The real one");
        let fake = account(&db, "faker", "Grisu");
        assert_eq!(find_one(&db, "GRISU").unwrap().id, real);
        assert_eq!(find_one(&db, "the REAL one").unwrap().id, real);

        account(&db, "faker2", "the real one");
        assert_eq!(why(find_one(&db, "The real one")), FriendError::Several);
        assert_eq!(find(&db, "The real one").unwrap().len(), 2);
        assert_eq!(find_one(&db, "faker").unwrap().id, fake);
        assert_eq!(why(find_one(&db, "nobody")), FriendError::Nobody);
        assert_eq!(why(find_one(&db, "")), FriendError::Nobody);
    }

    /// The list is what one small datagram asks for, so its length has a bound.
    #[test]
    fn a_list_cannot_grow_past_its_limits() {
        let db = Db::in_memory().unwrap();
        let me = account(&db, "me_myself", "Me");
        let others: Vec<_> =
            (0..MAX_FRIENDS + MAX_ASKED + 1).map(|n| account(&db, &format!("p{n:03}"), "P")).collect();
        let (friends, rest) = others.split_at(MAX_FRIENDS);
        for other in friends {
            add(&db, *other, me).unwrap();
        }
        assert_eq!(why(add(&db, rest[0], me)), FriendError::TooManyAsking);
        for other in rest {
            let asked = add(&db, me, *other);
            if *other == rest[MAX_ASKED] {
                assert_eq!(why(asked), FriendError::TooManyAsked);
            }
        }
        for other in friends {
            add(&db, me, *other).unwrap();
        }
        assert_eq!(why(add(&db, me, rest[MAX_ASKED])), FriendError::Full);
        assert_eq!(why(add(&db, rest[0], me)), FriendError::TheirsFull);
        // Whatever else asks, the count still fits the byte it is sent in.
        const { assert!(MAX_FRIENDS + MAX_ASKED + MAX_ASKING <= u8::MAX as usize) };
    }

    #[test]
    fn deleting_an_account_takes_it_off_every_list() {
        let db = Db::in_memory().unwrap();
        let (a, b, c) =
            (account(&db, "anna", "A"), account(&db, "bert", "B"), account(&db, "carl", "C"));
        add(&db, a, b).unwrap();
        add(&db, b, a).unwrap();
        add(&db, c, b).unwrap();
        db.raw(|conn| Ok(conn.execute("DELETE FROM account WHERE id = ?1", params![b.0])?))
            .unwrap();
        assert!(list(&db, a).unwrap().is_empty());
        assert!(list(&db, c).unwrap().is_empty());
    }
}
