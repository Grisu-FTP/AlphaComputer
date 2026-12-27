//! The list of open sessions, and the short codes that address them.
//!
//! **This is a directory, not a lobby.** A row here says a console somewhere is
//! willing to host, how to reach it, and when it last said so. No world state
//! passes through, and the row is deleted the moment the host stops checking
//! in -- a session is a live claim, never a record.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand::Rng;

use crate::identity::platform_id::PlatformId;
use crate::identity::version::GameVersion;

/// An alphabet with no character pairs a player can confuse on a 3DS screen:
/// no `O`/`0`, no `I`/`1`, no `U` (which reads as `V` in the game's font).
pub(crate) const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTVWXYZ23456789";

pub const JOIN_CODE_LEN: usize = 6;

/// A host that has not checked in for this long is presumed gone. Three missed
/// keepalives at the 10 s cadence, which tolerates a 3DS that suspended
/// briefly without leaving dead rows in everyone's browser.
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DirectoryError {
    #[error("no session with that code")]
    NoSuchSession,
    #[error("that session is full")]
    Full,
    #[error("that session is not listed; ask the host for its join code")]
    Locked,
    #[error("you are already hosting a session")]
    AlreadyHosting,
    #[error("a host cannot join its own session")]
    SelfJoin,
    #[error("the server is at its session limit")]
    AtCapacity,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: u64,
    pub join_code: String,
    pub host: PlatformId,
    pub host_name: String,
    pub world_name: String,
    /// Which port is hosting. Kept as a string so a new port does not need a
    /// server change to appear in the list.
    pub game: String,
    /// The version of the game it is played on, when its host said.
    pub version: Option<GameVersion>,
    pub max_players: u8,
    pub locked: bool,
    /// The host's addresses, as candidates for the punch.
    pub host_reflexive: SocketAddr,
    pub host_local: Option<SocketAddr>,
    pub players: Vec<PlatformId>,
    pub last_seen: Instant,
}

impl Session {
    /// **Consoles, not people.** It is what a session is full by: a place is a
    /// link, and the players beside a console's first need none of their own.
    pub fn player_count(&self) -> u8 {
        // The host occupies a slot.
        (self.players.len() as u8).saturating_add(1)
    }

    pub fn is_full(&self) -> bool {
        self.player_count() >= self.max_players
    }

    pub fn is_stale(&self, now: Instant) -> bool {
        now.duration_since(self.last_seen) > SESSION_TIMEOUT
    }
}

pub struct Directory {
    sessions: HashMap<u64, Session>,
    by_code: HashMap<String, u64>,
    /// One session per host, so a console that reconnects replaces its old row
    /// rather than leaving a ghost beside the new one.
    by_host: HashMap<PlatformId, u64>,
    next_id: u64,
    capacity: usize,
}

impl Directory {
    pub fn new(capacity: usize) -> Self {
        Self {
            sessions: HashMap::new(),
            by_code: HashMap::new(),
            by_host: HashMap::new(),
            next_id: 1,
            capacity,
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Opens a session. A host that already had one has it replaced -- the old
    /// code stops working, which is correct: it pointed at a world that is no
    /// longer open.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        &mut self,
        host: PlatformId,
        host_name: String,
        world_name: String,
        game: String,
        version: Option<GameVersion>,
        max_players: u8,
        locked: bool,
        host_reflexive: SocketAddr,
        host_local: Option<SocketAddr>,
        now: Instant,
    ) -> Result<&Session, DirectoryError> {
        if let Some(old) = self.by_host.get(&host).copied() {
            self.remove(old);
        }
        if self.sessions.len() >= self.capacity {
            return Err(DirectoryError::AtCapacity);
        }
        let id = self.next_id;
        self.next_id += 1;
        let join_code = self.unique_code();
        let session = Session {
            id,
            join_code: join_code.clone(),
            host: host.clone(),
            host_name,
            world_name,
            game,
            version,
            max_players: max_players.max(2),
            locked,
            host_reflexive,
            host_local,
            players: Vec::new(),
            last_seen: now,
        };
        self.by_code.insert(join_code, id);
        self.by_host.insert(host, id);
        self.sessions.insert(id, session);
        Ok(self.sessions.get(&id).expect("just inserted"))
    }

    fn unique_code(&self) -> String {
        let mut rng = rand::thread_rng();
        // The space is 31^6 (~887 million); a collision after a handful of
        // tries would mean the directory is implausibly full, so the loop is
        // bounded and falls through to a code that is checked by the caller's
        // insert.
        for _ in 0..32 {
            let code: String = (0..JOIN_CODE_LEN)
                .map(|_| CODE_ALPHABET[rng.gen_range(0..CODE_ALPHABET.len())] as char)
                .collect();
            if !self.by_code.contains_key(&code) {
                return code;
            }
        }
        // Deterministic fallback, still unique because it embeds the id.
        format!("{:06X}", self.next_id % 0xFF_FFFF)
    }

    pub fn get(&self, id: u64) -> Option<&Session> {
        self.sessions.get(&id)
    }

    /// Codes are typed by a player, so the lookup is case-insensitive and
    /// tolerant of the separators a person might add.
    pub fn by_code(&self, code: &str) -> Option<&Session> {
        let folded: String = code
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        self.by_code.get(&folded).and_then(|id| self.sessions.get(id))
    }

    pub fn by_host(&self, host: &PlatformId) -> Option<&Session> {
        self.by_host.get(host).and_then(|id| self.sessions.get(id))
    }

    /// Refreshes the host's liveness and its reflexive address, which changes
    /// whenever the NAT rebinds.
    pub fn touch(
        &mut self,
        host: &PlatformId,
        reflexive: SocketAddr,
        now: Instant,
    ) -> Option<u64> {
        let id = *self.by_host.get(host)?;
        let session = self.sessions.get_mut(&id)?;
        session.last_seen = now;
        session.host_reflexive = reflexive;
        Some(id)
    }

    /// The checks a join must pass before two consoles are introduced to each
    /// other. Separated from the punch so it can be tested without a socket.
    ///
    /// `by_code` says the joiner named the session by its six characters rather
    /// than by an id off the browser. **That is the whole difference a locked
    /// session makes**: it is kept out of the list so that a world is not
    /// walked into by strangers, and the code the host reads out is what gets
    /// somebody in.
    pub fn may_join(
        &self,
        id: u64,
        joiner: &PlatformId,
        by_code: bool,
    ) -> Result<&Session, DirectoryError> {
        let session = self.sessions.get(&id).ok_or(DirectoryError::NoSuchSession)?;
        if session.host == *joiner {
            return Err(DirectoryError::SelfJoin);
        }
        if session.locked && !by_code {
            return Err(DirectoryError::Locked);
        }
        // Its own place is not somebody else's: a guest whose link dropped
        // joins again, and in a full session it is one of those filling it.
        if session.is_full() && !session.players.contains(joiner) {
            return Err(DirectoryError::Full);
        }
        Ok(session)
    }

    /// Records that a player reached the session. Idempotent: a console that
    /// re-punches after a drop does not take a second slot.
    pub fn add_player(&mut self, id: u64, player: PlatformId) -> Result<(), DirectoryError> {
        let session = self.sessions.get_mut(&id).ok_or(DirectoryError::NoSuchSession)?;
        if session.players.contains(&player) {
            return Ok(());
        }
        if session.is_full() {
            return Err(DirectoryError::Full);
        }
        session.players.push(player);
        Ok(())
    }

    /// Gives a guest's place back.
    pub fn remove_player(&mut self, id: u64, player: &PlatformId) {
        if let Some(session) = self.sessions.get_mut(&id) {
            session.players.retain(|p| p != player);
        }
    }

    pub fn remove(&mut self, id: u64) -> Option<Session> {
        let session = self.sessions.remove(&id)?;
        self.by_code.remove(&session.join_code);
        // Only clear the host index if it still points here -- a replaced
        // session has already repointed it.
        if self.by_host.get(&session.host) == Some(&id) {
            self.by_host.remove(&session.host);
        }
        Some(session)
    }

    pub fn close_for_host(&mut self, host: &PlatformId) -> Option<Session> {
        let id = *self.by_host.get(host)?;
        self.remove(id)
    }

    /// Drops sessions whose host stopped checking in. Returns how many went.
    pub fn sweep(&mut self, now: Instant) -> usize {
        let dead: Vec<u64> = self
            .sessions
            .values()
            .filter(|s| s.is_stale(now))
            .map(|s| s.id)
            .collect();
        for id in &dead {
            self.remove(*id);
        }
        dead.len()
    }

    /// Sessions a player may actually join, newest first. Locked and full ones
    /// are omitted -- a browser full of rows that refuse you is worse than a
    /// short one.
    pub fn browsable(&self, game: Option<&str>, viewer: &PlatformId) -> Vec<&Session> {
        let mut out: Vec<&Session> = self
            .sessions
            .values()
            .filter(|s| !s.locked && !s.is_full() && s.host != *viewer)
            .filter(|s| game.is_none_or(|g| s.game == g))
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.id));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::platform_id::{friend_code_for, Platform};

    fn id(principal: u32) -> PlatformId {
        let code = format!("{:012}", friend_code_for(principal));
        PlatformId::new(Platform::Ctr, &code).unwrap()
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn open(dir: &mut Directory, host: PlatformId, now: Instant) -> u64 {
        dir.open(
            host,
            "Host".into(),
            "New World".into(),
            "3ds".into(),
            None,
            4,
            false,
            addr("203.0.113.1:40000"),
            Some(addr("192.168.1.2:7717")),
            now,
        )
        .unwrap()
        .id
    }

    #[test]
    fn a_session_is_findable_by_id_code_and_host() {
        let now = Instant::now();
        let mut dir = Directory::new(16);
        let host = id(0x1111_1111);
        let sid = open(&mut dir, host.clone(), now);
        let code = dir.get(sid).unwrap().join_code.clone();

        assert_eq!(dir.by_code(&code).unwrap().id, sid);
        assert_eq!(dir.by_host(&host).unwrap().id, sid);
        // Typed by a player, in whatever case and with whatever separators.
        assert_eq!(dir.by_code(&code.to_lowercase()).unwrap().id, sid);
        assert_eq!(
            dir.by_code(&format!("{}-{}", &code[..3], &code[3..])).unwrap().id,
            sid
        );
        assert!(dir.by_code("NOPE99").is_none());
    }

    #[test]
    fn join_codes_avoid_confusable_characters() {
        let now = Instant::now();
        let mut dir = Directory::new(512);
        for i in 0..200u32 {
            let sid = open(&mut dir, id(0x2000_0000 + i), now);
            let code = &dir.get(sid).unwrap().join_code;
            assert_eq!(code.len(), JOIN_CODE_LEN);
            for c in code.chars() {
                assert!(
                    !matches!(c, 'O' | '0' | 'I' | '1' | 'U'),
                    "confusable {c} in {code}"
                );
            }
        }
    }

    #[test]
    fn re_hosting_replaces_rather_than_duplicates() {
        let now = Instant::now();
        let mut dir = Directory::new(16);
        let host = id(0x1111_1111);
        let first = open(&mut dir, host.clone(), now);
        let old_code = dir.get(first).unwrap().join_code.clone();

        let second = open(&mut dir, host.clone(), now);
        assert_ne!(first, second);
        assert_eq!(dir.len(), 1);
        assert!(dir.get(first).is_none());
        assert!(dir.by_code(&old_code).is_none(), "the stale code must stop working");
        assert_eq!(dir.by_host(&host).unwrap().id, second);
    }

    #[test]
    fn join_rules_are_enforced() {
        let now = Instant::now();
        let mut dir = Directory::new(16);
        let host = id(0x1111_1111);
        let guest = id(0x2222_2222);
        let sid = open(&mut dir, host.clone(), now);

        assert_eq!(dir.may_join(sid, &host, false).unwrap_err(), DirectoryError::SelfJoin);
        assert_eq!(
            dir.may_join(999, &guest, false).unwrap_err(),
            DirectoryError::NoSuchSession
        );
        assert!(dir.may_join(sid, &guest, false).is_ok());

        // Fill it: max 4, host takes one, so three guests.
        for i in 0..3 {
            dir.add_player(sid, id(0x3000_0000 + i)).unwrap();
        }
        assert_eq!(dir.may_join(sid, &guest, false).unwrap_err(), DirectoryError::Full);
        assert_eq!(dir.add_player(sid, guest), Err(DirectoryError::Full));
    }

    /// **Locked means unlisted, not sealed.** It is how a console hosts a world
    /// without strangers walking into it: the session never appears in the
    /// browser, and the six characters the host reads out are what gets
    /// somebody in. A join that names it by id could only have got that id from
    /// the browser it is not in, so it is refused.
    #[test]
    fn a_locked_session_is_joined_with_its_code_and_not_from_the_list() {
        let now = Instant::now();
        let mut dir = Directory::new(16);
        let host = id(0x1111_1111);
        let guest = id(0x2222_2222);
        let session = dir
            .open(
                host.clone(), "H".into(), "W".into(), "3ds".into(), None, 4, true,
                addr("203.0.113.1:40000"), None, now,
            )
            .unwrap()
            .clone();

        assert_eq!(
            dir.may_join(session.id, &guest, false).unwrap_err(),
            DirectoryError::Locked
        );
        assert!(dir.may_join(session.id, &guest, true).is_ok());
        assert_eq!(dir.by_code(&session.join_code).unwrap().id, session.id);
        assert!(
            !dir.browsable(None, &guest).iter().any(|s| s.id == session.id),
            "a locked session stays out of the browser"
        );
    }

    #[test]
    fn adding_the_same_player_twice_does_not_take_two_slots() {
        let now = Instant::now();
        let mut dir = Directory::new(16);
        let sid = open(&mut dir, id(0x1111_1111), now);
        let guest = id(0x2222_2222);
        dir.add_player(sid, guest.clone()).unwrap();
        dir.add_player(sid, guest.clone()).unwrap();
        assert_eq!(dir.get(sid).unwrap().player_count(), 2);
        dir.remove_player(sid, &guest);
        assert_eq!(dir.get(sid).unwrap().player_count(), 1);
    }

    #[test]
    fn a_host_that_stops_checking_in_is_swept() {
        let now = Instant::now();
        let mut dir = Directory::new(16);
        let host = id(0x1111_1111);
        open(&mut dir, host.clone(), now);

        assert_eq!(dir.sweep(now + Duration::from_secs(10)), 0);

        let late = now + SESSION_TIMEOUT + Duration::from_secs(1);
        // A keepalive rescues it...
        dir.touch(&host, addr("203.0.113.9:41000"), late);
        assert_eq!(dir.sweep(late), 0);
        assert_eq!(
            dir.by_host(&host).unwrap().host_reflexive,
            addr("203.0.113.9:41000"),
            "a keepalive must refresh the address the NAT is using"
        );
        // ...and without one it goes.
        assert_eq!(dir.sweep(late + SESSION_TIMEOUT + Duration::from_secs(1)), 1);
        assert!(dir.is_empty());
        assert!(dir.by_host(&host).is_none());
    }

    #[test]
    fn the_browser_hides_what_cannot_be_joined() {
        let now = Instant::now();
        let mut dir = Directory::new(16);
        let viewer = id(0x9999_9999);

        let open_one = open(&mut dir, id(0x1111_1111), now);
        let locked = dir
            .open(
                id(0x2222_2222), "H".into(), "W".into(), "3ds".into(), None, 4, true,
                addr("203.0.113.2:40000"), None, now,
            )
            .unwrap()
            .id;
        let mine = open(&mut dir, viewer.clone(), now);
        let other_game = dir
            .open(
                id(0x4444_4444), "H".into(), "W".into(), "wiiu".into(), None, 4, false,
                addr("203.0.113.4:40000"), None, now,
            )
            .unwrap()
            .id;

        let ids: Vec<u64> = dir.browsable(None, &viewer).iter().map(|s| s.id).collect();
        assert!(ids.contains(&open_one));
        assert!(ids.contains(&other_game));
        assert!(!ids.contains(&locked), "locked sessions are not browsable");
        assert!(!ids.contains(&mine), "you are not offered your own session");

        let ctr_only: Vec<u64> = dir.browsable(Some("3ds"), &viewer).iter().map(|s| s.id).collect();
        assert_eq!(ctr_only, vec![open_one]);
    }

    #[test]
    fn capacity_is_enforced() {
        let now = Instant::now();
        let mut dir = Directory::new(2);
        open(&mut dir, id(0x1111_1111), now);
        open(&mut dir, id(0x2222_2222), now);
        let full = dir.open(
            id(0x3333_3333), "H".into(), "W".into(), "3ds".into(), None, 4, false,
            addr("203.0.113.3:40000"), None, now,
        );
        assert!(matches!(full, Err(DirectoryError::AtCapacity)));
    }

    #[test]
    fn closing_removes_every_index() {
        let now = Instant::now();
        let mut dir = Directory::new(16);
        let host = id(0x1111_1111);
        let sid = open(&mut dir, host.clone(), now);
        let code = dir.get(sid).unwrap().join_code.clone();

        assert!(dir.close_for_host(&host).is_some());
        assert!(dir.get(sid).is_none());
        assert!(dir.by_code(&code).is_none());
        assert!(dir.by_host(&host).is_none());
        assert!(dir.close_for_host(&host).is_none());
    }
}
