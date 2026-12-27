//! Two consoles meet, through the real handler, with no sockets.
//!
//! This is the test that would have caught a wiring mistake between the
//! modules: every unit test above proves one piece, and this proves they are
//! plugged into each other the way the protocol document claims.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::{Signer, SigningKey};

use alphacomputer::db::Db;
use alphacomputer::identity::auth::{Challenge, AUTH_DOMAIN};
use alphacomputer::identity::platform_id::{
    friend_code_for, principal_id_string, wii_u_user_id, Platform, PlatformId,
};
use alphacomputer::identity::port::Port;
use alphacomputer::identity::sealed;
use alphacomputer::relay::{Action, Side};
use alphacomputer::rendezvous::server::Rendezvous;
use alphacomputer::wire::msg::{
    Activity, Beside, ClientMsg, FriendInfo, SaveProfile, ServerMsg, Standing, WorldKind, TOKEN_LEN,
};
use alphacomputer::wire::{OLDEST_PROTOCOL, PROTOCOL};

/// A console, as far as the server is concerned.
struct Console {
    identity: PlatformId,
    signing: SigningKey,
    addr: SocketAddr,
    token: [u8; TOKEN_LEN],
    name: String,
    /// The build it says it is, and the protocol it says it in. Its console's
    /// default port at the current protocol unless a test changes either.
    port: Option<String>,
    version: Option<String>,
    protocol: u16,
}

impl Console {
    fn new(principal: u32, addr: &str, name: &str, seed: u8) -> Self {
        let code = format!("{:012}", friend_code_for(principal));
        Self::with_identity(PlatformId::new(Platform::Ctr, &code).unwrap(), addr, name, seed)
    }

    /// A Wii U user, for AlphaU. Its identity is the bare
    /// `nn::act::PrincipalId` rather than a friend code -- see
    /// `identity/platform_id.rs`.
    fn wii_u(principal: u32, addr: &str, name: &str, seed: u8) -> Self {
        let id = PlatformId::new(Platform::Cafe, &principal_id_string(principal)).unwrap();
        Self::with_identity(id, addr, name, seed)
    }

    /// A Wii U user slot with no NNID, which has no principal ID to take.
    fn wii_u_local(tag: u8, addr: &str, name: &str, seed: u8) -> Self {
        let id = PlatformId::new(Platform::Cafe, &wii_u_user_id(&[tag; 16])).unwrap();
        Self::with_identity(id, addr, name, seed)
    }

    /// A Switch user, for AlphaSwitch: `switch:u-<32 hex>`, a hash of the local
    /// account the port computes -- see `identity/platform_id.rs`.
    fn switch(tag: u8, addr: &str, name: &str, seed: u8) -> Self {
        let id = PlatformId::new(Platform::Nx, &wii_u_user_id(&[tag; 16])).unwrap();
        Self::with_identity(id, addr, name, seed)
    }

    fn with_identity(identity: PlatformId, addr: &str, name: &str, seed: u8) -> Self {
        Self {
            signing: SigningKey::from_bytes(&[seed; 32]),
            addr: addr.parse().unwrap(),
            token: [0; TOKEN_LEN],
            name: name.into(),
            port: Some(identity_port(&identity)),
            version: Some("a1.1.2".into()),
            protocol: PROTOCOL,
            identity,
        }
    }

    /// The same console, logging in as another build.
    fn on_port(mut self, port: &str) -> Self {
        self.port = Some(port.into());
        self
    }

    /// The same console, built before ports were sent.
    fn at_protocol_5(mut self) -> Self {
        self.protocol = OLDEST_PROTOCOL;
        self.port = None;
        self.version = None;
        self
    }

    /// The same console, on another version of the game.
    fn playing(mut self, version: &str) -> Self {
        self.version = Some(version.into());
        self
    }

    fn say(&self, server: &mut Rendezvous, msg: ClientMsg, now: Instant) -> ServerMsg {
        let mut out = server.handle(self.addr, &msg.encode().unwrap(), now);
        assert_eq!(out.len(), 1, "{msg:?} gets one answer");
        out.remove(0).msg
    }

    fn in_world(&self, server: &mut Rendezvous, world: WorldKind, now: Instant) -> (u16, u32) {
        let msg = ClientMsg::StillPlayingIn { token: self.token, world, beside: vec![] };
        match self.say(server, msg, now) {
            ServerMsg::PlaytimeAck { credited_s, total_s } => (credited_s, total_s),
            other => panic!("expected PlaytimeAck, got {other:?}"),
        }
    }

    fn add_friend(&self, server: &mut Rendezvous, name: &str, now: Instant) -> Standing {
        let msg = ClientMsg::AddFriend { token: self.token, name: name.into() };
        match self.say(server, msg, now) {
            ServerMsg::FriendStanding { standing, .. } => standing,
            other => panic!("expected FriendStanding, got {other:?}"),
        }
    }

    fn friends(&self, server: &mut Rendezvous, now: Instant) -> (u32, Vec<FriendInfo>) {
        let msg = ClientMsg::AskFriends { token: self.token, known: 0, from: 0 };
        match self.say(server, msg, now) {
            ServerMsg::Friends { state, total, friends, .. } => {
                assert_eq!(total as usize, friends.len(), "it fits one datagram");
                (state, friends)
            }
            other => panic!("expected Friends, got {other:?}"),
        }
    }

    fn hello(&self) -> Vec<u8> {
        ClientMsg::Hello {
            protocol: self.protocol,
            identity: self.identity.canonical(),
            public_key: *self.signing.verifying_key().as_bytes(),
            port: self.port.clone(),
            version: self.version.clone(),
        }
        .encode()
        .unwrap()
    }

    /// One "I am still playing" ping, and what the server said it was worth.
    fn still_playing(&self, server: &mut Rendezvous, now: Instant) -> (u16, u32) {
        let msg = ClientMsg::StillPlaying { token: self.token }.encode().unwrap();
        let out = server.handle(self.addr, &msg, now);
        match &out[0].msg {
            ServerMsg::PlaytimeAck { credited_s, total_s } => (*credited_s, *total_s),
            other => panic!("expected PlaytimeAck, got {other:?}"),
        }
    }

    /// The same ping, with `names` playing on this console beside its player.
    fn still_playing_with(
        &self,
        server: &mut Rendezvous,
        names: &[&str],
        now: Instant,
    ) -> (u16, u32) {
        let beside =
            names.iter().map(|n| Beside { name: (*n).into(), guest: true }).collect();
        let msg = ClientMsg::StillPlayingWith { token: self.token, beside }.encode().unwrap();
        let out = server.handle(self.addr, &msg, now);
        match &out[0].msg {
            ServerMsg::PlaytimeAck { credited_s, total_s } => (*credited_s, *total_s),
            other => panic!("expected PlaytimeAck, got {other:?}"),
        }
    }

    /// What the session browser says is in the only open world, as
    /// (players, max_players); `None` when nothing is listed.
    fn browse(&self, server: &mut Rendezvous, now: Instant) -> Option<(u8, u8)> {
        let msg = ClientMsg::ListSessions { token: self.token, game: None }.encode().unwrap();
        let out = server.handle(self.addr, &msg, now);
        let ServerMsg::SessionList { sessions } = &out[0].msg else {
            panic!("expected SessionList, got {:?}", out[0].msg);
        };
        sessions.first().map(|s| (s.players, s.max_players))
    }

    /// The full Hello / Challenge / Auth / AuthOk exchange.
    fn log_in(&mut self, server: &mut Rendezvous, now: Instant) -> (bool, String) {
        let hello = self.hello();

        let out = server.handle(self.addr, &hello, now);
        assert_eq!(out.len(), 1, "a hello gets exactly one reply");
        let ServerMsg::Challenge { nonce, reflexive } = &out[0].msg else {
            panic!("expected a challenge, got {:?}", out[0].msg);
        };
        assert_eq!(*reflexive, self.addr, "the server reports what it saw");

        // The console rebuilds the same payload the server will verify.
        let challenge = Challenge {
            identity: self.identity.clone(),
            nonce: *nonce,
            issued_at: std::time::SystemTime::now(),
        };
        let payload = challenge.signing_payload();
        assert!(payload.starts_with(AUTH_DOMAIN), "domain separation");
        let signature = self.signing.sign(&payload);

        let auth = ClientMsg::Auth {
            signature: signature.to_bytes(),
            platform_name: Some(self.name.clone()),
        }
        .encode()
        .unwrap();
        let out = server.handle(self.addr, &auth, now);
        match &out[0].msg {
            ServerMsg::AuthOk { token, first_claim, display_name, .. } => {
                self.token = *token;
                (*first_claim, display_name.clone())
            }
            other => panic!("expected AuthOk, got {other:?}"),
        }
    }
}

/// The tag a build of `identity`'s console sends by default.
fn identity_port(identity: &PlatformId) -> String {
    identity.platform().default_port().tag().to_string()
}

fn server() -> Rendezvous {
    let db = Arc::new(Db::in_memory().unwrap());
    Rendezvous::new(db, 64, 8, true, Some("203.0.113.1:7718".parse().unwrap()))
}

fn server_and_db() -> (Rendezvous, Arc<Db>) {
    let db = Arc::new(Db::in_memory().unwrap());
    (Rendezvous::new(Arc::clone(&db), 64, 8, true, None), db)
}

/// The password login as a desktop build does it: ask for the key, encrypt.
fn password_login(
    s: &mut Rendezvous,
    from: SocketAddr,
    handle: &str,
    password: &str,
    now: Instant,
) -> ServerMsg {
    let secret: [u8; 32] = rand::random();
    let ask = sealed::ask(&secret).encode().unwrap();
    let key = s.handle(from, &ask, now).remove(0).msg;
    let login = sealed::answer(&secret, &key, handle, password, "alphax64", "a1.1.2").expect("a login key");
    s.handle(from, &login.encode().unwrap(), now).remove(0).msg
}

fn link_to_new_account(db: &Db, console: &Console) -> alphacomputer::identity::account::AccountId {
    use alphacomputer::identity::account::Handle;
    let account = db
        .register_account(
            &Handle::new("Grisu").unwrap(),
            "Grisu the Builder",
            &alphacomputer::identity::password::hash("a good long password").unwrap(),
            None,
        )
        .unwrap();
    db.link_identity(&console.identity, account.id).unwrap();
    account.id
}

#[test]
fn two_consoles_meet_and_punch_through() {
    let now = Instant::now();
    let mut server = server();

    let mut host = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let mut guest = Console::new(0x2222_2222, "203.0.113.20:60000", "Steve", 2);

    let (first, name) = host.log_in(&mut server, now);
    assert!(first, "the first login claims the identity");
    assert!(name.starts_with("Grisu#"), "no account yet, so a tagged console name");
    assert!(guest.log_in(&mut server, now).0);
    assert_eq!(server.peer_count(), 2);

    // The host opens a world.
    let open = ClientMsg::HostSession {
        token: host.token,
        world_name: "New World".into(),
        game: "3ds".into(),
        max_players: 4,
        locked: false,
        local_addr: Some("192.168.1.5:7717".parse().unwrap()),
    }
    .encode()
    .unwrap();
    let out = server.handle(host.addr, &open, now);
    let ServerMsg::SessionOpened { session_id, join_code } = &out[0].msg else {
        panic!("expected SessionOpened, got {:?}", out[0].msg);
    };
    let (session_id, join_code) = (*session_id, join_code.clone());

    // The guest sees it in the browser.
    let list = ClientMsg::ListSessions { token: guest.token, game: None }.encode().unwrap();
    let out = server.handle(guest.addr, &list, now);
    let ServerMsg::SessionList { sessions } = &out[0].msg else {
        panic!("expected a session list");
    };
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].join_code, join_code);
    assert_eq!(sessions[0].world_name, "New World");
    assert_eq!(sessions[0].players, 1, "the host occupies a slot");

    // And joins by the typed code, in the wrong case, as a player would.
    let join = ClientMsg::JoinRequest {
        token: guest.token,
        join_code: Some(join_code.to_lowercase()),
        session_id: 0,
        local_addr: Some("192.168.5.9:7717".parse().unwrap()),
    }
    .encode()
    .unwrap();
    let out = server.handle(guest.addr, &join, now);

    // **Both sides are told to fire, and with the same token.** That
    // simultaneity is the entire mechanism.
    assert_eq!(out.len(), 2, "an introduction goes to both consoles");
    let to_host = out.iter().find(|o| o.to == host.addr).expect("the host is told");
    let to_guest = out.iter().find(|o| o.to == guest.addr).expect("the guest is told");
    let (ServerMsg::PunchNow { punch_token: ht, candidates: hc, peer_name: hn, .. },
         ServerMsg::PunchNow { punch_token: gt, candidates: gc, .. }) =
        (&to_host.msg, &to_guest.msg)
    else {
        panic!("both sides must get PunchNow");
    };
    assert_eq!(ht, gt, "one shared punch token");
    assert!(hn.starts_with("Steve#"));
    // Each is given the other's local address first, then its public one.
    assert_eq!(hc.len(), 2);
    assert_eq!(hc[0].addr, "192.168.5.9:7717".parse::<SocketAddr>().unwrap());
    assert_eq!(hc[1].addr, guest.addr);
    assert_eq!(gc[1].addr, host.addr);

    // The punch works: the guest reports success and nothing more is sent.
    let report = ClientMsg::PunchResult {
        token: guest.token,
        session_id,
        connected: true,
    }
    .encode()
    .unwrap();
    assert!(server.handle(guest.addr, &report, now).is_empty());
    assert_eq!(server.relay.len(), 0, "a direct link must not allocate a relay");
}

/// `guest` joins `host`'s world, and what each was told about the other's save.
fn introduce(
    server: &mut Rendezvous,
    host: &Console,
    guest: &Console,
    now: Instant,
) -> (Option<SaveProfile>, Option<SaveProfile>, Vec<u8>) {
    let open = ClientMsg::HostSession {
        token: host.token,
        world_name: "New World".into(),
        game: "3ds".into(),
        max_players: 4,
        locked: false,
        local_addr: None,
    };
    let out = server.handle(host.addr, &open.encode().unwrap(), now);
    let ServerMsg::SessionOpened { session_id, .. } = out[0].msg else {
        panic!("expected SessionOpened, got {:?}", out[0].msg);
    };
    let join = ClientMsg::JoinRequest {
        token: guest.token,
        join_code: None,
        session_id,
        local_addr: None,
    };
    let out = server.handle(guest.addr, &join.encode().unwrap(), now);
    let told = |addr| {
        let to = out.iter().find(|o| o.to == addr).expect("both consoles are told");
        let ServerMsg::PunchNow { guest, .. } = &to.msg else {
            panic!("expected PunchNow, got {:?}", to.msg);
        };
        (guest.clone(), to.msg.encode().unwrap())
    };
    let (to_host, bytes) = told(host.addr);
    (to_host, told(guest.addr).0, bytes)
}

/// The whole of the linked-save feature as this server sees it: two consoles on
/// one account are one save to a host, from the moment they are linked, and two
/// again once one leaves.
#[test]
fn a_host_is_told_which_guests_share_an_account() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();
    let mut host = Console::new(1, "198.51.100.10:50000", "Host", 1);
    let mut old = Console::new(2, "203.0.113.20:60000", "Grisu", 2);
    let mut new = Console::switch(3, "203.0.113.21:60000", "Grisu", 3);
    for console in [&mut host, &mut old, &mut new] {
        console.log_in(&mut server, now);
    }

    let (alone, to_guest, _) = introduce(&mut server, &host, &old, now);
    let alone = alone.expect("a protocol-7 host is told whose save it is");
    assert_eq!(alone.account, None);
    assert_eq!(to_guest, None, "the guest is told nothing about the host");

    // Linked while logged in, which is how the website does it.
    let account = link_to_new_account(&db, &old);
    db.link_identity(&new.identity, account).unwrap();
    let from_old = introduce(&mut server, &host, &old, now).0.unwrap();
    let from_new = introduce(&mut server, &host, &new, now).0.unwrap();
    assert_eq!(from_old.console, alone.console, "its own save is still its own");
    assert_ne!(from_old.console, from_new.console);
    assert_eq!(from_old.account, from_new.account);
    let linked = from_old.account.unwrap();
    assert!(linked.consoles.contains(&from_old.console));
    assert!(linked.consoles.contains(&from_new.console));

    let unlink = ClientMsg::Unlink { token: old.token }.encode().unwrap();
    server.handle(old.addr, &unlink, now);
    assert_eq!(introduce(&mut server, &host, &old, now).0.unwrap(), alone);
}

/// **A friend code is enough to take an identity** (docs/identity.md), so a
/// host must never be able to read one out of an introduction.
#[test]
fn an_introduction_does_not_give_away_the_guests_identity() {
    let now = Instant::now();
    let mut server = server();
    let mut host = Console::new(1, "198.51.100.10:50000", "Host", 1);
    let mut guest = Console::new(2, "203.0.113.20:60000", "Grisu", 2);
    host.log_in(&mut server, now);
    guest.log_in(&mut server, now);
    let (_, _, bytes) = introduce(&mut server, &host, &guest, now);
    let holds = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    assert!(!holds(guest.identity.id().as_bytes()));
    assert!(!holds(&2u32.to_be_bytes()) && !holds(&2u32.to_le_bytes()));
}

/// A host from before protocol 7 cannot read the longer message, and is not
/// sent it.
#[test]
fn an_older_host_is_introduced_the_way_it_always_was() {
    let now = Instant::now();
    let mut server = server();
    let mut host = Console::new(1, "198.51.100.10:50000", "Host", 1);
    host.protocol = 6;
    let mut guest = Console::new(2, "203.0.113.20:60000", "Grisu", 2);
    host.log_in(&mut server, now);
    guest.log_in(&mut server, now);
    let (to_host, _, bytes) = introduce(&mut server, &host, &guest, now);
    assert_eq!(to_host, None);
    assert_eq!(bytes[4], 0x27);
}

#[test]
fn a_failed_punch_falls_back_to_the_relay_and_bytes_cross() {
    let now = Instant::now();
    let mut server = server();
    let mut host = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let mut guest = Console::new(0x2222_2222, "203.0.113.20:60000", "Steve", 2);
    host.log_in(&mut server, now);
    guest.log_in(&mut server, now);

    let open = ClientMsg::HostSession {
        token: host.token,
        world_name: "W".into(),
        game: "3ds".into(),
        max_players: 4,
        locked: false,
        local_addr: None,
    }
    .encode()
    .unwrap();
    let ServerMsg::SessionOpened { session_id, .. } = server.handle(host.addr, &open, now)[0].msg.clone()
    else {
        panic!("expected SessionOpened");
    };

    let join = ClientMsg::JoinRequest {
        token: guest.token,
        join_code: None,
        session_id,
        local_addr: None,
    }
    .encode()
    .unwrap();
    server.handle(guest.addr, &join, now);

    // Both ends fail -- symmetric NAT on one side, say.
    for (addr, token) in [(host.addr, host.token), (guest.addr, guest.token)] {
        let report = ClientMsg::PunchResult { token, session_id, connected: false }
            .encode()
            .unwrap();
        let out = server.handle(addr, &report, now);
        if !out.is_empty() {
            // The second report settles it and both sides get a relay.
            assert_eq!(out.len(), 2, "both consoles are given the relay");
            let mut tokens = Vec::new();
            for o in &out {
                let ServerMsg::RelayAllocated { relay, token, .. } = &o.msg else {
                    panic!("expected RelayAllocated, got {:?}", o.msg);
                };
                assert_eq!(*relay, "203.0.113.1:7718".parse::<SocketAddr>().unwrap());
                tokens.push(*token);
            }
            assert_ne!(tokens[0], tokens[1], "each side gets its own relay token");
        }
    }
    assert_eq!(server.relay.len(), 1);

    // And the relay actually moves bytes between the two.
    let alloc = server.relay.get(session_id).unwrap().clone();
    let mut packet = alloc.host_token.to_vec();
    packet.extend_from_slice(b"a minecraft packet");
    assert_eq!(
        server.relay.handle(host.addr, &packet, now),
        Action::Drop(alphacomputer::relay::DropReason::PeerUnknown),
        "the guest has not been heard from yet"
    );

    let mut from_guest = alloc.guest_token.to_vec();
    from_guest.extend_from_slice(b"hello");
    assert_eq!(
        server.relay.handle(guest.addr, &from_guest, now),
        Action::Forward { to: host.addr, offset: TOKEN_LEN, len: 5 }
    );
    assert_eq!(
        server.relay.handle(host.addr, &packet, now),
        Action::Forward { to: guest.addr, offset: TOKEN_LEN, len: 18 }
    );
    assert_eq!(alloc.session_id, session_id);
    let _ = Side::Host;
}

/// A server whose relay has no public address used to answer the failed punch
/// with nothing, leaving the guest on "Connecting..." until its own timeout
/// said the server had not answered.
#[test]
fn a_failed_punch_with_no_relay_to_give_tells_the_guest() {
    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(db, 64, 8, true, None);
    let mut host = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let mut guest = Console::new(0x2222_2222, "203.0.113.20:60000", "Steve", 2);
    host.log_in(&mut server, now);
    guest.log_in(&mut server, now);

    let open = ClientMsg::HostSession {
        token: host.token,
        world_name: "W".into(),
        game: "3ds".into(),
        max_players: 4,
        locked: true,
        local_addr: None,
    }
    .encode()
    .unwrap();
    let ServerMsg::SessionOpened { session_id, join_code } =
        server.handle(host.addr, &open, now)[0].msg.clone()
    else {
        panic!("expected SessionOpened");
    };
    let join = ClientMsg::JoinRequest {
        token: guest.token,
        join_code: Some(join_code),
        session_id: 0,
        local_addr: None,
    }
    .encode()
    .unwrap();
    assert_eq!(server.handle(guest.addr, &join, now).len(), 2, "both are told to punch");

    let mut settled = Vec::new();
    for (addr, token) in [(host.addr, host.token), (guest.addr, guest.token)] {
        let report = ClientMsg::PunchResult { token, session_id, connected: false }
            .encode()
            .unwrap();
        settled.extend(server.handle(addr, &report, now));
    }
    assert_eq!(settled.len(), 1, "only the guest is waiting on the link");
    assert_eq!(settled[0].to, guest.addr);
    assert!(
        matches!(&settled[0].msg, ServerMsg::Error { reason } if reason.contains("relay")),
        "expected an Error naming the relay, got {:?}",
        settled[0].msg
    );
    assert_eq!(server.relay.len(), 0, "no allocation is left behind for nobody");
}

/// A host that logged in twice -- left the online menu and came back -- must
/// be introduced at the address it is on now, not the one it left behind.
#[test]
fn a_host_that_logged_in_again_is_introduced_at_its_new_address() {
    let now = Instant::now();
    let mut server = server();
    let mut host = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let mut guest = Console::new(0x2222_2222, "203.0.113.20:60000", "Steve", 2);
    host.log_in(&mut server, now);
    host.addr = "198.51.100.10:50001".parse().unwrap();
    host.log_in(&mut server, now);
    guest.log_in(&mut server, now);
    assert_eq!(server.peer_count(), 2, "the first login is gone");

    let open = ClientMsg::HostSession {
        token: host.token,
        world_name: "W".into(),
        game: "3ds".into(),
        max_players: 4,
        locked: true,
        local_addr: None,
    }
    .encode()
    .unwrap();
    let ServerMsg::SessionOpened { join_code, .. } = server.handle(host.addr, &open, now)[0].msg.clone()
    else {
        panic!("expected SessionOpened");
    };
    let join = ClientMsg::JoinRequest {
        token: guest.token,
        join_code: Some(join_code),
        session_id: 0,
        local_addr: None,
    }
    .encode()
    .unwrap();
    let out = server.handle(guest.addr, &join, now);
    let mut to: Vec<SocketAddr> = out.iter().map(|o| o.to).collect();
    to.sort();
    let mut want = vec![host.addr, guest.addr];
    want.sort();
    assert_eq!(to, want);
}

/// Protocol 3: a console learns where world sharing is from its login, and
/// learns that it is off rather than finding a closed port.
#[test]
fn the_login_says_where_world_sharing_is_and_whether_there_is_any() {
    let now = Instant::now();
    let mut server = server();
    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let port_of = |server: &mut Rendezvous, console: &mut Console| {
        console.log_in(server, now);
        let hello = console.hello();
        let ServerMsg::Challenge { nonce, .. } = server.handle(console.addr, &hello, now)[0].msg
        else {
            panic!("expected a challenge");
        };
        let challenge = Challenge {
            identity: console.identity.clone(),
            nonce,
            issued_at: std::time::SystemTime::now(),
        };
        let auth = ClientMsg::Auth {
            signature: console.signing.sign(&challenge.signing_payload()).to_bytes(),
            platform_name: None,
        }
        .encode()
        .unwrap();
        match server.handle(console.addr, &auth, now)[0].msg {
            ServerMsg::AuthOk { transfer_port, .. } => transfer_port,
            ref other => panic!("expected AuthOk, got {other:?}"),
        }
    };
    assert_eq!(port_of(&mut server, &mut console), 0, "no transfer port bound, none given");
    server.set_transfer_port(7719);
    assert_eq!(port_of(&mut server, &mut console), 7719);
}

/// Taking an identity needs the key you offer to sign for it. Knowing the
/// friend code and offering a key you cannot sign with gets nothing.
#[test]
fn a_new_key_that_cannot_sign_does_not_take_an_identity() {
    let now = Instant::now();
    let mut server = server();

    let mut real = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    assert!(real.log_in(&mut server, now).0, "the real console claims it first");

    // An impostor knows the friend code -- it is printed on the other person's
    // console and is trivially derivable anyway -- and connects from elsewhere
    // with its own key.
    let impostor = Console::new(0x1111_1111, "203.0.113.99:40000", "Grisu", 9);
    let hello = impostor.hello();
    let out = server.handle(impostor.addr, &hello, now);
    let ServerMsg::Challenge { nonce, .. } = &out[0].msg else {
        panic!("expected a challenge");
    };

    let challenge = Challenge {
        identity: impostor.identity.clone(),
        nonce: *nonce,
        issued_at: std::time::SystemTime::now(),
    };
    // Offers its own key but signs with one it does not hold.
    let signature = SigningKey::from_bytes(&[77; 32]).sign(&challenge.signing_payload());
    let auth = ClientMsg::Auth {
        signature: signature.to_bytes(),
        platform_name: Some("Grisu".into()),
    }
    .encode()
    .unwrap();
    let out = server.handle(impostor.addr, &auth, now);
    let ServerMsg::AuthFail { reason } = &out[0].msg else {
        panic!("the impostor must be refused, got {:?}", out[0].msg);
    };
    assert!(reason.contains("already bound"), "{reason}");
}

/// Everything that needs a session must refuse an unauthenticated caller.
#[test]
fn unauthenticated_requests_are_refused() {
    let now = Instant::now();
    let mut server = server();
    let addr: SocketAddr = "203.0.113.50:1234".parse().unwrap();
    let bogus = [0xAAu8; TOKEN_LEN];

    for msg in [
        ClientMsg::HostSession {
            token: bogus, world_name: "W".into(), game: "3ds".into(),
            max_players: 4, locked: false, local_addr: None,
        },
        ClientMsg::ListSessions { token: bogus, game: None },
        ClientMsg::JoinRequest { token: bogus, join_code: None, session_id: 1, local_addr: None },
        ClientMsg::RequestLinkCode { token: bogus },
        ClientMsg::Keepalive { token: bogus },
    ] {
        let out = server.handle(addr, &msg.encode().unwrap(), now);
        assert!(
            matches!(out[0].msg, ServerMsg::AuthFail { .. }),
            "{msg:?} should have been refused, got {:?}",
            out[0].msg
        );
    }
    // Signing without a hello first is also refused.
    let out = server.handle(
        addr,
        &ClientMsg::Auth { signature: [0; 64], platform_name: None }.encode().unwrap(),
        now,
    );
    assert!(matches!(out[0].msg, ServerMsg::AuthFail { .. }));
}

/// A public UDP port attracts scanners. None of it may cost a reply or a panic.
#[test]
fn junk_on_the_port_is_ignored() {
    let now = Instant::now();
    let mut server = server();
    let addr: SocketAddr = "203.0.113.50:1234".parse().unwrap();

    // No magic: silently dropped, so the server is not an amplifier.
    assert!(server.handle(addr, b"", now).is_empty());
    assert!(server.handle(addr, b"GET / HTTP/1.1\r\n", now).is_empty());
    assert!(server.handle(addr, &[0xFF; 600], now).is_empty());

    // A datagram too short to have held the magic is not a reply either.
    assert!(server.handle(addr, b"AC", now).is_empty());
    assert!(server.handle(addr, b"ACMP", now).is_empty());

    // Correct magic but nonsense after it: one error no longer than it was, and
    // none where that leaves no room for one. Never a crash.
    let mut nearly = b"ACMP".to_vec();
    nearly.extend_from_slice(&[0xAB, 0xCD]);
    assert!(server.handle(addr, &nearly, now).is_empty());
    nearly.resize(64, 0);
    assert_eq!(server.handle(addr, &nearly, now).len(), 1);

    for len in 0..64 {
        let mut fuzz = b"ACMP".to_vec();
        fuzz.extend((0..len).map(|i| (i * 7) as u8));
        let _ = server.handle(addr, &fuzz, now);
    }
}

/// A console that goes quiet must not hold a session open forever.
#[test]
fn a_silent_host_is_swept_and_its_session_disappears() {
    use std::time::Duration;
    let now = Instant::now();
    let mut server = server();
    let mut host = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    host.log_in(&mut server, now);

    let open = ClientMsg::HostSession {
        token: host.token, world_name: "W".into(), game: "3ds".into(),
        max_players: 4, locked: false, local_addr: None,
    }
    .encode()
    .unwrap();
    server.handle(host.addr, &open, now);
    assert_eq!(server.directory.len(), 1);

    server.sweep(now + Duration::from_secs(10));
    assert_eq!(server.directory.len(), 1, "a recent host stays");

    server.sweep(now + Duration::from_secs(120));
    assert_eq!(server.directory.len(), 0, "a silent host goes");
    assert_eq!(server.peer_count(), 0);
}

/// An account's name replaces the console's, across the login.
#[test]
fn linking_an_account_changes_the_name_the_server_reports() {
    use alphacomputer::identity::account::Handle;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let (_, before) = console.log_in(&mut server, now);
    assert!(before.starts_with("Grisu#"), "{before}");

    // Registered on the website, with no console involved, and linked after.
    let account = db
        .register_account(
            &Handle::new("Grisu").unwrap(),
            "Grisu the Builder",
            &alphacomputer::identity::password::hash("a good long password").unwrap(),
            Some("grisu@example.com"),
        )
        .unwrap();
    db.link_identity(&console.identity, account.id).unwrap();

    let (first_claim, after) = console.log_in(&mut server, now);
    assert!(!first_claim);
    assert_eq!(after, "Grisu the Builder");
}

/// **The console's own way off an account**, which before protocol 2 did not
/// exist: the only unlink was the one on the website, and a player holding a
/// 3DS does not necessarily have a browser to hand.
///
/// The token is the whole authorisation. It was issued against an Ed25519
/// signature, so it proves possession of this console -- and a console can only
/// ever unlink itself, which is why there is nothing else to check.
#[test]
fn a_console_can_leave_its_account_from_the_console() {
    use alphacomputer::identity::account::Handle;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);
    let account = db
        .register_account(
            &Handle::new("Grisu").unwrap(),
            "Grisu the Builder",
            &alphacomputer::identity::password::hash("a good long password").unwrap(),
            Some("grisu@example.com"),
        )
        .unwrap();
    db.link_identity(&console.identity, account.id).unwrap();

    let (_, linked) = console.log_in(&mut server, now);
    assert_eq!(linked, "Grisu the Builder");

    let unlink = ClientMsg::Unlink { token: console.token }.encode().unwrap();
    let out = server.handle(console.addr, &unlink, now);
    match &out[0].msg {
        // The name the console is told is the one it now has, which is the
        // friend-list name it came in under -- not a blank the console has to
        // invent something for.
        ServerMsg::Unlinked { display_name } => {
            assert!(display_name.starts_with("Grisu#"), "{display_name}");
        }
        other => panic!("expected Unlinked, got {other:?}"),
    }
    assert!(db.identities_for(account.id).unwrap().is_empty());

    // The account survives its last console leaving, and a fresh login is back
    // under the friend-list name.
    assert!(db.account(account.id).unwrap().is_some());
    let (_, after) = console.log_in(&mut server, now);
    assert!(after.starts_with("Grisu#"), "{after}");

    // A second unlink says so rather than quietly succeeding: the button that
    // sent it says "Unlink", and a player is entitled to know it did nothing.
    let again = ClientMsg::Unlink { token: console.token }.encode().unwrap();
    match &server.handle(console.addr, &again, now)[0].msg {
        ServerMsg::Error { reason } => assert!(reason.contains("not linked"), "{reason}"),
        other => panic!("expected an error, got {other:?}"),
    }
}

// ------------------------------------------------------------------ pc login

/// **The whole point of `pc`: no key, no challenge, one message.** The
/// account's password is the credential, checked exactly as the website
/// checks it, and a good password authenticates straight through.
#[test]
fn a_pc_login_authenticates_with_a_password_not_a_key() {
    use alphacomputer::identity::account::Handle;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    db.register_account(
        &Handle::new("Grisu").unwrap(),
        "Grisu the Builder",
        &alphacomputer::identity::password::hash("a good long password").unwrap(),
        None,
    )
    .unwrap();

    let addr: SocketAddr = "198.51.100.20:50000".parse().unwrap();
    let answer = password_login(&mut server, addr, "Grisu", "a good long password", now);
    let ServerMsg::AuthOk {
        token,
        display_name,
        account_handle,
        first_claim,
        key_fingerprint,
        ..
    } = &answer
    else {
        panic!("expected AuthOk, got {answer:?}");
    };
    assert_eq!(display_name, "Grisu the Builder");
    assert_eq!(account_handle.as_deref(), Some("Grisu"));
    assert!(first_claim, "the first login from this build claims the pc identity");
    assert_eq!(*key_fingerprint, None, "a pc login has no key to fingerprint");

    // The token works exactly like a console's, for the rest of the protocol.
    let keepalive = ClientMsg::Keepalive { token: *token }.encode().unwrap();
    let out = server.handle(addr, &keepalive, now);
    assert!(matches!(out[0].msg, ServerMsg::KeepaliveAck { .. }));
}

/// **The same time is spent whether or not the account exists**, exactly as
/// the website's login does it -- `Db::verify_password_login` is the same
/// function either way. A wrong password or a wrong username get the one
/// generic message, with no key exchange for either to probe.
#[test]
fn a_wrong_pc_password_is_refused_without_a_key_exchange() {
    use alphacomputer::identity::account::Handle;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);
    db.register_account(
        &Handle::new("Grisu").unwrap(),
        "Grisu",
        &alphacomputer::identity::password::hash("a good long password").unwrap(),
        None,
    )
    .unwrap();
    let addr: SocketAddr = "198.51.100.20:50000".parse().unwrap();

    for (handle, password) in [("Grisu", "wrong password"), ("nobody", "a good long password")] {
        match &password_login(&mut server, addr, handle, password, now) {
            ServerMsg::AuthFail { reason } => assert!(reason.contains("do not match"), "{reason}"),
            other => panic!("expected AuthFail for {handle:?}, got {other:?}"),
        }
    }
    assert_eq!(server.peer_count(), 0, "neither attempt logged anyone in");
}

/// A `pc` identity is already its account -- there is no separate console
/// binding for a link code to prove possession of, or for `Unlink` to remove.
#[test]
fn a_pc_login_has_no_link_code_or_unlink() {
    use alphacomputer::identity::account::Handle;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);
    db.register_account(
        &Handle::new("Grisu").unwrap(),
        "Grisu",
        &alphacomputer::identity::password::hash("a good long password").unwrap(),
        None,
    )
    .unwrap();
    let addr: SocketAddr = "198.51.100.20:50000".parse().unwrap();
    let answer = password_login(&mut server, addr, "Grisu", "a good long password", now);
    let ServerMsg::AuthOk { token, .. } = answer else {
        panic!("login should have succeeded");
    };

    for msg in [ClientMsg::RequestLinkCode { token }, ClientMsg::Unlink { token }] {
        let out = server.handle(addr, &msg.encode().unwrap(), now);
        assert!(
            matches!(out[0].msg, ServerMsg::Error { .. }),
            "{msg:?} should be refused for a pc login, got {:?}",
            out[0].msg
        );
    }
}

// ------------------------------------------------------------------ playtime

/// **The property the whole design rests on.** A console says "I am still
/// playing" and nothing else; the server decides what that is worth from its
/// own clock. So a console that sends the ping a thousand times in the same
/// instant is credited exactly what one console sitting there quietly would
/// have been -- the seconds that actually passed, and not one more.
#[test]
fn pinging_faster_does_not_buy_a_single_second() {
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut honest = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let mut greedy = Console::new(0x2222_2222, "203.0.113.20:60000", "Steve", 2);
    honest.log_in(&mut server, now);
    greedy.log_in(&mut server, now);

    // Ten minutes of play. The honest console pings every eight seconds; the
    // greedy one sends a hundred pings at each of the same moments.
    let mut at = now;
    honest.still_playing(&mut server, at);
    greedy.still_playing(&mut server, at);
    for _ in 0..75 {
        at += Duration::from_secs(8);
        honest.still_playing(&mut server, at);
        for _ in 0..100 {
            greedy.still_playing(&mut server, at);
        }
    }

    // Past the stretch, so both remainders are written.
    server.sweep(at + Duration::from_secs(90));

    let honest_seconds = db.stats_for(&honest.identity).unwrap().seconds_online;
    let greedy_seconds = db.stats_for(&greedy.identity).unwrap().seconds_online;
    assert_eq!(honest_seconds, 600, "eight seconds, seventy-five times");
    assert_eq!(greedy_seconds, honest_seconds, "spamming bought nothing");
}

/// The other half of the same rule: credit can never run ahead of the clock.
/// A console that vanishes for an hour and comes back is not credited an hour,
/// because it was not playing through it.
#[test]
fn a_console_that_was_away_is_not_credited_for_being_away() {
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);

    // A minute of real play.
    let mut at = now;
    console.still_playing(&mut server, at);
    for _ in 0..6 {
        at += Duration::from_secs(10);
        console.still_playing(&mut server, at);
    }

    // The lid closes for an hour. The sweep ends the stretch while it is shut.
    at += Duration::from_secs(3600);
    server.sweep(at);
    // And the console is long gone by now, so it logs in again before playing.
    console.log_in(&mut server, at);
    let (credited, _) = console.still_playing(&mut server, at);
    assert_eq!(credited, 0, "the first ping of a stretch is worth nothing");

    at += Duration::from_secs(10);
    console.still_playing(&mut server, at);
    server.sweep(at + Duration::from_secs(90));

    assert_eq!(
        db.stats_for(&console.identity).unwrap().seconds_online,
        70,
        "sixty seconds played, then ten more -- never the hour in between"
    );
}

/// The total a console is told is the player's, not the console's: two consoles
/// on one account add up, and each is told the sum.
#[test]
fn playtime_adds_up_across_the_consoles_on_an_account() {
    use alphacomputer::identity::account::Handle;
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut ctr = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let mut wiiu = Console::wii_u(0x2222_2222, "198.51.100.11:50001", "Grisu", 2);
    ctr.log_in(&mut server, now);
    wiiu.log_in(&mut server, now);

    let account = db
        .register_account(
            &Handle::new("Grisu").unwrap(),
            "Grisu the Builder",
            &alphacomputer::identity::password::hash("a good long password").unwrap(),
            None,
        )
        .unwrap();
    db.link_identity(&ctr.identity, account.id).unwrap();
    db.link_identity(&wiiu.identity, account.id).unwrap();
    // The account is only picked up at login, so both reconnect.
    ctr.log_in(&mut server, now);
    wiiu.log_in(&mut server, now);

    let mut at = now;
    ctr.still_playing(&mut server, at);
    at += Duration::from_secs(20);
    ctr.still_playing(&mut server, at);
    server.sweep(at + Duration::from_secs(90));

    // The Wii U logs in after that, so its total starts from what the 3DS
    // played -- the number belongs to the player.
    wiiu.log_in(&mut server, at);
    let (_, total) = wiiu.still_playing(&mut server, at);
    assert_eq!(total, 20, "the account's seconds, not this console's");

    at += Duration::from_secs(30);
    let (credited, total) = wiiu.still_playing(&mut server, at);
    assert_eq!(credited, 30);
    assert_eq!(total, 50);

    // And the two consoles are counted apart, per platform.
    assert_eq!(db.stats_for(&ctr.identity).unwrap().seconds_online, 20);
    server.sweep(at + Duration::from_secs(90));
    assert_eq!(db.stats_for(&wiiu.identity).unwrap().seconds_online, 30);
    let by_platform = db.playtime_by_platform().unwrap();
    assert_eq!(by_platform, vec![(Platform::Ctr, 20), (Platform::Cafe, 30)]);
}

/// Playing is not the same as being reachable. A console sitting in the online
/// menu sends keepalives and is credited nothing.
#[test]
fn a_keepalive_is_not_playtime() {
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);

    let mut at = now;
    for _ in 0..30 {
        at += Duration::from_secs(10);
        let ka = ClientMsg::Keepalive { token: console.token }.encode().unwrap();
        server.handle(console.addr, &ka, at);
    }
    server.sweep(at);
    assert_eq!(db.stats_for(&console.identity).unwrap().seconds_online, 0);
}

/// Seconds a peer is still holding must not be lost when it goes. The flush
/// threshold is a minute, so anything short of one lives only in memory until
/// the sweep that drops the console writes it.
#[test]
fn seconds_still_in_memory_survive_the_console_timing_out() {
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);

    let mut at = now;
    console.still_playing(&mut server, at);
    at += Duration::from_secs(15);
    console.still_playing(&mut server, at);
    // Below the flush threshold, so nothing has been written yet.
    assert_eq!(db.stats_for(&console.identity).unwrap().seconds_online, 0);

    server.sweep(at + Duration::from_secs(120));
    assert_eq!(server.peer_count(), 0, "the console timed out");
    assert_eq!(
        db.stats_for(&console.identity).unwrap().seconds_online,
        15,
        "its last fifteen seconds were written on the way out"
    );
}

/// A console logging in again replaces its old peer. The seconds that peer was
/// holding belong to the player and must survive the replacement.
#[test]
fn logging_in_again_does_not_drop_the_seconds_the_old_login_held() {
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);

    let mut at = now;
    console.still_playing(&mut server, at);
    at += Duration::from_secs(25);
    console.still_playing(&mut server, at);

    console.log_in(&mut server, at);
    assert_eq!(db.stats_for(&console.identity).unwrap().seconds_online, 25);
    // And the fresh login is told the total that includes them.
    let (_, total) = console.still_playing(&mut server, at);
    assert_eq!(total, 25);
}

// ------------------------------------------------------- the Wii U namespace

/// AlphaSwitch, meeting 3DAlpha and AlphaU. A Switch and a Wii U whose hashed
/// ids hold the same bytes are two players, and a Switch can host for a 3DS.
#[test]
fn a_switch_user_is_its_own_player_and_can_be_found_by_a_3ds() {
    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut ctr = Console::new(0x0042_4242, "198.51.100.10:50000", "Grisu", 1);
    let mut nx = Console::switch(0x77, "203.0.113.20:60000", "Grisu", 2);
    let mut wiiu = Console::wii_u_local(0x77, "192.0.2.30:52000", "Grisu", 3);
    assert_ne!(nx.identity, wiiu.identity, "same bytes, different namespace");
    assert!(wiiu.log_in(&mut server, now).0, "the Wii U claims wiiu:");

    assert!(ctr.log_in(&mut server, now).0, "the 3DS claims 3ds:");
    assert!(nx.log_in(&mut server, now).0, "the Switch claims switch:");
    assert_eq!(server.peer_count(), 3);

    let open = ClientMsg::HostSession {
        token: nx.token,
        world_name: "Switch World".into(),
        game: "switch".into(),
        max_players: 4,
        locked: false,
        local_addr: None,
    }
    .encode()
    .unwrap();
    let out = server.handle(nx.addr, &open, now);
    assert!(matches!(out[0].msg, ServerMsg::SessionOpened { .. }), "{:?}", out[0].msg);

    let list = ClientMsg::ListSessions { token: ctr.token, game: None }.encode().unwrap();
    let out = server.handle(ctr.addr, &list, now);
    let ServerMsg::SessionList { sessions } = &out[0].msg else {
        panic!("expected a session list");
    };
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].game, "switch", "a player sees what they are joining");
}

/// AlphaU, meeting 3DAlpha. Two consoles carrying the **same principal ID** on
/// different platforms are two players, and the punch introduces them normally
/// -- this server does not know or care what either of them is running.
#[test]
fn a_wii_u_and_a_3ds_with_one_principal_id_are_two_players() {
    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let principal = 0x0042_4242;
    let mut ctr = Console::new(principal, "198.51.100.10:50000", "Grisu", 1);
    let mut wiiu = Console::wii_u(principal, "203.0.113.20:60000", "Grisu", 2);
    assert_eq!(ctr.identity.principal_id(), wiiu.identity.principal_id());
    assert_ne!(ctr.identity, wiiu.identity);

    // Each claims its own row, under its own key. Neither is refused, which is
    // what the namespace is for.
    assert!(ctr.log_in(&mut server, now).0, "the 3DS claims 3ds:");
    assert!(wiiu.log_in(&mut server, now).0, "the Wii U claims wiiu:");
    assert_eq!(server.peer_count(), 2);

    // The Wii U hosts, tagged as its own port, and the 3DS finds it.
    let open = ClientMsg::HostSession {
        token: wiiu.token,
        world_name: "Cafe World".into(),
        game: "wiiu".into(),
        max_players: 4,
        locked: false,
        local_addr: None,
    }
    .encode()
    .unwrap();
    let out = server.handle(wiiu.addr, &open, now);
    let ServerMsg::SessionOpened { join_code, .. } = &out[0].msg else {
        panic!("expected SessionOpened, got {:?}", out[0].msg);
    };
    let join_code = join_code.clone();

    let list = ClientMsg::ListSessions { token: ctr.token, game: None }.encode().unwrap();
    let out = server.handle(ctr.addr, &list, now);
    let ServerMsg::SessionList { sessions } = &out[0].msg else {
        panic!("expected a session list");
    };
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].game, "wiiu", "a player sees what they are joining");

    // Filtering by port is what a console that does not want cross-play sends.
    let only_ctr = ClientMsg::ListSessions { token: ctr.token, game: Some("3ds".into()) }
        .encode()
        .unwrap();
    let out = server.handle(ctr.addr, &only_ctr, now);
    let ServerMsg::SessionList { sessions } = &out[0].msg else {
        panic!("expected a session list");
    };
    assert!(sessions.is_empty(), "a 3DS-only browse does not show a Wii U world");

    // And the introduction works across the two.
    let join = ClientMsg::JoinRequest {
        token: ctr.token,
        join_code: Some(join_code),
        session_id: 0,
        local_addr: None,
    }
    .encode()
    .unwrap();
    let out = server.handle(ctr.addr, &join, now);
    assert_eq!(out.len(), 2, "both ends are told to fire");
    assert!(out.iter().all(|o| matches!(o.msg, ServerMsg::PunchNow { .. })));
}

/// A clean stop is not allowed to cost what a crash would. Anything a console
/// is part-way through is written before the process goes.
#[test]
fn shutting_down_writes_the_seconds_still_in_memory() {
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);
    console.still_playing(&mut server, now);
    console.still_playing(&mut server, now + Duration::from_secs(40));
    assert_eq!(db.stats_for(&console.identity).unwrap().seconds_online, 0);

    server.flush_all_playtime();
    assert_eq!(db.stats_for(&console.identity).unwrap().seconds_online, 30);
    // Idempotent: a second call writes nothing twice.
    server.flush_all_playtime();
    assert_eq!(db.stats_for(&console.identity).unwrap().seconds_online, 30);
}

/// Pings do not arrive on whole seconds. Truncating each one and measuring the
/// next from *now* would throw the remainder away every time -- at this cadence
/// several percent of a player's hours. The mark moves by what was credited, so
/// the fraction is carried rather than lost.
#[test]
fn the_fraction_of_a_second_between_pings_is_not_thrown_away() {
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    let mut console = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);

    // Two hundred pings 7.5 s apart: 1500 s of play, none of it on a whole
    // second boundary. Truncating each would have credited 1400.
    let mut at = now;
    console.still_playing(&mut server, at);
    for _ in 0..200 {
        at += Duration::from_millis(7500);
        console.still_playing(&mut server, at);
    }
    server.sweep(at + Duration::from_secs(90));

    assert_eq!(db.stats_for(&console.identity).unwrap().seconds_online, 1500);
}

/// **Two people sharing a Wii U are two players**, which is the case that rules
/// out one identity per console: each links the same physical Wii U to their
/// own account, and their hours stay apart. A per-console identity would have
/// let only the first of them link it, permanently.
///
/// The third user here has no NNID -- `nn::act::IsNetworkAccountEx` reports
/// that, and NNIDs cannot be created any more -- so it comes in under the
/// device-scoped shape and is a player like the others.
#[test]
fn several_users_on_one_wii_u_are_several_players() {
    use alphacomputer::identity::account::Handle;
    use std::time::Duration;

    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);

    // One console, one address, three user slots.
    let addr = "198.51.100.10:50000";
    let mut brother = Console::wii_u(0x1111_1111, addr, "Grisu", 1);
    let mut sister = Console::wii_u(0x2222_2222, addr, "Mia", 2);
    let mut guest = Console::wii_u_local(0x33, addr, "Guest", 3);
    assert!(brother.log_in(&mut server, now).0);
    assert!(sister.log_in(&mut server, now).0);
    assert!(guest.log_in(&mut server, now).0, "no NNID is still a player");
    assert_eq!(guest.identity.principal_id(), None);

    // Each links the same Wii U to their own account. Per console, the second
    // of these would have been refused with "already linked".
    for (console, handle) in [(&brother, "Grisu"), (&sister, "Mia"), (&guest, "Guest")] {
        let account = db
            .register_account(
                &Handle::new(handle).unwrap(),
                handle,
                &alphacomputer::identity::password::hash("a good long password").unwrap(),
                None,
            )
            .unwrap();
        db.link_identity(&console.identity, account.id).unwrap();
        assert_eq!(db.identities_for(account.id).unwrap().len(), 1);
    }

    // The three log in again to pick their accounts up, then play different
    // amounts. The hours must not pool.
    let mut at = now;
    for console in [&mut brother, &mut sister, &mut guest] {
        console.log_in(&mut server, at);
        console.still_playing(&mut server, at);
    }
    at += Duration::from_secs(20);
    brother.still_playing(&mut server, at);
    sister.still_playing(&mut server, at);
    at += Duration::from_secs(10);
    brother.still_playing(&mut server, at);
    server.sweep(at + Duration::from_secs(90));

    assert_eq!(db.stats_for(&brother.identity).unwrap().seconds_online, 30);
    assert_eq!(db.stats_for(&sister.identity).unwrap().seconds_online, 20);
    assert_eq!(db.stats_for(&guest.identity).unwrap().seconds_online, 0);
    // And the platform total is the console's three users added up, once.
    assert_eq!(
        db.playtime_by_platform().unwrap(),
        vec![(Platform::Cafe, 50)]
    );
}

/// A reinstalled system has no key file, so the console offers a new key for
/// an identity bound to the old one. With no account holding it, that is
/// accepted -- and every session the old key had is gone.
#[test]
fn a_console_that_lost_its_key_takes_its_identity_back() {
    let now = Instant::now();
    let mut server = server();

    let mut before = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    before.log_in(&mut server, now);
    let old_token = before.token;
    let hours = ClientMsg::StillPlaying { token: old_token }.encode().unwrap();
    assert!(matches!(server.handle(before.addr, &hours, now)[0].msg, ServerMsg::PlaytimeAck { .. }));

    let mut after = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 2);
    let (first_claim, _) = after.log_in(&mut server, now);
    assert!(first_claim, "the console is told to show its new fingerprint");

    let stale = ClientMsg::StillPlaying { token: old_token }.encode().unwrap();
    assert!(
        matches!(server.handle(before.addr, &stale, now)[0].msg, ServerMsg::AuthFail { .. }),
        "the old login must not outlive its key"
    );
}

/// Anyone with a new key can take an identity, linked or not -- a stricter
/// rule lets a troll squat consoles their owners cannot recover. What a taker
/// does not get is the account behind it.
#[test]
fn taking_a_linked_identity_leaves_the_account_behind() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();
    let mut real = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    real.log_in(&mut server, now);
    let account = link_to_new_account(&db, &real);

    let mut taker = Console::new(0x1111_1111, "198.51.100.77:40000", "Grisu", 2);
    let (first_claim, name) = taker.log_in(&mut server, now);
    assert!(first_claim);
    assert_ne!(name, "Grisu the Builder", "the account's name goes with the account");
    assert!(db.identities_for(account).unwrap().is_empty());
    assert!(db.account(account).unwrap().is_some(), "the account itself is untouched");

    // And it goes back the same way.
    let (_, _) = real.log_in(&mut server, now);
}

// ------------------------------------------------------------------- ports

/// AlphaSwitch on a Switch and AlphaSwitch² on a Switch 2: **one namespace,
/// two ports.** Each build runs on its own console only, so they are two
/// identities as any two Switches are; what the port adds is which build each
/// one is, and the front page counts their hours on separate rows.
#[test]
fn a_switch_and_a_switch_2_are_one_namespace_counted_under_two_ports() {
    use std::time::Duration;

    let now = Instant::now();
    let (mut server, db) = server_and_db();

    let mut s1 = Console::switch(0x77, "203.0.113.20:60000", "Grisu", 2).on_port("alphaswitch");
    let mut s2 = Console::switch(0x78, "203.0.113.21:60000", "Grisu", 3).on_port("alphaswitch2");
    assert_eq!(s1.identity.platform(), s2.identity.platform(), "both are switch:");
    assert!(s1.log_in(&mut server, now).0);
    assert!(s2.log_in(&mut server, now).0);

    let mut at = now;
    s1.still_playing(&mut server, at);
    s2.still_playing(&mut server, at);
    at += Duration::from_secs(20);
    s1.still_playing(&mut server, at);
    at += Duration::from_secs(5);
    s2.still_playing(&mut server, at);
    server.flush_all_playtime();

    let last = |c: &Console| db.identity(&c.identity).unwrap().unwrap().last_port;
    assert_eq!(last(&s1), Some(Port::AlphaSwitch));
    assert_eq!(last(&s2), Some(Port::AlphaSwitch2));
    assert_eq!(
        db.playtime_by_port().unwrap(),
        vec![(Platform::Nx, Port::AlphaSwitch, 20), (Platform::Nx, Port::AlphaSwitch2, 25)]
    );
    assert_eq!(
        db.playtime_by_platform().unwrap(),
        vec![(Platform::Nx, 45)],
        "and one namespace on the per-platform total"
    );
}

/// The two catch-alls. A console this server has no namespace for logs in as
/// `other:`, and a build it has not been told about -- or one claimed from a
/// console it does not run on -- is filed as `other` rather than refused.
#[test]
fn an_unknown_console_and_an_unknown_port_both_log_in_as_other() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();

    let unknown_console = PlatformId::new(Platform::Other, &wii_u_user_id(&[0x5a; 16])).unwrap();
    let mut stranger = Console::with_identity(unknown_console, "192.0.2.40:51000", "Vita", 4)
        .on_port("alphavita");
    assert!(stranger.log_in(&mut server, now).0, "an unlisted console is let in");

    let mut new_build =
        Console::switch(0x78, "203.0.113.21:60000", "Grisu", 5).on_port("alphaswitch3");
    assert!(new_build.log_in(&mut server, now).0, "an unlisted port is let in");

    let mut confused = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1)
        .on_port("alphaswitch2");
    assert!(confused.log_in(&mut server, now).0, "a wrong port is a label, not a refusal");

    let last = |c: &Console| db.identity(&c.identity).unwrap().unwrap().last_port;
    assert_eq!(last(&stranger), Some(Port::Other));
    assert_eq!(last(&new_build), Some(Port::Other));
    assert_eq!(last(&confused), Some(Port::Other), "a 3DS is not running AlphaSwitch²");
    assert_eq!(
        db.playtime_by_port().unwrap(),
        vec![
            (Platform::Ctr, Port::Other, 0),
            (Platform::Nx, Port::Other, 0),
            (Platform::Other, Port::Other, 0),
        ]
    );
}

/// 3DAlpha and AlphaU are still at protocol 5 and send no port. They log in
/// exactly as before and are filed under their console's one port.
#[test]
fn a_protocol_5_console_logs_in_under_its_consoles_default_port() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();

    let mut ctr = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1).at_protocol_5();
    let mut nx = Console::switch(0x77, "203.0.113.20:60000", "Grisu", 2).at_protocol_5();
    assert!(ctr.log_in(&mut server, now).0);
    assert!(nx.log_in(&mut server, now).0);
    assert_eq!(db.identity(&ctr.identity).unwrap().unwrap().last_port, Some(Port::ThreeDAlpha));
    assert_eq!(db.identity(&nx.identity).unwrap().unwrap().last_port, Some(Port::AlphaSwitch));
}

/// Split screen: the browser counts everybody in a world, on the host's console
/// and on one that joined, and forgets them when they stop.
#[test]
fn the_session_list_counts_the_players_beside_each_consoles_first() {
    let now = Instant::now();
    let mut server = server();
    let mut host = Console::switch(1, "198.51.100.10:50000", "Grisu", 1);
    let mut guest = Console::switch(2, "198.51.100.20:50000", "Steve", 2);
    let mut viewer = Console::new(0x3333_3333, "198.51.100.30:50000", "Alex", 3);
    for console in [&mut host, &mut guest, &mut viewer] {
        console.log_in(&mut server, now);
    }
    introduce(&mut server, &host, &guest, now);
    assert_eq!(viewer.browse(&mut server, now), Some((2, 4)));

    host.still_playing_with(&mut server, &["Guest 1", "Guest 2"], now);
    guest.still_playing_with(&mut server, &["Guest 1"], now);
    assert_eq!(viewer.browse(&mut server, now), Some((5, 4)));

    // Somebody in a world of their own is in nobody else's.
    viewer.still_playing_with(&mut server, &["Guest 1"], now);
    assert_eq!(guest.browse(&mut server, now), Some((5, 4)));

    // The plain ping says that they have gone.
    host.still_playing(&mut server, now);
    assert_eq!(viewer.browse(&mut server, now), Some((3, 4)));
}

/// A place in a session is a link between two consoles. Guests need none, so a
/// couch full of them must not shut the world to everybody else.
#[test]
fn guests_do_not_fill_a_session() {
    let now = Instant::now();
    let mut server = server();
    let mut host = Console::switch(1, "198.51.100.10:50000", "Grisu", 1);
    let mut first = Console::switch(2, "198.51.100.20:50000", "Steve", 2);
    let mut second = Console::switch(3, "198.51.100.30:50000", "Alex", 3);
    for console in [&mut host, &mut first, &mut second] {
        console.log_in(&mut server, now);
    }
    introduce(&mut server, &host, &first, now);
    host.still_playing_with(&mut server, &["Guest 1", "Guest 2", "Guest 3"], now);
    let join = ClientMsg::JoinRequest {
        token: second.token,
        join_code: None,
        session_id: 1,
        local_addr: None,
    };
    let out = server.handle(second.addr, &join.encode().unwrap(), now);
    assert!(matches!(out[0].msg, ServerMsg::PunchNow { .. }), "{:?}", out[0].msg);
}

/// Four players at one console are one login, and buy that login no more
/// seconds than it would have had alone.
#[test]
fn guests_are_credited_no_playtime() {
    use std::time::Duration;

    let now = Instant::now();
    let mut server = server();
    let mut console = Console::switch(1, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);
    assert_eq!(console.still_playing_with(&mut server, &["Guest 1", "Guest 2"], now), (0, 0));
    let later = now + Duration::from_secs(8);
    assert_eq!(console.still_playing_with(&mut server, &["Guest 1", "Guest 2"], later), (8, 8));
    // Going between the two messages is one stretch of play.
    assert_eq!(console.still_playing(&mut server, later + Duration::from_secs(5)), (5, 13));
}

/// Who is beside a player is true for as long as the console keeps saying so.
#[test]
fn a_console_that_stops_playing_has_nobody_beside_it() {
    use std::time::Duration;

    let now = Instant::now();
    let mut server = server();
    let mut console = Console::switch(1, "198.51.100.10:50000", "Grisu", 1);
    console.log_in(&mut server, now);
    assert_eq!(server.playing_with(&console.identity), None);
    console.still_playing_with(&mut server, &["Guest 1"], now);
    assert_eq!(server.playing_with(&console.identity).map(<[_]>::len), Some(1));

    // Back in the menu: still reachable, no longer in a world.
    let later = now + Duration::from_secs(40);
    let alive = ClientMsg::Keepalive { token: console.token }.encode().unwrap();
    server.handle(console.addr, &alive, later);
    server.sweep(later);
    assert_eq!(server.peer_count(), 1);
    assert_eq!(server.playing_with(&console.identity), None);

    // And a fresh login starts with nobody.
    console.still_playing_with(&mut server, &["Guest 1"], later);
    console.log_in(&mut server, later);
    assert_eq!(server.playing_with(&console.identity), None);
}

/// Registers an account and puts `console` on it.
fn on_account(db: &Db, console: &Console, handle: &str, name: &str) {
    use alphacomputer::identity::account::Handle;
    let account = db.register_account(&Handle::new(handle).unwrap(), name, "", None).unwrap();
    db.link_identity(&console.identity, account.id).unwrap();
}

/// Two linked consoles that are logged in and friends with each other.
fn two_friends(s: &mut Rendezvous, db: &Db, now: Instant) -> (Console, Console) {
    let mut anna = Console::new(0x1111_1111, "198.51.100.10:50000", "A", 1);
    let mut bert = Console::switch(2, "203.0.113.20:60000", "B", 2);
    anna.log_in(s, now);
    bert.log_in(s, now);
    on_account(db, &anna, "anna", "Anna");
    on_account(db, &bert, "bert", "Bert the Miner");
    assert_eq!(anna.add_friend(s, "Bert the Miner", now), Standing::YouAsked);
    assert_eq!(bert.add_friend(s, "ANNA", now), Standing::Friends);
    (anna, bert)
}

/// A world nobody else is in: no session is opened for it, and it is worth
/// hours and seen by friends all the same.
#[test]
fn a_singleplayer_world_counts_its_hours_and_shows_its_player_to_friends() {
    let now = Instant::now();
    let s = std::time::Duration::from_secs;
    let (mut server, db) = server_and_db();
    let (anna, bert) = two_friends(&mut server, &db, now);
    let seen = |server: &mut Rendezvous, at| {
        let mut rows = bert.friends(server, at).1;
        assert_eq!(rows.len(), 1);
        let f = rows.remove(0);
        (f.activity, f.port, f.version)
    };
    let on = |activity| (activity, "3dalpha".to_string(), "a1.1.2".to_string());
    assert_eq!(seen(&mut server, now), on(Activity::Online));

    assert_eq!(anna.in_world(&mut server, WorldKind::Singleplayer, now), (0, 0));
    assert_eq!(anna.in_world(&mut server, WorldKind::Singleplayer, now + s(10)), (10, 10));
    assert_eq!(server.directory.len(), 0, "nothing was opened for it");
    assert_eq!(seen(&mut server, now + s(10)), on(Activity::Singleplayer));

    // Whatever it says it is in is worth the same seconds.
    assert_eq!(anna.in_world(&mut server, WorldKind::Multiplayer, now + s(20)), (10, 20));
    assert_eq!(seen(&mut server, now + s(20)), on(Activity::Multiplayer));

    // It stops, and is then only online; and then it is gone.
    let menu = ClientMsg::Keepalive { token: anna.token };
    anna.say(&mut server, menu, now + s(55));
    server.sweep(now + s(55));
    assert_eq!(seen(&mut server, now + s(55)), on(Activity::Online));
    bert.in_world(&mut server, WorldKind::Singleplayer, now + s(100));
    server.sweep(now + s(120));
    let gone = (Activity::Offline, String::new(), String::new());
    assert_eq!(seen(&mut server, now + s(120)), gone);
    assert_eq!(db.playtime_for(&anna.identity).unwrap(), 20);
}

/// A console from before protocol 10 does not say what kind of world it is in.
#[test]
fn an_older_consoles_world_is_told_by_whether_it_was_introduced() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();
    let (anna, bert) = two_friends(&mut server, &db, now);
    anna.still_playing(&mut server, now);
    assert_eq!(bert.friends(&mut server, now).1[0].activity, Activity::Singleplayer);
    host(&anna, &mut server, now);
    assert_eq!(bert.friends(&mut server, now).1[0].activity, Activity::Multiplayer);
}

fn host(console: &Console, server: &mut Rendezvous, now: Instant) -> (u64, String) {
    let msg = ClientMsg::HostSession {
        token: console.token,
        world_name: "New World".into(),
        game: "3ds".into(),
        max_players: 4,
        locked: false,
        local_addr: None,
    };
    match console.say(server, msg, now) {
        ServerMsg::SessionOpened { session_id, join_code } => (session_id, join_code),
        other => panic!("expected SessionOpened, got {other:?}"),
    }
}

/// Asking again is what a console does all evening, so it must cost it nothing
/// until there is something to tell.
#[test]
fn a_friend_list_is_sent_again_only_when_something_in_it_changed() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();
    let (anna, bert) = two_friends(&mut server, &db, now);
    let (state, _) = bert.friends(&mut server, now);
    let ask = || ClientMsg::AskFriends { token: bert.token, known: state, from: 0 };
    assert_eq!(bert.say(&mut server, ask(), now), ServerMsg::FriendsSame { state });

    anna.in_world(&mut server, WorldKind::Singleplayer, now);
    let ServerMsg::Friends { state: newer, friends, .. } = bert.say(&mut server, ask(), now) else {
        panic!("a friend started playing");
    };
    assert_ne!(newer, state);
    assert_eq!(friends[0].activity, Activity::Singleplayer);
}

/// **A friend code is enough to take somebody's identity**, so being somebody's
/// friend must not show it. Nor is anything shown before they said yes.
#[test]
fn a_friend_list_gives_away_no_identity_and_a_request_no_presence() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();
    let (anna, bert) = two_friends(&mut server, &db, now);
    let ask = ClientMsg::AskFriends { token: bert.token, known: 0, from: 0 }.encode().unwrap();
    let bytes = server.handle(bert.addr, &ask, now)[0].msg.encode().unwrap();
    let code = anna.identity.id().as_bytes();
    assert!(!bytes.windows(code.len()).any(|w| w == code));

    let mut carl = Console::new(0x3333_3333, "192.0.2.9:4000", "C", 3);
    carl.log_in(&mut server, now);
    on_account(&db, &carl, "carl", "Carl");
    assert_eq!(carl.add_friend(&mut server, "anna", now), Standing::YouAsked);
    for (who, standing) in [(&carl, Standing::YouAsked), (&anna, Standing::TheyAsked)] {
        let rows = who.friends(&mut server, now).1;
        let row = rows.iter().find(|f| f.standing == standing).expect("the request is a row");
        assert_eq!((row.activity, row.port.as_str()), (Activity::Offline, ""));
    }

    // Declined, and off both lists.
    let no = ClientMsg::RemoveFriend { token: anna.token, handle: "carl".into() };
    let ServerMsg::FriendStanding { standing, .. } = anna.say(&mut server, no, now) else {
        panic!("a request can be declined");
    };
    assert_eq!(standing, Standing::None);
    assert!(carl.friends(&mut server, now).1.is_empty());
}

#[test]
fn friends_need_an_account_and_a_name_that_means_one_player() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();
    let (anna, _) = two_friends(&mut server, &db, now);
    let mut bare = Console::new(0x3333_3333, "192.0.2.9:4000", "C", 3);
    bare.log_in(&mut server, now);
    let refused = |server: &mut Rendezvous, who: &Console, name: &str| {
        let msg = ClientMsg::AddFriend { token: who.token, name: name.into() };
        match who.say(server, msg, now) {
            ServerMsg::Error { reason } => reason,
            other => panic!("expected Error, got {other:?}"),
        }
    };
    assert!(refused(&mut server, &bare, "anna").contains("link this console"));
    assert!(refused(&mut server, &anna, "nobody").contains("no player"));
    on_account(&db, &bare, "bert2", "Bert the Miner");
    assert!(refused(&mut server, &anna, "Bert the Miner").contains("username"));
}

/// Two versions of the game that could not play together in the real one are not
/// introduced, by either way in,
/// and the one with the right code is told why.
#[test]
fn consoles_on_different_versions_are_not_introduced() {
    let now = Instant::now();
    let mut server = server();
    let mut old = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    let mut new = Console::new(0x2222_2222, "203.0.113.20:60000", "Steve", 2).playing("a1.2.0");
    let mut fixed = Console::new(0x3333_3333, "203.0.113.30:60000", "Anna", 3).playing("a1.1.0");
    // Protocol 5 named no version, and joins what it always could.
    let mut silent = Console::new(0x4444_4444, "203.0.113.40:60000", "Bert", 4).at_protocol_5();
    for console in [&mut old, &mut new, &mut fixed, &mut silent] {
        console.log_in(&mut server, now);
    }
    let (session_id, code) = host(&old, &mut server, now);

    assert_eq!(new.browse(&mut server, now), None);
    for join_code in [Some(code), None] {
        let join =
            ClientMsg::JoinRequest { token: new.token, join_code, session_id, local_addr: None };
        let ServerMsg::Error { reason } = new.say(&mut server, join, now) else {
            panic!("another version was let in");
        };
        assert!(reason.contains("Alpha 1.1.2") && reason.contains("Alpha 1.2.0"), "{reason}");
    }
    for console in [&fixed, &silent] {
        assert!(console.browse(&mut server, now).is_some());
        let join = ClientMsg::JoinRequest {
            token: console.token,
            join_code: None,
            session_id,
            local_addr: None,
        };
        let out = server.handle(console.addr, &join.encode().unwrap(), now);
        assert_eq!(out.len(), 2, "both ends are introduced: {out:?}");
    }
}

/// Without this a console that was switched off is online for a minute more.
#[test]
fn a_goodbye_ends_everything_a_login_holds_and_is_not_answered() {
    let now = Instant::now();
    let s = std::time::Duration::from_secs;
    let (mut server, db) = server_and_db();
    let (anna, bert) = two_friends(&mut server, &db, now);
    host(&anna, &mut server, now);
    anna.still_playing(&mut server, now);
    anna.still_playing(&mut server, now + s(10));

    let bye = ClientMsg::Goodbye { token: anna.token }.encode().unwrap();
    // Somebody else's address ends nothing, token or not.
    assert!(server.handle(bert.addr, &bye, now + s(10)).is_empty());
    assert_eq!(bert.friends(&mut server, now + s(10)).1[0].activity, Activity::Multiplayer);

    assert!(server.handle(anna.addr, &bye, now + s(10)).is_empty());
    assert_eq!(bert.friends(&mut server, now + s(10)).1[0].activity, Activity::Offline);
    assert_eq!(server.directory.len(), 0, "the world it hosted is closed");
    assert_eq!(db.playtime_for(&anna.identity).unwrap(), 10, "its seconds are written");
    assert!(server.handle(anna.addr, &bye, now + s(10)).is_empty(), "nor is a second one");
}

/// They may cross on the way: a console that leaves and comes back is there.
#[test]
fn a_late_goodbye_does_not_end_the_login_after_it() {
    let now = Instant::now();
    let (mut server, db) = server_and_db();
    let (mut anna, bert) = two_friends(&mut server, &db, now);
    let bye = ClientMsg::Goodbye { token: anna.token }.encode().unwrap();
    anna.log_in(&mut server, now);
    assert!(server.handle(anna.addr, &bye, now).is_empty());
    assert_eq!(bert.friends(&mut server, now).1[0].activity, Activity::Online);
}

#[test]
fn a_player_who_hides_is_offline_to_friends_and_plays_as_before() {
    let now = Instant::now();
    let s = std::time::Duration::from_secs;
    let (mut server, db) = server_and_db();
    let (mut anna, bert) = two_friends(&mut server, &db, now);
    let set = |server: &mut Rendezvous, anna: &Console, shown| {
        let msg = ClientMsg::SetStatus { token: anna.token, shown };
        assert_eq!(anna.say(server, msg, now), ServerMsg::StatusSet { shown });
    };
    let seen = |server: &mut Rendezvous| {
        let f = bert.friends(server, now).1.remove(0);
        (f.activity, f.port, f.version)
    };
    let offline = (Activity::Offline, String::new(), String::new());
    set(&mut server, &anna, false);
    assert_eq!(seen(&mut server), offline);
    host(&anna, &mut server, now);
    anna.still_playing(&mut server, now);
    assert_eq!(anna.still_playing(&mut server, now + s(10)), (10, 10));
    assert_eq!(seen(&mut server), offline);
    assert_eq!(server.own_presence(&anna.identity).activity, Activity::Multiplayer);

    set(&mut server, &anna, true);
    assert_eq!(seen(&mut server).0, Activity::Multiplayer);

    // It is the login's, and the next one has to ask again.
    set(&mut server, &anna, false);
    anna.log_in(&mut server, now);
    assert_ne!(seen(&mut server), offline);
}
