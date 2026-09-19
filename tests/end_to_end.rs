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
use alphacomputer::identity::platform_id::{friend_code_for, Platform, PlatformId};
use alphacomputer::relay::{Action, Side};
use alphacomputer::rendezvous::server::Rendezvous;
use alphacomputer::wire::msg::{ClientMsg, ServerMsg, TOKEN_LEN};
use alphacomputer::wire::PROTOCOL;

/// A console, as far as the server is concerned.
struct Console {
    identity: PlatformId,
    signing: SigningKey,
    addr: SocketAddr,
    token: [u8; TOKEN_LEN],
    name: String,
}

impl Console {
    fn new(principal: u32, addr: &str, name: &str, seed: u8) -> Self {
        let code = format!("{:012}", friend_code_for(principal));
        Self {
            identity: PlatformId::new(Platform::Ctr, &code).unwrap(),
            signing: SigningKey::from_bytes(&[seed; 32]),
            addr: addr.parse().unwrap(),
            token: [0; TOKEN_LEN],
            name: name.into(),
        }
    }

    /// The full Hello / Challenge / Auth / AuthOk exchange.
    fn log_in(&mut self, server: &mut Rendezvous, now: Instant) -> (bool, String) {
        let hello = ClientMsg::Hello {
            protocol: PROTOCOL,
            identity: self.identity.canonical(),
            public_key: *self.signing.verifying_key().as_bytes(),
        }
        .encode()
        .unwrap();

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

fn server() -> Rendezvous {
    let db = Arc::new(Db::in_memory().unwrap());
    Rendezvous::new(db, 64, 8, true, Some("203.0.113.1:7718".parse().unwrap()))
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
        let hello = ClientMsg::Hello {
            protocol: PROTOCOL,
            identity: console.identity.canonical(),
            public_key: *console.signing.verifying_key().as_bytes(),
        }
        .encode()
        .unwrap();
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

/// The security property the whole identity design rests on.
#[test]
fn a_forged_friend_code_does_not_get_you_someone_elses_identity() {
    let now = Instant::now();
    let mut server = server();

    let mut real = Console::new(0x1111_1111, "198.51.100.10:50000", "Grisu", 1);
    assert!(real.log_in(&mut server, now).0, "the real console claims it first");

    // An impostor knows the friend code -- it is printed on the other person's
    // console and is trivially derivable anyway -- and connects from elsewhere
    // with its own key.
    let impostor = Console::new(0x1111_1111, "203.0.113.99:40000", "Grisu", 9);
    let hello = ClientMsg::Hello {
        protocol: PROTOCOL,
        identity: impostor.identity.canonical(),
        public_key: *impostor.signing.verifying_key().as_bytes(),
    }
    .encode()
    .unwrap();
    let out = server.handle(impostor.addr, &hello, now);
    let ServerMsg::Challenge { nonce, .. } = &out[0].msg else {
        panic!("expected a challenge");
    };

    let challenge = Challenge {
        identity: impostor.identity.clone(),
        nonce: *nonce,
        issued_at: std::time::SystemTime::now(),
    };
    let signature = impostor.signing.sign(&challenge.signing_payload());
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

    // Correct magic but nonsense after it: one small error, never a crash.
    let mut nearly = b"ACMP".to_vec();
    nearly.extend_from_slice(&[0xAB, 0xCD]);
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
