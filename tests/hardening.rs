//! What somebody hostile can do with the open ports, and that they cannot.
//!
//! Each test here was a hole once. They go through the real handler and the
//! real router, because every one of them was modules that were each right on
//! their own and wrong together.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use tower::ServiceExt;

use alphacomputer::db::Db;
use alphacomputer::identity::account::{AccountId, Handle};
use alphacomputer::identity::auth::{Challenge, PublicKey};
use alphacomputer::identity::password;
use alphacomputer::identity::platform_id::{friend_code_for, Platform, PlatformId};
use alphacomputer::identity::port::Port;
use alphacomputer::identity::sealed;
use alphacomputer::relay::Action;
use alphacomputer::rendezvous::server::{
    Outgoing, Rendezvous, MAX_LOGINS_PER_ADDRESS, PEER_TIMEOUT,
};
use alphacomputer::web::linkcode;
use alphacomputer::web::routes::{router, WebState};
use alphacomputer::wire::msg::{ClientMsg, ServerMsg, TOKEN_LEN};
use alphacomputer::wire::{MAGIC, OLDEST_PROTOCOL, PROTOCOL};

const PASSWORD: &str = "a good long password";

fn at(addr: &str) -> SocketAddr {
    addr.parse().unwrap()
}

fn server() -> (Rendezvous, Arc<Db>) {
    let db = Arc::new(Db::in_memory().unwrap());
    (Rendezvous::new(Arc::clone(&db), 64, 8, true, Some(at("203.0.113.1:7718"))), db)
}

fn register(db: &Db, handle: &str) -> AccountId {
    let hash = password::hash(PASSWORD).unwrap();
    db.register_account(&Handle::new(handle).unwrap(), handle, &hash).unwrap().id
}

struct Console {
    id: PlatformId,
    key: SigningKey,
    addr: SocketAddr,
    token: [u8; TOKEN_LEN],
}

impl Console {
    fn new(n: u8, addr: &str) -> Self {
        let code = format!("{:012}", friend_code_for(0x1000_0000 + u32::from(n)));
        Self::named(PlatformId::new(Platform::Ctr, &code).unwrap(), n, addr)
    }

    fn named(id: PlatformId, seed: u8, addr: &str) -> Self {
        Self { id, key: SigningKey::from_bytes(&[seed; 32]), addr: at(addr), token: [0; TOKEN_LEN] }
    }

    /// A console that is logged in.
    fn online(n: u8, addr: &str, s: &mut Rendezvous, now: Instant) -> Self {
        let mut c = Self::new(n, addr);
        assert!(c.log_in(s, now), "console {n} logs in");
        c
    }

    fn hello(&self) -> Vec<u8> {
        ClientMsg::Hello {
            protocol: PROTOCOL,
            identity: self.id.canonical(),
            public_key: *self.key.verifying_key().as_bytes(),
            port: Some("3dalpha".into()),
            version: Some("a1.1.2".into()),
        }
        .encode()
        .unwrap()
    }

    fn log_in(&mut self, s: &mut Rendezvous, now: Instant) -> bool {
        let out = s.handle(self.addr, &self.hello(), now);
        let Some(ServerMsg::Challenge { nonce, .. }) = out.first().map(|o| o.msg.clone()) else {
            return false;
        };
        let payload = Challenge {
            identity: self.id.clone(),
            nonce,
            issued_at: std::time::SystemTime::now(),
        }
        .signing_payload();
        let auth = ClientMsg::Auth {
            signature: self.key.sign(&payload).to_bytes(),
            platform_name: Some("A name of twenty-four by".into()),
        };
        match s.handle(self.addr, &auth.encode().unwrap(), now).first().map(|o| &o.msg) {
            Some(ServerMsg::AuthOk { token, .. }) => {
                self.token = *token;
                true
            }
            _ => false,
        }
    }

    fn say(&self, s: &mut Rendezvous, msg: ClientMsg, now: Instant) -> Vec<Outgoing> {
        s.handle(self.addr, &msg.encode().unwrap(), now)
    }

    fn keepalive(&self, s: &mut Rendezvous, now: Instant) -> ServerMsg {
        self.say(s, ClientMsg::Keepalive { token: self.token }, now)[0].msg.clone()
    }

    fn host(&self, s: &mut Rendezvous, max_players: u8, now: Instant) -> u64 {
        let msg = ClientMsg::HostSession {
            token: self.token,
            world_name: "A world with a name of 32 bytes.".into(),
            game: "alphaswitch2".into(),
            max_players,
            locked: false,
            local_addr: None,
        };
        match self.say(s, msg, now)[0].msg {
            ServerMsg::SessionOpened { session_id, .. } => session_id,
            ref other => panic!("expected SessionOpened, got {other:?}"),
        }
    }

    fn join(&self, s: &mut Rendezvous, session_id: u64, now: Instant) -> Vec<Outgoing> {
        let msg = ClientMsg::JoinRequest {
            token: self.token,
            join_code: None,
            session_id,
            local_addr: None,
        };
        self.say(s, msg, now)
    }

    fn joins(&self, s: &mut Rendezvous, session_id: u64, now: Instant) -> bool {
        self.join(s, session_id, now).iter().any(|o| matches!(o.msg, ServerMsg::PunchNow { .. }))
    }

    fn report(&self, s: &mut Rendezvous, session_id: u64, connected: bool, now: Instant) -> Vec<Outgoing> {
        self.say(s, ClientMsg::PunchResult { token: self.token, session_id, connected }, now)
    }

    fn close(&self, s: &mut Rendezvous, now: Instant) {
        self.say(s, ClientMsg::CloseSession { token: self.token }, now);
    }

    fn list(&self) -> Vec<u8> {
        ClientMsg::ListSessions { token: self.token, game: None }.encode().unwrap()
    }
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

fn relay_token(out: &[Outgoing], to: SocketAddr) -> Option<[u8; TOKEN_LEN]> {
    out.iter().find(|o| o.to == to).and_then(|o| match o.msg {
        ServerMsg::RelayAllocated { token, .. } => Some(token),
        _ => None,
    })
}

fn through_relay(token: &[u8; TOKEN_LEN]) -> Vec<u8> {
    let mut packet = token.to_vec();
    packet.extend_from_slice(b"payload");
    packet
}

// ------------------------------------------------------------- pc identities

/// A `pc:` identity is an account's handle and its credential is the password.
/// Staking a key for one was a login to somebody's account without it.
#[test]
fn a_key_cannot_claim_a_desktop_identity() {
    let now = Instant::now();
    let (mut s, db) = server();
    register(&db, "victim");
    let id = PlatformId::new(Platform::Pc, "victim").unwrap();
    let mut thief = Console::named(id.clone(), 9, "198.51.100.66:5000");
    assert!(!thief.log_in(&mut s, now), "a key was taken for a desktop identity");
    assert!(db.identity(&id).unwrap().is_none(), "and nothing was written for it");
}

/// Rows from before that was refused still carry whoever's key.
#[test]
fn a_password_login_removes_a_key_somebody_left_on_the_row() {
    let (_, db) = server();
    let account = register(&db, "victim");
    let id = PlatformId::new(Platform::Pc, "victim").unwrap();
    let key = SigningKey::from_bytes(&[9; 32]);
    let key = PublicKey::from_bytes(key.verifying_key().as_bytes()).unwrap();
    db.record_login(&id, &key, None, true, Port::Alphax64).unwrap();
    assert!(db.bound_key(&id).unwrap().is_some());
    db.record_password_login(&id, account, Port::Alphax64).unwrap();
    assert_eq!(db.bound_key(&id).unwrap(), None);
}

/// There are no strength rules, so what stands between a weak password and
/// somebody guessing is how often they may.
#[test]
fn passwords_cannot_be_guessed_at_speed() {
    let now = Instant::now();
    let (mut s, db) = server();
    register(&db, "victim");
    let owner = at("198.51.100.1:5000");
    let guesser = at("198.51.100.66:5000");
    let told = |m: ServerMsg| match m {
        ServerMsg::AuthFail { reason } => reason,
        other => panic!("{other:?}"),
    };
    assert!(matches!(
        password_login(&mut s, owner, "victim", PASSWORD, now),
        ServerMsg::AuthOk { .. }
    ));
    for n in 0..10 {
        // However it is spelled, and whatever port it comes from.
        let from = SocketAddr::new(guesser.ip(), 5000 + n);
        let reason = told(password_login(&mut s, from, " VICTIM", "wrong", now));
        assert!(reason.contains("do not match"), "{reason}");
    }
    // Not even the right one, or its answer would be worth going on for.
    let reason = told(password_login(&mut s, guesser, "victim", PASSWORD, now));
    assert!(reason.contains("too many"), "{reason}");
    let later = now + Duration::from_secs(30);
    assert!(told(password_login(&mut s, guesser, "victim", "wrong", later)).contains("do not match"));
    assert!(told(password_login(&mut s, guesser, "victim", "wrong", later)).contains("too many"));
}

// ------------------------------------------------ replies to spoofed sources

/// The magic is public, so anybody can put it on a datagram with somebody
/// else's address on it. What comes back must not be worth sending for.
#[test]
fn nobody_who_has_not_logged_in_is_sent_more_than_they_sent() {
    let now = Instant::now();
    let (mut s, _) = server();
    let mut asked: Vec<Vec<u8>> = Vec::new();
    for id in 0..=0xFFu8 {
        for len in [0, 1, 2, 4, 16, 17, 40, 64, 65, 80] {
            let mut d = MAGIC.to_vec();
            d.push(id);
            d.resize(d.len() + len, 0);
            asked.push(d);
        }
    }
    asked.push(Console::new(1, "198.51.100.1:1").hello());
    asked.push(sealed::ask(&[7; 32]).encode().unwrap());
    let unasked = ServerMsg::LoginKey {
        lasting: sealed::public_of(&[1; 32]),
        passing: sealed::public_of(&[2; 32]),
        cookie: [3; 16],
    };
    let login = sealed::answer(&[7; 32], &unasked, "victim", PASSWORD, "alphax64", "a1.1.2").unwrap();
    asked.push(login.encode().unwrap());
    for identity in ["", "pc:abc", "3ds:1", "other:u-zz", "wiiu:0123456789"] {
        let hello = ClientMsg::Hello {
            protocol: PROTOCOL,
            identity: identity.into(),
            public_key: [2; 32],
            port: None,
            version: Some("a1.1.2".into()),
        };
        asked.push(hello.encode().unwrap());
    }
    // The shortest `Hello` there is that is not refused.
    let key = *Console::new(1, "198.51.100.1:1").key.verifying_key().as_bytes();
    let short = |identity: &str| ClientMsg::Hello {
        protocol: OLDEST_PROTOCOL,
        identity: identity.into(),
        public_key: key,
        port: None,
        version: None,
    };
    asked.push(short("wiiu:1").encode().unwrap());
    // An IPv6 address is longer, and it is in the answer.
    for from in ["192.0.2.7:9", "[2001:db8::7]:9"] {
        for d in &asked {
            let sent: usize =
                s.handle(at(from), d, now).iter().map(|o| o.msg.encode().unwrap().len()).sum();
            assert!(sent <= d.len(), "{from}: {} bytes bought {sent}: {d:02x?}", d.len());
        }
    }
    // As a console of that protocol writes it.
    let real = short("wiiu:0123456789").encode().unwrap();
    assert_eq!(s.handle(at("[2001:db8::7]:9"), &real, now).len(), 1, "and it is answered");
}

/// A login is one key pair away, so a token must not aim replies either: the
/// address it was proved from is the only one that is answered at length.
#[test]
fn a_login_cannot_aim_the_session_list_at_somebody_else() {
    let now = Instant::now();
    let (mut s, _) = server();
    for n in 1..=8 {
        let host = Console::online(n, &format!("198.51.100.{n}:5000"), &mut s, now);
        host.host(&mut s, 4, now);
    }
    let thief = Console::online(50, "198.51.100.50:5000", &mut s, now);
    let session = thief.host(&mut s, 4, now);
    let victim = at("192.0.2.7:9");
    let asks = [
        ClientMsg::Keepalive { token: thief.token }.encode().unwrap(),
        thief.list(),
        ClientMsg::StillPlaying { token: thief.token }.encode().unwrap(),
    ];
    for ask in asks {
        for out in s.handle(victim, &ask, now) {
            assert!(out.msg.encode().unwrap().len() <= ask.len(), "{:?}", out.msg);
        }
    }
    let hosted = s.directory.get(session).unwrap();
    assert_eq!(hosted.host_reflexive, thief.addr, "nor point guests at them");
    // And the thief's own address is still the one that works.
    let out = s.handle(thief.addr, &thief.list(), now);
    assert!(matches!(&out[0].msg, ServerMsg::SessionList { sessions } if sessions.len() == 8));
}

/// The case the token exists for: a NAT that gave the console another port.
#[test]
fn a_console_whose_nat_moved_its_port_keeps_its_login() {
    let now = Instant::now();
    let (mut s, _) = server();
    let mut host = Console::online(1, "198.51.100.1:5000", &mut s, now);
    let session = host.host(&mut s, 4, now);
    host.addr = at("198.51.100.1:61000");
    assert_eq!(host.keepalive(&mut s, now), ServerMsg::KeepaliveAck { reflexive: host.addr });
    assert_eq!(s.directory.get(session).unwrap().host_reflexive, host.addr);
}

/// On another address altogether it logs in again -- which the consoles do by
/// themselves when refused -- and its session and its place are still there.
#[test]
fn a_console_on_another_network_logs_in_again_and_keeps_its_place() {
    let now = Instant::now();
    let (mut s, _) = server();
    let host = Console::online(1, "198.51.100.1:5000", &mut s, now);
    let session = host.host(&mut s, 2, now);
    let mut guest = Console::online(2, "198.51.100.2:5000", &mut s, now);
    assert!(guest.joins(&mut s, session, now));
    guest.addr = at("203.0.113.99:5000");
    assert!(matches!(guest.keepalive(&mut s, now), ServerMsg::AuthFail { .. }));
    assert!(guest.log_in(&mut s, now));
    assert_eq!(s.directory.get(session).unwrap().player_count(), 2);
    assert!(guest.joins(&mut s, session, now), "its own place does not make it full");
    guest.close(&mut s, now);
    assert_eq!(s.directory.get(session).unwrap().player_count(), 1);

    // And a host is found where it logged in, before it says anything more.
    let mut host = host;
    host.addr = at("203.0.113.98:5000");
    assert!(host.log_in(&mut s, now));
    assert_eq!(s.directory.get(session).unwrap().host_reflexive, host.addr);
}

// ------------------------------------------------------------ many logins

/// A login is a key pair, so one person could be every console there is: enough
/// of them to fill the session list, or to slow what looks at each.
#[test]
fn one_address_cannot_hold_any_number_of_logins() {
    let now = Instant::now();
    let (mut s, db) = server();
    let max = MAX_LOGINS_PER_ADDRESS as u8;
    let mut held: Vec<Console> = (0..max)
        .map(|n| Console::online(n, &format!("198.51.100.1:{}", 5000 + u16::from(n)), &mut s, now))
        .collect();
    let mut extra = Console::new(200, "198.51.100.1:9000");
    assert!(!extra.log_in(&mut s, now));
    assert!(db.identity(&extra.id).unwrap().is_none(), "and nothing was written for it");
    register(&db, "desktop");
    let got = password_login(&mut s, at("198.51.100.1:9001"), "desktop", PASSWORD, now);
    assert!(matches!(got, ServerMsg::AuthFail { .. }), "nor with a password: {got:?}");

    // One that is there may log in again, and other addresses are not affected.
    assert!(held[0].log_in(&mut s, now));
    Console::online(201, "198.51.100.2:5000", &mut s, now);

    // A login that ends gives its place back, on its own or by moving away.
    held[1].addr = at("198.51.100.3:5000");
    assert!(held[1].log_in(&mut s, now));
    assert!(extra.log_in(&mut s, now));
    assert!(!Console::new(202, "198.51.100.1:9002").log_in(&mut s, now));
    let later = now + PEER_TIMEOUT + Duration::from_secs(1);
    s.sweep(later);
    assert_eq!(s.peer_count(), 0);
    assert!(Console::new(202, "198.51.100.1:9002").log_in(&mut s, later));
}

/// A login is several writes with everybody waiting.
#[test]
fn one_console_cannot_log_in_over_and_over() {
    let now = Instant::now();
    let (mut s, _) = server();
    let mut c = Console::new(1, "198.51.100.1:5000");
    let got = (0..200).filter(|_| c.log_in(&mut s, now)).count();
    assert_eq!(got, 64);
    assert!(Console::new(2, "198.51.100.2:5000").log_in(&mut s, now), "nobody else is held up");
    assert!(c.log_in(&mut s, now + Duration::from_secs(2)));
}

// ------------------------------------------------------------ the session list

/// Twelve sessions with long names did not fit in a datagram, so nobody was
/// sent any.
#[test]
fn a_directory_that_does_not_fit_is_cut_short_rather_than_lost() {
    let now = Instant::now();
    let (mut s, _) = server();
    for n in 1..=30 {
        let host = Console::online(n, &format!("198.51.100.{n}:5000"), &mut s, now);
        host.host(&mut s, 4, now);
    }
    let viewer = Console::online(99, "198.51.100.99:5000", &mut s, now);
    let out = s.handle(viewer.addr, &viewer.list(), now);
    let bytes = out[0].msg.encode().expect("the list is sendable");
    let ServerMsg::SessionList { sessions } = ServerMsg::decode(&bytes).unwrap() else {
        panic!("expected a session list");
    };
    assert!(sessions.len() >= 10, "only {} fitted", sessions.len());
}

// --------------------------------------------------------- places in a session

/// Every way a guest stops being one gives its place back.
#[test]
fn a_guest_that_goes_gives_its_place_back() {
    let now = Instant::now();
    let (mut s, _) = server();
    let host = Console::online(1, "198.51.100.1:5000", &mut s, now);
    let other = Console::online(2, "198.51.100.2:5000", &mut s, now);
    let world = host.host(&mut s, 2, now);
    let elsewhere = other.host(&mut s, 4, now);
    let a = Console::online(3, "198.51.100.3:5000", &mut s, now);
    let b = Console::online(4, "198.51.100.4:5000", &mut s, now);

    assert!(a.joins(&mut s, world, now));
    assert!(!b.joins(&mut s, world, now), "two places, and both are taken");

    a.close(&mut s, now);
    assert!(b.joins(&mut s, world, now), "it left");
    assert!(b.joins(&mut s, elsewhere, now));
    assert!(a.joins(&mut s, world, now), "it joined another world");

    // And it went quiet, while everybody else kept talking.
    let mut later = now;
    while later < now + PEER_TIMEOUT + Duration::from_secs(10) {
        later += Duration::from_secs(10);
        host.keepalive(&mut s, later);
        b.keepalive(&mut s, later);
        s.sweep(later);
    }
    assert!(b.joins(&mut s, world, later), "it was switched off");
}

// ------------------------------------------------------------------- the relay

/// Session ids are sequential, so one login could name every one of them.
#[test]
fn a_bystander_cannot_settle_somebody_elses_punch() {
    let now = Instant::now();
    let (mut s, _) = server();
    let host = Console::online(1, "198.51.100.1:5000", &mut s, now);
    let guest = Console::online(2, "198.51.100.2:5000", &mut s, now);
    let bystander = Console::online(3, "198.51.100.3:5000", &mut s, now);
    let world = host.host(&mut s, 4, now);
    assert!(guest.joins(&mut s, world, now));

    assert!(bystander.report(&mut s, world, true, now).is_empty());
    host.report(&mut s, world, false, now);
    let out = guest.report(&mut s, world, false, now);
    assert!(relay_token(&out, guest.addr).is_some(), "the guest still gets its relay: {out:?}");
}

/// Nor can a second guest, by failing on purpose: the relay is one per
/// session, and it belongs to whoever is playing through it.
#[test]
fn a_second_guest_cannot_take_the_relay_from_the_first() {
    let now = Instant::now();
    let (mut s, _) = server();
    let host = Console::online(1, "198.51.100.1:5000", &mut s, now);
    let guest = Console::online(2, "198.51.100.2:5000", &mut s, now);
    let second = Console::online(3, "198.51.100.3:5000", &mut s, now);
    let world = host.host(&mut s, 4, now);
    assert!(guest.joins(&mut s, world, now));
    host.report(&mut s, world, false, now);
    let out = guest.report(&mut s, world, false, now);
    let (h, g) = (relay_token(&out, host.addr).unwrap(), relay_token(&out, guest.addr).unwrap());
    s.relay.handle(host.addr, &through_relay(&h), now);

    assert!(second.joins(&mut s, world, now));
    host.report(&mut s, world, false, now);
    let out = second.report(&mut s, world, false, now);
    assert_eq!(relay_token(&out, second.addr), None);
    assert!(out.iter().any(|o| o.to == second.addr), "and it is told: {out:?}");
    assert!(
        matches!(s.relay.handle(guest.addr, &through_relay(&g), now), Action::Forward { .. }),
        "the first guest is still playing"
    );
}

/// The relay sends what it is given to where an end says it is, so an end may
/// only say so from the address it logged in at.
#[test]
fn the_relay_cannot_be_pointed_at_a_stranger() {
    let now = Instant::now();
    let (mut s, _) = server();
    let host = Console::online(1, "198.51.100.1:5000", &mut s, now);
    let mut guest = Console::online(2, "198.51.100.2:5000", &mut s, now);
    let world = host.host(&mut s, 4, now);
    assert!(guest.joins(&mut s, world, now));
    host.report(&mut s, world, false, now);
    let out = guest.report(&mut s, world, false, now);
    let (h, g) = (relay_token(&out, host.addr).unwrap(), relay_token(&out, guest.addr).unwrap());

    let victim = at("192.0.2.7:9");
    s.relay.handle(victim, &through_relay(&g), now);
    let out = s.relay.handle(host.addr, &through_relay(&h), now);
    assert!(!matches!(out, Action::Forward { to, .. } if to == victim), "sent to a stranger");

    // From its own address it works, on whatever port the NAT gave it, and it
    // follows the console to another network once it has logged in there.
    s.relay.handle(at("198.51.100.2:7777"), &through_relay(&g), now);
    let out = s.relay.handle(host.addr, &through_relay(&h), now);
    assert!(matches!(out, Action::Forward { to, .. } if to == at("198.51.100.2:7777")));
    guest.addr = at("203.0.113.99:5000");
    assert!(guest.log_in(&mut s, now));
    assert!(matches!(
        s.relay.handle(guest.addr, &through_relay(&g), now),
        Action::Forward { to, .. } if to == host.addr
    ));
}

// ----------------------------------------------------------------- the website

struct Site {
    app: axum::Router,
    db: Arc<Db>,
    rendezvous: Arc<Mutex<Rendezvous>>,
}

impl Site {
    fn new() -> Self {
        let (r, db) = server();
        let rendezvous = Arc::new(Mutex::new(r));
        let app = router(WebState { db: Arc::clone(&db), rendezvous: Arc::clone(&rendezvous) });
        Self { app, db, rendezvous }
    }

    /// Status and the session cookie that came back, if one did.
    async fn post(
        &self,
        uri: &str,
        form: &str,
        cookie: Option<&str>,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Option<String>) {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, "play.example:8443")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(cookie) = cookie {
            req = req.header(header::COOKIE, format!("ac_session={cookie}"));
        }
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let response =
            self.app.clone().oneshot(req.body(Body::from(form.to_string())).unwrap()).await.unwrap();
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok()?.strip_prefix("ac_session=")?.split(';').next())
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        (response.status(), cookie)
    }

    fn account_of(&self, cookie: &str) -> Option<AccountId> {
        linkcode::whoami(&self.db, cookie).unwrap().and_then(|v| v.account)
    }

    /// A console that has logged in, on `account`.
    fn linked(&self, n: u8, account: AccountId) -> PlatformId {
        let mut r = self.rendezvous.lock().unwrap();
        let c = Console::online(n, &format!("198.51.100.{n}:5000"), &mut r, Instant::now());
        self.db.link_identity(&c.id, account).unwrap();
        c.id
    }
}

/// Each question about friends reads a whole list with the control plane locked.
#[test]
fn one_console_cannot_ask_for_its_friends_without_end() {
    let (mut s, db) = server();
    let now = Instant::now();
    let c = Console::online(1, "198.51.100.1:5000", &mut s, now);
    db.link_identity(&c.id, register(&db, "asker")).unwrap();
    let ask = || ClientMsg::AskFriends { token: c.token, known: 0, from: 0 };
    let answered = (0..1000).filter(|_| !c.say(&mut s, ask(), now).is_empty()).count();
    assert!((1..100).contains(&answered), "{answered}");
    assert!(!c.say(&mut s, ask(), now + Duration::from_secs(10)).is_empty(), "and then it may");
}

/// A join is a write with the control plane locked, and sends its host more than
/// was asked with.
#[test]
fn one_console_cannot_flood_a_host_with_joins_nor_the_database_with_worlds() {
    let (mut s, _) = server();
    let now = Instant::now();
    let later = now + Duration::from_secs(10);
    let host = Console::online(1, "198.51.100.1:5000", &mut s, now);
    let guest = Console::online(2, "198.51.100.2:5000", &mut s, now);
    let other = Console::online(3, "198.51.100.3:5000", &mut s, now);
    let session = host.host(&mut s, 8, now);
    let joined = (0..1000).filter(|_| guest.joins(&mut s, session, now)).count();
    assert!((10..50).contains(&joined), "{joined}");
    assert!(other.joins(&mut s, session, now), "everybody else still may");
    assert!(guest.joins(&mut s, session, later), "and so may it, after a while");

    let open = ClientMsg::HostSession {
        token: other.token,
        world_name: "W".into(),
        game: "3dalpha".into(),
        max_players: 8,
        locked: false,
        local_addr: None,
    };
    let opened = (0..1000).filter(|_| !other.say(&mut s, open.clone(), now).is_empty()).count();
    assert!((10..50).contains(&opened), "{opened}");
    assert!(!other.say(&mut s, open, later).is_empty());
}

/// Six characters are all that keeps a stranger out of a locked world.
#[test]
fn join_codes_cannot_be_guessed_at_speed_by_an_address_with_many_logins() {
    let (mut s, _) = server();
    let now = Instant::now();
    let host = Console::online(1, "198.51.100.1:5000", &mut s, now);
    let session = host.host(&mut s, 8, now);
    let right = s.directory.get(session).unwrap().join_code.clone();
    let join = |s: &mut Rendezvous, c: &Console, code: &str, now| {
        let msg = ClientMsg::JoinRequest {
            token: c.token,
            join_code: Some(code.into()),
            session_id: 0,
            local_addr: None,
        };
        c.say(s, msg, now)
    };
    let mut looked_up = 0;
    let mut guesser = None;
    for n in 0..10 {
        let c = Console::online(10 + n, &format!("198.51.100.2:{}", 5000 + u16::from(n)), &mut s, now);
        for _ in 0..15 {
            let out = join(&mut s, &c, "000000", now);
            looked_up += usize::from(
                matches!(&out[0].msg, ServerMsg::Error { reason } if reason.contains("no session")),
            );
        }
        guesser = Some(c);
    }
    assert!((10..50).contains(&looked_up), "{looked_up}");
    let guesser = guesser.unwrap();
    let let_in = |out: &[Outgoing]| out.iter().any(|o| matches!(o.msg, ServerMsg::PunchNow { .. }));
    assert!(!let_in(&join(&mut s, &guesser, &right, now)), "nor is a right one told apart");
    let friend = Console::online(2, "198.51.100.3:5000", &mut s, now);
    assert!(let_in(&join(&mut s, &friend, &right, now)), "another address is not held to it");
    let later = now + Duration::from_secs(10);
    assert!(let_in(&join(&mut s, &guesser, &right, later)));
}

/// A console that was sold is unlinked first, and its browser with it. Nor may
/// the old cookie come back to life on the next owner's account.
#[test]
fn unlinking_a_console_ends_the_browser_sessions_it_opened() {
    let site = Site::new();
    let seller = register(&site.db, "seller");
    let buyer = register(&site.db, "buyer");
    let console = site.linked(1, seller);
    let cookie = linkcode::open_console_session(&site.db, &console).unwrap();
    assert_eq!(site.account_of(&cookie), Some(seller));
    site.db.unlink_identity(&console, seller).unwrap();
    assert_eq!(site.account_of(&cookie), None);
    site.db.link_identity(&console, buyer).unwrap();
    assert_eq!(site.account_of(&cookie), None);
}

/// A password is changed because somebody else has it.
#[tokio::test]
async fn changing_the_password_signs_out_everybody_else() {
    let site = Site::new();
    let account = register(&site.db, "victim");
    let console = site.linked(1, account);
    let mine = linkcode::open_account_session(&site.db, account).unwrap();
    let theirs = linkcode::open_account_session(&site.db, account).unwrap();
    let on_console = linkcode::open_console_session(&site.db, &console).unwrap();
    let desktop = at("198.51.100.66:5000");
    let got = password_login(
        &mut site.rendezvous.lock().unwrap(),
        desktop,
        "victim",
        PASSWORD,
        Instant::now(),
    );
    let ServerMsg::AuthOk { token, .. } = got else { panic!("{got:?}") };

    let form = "current=a+good+long+password&fresh=another+one&confirm=another+one";
    let (status, _) = site.post("/settings/password", form, Some(&mine), &[]).await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(site.account_of(&mine), Some(account), "the browser it was changed in stays");
    assert_eq!(site.account_of(&theirs), None);
    assert_eq!(site.account_of(&on_console), None);
    let r = site.rendezvous.lock().unwrap();
    assert!(r.identity_for(&token).is_none(), "nor does a desktop login outlive it");
}

/// Another site signing a visitor in to the attacker's account would collect
/// whatever console they link next.
#[tokio::test]
async fn another_site_cannot_submit_our_forms() {
    let site = Site::new();
    let account = register(&site.db, "attacker");
    let login = "username=attacker&password=a+good+long+password";
    for foreign in [
        &[("origin", "https://evil.example")][..],
        &[("origin", "null")][..],
        &[("sec-fetch-site", "cross-site")][..],
        &[("sec-fetch-site", "same-site"), ("origin", "https://other.example")][..],
    ] {
        let (status, cookie) = site.post("/login", login, None, foreign).await;
        assert_eq!((status, cookie), (StatusCode::FORBIDDEN, None), "{foreign:?}");
    }
    // Its own pages do, behind a proxy that drops the port from `Host` too, and
    // so does a console's browser, which sends neither header.
    for own in [
        &[("origin", "https://play.example")][..],
        &[("origin", "http://play.example:8443")][..],
        &[("sec-fetch-site", "same-origin"), ("origin", "https://play.example")][..],
        &[][..],
    ] {
        let (status, cookie) = site.post("/login", login, None, own).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{own:?}");
        assert!(cookie.is_some());
    }
    // A link or an image must not sign anybody out.
    let mine = linkcode::open_account_session(&site.db, account).unwrap();
    let get = Request::builder()
        .uri("/logout")
        .header(header::COOKIE, format!("ac_session={mine}"))
        .body(Body::empty())
        .unwrap();
    site.app.clone().oneshot(get).await.unwrap();
    assert_eq!(site.account_of(&mine), Some(account));
    site.post("/logout", "", Some(&mine), &[]).await;
    assert_eq!(site.account_of(&mine), None);
}
