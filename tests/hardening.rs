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
use alphacomputer::relay::Action;
use alphacomputer::rendezvous::server::{Outgoing, Rendezvous, PEER_TIMEOUT};
use alphacomputer::web::linkcode;
use alphacomputer::web::routes::{router, WebState};
use alphacomputer::wire::msg::{ClientMsg, ServerMsg, TOKEN_LEN};
use alphacomputer::wire::{MAGIC, PROTOCOL};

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
    db.register_account(&Handle::new(handle).unwrap(), handle, &hash, None).unwrap().id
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
            // A whole `HelloPassword` is answered at the rate passwords are
            // checked, which is what bounds it.
            if ClientMsg::decode(&d).is_ok_and(|m| matches!(m, ClientMsg::HelloPassword { .. })) {
                continue;
            }
            asked.push(d);
        }
    }
    asked.push(Console::new(1, "198.51.100.1:1").hello());
    for identity in ["", "pc:abc", "3ds:1", "other:u-zz", "wiiu:0123456789"] {
        let hello = ClientMsg::Hello {
            protocol: PROTOCOL,
            identity: identity.into(),
            public_key: [2; 32],
            port: None,
        };
        asked.push(hello.encode().unwrap());
    }
    for d in asked {
        let sent: usize = s
            .handle(at("192.0.2.7:9"), &d, now)
            .iter()
            .map(|o| o.msg.encode().unwrap().len())
            .sum();
        assert!(sent <= d.len(), "{} bytes bought {sent}: {d:02x?}", d.len());
    }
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
    let login = ClientMsg::HelloPassword {
        protocol: PROTOCOL,
        handle: "victim".into(),
        password: PASSWORD.into(),
        port: None,
    };
    let out = site.rendezvous.lock().unwrap().handle(desktop, &login.encode().unwrap(), Instant::now());
    let ServerMsg::AuthOk { token, .. } = out[0].msg else { panic!("{:?}", out[0].msg) };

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
