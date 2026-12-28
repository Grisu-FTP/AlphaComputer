//! World sharing through the real listener, with consoles logged in through
//! the real rendezvous -- the token the transfer port takes is the one the
//! control port handed out.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use alphacomputer::db::Db;
use alphacomputer::identity::auth::Challenge;
use alphacomputer::identity::platform_id::{friend_code_for, Platform, PlatformId};
use alphacomputer::rendezvous::server::{Rendezvous, PEER_TIMEOUT};
use alphacomputer::transfer::frame::{
    self, kind, Request, DOWNLOAD_CHUNK, MAGIC, MAX_FRAME, TRANSFER_PROTOCOL,
};
use alphacomputer::transfer::{serve, Limits, Service, Store};
use alphacomputer::wire::msg::{ClientMsg, ServerMsg, TOKEN_LEN};
use alphacomputer::wire::PROTOCOL;

const PATIENCE: Duration = Duration::from_secs(5);

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Harness {
    addr: SocketAddr,
    service: Arc<Service>,
    rendezvous: Arc<Mutex<Rendezvous>>,
    db: Arc<Db>,
    _dir: Dir,
}

impl Harness {
    async fn new(limits: Limits) -> Self {
        let mut n = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut n);
        let dir = Dir(std::env::temp_dir().join(format!("ac-transfer-{}", hex::encode(n))));
        let db = Arc::new(Db::in_memory().unwrap());
        let rendezvous =
            Arc::new(Mutex::new(Rendezvous::new(Arc::clone(&db), 64, 8, false, None)));
        let service = Arc::new(Service {
            store: Store::open(&dir.0, limits).unwrap(),
            rendezvous: Arc::clone(&rendezvous),
            db: Arc::clone(&db),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, Arc::clone(&service)));
        Self { addr, service, rendezvous, db, _dir: dir }
    }

    /// Hello, Challenge, Auth over the control handler. Returns the token.
    fn log_in(&self, principal: u32) -> [u8; TOKEN_LEN] {
        let identity =
            PlatformId::new(Platform::Ctr, &format!("{:012}", friend_code_for(principal))).unwrap();
        let signing = SigningKey::from_bytes(&[principal as u8; 32]);
        let from: SocketAddr = format!("198.51.100.{}:5000", principal % 250).parse().unwrap();
        let mut r = self.rendezvous.lock().unwrap();
        let now = Instant::now();
        let hello = ClientMsg::Hello {
            protocol: PROTOCOL,
            identity: identity.canonical(),
            public_key: *signing.verifying_key().as_bytes(),
            port: Some("3dalpha".into()),
            version: Some("a1.1.2".into()),
        }
        .encode()
        .unwrap();
        let ServerMsg::Challenge { nonce, .. } = r.handle(from, &hello, now)[0].msg.clone() else {
            panic!("expected a challenge");
        };
        let payload =
            Challenge { identity, nonce, issued_at: std::time::SystemTime::now() }.signing_payload();
        let auth = ClientMsg::Auth {
            signature: signing.sign(&payload).to_bytes(),
            platform_name: Some("Mii".into()),
        }
        .encode()
        .unwrap();
        let ServerMsg::AuthOk { token, .. } = r.handle(from, &auth, now)[0].msg.clone() else {
            panic!("expected AuthOk");
        };
        token
    }

    async fn open(&self, request: Request) -> Conn {
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        stream.write_all(&MAGIC).await.unwrap();
        stream.write_all(&TRANSFER_PROTOCOL.to_be_bytes()).await.unwrap();
        let (kind, payload) = request.encode();
        frame::write_frame(&mut stream, kind, &payload).await.unwrap();
        Conn { stream, buf: vec![0; MAX_FRAME] }
    }

    fn forget_every_console(&self) {
        self.rendezvous
            .lock()
            .unwrap()
            .sweep(Instant::now() + PEER_TIMEOUT + Duration::from_secs(1));
        self.service.sweep();
    }
}

fn limits() -> Limits {
    Limits {
        max_transfers: 4,
        max_bytes: 1 << 20,
        max_downloads: 4,
        max_per_address: 4,
        max_downloads_per_address: 8,
        max_idle: Some(Duration::from_secs(15 * 60)),
    }
}

struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Conn {
    async fn next(&mut self) -> (u8, Vec<u8>) {
        let (kind, payload) = tokio::time::timeout(PATIENCE, frame::read_frame(&mut self.stream, &mut self.buf))
            .await
            .expect("the server answered in time")
            .expect("a whole frame");
        (kind, payload.to_vec())
    }

    async fn expect(&mut self, want: u8) -> Vec<u8> {
        let (kind, payload) = self.next().await;
        if kind == frame::kind::ERROR {
            panic!("server refused: {}", frame::decode_string(&payload, 256).unwrap());
        }
        assert_eq!(kind, want, "frame kind");
        payload
    }

    async fn expect_error(&mut self) -> String {
        let (kind, payload) = self.next().await;
        assert_eq!(kind, frame::kind::ERROR, "expected an error frame");
        frame::decode_string(&payload, 256).unwrap()
    }

    async fn send(&mut self, kind: u8, payload: &[u8]) {
        frame::write_frame(&mut self.stream, kind, payload).await.unwrap();
    }

    /// Reads Data frames until `End`, checking the total it names.
    async fn read_world(&mut self) -> Vec<u8> {
        self.read_rest(Vec::new()).await
    }

    /// The same, for a download some of which has already been read.
    async fn read_rest(&mut self, mut world: Vec<u8>) -> Vec<u8> {
        loop {
            let (kind, payload) = self.next().await;
            match kind {
                kind::DATA => {
                    assert!(payload.len() <= DOWNLOAD_CHUNK);
                    world.extend_from_slice(&payload);
                }
                kind::END => {
                    assert_eq!(frame::decode_u64(&payload).unwrap(), world.len() as u64);
                    return world;
                }
                kind::ERROR => panic!("{}", frame::decode_string(&payload, 256).unwrap()),
                other => panic!("unexpected frame {other:#04x}"),
            }
        }
    }
}

fn blob(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

async fn start_upload(h: &Harness, token: [u8; TOKEN_LEN]) -> (Conn, String) {
    let mut up = h.open(Request::Upload { token, world_name: "New World".into() }).await;
    let code = frame::decode_string(&up.expect(kind::CODE).await, 16).unwrap();
    (up, code)
}

/// The shape of the feature: the code before the bytes, and several consoles
/// following one upload as it arrives.
#[tokio::test]
async fn the_code_comes_first_and_two_consoles_download_while_it_is_still_uploading() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let (a, b) = (h.log_in(0x2222_2222), h.log_in(0x3333_3333));

    let (mut up, code) = start_upload(&h, host).await;
    assert_eq!(code.len(), 6);

    let mut downs = Vec::new();
    for token in [a, b] {
        let mut down = h.open(Request::Download { token, code: code.to_lowercase() }).await;
        let name = frame::decode_string(&down.expect(kind::FOUND).await, 32).unwrap();
        assert_eq!(name, "New World");
        downs.push(down);
    }

    let world = blob(50_000, 7);
    let (first, rest) = world.split_at(20_000);
    up.send(kind::DATA, first).await;
    // Both downloads are sent what has arrived before the rest exists.
    let mut received = vec![Vec::new(), Vec::new()];
    for (down, got) in downs.iter_mut().zip(&mut received) {
        while got.len() < first.len() {
            got.extend(down.expect(kind::DATA).await);
        }
        assert_eq!(got.as_slice(), first);
    }

    up.send(kind::DATA, rest).await;
    up.send(kind::END, &frame::u64_payload(world.len() as u64)).await;
    assert_eq!(
        frame::decode_u64(&up.expect(kind::STORED).await).unwrap(),
        world.len() as u64
    );
    for (down, got) in downs.iter_mut().zip(received) {
        assert_eq!(down.read_rest(got).await, world);
    }
    assert_eq!(h.db.totals().unwrap().worlds_transferred, 2);
}

#[tokio::test]
async fn a_download_that_starts_after_the_upload_gets_the_whole_world() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let guest = h.log_in(0x2222_2222);
    let (mut up, code) = start_upload(&h, host).await;
    let world = blob(100_000, 3);
    for chunk in world.chunks(MAX_FRAME) {
        up.send(kind::DATA, chunk).await;
    }
    up.send(kind::END, &frame::u64_payload(world.len() as u64)).await;
    up.expect(kind::STORED).await;

    let mut down = h.open(Request::Download { token: guest, code }).await;
    down.expect(kind::FOUND).await;
    assert_eq!(down.read_world().await, world);
}

/// "Once the session ends the world gets deleted."
#[tokio::test]
async fn the_world_is_deleted_when_its_owner_goes_offline() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let (mut up, code) = start_upload(&h, host).await;
    up.send(kind::DATA, b"compressed").await;
    up.send(kind::END, &frame::u64_payload(10)).await;
    up.expect(kind::STORED).await;
    let path = h.service.store.find(&code).unwrap().path.clone();
    assert!(path.exists());

    h.forget_every_console();
    assert!(!path.exists(), "the file is gone");
    assert!(h.service.store.find(&code).is_none());

    let guest = h.log_in(0x2222_2222);
    let mut down = h.open(Request::Download { token: guest, code }).await;
    assert!(down.expect_error().await.contains("no world"));
}

/// "The host may leave, and while a client is downloading the session stays
/// open -- new ones may join."
#[tokio::test]
async fn a_world_outlives_its_host_while_a_download_holds_it_and_takes_new_guests() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let (mut up, code) = start_upload(&h, host).await;
    let world = blob(3 * DOWNLOAD_CHUNK, 5);
    up.send(kind::DATA, &world).await;
    up.send(kind::END, &frame::u64_payload(world.len() as u64)).await;
    up.expect(kind::STORED).await;

    // A download in progress, held directly so the test does not race the
    // socket buffers swallowing a small world whole.
    let share = h.service.store.find(&code).unwrap();
    let slot = share.try_download(4).unwrap();

    h.forget_every_console();
    assert!(h.service.store.find(&code).is_some(), "the host left; the world stays");

    let late = h.log_in(0x3333_3333);
    let mut down = h.open(Request::Download { token: late, code: code.clone() }).await;
    down.expect(kind::FOUND).await;
    assert_eq!(down.read_world().await, world);

    drop(slot);
    h.service.sweep();
    assert!(h.service.store.find(&code).is_none(), "nobody is downloading any more");
    assert!(!share.path.exists());
}

#[tokio::test]
async fn stopping_a_share_deletes_it() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let (mut up, code) = start_upload(&h, host).await;
    up.send(kind::DATA, b"abc").await;
    up.send(kind::END, &frame::u64_payload(3)).await;
    up.expect(kind::STORED).await;
    let path = h.service.store.find(&code).unwrap().path.clone();

    let mut stop = h.open(Request::Stop { token: host }).await;
    stop.expect(kind::STOPPED).await;
    assert!(!path.exists());
    assert!(h.service.store.is_empty());
}

/// A guest part-way through a complete world is not cut off because the host
/// went to sleep; only new downloads are refused.
#[tokio::test]
async fn a_download_already_reading_a_complete_world_can_finish_after_it_ends() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let (mut up, code) = start_upload(&h, host).await;
    let world = blob(4 * DOWNLOAD_CHUNK, 9);
    up.send(kind::DATA, &world).await;
    up.send(kind::END, &frame::u64_payload(world.len() as u64)).await;
    up.expect(kind::STORED).await;

    let guest = h.log_in(0x2222_2222);
    let mut down = h.open(Request::Download { token: guest, code: code.clone() }).await;
    down.expect(kind::FOUND).await;
    let mut stop = h.open(Request::Stop { token: host }).await;
    stop.expect(kind::STOPPED).await;
    assert_eq!(down.read_world().await, world);
}

#[tokio::test]
async fn an_interrupted_upload_tells_its_downloads_and_leaves_nothing_behind() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let guest = h.log_in(0x2222_2222);
    let (mut up, code) = start_upload(&h, host).await;
    let path = h.service.store.find(&code).unwrap().path.clone();

    let mut down = h.open(Request::Download { token: guest, code }).await;
    down.expect(kind::FOUND).await;
    up.send(kind::DATA, b"half a world").await;
    assert_eq!(down.expect(kind::DATA).await, b"half a world");
    drop(up);

    assert!(down.expect_error().await.contains("interrupted"));
    assert!(!path.exists());
    assert!(h.service.store.is_empty());
    assert_eq!(h.db.totals().unwrap().worlds_transferred, 0, "nothing was delivered");
}

#[tokio::test]
async fn a_world_over_the_limit_is_refused_and_removed() {
    let h = Harness::new(Limits { max_bytes: 1000, ..limits() }).await;
    let host = h.log_in(0x1111_1111);
    let (mut up, code) = start_upload(&h, host).await;
    up.send(kind::DATA, &blob(600, 1)).await;
    up.send(kind::DATA, &blob(600, 2)).await;
    assert!(up.expect_error().await.contains("larger"));
    assert!(h.service.store.find(&code).is_none());
}

#[tokio::test]
async fn an_upload_that_ends_short_of_its_own_total_is_refused() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let (mut up, code) = start_upload(&h, host).await;
    up.send(kind::DATA, b"abc").await;
    up.send(kind::END, &frame::u64_payload(4)).await;
    up.expect_error().await;
    assert!(h.service.store.find(&code).is_none());
}

#[tokio::test]
async fn a_console_that_is_not_logged_in_can_neither_share_nor_download() {
    let h = Harness::new(limits()).await;
    let host = h.log_in(0x1111_1111);
    let (_up, code) = start_upload(&h, host).await;

    let stranger = [0xAB; TOKEN_LEN];
    let mut up = h.open(Request::Upload { token: stranger, world_name: "W".into() }).await;
    assert!(up.expect_error().await.contains("session"));
    let mut down = h.open(Request::Download { token: stranger, code }).await;
    assert!(down.expect_error().await.contains("session"));
    assert_eq!(h.service.store.len(), 1);
}

#[tokio::test]
async fn downloads_of_one_world_are_capped() {
    let h = Harness::new(Limits { max_downloads: 1, ..limits() }).await;
    let host = h.log_in(0x1111_1111);
    let (_up, code) = start_upload(&h, host).await;
    let guest = h.log_in(0x2222_2222);
    let mut first = h.open(Request::Download { token: guest, code: code.clone() }).await;
    first.expect(kind::FOUND).await;
    let mut second = h.open(Request::Download { token: guest, code }).await;
    assert!(second.expect_error().await.contains("too many"));
}

/// Whichever worlds they are: somebody can share the ones they download, and
/// would otherwise hold every connection this server has.
#[tokio::test]
async fn downloads_by_one_address_are_capped_over_every_world() {
    let h = Harness::new(Limits { max_downloads_per_address: 1, ..limits() }).await;
    let (_a, first) = start_upload(&h, h.log_in(1)).await;
    let (_b, second) = start_upload(&h, h.log_in(2)).await;
    let token = h.log_in(3);
    let mut down = h.open(Request::Download { token, code: first }).await;
    down.expect(kind::FOUND).await;
    let mut other = h.open(Request::Download { token, code: second }).await;
    assert!(other.expect_error().await.contains("your network"));
}

/// The transfer port's version of the control port's rule: a scanner gets a
/// closed connection, not a word.
/// A code is all that keeps a stranger out of a shared world.
#[tokio::test]
async fn transfer_codes_cannot_be_guessed_at_speed() {
    let h = Harness::new(limits()).await;
    let token = h.log_in(1);
    let (_up, code) = start_upload(&h, token).await;
    let mut looked_up = 0;
    for _ in 0..60 {
        let mut guess = h.open(Request::Download { token, code: "000000".into() }).await;
        looked_up += usize::from(guess.expect_error().await.contains("no world"));
    }
    assert!((10..50).contains(&looked_up), "{looked_up}");
    let mut right = h.open(Request::Download { token, code: code.clone() }).await;
    assert!(right.expect_error().await.contains("too many wrong codes"), "nor is a right one told apart");

    let (here, elsewhere) = ("127.0.0.1".parse().unwrap(), "198.51.100.9".parse().unwrap());
    let now = Instant::now();
    assert!(h.service.store.look_up(elsewhere, &code, now).is_ok(), "another address is not held to it");
    assert!(h.service.store.look_up(here, &code, now + Duration::from_secs(10)).is_ok());
}

#[tokio::test]
async fn nothing_without_the_magic_gets_a_reply() {
    let h = Harness::new(limits()).await;
    let mut stream = TcpStream::connect(h.addr).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(PATIENCE, stream.read_to_end(&mut out)).await.unwrap().ok();
    assert!(out.is_empty(), "got {out:?}");
}

#[tokio::test]
async fn another_transfer_protocol_is_refused_in_words() {
    let h = Harness::new(limits()).await;
    let mut stream = TcpStream::connect(h.addr).await.unwrap();
    stream.write_all(&MAGIC).await.unwrap();
    stream.write_all(&(TRANSFER_PROTOCOL + 1).to_be_bytes()).await.unwrap();
    let mut conn = Conn { stream, buf: vec![0; MAX_FRAME] };
    assert!(conn.expect_error().await.contains("protocol"));
}

#[tokio::test]
async fn a_frame_claiming_four_gigabytes_is_refused_without_being_read() {
    let h = Harness::new(limits()).await;
    let mut stream = TcpStream::connect(h.addr).await.unwrap();
    stream.write_all(&MAGIC).await.unwrap();
    stream.write_all(&TRANSFER_PROTOCOL.to_be_bytes()).await.unwrap();
    stream.write_all(&[kind::UPLOAD, 0xFF, 0xFF, 0xFF, 0xFF]).await.unwrap();
    let mut conn = Conn { stream, buf: vec![0; MAX_FRAME] };
    assert!(conn.expect_error().await.contains("size limit"));
}

/// A socket that says nothing costs nothing to open, so however many there are
/// they must not be what a console waits behind.
#[tokio::test]
async fn silent_connections_do_not_keep_consoles_out() {
    let h = Harness::new(Limits { max_transfers: 1, max_downloads: 1, ..limits() }).await;
    let token = h.log_in(1);
    // More than the logged-in connections this server has room for.
    let mut idle = Vec::new();
    for _ in 0..6 {
        idle.push(TcpStream::connect(h.addr).await.unwrap());
    }
    let (_conn, code) = start_upload(&h, token).await;
    assert_eq!(code.len(), 6);

    // One address gets a few, and the rest are closed on accept.
    for _ in 0..6 {
        idle.push(TcpStream::connect(h.addr).await.unwrap());
    }
    let mut last = idle.pop().unwrap();
    let read = tokio::time::timeout(PATIENCE, last.read(&mut [0u8; 1])).await.expect("closed");
    assert!(matches!(read, Ok(0) | Err(_)));
}
