//! The control port over real sockets, for what only shows with more than one
//! datagram in the air.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use alphacomputer::db::Db;
use alphacomputer::identity::account::Handle;
use alphacomputer::identity::{password, sealed};
use alphacomputer::rendezvous::control;
use alphacomputer::rendezvous::server::Rendezvous;
use alphacomputer::wire::msg::{ClientMsg, ServerMsg};
use alphacomputer::wire::{MAX_DATAGRAM, PROTOCOL};

/// `password::CONSOLES` is one line for the whole process, so the flood would
/// have the other test's login turned away. **The runtime goes before the lock
/// does**: until it has, the flood's logins still hold their places.
fn alone(test: impl Future<Output = ()>) {
    static TURN: Mutex<()> = Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(test);
}

async fn start() -> SocketAddr {
    let db = Arc::new(Db::in_memory().unwrap());
    let hash = password::hash("a good long password").unwrap();
    db.register_account(&Handle::new("grisu").unwrap(), "Grisu", &hash, None).unwrap();
    let rendezvous = Arc::new(Mutex::new(Rendezvous::new(Arc::clone(&db), 64, 8, false, None)));
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    tokio::spawn(control::serve(socket, rendezvous, db));
    addr
}

async fn console(server: SocketAddr) -> UdpSocket {
    console_at("127.0.0.1", server).await
}

/// All of 127/8 is this machine on Linux, so a test can be many addresses.
async fn console_at(ip: &str, server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind((ip, 0)).await.unwrap();
    socket.connect(server).await.unwrap();
    socket
}

async fn answer(socket: &UdpSocket, patience: Duration) -> Option<ServerMsg> {
    let mut buf = [0u8; MAX_DATAGRAM];
    let len = tokio::time::timeout(patience, socket.recv(&mut buf)).await.ok()?.ok()?;
    Some(ServerMsg::decode(&buf[..len]).unwrap())
}

/// The datagram that logs in from `socket`, once the server has given it a key.
async fn login(socket: &UdpSocket, password: &str) -> Vec<u8> {
    let secret: [u8; 32] = rand::random();
    socket.send(&sealed::ask(&secret).encode().unwrap()).await.unwrap();
    let key = answer(socket, Duration::from_secs(10)).await.expect("a key");
    sealed::answer(&secret, &key, "grisu", password, "alphax64", "a1.1.2").unwrap().encode().unwrap()
}

/// Checking a password takes this server's time on purpose. It must not take
/// everybody's: a few hundred bytes a second used to hold up every console.
#[test]
fn a_flood_of_password_logins_does_not_hold_up_the_other_consoles() {
    alone(async {
        let server = start().await;
        let mut flood = Vec::new();
        for n in 0..300 {
            let socket = console_at(&format!("127.0.{}.{}", 1 + n / 250, 1 + n % 250), server).await;
            let login = login(&socket, "wrong").await;
            flood.push((socket, login));
        }
        for (socket, login) in &flood {
            socket.send(login).await.unwrap();
        }
        let other = console(server).await;
        let hello = ClientMsg::Hello {
            protocol: PROTOCOL,
            identity: "wiiu:0123456789".into(),
            public_key: *ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key().as_bytes(),
            port: Some("alphau".into()),
            version: Some("a1.1.2".into()),
        };
        let asked = Instant::now();
        other.send(&hello.encode().unwrap()).await.unwrap();
        let got = answer(&other, Duration::from_secs(10)).await;
        assert!(matches!(got, Some(ServerMsg::Challenge { .. })), "{got:?}");
        // Three hundred checks are many seconds of a debug build, and a third of
        // that of a release one.
        assert!(asked.elapsed() < Duration::from_secs(1), "it waited {:?}", asked.elapsed());
    });
}

/// The line is short, and a place in it by the port was as many as somebody has
/// ports: one address kept every desktop player out.
#[test]
fn one_address_with_many_ports_does_not_keep_a_desktop_login_out() {
    alone(async {
        let server = start().await;
        let mut ports = Vec::new();
        for _ in 0..200 {
            let socket = console(server).await;
            let login = login(&socket, "wrong").await;
            ports.push((socket, login));
        }
        let flood = tokio::spawn(async move {
            loop {
                for (socket, login) in &ports {
                    let _ = socket.send(login).await;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        let desktop = console_at("127.0.0.2", server).await;
        let right = login(&desktop, "a good long password").await;
        let mut got = None;
        for _ in 0..10 {
            desktop.send(&right).await.unwrap();
            got = answer(&desktop, Duration::from_secs(1)).await;
            if got.is_some() {
                break;
            }
        }
        flood.abort();
        assert!(matches!(got, Some(ServerMsg::AuthOk { .. })), "{got:?}");
    });
}

/// A login that waits its turn is resent meanwhile. Answering both would hand
/// out a second token, which ends the first.
#[test]
fn a_password_login_works_over_the_port_and_a_resend_is_not_a_second_one() {
    alone(async {
        let server = start().await;
        let desktop = console(server).await;
        let right = login(&desktop, "a good long password").await;
        desktop.send(&right).await.unwrap();
        desktop.send(&right).await.unwrap();
        let got = answer(&desktop, Duration::from_secs(10)).await;
        let Some(ServerMsg::AuthOk { token, account_handle, .. }) = got else { panic!("{got:?}") };
        assert_eq!(account_handle.as_deref(), Some("grisu"));
        assert_eq!(answer(&desktop, Duration::from_millis(500)).await, None);
        desktop.send(&ClientMsg::Keepalive { token }.encode().unwrap()).await.unwrap();
        let got = answer(&desktop, Duration::from_secs(10)).await;
        assert!(matches!(got, Some(ServerMsg::KeepaliveAck { .. })), "{got:?}");

        let wrong = login(&desktop, "wrong").await;
        desktop.send(&wrong).await.unwrap();
        let got = answer(&desktop, Duration::from_secs(10)).await;
        assert!(matches!(got, Some(ServerMsg::AuthFail { .. })), "{got:?}");
    });
}
