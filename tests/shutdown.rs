//! The real process, stopped the way systemd stops it.

use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};

use alphacomputer::db::Db;
use alphacomputer::identity::auth::Challenge;
use alphacomputer::identity::platform_id::PlatformId;
use alphacomputer::wire::msg::{ClientMsg, ServerMsg};
use alphacomputer::wire::{MAX_DATAGRAM, PROTOCOL};

struct Server {
    process: Child,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ask(socket: &UdpSocket, msg: &ClientMsg) -> Option<ServerMsg> {
    socket.send(&msg.encode().unwrap()).ok()?;
    let mut buf = [0u8; MAX_DATAGRAM];
    let len = socket.recv(&mut buf).ok()?;
    Some(ServerMsg::decode(&buf[..len]).unwrap())
}

#[test]
fn stopping_the_service_keeps_the_seconds_a_console_was_part_way_through() {
    let dir = std::env::temp_dir().join(format!("ac-stop-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let database = dir.join("t.db").display().to_string();
    // Free a moment ago, and nothing else is told about it.
    let control: SocketAddr = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let config = dir.join("c.toml");
    std::fs::write(
        &config,
        format!(
            "rendezvous_addr = \"{control}\"\nrelay_addr = \"127.0.0.1:0\"\n\
             web_addr = \"127.0.0.1:0\"\ntransfer_enabled = false\nrelay_enabled = false\n\
             database = \"{database}\"\n"
        ),
    )
    .unwrap();
    let process = Command::new(env!("CARGO_BIN_EXE_alphacomputer"))
        .arg(&config)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server { process, dir };

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(control).unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let identity: PlatformId = "wiiu:0123456789".parse().unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let hello = ClientMsg::Hello {
        protocol: PROTOCOL,
        identity: identity.canonical(),
        public_key: *key.verifying_key().as_bytes(),
        port: None,
        version: None,
    };
    let started = Instant::now();
    let nonce = loop {
        if let Some(ServerMsg::Challenge { nonce, .. }) = ask(&socket, &hello) {
            break nonce;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "the server did not start");
        std::thread::sleep(Duration::from_millis(50));
    };
    let payload =
        Challenge { identity: identity.clone(), nonce, issued_at: std::time::SystemTime::now() }
            .signing_payload();
    let auth =
        ClientMsg::Auth { signature: key.sign(&payload).to_bytes(), platform_name: None };
    let Some(ServerMsg::AuthOk { token, .. }) = ask(&socket, &auth) else {
        panic!("expected AuthOk");
    };
    ask(&socket, &ClientMsg::StillPlaying { token }).unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let Some(ServerMsg::PlaytimeAck { credited_s, .. }) =
        ask(&socket, &ClientMsg::StillPlaying { token })
    else {
        panic!("expected PlaytimeAck");
    };
    assert!(credited_s >= 1);

    let pid = server.process.id().to_string();
    assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    let asked = Instant::now();
    let status = loop {
        if let Some(status) = server.process.try_wait().unwrap() {
            break status;
        }
        assert!(asked.elapsed() < Duration::from_secs(10), "it did not stop");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
    let db = Db::open(&database).unwrap();
    assert_eq!(db.playtime_for(&identity).unwrap(), i64::from(credited_s));
}
