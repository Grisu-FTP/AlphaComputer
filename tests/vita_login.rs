//! AlphaVita's login, as AlphaCore sends it: protocol 8, `vita:u-<32 hex>` and its port.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use ed25519_dalek::{Signer, SigningKey};

use alphacomputer::db::Db;
use alphacomputer::identity::auth::Challenge;
use alphacomputer::identity::platform_id::{Platform, PlatformId};
use alphacomputer::identity::port::Port;
use alphacomputer::rendezvous::server::Rendezvous;
use alphacomputer::wire::msg::{ClientMsg, ServerMsg};

#[test]
fn a_vita_logs_in_under_its_own_name_and_port() {
    let now = Instant::now();
    let db = Arc::new(Db::in_memory().unwrap());
    let mut server = Rendezvous::new(Arc::clone(&db), 64, 8, true, None);
    let addr: SocketAddr = "203.0.113.20:60000".parse().unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let id: PlatformId = format!("vita:u-{}", "3f9a1c0e".repeat(4)).parse().unwrap();

    let hello = ClientMsg::Hello {
        protocol: 8,
        identity: id.canonical(),
        public_key: *key.verifying_key().as_bytes(),
        port: Some("alphavita".into()),
        version: None,
    };
    let out = server.handle(addr, &hello.encode().unwrap(), now);
    let ServerMsg::Challenge { nonce, .. } = &out[0].msg else {
        panic!("expected a challenge, got {:?}", out[0].msg);
    };
    let challenge =
        Challenge { identity: id.clone(), nonce: *nonce, issued_at: SystemTime::now() };
    let auth = ClientMsg::Auth {
        signature: key.sign(&challenge.signing_payload()).to_bytes(),
        platform_name: Some("Vita".into()),
    };
    let out = server.handle(addr, &auth.encode().unwrap(), now);
    assert!(matches!(out[0].msg, ServerMsg::AuthOk { first_claim: true, .. }), "{:?}", out[0].msg);

    db.add_playtime(&id, Port::AlphaVita, 60).unwrap();
    assert_eq!(db.playtime_by_port().unwrap(), vec![(Platform::Vita, Port::AlphaVita, 60)]);
}

#[test]
fn a_vita_id_has_one_shape() {
    let sent = format!("vita:u-{}", "AB12".repeat(8));
    let id: PlatformId = sent.parse().unwrap();
    assert_eq!(id.platform(), Platform::Vita);
    assert_eq!(id.canonical(), sent.to_lowercase());
    for bad in ["vita:123456789012", "vita:u-abc", "vita:"] {
        assert!(bad.parse::<PlatformId>().is_err(), "{bad}");
    }
    // Not a Vita's port on anything else, nor anything else's on a Vita.
    assert_eq!(Port::for_login(Platform::Nx, Some("alphavita")), Port::Other);
    assert_eq!(Port::for_login(Platform::Vita, Some("alphaswitch")), Port::Other);
}
