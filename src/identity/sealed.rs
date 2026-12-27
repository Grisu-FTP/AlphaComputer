//! The encrypted password login: both ends of it.
//!
//! ```text
//! C -> S  AskLoginKey   the client's one-time key
//! S -> C  LoginKey      the server's lasting key, its short-lived key, a cookie
//! C -> S  SealedLogin   the cookie, and the username and password encrypted
//! ```
//!
//! The password is encrypted with a key made from **two** X25519 agreements, both
//! with the client's one-time key:
//!
//! - with the server's lasting key, which only this server can do. A client that
//!   remembers that key from its first login cannot be made to send its password
//!   to somebody in between, which is what encryption by itself does not stop.
//! - with a key this server throws away after minutes, so a recording of the
//!   login is worth nothing to whoever takes the database later.
//!
//! **The cookie is proof of address.** It is a hash of where the question came
//! from under a key nobody else has, so only somebody who can read what is sent
//! there has it. Nothing is stored for a question, and no password is looked at
//! without it: a forged source gets no further than one small hash.
//!
//! The primitives are the `dalek` and RustCrypto crates'; what is decided here is
//! only how they are put together, and docs/identity.md argues it.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::wire::msg::{
    ClientMsg, ServerMsg, COOKIE_LEN, MAX_NAME, MAX_PASSWORD, MAX_VERSION, SEALED_LEN,
    SEALED_OVERHEAD,
};
use crate::wire::{Reader, Writer, PROTOCOL};

const KEY_DOMAIN: &[u8] = b"alphacomputer/sealed-login/v1\0";
const COOKIE_DOMAIN: &[u8] = b"alphacomputer/login-cookie/v1\0";

/// How long a short-lived key is handed out. It is accepted for as long again,
/// so a login has at least this long to be typed, sent and sent again.
pub const KEY_PERIOD: Duration = Duration::from_secs(120);

/// What is inside a `SealedLogin`.
#[derive(Debug, PartialEq, Eq)]
pub struct Credentials {
    pub handle: String,
    pub password: String,
    pub port: String,
}

/// One short-lived key, and the cookies that were given out with it.
pub struct Epoch {
    born: Instant,
    secret: StaticSecret,
    public: [u8; 32],
    cookie_key: [u8; 32],
}

impl Epoch {
    fn new(now: Instant) -> Self {
        let mut secret = [0u8; 32];
        let mut cookie_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        rand::thread_rng().fill_bytes(&mut cookie_key);
        Self { born: now, public: public_of(&secret), secret: secret.into(), cookie_key }
    }

    fn cookie(&self, from: SocketAddr, client: &[u8; 32]) -> [u8; COOKIE_LEN] {
        let ip = match from.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        // Every field is of one length, so no two inputs run together, and the
        // hash is cut to a quarter, so it cannot be carried on from.
        let hash = Sha512::new()
            .chain_update(COOKIE_DOMAIN)
            .chain_update(self.cookie_key)
            .chain_update(ip.octets())
            .chain_update(from.port().to_be_bytes())
            .chain_update(client)
            .finalize();
        hash[..COOKIE_LEN].try_into().expect("a SHA-512 is longer")
    }
}

/// The server's keys.
pub struct LoginKeys {
    secret: StaticSecret,
    public: [u8; 32],
    /// The one handed out, and the one before it.
    epochs: Mutex<(Arc<Epoch>, Option<Arc<Epoch>>)>,
}

impl LoginKeys {
    pub fn new(secret: [u8; 32], now: Instant) -> Self {
        Self {
            public: public_of(&secret),
            secret: secret.into(),
            epochs: Mutex::new((Arc::new(Epoch::new(now)), None)),
        }
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// Replaces a key that has been handed out long enough and forgets the one
    /// before it. **On a timer as well as on use**, or the last login of the day
    /// could be read with a key that is still here the next morning.
    pub fn rotate(&self, now: Instant) {
        let mut epochs = self.epochs.lock().expect("login key mutex poisoned");
        let age = |e: &Epoch| now.saturating_duration_since(e.born);
        if age(&epochs.0) >= KEY_PERIOD {
            let old = std::mem::replace(&mut epochs.0, Arc::new(Epoch::new(now)));
            epochs.1 = Some(old);
        }
        if epochs.1.as_ref().is_some_and(|e| age(e) >= KEY_PERIOD * 2) {
            epochs.1 = None;
        }
    }

    pub fn offer(&self, from: SocketAddr, client: &[u8; 32], now: Instant) -> ServerMsg {
        self.rotate(now);
        let epochs = self.epochs.lock().expect("login key mutex poisoned");
        ServerMsg::LoginKey {
            lasting: self.public,
            passing: epochs.0.public,
            cookie: epochs.0.cookie(from, client),
        }
    }

    /// The keys a cookie was given out with, if it was given to this address.
    pub fn admit(
        &self,
        from: SocketAddr,
        client: &[u8; 32],
        cookie: &[u8; COOKIE_LEN],
        now: Instant,
    ) -> Option<Arc<Epoch>> {
        self.rotate(now);
        let epochs = self.epochs.lock().expect("login key mutex poisoned");
        let mut held = [Some(&epochs.0), epochs.1.as_ref()].into_iter().flatten();
        held.find_map(|epoch| {
            let ours = epoch.cookie(from, client);
            // All of it every time, so the time says nothing about how much of
            // a guess was right.
            let differs = ours.iter().zip(cookie).fold(0, |d, (a, b)| d | (a ^ b));
            (differs == 0).then(|| Arc::clone(epoch))
        })
    }

    /// `None` for anything that was not encrypted to this server by whoever has
    /// the client key, whole and unchanged. **Costs two curve operations**, so it
    /// is for an address that was admitted.
    pub fn open(
        &self,
        epoch: &Epoch,
        protocol: u16,
        client: &[u8; 32],
        cookie: &[u8; COOKIE_LEN],
        version: &str,
        sealed: &[u8; SEALED_LEN],
    ) -> Option<Credentials> {
        let client_key = PublicKey::from(*client);
        let key = agree(
            [
                self.secret.diffie_hellman(&client_key),
                epoch.secret.diffie_hellman(&client_key),
            ],
            client,
            &self.public,
            &epoch.public,
        )?;
        let head = head(protocol, client, cookie, version);
        let plain =
            key.decrypt(&NONCE.into(), Payload { msg: sealed, aad: &head }).ok()?;
        let mut r = Reader::new(&plain);
        Some(Credentials {
            handle: r.string(MAX_NAME).ok()?,
            password: r.string(MAX_PASSWORD).ok()?,
            port: r.string(MAX_NAME).ok()?,
        })
    }
}

/// **Always the same one**, which is right only because no key is used twice:
/// it comes from the client's one-time key. A client makes a new one of those
/// for every login it starts, and only a resend of the same bytes may share it.
const NONCE: [u8; 12] = [0; 12];

/// Everything in the datagram before the encrypted part, which is bound to it.
fn head(protocol: u16, client: &[u8; 32], cookie: &[u8; COOKIE_LEN], version: &str) -> Vec<u8> {
    let whole = ClientMsg::SealedLogin {
        protocol,
        client: *client,
        cookie: *cookie,
        version: version.into(),
        sealed: [0; SEALED_LEN],
    };
    let mut bytes = whole.encode().expect("its fields are bounded");
    bytes.truncate(bytes.len() - SEALED_LEN);
    bytes
}

fn agree(
    shared: [x25519_dalek::SharedSecret; 2],
    client: &[u8; 32],
    lasting: &[u8; 32],
    passing: &[u8; 32],
) -> Option<ChaCha20Poly1305> {
    // A public key of small order makes the result a constant whoever has it.
    if !shared.iter().all(|s| s.was_contributory()) {
        return None;
    }
    let hash = Sha512::new()
        .chain_update(KEY_DOMAIN)
        .chain_update(shared[0].as_bytes())
        .chain_update(shared[1].as_bytes())
        .chain_update(client)
        .chain_update(lasting)
        .chain_update(passing)
        .finalize();
    ChaCha20Poly1305::new_from_slice(&hash[..32]).ok()
}

// ------------------------------------------------------------ the client's half

/// What the desktop build has to do, here so that the tests and the wire
/// vectors drive the server with a real client. `secret` is 32 fresh random
/// bytes for every login.
pub fn ask(secret: &[u8; 32]) -> ClientMsg {
    ClientMsg::AskLoginKey { protocol: PROTOCOL, client: public_of(secret) }
}

/// The login itself, from the server's `LoginKey`. `None` when a name or a
/// password is too long to send, or the server's keys are not keys.
///
/// **A client compares `lasting` with the one it saw first and stops when they
/// differ**, before it calls this.
pub fn answer(
    secret: &[u8; 32],
    offered: &ServerMsg,
    handle: &str,
    password: &str,
    port: &str,
    version: &str,
) -> Option<ClientMsg> {
    let ServerMsg::LoginKey { lasting, passing, cookie } = offered else {
        return None;
    };
    if handle.len() > MAX_NAME
        || password.len() > MAX_PASSWORD
        || port.len() > MAX_NAME
        || version.len() > MAX_VERSION
    {
        return None;
    }
    let client = public_of(secret);
    let secret = StaticSecret::from(*secret);
    let key = agree(
        [
            secret.diffie_hellman(&PublicKey::from(*lasting)),
            secret.diffie_hellman(&PublicKey::from(*passing)),
        ],
        &client,
        lasting,
        passing,
    )?;
    let mut w = Writer::new();
    w.string(handle, MAX_NAME).string(password, MAX_PASSWORD).string(port, MAX_NAME);
    let mut plain = w.finish().ok()?;
    // **Filled up to one length**, or the size of the datagram is the length of
    // the password.
    plain.resize(SEALED_LEN - SEALED_OVERHEAD, 0);
    let head = head(PROTOCOL, &client, cookie, version);
    let sealed = key.encrypt(&NONCE.into(), Payload { msg: &plain, aad: &head }).ok()?;
    Some(ClientMsg::SealedLogin {
        protocol: PROTOCOL,
        client,
        cookie: *cookie,
        version: version.into(),
        sealed: sealed.try_into().ok()?,
    })
}

pub fn public_of(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: ([u8; 4], u16) = ([198, 51, 100, 1], 5000);

    struct Sent {
        protocol: u16,
        client: [u8; 32],
        cookie: [u8; COOKIE_LEN],
        version: String,
        sealed: [u8; SEALED_LEN],
    }

    fn login(keys: &LoginKeys, password: &str, now: Instant) -> Sent {
        let secret = [5; 32];
        let offered = keys.offer(HERE.into(), &public_of(&secret), now);
        match answer(&secret, &offered, "Grisu", password, "alphax64", "a1.1.2").unwrap() {
            ClientMsg::SealedLogin { protocol, client, cookie, version, sealed } => {
                Sent { protocol, client, cookie, version, sealed }
            }
            other => panic!("{other:?}"),
        }
    }

    fn open(keys: &LoginKeys, from: SocketAddr, s: &Sent, now: Instant) -> Option<Credentials> {
        let epoch = keys.admit(from, &s.client, &s.cookie, now)?;
        keys.open(&epoch, s.protocol, &s.client, &s.cookie, &s.version, &s.sealed)
    }

    #[test]
    fn a_login_opens_here_and_only_as_it_was_sent() {
        let now = Instant::now();
        let keys = LoginKeys::new([1; 32], now);
        let sent = login(&keys, "hunter2", now);
        let got = open(&keys, HERE.into(), &sent, now).unwrap();
        assert_eq!(got.handle, "Grisu");
        assert_eq!(got.password, "hunter2");
        assert_eq!(got.port, "alphax64", "a1.1.2");

        for bit in 0..SEALED_LEN * 8 {
            let mut s = login(&keys, "hunter2", now);
            s.sealed[bit / 8] ^= 1 << (bit % 8);
            assert!(open(&keys, HERE.into(), &s, now).is_none(), "bit {bit}");
        }
        let mut other_version = login(&keys, "hunter2", now);
        other_version.protocol += 1;
        assert!(open(&keys, HERE.into(), &other_version, now).is_none());
        let mut other_game = login(&keys, "hunter2", now);
        other_game.version = "a1.2.0".into();
        assert!(open(&keys, HERE.into(), &other_game, now).is_none());
    }

    /// Somebody in between has a short-lived key of their own to offer, and not
    /// the lasting one.
    #[test]
    fn a_server_with_another_lasting_key_cannot_read_it() {
        let now = Instant::now();
        let real = LoginKeys::new([1; 32], now);
        let between = LoginKeys::new([2; 32], now);
        let secret = [5; 32];
        let client = public_of(&secret);
        let ServerMsg::LoginKey { passing, cookie, .. } = between.offer(HERE.into(), &client, now)
        else {
            unreachable!()
        };
        let mixed = ServerMsg::LoginKey { lasting: *real.public(), passing, cookie };
        let Some(ClientMsg::SealedLogin { protocol, client, cookie, version, sealed }) =
            answer(&secret, &mixed, "Grisu", "hunter2", "alphax64", "a1.1.2")
        else {
            unreachable!()
        };
        let sent = Sent { protocol, client, cookie, version, sealed };
        assert!(open(&between, HERE.into(), &sent, now).is_none());
    }

    #[test]
    fn a_cookie_is_good_for_one_address_one_client_and_a_few_minutes() {
        let now = Instant::now();
        let keys = LoginKeys::new([1; 32], now);
        let s = login(&keys, "hunter2", now);
        for elsewhere in [([198, 51, 100, 2], 5000), ([198, 51, 100, 1], 5001)] {
            assert!(keys.admit(elsewhere.into(), &s.client, &s.cookie, now).is_none());
        }
        assert!(keys.admit(HERE.into(), &[9; 32], &s.cookie, now).is_none());
        assert!(keys.admit(HERE.into(), &s.client, &[0; COOKIE_LEN], now).is_none());
        // Another key is handed out by then, and this one still opens.
        let later = now + KEY_PERIOD + Duration::from_secs(1);
        keys.rotate(later);
        assert!(open(&keys, HERE.into(), &s, later).is_some());
        assert!(open(&keys, HERE.into(), &s, now + KEY_PERIOD * 2).is_none());
        assert!(keys.epochs.lock().unwrap().1.is_none(), "and the key is gone");
    }

    #[test]
    fn a_datagram_does_not_give_the_password_away() {
        let now = Instant::now();
        let keys = LoginKeys::new([1; 32], now);
        let of = |password: &str| {
            let offered = keys.offer(HERE.into(), &public_of(&[5; 32]), now);
            let msg = answer(&[5; 32], &offered, "Grisu", password, "alphax64", "a1.1.2").unwrap();
            msg.encode().unwrap()
        };
        let long = "x".repeat(MAX_PASSWORD);
        assert_eq!(of("a").len(), of(&long).len(), "nor its length");
        let sent = of("correct horse");
        assert!(!sent.windows(5).any(|w| w == b"horse" || w == b"Grisu"));
    }

    #[test]
    fn keys_of_small_order_are_refused() {
        let now = Instant::now();
        let keys = LoginKeys::new([1; 32], now);
        let epoch = keys.epochs.lock().unwrap().0.clone();
        assert!(keys.open(&epoch, PROTOCOL, &[0; 32], &[0; COOKIE_LEN], "", &[0; SEALED_LEN]).is_none());
        let bad = ServerMsg::LoginKey { lasting: [0; 32], passing: [0; 32], cookie: [0; COOKIE_LEN] };
        assert!(answer(&[5; 32], &bad, "Grisu", "hunter2", "alphax64", "a1.1.2").is_none());
    }
}
