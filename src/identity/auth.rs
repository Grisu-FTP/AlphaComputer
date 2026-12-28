//! Trust on first use, and the challenge-response that makes every later
//! session cheap.
//!
//! **The threat model, stated plainly.** A modded 3DS runs our code, so it can
//! report any friend code it likes. Nothing on the console can prove otherwise:
//! `PS_SignRsaSha256` signs with a caller-supplied key, the local friend-code
//! seed is derivable and static once leaked, and Nintendo's own account servers
//! are gone. There is no attestation to be had.
//!
//! So identity is not *proved*, it is *staked*. The first console to present a
//! platform ID binds an Ed25519 public key to it, and every later login is a
//! signature over a server-chosen nonce.
//!
//! **A bound key can be replaced, by anyone who knows the ID.** What is here
//! refuses a key that is not the bound one; the server then lets the new key
//! take the ID over (`Db::rebind_key`), because a console that lost its key has
//! nothing else to show. The account link is cut when that happens, so an
//! account is never what is taken. `docs/identity.md` argues it.

use std::time::{Duration, SystemTime};

use ed25519_dalek::{Signature, Verifier, VerifyingKey, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use rand::RngCore;

use super::platform_id::PlatformId;

/// Prefixed to everything signed here. **Domain separation is not decoration**:
/// without it a signature collected for one purpose could be replayed as proof
/// of another, and this key will later sign session tokens and link codes too.
/// The version suffix is what lets the scheme change without a silent downgrade.
pub const AUTH_DOMAIN: &[u8] = b"alphacomputer/auth/v1\0";

/// How long a challenge stays answerable. Long enough for a 3DS on wireless to
/// round-trip several times, short enough that a captured nonce is worthless.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(30);

pub const NONCE_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("public key is not a valid Ed25519 point")]
    BadPublicKey,
    #[error("signature is not {SIGNATURE_LENGTH} bytes")]
    BadSignatureLength,
    #[error("signature does not verify against the bound key")]
    BadSignature,
    #[error("challenge has expired")]
    Expired,
    #[error("challenge was issued for a different identity")]
    WrongIdentity,
    #[error(
        "`{identity}` is already bound to a different key; \
         if this is your console, unlink it from its account and log in again"
    )]
    KeyMismatch { identity: String },
}

/// A public key as it crosses the wire and sits in the database: 32 raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; PUBLIC_KEY_LENGTH]);

impl PublicKey {
    /// Rejects keys that are not on the curve, here rather than at verify time,
    /// so a malformed key can never be written to the database at all.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        let array: [u8; PUBLIC_KEY_LENGTH] =
            bytes.try_into().map_err(|_| AuthError::BadPublicKey)?;
        VerifyingKey::from_bytes(&array).map_err(|_| AuthError::BadPublicKey)?;
        Ok(Self(array))
    }

    pub fn from_hex(text: &str) -> Result<Self, AuthError> {
        let raw = hex::decode(text.trim()).map_err(|_| AuthError::BadPublicKey)?;
        Self::from_bytes(&raw)
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// A short, stable, human-comparable form. Printed on the console and on
    /// the website so a player can see with their own eyes that the key the
    /// server holds is the key their console has -- the only check available
    /// against a squatted ID.
    pub fn fingerprint(&self) -> String {
        let hex = self.to_hex();
        format!(
            "{}-{}-{}-{}",
            &hex[0..4],
            &hex[4..8],
            &hex[8..12],
            &hex[12..16]
        )
    }

    fn verifying(&self) -> Result<VerifyingKey, AuthError> {
        VerifyingKey::from_bytes(&self.0).map_err(|_| AuthError::BadPublicKey)
    }
}

/// What the server sends and then expects back, signed.
#[derive(Debug, Clone)]
pub struct Challenge {
    pub identity: PlatformId,
    pub nonce: [u8; NONCE_LEN],
    pub issued_at: SystemTime,
}

impl Challenge {
    pub fn issue(identity: PlatformId, now: SystemTime) -> Self {
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        Self {
            identity,
            nonce,
            issued_at: now,
        }
    }

    pub fn is_expired(&self, now: SystemTime) -> bool {
        now.duration_since(self.issued_at)
            .map(|age| age > CHALLENGE_TTL)
            .unwrap_or(false)
    }

    /// Exactly the bytes both ends sign and verify.
    ///
    /// **The identity is inside the signed message.** Without it, a challenge
    /// answered for one identity could be presented as the answer for another
    /// that shares a key.
    pub fn signing_payload(&self) -> Vec<u8> {
        let canonical = self.identity.canonical();
        let mut out =
            Vec::with_capacity(AUTH_DOMAIN.len() + 2 + canonical.len() + NONCE_LEN);
        out.extend_from_slice(AUTH_DOMAIN);
        out.extend_from_slice(&(canonical.len() as u16).to_be_bytes());
        out.extend_from_slice(canonical.as_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }

    /// Checks a console's answer. `bound` is the key already on file for this
    /// identity, or `None` when nobody has ever claimed it.
    ///
    /// Returns which of the two happened, because the caller has to persist a
    /// first claim and must not silently rebind on a later one.
    pub fn verify(
        &self,
        offered: &PublicKey,
        signature: &[u8],
        bound: Option<&PublicKey>,
        now: SystemTime,
    ) -> Result<Outcome, AuthError> {
        if self.is_expired(now) {
            return Err(AuthError::Expired);
        }
        // Check the binding before spending a curve operation on the signature.
        if let Some(bound) = bound {
            if bound != offered {
                return Err(AuthError::KeyMismatch {
                    identity: self.identity.canonical(),
                });
            }
        }
        let array: [u8; SIGNATURE_LENGTH] = signature
            .try_into()
            .map_err(|_| AuthError::BadSignatureLength)?;
        let signature = Signature::from_bytes(&array);
        offered
            .verifying()?
            .verify(&self.signing_payload(), &signature)
            .map_err(|_| AuthError::BadSignature)?;
        Ok(if bound.is_some() {
            Outcome::Returning
        } else {
            Outcome::Claimed
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Nobody held this identity; the offered key now does. The caller writes
    /// the binding.
    Claimed,
    /// The key on file signed the nonce. Nothing to persist but `last_seen`.
    Returning,
    /// The identity was bound to another key and no account held it, so the
    /// offered key replaced it. Decided by the server, never by `verify`.
    Rebound,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> (SigningKey, PublicKey) {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        let public = PublicKey::from_bytes(signing.verifying_key().as_bytes()).unwrap();
        (signing, public)
    }

    fn id() -> PlatformId {
        use super::super::platform_id::{friend_code_for, Platform};
        let code = format!("{:012}", friend_code_for(0x1234_5678));
        PlatformId::new(Platform::Ctr, &code).unwrap()
    }

    #[test]
    fn a_first_claim_binds_and_a_second_login_verifies() {
        let (signing, public) = key(1);
        let now = SystemTime::now();

        let first = Challenge::issue(id(), now);
        let sig = signing.sign(&first.signing_payload());
        assert_eq!(
            first.verify(&public, &sig.to_bytes(), None, now),
            Ok(Outcome::Claimed)
        );

        // A fresh nonce, the same key: now a returning player.
        let second = Challenge::issue(id(), now);
        assert_ne!(first.nonce, second.nonce, "nonces must not repeat");
        let sig = signing.sign(&second.signing_payload());
        assert_eq!(
            second.verify(&public, &sig.to_bytes(), Some(&public), now),
            Ok(Outcome::Returning)
        );
    }

    #[test]
    fn another_console_cannot_take_a_claimed_identity() {
        let (_, owner) = key(1);
        let (thief_signing, thief_public) = key(2);
        let now = SystemTime::now();

        let challenge = Challenge::issue(id(), now);
        // The thief signs honestly -- with the wrong key.
        let sig = thief_signing.sign(&challenge.signing_payload());
        assert_eq!(
            challenge.verify(&thief_public, &sig.to_bytes(), Some(&owner), now),
            Err(AuthError::KeyMismatch {
                identity: id().canonical()
            })
        );
    }

    /// Claiming the ID is not enough; you must hold the key you claimed with.
    #[test]
    fn the_right_key_with_the_wrong_signature_fails() {
        let (other, _) = key(9);
        let (_, public) = key(1);
        let now = SystemTime::now();
        let challenge = Challenge::issue(id(), now);
        let sig = other.sign(&challenge.signing_payload());
        assert_eq!(
            challenge.verify(&public, &sig.to_bytes(), Some(&public), now),
            Err(AuthError::BadSignature)
        );
    }

    /// A signature for `3ds:A` must not authenticate `3ds:B`.
    #[test]
    fn a_signature_does_not_transfer_between_identities() {
        use super::super::platform_id::{friend_code_for, Platform};
        let (signing, public) = key(1);
        let now = SystemTime::now();

        let other_code = format!("{:012}", friend_code_for(0x7777_7777));
        let other = PlatformId::new(Platform::Ctr, &other_code).unwrap();

        let for_a = Challenge::issue(id(), now);
        let sig = signing.sign(&for_a.signing_payload());

        // Same nonce, different identity: the payload differs, so it fails.
        let for_b = Challenge {
            identity: other,
            nonce: for_a.nonce,
            issued_at: now,
        };
        assert_eq!(
            for_b.verify(&public, &sig.to_bytes(), Some(&public), now),
            Err(AuthError::BadSignature)
        );
    }

    #[test]
    fn a_stale_challenge_is_refused() {
        let (signing, public) = key(1);
        let now = SystemTime::now();
        let challenge = Challenge::issue(id(), now);
        let sig = signing.sign(&challenge.signing_payload());
        let later = now + CHALLENGE_TTL + Duration::from_secs(1);
        assert_eq!(
            challenge.verify(&public, &sig.to_bytes(), Some(&public), later),
            Err(AuthError::Expired)
        );
    }

    #[test]
    fn malformed_input_is_refused_not_panicked_on() {
        let (_, public) = key(1);
        let now = SystemTime::now();
        let challenge = Challenge::issue(id(), now);
        assert_eq!(
            challenge.verify(&public, &[0u8; 10], Some(&public), now),
            Err(AuthError::BadSignatureLength)
        );
        assert_eq!(PublicKey::from_bytes(&[0u8; 5]), Err(AuthError::BadPublicKey));
        assert_eq!(PublicKey::from_hex("zzzz"), Err(AuthError::BadPublicKey));
    }

    #[test]
    fn fingerprints_are_stable_and_differ_between_keys() {
        let (_, a) = key(1);
        let (_, b) = key(2);
        assert_eq!(a.fingerprint(), a.fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.fingerprint().len(), 19);
    }
}
