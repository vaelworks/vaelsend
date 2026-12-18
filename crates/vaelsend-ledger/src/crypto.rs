//! Caller-supplied-key payload encryption and idempotency fingerprints.
//!
//! Async payloads are encrypted with XChaCha20-Poly1305 (24-byte random
//! nonce, 32-byte caller key) before they ever reach SQLite. The
//! associated data binds each ciphertext to its notification id, app id,
//! and key id, so ciphertexts cannot be swapped between rows. Key
//! material itself is never persisted by this crate: callers retain the
//! [`PayloadKey`], store only its public `key_id` label in the ledger,
//! and resolve the key themselves (vault/KMS/env) at decrypt time.
//!
//! Idempotency fingerprints are SHA-256 (or HMAC-SHA256 when a fingerprint
//! key is configured) over a domain-separated, length-prefixed encoding
//! of the app scope and the canonical request bytes supplied by the
//! server. Only the hex digest is stored.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use sha2::{Digest, Sha256};

use crate::LedgerResult;
use crate::error::LedgerError;

/// Maximum accepted async payload plaintext size in bytes. This is far
/// above the 16 KiB notification cap and bounds what a scheduled job can
/// store; ciphertext adds a 16-byte Poly1305 tag.
pub const MAX_ASYNC_PAYLOAD_BYTES: usize = 65_536;
/// Payload key length in bytes (XChaCha20-Poly1305).
pub const PAYLOAD_KEY_BYTES: usize = 32;
/// Payload nonce length in bytes (`XChaCha20`).
pub const PAYLOAD_NONCE_BYTES: usize = 24;

const FINGERPRINT_DOMAIN: &[u8] = b"vaelsend-ledger/idempotency/v1\0";
const PAYLOAD_AAD_DOMAIN: &[u8] = b"vaelsend-ledger/payload/v1\0";

/// A caller-supplied 32-byte payload encryption key.
///
/// The key is held only in memory by the caller. `Debug` never prints key
/// material, and dropping the key overwrites its bytes.
pub struct PayloadKey([u8; PAYLOAD_KEY_BYTES]);

impl PayloadKey {
    /// Creates a key from exactly 32 bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; PAYLOAD_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Creates a key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> LedgerResult<Self> {
        if bytes.len() != PAYLOAD_KEY_BYTES {
            return Err(LedgerError::validation(
                "invalid_payload_key",
                "payload key must be exactly 32 bytes",
            ));
        }
        let mut key = [0u8; PAYLOAD_KEY_BYTES];
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// Returns the key bytes. Callers must not log the returned slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PAYLOAD_KEY_BYTES] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(&self.0)
            .expect("32-byte slice is a valid XChaCha20-Poly1305 key")
    }
}

impl Drop for PayloadKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl Clone for PayloadKey {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl std::fmt::Debug for PayloadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PayloadKey([redacted])")
    }
}

fn payload_aad(notification_id: &str, app_id: &str, key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        PAYLOAD_AAD_DOMAIN.len() + notification_id.len() + app_id.len() + key_id.len() + 24,
    );
    aad.extend_from_slice(PAYLOAD_AAD_DOMAIN);
    for part in [notification_id, app_id, key_id] {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part.as_bytes());
    }
    aad
}

/// An encrypted async payload as stored in the ledger: nonce plus
/// ciphertext (including the Poly1305 tag). Never contains plaintext.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedPayload {
    /// 24-byte `XChaCha20` nonce.
    pub nonce: Vec<u8>,
    /// Ciphertext including authentication tag.
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for EncryptedPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedPayload")
            .field("nonce_len", &self.nonce.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// Encrypts `plaintext` for `notification_id`/`app_id` under `key_id`.
pub fn encrypt_payload(
    key: &PayloadKey,
    notification_id: &str,
    app_id: &str,
    key_id: &str,
    plaintext: &[u8],
) -> LedgerResult<EncryptedPayload> {
    if plaintext.is_empty() || plaintext.len() > MAX_ASYNC_PAYLOAD_BYTES {
        return Err(LedgerError::validation(
            "invalid_payload_size",
            "payload must be between 1 byte and 64 KiB",
        ));
    }
    let mut nonce = [0u8; PAYLOAD_NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| LedgerError::Database { kind: None })?;
    let aad = payload_aad(notification_id, app_id, key_id);
    let ciphertext = key
        .cipher()
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| LedgerError::DecryptionFailed)?;
    Ok(EncryptedPayload {
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

/// Decrypts a payload produced by [`encrypt_payload`].
pub fn decrypt_payload(
    key: &PayloadKey,
    notification_id: &str,
    app_id: &str,
    key_id: &str,
    stored: &EncryptedPayload,
) -> LedgerResult<Vec<u8>> {
    if stored.nonce.len() != PAYLOAD_NONCE_BYTES || stored.ciphertext.is_empty() {
        return Err(LedgerError::DecryptionFailed);
    }
    let aad = payload_aad(notification_id, app_id, key_id);
    key.cipher()
        .decrypt(
            XNonce::from_slice(&stored.nonce),
            Payload {
                msg: &stored.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| LedgerError::DecryptionFailed)
}

/// HMAC-SHA256 built on the `sha2` crate (RFC 2104 construction).
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let mut pad = [0u8; BLOCK];
    for (i, byte) in key_block.iter().enumerate() {
        pad[i] = byte ^ 0x36;
    }
    inner.update(pad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    for (i, byte) in key_block.iter().enumerate() {
        pad[i] = byte ^ 0x5c;
    }
    outer.update(pad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn length_prefixed(parts: &[&[u8]], out: &mut Vec<u8>) {
    for part in parts {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part);
    }
}

/// Computes the stored idempotency fingerprint (lowercase hex) for one
/// app-scoped request.
///
/// With `fingerprint_key` present the result is HMAC-SHA256; otherwise it
/// is plain domain-separated SHA-256. Either way the encoding includes
/// the app id, so the same canonical request under two apps fingerprints
/// differently, and only the digest ever reaches storage.
#[must_use]
pub fn fingerprint_request(
    fingerprint_key: Option<&[u8]>,
    app_id: &str,
    canonical_request: &[u8],
) -> String {
    let mut parts: Vec<u8> = Vec::with_capacity(canonical_request.len() + 64);
    length_prefixed(&[app_id.as_bytes(), canonical_request], &mut parts);
    let digest: [u8; 32] = match fingerprint_key {
        Some(key) if !key.is_empty() => hmac_sha256(key, &[FINGERPRINT_DOMAIN, &parts]),
        _ => {
            let mut hasher = Sha256::new();
            hasher.update(FINGERPRINT_DOMAIN);
            hasher.update(&parts);
            hasher.finalize().into()
        }
    };
    hex_lower(&digest)
}

/// Lowercase hex encoding without allocating a formatter per byte.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Returns whether `value` is exactly 64 lowercase hex characters.
#[must_use]
pub fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Constant-time-ish equality for same-length fingerprint strings.
#[must_use]
pub fn fingerprints_equal(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_round_trip_and_binding() {
        let key = PayloadKey::from_bytes([7u8; 32]);
        let other = PayloadKey::from_bytes([8u8; 32]);
        let enc = encrypt_payload(&key, "n1", "app1", "k1", b"hello-scheduled").unwrap();
        assert_ne!(enc.ciphertext, b"hello-scheduled");
        assert_eq!(enc.nonce.len(), 24);
        let dec = decrypt_payload(&key, "n1", "app1", "k1", &enc).unwrap();
        assert_eq!(dec, b"hello-scheduled");
        // Wrong key, wrong binding, and tampering all fail closed.
        assert!(decrypt_payload(&other, "n1", "app1", "k1", &enc).is_err());
        assert!(decrypt_payload(&key, "n2", "app1", "k1", &enc).is_err());
        assert!(decrypt_payload(&key, "n1", "app2", "k1", &enc).is_err());
        let mut tampered = enc.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(decrypt_payload(&key, "n1", "app1", "k1", &tampered).is_err());
        // Nonces are random per encryption.
        let enc2 = encrypt_payload(&key, "n1", "app1", "k1", b"hello-scheduled").unwrap();
        assert_ne!(enc.nonce, enc2.nonce);
        assert!(!format!("{key:?}").contains("7777"));
    }

    #[test]
    fn fingerprints_are_scoped_and_keyed() {
        let plain = fingerprint_request(None, "app1", b"{}");
        assert!(is_hex64(&plain));
        assert_eq!(plain, fingerprint_request(None, "app1", b"{}"));
        assert_ne!(plain, fingerprint_request(None, "app2", b"{}"));
        assert_ne!(plain, fingerprint_request(None, "app1", b"{\"a\":1}"));
        let keyed = fingerprint_request(Some(&[9u8; 32]), "app1", b"{}");
        assert_ne!(plain, keyed);
        assert_eq!(keyed, fingerprint_request(Some(&[9u8; 32]), "app1", b"{}"));
        assert_ne!(keyed, fingerprint_request(Some(&[10u8; 32]), "app1", b"{}"));
        assert!(fingerprints_equal(&plain, &plain));
        assert!(!fingerprints_equal(&plain, &keyed));
    }

    #[test]
    fn payload_key_length_enforced() {
        assert!(PayloadKey::from_slice(&[1u8; 31]).is_err());
        assert!(PayloadKey::from_slice(&[1u8; 32]).is_ok());
        assert!(PayloadKey::from_slice(&[1u8; 33]).is_err());
    }
}
