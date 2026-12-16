use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};

/// Derive a 32-byte symmetric key from the EasyTier-style network name + secret.
/// (No EasyTier kernel involved; this is our own end-to-end key.)
pub fn derive_key(network: &str, secret: &str, label: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"etfile-standalone-v1\0");
    h.update(label);
    h.update(b"\0");
    h.update(network.as_bytes());
    h.update(b"\0");
    h.update(secret.as_bytes());
    h.finalize().into()
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b
}

/// Wire format: nonce(12) || ciphertext || tag(16)
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("aead encrypt");
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 12 + 16 {
        return None;
    }
    let (nonce, ct) = blob.split_at(12);
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad,
            },
        )
        .ok()
}

pub const AAD_SIGNAL: &[u8] = b"etfile-signal-v1";
pub const AAD_FRAME: &[u8] = b"etfile-frame-v1";
pub const AAD_PUNCH: &[u8] = b"etfile-punch-v1";
pub const AAD_SERVICE: &[u8] = b"lekis-et-service-v1";
