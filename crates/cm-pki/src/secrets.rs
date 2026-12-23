use crate::PkiError;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fmt;
use std::fs;
use std::path::Path;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const VERSION_PREFIX: &str = "v1:";

/// Authenticated encryption box for secrets at rest using `XChaCha20Poly1305`
/// with a 256-bit key and a random 192-bit nonce per encryption.
#[derive(Clone)]
pub struct SecretBox {
    key: [u8; KEY_LEN],
}

impl fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBox")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl SecretBox {
    /// Generates a new [`SecretBox`] with a cryptographically random 256-bit key.
    pub fn generate() -> Self {
        let mut key = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut key);
        Self { key }
    }

    /// Constructs a [`SecretBox`] from a raw 32-byte key.
    pub fn from_key_bytes(key: [u8; KEY_LEN]) -> Self {
        Self { key }
    }

    /// Constructs a [`SecretBox`] from a base64-encoded 32-byte key.
    pub fn from_base64(encoded: &str) -> Result<Self, PkiError> {
        let decoded = BASE64_STANDARD
            .decode(encoded.trim())
            .map_err(|e| PkiError::Crypto(format!("invalid base64 master key: {e}")))?;
        if decoded.len() != KEY_LEN {
            return Err(PkiError::Crypto(format!(
                "master key must be {KEY_LEN} bytes, got {}",
                decoded.len()
            )));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&decoded);
        Ok(Self { key })
    }

    /// Loads the master key from `env_var` (base64-encoded 32-byte key) if set and non-empty,
    /// avoiding storing the master key on disk; otherwise falls back to [`SecretBox::load_or_generate`].
    pub fn load_or_generate_with_env(path: &Path, env_var: &str) -> Result<Self, PkiError> {
        if let Ok(val) = std::env::var(env_var) {
            if !val.trim().is_empty() {
                return Self::from_base64(&val);
            }
        }
        Self::load_or_generate(path)
    }

    /// Loads a base64-encoded 256-bit key from `path`, or generates and persists a new key
    /// if `path` does not exist yet.
    ///
    /// On Unix systems, newly created key files are written with mode `0600`.
    pub fn load_or_generate(path: &Path) -> Result<Self, PkiError> {
        if path.exists() {
            let encoded = fs::read_to_string(path)?;
            return Self::from_base64(&encoded);
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let secret_box = Self::generate();
        let encoded = BASE64_STANDARD.encode(secret_box.key);
        write_key_file(path, &encoded)?;
        Ok(secret_box)
    }

    /// Encrypts `plaintext` with a fresh random 192-bit nonce and returns
    /// `"v1:<base64(nonce || ciphertext)>"`.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, PkiError> {
        let cipher = XChaCha20Poly1305::new((&self.key).into());

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| PkiError::Crypto("XChaCha20Poly1305 encryption failed".to_string()))?;

        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);

        Ok(format!(
            "{VERSION_PREFIX}{}",
            BASE64_STANDARD.encode(&combined)
        ))
    }

    /// Decrypts a `"v1:<base64(nonce || ciphertext)>"` string produced by [`SecretBox::encrypt`].
    pub fn decrypt(&self, encoded: &str) -> Result<String, PkiError> {
        let b64 = encoded.strip_prefix(VERSION_PREFIX).ok_or_else(|| {
            PkiError::Crypto("unsupported or missing secret ciphertext version prefix".to_string())
        })?;

        let combined = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|e| PkiError::Crypto(format!("invalid base64 ciphertext: {e}")))?;

        if combined.len() < NONCE_LEN {
            return Err(PkiError::Crypto(
                "ciphertext payload shorter than 192-bit nonce".to_string(),
            ));
        }

        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_LEN);
        let nonce = XNonce::from_slice(nonce_bytes);
        let cipher = XChaCha20Poly1305::new((&self.key).into());

        let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|_| {
            PkiError::Crypto(
                "XChaCha20Poly1305 decryption failed (wrong key or tampered ciphertext)"
                    .to_string(),
            )
        })?;

        String::from_utf8(plaintext)
            .map_err(|e| PkiError::Crypto(format!("decrypted secret is not valid UTF-8: {e}")))
    }
}

#[cfg(unix)]
fn write_key_file(path: &Path, content: &str) -> Result<(), PkiError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(content.as_bytes())?;
    file.flush()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_key_file(path: &Path, content: &str) -> Result<(), PkiError> {
    fs::write(path, content)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn encrypt_decrypt_roundtrip_and_nonce_uniqueness() {
        let sbox = SecretBox::generate();

        let plaintexts = [
            "",
            "s3cr3t-p@ssw0rd!",
            "multi\nline\nunicode-🔐-secret-value",
        ];

        for pt in plaintexts {
            let ct1 = sbox.encrypt(pt).expect("encrypt 1");
            let ct2 = sbox.encrypt(pt).expect("encrypt 2");

            assert!(ct1.starts_with("v1:"));
            assert!(ct2.starts_with("v1:"));
            assert_ne!(
                ct1, ct2,
                "fresh random nonce must produce distinct ciphertexts"
            );

            assert_eq!(sbox.decrypt(&ct1).expect("decrypt 1"), pt);
            assert_eq!(sbox.decrypt(&ct2).expect("decrypt 2"), pt);
        }
    }

    #[test]
    fn tamper_and_wrong_key_detection() {
        let sbox = SecretBox::generate();
        let other = SecretBox::generate();

        let ct = sbox.encrypt("top-secret-db-password").expect("encrypt");

        // Wrong key fails
        assert!(matches!(other.decrypt(&ct), Err(PkiError::Crypto(_))));

        // Invalid prefix fails
        assert!(matches!(sbox.decrypt("v2:AAAA"), Err(PkiError::Crypto(_))));

        // Flipping a bit in the payload fails authentication
        let b64 = ct.strip_prefix("v1:").unwrap();
        let mut raw = BASE64_STANDARD.decode(b64).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = format!("v1:{}", BASE64_STANDARD.encode(&raw));
        assert!(matches!(sbox.decrypt(&tampered), Err(PkiError::Crypto(_))));
    }

    #[test]
    fn load_or_generate_persists_key() {
        let dir = tempdir().expect("tempdir");
        let key_path = dir.path().join("keys").join("secrets.key");

        assert!(!key_path.exists());
        let first = SecretBox::load_or_generate(&key_path).expect("generate and save key");
        assert!(key_path.exists());

        let ct = first.encrypt("persisted-secret").expect("encrypt");

        let reloaded = SecretBox::load_or_generate(&key_path).expect("reload key");
        let pt = reloaded.decrypt(&ct).expect("decrypt with reloaded key");
        assert_eq!(pt, "persisted-secret");
    }
}
