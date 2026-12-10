//! Encryption at rest with AES-256-GCM, keyed by `MILD_ENCRYPTION_KEY`.
//!
//! The key is 32 random bytes in base64, e.g. from `openssl rand -base64 32`. It lives in the
//! environment, never in the database: a database dump alone cannot decrypt anything.
//!
//! Sealed values look like `v1:<base64url(nonce || ciphertext)>` with a fresh random 96-bit nonce
//! each time. Callers pass "associated data" naming what is sealed (e.g. the signing key id), so
//! a ciphertext copied to another row does not decrypt.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};

/// Environment variable holding the encryption key.
pub const ENCRYPTION_KEY_ENV: &str = "MILD_ENCRYPTION_KEY";
/// Environment variable holding the previous encryption key while it is being rotated.
pub const PREVIOUS_ENCRYPTION_KEY_ENV: &str = "MILD_PREVIOUS_ENCRYPTION_KEY";

const VERSION: &str = "v1:";
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The key is not 32 bytes of base64.
    InvalidKey,
    /// Not a sealed value, or it was made with another key or for something else.
    Decrypt,
    /// The operating system could not provide randomness.
    Random,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => write!(
                f,
                "{ENCRYPTION_KEY_ENV} must be 32 bytes in base64 (openssl rand -base64 32)"
            ),
            Self::Decrypt => {
                f.write_str("cannot decrypt: wrong key, wrong data or not a sealed value")
            }
            Self::Random => f.write_str("no system randomness"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// A 256-bit AES-GCM key. Its `Debug` output never shows the key.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionKey([u8; 32]);

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncryptionKey(..)")
    }
}

impl EncryptionKey {
    /// Parses 32 bytes written in base64 (standard or URL-safe, padded or not).
    pub fn from_base64(value: &str) -> Result<Self, CryptoError> {
        let value = value.trim();
        let bytes = [&STANDARD, &URL_SAFE, &URL_SAFE_NO_PAD]
            .iter()
            .find_map(|engine| engine.decode(value).ok())
            .or_else(|| {
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(value)
                    .ok()
            })
            .ok_or(CryptoError::InvalidKey)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self(key))
    }

    /// The key in `MILD_ENCRYPTION_KEY`; `Ok(None)` when it is not set.
    pub fn from_env() -> Result<Option<Self>, CryptoError> {
        Self::from_env_var(ENCRYPTION_KEY_ENV)
    }

    /// The key in `MILD_PREVIOUS_ENCRYPTION_KEY` (set only while rotating the key);
    /// `Ok(None)` when it is not set.
    pub fn previous_from_env() -> Result<Option<Self>, CryptoError> {
        Self::from_env_var(PREVIOUS_ENCRYPTION_KEY_ENV)
    }

    fn from_env_var(name: &str) -> Result<Option<Self>, CryptoError> {
        match std::env::var(name) {
            Ok(value) if !value.trim().is_empty() => Self::from_base64(&value).map(Some),
            _ => Ok(None),
        }
    }

    /// A new random key.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|_| CryptoError::Random)?;
        Ok(Self(key))
    }

    /// The key in standard base64, for storing it in the environment.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    /// A key from 32 raw bytes.
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `nonce || ciphertext` of `plaintext`, bound to `associated_data`.
    pub(crate) fn seal(
        &self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
        let ciphertext = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::Decrypt)?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    /// Opens what [`seal`](Self::seal) made with the same key and associated data.
    pub(crate) fn open(
        &self,
        sealed: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if sealed.len() < NONCE_LEN + 16 {
            return Err(CryptoError::Decrypt);
        }
        let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Decrypt)?;
        self.cipher()
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::Decrypt)
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(&Key::<Aes256Gcm>::from(self.0))
    }

    /// Encrypts `plaintext`, bound to `associated_data`.
    pub fn encrypt(&self, plaintext: &[u8], associated_data: &[u8]) -> Result<String, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
        let ciphertext = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::Decrypt)?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&ciphertext);
        Ok(format!("{VERSION}{}", URL_SAFE_NO_PAD.encode(sealed)))
    }

    /// Decrypts a value made by [`encrypt`](Self::encrypt) with the same key and associated data.
    pub fn decrypt(&self, sealed: &str, associated_data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let encoded = sealed.strip_prefix(VERSION).ok_or(CryptoError::Decrypt)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| CryptoError::Decrypt)?;
        if bytes.len() < NONCE_LEN + 16 {
            return Err(CryptoError::Decrypt);
        }
        let (nonce, ciphertext) = bytes.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Decrypt)?;
        self.cipher()
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_detection() {
        let key = EncryptionKey::generate().unwrap();
        let sealed = key.encrypt(b"secret", b"signing-key:abc").unwrap();
        assert!(sealed.starts_with("v1:"));
        assert_eq!(key.decrypt(&sealed, b"signing-key:abc").unwrap(), b"secret");
        // Different associated data, another key, or a changed byte: refused.
        assert_eq!(
            key.decrypt(&sealed, b"signing-key:xyz"),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(
            EncryptionKey::generate()
                .unwrap()
                .decrypt(&sealed, b"signing-key:abc"),
            Err(CryptoError::Decrypt)
        );
        let mut tampered = sealed.clone().into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            key.decrypt(std::str::from_utf8(&tampered).unwrap(), b"signing-key:abc"),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(key.decrypt("plain text", b""), Err(CryptoError::Decrypt));
    }

    #[test]
    fn nonces_are_fresh() {
        let key = EncryptionKey::generate().unwrap();
        assert_ne!(
            key.encrypt(b"same", b"").unwrap(),
            key.encrypt(b"same", b"").unwrap()
        );
    }

    #[test]
    fn keys_parse_from_base64_only_at_32_bytes() {
        let key = EncryptionKey::generate().unwrap();
        assert_eq!(EncryptionKey::from_base64(&key.to_base64()).unwrap(), key);
        assert_eq!(
            EncryptionKey::from_base64(&URL_SAFE_NO_PAD.encode(key.0)).unwrap(),
            key
        );
        assert_eq!(
            EncryptionKey::from_base64("c2hvcnQ="),
            Err(CryptoError::InvalidKey)
        );
        assert_eq!(
            EncryptionKey::from_base64("not base64!"),
            Err(CryptoError::InvalidKey)
        );
        assert_eq!(format!("{key:?}"), "EncryptionKey(..)");
    }
}
