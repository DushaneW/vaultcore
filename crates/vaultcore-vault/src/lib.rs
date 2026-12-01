//! Password-encrypted storage for wallet secrets.
//!
//! [`seal`] derives a key from a password with Argon2id and encrypts the
//! secret with XChaCha20-Poly1305. The blob carries everything needed to open
//! it again except the password:
//!
//! ```text
//! magic "VCV" | version (1) | m_cost u32 LE | t_cost u32 LE | p_cost u32 LE
//!             | salt (16)   | nonce (24)    | ciphertext + tag (16)
//! ```
//!
//! The whole header is authenticated as associated data, so changing the KDF
//! parameters or salt makes decryption fail instead of silently weakening the
//! stored key. A wrong password and a corrupted blob produce the same error on
//! purpose.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use core::fmt;
use zeroize::Zeroizing;

const MAGIC: &[u8; 3] = b"VCV";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 3 + 1 + 4 * 3 + SALT_LEN + NONCE_LEN;

/// Upper bounds accepted when opening, so a hostile blob cannot make the
/// caller allocate gigabytes or spin for minutes before failing.
const MAX_M_COST_KIB: u32 = 256 * 1024;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 4;

/// Argon2id cost parameters.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost_kib: u32,
    /// Passes over memory.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl KdfParams {
    /// 64 MiB, 3 passes, 1 lane: well above OWASP's Argon2id minimum and
    /// still around a second in a browser through WebAssembly.
    pub const DEFAULT: Self = Self {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// OWASP's minimum recommendation (19 MiB, 2 passes, 1 lane). [`seal`]
    /// refuses anything cheaper.
    pub const MINIMUM: Self = Self {
        m_cost_kib: 19 * 1024,
        t_cost: 2,
        p_cost: 1,
    };

    fn within_open_limits(&self) -> bool {
        self.m_cost_kib <= MAX_M_COST_KIB
            && self.t_cost <= MAX_T_COST
            && (1..=MAX_P_COST).contains(&self.p_cost)
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Errors from sealing or opening a vault.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultError {
    /// Wrong password, or the blob was modified. Deliberately not split.
    Decryption,
    /// The blob is not a vault this version understands.
    Format(&'static str),
    /// Cost parameters are below [`KdfParams::MINIMUM`] when sealing, above
    /// the opening limits, or rejected by Argon2.
    Params(&'static str),
    /// The operating system's random number generator failed.
    Random,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decryption => write!(f, "wrong password or corrupted vault"),
            Self::Format(reason) => write!(f, "invalid vault format: {reason}"),
            Self::Params(reason) => write!(f, "invalid KDF parameters: {reason}"),
            Self::Random => write!(f, "system random number generator failed"),
        }
    }
}

impl std::error::Error for VaultError {}

/// Encrypt `secret` under `password`.
pub fn seal(secret: &[u8], password: &[u8], params: KdfParams) -> Result<Vec<u8>, VaultError> {
    if params.m_cost_kib < KdfParams::MINIMUM.m_cost_kib
        || params.t_cost < KdfParams::MINIMUM.t_cost
    {
        return Err(VaultError::Params("below the minimum"));
    }
    seal_unchecked(secret, password, params)
}

fn seal_unchecked(
    secret: &[u8],
    password: &[u8],
    params: KdfParams,
) -> Result<Vec<u8>, VaultError> {
    if !params.within_open_limits() {
        return Err(VaultError::Params("above the limits accepted when opening"));
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| VaultError::Random)?;
    getrandom::getrandom(&mut nonce).map_err(|_| VaultError::Random)?;

    let mut blob = Vec::with_capacity(HEADER_LEN + secret.len() + TAG_LEN);
    blob.extend_from_slice(MAGIC);
    blob.push(VERSION);
    blob.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    blob.extend_from_slice(&params.t_cost.to_le_bytes());
    blob.extend_from_slice(&params.p_cost.to_le_bytes());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);

    let key = derive_key(password, &salt, params)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: secret,
                aad: &blob,
            },
        )
        .map_err(|_| VaultError::Decryption)?;
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Decrypt a blob produced by [`seal`].
pub fn open(blob: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let params = read_params(blob)?;
    if blob.len() < HEADER_LEN + TAG_LEN {
        return Err(VaultError::Format("too short"));
    }
    let (header, ciphertext) = blob.split_at(HEADER_LEN);
    let salt = &header[16..16 + SALT_LEN];
    let nonce: [u8; NONCE_LEN] = header[16 + SALT_LEN..]
        .try_into()
        .map_err(|_| VaultError::Format("too short"))?;

    let key = derive_key(password, salt, params)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| VaultError::Decryption)
}

/// The cost parameters a blob was sealed with, without decrypting it.
pub fn read_params(blob: &[u8]) -> Result<KdfParams, VaultError> {
    if blob.len() < HEADER_LEN {
        return Err(VaultError::Format("too short"));
    }
    if &blob[..3] != MAGIC {
        return Err(VaultError::Format("not a vault"));
    }
    if blob[3] != VERSION {
        return Err(VaultError::Format("unsupported version"));
    }
    let word = |at: usize| u32::from_le_bytes([blob[at], blob[at + 1], blob[at + 2], blob[at + 3]]);
    let params = KdfParams {
        m_cost_kib: word(4),
        t_cost: word(8),
        p_cost: word(12),
    };
    if !params.within_open_limits() {
        return Err(VaultError::Params("above the limits accepted when opening"));
    }
    Ok(params)
}

fn derive_key(
    password: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| VaultError::Params("rejected by Argon2"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|_| VaultError::Params("rejected by Argon2"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cheap parameters so the suite stays fast; seal() itself refuses these.
    const FAST: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    fn sealed(secret: &[u8], password: &[u8]) -> Vec<u8> {
        seal_unchecked(secret, password, FAST).unwrap()
    }

    #[test]
    fn round_trip() {
        let blob = sealed(b"correct horse", b"hunter2");
        assert_eq!(
            open(&blob, b"hunter2").unwrap().as_slice(),
            b"correct horse"
        );
    }

    #[test]
    fn empty_secret_round_trips() {
        let blob = sealed(b"", b"pw");
        assert!(open(&blob, b"pw").unwrap().is_empty());
    }

    #[test]
    fn wrong_password_fails() {
        let blob = sealed(b"secret", b"right");
        assert_eq!(open(&blob, b"wrong"), Err(VaultError::Decryption));
    }

    #[test]
    fn same_input_gives_different_blobs() {
        assert_ne!(sealed(b"secret", b"pw"), sealed(b"secret", b"pw"));
    }

    #[test]
    fn every_byte_is_authenticated() {
        let blob = sealed(b"secret", b"pw");
        for i in 0..blob.len() {
            let mut tampered = blob.clone();
            tampered[i] ^= 0x01;
            assert!(open(&tampered, b"pw").is_err(), "byte {i} not covered");
        }
    }

    #[test]
    fn truncation_fails() {
        let blob = sealed(b"secret", b"pw");
        for len in 0..blob.len() {
            assert!(open(&blob[..len], b"pw").is_err(), "length {len} accepted");
        }
    }

    #[test]
    fn header_layout() {
        let blob = sealed(b"abc", b"pw");
        assert_eq!(&blob[..3], b"VCV");
        assert_eq!(blob[3], 1);
        assert_eq!(blob.len(), HEADER_LEN + 3 + TAG_LEN);
        assert_eq!(read_params(&blob).unwrap(), FAST);
    }

    #[test]
    fn refuses_hostile_cost_before_running_the_kdf() {
        let mut blob = sealed(b"secret", b"pw");
        blob[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(open(&blob, b"pw"), Err(VaultError::Params(_))));
    }

    #[test]
    fn seal_enforces_minimum() {
        assert!(matches!(
            seal(b"s", b"pw", FAST),
            Err(VaultError::Params(_))
        ));
    }
}
