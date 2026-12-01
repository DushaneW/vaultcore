//! BIP-39 mnemonics and BIP-32 key derivation, independent of any chain.
//!
//! The cryptography comes from the `bip39` crate (wordlists, PBKDF2 seed
//! derivation) and the `bip32` crate on top of RustCrypto's `k256`. This crate
//! puts them behind one error type and hands out secrets in
//! [`zeroize::Zeroizing`] buffers. Bitcoin-specific code is in
//! `vaultcore-bitcoin`.

mod derivation;
mod error;
mod keys;
mod mnemonic;

pub use derivation::{ChildNumber, DerivationPath};
pub use error::CryptoError;
pub use keys::{ExtendedPrivateKey, ExtendedPublicKey};
pub use mnemonic::{Mnemonic, WordCount};
