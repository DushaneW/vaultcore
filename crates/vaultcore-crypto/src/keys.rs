//! BIP-32 extended keys over `bip32::XPrv` and `bip32::XPub`.
//!
//! The private scalar is zeroized on drop by `k256`'s `SigningKey`; the chain
//! code is a plain array and is not. `ExtendedPrivateKey` is not `Clone`:
//! derive children from a reference instead of copying the parent.
use zeroize::Zeroizing;

use crate::derivation::{ChildNumber, DerivationPath};
use crate::error::CryptoError;

/// Private key with its chain code and BIP-32 metadata.
pub struct ExtendedPrivateKey {
    inner: bip32::XPrv,
}

impl core::fmt::Debug for ExtendedPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The chain code is hidden as well: together with the xpub and any
        // non-hardened child private key it recovers this key.
        f.debug_struct("ExtendedPrivateKey")
            .field("depth", &self.depth())
            .field("parent_fingerprint", &self.parent_fingerprint())
            .field("child_number", &self.child_number())
            .field("private_key", &"<redacted>")
            .field("chain_code", &"<redacted>")
            .finish()
    }
}

impl ExtendedPrivateKey {
    /// Master key from a 16, 32 or 64-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        if ![16, 32, 64].contains(&seed.len()) {
            return Err(CryptoError::InvalidSeedLength { got: seed.len() });
        }
        let inner = bip32::XPrv::new(seed)?;
        Ok(Self { inner })
    }

    /// Master key from `seed`, then down `path`.
    pub fn derive(seed: &[u8], path: &DerivationPath) -> Result<Self, CryptoError> {
        Self::from_seed(seed)?.derive_path(path)
    }

    pub fn derive_child(&self, child: ChildNumber) -> Result<Self, CryptoError> {
        let inner = self.inner.derive_child(child.as_bip32())?;
        Ok(Self { inner })
    }

    pub fn derive_path(&self, path: &DerivationPath) -> Result<Self, CryptoError> {
        let mut current = self.inner.clone();
        for child in path.as_bip32().iter() {
            current = current.derive_child(child)?;
        }
        Ok(Self { inner: current })
    }

    pub fn public_key(&self) -> ExtendedPublicKey {
        ExtendedPublicKey {
            inner: self.inner.public_key(),
        }
    }

    /// The 32-byte private scalar, zeroized when dropped.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.inner.to_bytes())
    }

    /// 0 for the master key.
    pub fn depth(&self) -> u8 {
        self.inner.attrs().depth
    }

    /// Step that produced this key from its parent; meaningless at depth 0.
    pub fn child_number(&self) -> ChildNumber {
        ChildNumber::from_bip32(self.inner.attrs().child_number)
    }

    /// First 4 bytes of HASH160 of the parent's public key; zero for the master.
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.inner.attrs().parent_fingerprint
    }

    pub fn chain_code(&self) -> [u8; 32] {
        self.inner.attrs().chain_code
    }
}

/// Public key with its chain code. Only non-hardened children can be derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedPublicKey {
    inner: bip32::XPub,
}

impl ExtendedPublicKey {
    /// Hardened steps fail with [`CryptoError::InvalidChildNumber`].
    pub fn derive_child(&self, child: ChildNumber) -> Result<Self, CryptoError> {
        if child.is_hardened() {
            return Err(CryptoError::InvalidChildNumber {
                index: child.index(),
            });
        }
        let inner = self.inner.derive_child(child.as_bip32())?;
        Ok(Self { inner })
    }

    /// 33-byte compressed public key.
    pub fn to_bytes(&self) -> [u8; 33] {
        self.inner.to_bytes()
    }

    /// First 4 bytes of HASH160 of this key.
    pub fn fingerprint(&self) -> [u8; 4] {
        self.inner.fingerprint()
    }

    pub fn depth(&self) -> u8 {
        self.inner.attrs().depth
    }

    pub fn chain_code(&self) -> [u8; 32] {
        self.inner.attrs().chain_code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Official BIP-32 vectors are in tests/bip32_vectors.rs.
    const TEST_SEED: [u8; 64] = [0x42; 64];

    #[test]
    fn master_key_has_depth_zero() {
        let master = ExtendedPrivateKey::from_seed(&TEST_SEED).unwrap();
        assert_eq!(master.depth(), 0);
        assert_eq!(master.parent_fingerprint(), [0u8; 4]);
    }

    #[test]
    fn rejects_invalid_seed_length() {
        let bad_seed = [0u8; 17];
        assert!(matches!(
            ExtendedPrivateKey::from_seed(&bad_seed),
            Err(CryptoError::InvalidSeedLength { got: 17 })
        ));
    }

    #[test]
    fn accepts_all_three_valid_seed_lengths() {
        for len in [16, 32, 64] {
            let seed = vec![0x11u8; len];
            assert!(ExtendedPrivateKey::from_seed(&seed).is_ok());
        }
    }

    #[test]
    fn derive_path_matches_manual_child_derivation() {
        let master = ExtendedPrivateKey::from_seed(&TEST_SEED).unwrap();
        let via_path = master
            .derive_path(&DerivationPath::parse("m/44'/0'").unwrap())
            .unwrap();

        let via_manual = master
            .derive_child(ChildNumber::hardened(44).unwrap())
            .unwrap()
            .derive_child(ChildNumber::hardened(0).unwrap())
            .unwrap();

        assert_eq!(
            via_path.to_bytes().as_slice(),
            via_manual.to_bytes().as_slice()
        );
        assert_eq!(via_path.chain_code(), via_manual.chain_code());
        assert_eq!(via_path.depth(), 2);
    }

    #[test]
    fn public_key_derivation_matches_private_key_derivation() {
        let master = ExtendedPrivateKey::from_seed(&TEST_SEED).unwrap();
        let child_priv = master
            .derive_child(ChildNumber::normal(5).unwrap())
            .unwrap();

        let child_pub_via_parent_pub = master
            .public_key()
            .derive_child(ChildNumber::normal(5).unwrap())
            .unwrap();

        assert_eq!(
            child_priv.public_key().to_bytes(),
            child_pub_via_parent_pub.to_bytes()
        );
    }

    #[test]
    fn public_key_cannot_derive_hardened_child() {
        let master = ExtendedPrivateKey::from_seed(&TEST_SEED).unwrap();
        let result = master
            .public_key()
            .derive_child(ChildNumber::hardened(0).unwrap());
        assert!(matches!(
            result,
            Err(CryptoError::InvalidChildNumber { index: 0 })
        ));
    }

    #[test]
    fn different_seeds_produce_different_master_keys() {
        let a = ExtendedPrivateKey::from_seed(&[0x01; 64]).unwrap();
        let b = ExtendedPrivateKey::from_seed(&[0x02; 64]).unwrap();
        assert_ne!(a.to_bytes().as_slice(), b.to_bytes().as_slice());
    }

    #[test]
    fn debug_output_redacts_private_key_and_chain_code() {
        let master = ExtendedPrivateKey::from_seed(&TEST_SEED).unwrap();
        let debug_output = format!("{master:?}");
        assert!(debug_output.contains("<redacted>"));
        assert!(!debug_output.contains(&hex::encode(*master.to_bytes())));
        assert!(!debug_output.contains(&hex::encode(master.chain_code())));
    }

    #[test]
    fn fingerprint_becomes_next_parent_fingerprint() {
        let master = ExtendedPrivateKey::from_seed(&TEST_SEED).unwrap();
        let child = master
            .derive_child(ChildNumber::normal(0).unwrap())
            .unwrap();
        assert_eq!(
            child.parent_fingerprint(),
            master.public_key().fingerprint()
        );
    }
}
