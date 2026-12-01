//! BIP-32 derivation paths and child indices.
//!
//! Thin wrappers over the `bip32` types so callers get [`CryptoError`] rather
//! than the dependency's error type.
use core::fmt;
use core::str::FromStr;

use crate::error::CryptoError;

/// A parsed BIP-32 path such as `m/84'/0'/0'/0/0`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerivationPath {
    inner: bip32::DerivationPath,
}

impl DerivationPath {
    /// Parses `m/...` notation. `'` and `h` both mark a hardened step, and a
    /// bare `m` is the empty path.
    pub fn parse(path: &str) -> Result<Self, CryptoError> {
        bip32::DerivationPath::from_str(path)
            .map(|inner| Self { inner })
            .map_err(|_| CryptoError::InvalidDerivationPath {
                path: path.to_string(),
            })
    }

    /// True for the bare `m` path.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Number of steps.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Steps from the master key outward.
    pub fn iter(&self) -> impl Iterator<Item = ChildNumber> + '_ {
        self.inner.iter().map(ChildNumber)
    }

    pub(crate) fn as_bip32(&self) -> &bip32::DerivationPath {
        &self.inner
    }
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.inner)
    }
}

impl FromStr for DerivationPath {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// One step of a path, hardened or normal.
///
/// Hardened children need the parent's private key. BIP-44 hardens purpose,
/// coin and account for that reason: a leaked account xpub says nothing about
/// sibling accounts.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChildNumber(bip32::ChildNumber);

impl ChildNumber {
    /// First hardened index, 2^31.
    pub const HARDENED_FLAG: u32 = bip32::ChildNumber::HARDENED_FLAG;

    /// Hardened step, e.g. the `44'` in `m/44'`. Pass the index without the
    /// flag bit.
    pub fn hardened(index: u32) -> Result<Self, CryptoError> {
        bip32::ChildNumber::new(index, true)
            .map(Self)
            .map_err(|_| CryptoError::InvalidChildNumber { index })
    }

    /// Normal step; `index` must be below [`Self::HARDENED_FLAG`].
    pub fn normal(index: u32) -> Result<Self, CryptoError> {
        bip32::ChildNumber::new(index, false)
            .map(Self)
            .map_err(|_| CryptoError::InvalidChildNumber { index })
    }

    /// Index without the hardened bit.
    pub fn index(&self) -> u32 {
        self.0.index()
    }

    pub fn is_hardened(&self) -> bool {
        self.0.is_hardened()
    }

    pub(crate) fn as_bip32(self) -> bip32::ChildNumber {
        self.0
    }

    pub(crate) fn from_bip32(inner: bip32::ChildNumber) -> Self {
        Self(inner)
    }
}

impl fmt::Display for ChildNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_root_path() {
        let path = DerivationPath::parse("m").unwrap();
        assert!(path.is_empty());
        assert_eq!(path.len(), 0);
    }

    #[test]
    fn parses_bip44_ethereum_path() {
        let path = DerivationPath::parse("m/44'/60'/0'/0/0").unwrap();
        let steps: Vec<(u32, bool)> = path.iter().map(|c| (c.index(), c.is_hardened())).collect();
        assert_eq!(
            steps,
            [(44, true), (60, true), (0, true), (0, false), (0, false)]
        );
    }

    #[test]
    fn accepts_h_suffix_as_hardened() {
        let apostrophe = DerivationPath::parse("m/44'/0'").unwrap();
        let h_suffix = DerivationPath::parse("m/44h/0h").unwrap();
        assert_eq!(apostrophe, h_suffix);
    }

    #[test]
    fn round_trips_through_display() {
        let path = DerivationPath::parse("m/84'/0'/0'/0/12").unwrap();
        assert_eq!(path.to_string(), "m/84'/0'/0'/0/12");
    }

    #[test]
    fn rejects_missing_m_prefix() {
        assert!(DerivationPath::parse("44'/60'/0'/0/0").is_err());
    }

    #[test]
    fn rejects_garbage_segment() {
        assert!(DerivationPath::parse("m/44'/not-a-number").is_err());
    }

    #[test]
    fn rejects_empty_string() {
        assert!(DerivationPath::parse("").is_err());
    }

    #[test]
    fn child_number_rejects_out_of_range_index() {
        let too_large = ChildNumber::HARDENED_FLAG;
        assert!(ChildNumber::normal(too_large).is_err());
        assert!(ChildNumber::hardened(too_large).is_err());
    }

    #[test]
    fn child_number_accepts_max_valid_index() {
        let max_valid = ChildNumber::HARDENED_FLAG - 1;
        assert!(ChildNumber::normal(max_valid).is_ok());
        assert!(ChildNumber::hardened(max_valid).is_ok());
    }

    #[test]
    fn hardened_and_normal_with_same_index_are_distinct() {
        let hardened = ChildNumber::hardened(0).unwrap();
        let normal = ChildNumber::normal(0).unwrap();
        assert_ne!(hardened, normal);
        assert_eq!(hardened.index(), normal.index());
    }
}
