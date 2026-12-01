//! BIP-39 phrases over the `bip39` crate, English wordlist only.
use bip39::Language;
use zeroize::Zeroizing;

use crate::error::CryptoError;

pub use bip39::WordCount;

/// A phrase that passed BIP-39 validation.
///
/// Deliberately not `Debug`. The inner `bip39::Mnemonic` is not zeroized on
/// drop: that needs `bip39`'s `zeroize` feature, which pulls in a
/// `zeroize_derive` requiring Rust 1.85, above this workspace's 1.75 MSRV.
/// Phrases and seeds returned from here are zeroized.
pub struct Mnemonic {
    inner: bip39::Mnemonic,
}

impl Mnemonic {
    /// New phrase from OS randomness: 128 bits of entropy for 12 words, 256
    /// for 24.
    pub fn generate(word_count: WordCount) -> Result<Self, CryptoError> {
        let inner = bip39::Mnemonic::generate_in(Language::English, word_count)?;
        Ok(Self { inner })
    }

    /// Checks word count, wordlist and checksum after NFKD normalization.
    pub fn from_phrase(phrase: &str) -> Result<Self, CryptoError> {
        let inner = bip39::Mnemonic::parse_in(Language::English, phrase)?;
        Ok(Self { inner })
    }

    pub fn word_count(&self) -> usize {
        self.inner.word_count()
    }

    /// Space-separated words, zeroized when dropped.
    pub fn phrase(&self) -> Zeroizing<String> {
        Zeroizing::new(self.inner.to_string())
    }

    /// 64-byte seed via PBKDF2-HMAC-SHA512. Every passphrase, mistyped ones
    /// included, gives a valid and different wallet.
    pub fn to_seed(&self, passphrase: &str) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.inner.to_seed(passphrase))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon \
                           abandon abandon abandon abandon abandon about";

    #[test]
    fn generate_produces_requested_word_count() {
        for (word_count, expected) in [
            (WordCount::Words12, 12),
            (WordCount::Words15, 15),
            (WordCount::Words18, 18),
            (WordCount::Words21, 21),
            (WordCount::Words24, 24),
        ] {
            let mnemonic = Mnemonic::generate(word_count).unwrap();
            assert_eq!(mnemonic.word_count(), expected);
        }
    }

    #[test]
    fn generated_mnemonics_differ() {
        let a = Mnemonic::generate(WordCount::Words12).unwrap();
        let b = Mnemonic::generate(WordCount::Words12).unwrap();
        assert_ne!(*a.phrase(), *b.phrase());
    }

    #[test]
    fn round_trips_through_phrase() {
        let generated = Mnemonic::generate(WordCount::Words24).unwrap();
        let phrase = generated.phrase();
        let parsed = Mnemonic::from_phrase(&phrase).unwrap();
        assert_eq!(*parsed.phrase(), *phrase);
    }

    #[test]
    fn rejects_bad_checksum() {
        assert!(Mnemonic::from_phrase(ABANDON).is_ok());
        // Every word is real, but "zoo" breaks the checksum.
        let bogus = ABANDON.replace("about", "zoo");
        assert!(matches!(
            Mnemonic::from_phrase(&bogus),
            Err(CryptoError::InvalidMnemonic { .. })
        ));
    }

    #[test]
    fn rejects_unknown_word() {
        let bad = ABANDON.replacen("abandon", "notaword", 1);
        assert!(matches!(
            Mnemonic::from_phrase(&bad),
            Err(CryptoError::InvalidMnemonic { .. })
        ));
    }

    #[test]
    fn rejects_wrong_word_count() {
        assert!(matches!(
            Mnemonic::from_phrase("abandon abandon abandon"),
            Err(CryptoError::InvalidMnemonic { .. })
        ));
    }

    #[test]
    fn different_passphrases_yield_different_seeds() {
        let mnemonic = Mnemonic::from_phrase(ABANDON).unwrap();
        assert_ne!(*mnemonic.to_seed(""), *mnemonic.to_seed("TREZOR"));
    }
}
