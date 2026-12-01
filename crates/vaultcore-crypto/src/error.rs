use core::fmt;

/// Errors from `vaultcore-crypto`. None carry phrases, seeds or keys, so they
/// are safe to log.
#[derive(Debug)]
#[non_exhaustive]
pub enum CryptoError {
    /// Wrong word count, unknown word or bad checksum. The phrase is not
    /// included.
    InvalidMnemonic {
        /// Message from the `bip39` crate.
        reason: String,
    },

    /// Entropy was not 16, 20, 24, 28 or 32 bytes.
    InvalidEntropyLength {
        /// Rejected length in bytes.
        got: usize,
    },

    /// The path string did not parse.
    InvalidDerivationPath {
        /// The rejected string.
        path: String,
    },

    /// Index of 2^31 or more, or a hardened step asked of a public key.
    InvalidChildNumber {
        /// Rejected index.
        index: u32,
    },

    /// Deeper than BIP-32's 255 levels.
    DerivationDepthExceeded,

    /// Seed was not 16, 32 or 64 bytes.
    InvalidSeedLength {
        /// Rejected length in bytes.
        got: usize,
    },

    /// The derived tweak was zero or not below the curve order. BIP-32 says
    /// to move on to the next index; it happens with probability below 2^-127.
    KeyDerivationFailed,

    /// Any other `bip32` error, with its message.
    Bip32(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMnemonic { reason } => write!(f, "invalid mnemonic: {reason}"),
            Self::InvalidEntropyLength { got } => write!(
                f,
                "invalid entropy length: got {got} bytes, expected one of 16, 20, 24, 28, 32"
            ),
            Self::InvalidDerivationPath { path } => {
                write!(f, "invalid derivation path: {path:?}")
            }
            Self::InvalidChildNumber { index } => write!(
                f,
                "invalid child number: {index} (must be less than 2^31 before applying hardening)"
            ),
            Self::DerivationDepthExceeded => {
                write!(f, "derivation depth exceeded maximum of 255")
            }
            Self::InvalidSeedLength { got } => write!(
                f,
                "invalid seed length: got {got} bytes, expected 16, 32, or 64"
            ),
            Self::KeyDerivationFailed => write!(f, "key derivation failed"),
            Self::Bip32(msg) => write!(f, "bip32 error: {msg}"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<bip39::Error> for CryptoError {
    fn from(err: bip39::Error) -> Self {
        match err {
            bip39::Error::BadEntropyBitCount(bits) => Self::InvalidEntropyLength { got: bits / 8 },
            other => Self::InvalidMnemonic {
                reason: other.to_string(),
            },
        }
    }
}

impl From<bip32::Error> for CryptoError {
    fn from(err: bip32::Error) -> Self {
        match err {
            bip32::Error::Depth => Self::DerivationDepthExceeded,
            bip32::Error::Crypto => Self::KeyDerivationFailed,
            other => Self::Bip32(other.to_string()),
        }
    }
}
