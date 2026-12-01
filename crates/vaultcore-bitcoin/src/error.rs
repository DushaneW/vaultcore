use core::fmt;

/// Errors from `vaultcore-bitcoin`. None carry key material.
#[derive(Debug)]
#[non_exhaustive]
pub enum BitcoinError {
    /// Invalid transaction, UTXO metadata, or monetary range.
    InvalidTransaction(&'static str),
    /// Checked arithmetic or fee calculation overflowed.
    ArithmeticOverflow,
    /// A public key rust-bitcoin would not accept. Not expected in practice.
    InvalidPublicKey,

    /// A private key rust-bitcoin would not accept. Not expected in practice.
    InvalidPrivateKey,

    /// Bytes that do not decode as a transaction.
    MalformedTransaction { reason: String },

    /// The UTXOs cannot cover the outputs plus fee.
    InsufficientFunds {
        /// Sum of the UTXOs offered, in sats.
        available: u64,
        /// Outputs plus estimated fee at the point selection gave up, in sats.
        needed: u64,
    },

    /// Not P2PKH or P2WPKH (or not P2WPKH where a PSBT is involved).
    UnsupportedScriptType,

    /// A fresh signature did not verify. Means a key/UTXO mix-up, not bad luck.
    SignatureVerificationFailed,

    /// rust-bitcoin refused to compute the sighash, e.g. for an index out of range.
    SighashComputationFailed { reason: String },

    /// A path or index rejected by `vaultcore-crypto`, with its message.
    InvalidDerivation(String),

    /// A PSBT that is malformed, inconsistent, or asks for something we
    /// will not sign.
    InvalidPsbt(String),
}

impl From<vaultcore_crypto::CryptoError> for BitcoinError {
    fn from(err: vaultcore_crypto::CryptoError) -> Self {
        Self::InvalidDerivation(err.to_string())
    }
}

impl fmt::Display for BitcoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransaction(reason) => write!(f, "invalid transaction: {reason}"),
            Self::ArithmeticOverflow => write!(f, "amount or fee arithmetic overflow"),
            Self::InvalidPublicKey => write!(f, "invalid public key"),
            Self::InvalidPrivateKey => write!(f, "invalid private key"),
            Self::MalformedTransaction { reason } => {
                write!(f, "malformed transaction: {reason}")
            }
            Self::InsufficientFunds { available, needed } => write!(
                f,
                "insufficient funds: available {available} sats, needed {needed} sats"
            ),
            Self::UnsupportedScriptType => {
                write!(
                    f,
                    "unsupported script type: only P2PKH and P2WPKH can be signed"
                )
            }
            Self::SignatureVerificationFailed => {
                write!(
                    f,
                    "signature does not verify against the expected public key"
                )
            }
            Self::SighashComputationFailed { reason } => {
                write!(f, "sighash computation failed: {reason}")
            }
            Self::InvalidDerivation(reason) => write!(f, "invalid derivation: {reason}"),
            Self::InvalidPsbt(reason) => write!(f, "invalid PSBT: {reason}"),
        }
    }
}

impl std::error::Error for BitcoinError {}
