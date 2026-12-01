//! Bitcoin accounts, coin selection, signing and PSBTs, all offline.
//!
//! Build with [`transaction::build_transaction`], then either sign directly
//! with [`transaction::sign_transaction`] or go through [`psbt`] and
//! [`review`]. UTXO values and scripts must come from a source you trust; this
//! crate does not look at the chain. `docs/bitcoin.md` has the details.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod account;
mod bnb;
mod error;
mod fee;
mod keys;
mod paths;

pub use account::Account;
pub use error::BitcoinError;
pub use fee::{build_template_transaction, estimate_fee, PlannedInput};
pub use keys::{derive_address, to_bitcoin_private_key, to_compressed_public_key, AddressKind};
pub use paths::{account_path, address_path};

pub mod psbt;
pub mod review;
pub mod transaction;
mod utxo;
pub use utxo::{select_utxos, Utxo};
