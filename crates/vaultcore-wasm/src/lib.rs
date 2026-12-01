//! WebAssembly bindings for VaultCore.
//!
//! JavaScript never sees private keys: it holds a [`Wallet`] handle, passes
//! UTXOs and recipients in, and gets PSBTs, reviews and signed transactions
//! out. Previous-output scripts are derived here from each UTXO's (change,
//! index) slot rather than accepted from the caller.

#![forbid(unsafe_code)]

use std::str::FromStr;

use bitcoin::{psbt::Psbt, Address, Amount, FeeRate, Network, OutPoint, TxOut, Txid};
use serde::{Deserialize, Serialize};
use vaultcore_bitcoin::{
    psbt, review,
    transaction::{self, SelectionStrategy},
    Account, AddressKind, BitcoinError, Utxo,
};
use vaultcore_crypto::{ExtendedPrivateKey, Mnemonic, WordCount};
use vaultcore_vault::KdfParams;
use wasm_bindgen::prelude::*;

fn js_error(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn parse_network(name: &str) -> Result<Network, JsError> {
    match name {
        "bitcoin" => Ok(Network::Bitcoin),
        "testnet" => Ok(Network::Testnet),
        "testnet4" => Ok(Network::Testnet4),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(JsError::new(&format!("unknown network {other:?}"))),
    }
}

/// Generate a new BIP-39 phrase with 12 or 24 words.
#[wasm_bindgen(js_name = generateMnemonic)]
pub fn generate_mnemonic(words: u32) -> Result<String, JsError> {
    let count = match words {
        12 => WordCount::Words12,
        24 => WordCount::Words24,
        _ => return Err(JsError::new("word count must be 12 or 24")),
    };
    let mnemonic = Mnemonic::generate(count).map_err(js_error)?;
    Ok(mnemonic.phrase().to_string())
}

/// Whether `phrase` is a valid English BIP-39 mnemonic, checksum included.
#[wasm_bindgen(js_name = validateMnemonic)]
pub fn validate_mnemonic(phrase: &str) -> bool {
    Mnemonic::from_phrase(phrase).is_ok()
}

/// Encrypt `secret` under `password` with the default Argon2id cost.
#[wasm_bindgen(js_name = sealVault)]
pub fn seal_vault(secret: &str, password: &str) -> Result<Vec<u8>, JsError> {
    vaultcore_vault::seal(secret.as_bytes(), password.as_bytes(), KdfParams::DEFAULT)
        .map_err(js_error)
}

/// Decrypt a blob from [`seal_vault`].
#[wasm_bindgen(js_name = openVault)]
pub fn open_vault(blob: &[u8], password: &str) -> Result<String, JsError> {
    let bytes = vaultcore_vault::open(blob, password.as_bytes()).map_err(js_error)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| JsError::new("vault does not hold text"))
}

/// A UTXO as JavaScript describes it. The script is derived, not supplied.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsUtxo {
    txid: String,
    vout: u32,
    value: u64,
    change: bool,
    index: u32,
}

#[derive(Deserialize)]
struct JsRecipient {
    address: String,
    value: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsBuilt {
    psbt: String,
    fee: u64,
    has_change: bool,
    strategy: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsReview {
    inputs: Vec<JsReviewedInput>,
    outputs: Vec<JsReviewedOutput>,
    fee: u64,
    sent: u64,
    balance_change: i64,
    fee_rate_sat_vb: f64,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct JsReviewedInput {
    value: u64,
    owned: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsReviewedOutput {
    address: Option<String>,
    value: u64,
    /// "external", "change" or "receive".
    destination: &'static str,
    index: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsSigned {
    hex: String,
    txid: String,
    vsize: u64,
}

/// One BIP-84 account, held inside WebAssembly memory.
#[wasm_bindgen]
pub struct Wallet {
    account: Account,
}

#[wasm_bindgen]
impl Wallet {
    /// Derive account `account` of a BIP-84 wallet from a mnemonic.
    #[wasm_bindgen(js_name = fromMnemonic)]
    pub fn from_mnemonic(
        phrase: &str,
        passphrase: &str,
        network: &str,
        account: u32,
    ) -> Result<Wallet, JsError> {
        let network = parse_network(network)?;
        let mnemonic = Mnemonic::from_phrase(phrase).map_err(js_error)?;
        let seed = mnemonic.to_seed(passphrase);
        let master = ExtendedPrivateKey::from_seed(seed.as_slice()).map_err(js_error)?;
        let account =
            Account::derive(&master, AddressKind::P2wpkh, network, account).map_err(js_error)?;
        Ok(Wallet { account })
    }

    /// Address for one slot: `change = false` for receiving.
    pub fn address(&self, change: bool, index: u32) -> Result<String, JsError> {
        Ok(self
            .account
            .address(change, index)
            .map_err(js_error)?
            .to_string())
    }

    /// Master key fingerprint as 8 hex characters.
    #[wasm_bindgen(js_name = masterFingerprint)]
    pub fn master_fingerprint(&self) -> String {
        self.account
            .master_fingerprint()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Select coins and return an unsigned PSBT with key origins.
    ///
    /// `utxos` is an array of `{ txid, vout, value, change, index }` and
    /// `recipients` an array of `{ address, value }`, values in satoshis.
    #[wasm_bindgen(js_name = createPsbt)]
    pub fn create_psbt(
        &self,
        utxos: JsValue,
        recipients: JsValue,
        fee_rate_sat_vb: u32,
        change_index: u32,
    ) -> Result<JsValue, JsError> {
        let utxos: Vec<JsUtxo> = serde_wasm_bindgen::from_value(utxos).map_err(js_error)?;
        let recipients: Vec<JsRecipient> =
            serde_wasm_bindgen::from_value(recipients).map_err(js_error)?;
        let built = self.build(&utxos, &recipients, fee_rate_sat_vb, change_index)?;
        let psbt = psbt::to_psbt(&built, &self.account, change_index).map_err(js_error)?;
        let out = JsBuilt {
            psbt: psbt.to_string(),
            fee: built.fee.to_sat(),
            has_change: built.change_index.is_some(),
            strategy: match built.selection {
                SelectionStrategy::BranchAndBound => "branch-and-bound",
                SelectionStrategy::LargestFirst => "largest-first",
            },
        };
        serde_wasm_bindgen::to_value(&out).map_err(js_error)
    }

    /// Describe a base64 PSBT from this account's point of view.
    pub fn review(&self, psbt_base64: &str) -> Result<JsValue, JsError> {
        let psbt = parse_psbt(psbt_base64)?;
        let r = review::review(&psbt, &self.account).map_err(js_error)?;
        let out = JsReview {
            // 250 sat/kwu is 1 sat/vB.
            fee_rate_sat_vb: r.fee_rate().to_sat_per_kwu() as f64 / 250.0,
            inputs: r
                .inputs
                .iter()
                .map(|i| JsReviewedInput {
                    value: i.value.to_sat(),
                    owned: i.owned,
                })
                .collect(),
            outputs: r
                .outputs
                .iter()
                .map(|o| {
                    let (destination, index) = match o.destination {
                        review::Destination::External => ("external", None),
                        review::Destination::Change(i) => ("change", Some(i)),
                        review::Destination::Receive(i) => ("receive", Some(i)),
                    };
                    JsReviewedOutput {
                        address: o.address.clone(),
                        value: o.value.to_sat(),
                        destination,
                        index,
                    }
                })
                .collect(),
            fee: r.fee.to_sat(),
            sent: r.sent.to_sat(),
            balance_change: r.balance_change,
            warnings: r.warnings.iter().map(describe_warning).collect(),
        };
        serde_wasm_bindgen::to_value(&out).map_err(js_error)
    }

    /// Sign this account's inputs, finalize, and return the raw transaction.
    #[wasm_bindgen(js_name = signAndFinalize)]
    pub fn sign_and_finalize(&self, psbt_base64: &str) -> Result<JsValue, JsError> {
        let mut psbt = parse_psbt(psbt_base64)?;
        let signed = psbt::sign_psbt(&mut psbt, &self.account).map_err(js_error)?;
        if signed == 0 {
            return Err(JsError::new("no inputs in this PSBT belong to the wallet"));
        }
        psbt::finalize_psbt(&mut psbt).map_err(js_error)?;
        let tx = psbt::extract_transaction(psbt).map_err(js_error)?;
        let out = JsSigned {
            hex: bitcoin::consensus::encode::serialize_hex(&tx),
            txid: tx.compute_txid().to_string(),
            vsize: tx.vsize() as u64,
        };
        serde_wasm_bindgen::to_value(&out).map_err(js_error)
    }
}

impl Wallet {
    fn build(
        &self,
        utxos: &[JsUtxo],
        recipients: &[JsRecipient],
        fee_rate_sat_vb: u32,
        change_index: u32,
    ) -> Result<transaction::BuiltTransaction, JsError> {
        let network = self.account.network();
        let utxos = utxos
            .iter()
            .map(|u| {
                Ok(Utxo {
                    outpoint: OutPoint {
                        txid: Txid::from_str(&u.txid).map_err(js_error)?,
                        vout: u.vout,
                    },
                    value: Amount::from_sat(u.value),
                    script_pubkey: self
                        .account
                        .address(u.change, u.index)
                        .map_err(js_error)?
                        .script_pubkey(),
                    change: u.change,
                    index: u.index,
                })
            })
            .collect::<Result<Vec<_>, JsError>>()?;
        let outputs = recipients
            .iter()
            .map(|r| {
                let address = Address::from_str(&r.address)
                    .map_err(js_error)?
                    .require_network(network)
                    .map_err(js_error)?;
                Ok(TxOut {
                    value: Amount::from_sat(r.value),
                    script_pubkey: address.script_pubkey(),
                })
            })
            .collect::<Result<Vec<_>, JsError>>()?;
        let rate = FeeRate::from_sat_per_vb(u64::from(fee_rate_sat_vb))
            .ok_or_else(|| JsError::new("fee rate out of range"))?;
        let change = self
            .account
            .address(true, change_index)
            .map_err(js_error)?
            .script_pubkey();
        transaction::build_transaction(&utxos, &outputs, change, rate).map_err(|e| match e {
            BitcoinError::InsufficientFunds { available, needed } => JsError::new(&format!(
                "insufficient funds: have {available} sats, need {needed} sats"
            )),
            other => js_error(other),
        })
    }
}

fn parse_psbt(base64: &str) -> Result<Psbt, JsError> {
    Psbt::from_str(base64.trim()).map_err(js_error)
}

fn describe_warning(w: &review::Warning) -> String {
    match w {
        review::Warning::HighFeeRate { sat_per_vb } => {
            format!("Fee rate is very high: {sat_per_vb} sat/vB")
        }
        review::Warning::FeeExceedsPayment => "Fee is larger than the amount being sent".into(),
        review::Warning::ForeignInputs { count } => {
            format!("{count} input(s) belong to another wallet")
        }
        review::Warning::NothingToSign => {
            "Nothing in this transaction belongs to the wallet".into()
        }
    }
}

// Only paths that never touch a JsValue can run natively; the rest need a
// wasm32 build.
#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon \
                           abandon abandon abandon abandon abandon about";

    #[test]
    fn generated_phrases_validate() {
        for words in [12, 24] {
            let phrase = generate_mnemonic(words).unwrap();
            assert_eq!(phrase.split(' ').count(), words as usize);
            assert!(validate_mnemonic(&phrase));
        }
        assert!(!validate_mnemonic("abandon abandon abandon"));
    }

    #[test]
    fn bip84_reference_address() {
        let wallet = Wallet::from_mnemonic(ABANDON, "", "bitcoin", 0).unwrap();
        assert_eq!(
            wallet.address(false, 0).unwrap(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(
            wallet.address(true, 0).unwrap(),
            "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"
        );
        assert_eq!(wallet.master_fingerprint(), "73c5da0a");
    }

    #[test]
    fn testnet_wallets_use_testnet_addresses() {
        let wallet = Wallet::from_mnemonic(ABANDON, "", "testnet4", 0).unwrap();
        assert!(wallet.address(false, 0).unwrap().starts_with("tb1q"));
    }
}
