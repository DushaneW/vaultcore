//! PSBT (BIP-174) export, signing and finalization for P2WPKH accounts.
//!
//! The flow splits work between a watch-capable coordinator and a signer:
//! [`to_psbt`] turns a [`BuiltTransaction`] into a PSBT with key origins,
//! [`sign_psbt`] adds signatures for inputs whose origins belong to the
//! account, and [`finalize_psbt`] / [`extract_transaction`] produce the
//! broadcastable transaction.
//!
//! Only P2WPKH is handled. Legacy P2PKH inputs would need the full previous
//! transaction (`non_witness_utxo`) to sign safely, which [`crate::Utxo`] does not carry.
use std::str::FromStr;

use bitcoin::{
    bip32::{DerivationPath, Fingerprint, KeySource},
    ecdsa,
    hashes::Hash,
    psbt::{Input, Psbt},
    secp256k1::{self, Message, Secp256k1},
    sighash::SighashCache,
    EcdsaSighashType, PublicKey, ScriptBuf, Transaction, TxOut, Witness,
};

use crate::{transaction::BuiltTransaction, Account, AddressKind, BitcoinError};

/// Turn a built transaction into a PSBT a signer can verify on its own.
///
/// Every input gets its `witness_utxo`, key origin and `SIGHASH_ALL`. If the
/// transaction has change, `change_slot` is the change-chain index it pays to;
/// it is checked against the output script and recorded as that output's key
/// origin, which is how a signer recognises change.
pub fn to_psbt(
    built: &BuiltTransaction,
    account: &Account,
    change_slot: u32,
) -> Result<Psbt, BitcoinError> {
    if account.kind() != AddressKind::P2wpkh {
        return Err(BitcoinError::UnsupportedScriptType);
    }
    let mut psbt = Psbt::from_unsigned_tx(built.transaction.clone())
        .map_err(|e| BitcoinError::InvalidPsbt(e.to_string()))?;

    for (input, utxo) in psbt.inputs.iter_mut().zip(&built.selected_utxos) {
        if utxo.kind()? != AddressKind::P2wpkh {
            return Err(BitcoinError::UnsupportedScriptType);
        }
        let (pubkey, origin) = slot_origin(account, utxo.change, utxo.index)?;
        if ScriptBuf::new_p2wpkh(&p2wpkh_hash(&pubkey)?) != utxo.script_pubkey {
            return Err(BitcoinError::InvalidTransaction(
                "key does not own previous output",
            ));
        }
        input.witness_utxo = Some(TxOut {
            value: utxo.value,
            script_pubkey: utxo.script_pubkey.clone(),
        });
        input.bip32_derivation.insert(pubkey, origin);
        input.sighash_type = Some(EcdsaSighashType::All.into());
    }

    if let Some(i) = built.change_index {
        annotate_output(&mut psbt, i, account, true, change_slot)?;
    }
    Ok(psbt)
}

/// Record that output `index` pays to this account's (`change`, `slot`)
/// address, after checking that it really does.
///
/// [`to_psbt`] does this for change. Call it for payments back to one of the
/// account's receive addresses so a reviewer sees them as ours.
pub fn annotate_output(
    psbt: &mut Psbt,
    index: usize,
    account: &Account,
    change: bool,
    slot: u32,
) -> Result<(), BitcoinError> {
    let (pubkey, origin) = slot_origin(account, change, slot)?;
    let expected = ScriptBuf::new_p2wpkh(&p2wpkh_hash(&pubkey)?);
    let output = psbt
        .unsigned_tx
        .output
        .get(index)
        .ok_or_else(|| BitcoinError::InvalidPsbt(format!("no output {index}")))?;
    if output.script_pubkey != expected {
        return Err(BitcoinError::InvalidPsbt(format!(
            "output {index} does not pay to the given slot"
        )));
    }
    psbt.outputs[index].bip32_derivation.insert(pubkey, origin);
    Ok(())
}

/// Sign every input whose key origin belongs to `account`. Returns how many
/// inputs were signed. Inputs from other wallets are left alone; nothing is
/// written unless every owned input signs successfully.
///
/// Before signing an input this checks that its origin derives the listed
/// public key, that the key owns `witness_utxo`, that only `SIGHASH_ALL` is
/// requested, and, when `non_witness_utxo` is present, that it agrees with
/// `witness_utxo`.
pub fn sign_psbt(psbt: &mut Psbt, account: &Account) -> Result<usize, BitcoinError> {
    if account.kind() != AddressKind::P2wpkh {
        return Err(BitcoinError::UnsupportedScriptType);
    }
    let secp = Secp256k1::new();
    let tx = psbt.unsigned_tx.clone();
    let mut cache = SighashCache::new(&tx);
    let mut signatures = Vec::new();

    for (i, input) in psbt.inputs.iter().enumerate() {
        let Some((pubkey, change, index)) = owned_slot(account, &input.bip32_derivation)? else {
            continue;
        };
        if let Some(requested) = input.sighash_type {
            if requested.ecdsa_hash_ty() != Ok(EcdsaSighashType::All) {
                return Err(BitcoinError::InvalidPsbt(format!(
                    "input {i} requests sighash {requested}, only ALL is signed"
                )));
            }
        }
        let prev = previous_output(&tx, i, input)?;
        if ScriptBuf::new_p2wpkh(&p2wpkh_hash(&pubkey)?) != prev.script_pubkey {
            return Err(BitcoinError::InvalidPsbt(format!(
                "input {i}: key does not own witness_utxo"
            )));
        }
        let digest = cache
            .p2wpkh_signature_hash(i, &prev.script_pubkey, prev.value, EcdsaSighashType::All)
            .map_err(|e| BitcoinError::SighashComputationFailed {
                reason: e.to_string(),
            })?;
        let key = account.signing_key(change, index)?;
        let message = Message::from_digest(digest.to_byte_array());
        let signature = secp.sign_ecdsa(&message, &key.inner);
        secp.verify_ecdsa(&message, &signature, &pubkey)
            .map_err(|_| BitcoinError::SignatureVerificationFailed)?;
        signatures.push((i, pubkey, ecdsa::Signature::sighash_all(signature)));
    }

    let count = signatures.len();
    for (i, pubkey, signature) in signatures {
        psbt.inputs[i]
            .partial_sigs
            .insert(PublicKey::new(pubkey), signature);
    }
    Ok(count)
}

/// Move each P2WPKH input's signature into its final witness and drop the
/// fields BIP-174 says a finalizer clears. Already finalized inputs are kept.
pub fn finalize_psbt(psbt: &mut Psbt) -> Result<(), BitcoinError> {
    let mut witnesses = Vec::with_capacity(psbt.inputs.len());
    for (i, input) in psbt.inputs.iter().enumerate() {
        if input.final_script_witness.is_some() {
            witnesses.push(None);
            continue;
        }
        let mut sigs = input.partial_sigs.iter();
        let (Some((pubkey, signature)), None) = (sigs.next(), sigs.next()) else {
            return Err(BitcoinError::InvalidPsbt(format!(
                "input {i} needs exactly one signature to finalize"
            )));
        };
        let prev = input
            .witness_utxo
            .as_ref()
            .ok_or_else(|| BitcoinError::InvalidPsbt(format!("input {i} has no witness_utxo")))?;
        let hash = pubkey
            .wpubkey_hash()
            .map_err(|_| BitcoinError::InvalidPublicKey)?;
        if ScriptBuf::new_p2wpkh(&hash) != prev.script_pubkey {
            return Err(BitcoinError::InvalidPsbt(format!(
                "input {i}: signature key does not own witness_utxo"
            )));
        }
        witnesses.push(Some(Witness::from_slice(&[
            signature.to_vec(),
            pubkey.to_bytes(),
        ])));
    }
    for (input, witness) in psbt.inputs.iter_mut().zip(witnesses) {
        if let Some(witness) = witness {
            input.final_script_witness = Some(witness);
            input.partial_sigs.clear();
            input.bip32_derivation.clear();
            input.sighash_type = None;
        }
    }
    Ok(())
}

/// Extract the network transaction from a finalized PSBT.
///
/// Refuses fee rates above rust-bitcoin's default absurd-fee limit
/// (25,000 sat/vB), which almost always means a mistake in the amounts.
pub fn extract_transaction(psbt: Psbt) -> Result<Transaction, BitcoinError> {
    if psbt.inputs.iter().any(|i| i.final_script_witness.is_none()) {
        return Err(BitcoinError::InvalidPsbt(
            "not every input is finalized".into(),
        ));
    }
    psbt.extract_tx()
        .map_err(|e| BitcoinError::InvalidPsbt(e.to_string()))
}

/// The input's previous output, cross-checked against the full previous
/// transaction when the PSBT carries one.
pub(crate) fn previous_output<'a>(
    tx: &Transaction,
    i: usize,
    input: &'a Input,
) -> Result<&'a TxOut, BitcoinError> {
    let prev = input
        .witness_utxo
        .as_ref()
        .ok_or_else(|| BitcoinError::InvalidPsbt(format!("input {i} has no witness_utxo")))?;
    if let Some(full) = &input.non_witness_utxo {
        let outpoint = tx.input[i].previous_output;
        let matches = full.compute_txid() == outpoint.txid
            && full.output.get(outpoint.vout as usize) == Some(prev);
        if !matches {
            return Err(BitcoinError::InvalidPsbt(format!(
                "input {i}: non_witness_utxo disagrees with witness_utxo"
            )));
        }
    }
    Ok(prev)
}

/// Find the key origin in `origins` that belongs to `account`, check that it
/// derives the listed key, and return that key with its (change, index) slot.
///
/// Origins with another fingerprint, or under another account of the same
/// wallet, are not ours and yield `None`. An origin that claims to be ours but
/// derives a different key is an error rather than a skip: it means the PSBT
/// was built wrong or tampered with.
pub(crate) fn owned_slot(
    account: &Account,
    origins: &std::collections::BTreeMap<secp256k1::PublicKey, KeySource>,
) -> Result<Option<(secp256k1::PublicKey, bool, u32)>, BitcoinError> {
    let ours = Fingerprint::from(account.master_fingerprint());
    let account_path =
        crate::account_path(account.kind(), account.network(), account.account_number())?;
    let prefix = to_bitcoin_path(&account_path.to_string())?;

    for (pubkey, (fingerprint, path)) in origins {
        if *fingerprint != ours || path.len() != prefix.len() + 2 {
            continue;
        }
        if path[..prefix.len()] != prefix[..] {
            continue;
        }
        let (change, index) = match (path[prefix.len()], path[prefix.len() + 1]) {
            (
                bitcoin::bip32::ChildNumber::Normal { index: c },
                bitcoin::bip32::ChildNumber::Normal { index: i },
            ) if c <= 1 => (c == 1, i),
            _ => continue,
        };
        let (derived, _) = slot_origin(account, change, index)?;
        if derived != *pubkey {
            return Err(BitcoinError::InvalidPsbt(format!(
                "key origin {path} does not derive the listed public key"
            )));
        }
        return Ok(Some((derived, change, index)));
    }
    Ok(None)
}

/// Public key and PSBT key origin for one address slot.
pub(crate) fn slot_origin(
    account: &Account,
    change: bool,
    index: u32,
) -> Result<(secp256k1::PublicKey, KeySource), BitcoinError> {
    let bytes = account
        .address_private_key(change, index)?
        .public_key()
        .to_bytes();
    let pubkey =
        secp256k1::PublicKey::from_slice(&bytes).map_err(|_| BitcoinError::InvalidPublicKey)?;
    let path = to_bitcoin_path(&account.derivation_path(change, index)?.to_string())?;
    Ok((
        pubkey,
        (Fingerprint::from(account.master_fingerprint()), path),
    ))
}

fn to_bitcoin_path(path: &str) -> Result<DerivationPath, BitcoinError> {
    DerivationPath::from_str(path).map_err(|e| BitcoinError::InvalidDerivation(e.to_string()))
}

fn p2wpkh_hash(pubkey: &secp256k1::PublicKey) -> Result<bitcoin::WPubkeyHash, BitcoinError> {
    PublicKey::new(*pubkey)
        .wpubkey_hash()
        .map_err(|_| BitcoinError::InvalidPublicKey)
}
