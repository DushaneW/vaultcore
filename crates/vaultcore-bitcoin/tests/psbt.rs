use bitcoin::{
    absolute, hashes::Hash, psbt::Psbt, transaction, Amount, EcdsaSighashType, FeeRate, Network,
    OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use vaultcore_bitcoin::{
    psbt::{extract_transaction, finalize_psbt, sign_psbt, to_psbt},
    transaction::{build_transaction, sign_transaction, BuiltTransaction},
    Account, AddressKind, BitcoinError, Utxo,
};
use vaultcore_crypto::ExtendedPrivateKey;

fn account_from(seed: u8, kind: AddressKind) -> Account {
    let master = ExtendedPrivateKey::from_seed(&[seed; 64]).unwrap();
    Account::derive(&master, kind, Network::Regtest, 0).unwrap()
}

fn coin(a: &Account, vout: u32, change: bool, index: u32, value: u64) -> Utxo {
    Utxo {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([3; 32]),
            vout,
        },
        value: Amount::from_sat(value),
        script_pubkey: a.address(change, index).unwrap().script_pubkey(),
        change,
        index,
    }
}

fn recipient() -> TxOut {
    TxOut {
        value: Amount::from_sat(70_000),
        script_pubkey: account_from(200, AddressKind::P2wpkh)
            .address(false, 0)
            .unwrap()
            .script_pubkey(),
    }
}

const CHANGE_SLOT: u32 = 4;

fn built(a: &Account) -> BuiltTransaction {
    let coins = [
        coin(a, 0, false, 0, 50_000),
        coin(a, 1, true, 2, 40_000),
        coin(a, 2, false, 7, 900_000),
    ];
    build_transaction(
        &coins[..2],
        &[recipient()],
        a.address(true, CHANGE_SLOT).unwrap().script_pubkey(),
        FeeRate::from_sat_per_vb(2).unwrap(),
    )
    .unwrap()
}

#[test]
fn psbt_signing_matches_direct_signing() {
    let a = account_from(1, AddressKind::P2wpkh);
    let b = built(&a);
    assert_eq!(b.selected_utxos.len(), 2);
    assert!(b.change_index.is_some());

    let mut psbt = to_psbt(&b, &a, CHANGE_SLOT).unwrap();
    assert_eq!(sign_psbt(&mut psbt, &a).unwrap(), 2);
    finalize_psbt(&mut psbt).unwrap();
    let via_psbt = extract_transaction(psbt).unwrap();

    // RFC 6979 nonces make ECDSA deterministic, so both paths must agree byte for byte.
    let direct = sign_transaction(&b.transaction, &b.selected_utxos, &a).unwrap();
    assert_eq!(via_psbt, direct);
}

#[test]
fn survives_base64_round_trip() {
    let a = account_from(1, AddressKind::P2wpkh);
    let psbt = to_psbt(&built(&a), &a, CHANGE_SLOT).unwrap();
    let decoded: Psbt = psbt.to_string().parse().unwrap();
    assert_eq!(decoded, psbt);
}

#[test]
fn records_key_origins_for_inputs_and_change() {
    let a = account_from(1, AddressKind::P2wpkh);
    let b = built(&a);
    let psbt = to_psbt(&b, &a, CHANGE_SLOT).unwrap();
    for input in &psbt.inputs {
        let (_, (fingerprint, _)) = input.bip32_derivation.iter().next().unwrap();
        assert_eq!(fingerprint.to_bytes(), a.master_fingerprint());
        assert!(input.witness_utxo.is_some());
    }
    let change = &psbt.outputs[b.change_index.unwrap()];
    let (_, (_, path)) = change.bip32_derivation.iter().next().unwrap();
    assert_eq!(path.to_string(), format!("84'/1'/0'/1/{CHANGE_SLOT}"));
    assert!(psbt.outputs[0].bip32_derivation.is_empty());
}

#[test]
fn rejects_wrong_change_slot() {
    let a = account_from(1, AddressKind::P2wpkh);
    let err = to_psbt(&built(&a), &a, CHANGE_SLOT + 1).unwrap_err();
    assert!(matches!(err, BitcoinError::InvalidPsbt(_)));
}

#[test]
fn rejects_legacy_accounts() {
    let a = account_from(1, AddressKind::P2pkh);
    let b = built(&a);
    assert!(matches!(
        to_psbt(&b, &a, CHANGE_SLOT),
        Err(BitcoinError::UnsupportedScriptType)
    ));
}

#[test]
fn other_wallets_sign_nothing() {
    let a = account_from(1, AddressKind::P2wpkh);
    let stranger = account_from(2, AddressKind::P2wpkh);
    let mut psbt = to_psbt(&built(&a), &a, CHANGE_SLOT).unwrap();
    assert_eq!(sign_psbt(&mut psbt, &stranger).unwrap(), 0);
    assert!(psbt.inputs.iter().all(|i| i.partial_sigs.is_empty()));
}

#[test]
fn other_account_of_same_wallet_signs_nothing() {
    let master = ExtendedPrivateKey::from_seed(&[1; 64]).unwrap();
    let a = Account::derive(&master, AddressKind::P2wpkh, Network::Regtest, 0).unwrap();
    let sibling = Account::derive(&master, AddressKind::P2wpkh, Network::Regtest, 1).unwrap();
    let mut psbt = to_psbt(&built(&a), &a, CHANGE_SLOT).unwrap();
    assert_eq!(sign_psbt(&mut psbt, &sibling).unwrap(), 0);
}

#[test]
fn rejects_origin_that_derives_another_key() {
    let a = account_from(1, AddressKind::P2wpkh);
    let mut psbt = to_psbt(&built(&a), &a, CHANGE_SLOT).unwrap();
    // Keep our key, but point its origin at a different slot.
    let input = &mut psbt.inputs[0];
    let (pubkey, (fingerprint, _)) = input.bip32_derivation.pop_first().unwrap();
    let wrong = "m/84'/1'/0'/0/99".parse().unwrap();
    input.bip32_derivation.insert(pubkey, (fingerprint, wrong));
    assert!(matches!(
        sign_psbt(&mut psbt, &a),
        Err(BitcoinError::InvalidPsbt(_))
    ));
    assert!(psbt.inputs.iter().all(|i| i.partial_sigs.is_empty()));
}

#[test]
fn rejects_swapped_witness_utxo_script() {
    let a = account_from(1, AddressKind::P2wpkh);
    let mut psbt = to_psbt(&built(&a), &a, CHANGE_SLOT).unwrap();
    psbt.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey = recipient().script_pubkey;
    assert!(matches!(
        sign_psbt(&mut psbt, &a),
        Err(BitcoinError::InvalidPsbt(_))
    ));
    // The first input was fine, but nothing is written when any input fails.
    assert!(psbt.inputs[0].partial_sigs.is_empty());
}

#[test]
fn rejects_non_default_sighash() {
    let a = account_from(1, AddressKind::P2wpkh);
    let mut psbt = to_psbt(&built(&a), &a, CHANGE_SLOT).unwrap();
    psbt.inputs[0].sighash_type = Some(EcdsaSighashType::None.into());
    assert!(matches!(
        sign_psbt(&mut psbt, &a),
        Err(BitcoinError::InvalidPsbt(_))
    ));
}

#[test]
fn checks_non_witness_utxo_against_witness_utxo() {
    let a = account_from(1, AddressKind::P2wpkh);
    let b = built(&a);
    let mut psbt = to_psbt(&b, &a, CHANGE_SLOT).unwrap();

    // A previous transaction whose output 0 matches, but whose txid does not
    // match the outpoint the input spends.
    let prev = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![psbt.inputs[0].witness_utxo.clone().unwrap()],
    };
    psbt.inputs[0].non_witness_utxo = Some(prev);
    assert!(matches!(
        sign_psbt(&mut psbt, &a),
        Err(BitcoinError::InvalidPsbt(_))
    ));
}

#[test]
fn accepts_matching_non_witness_utxo() {
    let a = account_from(1, AddressKind::P2wpkh);
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(150_000),
            script_pubkey: a.address(false, 0).unwrap().script_pubkey(),
        }],
    };
    let utxo = Utxo {
        outpoint: OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        },
        value: Amount::from_sat(150_000),
        script_pubkey: a.address(false, 0).unwrap().script_pubkey(),
        change: false,
        index: 0,
    };
    let b = build_transaction(
        &[utxo],
        &[recipient()],
        a.address(true, CHANGE_SLOT).unwrap().script_pubkey(),
        FeeRate::from_sat_per_vb(2).unwrap(),
    )
    .unwrap();
    let mut psbt = to_psbt(&b, &a, CHANGE_SLOT).unwrap();
    psbt.inputs[0].non_witness_utxo = Some(funding);
    assert_eq!(sign_psbt(&mut psbt, &a).unwrap(), 1);
}

#[test]
fn finalize_and_extract_need_signatures() {
    let a = account_from(1, AddressKind::P2wpkh);
    let mut psbt = to_psbt(&built(&a), &a, CHANGE_SLOT).unwrap();
    assert!(matches!(
        finalize_psbt(&mut psbt),
        Err(BitcoinError::InvalidPsbt(_))
    ));
    assert!(matches!(
        extract_transaction(psbt),
        Err(BitcoinError::InvalidPsbt(_))
    ));
}

#[test]
fn finalizing_clears_signing_fields() {
    let a = account_from(1, AddressKind::P2wpkh);
    let mut psbt = to_psbt(&built(&a), &a, CHANGE_SLOT).unwrap();
    sign_psbt(&mut psbt, &a).unwrap();
    finalize_psbt(&mut psbt).unwrap();
    for input in &psbt.inputs {
        assert!(input.final_script_witness.is_some());
        assert!(input.partial_sigs.is_empty());
        assert!(input.bip32_derivation.is_empty());
        assert!(input.sighash_type.is_none());
    }
    // Finalizing twice is harmless.
    finalize_psbt(&mut psbt).unwrap();
}
