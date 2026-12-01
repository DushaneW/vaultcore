use bitcoin::{hashes::Hash, Amount, FeeRate, Network, OutPoint, TxOut, Txid};
use vaultcore_bitcoin::{
    psbt::{annotate_output, to_psbt},
    review::{review, Destination, Warning},
    transaction::build_transaction,
    Account, AddressKind, BitcoinError, Utxo,
};
use vaultcore_crypto::ExtendedPrivateKey;

fn account(seed: u8) -> Account {
    let master = ExtendedPrivateKey::from_seed(&[seed; 64]).unwrap();
    Account::derive(&master, AddressKind::P2wpkh, Network::Regtest, 0).unwrap()
}

fn coin(a: &Account, vout: u32, value: u64) -> Utxo {
    Utxo {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([5; 32]),
            vout,
        },
        value: Amount::from_sat(value),
        script_pubkey: a.address(false, vout).unwrap().script_pubkey(),
        change: false,
        index: vout,
    }
}

fn pay(script_owner: &Account, change: bool, index: u32, value: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey: script_owner.address(change, index).unwrap().script_pubkey(),
    }
}

fn psbt_paying(a: &Account, outputs: &[TxOut], sat_vb: u64) -> bitcoin::psbt::Psbt {
    let built = build_transaction(
        &[coin(a, 0, 100_000), coin(a, 1, 60_000)],
        outputs,
        a.address(true, 3).unwrap().script_pubkey(),
        FeeRate::from_sat_per_vb(sat_vb).unwrap(),
    )
    .unwrap();
    to_psbt(&built, a, 3).unwrap()
}

#[test]
fn plain_payment_with_change() {
    let a = account(1);
    let bob = account(2);
    let psbt = psbt_paying(&a, &[pay(&bob, false, 0, 120_000)], 3);
    let r = review(&psbt, &a).unwrap();

    assert_eq!(r.outputs[0].destination, Destination::External);
    assert_eq!(r.outputs[1].destination, Destination::Change(3));
    assert_eq!(
        r.outputs[0].address.as_deref(),
        Some(bob.address(false, 0).unwrap().to_string().as_str())
    );
    assert_eq!(r.sent, Amount::from_sat(120_000));
    assert_eq!(r.balance_change, -(120_000 + r.fee.to_sat() as i64));
    assert!(r.inputs.iter().all(|i| i.owned));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    let rate = r.fee_rate().to_sat_per_vb_floor();
    assert!((2..=3).contains(&rate), "rate {rate}");
}

#[test]
fn output_with_our_origin_is_unverified_until_derived() {
    let a = account(1);
    let bob = account(2);
    let mut psbt = psbt_paying(&a, &[pay(&bob, false, 0, 120_000)], 3);
    // Copy our change origin onto the payment output, as a malicious
    // coordinator would to make a payment look like change.
    let origin = psbt.outputs[1].bip32_derivation.clone();
    psbt.outputs[0].bip32_derivation = origin;
    assert!(matches!(
        review(&psbt, &a),
        Err(BitcoinError::InvalidPsbt(_))
    ));
}

#[test]
fn foreign_signer_sees_nothing_to_sign() {
    let a = account(1);
    let bob = account(2);
    let psbt = psbt_paying(&a, &[pay(&bob, false, 0, 120_000)], 3);
    let r = review(&psbt, &bob).unwrap();
    assert!(r.warnings.contains(&Warning::NothingToSign));
    assert!(r
        .outputs
        .iter()
        .all(|o| o.destination == Destination::External));
}

#[test]
fn flags_high_fee_rate() {
    let a = account(1);
    let bob = account(2);
    let psbt = psbt_paying(&a, &[pay(&bob, false, 0, 20_000)], 600);
    let r = review(&psbt, &a).unwrap();
    assert!(r
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::HighFeeRate { sat_per_vb } if *sat_per_vb >= 600)));
}

#[test]
fn flags_fee_larger_than_payment() {
    let a = account(1);
    let bob = account(2);
    let psbt = psbt_paying(&a, &[pay(&bob, false, 0, 1_000)], 100);
    let r = review(&psbt, &a).unwrap();
    assert!(r.warnings.contains(&Warning::FeeExceedsPayment));
}

#[test]
fn self_transfer_only_costs_the_fee() {
    let a = account(1);
    let mut psbt = psbt_paying(&a, &[pay(&a, false, 9, 50_000)], 3);
    // Without an origin a payment to our own receive address looks external.
    assert_eq!(
        review(&psbt, &a).unwrap().outputs[0].destination,
        Destination::External
    );

    annotate_output(&mut psbt, 0, &a, false, 9).unwrap();
    let r = review(&psbt, &a).unwrap();
    assert_eq!(r.outputs[0].destination, Destination::Receive(9));
    assert_eq!(r.sent, Amount::ZERO);
    assert_eq!(r.balance_change, -(r.fee.to_sat() as i64));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn annotate_refuses_a_slot_that_does_not_match() {
    let a = account(1);
    let mut psbt = psbt_paying(&a, &[pay(&a, false, 9, 50_000)], 3);
    assert!(matches!(
        annotate_output(&mut psbt, 0, &a, false, 8),
        Err(BitcoinError::InvalidPsbt(_))
    ));
    assert!(matches!(
        annotate_output(&mut psbt, 7, &a, false, 9),
        Err(BitcoinError::InvalidPsbt(_))
    ));
}
