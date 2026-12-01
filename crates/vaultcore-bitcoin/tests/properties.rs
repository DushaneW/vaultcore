//! Invariants of building and signing over randomly generated wallets.
use std::sync::OnceLock;

use bitcoin::{hashes::Hash, Amount, FeeRate, Network, OutPoint, ScriptBuf, TxOut, Txid};
use proptest::prelude::*;
use vaultcore_bitcoin::{
    build_template_transaction, estimate_fee, transaction::*, Account, AddressKind, BitcoinError,
    PlannedInput, Utxo,
};
use vaultcore_crypto::ExtendedPrivateKey;

const SLOTS: u32 = 12;

struct Fixture {
    account: Account,
    receive: Vec<ScriptBuf>,
    change: ScriptBuf,
    foreign: ScriptBuf,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let master = ExtendedPrivateKey::from_seed(&[9; 64]).unwrap();
        let account = Account::derive(&master, AddressKind::P2wpkh, Network::Regtest, 0).unwrap();
        let receive = (0..SLOTS)
            .map(|i| account.address(false, i).unwrap().script_pubkey())
            .collect();
        let change = account.address(true, 0).unwrap().script_pubkey();
        let other = ExtendedPrivateKey::from_seed(&[10; 64]).unwrap();
        let foreign = Account::derive(&other, AddressKind::P2wpkh, Network::Regtest, 0)
            .unwrap()
            .address(false, 0)
            .unwrap()
            .script_pubkey();
        Fixture {
            account,
            receive,
            change,
            foreign,
        }
    })
}

fn utxos(values: &[u64]) -> Vec<Utxo> {
    let f = fixture();
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let index = i as u32;
            Utxo {
                outpoint: OutPoint {
                    txid: Txid::from_byte_array([index as u8 + 1; 32]),
                    vout: index,
                },
                value: Amount::from_sat(*v),
                script_pubkey: f.receive[i].clone(),
                change: false,
                index,
            }
        })
        .collect()
}

fn wallet() -> impl Strategy<Value = (Vec<u64>, Vec<u64>, u64)> {
    (
        prop::collection::vec(1_000u64..5_000_000, 1..SLOTS as usize),
        prop::collection::vec(1_000u64..2_000_000, 1..4),
        1u64..200,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn built_transactions_balance((coins, sends, sat_vb) in wallet()) {
        let f = fixture();
        let rate = FeeRate::from_sat_per_vb(sat_vb).unwrap();
        let outputs: Vec<TxOut> = sends
            .iter()
            .map(|v| TxOut { value: Amount::from_sat(*v), script_pubkey: f.foreign.clone() })
            .collect();
        let pool = utxos(&coins);
        let built = match build_transaction(&pool, &outputs, f.change.clone(), rate) {
            Ok(b) => b,
            Err(BitcoinError::InsufficientFunds { .. }) => return Ok(()),
            Err(e) => return Err(TestCaseError::fail(format!("{e}"))),
        };
        let tx = &built.transaction;

        // Recipients come first, unchanged and in order.
        prop_assert_eq!(&tx.output[..outputs.len()], &outputs[..]);
        prop_assert_eq!(tx.input.len(), built.selected_utxos.len());

        let total_in: u64 = built.selected_utxos.iter().map(|u| u.value.to_sat()).sum();
        let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        prop_assert_eq!(built.fee.to_sat(), total_in - total_out);

        let planned: Vec<PlannedInput> = built
            .selected_utxos
            .iter()
            .map(|u| PlannedInput { kind: u.kind().unwrap() })
            .collect();
        let floor = estimate_fee(&planned, &tx.output, rate).unwrap();
        prop_assert!(built.fee >= floor, "fee {} below estimate {}", built.fee, floor);

        match built.change_index {
            Some(i) => {
                prop_assert_eq!(i, outputs.len());
                prop_assert_eq!(tx.output.len(), outputs.len() + 1);
                prop_assert!(tx.output[i].value >= f.change.minimal_non_dust());
            }
            None => prop_assert_eq!(tx.output.len(), outputs.len()),
        }
        if built.selection == SelectionStrategy::BranchAndBound {
            prop_assert_eq!(built.change_index, None);
        }

        let mut seen = std::collections::HashSet::new();
        for u in &built.selected_utxos {
            prop_assert!(seen.insert(u.outpoint));
            prop_assert!(pool.contains(u));
        }
    }

    #[test]
    fn signed_size_never_exceeds_the_estimate((coins, sends, sat_vb) in wallet()) {
        let f = fixture();
        let rate = FeeRate::from_sat_per_vb(sat_vb).unwrap();
        let outputs: Vec<TxOut> = sends
            .iter()
            .map(|v| TxOut { value: Amount::from_sat(*v), script_pubkey: f.foreign.clone() })
            .collect();
        let Ok(built) = build_transaction(&utxos(&coins), &outputs, f.change.clone(), rate) else {
            return Ok(());
        };
        let signed = sign_transaction(&built.transaction, &built.selected_utxos, &f.account).unwrap();
        let planned: Vec<PlannedInput> = built
            .selected_utxos
            .iter()
            .map(|_| PlannedInput { kind: AddressKind::P2wpkh })
            .collect();
        let template = build_template_transaction(&planned, &signed.output);
        prop_assert!(signed.weight() <= template.weight());
        // The paid rate never falls below the requested one.
        prop_assert!(rate.fee_wu(signed.weight()).unwrap() <= built.fee);
    }
}
