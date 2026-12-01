#![no_main]
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use bitcoin::{hashes::Hash, Amount, FeeRate, Network, OutPoint, ScriptBuf, TxOut, Txid};
use libfuzzer_sys::fuzz_target;
use vaultcore_bitcoin::{
    estimate_fee, transaction::build_transaction, Account, AddressKind, PlannedInput, Utxo,
};
use vaultcore_crypto::ExtendedPrivateKey;

const SLOTS: usize = 16;

struct Scripts {
    receive: Vec<ScriptBuf>,
    change: ScriptBuf,
}

fn scripts() -> &'static Scripts {
    static S: OnceLock<Scripts> = OnceLock::new();
    S.get_or_init(|| {
        let master = ExtendedPrivateKey::from_seed(&[2; 64]).unwrap();
        let a = Account::derive(&master, AddressKind::P2wpkh, Network::Regtest, 0).unwrap();
        Scripts {
            receive: (0..SLOTS as u32)
                .map(|i| a.address(false, i).unwrap().script_pubkey())
                .collect(),
            change: a.address(true, 0).unwrap().script_pubkey(),
        }
    })
}

#[derive(Arbitrary, Debug)]
struct Input {
    coins: Vec<u32>,
    sends: Vec<u32>,
    sat_vb: u16,
}

fuzz_target!(|input: Input| {
    let s = scripts();
    let utxos: Vec<Utxo> = input
        .coins
        .iter()
        .take(SLOTS)
        .enumerate()
        .map(|(i, v)| Utxo {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([i as u8 + 1; 32]),
                vout: 0,
            },
            value: Amount::from_sat(u64::from(*v)),
            script_pubkey: s.receive[i].clone(),
            change: false,
            index: i as u32,
        })
        .collect();
    let outputs: Vec<TxOut> = input
        .sends
        .iter()
        .take(4)
        .map(|v| TxOut {
            value: Amount::from_sat(u64::from(*v)),
            script_pubkey: s.receive[0].clone(),
        })
        .collect();
    let Some(rate) = FeeRate::from_sat_per_vb(u64::from(input.sat_vb)) else {
        return;
    };
    let Ok(built) = build_transaction(&utxos, &outputs, s.change.clone(), rate) else {
        return;
    };
    let total_in: u64 = built.selected_utxos.iter().map(|u| u.value.to_sat()).sum();
    let total_out: u64 = built
        .transaction
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum();
    assert_eq!(built.fee.to_sat(), total_in - total_out);
    let planned: Vec<PlannedInput> = built
        .selected_utxos
        .iter()
        .map(|_| PlannedInput {
            kind: AddressKind::P2wpkh,
        })
        .collect();
    assert!(built.fee >= estimate_fee(&planned, &built.transaction.output, rate).unwrap());
});
