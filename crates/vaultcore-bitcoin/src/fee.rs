//! Fee estimation by measuring a template transaction.
//!
//! An unsigned transaction has empty scriptSigs and witnesses, so its size
//! says little about the signed one. The template fills each input with a
//! 73-byte placeholder signature (the longest DER encoding plus the sighash
//! byte) and a compressed key, and rust-bitcoin computes the weight. Real
//! signatures are usually a byte or two shorter, so the estimate can be a few
//! sats high per input but never low.
use bitcoin::blockdata::script::Builder;
use bitcoin::{Amount, FeeRate, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

use crate::keys::AddressKind;

/// DER header (6) + r and s with a possible padding byte (33 each) + sighash (1).
const MAX_ECDSA_SIGNATURE_LEN: usize = 6 + 33 + 33 + 1;

const COMPRESSED_PUBKEY_LEN: usize = 33;

fn dummy_p2pkh_script_sig() -> ScriptBuf {
    Builder::new()
        .push_slice([0u8; MAX_ECDSA_SIGNATURE_LEN])
        .push_slice([0u8; COMPRESSED_PUBKEY_LEN])
        .into_script()
}

fn dummy_p2wpkh_witness() -> Witness {
    let mut witness = Witness::new();
    witness.push(vec![0u8; MAX_ECDSA_SIGNATURE_LEN]);
    witness.push(vec![0u8; COMPRESSED_PUBKEY_LEN]);
    witness
}

/// The kind of an input still to be signed; enough to size it.
#[derive(Copy, Clone, Debug)]
pub struct PlannedInput {
    pub kind: AddressKind,
}

/// Fee for `inputs` signed with worst-case signatures and the given outputs.
/// `None` only if the multiplication overflows.
pub fn estimate_fee(
    inputs: &[PlannedInput],
    outputs: &[TxOut],
    fee_rate: FeeRate,
) -> Option<Amount> {
    let template = build_template_transaction(inputs, outputs);
    fee_rate.fee_wu(template.weight())
}

/// The template [`estimate_fee`] measures, for callers that want the weight.
pub fn build_template_transaction(inputs: &[PlannedInput], outputs: &[TxOut]) -> Transaction {
    let tx_in = inputs
        .iter()
        .map(|input| match input.kind {
            AddressKind::P2pkh => TxIn {
                previous_output: OutPoint::null(),
                script_sig: dummy_p2pkh_script_sig(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            AddressKind::P2wpkh => TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: dummy_p2wpkh_witness(),
            },
        })
        .collect();

    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: tx_in,
        output: outputs.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output() -> TxOut {
        TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new(),
        }
    }

    fn fee(kinds: &[AddressKind], sat_vb: u64) -> Amount {
        let inputs: Vec<PlannedInput> = kinds.iter().map(|&kind| PlannedInput { kind }).collect();
        estimate_fee(
            &inputs,
            &[output()],
            FeeRate::from_sat_per_vb(sat_vb).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn p2wpkh_input_costs_less_than_p2pkh_input() {
        assert!(fee(&[AddressKind::P2wpkh], 1) < fee(&[AddressKind::P2pkh], 1));
    }

    #[test]
    fn more_inputs_cost_more() {
        let one = fee(&[AddressKind::P2wpkh], 1);
        let two = fee(&[AddressKind::P2wpkh, AddressKind::P2wpkh], 1);
        assert!(two > one);
    }

    #[test]
    fn higher_fee_rate_costs_more() {
        assert!(fee(&[AddressKind::P2wpkh], 50) > fee(&[AddressKind::P2wpkh], 1));
    }
}
