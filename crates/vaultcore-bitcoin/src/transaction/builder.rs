use crate::{
    bnb, build_template_transaction, estimate_fee,
    utxo::{ordered, sum_amounts},
    BitcoinError, PlannedInput, Utxo,
};
use bitcoin::{
    absolute, transaction, Amount, FeeRate, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Weight,
    Witness,
};

/// Fee is the actual input-output difference, including discarded dust.
#[derive(Debug)]
pub struct BuiltTransaction {
    /// Unsigned transaction with recipients followed by optional change.
    pub transaction: Transaction,
    /// Previous outputs in the exact order of transaction inputs.
    pub selected_utxos: Vec<Utxo>,
    /// Input value minus output value, including discarded dust.
    pub fee: Amount,
    /// Position of the change output, if one was economical to create.
    pub change_index: Option<usize>,
    /// Which strategy picked the inputs.
    pub selection: SelectionStrategy,
}

/// How [`build_transaction`] chose its inputs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SelectionStrategy {
    /// Branch-and-bound found a changeless input set.
    BranchAndBound,
    /// Largest-first accumulation, with change when it is above dust.
    LargestFirst,
}

/// Select inputs and build an unsigned transaction.
///
/// Tries branch-and-bound first for a changeless transaction, then falls back to
/// largest-first. Either way the final fee is remeasured on a template of the
/// exact transaction. Change supports P2PKH/P2WPKH and uses rust-bitcoin's
/// default dust policy.
pub fn build_transaction(
    utxos: &[Utxo],
    outputs: &[TxOut],
    change_script: ScriptBuf,
    rate: FeeRate,
) -> Result<BuiltTransaction, BitcoinError> {
    if outputs.is_empty() {
        return Err(BitcoinError::InvalidTransaction("no recipients"));
    }
    if !change_script.is_p2pkh() && !change_script.is_p2wpkh() {
        return Err(BitcoinError::UnsupportedScriptType);
    }
    for output in outputs {
        if output.value < output.script_pubkey.minimal_non_dust() {
            return Err(BitcoinError::InvalidTransaction("dust recipient"));
        }
    }
    let send = sum_amounts(outputs.iter().map(|o| o.value))?;
    let sorted = ordered(utxos)?;

    if let Some(built) = changeless(&sorted, outputs, &change_script, send, rate)? {
        return Ok(built);
    }
    largest_first(sorted, outputs, change_script, send, rate)
}

fn changeless(
    sorted: &[Utxo],
    outputs: &[TxOut],
    change_script: &ScriptBuf,
    send: u64,
    rate: FeeRate,
) -> Result<Option<BuiltTransaction>, BitcoinError> {
    let mut candidates = Vec::with_capacity(sorted.len());
    let mut values = Vec::with_capacity(sorted.len());
    for u in sorted {
        let spend_fee = fee(rate, input_weight(u.kind()?))?;
        // Inputs worth less than their own spending fee only make things worse.
        if let Some(effective) = u.value.to_sat().checked_sub(spend_fee).filter(|v| *v > 0) {
            candidates.push(u);
            values.push(effective);
        }
    }
    // Effective values shift the order when inputs of different kinds mix.
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by(|a, b| values[*b].cmp(&values[*a]));
    let values: Vec<u64> = order.iter().map(|i| values[*i]).collect();

    let target = send
        .checked_add(fee(rate, base_weight(outputs))?)
        .ok_or(BitcoinError::ArithmeticOverflow)?;
    let change_kind = if change_script.is_p2wpkh() {
        crate::AddressKind::P2wpkh
    } else {
        crate::AddressKind::P2pkh
    };
    let change_output_weight = TxOut {
        value: Amount::ZERO,
        script_pubkey: change_script.clone(),
    }
    .weight();
    // Creating change costs its output now and its input when it is spent later.
    let cost_of_change = fee(rate, change_output_weight + input_weight(change_kind))?;

    let Some(picked) = bnb::search(&values, target, cost_of_change) else {
        return Ok(None);
    };
    let selected: Vec<Utxo> = picked
        .iter()
        .map(|i| candidates[order[*i]].clone())
        .collect();
    let planned = planned(&selected)?;
    let exact_fee = estimate_fee(&planned, outputs, rate)
        .ok_or(BitcoinError::ArithmeticOverflow)?
        .to_sat();
    let total = sum_amounts(selected.iter().map(|u| u.value))?;
    // The search works on per-input estimates; the exact template has the
    // final word, and anything it rejects falls through to largest-first.
    let enough = send
        .checked_add(exact_fee)
        .is_some_and(|needed| total >= needed);
    if !enough || total - send - exact_fee > cost_of_change {
        return Ok(None);
    }
    Ok(Some(assemble(
        selected,
        outputs.to_vec(),
        total,
        None,
        SelectionStrategy::BranchAndBound,
    )?))
}

fn largest_first(
    sorted: Vec<Utxo>,
    outputs: &[TxOut],
    change_script: ScriptBuf,
    send: u64,
    rate: FeeRate,
) -> Result<BuiltTransaction, BitcoinError> {
    let available = sum_amounts(sorted.iter().map(|u| u.value))?;
    let mut selected = Vec::new();
    let mut planned = Vec::new();
    let mut total = 0u64;
    let mut needed = send;
    for u in sorted {
        total += u.value.to_sat();
        planned.push(PlannedInput { kind: u.kind()? });
        selected.push(u);
        let base_fee = estimate_fee(&planned, outputs, rate)
            .ok_or(BitcoinError::ArithmeticOverflow)?
            .to_sat();
        needed = send
            .checked_add(base_fee)
            .ok_or(BitcoinError::ArithmeticOverflow)?;
        if total < needed {
            continue;
        }
        let mut final_outputs = outputs.to_vec();
        final_outputs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: change_script.clone(),
        });
        let change_fee = estimate_fee(&planned, &final_outputs, rate)
            .ok_or(BitcoinError::ArithmeticOverflow)?
            .to_sat();
        let change = total
            .checked_sub(send)
            .and_then(|v| v.checked_sub(change_fee));
        let change_index = match change {
            Some(value) if value > 0 && value >= change_script.minimal_non_dust().to_sat() => {
                final_outputs[outputs.len()].value = Amount::from_sat(value);
                Some(outputs.len())
            }
            _ => {
                final_outputs.pop();
                None
            }
        };
        return assemble(
            selected,
            final_outputs,
            total,
            change_index,
            SelectionStrategy::LargestFirst,
        );
    }
    Err(BitcoinError::InsufficientFunds { available, needed })
}

fn assemble(
    selected: Vec<Utxo>,
    outputs: Vec<TxOut>,
    total: u64,
    change_index: Option<usize>,
    selection: SelectionStrategy,
) -> Result<BuiltTransaction, BitcoinError> {
    let fee = total
        .checked_sub(sum_amounts(outputs.iter().map(|o| o.value))?)
        .ok_or(BitcoinError::ArithmeticOverflow)?;
    let transaction = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: selected
            .iter()
            .map(|u| TxIn {
                previous_output: u.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    Ok(BuiltTransaction {
        transaction,
        selected_utxos: selected,
        fee: Amount::from_sat(fee),
        change_index,
        selection,
    })
}

fn planned(utxos: &[Utxo]) -> Result<Vec<PlannedInput>, BitcoinError> {
    utxos
        .iter()
        .map(|u| Ok(PlannedInput { kind: u.kind()? }))
        .collect()
}

fn fee(rate: FeeRate, weight: Weight) -> Result<u64, BitcoinError> {
    rate.fee_wu(weight)
        .map(Amount::to_sat)
        .ok_or(BitcoinError::ArithmeticOverflow)
}

/// Marginal weight of one more input of `kind`, measured on templates.
fn input_weight(kind: crate::AddressKind) -> Weight {
    let one = [PlannedInput { kind }];
    let two = [PlannedInput { kind }, PlannedInput { kind }];
    build_template_transaction(&two, &[]).weight() - build_template_transaction(&one, &[]).weight()
}

/// Weight of everything except inputs, including the segwit marker and flag.
///
/// Counting the marker even for all-legacy spends overestimates by half a
/// vbyte, which keeps the search on the safe side.
fn base_weight(outputs: &[TxOut]) -> Weight {
    let kind = crate::AddressKind::P2wpkh;
    build_template_transaction(&[PlannedInput { kind }], outputs).weight() - input_weight(kind)
}
