//! What a PSBT does, from the signing account's point of view.
//!
//! A signer should show the user this before calling
//! [`crate::psbt::sign_psbt`]: who gets paid, which outputs come back to the
//! wallet (verified by deriving their keys, not by trusting labels), the fee,
//! and anything that looks like a mistake.
use bitcoin::{psbt::Psbt, Address, Amount, FeeRate, ScriptBuf, Weight};

use crate::{
    build_template_transaction,
    psbt::{owned_slot, previous_output},
    Account, AddressKind, BitcoinError, PlannedInput,
};

/// Fee rate above which [`Warning::HighFeeRate`] is raised, in sat/vB.
pub const HIGH_FEE_RATE_SAT_VB: u64 = 500;

/// One input as seen by the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedInput {
    /// Value of the previous output being spent.
    pub value: Amount,
    /// Whether this account holds the key for it.
    pub owned: bool,
}

/// Where an output's money goes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// Someone else.
    External,
    /// This account's change chain, at the given index.
    Change(u32),
    /// This account's receive chain, at the given index (a self-transfer).
    Receive(u32),
}

/// One output as seen by the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedOutput {
    /// Address for the output script, if it has a standard encoding.
    pub address: Option<String>,
    /// Output value.
    pub value: Amount,
    /// External payment or a verified address of this account.
    pub destination: Destination,
}

/// Something about the transaction the user should look at twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// The fee rate is above [`HIGH_FEE_RATE_SAT_VB`].
    HighFeeRate {
        /// Estimated fee rate after signing, in sat/vB, rounded down.
        sat_per_vb: u64,
    },
    /// The fee is larger than everything being paid to others.
    FeeExceedsPayment,
    /// Some inputs belong to another wallet (a coinjoin or a payjoin, or a
    /// PSBT that was mixed up). Their value is not ours to lose, but it does
    /// change what "fee" means to us.
    ForeignInputs {
        /// How many inputs this account cannot sign.
        count: usize,
    },
    /// No input belongs to this account, so signing would do nothing.
    NothingToSign,
}

/// Summary of a PSBT for the signing account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    /// Inputs in transaction order.
    pub inputs: Vec<ReviewedInput>,
    /// Outputs in transaction order.
    pub outputs: Vec<ReviewedOutput>,
    /// Sum of all inputs minus sum of all outputs.
    pub fee: Amount,
    /// Value leaving to [`Destination::External`] outputs.
    pub sent: Amount,
    /// Net change in this account's balance if the transaction confirms.
    /// Negative when spending.
    pub balance_change: i64,
    /// Expected weight once every input is signed, using worst-case signatures.
    pub estimated_weight: Weight,
    /// Problems worth showing the user before they approve.
    pub warnings: Vec<Warning>,
}

impl Review {
    /// Fee rate over the estimated signed weight.
    pub fn fee_rate(&self) -> FeeRate {
        let kwu = self.estimated_weight.to_wu().max(1);
        FeeRate::from_sat_per_kwu(self.fee.to_sat().saturating_mul(1000) / kwu)
    }
}

/// Describe `psbt` from `account`'s point of view.
///
/// Every input needs a `witness_utxo`; values are taken from it, so the same
/// trust caveat applies as for signing: they are only as good as the source
/// that filled them in. Outputs only count as ours when their key origin
/// derives the very script they pay to.
pub fn review(psbt: &Psbt, account: &Account) -> Result<Review, BitcoinError> {
    let tx = &psbt.unsigned_tx;
    let mut inputs = Vec::with_capacity(tx.input.len());
    let mut planned = Vec::with_capacity(tx.input.len());
    for (i, input) in psbt.inputs.iter().enumerate() {
        let prev = previous_output(tx, i, input)?;
        let kind = script_kind(&prev.script_pubkey)?;
        planned.push(PlannedInput { kind });
        let owned = owned_slot(account, &input.bip32_derivation)?.is_some();
        inputs.push(ReviewedInput {
            value: prev.value,
            owned,
        });
    }

    let mut outputs = Vec::with_capacity(tx.output.len());
    for (i, (txout, meta)) in tx.output.iter().zip(&psbt.outputs).enumerate() {
        let destination = match owned_slot(account, &meta.bip32_derivation)? {
            Some((pubkey, change, index)) => {
                let hash = bitcoin::PublicKey::new(pubkey)
                    .wpubkey_hash()
                    .map_err(|_| BitcoinError::InvalidPublicKey)?;
                if ScriptBuf::new_p2wpkh(&hash) != txout.script_pubkey {
                    return Err(BitcoinError::InvalidPsbt(format!(
                        "output {i} claims to be ours but pays elsewhere"
                    )));
                }
                if change {
                    Destination::Change(index)
                } else {
                    Destination::Receive(index)
                }
            }
            None => Destination::External,
        };
        outputs.push(ReviewedOutput {
            address: Address::from_script(&txout.script_pubkey, account.network())
                .ok()
                .map(|a| a.to_string()),
            value: txout.value,
            destination,
        });
    }

    let total_in = sum(inputs.iter().map(|i| i.value))?;
    let total_out = sum(outputs.iter().map(|o| o.value))?;
    let fee = total_in
        .checked_sub(total_out)
        .ok_or(BitcoinError::InvalidTransaction("outputs exceed inputs"))?;
    let sent = sum(outputs
        .iter()
        .filter(|o| o.destination == Destination::External)
        .map(|o| o.value))?;
    let ours_in = sum(inputs.iter().filter(|i| i.owned).map(|i| i.value))?;
    let ours_out = sum(outputs
        .iter()
        .filter(|o| o.destination != Destination::External)
        .map(|o| o.value))?;
    let balance_change = signed(ours_out)? - signed(ours_in)?;

    let estimated_weight = build_template_transaction(&planned, &tx.output).weight();
    let mut review = Review {
        inputs,
        outputs,
        fee,
        sent,
        balance_change,
        estimated_weight,
        warnings: Vec::new(),
    };

    let owned_count = review.inputs.iter().filter(|i| i.owned).count();
    if owned_count == 0 {
        review.warnings.push(Warning::NothingToSign);
    } else if owned_count < review.inputs.len() {
        review.warnings.push(Warning::ForeignInputs {
            count: review.inputs.len() - owned_count,
        });
    }
    let sat_per_vb = review.fee_rate().to_sat_per_vb_floor();
    if sat_per_vb > HIGH_FEE_RATE_SAT_VB {
        review.warnings.push(Warning::HighFeeRate { sat_per_vb });
    }
    if review.sent > Amount::ZERO && review.fee > review.sent {
        review.warnings.push(Warning::FeeExceedsPayment);
    }
    Ok(review)
}

fn script_kind(script: &ScriptBuf) -> Result<AddressKind, BitcoinError> {
    if script.is_p2wpkh() {
        Ok(AddressKind::P2wpkh)
    } else if script.is_p2pkh() {
        Ok(AddressKind::P2pkh)
    } else {
        Err(BitcoinError::UnsupportedScriptType)
    }
}

fn sum(mut values: impl Iterator<Item = Amount>) -> Result<Amount, BitcoinError> {
    values.try_fold(Amount::ZERO, |a, v| {
        a.checked_add(v).ok_or(BitcoinError::ArithmeticOverflow)
    })
}

fn signed(amount: Amount) -> Result<i64, BitcoinError> {
    i64::try_from(amount.to_sat()).map_err(|_| BitcoinError::ArithmeticOverflow)
}
