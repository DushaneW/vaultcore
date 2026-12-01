//! Build, review and sign a PSBT on regtest. Public fixture seed and invented
//! UTXOs: no funds, nothing is broadcast.
use bitcoin::{hashes::Hash, Amount, FeeRate, Network, OutPoint, TxOut, Txid};
use vaultcore_bitcoin::{psbt, review, transaction::build_transaction, Account, AddressKind, Utxo};
use vaultcore_crypto::ExtendedPrivateKey;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let master = ExtendedPrivateKey::from_seed(&[0x42; 64])?;
    let wallet = Account::derive(&master, AddressKind::P2wpkh, Network::Regtest, 0)?;
    let other = ExtendedPrivateKey::from_seed(&[0x43; 64])?;
    let merchant = Account::derive(&other, AddressKind::P2wpkh, Network::Regtest, 0)?;

    let coins: Vec<Utxo> = [(0, 60_000), (1, 45_000), (2, 8_000)]
        .into_iter()
        .map(|(i, sats)| -> Result<Utxo, Box<dyn std::error::Error>> {
            Ok(Utxo {
                outpoint: OutPoint {
                    txid: Txid::from_byte_array([0x20 + i as u8; 32]),
                    vout: 0,
                },
                value: Amount::from_sat(sats),
                script_pubkey: wallet.address(false, i)?.script_pubkey(),
                change: false,
                index: i,
            })
        })
        .collect::<Result<_, _>>()?;
    let payment = TxOut {
        value: Amount::from_sat(80_000),
        script_pubkey: merchant.address(false, 0)?.script_pubkey(),
    };
    let change_slot = 0;
    let built = build_transaction(
        &coins,
        &[payment],
        wallet.address(true, change_slot)?.script_pubkey(),
        FeeRate::from_sat_per_vb(3).ok_or("fee rate out of range")?,
    )?;
    println!(
        "Selected {} inputs with {:?}",
        built.selected_utxos.len(),
        built.selection
    );

    // Coordinator side: export. This string is what would travel to a signer.
    let exported = psbt::to_psbt(&built, &wallet, change_slot)?.to_string();

    // Signer side: decode, review, then sign.
    let mut unsigned: bitcoin::psbt::Psbt = exported.parse()?;
    let summary = review::review(&unsigned, &wallet)?;
    for output in &summary.outputs {
        println!(
            "  {:?} {} sat -> {}",
            output.destination,
            output.value.to_sat(),
            output.address.as_deref().unwrap_or("?")
        );
    }
    println!(
        "Fee {} sat, about {} sat/vB, warnings: {:?}",
        summary.fee.to_sat(),
        summary.fee_rate().to_sat_per_vb_floor(),
        summary.warnings
    );

    let signed_inputs = psbt::sign_psbt(&mut unsigned, &wallet)?;
    psbt::finalize_psbt(&mut unsigned)?;
    let tx = psbt::extract_transaction(unsigned)?;
    println!(
        "Signed {signed_inputs} inputs: {} ({} vB)",
        tx.compute_txid(),
        tx.vsize()
    );
    Ok(())
}
