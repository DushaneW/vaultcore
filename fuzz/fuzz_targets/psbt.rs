#![no_main]
use std::sync::OnceLock;

use bitcoin::{psbt::Psbt, Network};
use libfuzzer_sys::fuzz_target;
use vaultcore_bitcoin::{psbt, review, Account, AddressKind};
use vaultcore_crypto::ExtendedPrivateKey;

fn account() -> &'static Account {
    static A: OnceLock<Account> = OnceLock::new();
    A.get_or_init(|| {
        let master = ExtendedPrivateKey::from_seed(&[1; 64]).unwrap();
        Account::derive(&master, AddressKind::P2wpkh, Network::Regtest, 0).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(mut parsed) = Psbt::deserialize(data) else {
        return;
    };
    // Whatever a hostile coordinator sends, reviewing and signing may refuse
    // but must not panic, and a refused signing leaves the PSBT untouched.
    let _ = review::review(&parsed, account());
    let before = parsed.clone();
    if psbt::sign_psbt(&mut parsed, account()).is_err() {
        assert_eq!(parsed, before);
    }
    let _ = psbt::finalize_psbt(&mut parsed);
});
