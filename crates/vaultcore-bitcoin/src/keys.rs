//! Conversions from `vaultcore-crypto` keys to rust-bitcoin types, and
//! address derivation.
use bitcoin::{Address, CompressedPublicKey, KnownHrp, Network, NetworkKind, PrivateKey};
use vaultcore_crypto::{ExtendedPrivateKey, ExtendedPublicKey};

use crate::error::BitcoinError;

/// Output script type of an account, which also fixes its BIP-44/84 purpose.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AddressKind {
    /// Legacy pay-to-pubkey-hash, `m/44'/...`.
    P2pkh,
    /// Native SegWit v0 pay-to-witness-pubkey-hash, `m/84'/...`.
    P2wpkh,
}

pub fn to_compressed_public_key(
    pubkey: &ExtendedPublicKey,
) -> Result<CompressedPublicKey, BitcoinError> {
    CompressedPublicKey::from_slice(&pubkey.to_bytes()).map_err(|_| BitcoinError::InvalidPublicKey)
}

/// The network only affects WIF encoding, not the key.
pub fn to_bitcoin_private_key(
    privkey: &ExtendedPrivateKey,
    network: Network,
) -> Result<PrivateKey, BitcoinError> {
    let secret = bitcoin::secp256k1::SecretKey::from_slice(privkey.to_bytes().as_slice())
        .map_err(|_| BitcoinError::InvalidPrivateKey)?;
    Ok(PrivateKey::new(secret, network))
}

/// Address for `pubkey`. P2PKH addresses also use the compressed key.
pub fn derive_address(
    pubkey: &ExtendedPublicKey,
    kind: AddressKind,
    network: Network,
) -> Result<Address, BitcoinError> {
    let compressed = to_compressed_public_key(pubkey)?;
    match kind {
        AddressKind::P2pkh => Ok(Address::p2pkh(compressed, NetworkKind::from(network))),
        AddressKind::P2wpkh => Ok(Address::p2wpkh(&compressed, KnownHrp::from(network))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultcore_crypto::{DerivationPath, ExtendedPrivateKey};

    #[test]
    fn same_key_gives_different_addresses_per_kind() {
        let master = ExtendedPrivateKey::from_seed(&[0x77; 64]).unwrap();
        let pubkey = master.public_key();

        let p2pkh = derive_address(&pubkey, AddressKind::P2pkh, Network::Bitcoin).unwrap();
        let p2wpkh = derive_address(&pubkey, AddressKind::P2wpkh, Network::Bitcoin).unwrap();

        assert_ne!(p2pkh.to_string(), p2wpkh.to_string());
        assert!(p2pkh.to_string().starts_with('1'));
        assert!(p2wpkh.to_string().starts_with("bc1"));
    }

    #[test]
    fn testnet_addresses_have_testnet_prefixes() {
        let master = ExtendedPrivateKey::from_seed(&[0x88; 64]).unwrap();
        let pubkey = master.public_key();

        let p2pkh = derive_address(&pubkey, AddressKind::P2pkh, Network::Testnet).unwrap();
        let p2wpkh = derive_address(&pubkey, AddressKind::P2wpkh, Network::Testnet).unwrap();

        assert!(p2pkh.to_string().starts_with('m') || p2pkh.to_string().starts_with('n'));
        assert!(p2wpkh.to_string().starts_with("tb1"));
    }

    #[test]
    fn private_key_round_trips_through_wif() {
        let master = ExtendedPrivateKey::from_seed(&[0x99; 64]).unwrap();
        let child = master
            .derive_path(&DerivationPath::parse("m/84'/0'/0'/0/0").unwrap())
            .unwrap();

        let bitcoin_key = to_bitcoin_private_key(&child, Network::Bitcoin).unwrap();
        let wif = bitcoin_key.to_wif();
        let parsed_back = PrivateKey::from_wif(&wif).unwrap();

        assert_eq!(
            bitcoin_key.inner.secret_bytes(),
            parsed_back.inner.secret_bytes()
        );
    }
}
