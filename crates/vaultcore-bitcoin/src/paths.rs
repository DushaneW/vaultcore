//! BIP-44 and BIP-84 path construction.
use vaultcore_crypto::{CryptoError, DerivationPath};

use crate::keys::AddressKind;
use bitcoin::Network;

/// SLIP-44 coin type: 0 on mainnet, 1 on every test network.
fn coin_type(network: Network) -> u32 {
    match network {
        Network::Bitcoin => 0,
        _ => 1,
    }
}

fn purpose(kind: AddressKind) -> u32 {
    match kind {
        AddressKind::P2pkh => 44,
        AddressKind::P2wpkh => 84,
    }
}

/// `m/purpose'/coin_type'/account'`, the level an xpub is usually shared at.
pub fn account_path(
    kind: AddressKind,
    network: Network,
    account: u32,
) -> Result<DerivationPath, CryptoError> {
    DerivationPath::parse(&format!(
        "m/{}'/{}'/{}'",
        purpose(kind),
        coin_type(network),
        account
    ))
}

/// `m/purpose'/coin_type'/account'/change/index`.
pub fn address_path(
    kind: AddressKind,
    network: Network,
    account: u32,
    change: bool,
    index: u32,
) -> Result<DerivationPath, CryptoError> {
    DerivationPath::parse(&format!(
        "m/{}'/{}'/{}'/{}/{}",
        purpose(kind),
        coin_type(network),
        account,
        u32::from(change),
        index
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2wpkh_mainnet_account_path() {
        let path = account_path(AddressKind::P2wpkh, Network::Bitcoin, 0).unwrap();
        assert_eq!(path.to_string(), "m/84'/0'/0'");
    }

    #[test]
    fn p2pkh_testnet_account_path() {
        let path = account_path(AddressKind::P2pkh, Network::Testnet, 2).unwrap();
        assert_eq!(path.to_string(), "m/44'/1'/2'");
    }

    #[test]
    fn address_path_receiving_and_change() {
        let receiving = address_path(AddressKind::P2wpkh, Network::Bitcoin, 0, false, 5).unwrap();
        assert_eq!(receiving.to_string(), "m/84'/0'/0'/0/5");

        let change = address_path(AddressKind::P2wpkh, Network::Bitcoin, 0, true, 5).unwrap();
        assert_eq!(change.to_string(), "m/84'/0'/0'/1/5");
    }

    #[test]
    fn test_networks_share_coin_type_one() {
        for network in [
            Network::Testnet,
            Network::Testnet4,
            Network::Regtest,
            Network::Signet,
        ] {
            let path = account_path(AddressKind::P2pkh, network, 0).unwrap();
            assert_eq!(path.to_string(), "m/44'/1'/0'");
        }
    }
}
