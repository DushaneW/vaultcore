//! A BIP-44/84 account and the addresses below it.
use bitcoin::{Address, Network};
use vaultcore_crypto::{ChildNumber, CryptoError, ExtendedPrivateKey};

use crate::error::BitcoinError;
use crate::keys::{derive_address, to_bitcoin_private_key, AddressKind};
use crate::paths;

/// One account, holding the key at `m/purpose'/coin_type'/account'` rather
/// than the master key, so it can only reach its own addresses.
pub struct Account {
    kind: AddressKind,
    network: Network,
    account_number: u32,
    account_key: ExtendedPrivateKey,
    master_fingerprint: [u8; 4],
}

impl Account {
    pub fn derive(
        master: &ExtendedPrivateKey,
        kind: AddressKind,
        network: Network,
        account: u32,
    ) -> Result<Self, BitcoinError> {
        let path = paths::account_path(kind, network, account)?;
        let account_key = master.derive_path(&path)?;
        Ok(Self {
            kind,
            network,
            account_number: account,
            account_key,
            master_fingerprint: master.public_key().fingerprint(),
        })
    }

    pub fn kind(&self) -> AddressKind {
        self.kind
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn account_number(&self) -> u32 {
        self.account_number
    }

    /// Master key fingerprint, as written into PSBT key origins.
    pub fn master_fingerprint(&self) -> [u8; 4] {
        self.master_fingerprint
    }

    /// Private key for a slot; `change` picks the internal chain.
    pub fn address_private_key(
        &self,
        change: bool,
        index: u32,
    ) -> Result<ExtendedPrivateKey, CryptoError> {
        let change_step = ChildNumber::normal(u32::from(change))?;
        let index_step = ChildNumber::normal(index)?;
        self.account_key
            .derive_child(change_step)?
            .derive_child(index_step)
    }

    /// Address for a slot, derived from public keys only.
    pub fn address(&self, change: bool, index: u32) -> Result<Address, BitcoinError> {
        let pubkey = self
            .account_key
            .public_key()
            .derive_child(ChildNumber::normal(u32::from(change))?)?
            .derive_child(ChildNumber::normal(index)?)?;
        derive_address(&pubkey, self.kind, self.network)
    }

    /// Full path of a slot from the master key.
    pub fn derivation_path(
        &self,
        change: bool,
        index: u32,
    ) -> Result<vaultcore_crypto::DerivationPath, CryptoError> {
        paths::address_path(self.kind, self.network, self.account_number, change, index)
    }

    /// [`Self::address_private_key`] as a rust-bitcoin key.
    pub fn signing_key(
        &self,
        change: bool,
        index: u32,
    ) -> Result<bitcoin::PrivateKey, BitcoinError> {
        let key = self.address_private_key(change, index)?;
        to_bitcoin_private_key(&key, self.network)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiving_and_change_addresses_differ() {
        let master = ExtendedPrivateKey::from_seed(&[0x11; 64]).unwrap();
        let account = Account::derive(&master, AddressKind::P2wpkh, Network::Bitcoin, 0).unwrap();

        let receiving = account.address(false, 0).unwrap();
        let change = account.address(true, 0).unwrap();
        assert_ne!(receiving.to_string(), change.to_string());
    }

    #[test]
    fn sequential_indices_give_distinct_addresses() {
        let master = ExtendedPrivateKey::from_seed(&[0x22; 64]).unwrap();
        let account = Account::derive(&master, AddressKind::P2wpkh, Network::Bitcoin, 0).unwrap();

        let addr_0 = account.address(false, 0).unwrap();
        let addr_1 = account.address(false, 1).unwrap();
        assert_ne!(addr_0.to_string(), addr_1.to_string());
    }

    #[test]
    fn different_accounts_give_different_addresses() {
        let master = ExtendedPrivateKey::from_seed(&[0x33; 64]).unwrap();
        let account_0 = Account::derive(&master, AddressKind::P2wpkh, Network::Bitcoin, 0).unwrap();
        let account_1 = Account::derive(&master, AddressKind::P2wpkh, Network::Bitcoin, 1).unwrap();

        assert_ne!(
            account_0.address(false, 0).unwrap().to_string(),
            account_1.address(false, 0).unwrap().to_string()
        );
    }

    #[test]
    fn signing_key_matches_address() {
        let master = ExtendedPrivateKey::from_seed(&[0x44; 64]).unwrap();
        let account = Account::derive(&master, AddressKind::P2wpkh, Network::Bitcoin, 0).unwrap();

        let secp = bitcoin::secp256k1::Secp256k1::new();
        let signing_key = account.signing_key(false, 3).unwrap();
        let pubkey_from_signing_key = signing_key.public_key(&secp).to_bytes();

        let pubkey_from_address_path = account
            .address_private_key(false, 3)
            .unwrap()
            .public_key()
            .to_bytes();

        assert_eq!(pubkey_from_signing_key, pubkey_from_address_path);
    }

    #[test]
    fn derivation_path_matches_key_actually_derived() {
        // derivation_path formats a string; address_private_key steps from
        // the account key. Nothing else ties the two together.
        let master = ExtendedPrivateKey::from_seed(&[0x66; 64]).unwrap();
        let account = Account::derive(&master, AddressKind::P2wpkh, Network::Testnet, 7).unwrap();

        let path = account.derivation_path(true, 42).unwrap();
        assert_eq!(path.to_string(), "m/84'/1'/7'/1/42");

        let via_path = master.derive_path(&path).unwrap();
        let via_account = account.address_private_key(true, 42).unwrap();
        assert_eq!(
            via_path.to_bytes().as_slice(),
            via_account.to_bytes().as_slice()
        );
    }

    #[test]
    fn master_fingerprint_of_reference_mnemonic() {
        let phrase = "abandon abandon abandon abandon abandon abandon                       abandon abandon abandon abandon abandon about";
        let seed = vaultcore_crypto::Mnemonic::from_phrase(phrase)
            .unwrap()
            .to_seed("");
        let master = ExtendedPrivateKey::from_seed(seed.as_slice()).unwrap();
        let account = Account::derive(&master, AddressKind::P2wpkh, Network::Bitcoin, 0).unwrap();
        assert_eq!(account.master_fingerprint(), [0x73, 0xc5, 0xda, 0x0a]);
    }

    #[test]
    fn rejects_index_at_hardened_boundary() {
        let master = ExtendedPrivateKey::from_seed(&[0x55; 64]).unwrap();
        let account = Account::derive(&master, AddressKind::P2wpkh, Network::Bitcoin, 0).unwrap();
        assert!(account
            .address_private_key(false, ChildNumber::HARDENED_FLAG)
            .is_err());
    }
}
