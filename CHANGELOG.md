# Changelog

Notable changes are recorded here. No published release is implied by this file.

## Unreleased

### Added

- Branch-and-bound coin selection for changeless transactions, falling back to
  largest-first; `BuiltTransaction::selection` reports which was used.
- PSBT export, signing, finalization and extraction for P2WPKH accounts, with
  key-origin and ownership checks before signing.
- `review::review` summarises a PSBT for the signer: payments, verified change,
  fee, balance change and warnings.
- `vaultcore-vault`: Argon2id and XChaCha20-Poly1305 seed encryption.
- `vaultcore-wasm`: WebAssembly bindings.
- Testnet browser extension in `extension/`.
- Property tests, libFuzzer targets, and CI jobs for WebAssembly, fuzzing and
  the extension.
- `psbt_flow` example.

- BIP-39 mnemonics and BIP-32 key derivation with official reference vectors.
- BIP-44/P2PKH and BIP-84/native P2WPKH accounts and address derivation.
- Deterministic UTXO selection and transaction-template fee estimation.
- Unsigned transactions with change and dust handling.
- Legacy and BIP-143 SIGHASH_ALL signing with script ownership checks.
- Bounded transaction decoding and malformed-input regression coverage.
- Official native P2WPKH BIP-143 signing regression.
- Offline regtest example, GitHub CI, contribution and security policies.

### Changed

- Signing validation no longer clones and sorts UTXOs just to validate them.
- Production Bitcoin code forbids unsafe code and enforces panic-related lints.
