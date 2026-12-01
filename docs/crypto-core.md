# vaultcore-crypto

BIP-39 mnemonics and BIP-32 derivation with no Bitcoin-specific code, so the
same keys could back other secp256k1 chains later.

## Dependencies

| What | From |
| --- | --- |
| Wordlist, checksum, PBKDF2-HMAC-SHA512 seed | `bip39` 3.0 (rust-bitcoin) |
| Child key derivation, secp256k1 | `bip32` 0.5 (RustCrypto, on `k256`) |
| Entropy for new phrases | `OsRng` through `bip39`'s `rand` feature |
| Wiping returned secrets | `zeroize` 1.7 |

The crate itself only validates input (seed length, path syntax, index
range), converts errors into `CryptoError`, and wraps secrets in `Zeroizing`.

`bip32` from RustCrypto is used instead of rust-bitcoin's `bip32` module so
this crate does not depend on Bitcoin transaction types. For the same reason
it does not serialize xprv/xpub: the version bytes are Bitcoin-specific.

## What gets wiped

- The private scalar in `ExtendedPrivateKey`: `k256`'s `SigningKey` zeroizes
  itself on drop.
- `Mnemonic::phrase`, `Mnemonic::to_seed` and `ExtendedPrivateKey::to_bytes`
  return `Zeroizing` values.
- Not wiped: the word indices inside `bip39::Mnemonic` (12 to 24 `u16`s) and
  the chain code. `bip39` has a `zeroize` feature, but it pulls in a
  `zeroize_derive` that needs Rust 1.85, and the workspace supports 1.75.
  `zeroize` is pinned to 1.7.0 for the same reason. Raising the MSRV would
  allow turning the feature on.

## Errors

One `#[non_exhaustive]` enum for both BIPs. Variants carry lengths, indices or
path strings that this crate checked itself, never key material, so errors
can be logged. `CryptoError::Bip32` catches `bip32` errors that have no
specific variant; since lengths and indices are validated before calling
`bip32`, it should not normally appear.

## Tests

- Unit tests next to each module.
- `tests/bip39_vectors.rs`: English vectors from trezor/python-mnemonic, the
  file BIP-39 links to, phrase to seed with passphrase "TREZOR".
- `tests/bip32_vectors.rs`: BIP-32 vectors 1 to 3, including the leading-zero
  private key in vector 3. The published xprv/xpub strings are decoded with
  `bs58` (which verifies the checksum) and compared field by field.
