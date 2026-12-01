# VaultCore

[![CI](https://github.com/DushaneW/vaultcore/actions/workflows/ci.yml/badge.svg)](https://github.com/DushaneW/vaultcore/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust 1.75+](https://img.shields.io/badge/rust-1.75%2B-orange.svg)

Bitcoin wallet internals in Rust: BIP-39/32/84 keys, coin selection, fee
estimation, PSBT signing with a review step, and an encrypted seed vault. The
same core runs in the browser through WebAssembly, and a testnet browser
extension in [`extension/`](extension) uses it end to end.

It is a learning and portfolio project, not audited software. Use it on test
networks.

## What is in here

| Crate | Does |
| --- | --- |
| [`vaultcore-crypto`](crates/vaultcore-crypto) | BIP-39 mnemonics and seeds, BIP-32 derivation. Secrets are zeroized and redacted from `Debug`. |
| [`vaultcore-bitcoin`](crates/vaultcore-bitcoin) | BIP-44/84 accounts and addresses, coin selection, fee estimation, signing, PSBTs, and a pre-signing review. |
| [`vaultcore-vault`](crates/vaultcore-vault) | Password-encrypted storage for a seed: Argon2id and XChaCha20-Poly1305 with an authenticated, versioned header. |
| [`vaultcore-wasm`](crates/vaultcore-wasm) | `wasm-bindgen` bindings. JavaScript holds a wallet handle; keys stay in WebAssembly memory. |
| [`extension`](extension) | Manifest V3 browser extension (TypeScript, React) for testnet4 and signet. |

Elliptic-curve math, sighash computation and consensus encoding come from
[rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin) and libsecp256k1.
VaultCore decides what to sign and checks it.

### Coin selection

The builder first looks for a changeless transaction with branch-and-bound, a
port of Bitcoin Core's `SelectCoinsBnB`: it searches for inputs whose value
after their own spending fee lands between the target and the target plus the
cost of creating and later spending a change output. If none exists it falls
back to largest-first and adds change when the remainder clears the dust limit.
Fees are always remeasured on a template of the exact transaction with
worst-case signature sizes, so the paid rate never falls below the requested
one. Details are in [docs/bitcoin.md](docs/bitcoin.md).

### PSBTs and review

`to_psbt` exports a transaction with `witness_utxo` and BIP-32 key origins for
inputs and change. On the signing side, `review` reports where the money goes,
recognising change only when its key origin really derives the output script,
and warns about high fees and foreign inputs. `sign_psbt` signs an input only
if its origin is under the account, derives the listed key and owns the
previous output, and it writes nothing if any owned input fails these checks.

## Using the library

```rust
use bitcoin::{FeeRate, Network};
use vaultcore_bitcoin::{psbt, review, transaction::build_transaction, Account, AddressKind};
use vaultcore_crypto::{ExtendedPrivateKey, Mnemonic};

let seed = Mnemonic::from_phrase(phrase)?.to_seed("");
let master = ExtendedPrivateKey::from_seed(seed.as_slice())?;
let account = Account::derive(&master, AddressKind::P2wpkh, Network::Testnet4, 0)?;

let change = account.address(true, next_change)?.script_pubkey();
let built = build_transaction(&utxos, &recipients, change, FeeRate::from_sat_per_vb(3).unwrap())?;

let mut unsigned = psbt::to_psbt(&built, &account, next_change)?;
let summary = review::review(&unsigned, &account)?;
// Show summary.outputs, summary.fee and summary.warnings to the user here.

psbt::sign_psbt(&mut unsigned, &account)?;
psbt::finalize_psbt(&mut unsigned)?;
let tx = psbt::extract_transaction(unsigned)?;
```

`utxos` must come from a source you trust: the library checks that the keys
own the scripts, not that the coins exist or have the stated value.

Runnable examples:

```sh
cargo run -p vaultcore-bitcoin --example offline_transaction
cargo run -p vaultcore-bitcoin --example psbt_flow
```

## Building

Rust 1.75 or newer. libsecp256k1 is compiled from C, so a C compiler is needed
(MSVC build tools on Windows, `build-essential` or Xcode tools elsewhere).

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The WebAssembly package also needs the `wasm32-unknown-unknown` target,
[`wasm-pack`](https://rustwasm.github.io/wasm-pack/) and a clang that can target
wasm32:

```sh
rustup target add wasm32-unknown-unknown
CC_wasm32_unknown_unknown=clang AR_wasm32_unknown_unknown=llvm-ar \
  wasm-pack build crates/vaultcore-wasm --target web --release --out-dir ../../extension/src/wasm
```

### Browser extension

```sh
cd extension
npm ci
npm run wasm     # wraps the wasm-pack command above
npm test
npm run build    # output in extension/dist
```

Load `extension/dist` as an unpacked extension in Chrome (`chrome://extensions`,
developer mode). Get test coins from a testnet4 or signet faucet.

The extension stores only the sealed vault. The unlocked wallet exists in the
popup's memory and is freed when the popup closes. Before signing it checks
that the reviewed PSBT pays exactly the address and amount that were typed.
Balances come from mempool.space, which it has to trust for UTXO amounts.

## Fuzzing

```sh
cargo +nightly install cargo-fuzz
cargo +nightly fuzz run psbt
```

Targets: `parse_transaction`, `psbt`, `vault_open`, `build_transaction`.

## Limits

- P2PKH and P2WPKH only; PSBTs only for P2WPKH. No Taproot, multisig or P2SH-wrapped SegWit.
- The PSBT signer does not require full previous transactions, so it does not
  defend against the two-PSBT SegWit v0 fee attack. See [docs/bitcoin.md](docs/bitcoin.md).
- No broadcasting, chain validation or UTXO locking in the Rust crates.
- Not audited. See [SECURITY.md](SECURITY.md).

## License

MIT
