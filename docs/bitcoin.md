# Bitcoin architecture — Phase 2

`vaultcore-bitcoin` layers Bitcoin transaction handling over the unchanged
`vaultcore-crypto` key core. It uses the workspace's locked rust-bitcoin 0.32
release; no custom serialization, elliptic-curve implementation or sighash
algorithm is introduced.

## API and data flow

1. Derive `Account` for BIP-44/P2PKH or BIP-84/native P2WPKH.
2. Obtain authenticated previous-output data from a trusted chain source.
   Construct `Utxo { outpoint, value, script_pubkey, change, index }`.
   `change` and `index` identify a slot under the account, not arbitrary paths.
3. Pass UTXOs, recipient `TxOut`s, an account-derived change script and a
   `FeeRate` to `transaction::build_transaction`.
4. Inspect returned recipients, `fee`, `change_index` and `selected_utxos`.
   Approve these at the application boundary before signing.
5. Either sign directly (step 6) or hand off a PSBT: `psbt::to_psbt`, then
   `review::review` and `psbt::sign_psbt` on the signer, then
   `psbt::finalize_psbt` and `psbt::extract_transaction`. See below.
6. Call `transaction::sign_transaction(&built.transaction,
   &built.selected_utxos, &account)`; serialize the returned transaction with
   `bitcoin::consensus::serialize`.
7. `transaction::parse_transaction` decodes one complete raw transaction.

`BuiltTransaction` includes the unsigned transaction, selected UTXOs in exact
input order, actual input-minus-output fee, and optional change output index.
There is no broadcast, RPC, persistence, address reservation or UTXO locking.
Applications must reserve change slots and prevent concurrent double spends.

## Selection and fees

`build_transaction` first runs branch-and-bound, a port of Bitcoin Core's
`SelectCoinsBnB`. Each candidate's effective value is its amount minus the fee
to spend it (the marginal weight of one more input of its kind, measured on
templates). The search looks for a subset whose effective values land between
the target (recipients plus the input-independent part of the fee) and the
target plus the cost of change: the fee for a change output now plus the fee
to spend it later. A hit means no change output; the small excess goes to the
fee because creating change would cost more. The search keeps the subset with
the smallest excess, stops after 100,000 steps like Core, and skips identical
values it has already excluded.

The exact template fee has the final word. If the selected subset does not
cover it, or leaves more than the cost of change, the result is discarded and
the builder falls back to a deterministic largest-first prefix with outpoint
ordering as a tie-breaker, as before. `BuiltTransaction::selection` says which
path produced the transaction.

`select_utxos` is still exported as a plain largest-first selector for a
caller-supplied target. Selection is not privacy-aware.

The builder measures real transaction templates with maximal DER signature
lengths and compressed public keys. Mixed inputs include witness marker/flag,
empty legacy witnesses, and CompactSize lengths via rust-bitcoin serialization.
All outputs retain caller order; change is appended. Version is 2, locktime 0,
sequence enables RBF without relative locktime. A rate of zero is accepted;
relay policy and fee-rate selection belong to the caller.

Once the selected prefix can fund recipients plus the no-change fee, the
builder measures the additional change output. It includes change only when
the remainder after that fee is positive and at least
`Script::minimal_non_dust()` (rust-bitcoin default policy: currently 546 sats
for P2PKH, 294 sats for P2WPKH). Otherwise the entire remainder becomes fee.
It does not add another input solely to avoid dust. Recipient dust is rejected;
recipient scripts otherwise remain caller-controlled. The change script must
be P2PKH or P2WPKH and should be derived by the caller from its own account.

The estimator is conservative, not exact after signing. Fees are not reduced
by rebuilding and resigning. The returned fee, not just the requested rate,
must be shown to the user, especially when no change is created.

## Signing and trust boundaries

Both supported types use deterministic ECDSA with SIGHASH_ALL. Legacy sighash
is delegated to `legacy_signature_hash`; native SegWit uses
`p2wpkh_signature_hash` (BIP-143), including the supplied previous-output amount.
The signer checks the derived compressed public key against the actual previous
script, checks outpoint/index alignment, verifies its generated signature,
and installs `[signature, public key]` in scriptSig or witness respectively.

`sign_transaction` signs one account's inputs on a clone: any failure leaves
the original untouched. It rejects duplicates, null outpoints, monetary-range
violations, mismatched input counts and outputs exceeding inputs.
`sign_input` is a lower-level primitive for an individual input and explicit
private key, including mixed-account transactions. It preserves other inputs
and is atomic on error, but does not validate the other inputs or total fee.
The caller must validate the complete transaction before using that primitive.

Neither function proves an outpoint exists, is unspent, or has the asserted
value/script. In particular legacy signatures do not commit to input amounts;
trusted previous transactions are essential. Network correctness of recipient
addresses must be checked before converting them to scripts. Scripts themselves
carry no network. No maximum fee policy is imposed by this library.

Only compressed P2PKH and native P2WPKH are supported, and PSBTs only for
P2WPKH. P2PK, P2SH-wrapped SegWit, multisig and Taproot are not implemented.
Private-key conversions inherit rust-bitcoin/secp256k1 memory handling; this
phase does not claim guaranteed erasure of every temporary signing-key copy.

## PSBTs (BIP-174)

`to_psbt` fills each input's `witness_utxo`, a BIP-32 key origin (master
fingerprint and full path) and `SIGHASH_ALL`, and records the origin of the
change output after checking that the given change slot derives its script.
`annotate_output` does the same for payments to the account's own receive
addresses.

`sign_psbt` treats the PSBT as untrusted input. It signs an input only when one
of its key origins carries the account's fingerprint, sits directly under the
account's path, derives exactly the listed public key, and that key owns the
`witness_utxo` script. An origin that claims the account but derives another
key is an error, not a skip. Any requested sighash other than ALL is refused.
When `non_witness_utxo` is present its txid must match the outpoint and its
output must equal `witness_utxo`. Signatures are computed for every owned input
before any are written, so a failure leaves the PSBT unchanged. Inputs owned by
other wallets are left alone.

SegWit v0 signatures commit to the amount in `witness_utxo`, so a lying
coordinator cannot make one signature spend more than it says. It can still
under-report an amount in one PSBT and the other amount in a second, and get
both signed (the 2020 "fee attack" on hardware wallets). A signer that wants to
rule this out must require `non_witness_utxo` for every input; this crate
checks it when present but does not demand it.

`finalize_psbt` moves each input's single signature into the witness and clears
the signing fields as BIP-174 prescribes. `extract_transaction` refuses
unfinalized inputs and fee rates above rust-bitcoin's 25,000 sat/vB limit.

## Reviewing before signing

`review::review` describes a PSBT from the account's side: each input's value
and whether the account owns it, each output's address and whether it is an
external payment, verified change, or a payment to one of the account's own
receive addresses. Outputs count as the account's only if their origin derives
their script; a forged origin is an error. It reports the fee, the amount sent
to others, the net balance change and a fee rate over the estimated signed
weight, and warns about fee rates above 500 sat/vB, fees larger than the
payment, inputs from other wallets, and PSBTs with nothing to sign.

## Parsing and errors

The parser rejects inputs over 4,000,000 bytes before decoding, and delegates to
`consensus::encode::deserialize`, including rejection of trailing bytes.
Successful decoding means structurally valid encoding only: it is not chain,
script, full consensus, standardness or maximum transaction-weight validation.
Malformed-byte regression tests exercise truncations, invalid flags, enormous
CompactSize counts, trailing bytes and the outer size cap. These tests are not
a mathematical proof of panic freedom or a replacement for fuzzing dependencies.

Amounts and sums are bounded by MAX_MONEY, arithmetic and fee multiplication
are checked, and production Bitcoin code has no explicit unwrap/expect/panic
paths. Template signature bytes in `fee.rs` are deliberate sizing data, never
signatures returned for broadcast. Error messages contain no private material.

## Verification

`tests/bip143_vectors.rs` uses the official BIP-143 native P2WPKH SIGHASH_ALL
example: digest and witness are checked exactly. Full serialization is compared
with the published signed transaction after copying its pre-signed P2PK input
(which this crate does not sign). This is one applicable vector, not all BIP-143
script types/sighash modes.

`tests/transactions.rs` covers both signing types, signature verification and
output tampering, fee coverage, exact funding, dust thresholds, deterministic
selection, additional-input fees, invalid metadata, overflow, atomic failure,
parser corruption, mixed 253-input serialization sizing, and the boundaries of
the branch-and-bound window.

`tests/properties.rs` generates random wallets and payments and checks that the
fee always balances inputs against outputs, recipients are untouched, change
is above dust, and a signed transaction never weighs more than the template its
fee was priced on. The branch-and-bound unit tests compare the search with an
exhaustive one on small random pools.

`tests/psbt.rs` checks that the PSBT path produces exactly the same transaction
as direct signing, and covers forged origins, swapped scripts, other wallets
and accounts, non-default sighash requests, `non_witness_utxo` mismatches and
atomicity. `tests/review.rs` covers ownership, forged change and each warning.

The `fuzz/` crate has libFuzzer targets for transaction parsing, PSBT decoding
with review and signing, vault opening, and the builder. CI runs each for two
minutes.

Sources:
- https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki
- https://docs.rs/bitcoin/0.32.102/bitcoin/
