# Security policy

VaultCore is experimental, pre-1.0 wallet infrastructure. It has not received an
independent security audit. Only the current development branch is maintained;
there are no supported release branches yet.

## Reporting

Use GitHub's **Security → Report a vulnerability** when private vulnerability
reporting is enabled for this repository. Never put exploit details, private
keys, recovery phrases or wallet data into a public issue.

If that option is unavailable, open an issue requesting a private contact
channel without disclosing the vulnerability. Response times are not guaranteed.

## Boundaries

The library derives keys and signs transactions offline. It does not establish
that UTXOs exist, authenticate RPC responses, validate full Bitcoin consensus,
reserve addresses, prevent concurrent spending or broadcast transactions.
Applications must authenticate prevouts and approve recipients and actual fees.

The parser accepts structural encodings; it is not a transaction-validity oracle.
Tests include official BIP vectors, malformed fixtures and property tests, and
CI runs short fuzzing sessions; none of this amounts to an audit.

PSBT signing treats the PSBT as hostile and only signs inputs whose key origins
derive the keys that own them. It does not require full previous transactions,
so it does not rule out the two-PSBT SegWit v0 fee attack described in
docs/bitcoin.md.

The vault encrypts a secret under a password (Argon2id, XChaCha20-Poly1305).
Its strength is bounded by the password. The browser extension keeps the sealed
vault in extension storage and the unlocked wallet only in popup memory; it
trusts mempool.space for balances and UTXO amounts and only runs on test
networks. Secret erasure is best-effort within the documented dependency limits.
See docs/crypto-core.md and docs/bitcoin.md for implementation details.
