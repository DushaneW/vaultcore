# Contributing

Issues and pull requests are welcome. Use synthetic keys and test networks in
reports and fixtures, never a real recovery phrase. Security problems go
through [SECURITY.md](SECURITY.md).

Before sending a change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

and for the extension, from `extension/`: `npm test` and `npm run typecheck`.

Changes to derivation, fee or signing code need a test that fails without
them. `zeroize` is pinned on purpose; see docs/crypto-core.md before bumping it.
