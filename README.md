# keccak-selector

Local Keccak-256 selector tool. It normalises a function signature, hashes it with a
built-in Keccak sponge and prints the 4-byte selector, so a call target can be verified
without an RPC endpoint.

```sh
cargo run --quiet -- 'transfer(address,uint256)'
# 0xa9059cbb
```

Signatures must be `name(type,...)`; spaces around parameters are dropped before hashing.
`--raw` prints the full 32-byte hash under the selector and `--json` prints one object
with the canonical signature, selector and optional hash. Invalid input exits with 2.

Tests: `cargo test`.
