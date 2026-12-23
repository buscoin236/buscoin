# buscoin

[![CI](https://github.com/buscoin236/buscoin/actions/workflows/ci.yml/badge.svg)](https://github.com/buscoin236/buscoin/actions/workflows/ci.yml)

`buscoin` is a Proof-of-Work Layer-1 blockchain implementation written in Rust. It uses a smooth exponential decay emission schedule, pure-integer consensus arithmetic, post-quantum transaction signatures (FIPS 204 and FIPS 205), a compressed 256-bit Sparse Merkle Tree for account state, and `Noise_XX` encrypted P2P networking.

## Status

Pre-testnet release candidate (`v1.0.0-rc.2`). Core consensus, atomic `redb` persistence, encrypted P2P transport, light-client state proofs, and offline-signing CLI wallets are implemented and tested locally.

No public testnet or mainnet exists yet. The codebase has not undergone an external security audit, and the current genesis block uses devnet difficulty.

## Consensus Parameters

| Parameter | Specification |
| --- | --- |
| Supply cap | `23,420,000 BUS` (`23,420,000,000,000` stops; `1 BUS = 1,000,000` stops) |
| Block reward | `(MAX_SUPPLY_STOPS - emitted_stops) / 3,404,760` (integer division) |
| Emission half-life | `2,360,000` blocks (~4.49 years at 60 s target interval) |
| Block 0 reward | `6,878,605` stops |
| Cumulative emission at block `2,360,000` | `11,710,001,047,733` stops |
| Proof of Work | 256-bit BLAKE3 header hash; per-block integer LWMA retargeting |
| State commitment | 256-bit compressed Sparse Merkle Tree (BLAKE3 domain-separated) |
| Address encoding | Bech32m (`bus1...`) over `BLAKE3("buscoin.v1.address", scheme_id \|\| pubkey)` |
| Block / tx limits | `MAX_BLOCK_BYTES = 2 MiB`, `MAX_TX_BYTES = 32 KiB`, `MIN_FEE_PER_BYTE = 1 stop` |

All consensus logic in `buscoin-core` is integer-only (no floating-point operations). Supply conservation (`sum(balances) == emitted_supply <= MAX_SUPPLY_STOPS`) is checked on every block and reorganization.

## Architecture

The workspace is split into four crates (plus an excluded `fuzz` crate):

- `crates/buscoin-core`: Block and transaction types, U-236 decay schedule, LWMA difficulty adjustment, BLAKE3 PoW, Bech32m addresses, dual-tier signatures, and the compressed Sparse Merkle Tree with light-client proof verification.
- `crates/buscoin-storage`: Atomic `redb` storage (`ACCOUNTS`, `SMT_NODES`, `BLOCK_META`, `UNDO_LOGS`, `TIP`), undo-log chain reorganizations, block locators, and snapshot-consistent account proof generation.
- `crates/buscoin-node`: Single-owner `ChainActor`, byte-weighted mempool (with RBF and reorg resurrection), cancellable `rayon` CPU miner, `Noise_XX` P2P layer, headers-first sync, and Axum JSON HTTP RPC.
- `crates/buscoin-cli`: Offline transaction signing, Argon2id + ChaCha20Poly1305 encrypted keystores (`0600` permissions, `zeroize` on drop), and RPC client including client-side SMT proof verification.

### Signature Schemes

Addresses commit to a 32-byte BLAKE3 hash of the scheme identifier and public key bundle; raw public keys are not revealed on-chain until an account spends.

- Tier 1 (`standard`): Hybrid `Ed25519 + ML-DSA-65` (FIPS 204). Both signatures must verify.
- Tier 2 (`vault`): `ML-DSA-65 + SLH-DSA-SHAKE-128s` (FIPS 204 + FIPS 205), with no classical elliptic-curve dependency.
- Scheme `0xFF`: Reserved for future standardized schemes.

### State Tree and Light Proofs

Account state is committed in a canonical MSB-first 256-bit compressed Sparse Merkle Tree (`buscoin.v1.smt.leaf` and `buscoin.v1.smt.node`). Accounts with `balance == 0 && nonce == 0` are pruned; single-leaf subtrees collapse directly to their leaf hash so `state_root` is independent of insertion or deletion order.

Nodes serve atomic header + Merkle proof bundles at `GET /v1/proof/:address`. Clients verify inclusion or non-inclusion directly against `header.state_root` and the header's PoW target without syncing state.

### P2P Transport

Peers communicate over `Noise_XX_25519_ChaChaPoly_BLAKE2s` with chunked framing and fixed-int bounded `bincode` deserialization (strict byte limits and trailing-byte rejection). Nodes persist their static X25519 identity key (`0600`), derive a 32-byte `NodeId` (`buscoin.v1.node_id`), reject self/duplicate connections, separate inbound (32) and outbound (8) slots, enforce `/16` IPv4 and `/32` IPv6 subnet caps, apply handshake timeouts and token-bucket rate limits, and maintain a persisted `PeerBook` with exponential reconnect backoff.

## Building and Testing

Requires Rust 1.85+.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

### Fuzzing

Five `cargo-fuzz` targets live in `fuzz/` (excluded from the main workspace so stable builds do not require nightly):

- `fuzz_noise_frame`
- `fuzz_net_message`
- `fuzz_tx_verify`
- `fuzz_block_validate`
- `fuzz_smt_proof`

```sh
cargo +nightly fuzz run fuzz_net_message -- -max_total_time=60
```

## Running Locally

Create a `standard` wallet and a `vault` wallet:

```sh
./target/release/buscoin-cli wallet new --out /tmp/alice.key --tier standard
./target/release/buscoin-cli wallet new --out /tmp/bob.key --tier vault
```

Start a mining node:

```sh
ALICE=$(./target/release/buscoin-cli wallet address --key /tmp/alice.key)
./target/release/buscoin-node \
  --db /tmp/node1.redb \
  --listen 127.0.0.1:9001 \
  --rpc 127.0.0.1:8545 \
  --mine \
  --miner-address "$ALICE"
```

Start a second node connected to the first:

```sh
./target/release/buscoin-node \
  --db /tmp/node2.redb \
  --listen 127.0.0.1:9002 \
  --peer 127.0.0.1:9001 \
  --rpc 127.0.0.1:8546
```

Query node info, send a transaction, and verify a light-client state proof:

```sh
BOB=$(./target/release/buscoin-cli wallet address --key /tmp/bob.key)

./target/release/buscoin-cli info --rpc http://127.0.0.1:8546
./target/release/buscoin-cli send --key /tmp/alice.key --to "$BOB" --amount 5 --rpc http://127.0.0.1:8546
./target/release/buscoin-cli verify-proof "$BOB" --rpc http://127.0.0.1:8546
```

## Known Limitations

- Single network profile: `--network devnet|testnet|mainnet` separation, distinct chain IDs, production starting difficulty, and DNS/seed bootstrap lists are not wired yet.
- BLAKE3 PoW hardware asymmetry: BLAKE3 is compute-bound and heavily favors GPUs/FPGAs over CPUs. Launching a low-hashrate public mainnet without sufficient GPU hashrate carries a high 51% attack risk.
- Post-quantum signature size: ML-DSA-65 and SLH-DSA signatures are significantly larger than Ed25519; throughput under `MAX_BLOCK_BYTES = 2 MiB` is bounded accordingly.
- Unaudited implementation: Cryptographic bindings, P2P state machines, and consensus validation have not been independently audited.

## License

MIT. See [LICENSE](LICENSE).
