# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

BN254-based ECIES encryption protocol for private message passing on EVM blockchains. Hybrid Solidity + Rust project: Solidity contracts handle on-chain decryption and message dispatch, Rust CLI handles off-chain encryption.

## Build & Test Commands

### Solidity (Foundry)
```bash
forge build                       # Compile contracts
forge test -vv                    # Run all tests verbose
forge test --mt testGolden -vvv   # Run a single test by name match
forge snapshot                    # Update gas snapshots (.gas-snapshot)
```

### Rust CLI
```bash
cargo build --manifest-path rust/prividium-ecies/Cargo.toml
cargo test --manifest-path rust/prividium-ecies/Cargo.toml
cargo run --manifest-path rust/prividium-ecies/Cargo.toml -- encrypt \
  --pkx <value> --pky <value> --from-id <0x...> --to-id <0x...> \
  --inbox <0x...> --target <0x...> --nonce <u64> \
  --plaintext-hex <0x...>
```

## Architecture

### Integration Flow
1. Sender queries recipient's public key from `PrividiumInbox` (`pkx()`, `pky()`)
2. Sender encrypts off-chain using the Rust CLI (`prividium-ecies encrypt`)
3. Sender submits ABI-encoded calldata to `inbox.decryptAndDispatch(envelope)`
4. Inbox verifies MAC, decrypts on-chain, calls target's `receivePrivateMessage(fromId, plaintext)`

### Cryptographic Protocol (must stay identical across Solidity and Rust)
- **ECDH**: Shared secret `S = sk * R` (receiver's key × sender's ephemeral point)
- **KDF**: Domain-separated Keccak256 (`PRIVIDIUM_ECIES_V1_KDF`)
- **Stream cipher**: Keccak256-based XOR per 32-byte block (`PRIVIDIUM_ECIES_V1_STREAM`)
- **MAC**: Encrypt-then-MAC with domain separation (`PRIVIDIUM_ECIES_V1_MAC`)
- No plaintext is ever leaked in events or reverts

### Key Contracts
- **`BN254.sol`** — Lightweight BN254 curve library (ecMul via EVM precompile 0x07)
- **`PrividiumInbox.sol`** — Core contract: key management, ECDH, decrypt, dispatch. Immutable admin, replay protection via `usedNonce` mapping
- **`IPrivateMessageReceiver.sol`** — Interface that target contracts must implement

### Rust CLI (`rust/prividium-ecies/`)
Reference encryption implementation using Arkworks (ark-bn254) and Alloy types. Outputs JSON envelope + ABI-encoded calldata. Supports `--deterministic-r-hex` for reproducible golden vectors in tests.

## Protocol Invariants (MUST verify when modifying contracts)
- **Sender identity**: `receivePrivateMessage(fromPrividiumId, ...)` must pass the *sender's* identity, never the decrypting inbox's own `prividiumId`. The `fromPrividiumId` comes from the envelope and is MAC-protected.
- **Recipient validation**: `decryptAndDispatch` must verify `env.toPrividiumId == prividiumId` — the envelope's declared recipient must match the inbox's configured identity. Without this check, replay protection is keyed by an attacker-controlled value.
- **All envelope fields in KDF and MAC**: Every identity field (`fromPrividiumId`, `toPrividiumId`, `inbox`, `target`, `nonce`) must be included in both the KDF and MAC computations. Omitting a field allows it to be swapped without detection.
- **Protocol symmetry**: Any field added to `EnvelopeV1` in Solidity must also be added in the Rust CLI's `sol!` struct, KDF, MAC, CLI args, and JSON output. Run both `forge test` and `cargo test` after protocol changes.

## Design Review Checklist (before finalizing new features)
- When a contract dispatches an identity to a receiver, ask: "whose identity is this?" — is it the sender, receiver, or relayer?
- When a value from an envelope is used as a mapping key, ask: "is this value validated against on-chain state, or is it purely attacker-controlled?"
- When adding cross-contract communication, trace the full message flow and verify identity/authorization at each hop.

## Foundry Config Notes
- Solidity 0.8.24, optimizer 200 runs, via-IR enabled
- FFI and fs read/write permissions are enabled
- forge-std v1.15.0 as git submodule in `lib/`
