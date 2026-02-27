# Prividium BN254 ECIES Inbox

This repository contains:

- Solidity BN254 helper library (`src/BN254.sol`)
- Solidity inbox/decryptor contract (`src/PrividiumInbox.sol`)
- Receiver interface (`src/IPrivateMessageReceiver.sol`)
- Foundry tests (`test/PrividiumInbox.t.sol`)
- Rust reference CLI encryptor (`rust/prividium-ecies`)

## Cryptography profile

- Curve: BN254 / alt_bn128 G1
- ECDH: `S = r * PK` (off-chain sender) and `S = sk * R` (on-chain receiver)
- KDF: `keccak256(abi.encode(...))` with strict domain separation
- Stream cipher: keccak stream XOR (`abi.encode(DS_STREAM, K, uint32(i))`)
- Integrity: Encrypt-then-MAC using keccak (`abi.encode(DS_MAC, ...)`)

No plaintext is emitted in events, revert strings, return values, or external calls other than the private-state receiver dispatch.

## Key management

`PrividiumInbox` stores the private key scalar `sk` and caches the derived public key (`pkx`, `pky`).

- Constructor validates `sk0 in [1, q-1]`, stores `sk`, derives and stores PK.
- `rotateKey(newSk, keyId)` (admin-only) validates `newSk`, updates `sk`, recomputes PK, emits `KeyRotated`.

Publish public key to senders using `pkx()` / `pky()`.

## Rust reference encryptor

`rust/prividium-ecies` exposes:

```bash
cargo run --manifest-path rust/prividium-ecies/Cargo.toml -- \
  encrypt \
  --pkx <decimal-or-0x> \
  --pky <decimal-or-0x> \
  --to-id <0x32-byte-id> \
  --inbox <0xInboxAddress> \
  --target <0xTargetAddress> \
  --nonce <u64> \
  --plaintext-hex <0x...> \
  [--deterministic-r-hex <0x...>]
```

Output JSON includes:

- `EnvelopeV1` fields (`toPrividiumId`, `inbox`, `target`, `nonce`, `Rx`, `Ry`, `ciphertext`, `tag`)
- `calldata` for `decryptAndDispatch(EnvelopeV1)`

Use `--deterministic-r-hex` for golden vectors.

## Sending flow

1. Query inbox PK (`pkx`, `pky`) from chain.
2. Encrypt off-chain with `prividium-ecies encrypt`.
3. Submit returned calldata to `PrividiumInbox.decryptAndDispatch`.
4. Inbox verifies MAC, decrypts, marks nonce used, dispatches plaintext to target receiver.

## Receiver integration

Target contracts implement:

```solidity
function receivePrivateMessage(bytes32 fromPrividiumId, bytes calldata plaintext) external;
```

## Foundry tests

Tests cover:

- Deterministic golden vector-style decrypt/dispatch
- Tag mismatch
- Replay protection
- Point validation errors
- Precompile failure path for invalid curve point
- Key rotation behavior
- Gas measurements for 32/128/512 byte payloads

Run (when Foundry is installed):

```bash
forge test -vv
forge snapshot
```
