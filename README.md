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
  --from-id <0x32-byte-sender-id> \
  --to-id <0x32-byte-recipient-id> \
  --inbox <0xInboxAddress> \
  --target <0xTargetAddress> \
  --nonce <u64> \
  --plaintext-hex <0x...> \
  [--deterministic-r-hex <0x...>]
```

Output JSON includes:

- `EnvelopeV1` fields (`fromPrividiumId`, `toPrividiumId`, `inbox`, `target`, `nonce`, `Rx`, `Ry`, `ciphertext`, `tag`)
- `calldata` for `decryptAndDispatch(EnvelopeV1)`

Use `--deterministic-r-hex` for golden vectors.

## Sending flow

1. Query inbox PK (`pkx`, `pky`) and `prividiumId` from chain.
2. Encrypt off-chain with `prividium-ecies encrypt` (passing `--from-id` and `--to-id`).
3. Submit returned calldata to `PrividiumInbox.decryptAndDispatch`.
4. Inbox validates `toPrividiumId` matches its own `prividiumId`, verifies MAC, decrypts, marks nonce used, dispatches plaintext with `fromPrividiumId` to target receiver.

## Local end-to-end demo

Run a full encrypt → decrypt → dispatch cycle on a local Anvil chain.

### 1. Start Anvil and build the Rust CLI

```bash
anvil &
cargo build --release --manifest-path rust/prividium-ecies/Cargo.toml
```

### 2. Deploy contracts

```bash
# Deploy MockPrivateReceiver (or your own IPrivateMessageReceiver)
RECEIVER=$(forge create test/MockPrivateReceiver.sol:MockPrivateReceiver \
  --rpc-url http://127.0.0.1:8545 \
  --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
  --broadcast --json | jq -r '.deployedTo')

# Deploy PrividiumInbox (admin=account0, sk=7)
PRIVID=$(cast keccak "demo-prividium")
INBOX=$(forge create src/PrividiumInbox.sol:PrividiumInbox \
  --rpc-url http://127.0.0.1:8545 \
  --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
  --broadcast \
  --constructor-args 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 "$PRIVID" 7 \
  --json | jq -r '.deployedTo')
```

### 3. Query the public key

```bash
PKX=$(cast call "$INBOX" "pkx()" --rpc-url http://127.0.0.1:8545)
PKY=$(cast call "$INBOX" "pky()" --rpc-url http://127.0.0.1:8545)
```

### 4. Encrypt a message

```bash
# "hello private world" = 0x68656c6c6f207072697661746520776f726c64
SENDER_ID=$(cast keccak "external-sender")
JSON=$(cargo run --release --manifest-path rust/prividium-ecies/Cargo.toml -- encrypt \
  --pkx "$PKX" --pky "$PKY" \
  --from-id "$SENDER_ID" \
  --to-id "$PRIVID" \
  --inbox "$INBOX" \
  --target "$RECEIVER" \
  --nonce 1 \
  --plaintext-hex 0x68656c6c6f207072697661746520776f726c64)

CALLDATA=$(echo "$JSON" | jq -r '.calldata')
```

### 5. Submit to the inbox

```bash
cast send "$INBOX" "$CALLDATA" \
  --rpc-url http://127.0.0.1:8545 \
  --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
```

### 6. Verify decryption

```bash
cast call "$RECEIVER" "lastPlaintext()" --rpc-url http://127.0.0.1:8545
# Decode: the ABI-encoded bytes should contain 68656c6c6f207072697661746520776f726c64
# which is "hello private world"

cast call "$RECEIVER" "lastFrom()" --rpc-url http://127.0.0.1:8545
# Should match $SENDER_ID (the sender's identity)
```

## On-chain encryption (`encryptAndWrap`)

`PrividiumInbox.encryptAndWrap` lets one inbox encrypt a message for another inbox entirely on-chain — no Rust CLI needed. This is the building block for prividium-to-prividium private messaging (e.g. cross-chain via ZKsync interop).

```solidity
function encryptAndWrap(
    uint256 recipientPkx,
    uint256 recipientPky,
    bytes32 recipientId,
    address recipientInbox,
    address target,
    uint64 nonce,
    bytes calldata plaintext
) external view returns (bytes memory calldata_)
```

The function is admin-only and `view` (reads `sk` from storage, calls the ecMul precompile, no state changes). It returns ABI-encoded calldata for `decryptAndDispatch` on the recipient inbox.

### On-chain encryption end-to-end demo

Demonstrates Inbox A encrypting a message that Inbox B decrypts and dispatches — all on a local Anvil chain.

#### 1. Start Anvil

```bash
anvil &
```

#### 2. Deploy two inboxes and two receivers

```bash
RPC=http://127.0.0.1:8545
PK0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
ADMIN=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266

RECEIVER_A=$(forge create test/MockPrivateReceiver.sol:MockPrivateReceiver \
  --rpc-url $RPC --private-key $PK0 --broadcast --json | jq -r '.deployedTo')

RECEIVER_B=$(forge create test/MockPrivateReceiver.sol:MockPrivateReceiver \
  --rpc-url $RPC --private-key $PK0 --broadcast --json | jq -r '.deployedTo')

ID_A=$(cast keccak "inbox-A")
INBOX_A=$(forge create src/PrividiumInbox.sol:PrividiumInbox \
  --rpc-url $RPC --private-key $PK0 --broadcast \
  --constructor-args $ADMIN "$ID_A" 7 \
  --json | jq -r '.deployedTo')

ID_B=$(cast keccak "inbox-B")
INBOX_B=$(forge create src/PrividiumInbox.sol:PrividiumInbox \
  --rpc-url $RPC --private-key $PK0 --broadcast \
  --constructor-args $ADMIN "$ID_B" 13 \
  --json | jq -r '.deployedTo')
```

#### 3. Query Inbox B's public key

```bash
PKX_B=$(cast call "$INBOX_B" "pkx()" --rpc-url $RPC)
PKY_B=$(cast call "$INBOX_B" "pky()" --rpc-url $RPC)
```

#### 4. Encrypt on-chain (Inbox A → Inbox B)

`encryptAndWrap` is a `view` call — it runs on Inbox A using Inbox A's private key and returns calldata targeting Inbox B.

```bash
# "hello from chain A" = 0x68656c6c6f2066726f6d20636861696e2041
CALLDATA=$(cast call "$INBOX_A" \
  "encryptAndWrap(uint256,uint256,bytes32,address,address,uint64,bytes)(bytes)" \
  "$PKX_B" "$PKY_B" "$ID_B" "$INBOX_B" "$RECEIVER_B" 1 \
  0x68656c6c6f2066726f6d20636861696e2041 \
  --from $ADMIN \
  --rpc-url $RPC)
```

#### 5. Submit to Inbox B

```bash
cast send "$INBOX_B" $CALLDATA \
  --rpc-url $RPC \
  --private-key $PK0
```

#### 6. Verify decryption

```bash
cast call "$RECEIVER_B" "lastPlaintext()" --rpc-url $RPC
# ABI-encoded bytes containing 68656c6c6f2066726f6d20636861696e2041
# which is "hello from chain A"

cast call "$RECEIVER_B" "lastFrom()" --rpc-url $RPC
# Should match $ID_A (the sender inbox's prividiumId)
```

#### 7. (Optional) Reverse direction — Inbox B → Inbox A

```bash
PKX_A=$(cast call "$INBOX_A" "pkx()" --rpc-url $RPC)
PKY_A=$(cast call "$INBOX_A" "pky()" --rpc-url $RPC)

# "reply from chain B" = 0x7265706c792066726f6d20636861696e2042
CALLDATA_BA=$(cast call "$INBOX_B" \
  "encryptAndWrap(uint256,uint256,bytes32,address,address,uint64,bytes)(bytes)" \
  "$PKX_A" "$PKY_A" "$ID_A" "$INBOX_A" "$RECEIVER_A" 1 \
  0x7265706c792066726f6d20636861696e2042 \
  --from $ADMIN \
  --rpc-url $RPC)

cast send "$INBOX_A" $CALLDATA_BA \
  --rpc-url $RPC \
  --private-key $PK0

cast call "$RECEIVER_A" "lastPlaintext()" --rpc-url $RPC
# Should contain 7265706c792066726f6d20636861696e2042 = "reply from chain B"
```

### Integration with ZKsync interop

In a cross-chain setup, the flow becomes:

1. Inbox A on chain 1 calls `encryptAndWrap` to produce calldata for Inbox B on chain 2
2. The calldata is submitted as a cross-chain message via ZKsync interop
3. Inbox B on chain 2 receives and executes `decryptAndDispatch`, delivering the plaintext to the target

The `encryptAndWrap` function returns raw calldata, so it composes directly with any cross-chain message relay.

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
- On-chain encrypt/decrypt round-trip (`encryptAndWrap` → `decryptAndDispatch`)
- Bidirectional on-chain encryption (Inbox A ↔ Inbox B)
- `encryptAndWrap` access control, determinism, nonce sensitivity, and key rotation

Run (when Foundry is installed):

```bash
forge test -vv
forge snapshot
```
