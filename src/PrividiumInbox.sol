// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BN254} from "./BN254.sol";
import {IPrivateMessageReceiver} from "./IPrivateMessageReceiver.sol";

contract PrividiumInbox {
    using BN254 for BN254.G1Point;

    bytes32 internal constant DS_KDF = keccak256("PRIVIDIUM_ECIES_V1_KDF");
    bytes32 internal constant DS_STREAM = keccak256("PRIVIDIUM_ECIES_V1_STREAM");
    bytes32 internal constant DS_MAC = keccak256("PRIVIDIUM_ECIES_V1_MAC");

    uint256 internal constant PRECOMPILE_GAS_CAP = 20_000;

    struct EnvelopeV1 {
        bytes32 fromPrividiumId;
        bytes32 toPrividiumId;
        address inbox;
        address target;
        uint64 nonce;
        uint256 Rx;
        uint256 Ry;
        bytes ciphertext;
        bytes32 tag;
    }

    address public immutable admin;
    bytes32 public prividiumId;
    uint256 private sk;
    uint256 public pkx;
    uint256 public pky;

    mapping(bytes32 => mapping(uint64 => bool)) public usedNonce;

    event CipherReceived(
        bytes32 indexed toPrividiumId,
        address indexed target,
        uint64 indexed nonce,
        uint256 Rx,
        uint256 Ry,
        bytes32 ciphertextHash
    );
    event MessageDispatched(bytes32 indexed toPrividiumId, address indexed target, uint64 indexed nonce);
    event KeyRotated(uint64 indexed keyId, uint256 pkx, uint256 pky);

    error Unauthorized();
    error InvalidScalar();
    error InvalidInbox();
    error Replay();
    error InvalidPoint();
    error PrecompileFailed();
    error InvalidRecipientId();
    error InvalidTag();
    error TargetNotContract();
    error TargetFailed();

    constructor(address admin_, bytes32 prividiumId_, uint256 sk0) {
        if (admin_ == address(0)) revert Unauthorized();
        admin = admin_;
        prividiumId = prividiumId_;
        _setKey(sk0, 0);
    }

    function rotateKey(uint256 newSk, uint64 keyId) external {
        if (msg.sender != admin) revert Unauthorized();
        _setKey(newSk, keyId);
    }

    /// @notice Decrypts an envelope and dispatches the plaintext to the target receiver.
    /// @dev `env.fromPrividiumId` is self-reported by the envelope creator. It is MAC-protected
    /// (cannot be tampered with after creation) but NOT cryptographically authenticated — any party
    /// that knows the recipient's public key can craft a valid envelope claiming any fromPrividiumId.
    /// For on-chain senders (via `encryptAndWrap`), the sender identity IS authenticated because
    /// only the admin can call that function and it sets fromPrividiumId = prividiumId automatically.
    /// Receivers that need sender authentication should verify the submission path independently.
    function decryptAndDispatch(EnvelopeV1 calldata env) external {
        if (env.inbox != address(this)) revert InvalidInbox();
        if (env.toPrividiumId != prividiumId) revert InvalidRecipientId();
        if (usedNonce[env.toPrividiumId][env.nonce]) revert Replay();
        if (env.Rx == 0 && env.Ry == 0) revert InvalidPoint();
        if (env.Rx >= BN254.P || env.Ry >= BN254.P) revert InvalidPoint();

        BN254.G1Point memory R = BN254.G1Point(env.Rx, env.Ry);
        (bool ok, BN254.G1Point memory S) = BN254.ecMul(R, sk, PRECOMPILE_GAS_CAP);
        if (!ok) revert PrecompileFailed();

        bytes32 K = _deriveK(S, env);
        bytes32 expectedTag = keccak256(
            abi.encode(
                DS_MAC,
                K,
                env.fromPrividiumId,
                env.toPrividiumId,
                address(this),
                env.target,
                env.nonce,
                keccak256(env.ciphertext)
            )
        );
        if (expectedTag != env.tag) revert InvalidTag();

        usedNonce[env.toPrividiumId][env.nonce] = true;
        emit CipherReceived(env.toPrividiumId, env.target, env.nonce, env.Rx, env.Ry, keccak256(env.ciphertext));

        bytes memory plaintext = _streamXor(K, env.ciphertext);

        if (env.target.code.length == 0) revert TargetNotContract();
        try IPrivateMessageReceiver(env.target).receivePrivateMessage(env.fromPrividiumId, plaintext) {
            emit MessageDispatched(env.toPrividiumId, env.target, env.nonce);
        } catch {
            revert TargetFailed();
        }
    }

    function encryptAndWrap(
        uint256 recipientPkx,
        uint256 recipientPky,
        bytes32 recipientId,
        address recipientInbox,
        address target,
        uint64 nonce,
        bytes calldata plaintext
    ) external view returns (bytes memory) {
        if (msg.sender != admin) revert Unauthorized();

        if (recipientPkx == 0 && recipientPky == 0) revert InvalidPoint();
        if (recipientPkx >= BN254.P || recipientPky >= BN254.P) revert InvalidPoint();

        // Derive ephemeral scalar deterministically from sender sk and context
        uint256 r = uint256(keccak256(abi.encode(sk, recipientInbox, nonce))) % BN254.Q;
        if (r == 0) r = 1;

        // R = ephemeral public key
        (bool okR, BN254.G1Point memory R) = BN254.ecMulGenerator(r, PRECOMPILE_GAS_CAP);
        if (!okR) revert PrecompileFailed();

        // S = shared secret via ECDH
        (bool okS, BN254.G1Point memory S) = BN254.ecMul(
            BN254.G1Point(recipientPkx, recipientPky), r, PRECOMPILE_GAS_CAP
        );
        if (!okS) revert PrecompileFailed();

        // KDF (inlined — _deriveK takes EnvelopeV1 calldata which we don't have)
        bytes32 K = keccak256(
            abi.encode(DS_KDF, S.x, S.y, R.x, R.y, prividiumId, recipientId, recipientInbox, target, nonce)
        );

        // Encrypt
        bytes memory ciphertext = _streamXor(K, plaintext);

        // MAC (encrypt-then-MAC)
        bytes32 tag = keccak256(
            abi.encode(DS_MAC, K, prividiumId, recipientId, recipientInbox, target, nonce, keccak256(ciphertext))
        );

        // Build envelope and return ABI-encoded calldata for decryptAndDispatch
        EnvelopeV1 memory env = EnvelopeV1({
            fromPrividiumId: prividiumId,
            toPrividiumId: recipientId,
            inbox: recipientInbox,
            target: target,
            nonce: nonce,
            Rx: R.x,
            Ry: R.y,
            ciphertext: ciphertext,
            tag: tag
        });

        return abi.encodeWithSelector(this.decryptAndDispatch.selector, env);
    }

    function _setKey(uint256 nextSk, uint64 keyId) internal {
        if (nextSk == 0 || nextSk >= BN254.Q) revert InvalidScalar();
        sk = nextSk;
        (bool ok, BN254.G1Point memory pubkey) = BN254.ecMulGenerator(nextSk, PRECOMPILE_GAS_CAP);
        if (!ok || BN254.isInfinity(pubkey)) revert PrecompileFailed();
        pkx = pubkey.x;
        pky = pubkey.y;
        emit KeyRotated(keyId, pubkey.x, pubkey.y);
    }

    function _deriveK(BN254.G1Point memory S, EnvelopeV1 calldata env) internal view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    DS_KDF,
                    S.x,
                    S.y,
                    env.Rx,
                    env.Ry,
                    env.fromPrividiumId,
                    env.toPrividiumId,
                    address(this),
                    env.target,
                    env.nonce
                )
            );
    }

    function _streamXor(bytes32 K, bytes calldata input) internal pure returns (bytes memory out) {
        out = new bytes(input.length);
        uint256 blocks = (input.length + 31) / 32;

        for (uint32 i = 0; i < blocks; i++) {
            bytes32 stream = keccak256(abi.encode(DS_STREAM, K, i));
            uint256 base = uint256(i) * 32;
            for (uint256 j = 0; j < 32 && base + j < input.length; j++) {
                out[base + j] = bytes1(uint8(input[base + j]) ^ uint8(stream[j]));
            }
        }
    }
}
