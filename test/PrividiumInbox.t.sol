// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PrividiumInbox} from "../src/PrividiumInbox.sol";
import {MockPrivateReceiver} from "./MockPrivateReceiver.sol";
import {BN254} from "../src/BN254.sol";

contract PrividiumInboxTest is Test {
    bytes32 internal constant FROM_ID = keccak256("from-prividium");
    bytes32 internal constant SENDER_ID = keccak256("sender-prividium");

    bytes32 internal constant DS_KDF = keccak256("PRIVIDIUM_ECIES_V1_KDF");
    bytes32 internal constant DS_STREAM = keccak256("PRIVIDIUM_ECIES_V1_STREAM");
    bytes32 internal constant DS_MAC = keccak256("PRIVIDIUM_ECIES_V1_MAC");

    PrividiumInbox internal inbox;
    MockPrivateReceiver internal receiver;

    PrividiumInbox internal inboxB;
    MockPrivateReceiver internal receiverB;
    bytes32 internal constant ID_B = keccak256("prividium-B");

    function setUp() external {
        inbox = new PrividiumInbox(address(this), FROM_ID, 7);
        receiver = new MockPrivateReceiver();

        inboxB = new PrividiumInbox(address(this), ID_B, 13);
        receiverB = new MockPrivateReceiver();
    }

    function testGoldenVectorDeterministicR() external {
        PrividiumInbox.EnvelopeV1 memory env = _buildEnvelope(bytes("hello private world"), 1, 9, inbox.pkx(), inbox.pky());
        inbox.decryptAndDispatch(env);

        assertEq(receiver.lastFrom(), SENDER_ID);
        assertEq(receiver.lastPlaintext(), bytes("hello private world"));
    }

    function testTagMismatch() external {
        PrividiumInbox.EnvelopeV1 memory env = _buildEnvelope(bytes("tamper"), 2, 9, inbox.pkx(), inbox.pky());
        env.tag = bytes32(uint256(env.tag) ^ 1);
        vm.expectRevert(PrividiumInbox.InvalidTag.selector);
        inbox.decryptAndDispatch(env);
    }

    function testReplayNonce() external {
        PrividiumInbox.EnvelopeV1 memory env = _buildEnvelope(bytes("replay"), 3, 9, inbox.pkx(), inbox.pky());
        inbox.decryptAndDispatch(env);

        vm.expectRevert(PrividiumInbox.Replay.selector);
        inbox.decryptAndDispatch(env);
    }

    function testInfinityPointRejected() external {
        PrividiumInbox.EnvelopeV1 memory env = _buildEnvelope(bytes("x"), 4, 9, inbox.pkx(), inbox.pky());
        env.Rx = 0;
        env.Ry = 0;
        vm.expectRevert(PrividiumInbox.InvalidPoint.selector);
        inbox.decryptAndDispatch(env);
    }

    function testFieldBoundRejected() external {
        PrividiumInbox.EnvelopeV1 memory env = _buildEnvelope(bytes("x"), 5, 9, inbox.pkx(), inbox.pky());
        env.Rx = BN254.P;
        vm.expectRevert(PrividiumInbox.InvalidPoint.selector);
        inbox.decryptAndDispatch(env);
    }

    function testInvalidPointPrecompileFailure() external {
        PrividiumInbox.EnvelopeV1 memory env = _buildEnvelope(bytes("x"), 6, 9, inbox.pkx(), inbox.pky());
        env.Rx = 1;
        env.Ry = 1;
        vm.expectRevert(PrividiumInbox.PrecompileFailed.selector);
        inbox.decryptAndDispatch(env);
    }

    function testRotateKeyOldFailsNewSucceeds() external {
        PrividiumInbox.EnvelopeV1 memory oldEnv = _buildEnvelope(bytes("rotate-ok"), 7, 9, inbox.pkx(), inbox.pky());

        inbox.rotateKey(11, 1);
        vm.expectRevert(PrividiumInbox.InvalidTag.selector);
        inbox.decryptAndDispatch(oldEnv);

        PrividiumInbox.EnvelopeV1 memory newEnv = _buildEnvelope(bytes("rotate-ok"), 8, 9, inbox.pkx(), inbox.pky());
        inbox.decryptAndDispatch(newEnv);
        assertEq(receiver.lastPlaintext(), bytes("rotate-ok"));
    }

    function testGas_32() external {
        _measureGas(32, 1001);
    }

    function testGas_128() external {
        _measureGas(128, 1002);
    }

    function testGas_512() external {
        _measureGas(512, 1003);
    }

    function _measureGas(uint256 len, uint64 nonce) internal {
        bytes memory m = new bytes(len);
        for (uint256 i; i < len; i++) m[i] = bytes1(uint8(i));

        PrividiumInbox.EnvelopeV1 memory env = _buildEnvelope(m, nonce, 9, inbox.pkx(), inbox.pky());
        uint256 g0 = gasleft();
        inbox.decryptAndDispatch(env);
        emit log_named_uint("decryptAndDispatch gas", g0 - gasleft());
    }

    function testEncryptDecryptRoundTrip() external {
        bytes memory plaintext = bytes("hello from inbox A");
        uint64 nonce = 42;

        bytes memory callData = inbox.encryptAndWrap(
            inboxB.pkx(), inboxB.pky(), ID_B, address(inboxB), address(receiverB), nonce, plaintext
        );

        (bool success,) = address(inboxB).call(callData);
        assertTrue(success);
        assertEq(receiverB.lastPlaintext(), plaintext);
        assertEq(receiverB.lastFrom(), FROM_ID);
    }

    function testEncryptDecryptBidirectional() external {
        // inbox → inboxB
        bytes memory msgAtoB = bytes("A to B");
        bytes memory callDataAB = inbox.encryptAndWrap(
            inboxB.pkx(), inboxB.pky(), ID_B, address(inboxB), address(receiverB), 1, msgAtoB
        );
        (bool ok1,) = address(inboxB).call(callDataAB);
        assertTrue(ok1);
        assertEq(receiverB.lastPlaintext(), msgAtoB);

        // inboxB → inbox
        bytes memory msgBtoA = bytes("B to A");
        bytes memory callDataBA = inboxB.encryptAndWrap(
            inbox.pkx(), inbox.pky(), FROM_ID, address(inbox), address(receiver), 1, msgBtoA
        );
        (bool ok2,) = address(inbox).call(callDataBA);
        assertTrue(ok2);
        assertEq(receiver.lastPlaintext(), msgBtoA);
    }

    function testEncryptUnauthorized() external {
        uint256 bPkx = inboxB.pkx();
        uint256 bPky = inboxB.pky();
        vm.prank(address(0xdead));
        (bool success, bytes memory ret) = address(inbox).call(
            abi.encodeCall(
                inbox.encryptAndWrap,
                (bPkx, bPky, ID_B, address(inboxB), address(receiverB), uint64(1), bytes("x"))
            )
        );
        assertFalse(success);
        assertEq(bytes4(ret), PrividiumInbox.Unauthorized.selector);
    }

    function testEncryptDeterminism() external {
        bytes memory cd1 = inbox.encryptAndWrap(
            inboxB.pkx(), inboxB.pky(), ID_B, address(inboxB), address(receiverB), 99, bytes("deterministic")
        );
        bytes memory cd2 = inbox.encryptAndWrap(
            inboxB.pkx(), inboxB.pky(), ID_B, address(inboxB), address(receiverB), 99, bytes("deterministic")
        );
        assertEq(cd1, cd2);
    }

    function testEncryptDifferentNonces() external {
        bytes memory cd1 = inbox.encryptAndWrap(
            inboxB.pkx(), inboxB.pky(), ID_B, address(inboxB), address(receiverB), 1, bytes("same msg")
        );
        bytes memory cd2 = inbox.encryptAndWrap(
            inboxB.pkx(), inboxB.pky(), ID_B, address(inboxB), address(receiverB), 2, bytes("same msg")
        );
        assertTrue(keccak256(cd1) != keccak256(cd2));
    }

    function testEncryptAfterKeyRotation() external {
        // Encrypt before rotation
        bytes memory cd1 = inbox.encryptAndWrap(
            inboxB.pkx(), inboxB.pky(), ID_B, address(inboxB), address(receiverB), 1, bytes("before rotate")
        );

        // Rotate sender's key
        inbox.rotateKey(17, 1);

        // Encrypt after rotation (different nonce to avoid replay)
        bytes memory cd2 = inbox.encryptAndWrap(
            inboxB.pkx(), inboxB.pky(), ID_B, address(inboxB), address(receiverB), 2, bytes("after rotate")
        );

        // Both should decrypt correctly on recipient
        (bool ok1,) = address(inboxB).call(cd1);
        assertTrue(ok1);
        assertEq(receiverB.lastPlaintext(), bytes("before rotate"));

        (bool ok2,) = address(inboxB).call(cd2);
        assertTrue(ok2);
        assertEq(receiverB.lastPlaintext(), bytes("after rotate"));
    }

    function testTargetEOARejected() external {
        // Build an envelope targeting an EOA (no code)
        address eoa = address(0xbeef);
        (bool okR, BN254.G1Point memory R) = BN254.ecMul(BN254.G1Point(1, 2), 9, 20_000);
        assertTrue(okR);
        (bool okS, BN254.G1Point memory S) = BN254.ecMul(BN254.G1Point(inbox.pkx(), inbox.pky()), 9, 20_000);
        assertTrue(okS);

        bytes32 K = keccak256(abi.encode(DS_KDF, S.x, S.y, R.x, R.y, SENDER_ID, FROM_ID, address(inbox), eoa, uint64(900)));
        bytes memory ciphertext = _streamXor(K, bytes("eoa-test"));

        PrividiumInbox.EnvelopeV1 memory env = PrividiumInbox.EnvelopeV1({
            fromPrividiumId: SENDER_ID,
            toPrividiumId: FROM_ID,
            inbox: address(inbox),
            target: eoa,
            nonce: 900,
            Rx: R.x,
            Ry: R.y,
            ciphertext: ciphertext,
            tag: keccak256(abi.encode(DS_MAC, K, SENDER_ID, FROM_ID, address(inbox), eoa, uint64(900), keccak256(ciphertext)))
        });

        vm.expectRevert(PrividiumInbox.TargetNotContract.selector);
        inbox.decryptAndDispatch(env);
    }

    function _buildEnvelope(
        bytes memory plaintext,
        uint64 nonce,
        uint256 r,
        uint256 pkx,
        uint256 pky
    ) internal view returns (PrividiumInbox.EnvelopeV1 memory env) {
        (bool okR, BN254.G1Point memory R) = BN254.ecMul(BN254.G1Point(1, 2), r, 20_000);
        assertTrue(okR);
        (bool okS, BN254.G1Point memory S) = BN254.ecMul(BN254.G1Point(pkx, pky), r, 20_000);
        assertTrue(okS);

        bytes32 K = keccak256(abi.encode(DS_KDF, S.x, S.y, R.x, R.y, SENDER_ID, FROM_ID, address(inbox), address(receiver), nonce));

        bytes memory ciphertext = _streamXor(K, plaintext);

        env = PrividiumInbox.EnvelopeV1({
            fromPrividiumId: SENDER_ID,
            toPrividiumId: FROM_ID,
            inbox: address(inbox),
            target: address(receiver),
            nonce: nonce,
            Rx: R.x,
            Ry: R.y,
            ciphertext: ciphertext,
            tag: keccak256(
                abi.encode(DS_MAC, K, SENDER_ID, FROM_ID, address(inbox), address(receiver), nonce, keccak256(ciphertext))
            )
        });
    }

    function _streamXor(bytes32 K, bytes memory input) internal pure returns (bytes memory out) {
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
