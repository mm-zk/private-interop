// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPrivateMessageReceiver {
    function receivePrivateMessage(bytes32 fromPrividiumId, bytes calldata plaintext) external;
}
