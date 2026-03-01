// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPrivateMessageReceiver} from "../src/IPrivateMessageReceiver.sol";

contract MockPrivateReceiver is IPrivateMessageReceiver {
    bytes32 public lastFrom;
    bytes public lastPlaintext;
    bool public fail;

    function setFail(bool shouldFail) external {
        fail = shouldFail;
    }

    function receivePrivateMessage(bytes32 fromPrividiumId, bytes calldata plaintext) external {
        if (fail) revert();
        lastFrom = fromPrividiumId;
        lastPlaintext = plaintext;
    }
}
