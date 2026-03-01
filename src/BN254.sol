// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library BN254 {
    uint256 internal constant P =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 internal constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct G1Point {
        uint256 x;
        uint256 y;
    }

    function isInfinity(G1Point memory p) internal pure returns (bool) {
        return p.x == 0 && p.y == 0;
    }

    function ecMul(
        G1Point memory p,
        uint256 s,
        uint256 gasCap
    ) internal view returns (bool ok, G1Point memory r) {
        bytes memory input = abi.encodePacked(p.x, p.y, s);
        bytes memory out = new bytes(64);

        assembly {
            ok := staticcall(gasCap, 0x07, add(input, 0x20), 0x60, add(out, 0x20), 0x40)
        }

        if (ok) {
            (r.x, r.y) = abi.decode(out, (uint256, uint256));
        }
    }

    function ecMulGenerator(uint256 s, uint256 gasCap) internal view returns (bool ok, G1Point memory r) {
        return ecMul(G1Point({x: 1, y: 2}), s, gasCap);
    }
}
