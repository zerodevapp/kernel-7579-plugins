// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";

/// @notice Verification tests for Ethereum's finalized leanSPHINCS verifier (`lean-sphincs/LeanSphincs.sol`,
/// imported via Soldeer from `ethereum/lean-sphincs` commit `164608f`, `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`).
contract LeanSphincsTest is Test {
    string private constant UPSTREAM_VEC = "test/fixtures/lean_sphincs_upstream_key0_0.hex";

    LeanSphincs private verifier;

    function setUp() public {
        verifier = new LeanSphincs();
    }

    function _upstreamVec() private returns (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) {
        P = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        root = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        m0 = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        m1 = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        sig = vm.parseBytes(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        vm.closeFile(UPSTREAM_VEC);
    }

    function test_upstreamVectorPythonKey0_0AndGas() public {
        (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) = _upstreamVec();
        assertEq(sig.length, 5646);

        bytes memory cd = abi.encodeCall(verifier.verify, (P, root, m0, m1, sig));
        assertTrue(verifier.verify(P, root, m0, m1, sig));

        address target = address(verifier);
        bool ok;
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            let success := staticcall(gas(), target, add(cd, 32), mload(cd), 0, 32)
            ok := and(success, mload(0))
        }
        uint256 callGas = g0 - gasleft();
        assertTrue(ok);
        console2.log("LeanSphincs.verify bare staticcall gas (upstream python_key0_0):", callGas);
        // Upstream warm baseline is 81,958 gas (+2,500 cold access when forge isolates calls).
        assertLt(callGas, 85_000, "verifier should match upstream ~82k warm (~84.5k isolated) baseline");

        // Rejects non-zero low padding bytes on P, root, or m1
        assertFalse(verifier.verify(P | bytes32(uint256(1)), root, m0, m1, sig));
        assertFalse(verifier.verify(P, root | bytes32(uint256(1)), m0, m1, sig));
        assertFalse(verifier.verify(P, root, m0, m1 | bytes32(uint256(1)), sig));

        // Rejects bit flips in P, root, m0, m1, and signature
        assertFalse(verifier.verify(P ^ bytes32(uint256(1) << 255), root, m0, m1, sig));
        assertFalse(verifier.verify(P, root ^ bytes32(uint256(1) << 255), m0, m1, sig));
        assertFalse(verifier.verify(P, root, m0 ^ bytes32(uint256(1)), m1, sig));
        assertFalse(verifier.verify(P, root, m0, m1 ^ bytes32(uint256(1) << 255), sig));

        bytes memory tampered = bytes.concat(sig);
        tampered[0] ^= bytes1(0x01);
        assertFalse(verifier.verify(P, root, m0, m1, tampered));
        tampered[0] ^= bytes1(0x01);
        tampered[5645] ^= bytes1(0x80);
        assertFalse(verifier.verify(P, root, m0, m1, tampered));

        // Rejects wrong signature lengths
        assertFalse(verifier.verify(P, root, m0, m1, bytes.concat(sig, hex"00")));
        assertFalse(verifier.verify(P, root, m0, m1, new bytes(5645)));
    }
}
