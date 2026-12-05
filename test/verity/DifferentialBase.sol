// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {LeanSphincsEnvelopes} from "./LeanSphincsValidatorSuite.sol";
import {VerityArtifacts} from "./VerityArtifacts.sol";

/// @dev Answers from a hash of its whole input, so both builds must send identical calldata
/// to get identical answers. It reverts, accepts and rejects.
contract HashVerifier {
    fallback() external {
        bytes32 answer = keccak256(msg.data);
        uint256 kind = uint256(answer) % 8;
        if (kind == 0) revert("verifier says no");
        bool ok = kind < 5;
        assembly ("memory-safe") {
            mstore(0, ok)
            return(0, 32)
        }
    }
}

/// @dev Two builds of one contract. `_same` sends both the same call from the same account and
/// requires the same success flag, return data and logs.
abstract contract DifferentialBase is LeanSphincsEnvelopes {
    address internal solc;
    address internal verity;

    function _deployVerity(string memory name, bytes memory args) internal returns (address deployed) {
        bytes memory code = bytes.concat(VerityArtifacts.creationCode(vm, name), args);
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        require(deployed != address(0), "verity build did not deploy");
    }

    function _same(address from, uint256 value, bytes memory data) internal returns (bool ok, bytes memory out) {
        vm.deal(from, 2 * value);
        vm.recordLogs();
        vm.prank(from);
        (ok, out) = solc.call{value: value}(data);
        bytes32 logsS = keccak256(abi.encode(_logs()));
        vm.prank(from);
        (bool okV, bytes memory outV) = verity.call{value: value}(data);
        bytes32 logsV = keccak256(abi.encode(_logs()));
        assertEq(ok, okV, "success");
        assertEq(out, outV, "returndata");
        assertEq(logsS, logsV, "logs");
    }

    /// For calldata that may be invalid ABI. The builds must agree, with one exception: where
    /// one build reverts with no data, the other may answer `rejection` (a failed validation)
    /// with no logs. The two ABI decoders differ on a few malformed encodings; neither build
    /// may accept what the other refuses.
    function _sameOrRejected(address from, uint256 value, bytes memory data, bytes memory rejection) internal {
        vm.deal(from, 2 * value);
        vm.recordLogs();
        vm.prank(from);
        (bool okS, bytes memory outS) = solc.call{value: value}(data);
        bytes[] memory logsS = _logs();
        vm.prank(from);
        (bool okV, bytes memory outV) = verity.call{value: value}(data);
        bytes[] memory logsV = _logs();
        if (okS != okV && rejection.length != 0) {
            (bytes memory answered, bytes memory reverted) = okS ? (outS, outV) : (outV, outS);
            assertEq(answered, rejection, "one build validated calldata the other refuses");
            assertEq(reverted.length, 0, "revert data");
            assertEq(logsS.length + logsV.length, 0, "logs");
            return;
        }
        assertEq(okS, okV, "success");
        assertEq(outS, outV, "returndata");
        assertEq(keccak256(abi.encode(logsS)), keccak256(abi.encode(logsV)), "logs");
    }

    function _logs() private returns (bytes[] memory out) {
        // topics and data only: the emitter differs by construction
        Vm.Log[] memory logs = vm.getRecordedLogs();
        out = new bytes[](logs.length);
        for (uint256 i; i < logs.length; ++i) {
            out[i] = abi.encode(logs[i].topics, logs[i].data);
        }
    }

    /// One of: `data` unchanged, truncated, extended, or with one byte replaced. Mutated
    /// calldata is mostly invalid ABI, which both builds must reject alike.
    function _mangle(bytes memory data, uint256 seed) internal pure returns (bytes memory out) {
        uint256 kind = _roll(seed, 20) % 4;
        uint256 at = data.length == 0 ? 0 : (seed >> 176) % data.length;
        if (kind == 0) return data;
        if (kind == 1) {
            out = new bytes(at);
            for (uint256 i; i < at; ++i) {
                out[i] = data[i];
            }
        } else if (kind == 2) {
            out = bytes.concat(data, new bytes(1 + _roll(seed, 21) % 40));
            out[out.length - 1] = bytes1(_roll(seed, 22));
        } else {
            out = bytes.concat(data);
            if (out.length != 0) out[at] = bytes1(_roll(seed, 22));
        }
    }

    /// Mutations biased to the ABI head (selector, static words, offsets), where a single
    /// byte decides whether calldata is valid.
    function _mangleHead(bytes memory data, uint256 seed) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        uint256 head = out.length < 420 ? out.length : 420;
        if (head == 0) return out;
        uint256 at = (seed >> 176) % head;
        uint256 kind = _roll(seed, 20) % 3;
        if (kind == 0) out[at] = bytes1(_roll(seed, 22));
        else if (kind == 1) out[at] = bytes1(uint8(out[at]) ^ uint8(1 << (_roll(seed, 22) % 8)));
        else out[at] = at % 32 < 4 ? bytes1(0xff) : bytes1(0x01);
    }

    function _roll(uint256 seed, uint256 index) internal pure returns (uint8) {
        return uint8(seed >> (8 * index));
    }
}
