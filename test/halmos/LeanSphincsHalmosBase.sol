// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {SymTest} from "halmos-cheatcodes/SymTest.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {ILeanSphincsAggregateVerifier} from "src/interfaces/ILeanSphincsAggregateVerifier.sol";

abstract contract LeanSphincsHalmosBase is SymTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function _call(address target, bytes memory data) internal returns (bytes memory result) {
        bool ok;
        (ok, result) = target.call(data);
        assert(ok);
    }

    function _expectRevert(address target, bytes memory data, bytes4 errorSelector) internal {
        (bool ok, bytes memory result) = target.call(data);
        assert(!ok && result.length == 4 && bytes4(result) == errorSelector);
    }

    function _witness(bytes32 head) internal pure returns (bytes memory witness) {
        witness = new bytes(7740);
        assembly ("memory-safe") {
            mstore(add(witness, 32), head)
        }
    }
}

// Models verifier decisions for an exact call tuple. Hashes used for byte comparisons
// have Halmos's collision-free abstraction.
contract LeanSphincsVerificationModel is ILeanSphincsVerifier, ILeanSphincsAggregateVerifier {
    bytes32 private key;
    bytes32 private digest;
    bytes32 private signatureHash;
    bytes32 private claimsHash;
    bytes32 private proofHash;
    bool private accept;

    function configureDirect(bytes32 expectedKey, bytes32 expectedDigest, bytes memory signature, bool result)
        external
    {
        key = expectedKey;
        digest = expectedDigest;
        signatureHash = keccak256(signature);
        accept = result;
    }

    function configureAggregate(bytes memory claims, bytes memory proof, bool result) external {
        claimsHash = keccak256(claims);
        proofHash = keccak256(proof);
        accept = result;
    }

    function verify(bytes32 actualKey, bytes32 actualDigest, bytes calldata signature) external view returns (bool) {
        return accept && actualKey == key && actualDigest == digest && keccak256(signature) == signatureHash;
    }

    function verifyAggregate(bytes calldata claims, bytes calldata proof) external view returns (bool) {
        return accept && keccak256(claims) == claimsHash && keccak256(proof) == proofHash;
    }
}
