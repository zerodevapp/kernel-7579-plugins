// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Eip7702Support} from "account-abstraction/core/Eip7702Support.sol";
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LibSort} from "solady/utils/LibSort.sol";
import {ILeanSphincs} from "../interfaces/ILeanSphincs.sol";
import {ILeanSphincsAggregateVerifier} from "../interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "../utils/LeanSphincsEncoding.sol";

/// @notice ERC-4337 `IAggregator` for Ethereum's finalized leanSPHINCS specification
/// (36-byte public keys, 5,646-byte direct signatures, 68-byte sorted `(publicKey(36) || digest(32))` claims).
contract LeanSphincsAggregator is IAggregator {
    uint256 public constant MAX_BATCH = 256;
    uint256 public constant MAX_PROOF_BYTES = 1024 * 1024;
    uint256 public constant CLAIM_BYTES = 68;

    IEntryPoint public immutable ENTRY_POINT;
    ILeanSphincs public immutable DIRECT_VERIFIER;
    ILeanSphincsAggregateVerifier public immutable AGGREGATE_VERIFIER;
    address public immutable STAKE_CONTROLLER = msg.sender;

    struct Claim {
        bytes32 pkWord0;
        bytes4 pkTail;
        bytes32 digest;
    }

    error InvalidConfiguration();
    error UnsupportedOperation();
    error InvalidEnvelope();
    error InvalidSignature();
    error InvalidBatch();
    error DuplicateOperation();
    error InvalidProof();
    error UseNativeProver();
    error NotStakeController();

    constructor(IEntryPoint entryPoint, ILeanSphincs directVerifier, ILeanSphincsAggregateVerifier aggregateVerifier) {
        if (
            address(entryPoint).code.length == 0 || address(directVerifier).code.length == 0
                || address(aggregateVerifier).code.length == 0
        ) revert InvalidConfiguration();
        ENTRY_POINT = entryPoint;
        DIRECT_VERIFIER = directVerifier;
        AGGREGATE_VERIFIER = aggregateVerifier;
    }

    modifier onlyStakeController() {
        if (msg.sender != STAKE_CONTROLLER) revert NotStakeController();
        _;
    }

    function addStake(uint32 delaySeconds) external payable onlyStakeController {
        ENTRY_POINT.addStake{value: msg.value}(delaySeconds);
    }

    function unlockStake() external onlyStakeController {
        ENTRY_POINT.unlockStake();
    }

    function withdrawStake(address payable recipient) external onlyStakeController {
        ENTRY_POINT.withdrawStake(recipient);
    }

    function validateUserOpSignature(PackedUserOperation calldata op) external view returns (bytes memory) {
        (bytes calldata payload, uint256 parts) = Encoding.unwrap(op.signature, _validationType(op));
        (uint8 mode, bytes32 pkWord0, bytes4 pkTail) = Encoding.decode(payload);
        if (mode != Encoding.ORIGINAL) revert InvalidEnvelope();
        bytes32 digest = Encoding.userOpDigest(ENTRY_POINT.getUserOpHash(op));
        (bytes32 pWord, bytes32 rootWord) = Encoding.splitPublicKey(pkWord0, pkTail);
        if (!DIRECT_VERIFIER.verify(pWord, rootWord, digest, bytes32(0), payload[Encoding.HEADER_SIZE:])) {
            revert InvalidSignature();
        }

        bytes memory replacement = Encoding.compact(pkWord0, pkTail);
        if (parts == 0) return replacement;
        bytes[] memory wrapped = abi.decode(op.signature, (bytes[]));
        wrapped[parts - 1] = replacement;
        return abi.encode(wrapped);
    }

    function validateSignatures(PackedUserOperation[] calldata userOps, bytes calldata proof) external view {
        if (proof.length == 0 || proof.length > MAX_PROOF_BYTES) revert InvalidProof();
        if (!AGGREGATE_VERIFIER.verifyAggregate(claimsFor(userOps), proof)) revert InvalidProof();
    }

    function aggregateSignatures(PackedUserOperation[] calldata) external pure returns (bytes memory) {
        revert UseNativeProver();
    }

    /// @notice Canonical verifier input reconstructed from the final compact operations:
    /// sorted, distinct 68-byte (`publicKey(36) || digest(32)`) records.
    function claimsFor(PackedUserOperation[] calldata userOps) public view returns (bytes memory statement) {
        uint256 count = userOps.length;
        if (count == 0 || count > MAX_BATCH) revert InvalidBatch();

        Claim[] memory claims = new Claim[](count);
        bytes32[] memory digests = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            PackedUserOperation calldata op = userOps[i];
            (bytes calldata payload,) = Encoding.unwrap(op.signature, _validationType(op));
            (uint8 mode, bytes32 pkWord0, bytes4 pkTail) = Encoding.decode(payload);
            if (mode != Encoding.COMPACT) revert InvalidEnvelope();
            bytes32 digest = Encoding.userOpDigest(ENTRY_POINT.getUserOpHash(op));
            digests[i] = digest;
            claims[i] = Claim(pkWord0, pkTail, digest);
        }
        if (LibSort.hasDuplicate(digests)) revert DuplicateOperation();

        // Heap sort yields lexicographic order with bounded O(n log n) work.
        for (uint256 i = count / 2; i > 0; --i) {
            _siftDown(claims, i - 1, count);
        }
        for (uint256 end = count - 1; end > 0; --end) {
            (claims[0], claims[end]) = (claims[end], claims[0]);
            _siftDown(claims, 0, end);
        }

        statement = new bytes(CLAIM_BYTES * count);
        for (uint256 i; i < count; ++i) {
            bytes32 pkWord0 = claims[i].pkWord0;
            bytes4 pkTail = claims[i].pkTail;
            bytes32 digest = claims[i].digest;
            assembly ("memory-safe") {
                let record := add(add(statement, 32), mul(i, 68))
                mstore(record, pkWord0)
                mstore(add(record, 32), pkTail)
                mstore(add(record, 36), digest)
            }
        }
    }

    function _validationType(PackedUserOperation calldata op) private pure returns (uint8 kind) {
        kind = uint8(op.nonce >> 240);
        if (op.nonce >> 248 != 0 || kind > 2 || Eip7702Support._isEip7702InitCode(op.initCode)) {
            revert UnsupportedOperation();
        }
    }

    function _siftDown(Claim[] memory claims, uint256 parent, uint256 end) private pure {
        for (uint256 child = 2 * parent + 1; child < end; child = 2 * parent + 1) {
            if (child + 1 < end && _less(claims[child], claims[child + 1])) ++child;
            if (!_less(claims[parent], claims[child])) return;
            (claims[parent], claims[child]) = (claims[child], claims[parent]);
            parent = child;
        }
    }

    function _less(Claim memory a, Claim memory b) private pure returns (bool) {
        if (a.pkWord0 != b.pkWord0) return a.pkWord0 < b.pkWord0;
        if (a.pkTail != b.pkTail) return a.pkTail < b.pkTail;
        return a.digest < b.digest;
    }
}
