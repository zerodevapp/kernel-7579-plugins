// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {EntryPointLib} from "test/utils/EntryPointLib.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {ILeanSphincsAggregateVerifier} from "src/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsAggregator} from "src/aggregators/LeanSphincsAggregator.sol";

contract NoVerifier is ILeanSphincsVerifier, ILeanSphincsAggregateVerifier {
    function verify(bytes32, bytes32, bytes calldata) external pure returns (bool) {
        return false;
    }

    function verifyAggregate(bytes calldata, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/// @dev `verity/LeanSphincs/HeapSort.lean` proves that the aggregator's heap sort, as
/// transcribed there, returns the claims in non-decreasing `(publicKey, digest)` order for
/// every batch size, whatever order they arrived in. These tests check the Solidity
/// `claimsFor` against that statement, with an independent insertion sort, up to the
/// 256-operation limit and with many equal keys.
contract LeanSphincsAggregatorSortTest is Test {
    bytes32 private constant USER_OP_TYPEHASH = keccak256("LeanSphincsUserOperationV1(bytes32 userOpHash)");

    IEntryPoint private entryPoint;
    LeanSphincsAggregator private aggregator;

    function setUp() public {
        entryPoint = EntryPointLib.deploy();
        NoVerifier none = new NoVerifier();
        aggregator = new LeanSphincsAggregator(entryPoint, none, none);
    }

    function _operation(uint256 nonce, bytes32 key) private view returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: address(this),
            nonce: nonce,
            initCode: "",
            callData: hex"deadbeef",
            accountGasLimits: bytes32(0),
            preVerificationGas: 100_000,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: Encoding.compact(key)
        });
    }

    /// `count` operations with distinct nonces and keys drawn from `distinctKeys` values.
    function _batch(bytes32 seed, uint256 count, uint256 distinctKeys)
        private
        view
        returns (PackedUserOperation[] memory ops)
    {
        ops = new PackedUserOperation[](count);
        for (uint256 i; i < count; ++i) {
            bytes32 key = keccak256(abi.encode(seed, uint256(keccak256(abi.encode(seed, i))) % distinctKeys));
            ops[i] = _operation(i, key);
        }
    }

    /// The claims of `ops`, sorted by `(publicKey, digest)` with an insertion sort.
    function _expected(PackedUserOperation[] memory ops) private view returns (bytes memory statement) {
        uint256 count = ops.length;
        bytes32[] memory keys = new bytes32[](count);
        bytes32[] memory digests = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            bytes32 key = bytes32(this.sliceKey(ops[i].signature));
            bytes32 digest = keccak256(abi.encode(USER_OP_TYPEHASH, entryPoint.getUserOpHash(ops[i])));
            uint256 j = i;
            while (j > 0 && (keys[j - 1] > key || (keys[j - 1] == key && digests[j - 1] > digest))) {
                (keys[j], digests[j]) = (keys[j - 1], digests[j - 1]);
                --j;
            }
            (keys[j], digests[j]) = (key, digest);
        }
        for (uint256 i; i < count; ++i) {
            statement = bytes.concat(statement, keys[i], digests[i]);
        }
    }

    function sliceKey(bytes calldata signature) external pure returns (bytes32) {
        return bytes32(signature[4:36]);
    }

    /// forge-config: default.fuzz.runs = 96
    function testFuzz_ClaimsAreTheSortedClaims(bytes32 seed, uint16 count, uint8 distinctKeys) public view {
        uint256 n = bound(count, 1, 256);
        PackedUserOperation[] memory ops = _batch(seed, n, bound(distinctKeys, 1, 12));
        assertEq(aggregator.claimsFor(ops), _expected(ops));
    }

    function test_FullBatchOfOneKey() public view {
        // 256 operations under one key: the order is by digest alone
        PackedUserOperation[] memory ops = _batch("full", 256, 1);
        assertEq(aggregator.claimsFor(ops), _expected(ops));
    }

    function test_FullBatchOfDistinctKeys() public view {
        PackedUserOperation[] memory ops = _batch("distinct", 256, type(uint256).max);
        assertEq(aggregator.claimsFor(ops), _expected(ops));
    }

    /// forge-config: default.fuzz.runs = 96
    function testFuzz_ClaimsDoNotDependOnTheOrderOfTheBatch(bytes32 seed, uint8 count, uint256 shuffle)
        public
        view
    {
        uint256 n = bound(count, 1, 96);
        PackedUserOperation[] memory ops = _batch(seed, n, 5);
        bytes memory claims = aggregator.claimsFor(ops);
        // a Fisher-Yates shuffle of the same operations
        for (uint256 i = n - 1; i > 0; --i) {
            shuffle = uint256(keccak256(abi.encode(shuffle)));
            uint256 j = shuffle % (i + 1);
            (ops[i], ops[j]) = (ops[j], ops[i]);
        }
        assertEq(aggregator.claimsFor(ops), claims);
    }

    function test_BatchBounds() public {
        vm.expectRevert(LeanSphincsAggregator.InvalidBatch.selector);
        aggregator.claimsFor(new PackedUserOperation[](0));
        PackedUserOperation[] memory ops = _batch("over", 257, 3);
        vm.expectRevert(LeanSphincsAggregator.InvalidBatch.selector);
        aggregator.claimsFor(ops);
    }
}
