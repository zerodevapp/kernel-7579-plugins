// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsAggregator} from "src/aggregators/LeanSphincsAggregator.sol";
import {LeanSphincsEncoding} from "src/utils/LeanSphincsEncoding.sol";
import {LeanSphincsHalmosBase, LeanSphincsVerificationModel} from "test/halmos/LeanSphincsHalmosBase.sol";

contract LeanSphincsEntryPointModel {
    address public staker;
    uint32 public delay;
    uint256 public amount;
    bool public unlocked;
    address public recipient;

    function getUserOpHash(PackedUserOperation calldata op) external pure returns (bytes32) {
        return bytes32(uint256(uint64(op.nonce)));
    }

    function addStake(uint32 requestedDelay) external payable {
        staker = msg.sender;
        delay = requestedDelay;
        amount = msg.value;
    }

    function unlockStake() external {
        staker = msg.sender;
        unlocked = true;
    }

    function withdrawStake(address payable requestedRecipient) external {
        staker = msg.sender;
        recipient = requestedRecipient;
    }
}

contract LeanSphincsAggregatorHalmos is LeanSphincsHalmosBase {
    bytes32 private constant DOMAIN = keccak256("LeanSphincsUserOperationV1(bytes32 userOpHash)");
    LeanSphincsEntryPointModel private entry;
    LeanSphincsVerificationModel private verifier;
    LeanSphincsAggregator private aggregator;

    function setUp() external {
        entry = new LeanSphincsEntryPointModel();
        verifier = new LeanSphincsVerificationModel();
        aggregator = new LeanSphincsAggregator(IEntryPoint(address(entry)), verifier, verifier);
    }

    function check_Compaction(
        bytes32 key,
        bytes32 policy,
        bytes32 witnessHead,
        uint64 nonce,
        uint8 lane,
        uint8 mode,
        bool wrapped,
        bool accept
    ) external {
        vm.assume(lane <= 2);
        bytes memory witness = _witness(witnessHead);
        verifier.configureDirect(key, _digest(nonce), witness, accept);

        PackedUserOperation memory op;
        op.nonce = (uint256(lane) << 240) | nonce;
        bytes[] memory parts = new bytes[](2);
        parts[0] = abi.encodePacked(policy);
        parts[1] = abi.encodePacked(bytes3(0x4c0101), mode, key, witness);
        op.signature = wrapped ? abi.encode(parts) : parts[1];

        bytes memory callData = abi.encodeCall(aggregator.validateUserOpSignature, (op));
        if ((lane == 1 && wrapped) || (lane == 2 && !wrapped)) {
            _expectRevert(address(aggregator), callData, LeanSphincsEncoding.InvalidPermissionWrapper.selector);
        } else if (mode != 1) {
            _expectRevert(address(aggregator), callData, LeanSphincsAggregator.InvalidEnvelope.selector);
        } else if (!accept) {
            _expectRevert(address(aggregator), callData, LeanSphincsAggregator.InvalidSignature.selector);
        } else {
            bytes memory actual = abi.decode(_call(address(aggregator), callData), (bytes));
            parts[1] = abi.encodePacked(bytes4(0x4c010102), key);
            bytes memory expected = wrapped ? abi.encode(parts) : parts[1];
            assert(actual.length == expected.length && keccak256(actual) == keccak256(expected));
        }
    }

    function check_ClaimsAreSortedPermutation(bytes32 a, bytes32 b, bytes32 c) external {
        PackedUserOperation[] memory ops = new PackedUserOperation[](3);
        ops[0] = _operation(a, 1);
        ops[1] = _operation(b, 2);
        ops[2] = _operation(c, 3);
        bytes memory claims =
            abi.decode(_call(address(aggregator), abi.encodeCall(aggregator.claimsFor, (ops))), (bytes));
        assert(claims.length == 192);

        bytes32 prevKey;
        bytes32 prevDigest;
        for (uint256 i; i < 3; ++i) {
            bytes32 key;
            bytes32 digest;
            assembly ("memory-safe") {
                let ptr := add(add(claims, 32), mul(i, 64))
                key := mload(ptr)
                digest := mload(add(ptr, 32))
            }
            assert(
                (key == a && digest == _digest(1)) || (key == b && digest == _digest(2))
                    || (key == c && digest == _digest(3))
            );
            assert(i == 0 || prevKey < key || (prevKey == key && prevDigest < digest));
            prevKey = key;
            prevDigest = digest;
        }
    }

    function check_DuplicateDigestRejectedRegardlessOfKey(bytes32 a, bytes32 b) external {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        // LibSort indexes memory by the digest, which Halmos requires to be concrete.
        ops[0] = _operation(a, 1);
        ops[1] = _operation(b, 1);
        _expectRevert(
            address(aggregator),
            abi.encodeCall(aggregator.claimsFor, (ops)),
            LeanSphincsAggregator.DuplicateOperation.selector
        );
    }

    function check_ClaimsRequireCompactSignatures(bytes32 key, uint8 mode) external {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0].signature = abi.encodePacked(bytes3(0x4c0101), mode, key, new bytes(7740));
        _expectRevert(
            address(aggregator),
            abi.encodeCall(aggregator.claimsFor, (ops)),
            LeanSphincsAggregator.InvalidEnvelope.selector
        );
    }

    function check_AggregateProofRequiresMatchingClaimAndProof(
        bytes32 key,
        bytes32 expectedKey,
        uint64 nonce,
        uint64 expectedNonce,
        bytes32 proof,
        bytes32 expectedProof,
        bool accept
    ) external {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _operation(key, nonce);
        verifier.configureAggregate(
            abi.encodePacked(expectedKey, _digest(expectedNonce)), abi.encodePacked(expectedProof), accept
        );
        bytes memory callData = abi.encodeCall(aggregator.validateSignatures, (ops, abi.encodePacked(proof)));
        if (accept && key == expectedKey && nonce == expectedNonce && proof == expectedProof) {
            _call(address(aggregator), callData);
        } else {
            _expectRevert(address(aggregator), callData, LeanSphincsAggregator.InvalidProof.selector);
        }
        _expectRevert(
            address(aggregator),
            abi.encodeCall(aggregator.validateSignatures, (ops, "")),
            LeanSphincsAggregator.InvalidProof.selector
        );
    }

    function check_UnsupportedOperations(uint16 modeAndLane, bool delegated) external {
        vm.assume(modeAndLane > 2 || delegated);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _operation(0, uint256(modeAndLane) << 240);
        if (delegated) ops[0].initCode = abi.encodePacked(bytes20(bytes2(0x7702)));
        _expectRevert(
            address(aggregator),
            abi.encodeCall(aggregator.claimsFor, (ops)),
            LeanSphincsAggregator.UnsupportedOperation.selector
        );
        _expectRevert(
            address(aggregator),
            abi.encodeCall(aggregator.validateUserOpSignature, (ops[0])),
            LeanSphincsAggregator.UnsupportedOperation.selector
        );
    }

    function check_InvalidBatchAndNativeOnly() external {
        PackedUserOperation[] memory empty = new PackedUserOperation[](0);
        _expectRevert(
            address(aggregator),
            abi.encodeCall(aggregator.claimsFor, (empty)),
            LeanSphincsAggregator.InvalidBatch.selector
        );
        // The ABI needs 257 array head slots. The batch guard precedes reading any element.
        bytes memory oversized =
            abi.encodePacked(aggregator.claimsFor.selector, uint256(32), uint256(257), new bytes(257 * 32));
        _expectRevert(address(aggregator), oversized, LeanSphincsAggregator.InvalidBatch.selector);
        _expectRevert(
            address(aggregator),
            abi.encodeCall(aggregator.aggregateSignatures, (empty)),
            LeanSphincsAggregator.UseNativeProver.selector
        );
    }

    function check_StakeController(address caller, uint32 delay, uint96 amount, address payable recipient) external {
        bytes memory add = abi.encodeCall(aggregator.addStake, (delay));
        bytes memory unlock = abi.encodeCall(aggregator.unlockStake, ());
        bytes memory withdraw = abi.encodeCall(aggregator.withdrawStake, (recipient));
        if (caller == address(this)) {
            vm.deal(address(this), amount);
            (bool ok,) = address(aggregator).call{value: amount}(add);
            assert(ok && entry.staker() == address(aggregator) && entry.delay() == delay && entry.amount() == amount);
            _call(address(aggregator), unlock);
            assert(entry.unlocked());
            _call(address(aggregator), withdraw);
            assert(entry.recipient() == recipient);
        } else {
            vm.prank(caller);
            _expectRevert(address(aggregator), add, LeanSphincsAggregator.NotStakeController.selector);
            vm.prank(caller);
            _expectRevert(address(aggregator), unlock, LeanSphincsAggregator.NotStakeController.selector);
            vm.prank(caller);
            _expectRevert(address(aggregator), withdraw, LeanSphincsAggregator.NotStakeController.selector);
            assert(entry.staker() == address(0));
        }
    }

    function _operation(bytes32 key, uint256 nonce) private pure returns (PackedUserOperation memory op) {
        op.nonce = nonce;
        op.signature = abi.encodePacked(bytes4(0x4c010102), key);
    }

    function _digest(uint64 nonce) private pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, bytes32(uint256(nonce))));
    }
}
