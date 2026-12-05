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
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";

// These reject every crypto check. The only successful calls tested here are
// parser and claim-construction calls, which do not grant authentication.
contract RejectingVerificationModel is ILeanSphincsVerifier, ILeanSphincsAggregateVerifier {
    function verify(bytes32, bytes32, bytes calldata) external pure returns (bool) {
        return false;
    }

    function verifyAggregate(bytes calldata, bytes calldata) external pure returns (bool) {
        return false;
    }
}

contract LeanSphincsEncodingSecurity is Test {
    bytes32 private constant KEY = keccak256("test-account-key");
    bytes32 private constant USER_OP_DOMAIN = keccak256("LeanSphincsUserOperationV1(bytes32 userOpHash)");

    IEntryPoint private entry;
    LeanSphincsAggregator private aggregator;
    LeanSphincsValidator private validator;

    function setUp() external {
        entry = EntryPointLib.deploy();
        RejectingVerificationModel model = new RejectingVerificationModel();
        aggregator = new LeanSphincsAggregator(entry, model, model);
        validator = new LeanSphincsValidator(model, address(aggregator));
        validator.onInstall(abi.encodePacked(KEY));
    }

    function unwrap(bytes calldata encoded, uint8 validationType) external pure returns (bytes memory, uint256) {
        return Encoding.unwrap(encoded, validationType);
    }

    function decode(bytes calldata encoded) external pure returns (uint8, bytes32) {
        return Encoding.decode(encoded);
    }

    function testFuzz_CanonicalEnvelopeLengthAndVersion(bytes3 profile, uint8 mode, uint16 witnessLength, bytes32 key)
        external
        view
    {
        uint256 length = bound(witnessLength, 0, 7_741);
        (uint8 parsed, bytes32 parsedKey) = this.decode(abi.encodePacked(profile, mode, key, new bytes(length)));
        bool canonical = profile == 0x4c0101 && ((mode <= 1 && length == 7_740) || (mode == 2 && length == 0));
        if (canonical) {
            assertEq(parsed, mode);
            assertEq(parsedKey, key);
        } else {
            assertEq(parsed, type(uint8).max);
            assertEq(parsedKey, bytes32(0));
        }
    }

    function test_AllSupportedEnvelopeLengths() external view {
        for (uint8 mode; mode <= 2; ++mode) {
            uint256 witnessLength = mode == 2 ? 0 : 7_740;
            (uint8 parsed, bytes32 parsedKey) =
                this.decode(abi.encodePacked(bytes3(0x4c0101), mode, KEY, new bytes(witnessLength)));
            assertEq(parsed, mode);
            assertEq(parsedKey, KEY);
        }
    }

    function test_RejectsTruncatedAndPaddedEnvelopes() external view {
        (uint8 parsed,) = this.decode(hex"4c010102");
        assertEq(parsed, type(uint8).max);

        bytes memory compact = Encoding.compact(KEY);
        (parsed,) = this.decode(bytes.concat(compact, bytes1(0)));
        assertEq(parsed, type(uint8).max);

        (parsed,) = this.decode(abi.encodePacked(bytes4(0x4c010100), KEY, new bytes(7_739)));
        assertEq(parsed, type(uint8).max);
        (parsed,) = this.decode(abi.encodePacked(bytes4(0x4c010101), KEY, new bytes(7_741)));
        assertEq(parsed, type(uint8).max);
    }

    function testFuzz_WrapperRequiresCanonicalOffsetsAndPadding(bytes calldata policy, bytes32 key, uint8 increase)
        external
    {
        vm.assume(policy.length <= 512);
        bytes memory compact = Encoding.compact(key);
        bytes[] memory parts = new bytes[](2);
        parts[0] = policy;
        parts[1] = compact;
        bytes memory wrapped = abi.encode(parts);
        (bytes memory signerPayload, uint256 count) = this.unwrap(wrapped, 2);
        assertEq(signerPayload, compact);
        assertEq(count, 2);

        vm.expectRevert(Encoding.InvalidPermissionWrapper.selector);
        this.unwrap(wrapped, 1);
        vm.expectRevert(Encoding.InvalidPermissionWrapper.selector);
        this.unwrap(compact, 2);

        // The compact final element is 36 bytes, so the last byte is ABI padding.
        wrapped[wrapped.length - 1] = 0x01;
        vm.expectRevert(Encoding.InvalidPermissionWrapper.selector);
        this.unwrap(wrapped, 2);
        wrapped[wrapped.length - 1] = 0;

        // The first bytes-array offset must point to the first tail after two offset words.
        uint256 wrongOffset = 65 + uint256(increase);
        assembly ("memory-safe") {
            mstore(add(wrapped, 96), wrongOffset)
        }
        vm.expectRevert(Encoding.InvalidPermissionWrapper.selector);
        this.unwrap(wrapped, 2);

        bytes memory trailing = bytes.concat(abi.encode(parts), bytes1(0));
        vm.expectRevert(Encoding.InvalidPermissionWrapper.selector);
        this.unwrap(trailing, 2);
    }

    function test_InvalidDirectSignatureCannotUseAggregator() external {
        PackedUserOperation memory op = _operation(0, KEY);
        assertEq(validator.validateUserOp(op, 0), uint256(uint160(address(aggregator))));
        op.signature = abi.encodePacked(bytes4(0x4c010100), KEY, new bytes(7_740));
        assertEq(validator.validateUserOp(op, 0), 1);
        op.signature[3] = 0x01;
        assertEq(validator.validateUserOp(op, 0), uint256(uint160(address(aggregator))));
        vm.expectRevert(LeanSphincsAggregator.InvalidSignature.selector);
        aggregator.validateUserOpSignature(op);
    }

    function test_WrapperAtBothLimitsAndBeyond() external {
        bytes memory compact = Encoding.compact(KEY);
        bytes[] memory parts = new bytes[](32);
        parts[0] = new bytes(63_360);
        parts[31] = compact;
        bytes memory wrapped = abi.encode(parts);
        assertEq(wrapped.length, 65_536);
        (bytes memory payload, uint256 count) = this.unwrap(wrapped, 2);
        assertEq(payload, compact);
        assertEq(count, 32);

        parts[0] = new bytes(63_361);
        assertEq(abi.encode(parts).length, 65_568);
        vm.expectRevert(Encoding.InvalidPermissionWrapper.selector);
        this.unwrap(abi.encode(parts), 2);

        parts = new bytes[](33);
        parts[32] = compact;
        vm.expectRevert(Encoding.InvalidPermissionWrapper.selector);
        this.unwrap(abi.encode(parts), 2);
    }

    function testFuzz_ClaimsMatchCanonicalOrderAndMembership(bytes32 seed, uint8 count) external view {
        _assertCanonicalClaims(seed, bound(count, 1, 16));
    }

    function test_FullBatchMatchesCanonicalOrderAndMembership() external view {
        _assertCanonicalClaims(KEY, aggregator.MAX_BATCH());
    }

    function _assertCanonicalClaims(bytes32 seed, uint256 length) private view {
        PackedUserOperation[] memory ops = new PackedUserOperation[](length);
        bytes32[] memory digests = new bytes32[](length);
        bytes32[] memory keys = new bytes32[](length);
        for (uint256 i; i < length; ++i) {
            // Repeated keys exercise secondary ordering by digest with distinct operations.
            keys[i] = keccak256(abi.encode(seed, i % 3));
            ops[i] = _operation(length - 1 - i, keys[i]);
            digests[i] = keccak256(abi.encode(USER_OP_DOMAIN, entry.getUserOpHash(ops[i])));
        }

        bytes memory claims = aggregator.claimsFor(ops);
        assertEq(claims.length, 64 * length);
        bytes32 prevKey;
        bytes32 prevDigest;
        for (uint256 i; i < length; ++i) {
            bytes32 key;
            bytes32 digest;
            assembly ("memory-safe") {
                let at := add(add(claims, 32), mul(i, 64))
                key := mload(at)
                digest := mload(add(at, 32))
            }
            if (i != 0) assertTrue(prevKey < key || (prevKey == key && prevDigest < digest));
            bool present;
            for (uint256 j; j < length; ++j) {
                if (key == keys[j] && digest == digests[j]) present = true;
            }
            assertTrue(present);
            prevKey = key;
            prevDigest = digest;
        }
    }

    function test_DuplicateOperationIsRejectedEvenWithAnotherKey() external {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _operation(0, KEY);
        ops[1] = _operation(0, bytes32(0));
        vm.expectRevert(LeanSphincsAggregator.DuplicateOperation.selector);
        aggregator.claimsFor(ops);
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
}
