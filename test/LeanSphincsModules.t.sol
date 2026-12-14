// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ILeanSphincs} from "src/interfaces/ILeanSphincs.sol";
import {ILeanSphincsAggregateVerifier} from "src/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";
import {LeanSphincsModule} from "src/base/LeanSphincsModule.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";
import {LeanSphincsAggregator} from "src/aggregators/LeanSphincsAggregator.sol";

contract MockAggregateVerifier is ILeanSphincsAggregateVerifier {
    bool public accept = true;
    bytes32 public lastClaimsHash;

    function setAccept(bool value) external {
        accept = value;
    }

    function verifyAggregate(bytes calldata claims, bytes calldata) external view returns (bool) {
        return accept && claims.length > 0 && claims.length % 72 == 0;
    }
}

contract LeanSphincsModulesTest is Test {
    string private constant FIXTURE = "test/fixtures/lean_sphincs_modules.bin";
    uint256 private constant SIG_SIZE = 6772;

    bytes private constant PK1 = hex"26d5c51aef56153068ec03cbadb0a15cdaabdc3b0471a79cbdfd57ff8bc4d1e40780b82f7c05314f";
    bytes private constant PK2 = hex"aa3ddf1af92125d22ca4c88af2520235d5a64f73f4ed6091af7fb663b7337b3e3fdfc6676b9a8c03";
    bytes32 private constant USER_OP_HASH_1 = keccak256("lean-sphincs-module-userop-1");
    bytes32 private constant MSG_HASH_1 = keccak256("lean-sphincs-module-1271-1");
    address private constant ACCOUNT_1 = address(0xA11CE);
    bytes4 private constant PERMISSION = 0x5eed0001;

    EntryPoint private entryPoint;
    LeanSphincs private verifier;
    MockAggregateVerifier private aggVerifier;
    LeanSphincsAggregator private aggregator;
    LeanSphincsValidator private validator;
    LeanSphincsSigner private signer;

    function setUp() public {
        vm.chainId(31337);
        entryPoint = new EntryPoint();
        verifier = new LeanSphincs();
        aggVerifier = new MockAggregateVerifier();
        aggregator =
            new LeanSphincsAggregator(IEntryPoint(address(entryPoint)), ILeanSphincs(address(verifier)), aggVerifier);
        validator = new LeanSphincsValidator(ILeanSphincs(address(verifier)), address(aggregator));
        signer = new LeanSphincsSigner(ILeanSphincs(address(verifier)), address(aggregator));
    }

    function _sig(uint256 index) internal view returns (bytes memory out) {
        bytes memory blob = vm.readFileBinary(FIXTURE);
        uint256 start = index * SIG_SIZE;
        out = new bytes(SIG_SIZE);
        for (uint256 i; i < SIG_SIZE; ++i) {
            out[i] = blob[start + i];
        }
    }

    function _envelope(uint8 mode, bytes memory pk, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(Encoding.PROFILE, mode, pk, sig);
    }

    function _op(address sender, uint256 nonce, bytes memory sig) internal pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: sender,
            nonce: nonce,
            initCode: "",
            callData: hex"deadbeef",
            accountGasLimits: bytes32(0),
            preVerificationGas: 100_000,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: sig
        });
    }

    function decodeEnvelope(bytes calldata data) external pure returns (uint8, bytes32, bytes8) {
        return Encoding.decode(data);
    }

    function test_encodingCanonicalLengthsAndProfile() public view {
        // Direct (0) and Original (1) require 44 + 6772 = 6816 bytes; Compact (2) requires 44 bytes.
        (uint8 m0, bytes32 w0, bytes8 t0) = this.decodeEnvelope(_envelope(Encoding.DIRECT, PK1, new bytes(SIG_SIZE)));
        assertEq(m0, Encoding.DIRECT);
        assertEq(Encoding.packPublicKey(w0, t0), PK1);

        (uint8 m1, bytes32 w1, bytes8 t1) = this.decodeEnvelope(_envelope(Encoding.ORIGINAL, PK1, new bytes(SIG_SIZE)));
        assertEq(m1, Encoding.ORIGINAL);
        assertEq(Encoding.packPublicKey(w1, t1), PK1);

        (uint8 m2, bytes32 w2, bytes8 t2) = this.decodeEnvelope(_envelope(Encoding.COMPACT, PK1, ""));
        assertEq(m2, Encoding.COMPACT);
        assertEq(Encoding.packPublicKey(w2, t2), PK1);

        // Old v1 profile 0x4c0101 and wrong lengths rejected
        (uint8 badProf,,) = this.decodeEnvelope(abi.encodePacked(bytes3(0x4c0101), uint8(2), PK1));
        assertEq(badProf, Encoding.INVALID);
        (uint8 badLen1,,) = this.decodeEnvelope(_envelope(Encoding.DIRECT, PK1, new bytes(SIG_SIZE - 1)));
        assertEq(badLen1, Encoding.INVALID);
        (uint8 badLen2,,) = this.decodeEnvelope(_envelope(Encoding.DIRECT, PK1, new bytes(SIG_SIZE + 1)));
        assertEq(badLen2, Encoding.INVALID);
        (uint8 badCompact,,) = this.decodeEnvelope(_envelope(Encoding.COMPACT, PK1, hex"00"));
        assertEq(badCompact, Encoding.INVALID);
    }

    function test_validatorLifecycleDirectAndERC1271() public {
        assertTrue(validator.isModuleType(1));
        assertFalse(validator.isModuleType(6));
        assertFalse(validator.isInitialized(ACCOUNT_1));

        // Wrong key length rejected on install
        vm.prank(ACCOUNT_1);
        vm.expectRevert(LeanSphincsModule.InvalidKeyData.selector);
        validator.onInstall(new bytes(32));

        // Install 36-byte PK1
        vm.prank(ACCOUNT_1);
        validator.onInstall(PK1);
        assertTrue(validator.isInitialized(ACCOUNT_1));
        (bytes memory stored, bool installed) = validator.keyOf(ACCOUNT_1);
        assertEq(stored, PK1);
        assertTrue(installed);

        // Direct UserOp validation with real 5,646-byte signature succeeds (and stays ERC-7562 associated)
        PackedUserOperation memory op = _op(ACCOUNT_1, 0, _envelope(Encoding.DIRECT, PK1, _sig(0)));
        vm.record();
        vm.prank(ACCOUNT_1);
        assertEq(validator.validateUserOp(op, USER_OP_HASH_1), 0);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(validator));
        assertEq(writes.length, 0);
        bytes32 baseSlot = keccak256(abi.encode(ACCOUNT_1, uint256(0)));
        for (uint256 i; i < reads.length; ++i) {
            assertLe(uint256(reads[i]) - uint256(baseSlot), 1, "ERC-7562: validator must only read baseSlot..+1");
        }

        // Wrong digest / tampered sig / compact-with-aggregator
        vm.prank(ACCOUNT_1);
        assertEq(validator.validateUserOp(op, ~USER_OP_HASH_1), 1);

        PackedUserOperation memory compactOp = _op(ACCOUNT_1, 0, _envelope(Encoding.COMPACT, PK1, ""));
        vm.prank(ACCOUNT_1);
        assertEq(validator.validateUserOp(compactOp, USER_OP_HASH_1), uint256(uint160(address(aggregator))));

        // ERC-1271 with real 5,646-byte signature
        vm.prank(ACCOUNT_1);
        assertEq(
            validator.isValidSignatureWithSender(address(0), MSG_HASH_1, _envelope(Encoding.DIRECT, PK1, _sig(1))),
            bytes4(0x1626ba7e)
        );
        vm.prank(ACCOUNT_1);
        assertEq(
            validator.isValidSignatureWithSender(address(0), ~MSG_HASH_1, _envelope(Encoding.DIRECT, PK1, _sig(1))),
            bytes4(0xffffffff)
        );

        // Key rotation PK1 -> PK2
        vm.prank(ACCOUNT_1);
        validator.replaceKey(PK1, PK2);
        (stored, installed) = validator.keyOf(ACCOUNT_1);
        assertEq(stored, PK2);
        assertTrue(installed);

        // Old PK1 fails, new PK2 succeeds
        vm.prank(ACCOUNT_1);
        assertEq(validator.validateUserOp(op, USER_OP_HASH_1), 1);
        PackedUserOperation memory op2 = _op(ACCOUNT_1, 0, _envelope(Encoding.DIRECT, PK2, _sig(2)));
        vm.prank(ACCOUNT_1);
        assertEq(validator.validateUserOp(op2, USER_OP_HASH_1), 0);

        // Uninstall clears state
        vm.prank(ACCOUNT_1);
        validator.onUninstall("");
        assertFalse(validator.isInitialized(ACCOUNT_1));
        (stored, installed) = validator.keyOf(ACCOUNT_1);
        assertEq(stored.length, 0);
        assertFalse(installed);
    }

    function test_signerLifecycleDirectAndERC1271() public {
        assertTrue(signer.isModuleType(6));
        assertFalse(signer.isModuleType(1));

        // Install permission || PK1 (40 bytes)
        vm.prank(ACCOUNT_1);
        vm.expectRevert(LeanSphincsModule.InvalidKeyData.selector);
        signer.onInstall(abi.encodePacked(PERMISSION, new bytes(32)));

        vm.prank(ACCOUNT_1);
        signer.onInstall(abi.encodePacked(PERMISSION, PK1));
        assertTrue(signer.isInitialized(ACCOUNT_1));
        (bytes memory stored, bool installed) = signer.keyOf(ACCOUNT_1, PERMISSION);
        assertEq(stored, PK1);
        assertTrue(installed);

        // Direct UserOp validation via checkUserOpSignature
        PackedUserOperation memory op = _op(ACCOUNT_1, 0, _envelope(Encoding.DIRECT, PK1, _sig(0)));
        vm.prank(ACCOUNT_1);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, USER_OP_HASH_1), 0);

        // Non-canonical permission id (dirty low bits) rejected
        vm.prank(ACCOUNT_1);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION) | bytes32(uint256(1)), op, USER_OP_HASH_1), 1);

        // ERC-1271 via checkSignature
        vm.prank(ACCOUNT_1);
        assertEq(
            signer.checkSignature(
                bytes32(PERMISSION), address(0), MSG_HASH_1, _envelope(Encoding.DIRECT, PK1, _sig(1))
            ),
            bytes4(0x1626ba7e)
        );

        // Rotate PK1 -> PK2 and uninstall
        vm.prank(ACCOUNT_1);
        signer.replaceKey(PERMISSION, PK1, PK2);
        PackedUserOperation memory op2 = _op(ACCOUNT_1, 0, _envelope(Encoding.DIRECT, PK2, _sig(2)));
        vm.prank(ACCOUNT_1);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op2, USER_OP_HASH_1), 0);

        vm.prank(ACCOUNT_1);
        signer.onUninstall(abi.encodePacked(PERMISSION));
        assertFalse(signer.isInitialized(ACCOUNT_1));
    }

    function test_aggregatorClaimsSortingAndDuplicates() public {
        // Exercise count = 8 (68 * 8 = 544 = 17 * 32, exact multiple of 32 bytes!) and count = 5
        uint256[2] memory counts = [uint256(5), uint256(8)];
        for (uint256 c; c < counts.length; ++c) {
            uint256 n = counts[c];
            PackedUserOperation[] memory ops = new PackedUserOperation[](n);
            for (uint256 i; i < n; ++i) {
                bytes memory pk = i % 2 == 0 ? PK1 : PK2;
                ops[i] = _op(ACCOUNT_1, n - i, _envelope(Encoding.COMPACT, pk, ""));
            }
            bytes memory claims = aggregator.claimsFor(ops);
            assertEq(claims.length, 72 * n);

            // Verify strict lexicographic ordering over (pk(40), digest(32))
            bytes memory prev;
            for (uint256 i; i < n; ++i) {
                bytes memory cur = new bytes(72);
                for (uint256 j; j < 72; ++j) {
                    cur[j] = claims[i * 72 + j];
                }
                if (i != 0) {
                    assertTrue(_bytesLess(prev, cur), "claims must be strictly sorted");
                }
                prev = cur;
            }
            aggregator.validateSignatures(ops, hex"deadbeef");
        }

        // Duplicate operation rejected even with different keys
        PackedUserOperation[] memory dup = new PackedUserOperation[](2);
        dup[0] = _op(ACCOUNT_1, 0, _envelope(Encoding.COMPACT, PK1, ""));
        dup[1] = _op(ACCOUNT_1, 0, _envelope(Encoding.COMPACT, PK2, ""));
        vm.expectRevert(LeanSphincsAggregator.DuplicateOperation.selector);
        aggregator.claimsFor(dup);
    }

    function _bytesLess(bytes memory a, bytes memory b) private pure returns (bool) {
        for (uint256 i; i < a.length; ++i) {
            if (a[i] != b[i]) return uint8(a[i]) < uint8(b[i]);
        }
        return false;
    }
}
