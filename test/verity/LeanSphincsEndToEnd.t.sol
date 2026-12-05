// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsVerifierEVM} from "src/utils/LeanSphincsVerifierEVM.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";
import {LeanSphincsEnvelopes, ILeanSphincsValidator} from "./LeanSphincsValidatorSuite.sol";
import {ILeanSphincsSigner} from "./LeanSphincsSigner.t.sol";
import {VerityArtifacts} from "./VerityArtifacts.sol";

/// @dev Real signatures, the real EVM verifier, no mocks. The fixture holds a public key and
/// two signatures made by the upstream Rust `lean_sphincs` (seed 0x5a…5a): one over the
/// user-operation digest of `USER_OP_HASH`, one over the ERC-1271 digest of `MESSAGE_HASH`
/// for `ACCOUNT` on chain 31337. Each build must accept exactly those.
abstract contract LeanSphincsEndToEnd is LeanSphincsEnvelopes {
    string private constant FIXTURE = "test/fixtures/lean_sphincs_end_to_end.hex";
    bytes32 internal constant USER_OP_HASH = keccak256("leanSPHINCS end-to-end user operation");
    bytes32 internal constant MESSAGE_HASH = keccak256("leanSPHINCS end-to-end message");
    address internal constant ACCOUNT = address(0xa11ce);
    bytes4 internal constant PERMISSION = 0x12345678;

    bytes32 internal publicKey;
    bytes internal userOpSignature;
    bytes internal messageSignature;
    ILeanSphincsValidator internal validator;
    ILeanSphincsSigner internal signer;

    function _code(string memory name) internal view virtual returns (bytes memory);

    function _deploy(string memory name, address verifier) private returns (address deployed) {
        bytes memory code = bytes.concat(_code(name), abi.encode(verifier, address(0)));
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        require(deployed != address(0), "deployment failed");
    }

    function setUp() public {
        publicKey = vm.parseBytes32(string.concat("0x", vm.readLine(FIXTURE)));
        userOpSignature = vm.parseBytes(string.concat("0x", vm.readLine(FIXTURE)));
        messageSignature = vm.parseBytes(string.concat("0x", vm.readLine(FIXTURE)));
        vm.closeFile(FIXTURE);
        assertEq(userOpSignature.length, 7740);
        assertEq(messageSignature.length, 7740);

        address verifier = address(new LeanSphincsVerifierEVM());
        validator = ILeanSphincsValidator(_deploy("LeanSphincsValidator", verifier));
        signer = ILeanSphincsSigner(_deploy("LeanSphincsSigner", verifier));
        vm.chainId(31337);
        vm.startPrank(ACCOUNT);
        validator.onInstall(abi.encodePacked(publicKey));
        signer.onInstall(abi.encodePacked(PERMISSION, publicKey));
    }

    function _userOp(bytes memory signature) private view returns (PackedUserOperation memory op) {
        op = _op(0, _envelope(0, publicKey, signature));
        op.sender = ACCOUNT;
    }

    function test_RealSignatureValidatesTheUserOperation() public {
        PackedUserOperation memory op = _userOp(userOpSignature);
        assertEq(validator.validateUserOp(op, USER_OP_HASH), 0);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, USER_OP_HASH), 0);
    }

    function test_RealSignatureIsBoundToTheHashTheDomainAndTheKey() public {
        PackedUserOperation memory op = _userOp(userOpSignature);
        // another user-operation hash
        assertEq(validator.validateUserOp(op, MESSAGE_HASH), 1);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, MESSAGE_HASH), 1);
        // the ERC-1271 signature is not a user-operation signature, nor the reverse
        assertEq(validator.validateUserOp(_userOp(messageSignature), USER_OP_HASH), 1);
        assertEq(validator.validateUserOp(_userOp(messageSignature), MESSAGE_HASH), 1);
        bytes memory wrongDomain = _envelope(0, publicKey, userOpSignature);
        assertEq(validator.isValidSignatureWithSender(address(1), USER_OP_HASH, wrongDomain), bytes4(0xffffffff));
        // another permission has no key
        assertEq(signer.checkUserOpSignature(bytes32(bytes4(0x9abcdef0)), op, USER_OP_HASH), 1);
    }

    function testFuzz_AnyBitFlipInTheSignatureIsRejected(uint256 at, uint8 bit) public {
        bytes memory signature = userOpSignature;
        at = bound(at, 0, signature.length - 1);
        signature[at] ^= bytes1(uint8(1) << (bit % 8));
        PackedUserOperation memory op = _userOp(signature);
        assertEq(validator.validateUserOp(op, USER_OP_HASH), 1);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, USER_OP_HASH), 1);
    }

    function testFuzz_AnyBitFlipInTheHashIsRejected(uint8 bit) public {
        PackedUserOperation memory op = _userOp(userOpSignature);
        bytes32 hash = USER_OP_HASH ^ bytes32(uint256(1) << bit);
        assertEq(validator.validateUserOp(op, hash), 1);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, hash), 1);
    }

    function test_RealSignatureValidatesERC1271() public view {
        bytes memory signature = _envelope(0, publicKey, messageSignature);
        assertEq(validator.isValidSignatureWithSender(address(1), MESSAGE_HASH, signature), bytes4(0x1626ba7e));
        assertEq(signer.checkSignature(bytes32(PERMISSION), address(1), MESSAGE_HASH, signature), bytes4(0x1626ba7e));
    }

    function test_ERC1271SignatureIsBoundToTheChainAndTheAccount() public {
        bytes memory signature = _envelope(0, publicKey, messageSignature);
        vm.chainId(1);
        assertEq(validator.isValidSignatureWithSender(address(1), MESSAGE_HASH, signature), bytes4(0xffffffff));
        assertEq(signer.checkSignature(bytes32(PERMISSION), address(1), MESSAGE_HASH, signature), bytes4(0xffffffff));
        vm.chainId(31337);

        // another account holding the same key: the digest names the caller
        vm.stopPrank();
        vm.startPrank(address(0xb0b));
        validator.onInstall(abi.encodePacked(publicKey));
        signer.onInstall(abi.encodePacked(PERMISSION, publicKey));
        assertEq(validator.isValidSignatureWithSender(address(1), MESSAGE_HASH, signature), bytes4(0xffffffff));
        assertEq(signer.checkSignature(bytes32(PERMISSION), address(1), MESSAGE_HASH, signature), bytes4(0xffffffff));
    }

    function test_ReplacedOrRemovedKeyNoLongerValidates() public {
        PackedUserOperation memory op = _userOp(userOpSignature);
        validator.replaceKey(publicKey, bytes32(uint256(publicKey) ^ 1));
        assertEq(validator.validateUserOp(op, USER_OP_HASH), 1);
        validator.replaceKey(bytes32(uint256(publicKey) ^ 1), publicKey);
        assertEq(validator.validateUserOp(op, USER_OP_HASH), 0);
        validator.onUninstall("");
        assertEq(validator.validateUserOp(op, USER_OP_HASH), 1);

        signer.onUninstall(abi.encodePacked(PERMISSION));
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, USER_OP_HASH), 1);
    }
}

contract SolcLeanSphincsEndToEndTest is LeanSphincsEndToEnd {
    function _code(string memory name) internal pure override returns (bytes memory) {
        return keccak256(bytes(name)) == keccak256("LeanSphincsValidator")
            ? type(LeanSphincsValidator).creationCode
            : type(LeanSphincsSigner).creationCode;
    }
}

contract VerityLeanSphincsEndToEndTest is LeanSphincsEndToEnd {
    function _code(string memory name) internal view override returns (bytes memory) {
        return VerityArtifacts.creationCode(vm, name);
    }
}
