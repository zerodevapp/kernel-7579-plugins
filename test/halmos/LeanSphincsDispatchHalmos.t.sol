// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsHalmosBase, LeanSphincsVerificationModel} from "test/halmos/LeanSphincsHalmosBase.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";

contract LeanSphincsDispatchHalmos is LeanSphincsHalmosBase {
    bytes4 private constant PERMISSION = 0x12345678;
    bytes32 private constant USER_OP_DOMAIN = keccak256("LeanSphincsUserOperationV1(bytes32 userOpHash)");
    bytes32 private constant KERNEL_DOMAIN =
        keccak256("LeanSphincsKernelDigestV1(uint256 chainId,address account,bytes32 hash)");

    LeanSphincsVerificationModel private model;
    LeanSphincsValidator private validator;
    LeanSphincsSigner private signer;

    function setUp() external {
        model = new LeanSphincsVerificationModel();
        validator = new LeanSphincsValidator(model, address(model));
        signer = new LeanSphincsSigner(model, address(model));
    }

    function check_UserOpAuthorization(
        bytes32 key,
        bytes32 statedKey,
        bytes32 hash,
        bytes32 witnessHead,
        uint256 nonce,
        uint8 signatureMode,
        address sender,
        bool accept,
        bool installed
    ) external {
        if (installed) _install(key);
        bytes memory witness = _witness(witnessHead);
        model.configureDirect(key, keccak256(abi.encode(USER_OP_DOMAIN, hash)), witness, accept);

        PackedUserOperation memory op;
        op.sender = sender;
        op.nonce = nonce;
        op.signature = abi.encodePacked(bytes3(0x4c0101), signatureMode, statedKey, witness);

        uint256 expected = 1;
        uint256 nonceMode = nonce >> 248;
        if (installed && key == statedKey && sender == address(this)) {
            if (signatureMode == 0 && (nonceMode == 0 || nonceMode == 8) && accept) expected = 0;
            if (signatureMode == 1 && nonceMode == 0) expected = uint160(address(model));
        }
        assert(
            abi.decode(_call(address(validator), abi.encodeCall(validator.validateUserOp, (op, hash))), (uint256))
                == expected
        );
        assert(
            abi.decode(
                _call(address(signer), abi.encodeCall(signer.checkUserOpSignature, (bytes32(PERMISSION), op, hash))),
                (uint256)
            ) == expected
        );
    }

    function check_ERC1271Authorization(
        bytes32 key,
        bytes32 statedKey,
        bytes32 hash,
        bytes32 witnessHead,
        address sender,
        uint8 signatureMode,
        bool accept,
        bool installed
    ) external {
        if (installed) _install(key);
        bytes memory witness = _witness(witnessHead);
        model.configureDirect(
            key, keccak256(abi.encode(KERNEL_DOMAIN, block.chainid, address(this), hash)), witness, accept
        );
        bytes memory payload = abi.encodePacked(bytes3(0x4c0101), signatureMode, statedKey, witness);

        bytes4 expected =
            installed && key == statedKey && signatureMode == 0 && accept ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
        (bool ok, bytes memory result) =
            address(validator).staticcall(abi.encodeCall(validator.isValidSignatureWithSender, (sender, hash, payload)));
        assert(ok && abi.decode(result, (bytes4)) == expected);
        (ok, result) = address(signer)
            .staticcall(abi.encodeCall(signer.checkSignature, (bytes32(PERMISSION), sender, hash, payload)));
        assert(ok && abi.decode(result, (bytes4)) == expected);
    }

    function check_SignerPermissionId(bytes32 id, bytes32 key) external {
        _install(key);
        PackedUserOperation memory op;
        op.sender = address(this);
        op.signature = abi.encodePacked(bytes4(0x4c010102), key);
        uint256 expected = id == bytes32(PERMISSION) ? uint160(address(model)) : 1;
        bytes memory result = _call(address(signer), abi.encodeCall(signer.checkUserOpSignature, (id, op, bytes32(0))));
        assert(abi.decode(result, (uint256)) == expected);

        bytes memory witness = new bytes(7740);
        model.configureDirect(
            key, keccak256(abi.encode(KERNEL_DOMAIN, block.chainid, address(this), bytes32(0))), witness, true
        );
        bytes memory payload = abi.encodePacked(bytes4(0x4c010100), key, witness);
        (bool ok, bytes memory response) =
            address(signer).staticcall(abi.encodeCall(signer.checkSignature, (id, address(0), bytes32(0), payload)));
        bytes4 expectedMagic = id == bytes32(PERMISSION) ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
        assert(ok && abi.decode(response, (bytes4)) == expectedMagic);
    }

    function _install(bytes32 key) private {
        _call(address(validator), abi.encodeCall(validator.onInstall, (abi.encodePacked(key))));
        _call(address(signer), abi.encodeCall(signer.onInstall, (abi.encodePacked(PERMISSION, key))));
    }
}
