// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincsHalmosBase} from "test/halmos/LeanSphincsHalmosBase.sol";
import {LeanSphincsModule} from "src/base/LeanSphincsModule.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {LeanSphincsVerifierEVM} from "src/utils/LeanSphincsVerifierEVM.sol";

contract LeanSphincsKeyLifecycleHalmos is LeanSphincsHalmosBase {
    LeanSphincsValidator private validator;
    LeanSphincsSigner private signer;

    function setUp() external {
        LeanSphincsVerifierEVM verifier = new LeanSphincsVerifierEVM();
        validator = new LeanSphincsValidator(verifier, address(0));
        signer = new LeanSphincsSigner(verifier, address(0));
    }

    function check_ValidatorLifecycle(bytes32 initial, bytes32 expected, bytes32 replacement, bytes32 reinstall)
        external
    {
        _assertValidatorKey(false, 0);
        _expectRevert(
            address(validator), abi.encodeCall(validator.onUninstall, ("")), LeanSphincsModule.UnexpectedKey.selector
        );
        _expectRevert(
            address(validator),
            abi.encodeCall(validator.replaceKey, (expected, replacement)),
            LeanSphincsModule.UnexpectedKey.selector
        );

        _call(address(validator), abi.encodeCall(validator.onInstall, (abi.encodePacked(initial))));
        _assertValidatorKey(true, initial);
        _expectRevert(
            address(validator),
            abi.encodeCall(validator.onInstall, (abi.encodePacked(replacement))),
            LeanSphincsModule.KeyAlreadyInstalled.selector
        );
        bytes memory replace = abi.encodeCall(validator.replaceKey, (expected, replacement));
        if (expected == initial) {
            _call(address(validator), replace);
            _assertValidatorKey(true, replacement);
        } else {
            _expectRevert(address(validator), replace, LeanSphincsModule.UnexpectedKey.selector);
            _assertValidatorKey(true, initial);
        }

        _call(address(validator), abi.encodeCall(validator.onUninstall, ("")));
        _assertValidatorKey(false, 0);
        _call(address(validator), abi.encodeCall(validator.onInstall, (abi.encodePacked(reinstall))));
        _assertValidatorKey(true, reinstall);
    }

    function check_SignerLifecycle(
        bytes4 a,
        bytes4 b,
        bytes32 initial,
        bytes32 otherKey,
        bytes32 expected,
        bytes32 replacement,
        bytes32 reinstall
    ) external {
        vm.assume(a != b);
        _assertSignerKey(address(this), a, false, 0);
        assert(!signer.isInitialized(address(this)));
        _expectRevert(
            address(signer),
            abi.encodeCall(signer.onUninstall, (abi.encodePacked(a))),
            LeanSphincsModule.UnexpectedKey.selector
        );
        _expectRevert(
            address(signer),
            abi.encodeCall(signer.replaceKey, (a, expected, replacement)),
            LeanSphincsModule.UnexpectedKey.selector
        );

        _call(address(signer), abi.encodeCall(signer.onInstall, (abi.encodePacked(a, initial))));
        _call(address(signer), abi.encodeCall(signer.onInstall, (abi.encodePacked(b, otherKey))));
        _expectRevert(
            address(signer),
            abi.encodeCall(signer.onInstall, (abi.encodePacked(a, replacement))),
            LeanSphincsModule.KeyAlreadyInstalled.selector
        );
        bytes memory replace = abi.encodeCall(signer.replaceKey, (a, expected, replacement));
        if (expected == initial) {
            _call(address(signer), replace);
            _assertSignerKey(address(this), a, true, replacement);
        } else {
            _expectRevert(address(signer), replace, LeanSphincsModule.UnexpectedKey.selector);
            _assertSignerKey(address(this), a, true, initial);
        }

        _call(address(signer), abi.encodeCall(signer.onUninstall, (abi.encodePacked(a))));
        _assertSignerKey(address(this), a, false, 0);
        _assertSignerKey(address(this), b, true, otherKey);
        assert(signer.isInitialized(address(this)));
        _call(address(signer), abi.encodeCall(signer.onUninstall, (abi.encodePacked(b))));
        _assertSignerKey(address(this), b, false, 0);
        assert(!signer.isInitialized(address(this)));
        _call(address(signer), abi.encodeCall(signer.onInstall, (abi.encodePacked(a, reinstall))));
        _assertSignerKey(address(this), a, true, reinstall);
        _assertSignerKey(address(this), b, false, 0);
        assert(signer.isInitialized(address(this)));
    }

    function check_AccountIsolation(
        address other,
        bytes4 permission,
        bytes32 key,
        bytes32 otherKey,
        bytes32 replacement
    ) external {
        vm.assume(other != address(this));
        _call(address(validator), abi.encodeCall(validator.onInstall, (abi.encodePacked(key))));
        _call(address(signer), abi.encodeCall(signer.onInstall, (abi.encodePacked(permission, key))));

        vm.prank(other);
        _expectRevert(
            address(validator),
            abi.encodeCall(validator.replaceKey, (key, replacement)),
            LeanSphincsModule.UnexpectedKey.selector
        );
        vm.prank(other);
        _expectRevert(
            address(signer),
            abi.encodeCall(signer.replaceKey, (permission, key, replacement)),
            LeanSphincsModule.UnexpectedKey.selector
        );
        vm.prank(other);
        _call(address(validator), abi.encodeCall(validator.onInstall, (abi.encodePacked(otherKey))));
        vm.prank(other);
        _call(address(signer), abi.encodeCall(signer.onInstall, (abi.encodePacked(permission, otherKey))));

        (bytes32 actual, bool installed) = validator.keyOf(other);
        assert(installed && actual == otherKey && validator.isInitialized(other));
        _assertSignerKey(other, permission, true, otherKey);
        assert(signer.isInitialized(other));

        vm.prank(other);
        _call(address(validator), abi.encodeCall(validator.onUninstall, ("")));
        vm.prank(other);
        _call(address(signer), abi.encodeCall(signer.onUninstall, (abi.encodePacked(permission))));
        _assertValidatorKey(true, key);
        _assertSignerKey(address(this), permission, true, key);
        assert(signer.isInitialized(address(this)) && !signer.isInitialized(other));
    }

    /// @custom:halmos --array-lengths data={0,1,3,4,5,31,32,33,35,36,37}
    function check_InstallAndUninstallLengths(bytes calldata data) external {
        if (data.length != 32) {
            _expectRevert(
                address(validator),
                abi.encodeCall(validator.onInstall, (data)),
                LeanSphincsModule.InvalidKeyData.selector
            );
        }
        if (data.length != 0) {
            _expectRevert(
                address(validator),
                abi.encodeCall(validator.onUninstall, (data)),
                LeanSphincsModule.InvalidKeyData.selector
            );
        }
        if (data.length != 36) {
            _expectRevert(
                address(signer), abi.encodeCall(signer.onInstall, (data)), LeanSphincsModule.InvalidKeyData.selector
            );
        }
        if (data.length != 4) {
            _expectRevert(
                address(signer), abi.encodeCall(signer.onUninstall, (data)), LeanSphincsModule.InvalidKeyData.selector
            );
        }
        assert(!validator.isInitialized(address(this)) && !signer.isInitialized(address(this)));
    }

    function _assertValidatorKey(bool expectedInstalled, bytes32 expectedKey) private view {
        (bytes32 key, bool installed) = validator.keyOf(address(this));
        assert(key == expectedKey && installed == expectedInstalled);
        assert(validator.isInitialized(address(this)) == expectedInstalled);
    }

    function _assertSignerKey(address account, bytes4 permission, bool expectedInstalled, bytes32 expectedKey)
        private
        view
    {
        (bytes32 key, bool installed) = signer.keyOf(account, permission);
        assert(key == expectedKey && installed == expectedInstalled);
    }
}
