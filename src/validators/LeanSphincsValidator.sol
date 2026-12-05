// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IValidator} from "src/interfaces/IERC7579Modules.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsModule} from "src/base/LeanSphincsModule.sol";

contract LeanSphincsValidator is LeanSphincsModule, IValidator {
    mapping(address account => KeySlot) private _keys;

    constructor(ILeanSphincsVerifier verifier, address aggregator) LeanSphincsModule(verifier, aggregator) {}

    function onInstall(bytes calldata data) external payable {
        if (data.length != 32) revert InvalidKeyData();
        _install(_keys[msg.sender], bytes4(0), bytes32(data));
    }

    function onUninstall(bytes calldata data) external payable {
        if (data.length != 0) revert InvalidKeyData();
        _remove(_keys[msg.sender], bytes4(0));
    }

    function replaceKey(bytes32 expected, bytes32 replacement) external {
        _replace(_keys[msg.sender], bytes4(0), expected, replacement);
    }

    function keyOf(address account) external view returns (bytes32, bool) {
        KeySlot storage slot = _keys[account];
        return (slot.publicKey, slot.installed);
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }

    function isInitialized(address account) external view returns (bool) {
        return _keys[account].installed;
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash) external payable returns (uint256) {
        return _validateUserOp(_keys[msg.sender], op, userOpHash);
    }

    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        return _checkSignature(_keys[msg.sender], hash, signature);
    }
}
