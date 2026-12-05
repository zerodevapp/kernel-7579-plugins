// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ISigner} from "src/interfaces/IERC7579Modules.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsModule} from "src/base/LeanSphincsModule.sol";

contract LeanSphincsSigner is LeanSphincsModule, ISigner {
    mapping(address account => mapping(bytes4 permission => KeySlot)) private _keys;
    mapping(address account => uint256) private _installedCount;

    constructor(ILeanSphincsVerifier verifier, address aggregator) LeanSphincsModule(verifier, aggregator) {}

    function onInstall(bytes calldata data) external payable {
        if (data.length != 36) revert InvalidKeyData();
        bytes4 permission = bytes4(data[:4]);
        _install(_keys[msg.sender][permission], permission, bytes32(data[4:]));
        ++_installedCount[msg.sender];
    }

    function onUninstall(bytes calldata data) external payable {
        if (data.length != 4) revert InvalidKeyData();
        bytes4 permission = bytes4(data);
        _remove(_keys[msg.sender][permission], permission);
        --_installedCount[msg.sender];
    }

    function replaceKey(bytes4 permission, bytes32 expected, bytes32 replacement) external {
        _replace(_keys[msg.sender][permission], permission, expected, replacement);
    }

    function keyOf(address account, bytes4 permission) external view returns (bytes32, bool) {
        KeySlot storage slot = _keys[account][permission];
        return (slot.publicKey, slot.installed);
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 6;
    }

    function isInitialized(address account) external view returns (bool) {
        return _installedCount[account] != 0;
    }

    function checkUserOpSignature(bytes32 id, PackedUserOperation calldata op, bytes32 userOpHash)
        external
        payable
        returns (uint256)
    {
        bytes4 permission = bytes4(id);
        if (id != bytes32(permission)) return 1;
        return _validateUserOp(_keys[msg.sender][permission], op, userOpHash);
    }

    function checkSignature(bytes32 id, address, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        bytes4 permission = bytes4(id);
        if (id != bytes32(permission)) return 0xffffffff;
        return _checkSignature(_keys[msg.sender][permission], hash, signature);
    }
}
