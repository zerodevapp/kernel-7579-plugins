// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IValidator} from "../interfaces/IERC7579Modules.sol";
import {ILeanSphincs} from "../interfaces/ILeanSphincs.sol";
import {LeanSphincsModule} from "../base/LeanSphincsModule.sol";

/// @notice ERC-7579 Type 1 validator for Ethereum's finalized leanSPHINCS specification
/// (36-byte public key `P(18) || root(18)`, 5,646-byte signature).
contract LeanSphincsValidator is LeanSphincsModule, IValidator {
    mapping(address account => KeySlot) private _keys;

    constructor(ILeanSphincs verifier, address aggregator) LeanSphincsModule(verifier, aggregator) {}

    function onInstall(bytes calldata data) external payable {
        _install(_keys[msg.sender], bytes4(0), data);
    }

    function onUninstall(bytes calldata data) external payable {
        if (data.length != 0) revert InvalidKeyData();
        _remove(_keys[msg.sender], bytes4(0));
    }

    function replaceKey(bytes calldata expected, bytes calldata replacement) external {
        _replace(_keys[msg.sender], bytes4(0), expected, replacement);
    }

    function keyOf(address account) external view returns (bytes memory, bool) {
        return _keyOf(_keys[account]);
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
