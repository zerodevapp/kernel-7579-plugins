// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";

abstract contract LeanSphincsModule {
    struct KeySlot {
        bytes32 publicKey;
        bool installed;
    }

    ILeanSphincsVerifier public immutable VERIFIER;
    address public immutable AGGREGATOR;

    error InvalidConfiguration();
    error InvalidKeyData();
    error KeyAlreadyInstalled();
    error UnexpectedKey();

    event KeyInstalled(address indexed account, bytes4 indexed permission, bytes32 publicKey);
    event KeyReplaced(address indexed account, bytes4 indexed permission, bytes32 oldKey, bytes32 newKey);
    event KeyRemoved(address indexed account, bytes4 indexed permission, bytes32 oldKey);

    constructor(ILeanSphincsVerifier verifier, address aggregator) {
        if (address(verifier).code.length == 0 || (aggregator != address(0) && aggregator.code.length == 0)) {
            revert InvalidConfiguration();
        }
        VERIFIER = verifier;
        AGGREGATOR = aggregator;
    }

    function _install(KeySlot storage slot, bytes4 permission, bytes32 key) internal {
        if (slot.installed) revert KeyAlreadyInstalled();
        slot.publicKey = key;
        slot.installed = true;
        emit KeyInstalled(msg.sender, permission, key);
    }

    function _replace(KeySlot storage slot, bytes4 permission, bytes32 expected, bytes32 replacement) internal {
        if (!slot.installed || slot.publicKey != expected) revert UnexpectedKey();
        slot.publicKey = replacement;
        emit KeyReplaced(msg.sender, permission, expected, replacement);
    }

    function _remove(KeySlot storage slot, bytes4 permission) internal {
        if (!slot.installed) revert UnexpectedKey();
        bytes32 oldKey = slot.publicKey;
        slot.publicKey = 0;
        slot.installed = false;
        emit KeyRemoved(msg.sender, permission, oldKey);
    }

    function _validateUserOp(KeySlot storage slot, PackedUserOperation calldata op, bytes32 userOpHash)
        internal
        view
        returns (uint256)
    {
        if (msg.sender != op.sender || !slot.installed) return 1;
        (uint8 mode, bytes32 publicKey) = Encoding.decode(op.signature);
        if (mode == Encoding.INVALID || publicKey != slot.publicKey) return 1;

        uint8 nonceMode = uint8(op.nonce >> 248);
        if (mode == Encoding.DIRECT) {
            if (nonceMode != 0 && nonceMode != 0x08) return 1;
            return
                VERIFIER.verify(publicKey, Encoding.userOpDigest(userOpHash), op.signature[Encoding.HEADER_SIZE:])
                    ? 0
                    : 1;
        }
        if (nonceMode != 0 || AGGREGATOR == address(0)) return 1;
        return uint256(uint160(AGGREGATOR));
    }

    function _checkSignature(KeySlot storage slot, bytes32 hash, bytes calldata signature)
        internal
        view
        returns (bytes4)
    {
        (uint8 mode, bytes32 publicKey) = Encoding.decode(signature);
        if (
            mode == Encoding.DIRECT && slot.installed && publicKey == slot.publicKey
                && VERIFIER.verify(publicKey, Encoding.kernelDigest(msg.sender, hash), signature[Encoding.HEADER_SIZE:])
        ) return 0x1626ba7e;
        return 0xffffffff;
    }
}
