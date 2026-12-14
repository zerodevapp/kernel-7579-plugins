// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ILeanSphincs} from "../interfaces/ILeanSphincs.sol";
import {LeanSphincsEncoding as Encoding} from "../utils/LeanSphincsEncoding.sol";

/// @notice Shared base for ERC-7579 leanSPHINCS modules (`LeanSphincsValidator` and `LeanSphincsSigner`)
/// targeting Ethereum's finalized 40-byte public key / 6,772-byte signature specification (`leanSPHINCS:160-v1`).
abstract contract LeanSphincsModule {
    /// @dev 2-slot ERC-7562-associated key storage:
    /// - Slot +0: `pkWord0` (bytes 0..31 of 40-byte `P(20) || root(20)`)
    /// - Slot +1 (packed): `pkTail` (bytes 32..39, bits 0..63) + `installed` flag (bits 64..71)
    struct KeySlot {
        bytes32 pkWord0;
        bytes8 pkTail;
        bool installed;
    }

    ILeanSphincs public immutable VERIFIER;
    address public immutable AGGREGATOR;

    error InvalidConfiguration();
    error InvalidKeyData();
    error KeyAlreadyInstalled();
    error UnexpectedKey();

    event KeyInstalled(address indexed account, bytes4 indexed permission, bytes publicKey);
    event KeyReplaced(address indexed account, bytes4 indexed permission, bytes oldKey, bytes newKey);
    event KeyRemoved(address indexed account, bytes4 indexed permission, bytes oldKey);

    constructor(ILeanSphincs verifier, address aggregator) {
        if (address(verifier).code.length == 0 || (aggregator != address(0) && aggregator.code.length == 0)) {
            revert InvalidConfiguration();
        }
        VERIFIER = verifier;
        AGGREGATOR = aggregator;
    }

    function _install(KeySlot storage slot, bytes4 permission, bytes calldata key) internal {
        if (slot.installed) revert KeyAlreadyInstalled();
        if (key.length != Encoding.PUBLIC_KEY_SIZE) revert InvalidKeyData();
        (bytes32 w0, bytes8 tail) = Encoding.parsePublicKey(key);
        slot.pkWord0 = w0;
        slot.pkTail = tail;
        slot.installed = true;
        emit KeyInstalled(msg.sender, permission, key);
    }

    function _replace(KeySlot storage slot, bytes4 permission, bytes calldata expected, bytes calldata replacement)
        internal
    {
        if (expected.length != Encoding.PUBLIC_KEY_SIZE || replacement.length != Encoding.PUBLIC_KEY_SIZE) {
            revert InvalidKeyData();
        }
        (bytes32 expW0, bytes8 expTail) = Encoding.parsePublicKey(expected);
        if (!slot.installed || slot.pkWord0 != expW0 || slot.pkTail != expTail) revert UnexpectedKey();
        (bytes32 newW0, bytes8 newTail) = Encoding.parsePublicKey(replacement);
        slot.pkWord0 = newW0;
        slot.pkTail = newTail;
        emit KeyReplaced(msg.sender, permission, expected, replacement);
    }

    function _remove(KeySlot storage slot, bytes4 permission) internal {
        if (!slot.installed) revert UnexpectedKey();
        bytes memory oldKey = Encoding.packPublicKey(slot.pkWord0, slot.pkTail);
        slot.pkWord0 = bytes32(0);
        slot.pkTail = bytes8(0);
        slot.installed = false;
        emit KeyRemoved(msg.sender, permission, oldKey);
    }

    function _keyOf(KeySlot storage slot) internal view returns (bytes memory, bool) {
        if (!slot.installed) return ("", false);
        return (Encoding.packPublicKey(slot.pkWord0, slot.pkTail), true);
    }

    function _validateUserOp(KeySlot storage slot, PackedUserOperation calldata op, bytes32 userOpHash)
        internal
        view
        returns (uint256)
    {
        if (msg.sender != op.sender) return 1;

        (uint8 mode, bytes32 pkWord0, bytes8 pkTail) = Encoding.decode(op.signature);
        if (mode == Encoding.INVALID) return 1;

        // Single SLOAD of Slot +0 (`pkWord0`) and single SLOAD of Slot +1 (`pkTail` | `installed << 64`).
        bytes32 storedW0;
        uint256 slot1;
        assembly ("memory-safe") {
            storedW0 := sload(slot.slot)
            slot1 := sload(add(slot.slot, 1))
        }
        if (((slot1 >> 64) & 1) == 0 || pkWord0 != storedW0 || pkTail != bytes8(uint64(slot1))) return 1;

        uint8 nonceMode = uint8(op.nonce >> 248);
        if (mode == Encoding.DIRECT) {
            if (nonceMode != 0 && nonceMode != 0x08) return 1;
            return _verifyDirect(
                pkWord0, pkTail, Encoding.userOpDigest(userOpHash), op.signature[Encoding.HEADER_SIZE:]
            )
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
        (uint8 mode, bytes32 pkWord0, bytes8 pkTail) = Encoding.decode(signature);
        if (mode != Encoding.DIRECT) return 0xffffffff;

        bytes32 storedW0;
        uint256 slot1;
        assembly ("memory-safe") {
            storedW0 := sload(slot.slot)
            slot1 := sload(add(slot.slot, 1))
        }
        if (
            ((slot1 >> 64) & 1) != 0 && pkWord0 == storedW0 && pkTail == bytes8(uint64(slot1))
                && _verifyDirect(
                    pkWord0, pkTail, Encoding.kernelDigest(msg.sender, hash), signature[Encoding.HEADER_SIZE:]
                )
        ) {
            return 0x1626ba7e;
        }
        return 0xffffffff;
    }

    /// @dev Single-copy `staticcall` to `ILeanSphincs.verify(P, root, digest, bytes32(0), sig)`.
    function _verifyDirect(bytes32 pkWord0, bytes8 pkTail, bytes32 digest, bytes calldata sig)
        internal
        view
        returns (bool valid)
    {
        if (sig.length != Encoding.SIGNATURE_SIZE) return false;
        (bytes32 pWord, bytes32 rootWord) = Encoding.splitPublicKey(pkWord0, pkTail);
        address target = address(VERIFIER);
        bytes4 verifySel = ILeanSphincs.verify.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, verifySel)
            mstore(add(ptr, 0x04), pWord)
            mstore(add(ptr, 0x24), rootWord)
            mstore(add(ptr, 0x44), digest)
            mstore(add(ptr, 0x64), 0)
            mstore(add(ptr, 0x84), 0xa0)
            mstore(add(ptr, 0xa4), 6772)
            mstore(add(ptr, 0x1b24), 0)
            calldatacopy(add(ptr, 0xc4), sig.offset, 6772)

            let ok := staticcall(gas(), target, ptr, 0x1b44, 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
        }
    }
}
