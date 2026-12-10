// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Canonical envelope, key packing, and digest helpers for Ethereum's finalized leanSPHINCS profile
/// (`ethereum/lean-sphincs` commit `164608f`: `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`).
/// @dev Wire layout:
/// - `PROFILE`: `0x4c0201` (v2 = finalized Ethereum 36-byte pubkey / 5,646-byte signature profile)
/// - `HEADER_SIZE`: 40 bytes = `PROFILE(3) || mode(1) || publicKey(36)`
/// - `SIGNATURE_SIZE`: 5,646 bytes
library LeanSphincsEncoding {
    bytes3 internal constant PROFILE = 0x4c0201;
    uint8 internal constant DIRECT = 0;
    uint8 internal constant ORIGINAL = 1;
    uint8 internal constant COMPACT = 2;
    uint8 internal constant INVALID = type(uint8).max;

    uint256 internal constant PUBLIC_KEY_SIZE = 36;
    uint256 internal constant HEADER_SIZE = 4 + PUBLIC_KEY_SIZE; // 40 bytes
    uint256 internal constant SIGNATURE_SIZE = 5646;
    uint256 internal constant MAX_PERMISSION_PARTS = 32;
    uint256 internal constant MAX_PERMISSION_BYTES = 64 * 1024;

    bytes32 internal constant USER_OP_TYPEHASH = keccak256("LeanSphincsUserOperationV2(bytes32 userOpHash)");
    bytes32 internal constant KERNEL_TYPEHASH =
        keccak256("LeanSphincsKernelDigestV2(uint256 chainId,address account,bytes32 hash)");

    error InvalidPermissionWrapper();

    function userOpDigest(bytes32 userOpHash) internal pure returns (bytes32) {
        return keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash));
    }

    function kernelDigest(address account, bytes32 hash) internal view returns (bytes32) {
        return keccak256(abi.encode(KERNEL_TYPEHASH, block.chainid, account, hash));
    }

    /// @dev Parses a 36-byte public key (`P(18) || root(18)`) from calldata into `(pkWord0, pkTail)`.
    function parsePublicKey(bytes calldata pk) internal pure returns (bytes32 pkWord0, bytes4 pkTail) {
        assembly ("memory-safe") {
            pkWord0 := calldataload(pk.offset)
            pkTail := and(
                calldataload(add(pk.offset, 32)),
                0xffffffff00000000000000000000000000000000000000000000000000000000
            )
        }
    }

    /// @dev Splits packed `(pkWord0, pkTail)` into the two left-aligned 18-byte words `(P, root)` for `ILeanSphincs.verify`.
    function splitPublicKey(bytes32 pkWord0, bytes4 pkTail) internal pure returns (bytes32 pWord, bytes32 rootWord) {
        assembly ("memory-safe") {
            let mask18 := 0xffffffffffffffffffffffffffffffffffff0000000000000000000000000000
            pWord := and(pkWord0, mask18)
            rootWord := or(shl(144, pkWord0), shr(112, pkTail))
        }
    }

    /// @dev Reconstructs the 36-byte public key `P(18) || root(18)` from `(pkWord0, pkTail)`.
    function packPublicKey(bytes32 pkWord0, bytes4 pkTail) internal pure returns (bytes memory out) {
        out = new bytes(PUBLIC_KEY_SIZE);
        assembly ("memory-safe") {
            mstore(add(out, 32), pkWord0)
            mstore(add(out, 64), pkTail)
        }
    }

    function decode(bytes calldata payload) internal pure returns (uint8 mode, bytes32 pkWord0, bytes4 pkTail) {
        uint256 length = payload.length;
        if (length < HEADER_SIZE || bytes3(payload[:3]) != PROFILE) return (INVALID, bytes32(0), bytes4(0));
        mode = uint8(payload[3]);
        if (mode == COMPACT) {
            if (length != HEADER_SIZE) return (INVALID, bytes32(0), bytes4(0));
        } else if (mode > ORIGINAL || length != HEADER_SIZE + SIGNATURE_SIZE) {
            return (INVALID, bytes32(0), bytes4(0));
        }
        (pkWord0, pkTail) = parsePublicKey(payload[4:HEADER_SIZE]);
    }

    function compact(bytes32 pkWord0, bytes4 pkTail) internal pure returns (bytes memory) {
        return abi.encodePacked(PROFILE, COMPACT, pkWord0, pkTail);
    }

    /// @dev For the root lane both forms are possible, with disjoint first words.
    function unwrap(bytes calldata signature, uint8 validationType)
        internal
        pure
        returns (bytes calldata payload, uint256 parts)
    {
        if (validationType != 2 && signature.length >= 3 && bytes3(signature[:3]) == PROFILE) {
            return (signature, 0);
        }
        if (
            validationType == 1 || signature.length < 96 || signature.length > MAX_PERMISSION_BYTES
                || _word(signature, 0) != 32
        ) revert InvalidPermissionWrapper();

        parts = _word(signature, 32);
        if (parts == 0 || parts > MAX_PERMISSION_PARTS) revert InvalidPermissionWrapper();

        payload = signature[:0];
        uint256 tail = 64 + 32 * parts;
        for (uint256 i; i < parts; ++i) {
            if (tail + 32 > signature.length || _word(signature, 64 + 32 * i) != tail - 64) {
                revert InvalidPermissionWrapper();
            }
            uint256 length = _word(signature, tail);
            tail += 32;
            if (length > signature.length - tail) revert InvalidPermissionWrapper();
            payload = signature[tail:tail + length];
            tail += length;
            uint256 padding = (32 - (length & 31)) & 31;
            if (tail + padding > signature.length) revert InvalidPermissionWrapper();
            if (padding != 0 && (_word(signature, tail) >> (8 * (32 - padding))) != 0) {
                revert InvalidPermissionWrapper();
            }
            tail += padding;
        }
        if (tail != signature.length) revert InvalidPermissionWrapper();
    }

    function _word(bytes calldata data, uint256 offset) private pure returns (uint256 result) {
        assembly ("memory-safe") {
            result := calldataload(add(data.offset, offset))
        }
    }
}
