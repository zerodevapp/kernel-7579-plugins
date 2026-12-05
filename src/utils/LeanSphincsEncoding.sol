// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

library LeanSphincsEncoding {
    bytes3 internal constant PROFILE = 0x4c0101;
    uint8 internal constant DIRECT = 0;
    uint8 internal constant ORIGINAL = 1;
    uint8 internal constant COMPACT = 2;
    uint8 internal constant INVALID = type(uint8).max;

    uint256 internal constant HEADER_SIZE = 36;
    uint256 internal constant SIGNATURE_SIZE = 7740;
    uint256 internal constant MAX_PERMISSION_PARTS = 32;
    uint256 internal constant MAX_PERMISSION_BYTES = 64 * 1024;

    bytes32 internal constant USER_OP_TYPEHASH = keccak256("LeanSphincsUserOperationV1(bytes32 userOpHash)");
    bytes32 internal constant KERNEL_TYPEHASH =
        keccak256("LeanSphincsKernelDigestV1(uint256 chainId,address account,bytes32 hash)");

    error InvalidPermissionWrapper();

    function userOpDigest(bytes32 userOpHash) internal pure returns (bytes32) {
        return keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash));
    }

    function kernelDigest(address account, bytes32 hash) internal view returns (bytes32) {
        return keccak256(abi.encode(KERNEL_TYPEHASH, block.chainid, account, hash));
    }

    function decode(bytes calldata payload) internal pure returns (uint8 mode, bytes32 publicKey) {
        if (payload.length < HEADER_SIZE || bytes3(payload[:3]) != PROFILE) return (INVALID, 0);
        mode = uint8(payload[3]);
        uint256 length = payload.length;
        if (mode == COMPACT) {
            if (length != HEADER_SIZE) return (INVALID, 0);
        } else if (mode > ORIGINAL || length != HEADER_SIZE + SIGNATURE_SIZE) {
            return (INVALID, 0);
        }
        publicKey = bytes32(payload[4:HEADER_SIZE]);
    }

    function compact(bytes32 publicKey) internal pure returns (bytes memory) {
        return abi.encodePacked(PROFILE, COMPACT, publicKey);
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

    // Callers check the accessed word or mask it to the validated final padding bytes.
    function _word(bytes calldata data, uint256 offset) private pure returns (uint256 result) {
        assembly ("memory-safe") {
            result := calldataload(add(data.offset, offset))
        }
    }
}
