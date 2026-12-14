// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Canonical envelope, key packing, and digest helpers for Ethereum's finalized leanSPHINCS profile
/// (`ethereum/lean-sphincs` commit `b8baf1b`: `leanSPHINCS:160-v1`, `n=20`, `h=20+5+5`, `FORS 17x10`, `WOTS+C v=40,w=16,T=375`).
/// @dev Wire layout:
/// - `PROFILE`: `0x4c0201` (40-byte pubkey / 6,772-byte signature profile)
/// - `HEADER_SIZE`: 44 bytes = `PROFILE(3) || mode(1) || publicKey(40)`
/// - `SIGNATURE_SIZE`: 6,772 bytes
library LeanSphincsEncoding {
    bytes3 internal constant PROFILE = 0x4c0201;
    uint8 internal constant DIRECT = 0;
    uint8 internal constant ORIGINAL = 1;
    uint8 internal constant COMPACT = 2;
    uint8 internal constant INVALID = type(uint8).max;

    uint256 internal constant PUBLIC_KEY_SIZE = 40;
    uint256 internal constant HEADER_SIZE = 4 + PUBLIC_KEY_SIZE; // 44 bytes
    uint256 internal constant SIGNATURE_SIZE = 6772;
    uint256 internal constant MAX_PERMISSION_PARTS = 32;
    uint256 internal constant MAX_PERMISSION_BYTES = 64 * 1024;

    bytes32 internal constant USER_OP_TYPEHASH = keccak256("LeanSphincsUserOperationV2(bytes32 userOpHash)");
    bytes32 internal constant KERNEL_TYPEHASH =
        keccak256("LeanSphincsKernelDigestV2(uint256 chainId,address account,bytes32 hash)");

    error InvalidPermissionWrapper();

    function userOpDigest(bytes32 userOpHash) internal pure returns (bytes32 digest) {
        bytes32 typeHash = USER_OP_TYPEHASH;
        assembly ("memory-safe") {
            mstore(0x00, typeHash)
            mstore(0x20, userOpHash)
            digest := keccak256(0x00, 0x40)
        }
    }

    function kernelDigest(address account, bytes32 hash) internal view returns (bytes32 digest) {
        bytes32 typeHash = KERNEL_TYPEHASH;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x60), hash)
            digest := keccak256(ptr, 0x80)
        }
    }

    /// @dev Parses a 40-byte public key (`P(20) || root(20)`) from calldata into `(pkWord0, pkTail)`.
    function parsePublicKey(bytes calldata pk) internal pure returns (bytes32 pkWord0, bytes8 pkTail) {
        assembly ("memory-safe") {
            pkWord0 := calldataload(pk.offset)
            pkTail := and(
                calldataload(add(pk.offset, 32)),
                0xffffffffffffffff000000000000000000000000000000000000000000000000
            )
        }
    }

    /// @dev Splits packed `(pkWord0, pkTail)` into the two left-aligned 20-byte words `(P, root)` for `ILeanSphincs.verify`.
    function splitPublicKey(bytes32 pkWord0, bytes8 pkTail) internal pure returns (bytes32 pWord, bytes32 rootWord) {
        assembly ("memory-safe") {
            let mask20 := 0xffffffffffffffffffffffffffffffffffffffff000000000000000000000000
            pWord := and(pkWord0, mask20)
            rootWord := or(shl(160, pkWord0), shr(96, pkTail))
        }
    }

    /// @dev Reconstructs the 40-byte public key `P(20) || root(20)` from `(pkWord0, pkTail)`.
    function packPublicKey(bytes32 pkWord0, bytes8 pkTail) internal pure returns (bytes memory out) {
        out = new bytes(PUBLIC_KEY_SIZE);
        assembly ("memory-safe") {
            mstore(add(out, 32), pkWord0)
            mstore(add(out, 64), pkTail)
        }
    }

    /// @dev Zero-slice assembly decode of `PROFILE(3) || mode(1) || publicKey(40) [|| sig(6772)]`.
    function decode(bytes calldata payload) internal pure returns (uint8 mode, bytes32 pkWord0, bytes8 pkTail) {
        mode = INVALID;
        assembly ("memory-safe") {
            let len := payload.length
            if iszero(lt(len, 44)) {
                let off := payload.offset
                let w0 := calldataload(off)
                // Top 3 bytes must equal PROFILE (`0x4c0201`).
                if eq(shr(232, w0), 0x4c0201) {
                    let m := byte(3, w0)
                    let validLen := or(and(eq(m, 2), eq(len, 44)), and(lt(m, 2), eq(len, 6816)))
                    if validLen {
                        mode := m
                        pkWord0 := calldataload(add(off, 4))
                        pkTail := and(
                            calldataload(add(off, 36)),
                            0xffffffffffffffff000000000000000000000000000000000000000000000000
                        )
                    }
                }
            }
        }
    }

    function compact(bytes32 pkWord0, bytes8 pkTail) internal pure returns (bytes memory out) {
        out = new bytes(HEADER_SIZE);
        assembly ("memory-safe") {
            // Bytes 0..3: PROFILE(3) || COMPACT(1) = 0x4c020102; bytes 4..31: pkWord0[0..27]
            mstore(add(out, 32), or(shl(224, 0x4c020102), shr(32, pkWord0)))
            // Bytes 32..35: pkWord0[28..31]; bytes 36..43: pkTail[0..7]
            mstore(add(out, 64), or(shl(224, pkWord0), shr(32, pkTail)))
        }
    }

    /// @dev For the root lane both forms are possible, with disjoint first words.
    function unwrap(bytes calldata signature, uint8 validationType)
        internal
        pure
        returns (bytes calldata payload, uint256 parts)
    {
        bool isDirectEnvelope;
        assembly ("memory-safe") {
            if and(iszero(eq(validationType, 2)), iszero(lt(signature.length, 3))) {
                isDirectEnvelope := eq(shr(232, calldataload(signature.offset)), 0x4c0201)
            }
        }
        if (isDirectEnvelope) {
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
        for (uint256 i; i < parts;) {
            if (tail + 32 > signature.length || _word(signature, 64 + 32 * i) != tail - 64) {
                revert InvalidPermissionWrapper();
            }
            uint256 length = _word(signature, tail);
            unchecked {
                tail += 32;
            }
            if (length > signature.length - tail) revert InvalidPermissionWrapper();
            payload = signature[tail:tail + length];
            unchecked {
                tail += length;
            }
            uint256 padding = (32 - (length & 31)) & 31;
            if (tail + padding > signature.length) revert InvalidPermissionWrapper();
            if (padding != 0 && (_word(signature, tail) >> (8 * (32 - padding))) != 0) {
                revert InvalidPermissionWrapper();
            }
            unchecked {
                tail += padding;
                ++i;
            }
        }
        if (tail != signature.length) revert InvalidPermissionWrapper();
    }

    function _word(bytes calldata data, uint256 offset) private pure returns (uint256 result) {
        assembly ("memory-safe") {
            result := calldataload(add(data.offset, offset))
        }
    }
}
