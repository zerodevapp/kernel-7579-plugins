// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";

/// @notice Direct verifier for the leanVM Keccak-256 leanSPHINCS profile.
/// @dev Follows lean_sphincs::{scheme,hash,fors,wots} at the revision in upstream.lock.
contract LeanSphincsVerifierEVM is ILeanSphincsVerifier {
    uint256 public constant SIGNATURE_BYTES = 7740;

    function verify(bytes32 publicKey, bytes32 digest, bytes calldata signature) external pure returns (bool valid) {
        if (signature.length != SIGNATURE_BYTES) return false;

        assembly ("memory-safe") {
            // All hashes of nodes use the top 16 bytes of a 32-byte word.
            // Write exactly the hashed prefixes, leaving the unused tails of mstore outside the hash.
            function hashNode(work, adrs, node, sibling, index) -> out {
                // The node is the right child when the index is odd. `swap` is then the two
                // values' difference, and zero otherwise, so no branch is needed.
                let swap := and(sub(0, and(index, 1)), xor(node, sibling))
                mstore(add(work, 16), adrs)
                mstore(add(work, 48), xor(node, swap))
                mstore(add(work, 64), xor(sibling, swap))
                out := keccak256(work, 80)
            }

            function recoverFors(work, list, opening, firstDigest, bottomIndex) -> out {
                // ADRS fields are big endian. The bottom layer is zero. Its tree number
                // is above the bottom leaf in the 26-bit hypertree index.
                let key := or(shl(128, shr(8, bottomIndex)), shl(64, and(bottomIndex, 255)))
                let forsTree := or(key, shl(96, 3))
                for { let tree := 0 } lt(tree, 24) { tree := add(tree, 1) } {
                    // H_msg begins with 24 consecutive 10-bit leaf indices, most significant first.
                    let leaf := and(shr(sub(246, mul(10, tree)), firstDigest), 1023)
                    let index := or(shl(10, tree), leaf)
                    mstore(add(work, 16), or(forsTree, index))
                    mstore(add(work, 48), calldataload(opening))
                    let node := keccak256(work, 64)
                    opening := add(opening, 16)
                    for { let height := 1 } lt(height, 11) { height := add(height, 1) } {
                        let parent := shr(1, index)
                        let adrs := or(forsTree, or(shl(32, height), parent))
                        node := hashNode(work, adrs, node, calldataload(opening), index)
                        index := parent
                        opening := add(opening, 16)
                    }
                    mstore(add(add(list, 48), mul(tree, 16)), node)
                }
                // T_k(PK.seed, FORS_ROOTS address, 24 roots).
                mstore(add(list, 16), or(key, shl(96, 4)))
                out := keccak256(list, 432)
            }

            function digitSum(digits) -> sum {
                // Add adjacent radix-4 digits into nibbles, then adjacent nibbles into bytes.
                // Each byte holds at most 12 and their total is at most 192, so no carry
                // enters the byte that counts all 64 digits.
                let pairMask := 0x33333333333333333333333333333333
                let pairs := add(and(digits, pairMask), and(shr(2, digits), pairMask))
                let group := and(add(pairs, shr(4, pairs)), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                sum := and(255, shr(120, mul(group, 0x01010101010101010101010101010101)))
            }

            function recoverLayer(work, list, opening, message, tree, layer, height) -> out, ok {
                let leaf := and(tree, sub(shl(height, 1), 1))
                let treeAdrs := or(shl(224, layer), shl(128, shr(height, tree)))
                let key := or(treeAdrs, shl(64, leaf))

                // Enc hash includes the original four big-endian counter bytes.
                mstore(add(work, 16), or(key, shl(96, 7)))
                mstore(add(work, 48), message)
                mstore(add(work, 64), calldataload(opening))
                let digits := shr(128, keccak256(work, 68))
                if iszero(eq(digitSum(digits), 128)) { leave }

                opening := add(opening, 4)
                for { let chain := 0 } lt(chain, 64) { chain := add(chain, 1) } {
                    let adrs := or(key, shl(32, chain))
                    let value := calldataload(opening)
                    let digit := and(shr(sub(126, mul(2, chain)), digits), 3)
                    for { let step := digit } lt(step, 3) { step := add(step, 1) } {
                        mstore(add(work, 16), or(adrs, step))
                        mstore(add(work, 48), value)
                        value := keccak256(work, 64)
                    }
                    mstore(add(add(list, 48), mul(chain, 16)), value)
                    opening := add(opening, 16)
                }
                // Reduce the chain ends to the WOTS+C leaf and follow the XMSS path.
                mstore(add(list, 16), or(key, shl(96, 1)))
                out := keccak256(list, 1072)
                treeAdrs := or(treeAdrs, shl(96, 2))
                for { let z := 1 } iszero(gt(z, height)) { z := add(z, 1) } {
                    let parent := shr(1, leaf)
                    let adrs := or(treeAdrs, or(shl(32, z), parent))
                    out := hashNode(work, adrs, out, calldataload(opening), leaf)
                    leaf := parent
                    opening := add(opening, 16)
                }
                ok := 1
            }

            function verifySignature(pk, message, opening) -> ok {
                // Workspace is above Solidity's free-memory pointer. The second region
                // holds the independently prefixed FORS roots or WOTS+C chain ends.
                let work := mload(0x40)
                let list := add(work, 96)
                // H_msg = Keccak(R || PK.seed || PK.root || M || BE32(0)) followed by counter 1.
                mstore(work, calldataload(opening))
                mstore(add(work, 16), pk)
                mstore(add(work, 48), message)
                mstore(add(work, 80), 0)
                let firstDigest := keccak256(work, 84)
                mstore(add(work, 80), shl(224, 1))
                let secondDigest := keccak256(work, 84)
                // The last two bytes of digest 0 and first two of digest 1 contain an
                // 18-bit tree index (in three bytes) and an 8-bit leaf index.
                let index := and(or(shl(16, firstDigest), shr(240, secondDigest)), 0x3ffffff)

                mstore(work, pk)
                mstore(list, pk)
                let node := recoverFors(work, list, add(opening, 16), firstDigest, index)
                // Signature has a 16-byte randomizer, then 24 FORS openings of 176 bytes.
                opening := add(opening, 4240)
                for { let layer := 0 } lt(layer, 3) { layer := add(layer, 1) } {
                    let height := 8
                    if eq(layer, 2) { height := 10 }
                    let layerValid
                    node, layerValid := recoverLayer(work, list, opening, node, index, layer, height)
                    if iszero(layerValid) { leave }
                    index := shr(height, index)
                    opening := add(opening, add(1028, mul(height, 16)))
                }
                ok := eq(shr(128, node), and(pk, 0xffffffffffffffffffffffffffffffff))
            }

            valid := verifySignature(publicKey, digest, signature.offset)
        }
    }
}
