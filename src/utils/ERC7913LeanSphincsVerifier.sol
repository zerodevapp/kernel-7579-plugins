// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC7913SignatureVerifier} from "openzeppelin-contracts/contracts/interfaces/IERC7913.sol";
import {ILeanSphincs} from "../interfaces/ILeanSphincs.sol";

/// @notice ERC-7913 signature verifier adapter for Ethereum's finalized leanSPHINCS specification
/// (`ethereum/lean-sphincs` commit `164608f`: `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`).
/// @dev Wire encoding:
/// - `key`: 36 bytes `P(18 bytes) || root(18 bytes)`.
/// - `hash`: 32-byte Ethereum digest (`userOpHash` or ERC-1271 `hash`), mapped canonically to the 36-byte
///   leanSPHINCS message `m = hash || 0x00000000` (`m0 = hash`, `m1 = bytes32(0)`).
/// - `signature`: 5,646 bytes.
/// Enables any ERC-7913 consumer (e.g. `AccountBase`, `MigrationValidator`) to authenticate 36-byte
/// Ethereum leanSPHINCS public keys via `credential = abi.encodePacked(address(this), publicKey)` (56 bytes).
contract ERC7913LeanSphincsVerifier is IERC7913SignatureVerifier {
    uint256 public constant PUBLIC_KEY_BYTES = 36;
    uint256 public constant SIGNATURE_BYTES = 5646;

    ILeanSphincs public immutable VERIFIER;

    error InvalidVerifier();

    constructor(ILeanSphincs verifier) {
        if (address(verifier) == address(0) || address(verifier).code.length == 0) revert InvalidVerifier();
        VERIFIER = verifier;
    }

    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        if (key.length != PUBLIC_KEY_BYTES || signature.length != SIGNATURE_BYTES) {
            return 0xffffffff;
        }

        bytes32 pWord;
        bytes32 rootWord;
        assembly ("memory-safe") {
            let mask18 := 0xffffffffffffffffffffffffffffffffffff0000000000000000000000000000
            pWord := and(calldataload(key.offset), mask18)
            rootWord := and(calldataload(add(key.offset, 18)), mask18)
        }

        // Single-copy low-level staticcall to `ILeanSphincs.verify(P, root, hash, bytes32(0), signature)`.
        address target = address(VERIFIER);
        bytes4 verifySel = ILeanSphincs.verify.selector;
        bool valid;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, verifySel)
            mstore(add(ptr, 0x04), pWord)
            mstore(add(ptr, 0x24), rootWord)
            mstore(add(ptr, 0x44), hash)
            mstore(add(ptr, 0x64), 0)
            mstore(add(ptr, 0x84), 0xa0)
            mstore(add(ptr, 0xa4), 5646)
            // Zero-pad the trailing 18 bytes of the last 32-byte word (`0xc4 + 5632 = 0x16c4`; padded = 5664).
            mstore(add(ptr, 0x16c4), 0)
            calldatacopy(add(ptr, 0xc4), signature.offset, 5646)

            mstore(0x00, 0)
            let ok := staticcall(gas(), target, ptr, 0x16e4, 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
        }

        return valid ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
    }
}
