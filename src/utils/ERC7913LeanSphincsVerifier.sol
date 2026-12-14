// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC7913SignatureVerifier} from "openzeppelin-contracts/contracts/interfaces/IERC7913.sol";
import {ILeanSphincs} from "../interfaces/ILeanSphincs.sol";

/// @notice ERC-7913 signature verifier adapter for Ethereum's finalized leanSPHINCS specification
/// (`ethereum/lean-sphincs` commit `b8baf1b`: `leanSPHINCS:160-v1`, `n=20`, `h=20+5+5`, `FORS 17x10`, `WOTS+C v=40,w=16,T=375`).
/// @dev Wire encoding:
/// - `key`: 40 bytes `P(20 bytes) || root(20 bytes)`.
/// - `hash`: 32-byte Ethereum digest (`userOpHash` or ERC-1271 `hash`), mapped canonically to the 40-byte
///   leanSPHINCS message `m = hash || 0x0000000000000000` (`m0 = hash`, `m1 = bytes32(0)`).
/// - `signature`: 6,772 bytes.
/// Enables any ERC-7913 consumer (e.g. `AccountBase`, `MigrationValidator`) to authenticate 40-byte
/// Ethereum leanSPHINCS public keys via `credential = abi.encodePacked(address(this), publicKey)` (60 bytes).
contract ERC7913LeanSphincsVerifier is IERC7913SignatureVerifier {
    uint256 public constant PUBLIC_KEY_BYTES = 40;
    uint256 public constant SIGNATURE_BYTES = 6772;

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
        returns (bytes4 result)
    {
        address target = address(VERIFIER);
        bytes4 verifySel = ILeanSphincs.verify.selector;
        bytes4 magicSel = IERC7913SignatureVerifier.verify.selector;
        assembly ("memory-safe") {
            result := 0xffffffff00000000000000000000000000000000000000000000000000000000
            if and(eq(key.length, 40), eq(signature.length, 6772)) {
                let mask20 := 0xffffffffffffffffffffffffffffffffffffffff000000000000000000000000
                let ptr := mload(0x40)
                mstore(ptr, verifySel)
                mstore(add(ptr, 0x04), and(calldataload(key.offset), mask20))
                mstore(add(ptr, 0x24), and(calldataload(add(key.offset, 20)), mask20))
                mstore(add(ptr, 0x44), hash)
                mstore(add(ptr, 0x64), 0)
                mstore(add(ptr, 0x84), 0xa0)
                mstore(add(ptr, 0xa4), 6772)
                mstore(add(ptr, 0x1b24), 0)
                calldatacopy(add(ptr, 0xc4), signature.offset, 6772)

                let ok := staticcall(gas(), target, ptr, 0x1b44, 0x00, 0x20)
                if and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1)) {
                    result := magicSel
                }
            }
        }
    }
}
