// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {IERC7913SignatureVerifier} from "openzeppelin-contracts/contracts/interfaces/IERC7913.sol";

/// @notice ERC-7913 signature verifier adapter wrapping any `ILeanSphincsVerifier` contract
/// (e.g., `LeanSphincsVerifierUnrolled` or `LeanSphincsVerifierEVM`).
/// @dev Enables any ERC-7913 consumer to authenticate 32-byte leanSPHINCS public keys
/// via `credential = abi.encodePacked(address(erc7913Verifier), publicKey)` (52 bytes).
contract ERC7913LeanSphincsVerifier is IERC7913SignatureVerifier {
    ILeanSphincsVerifier public immutable VERIFIER;

    error InvalidVerifier();

    constructor(ILeanSphincsVerifier _verifier) {
        if (address(_verifier) == address(0) || address(_verifier).code.length == 0) revert InvalidVerifier();
        VERIFIER = _verifier;
    }

    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4 magic) {
        if (key.length != 32) return bytes4(0xffffffff);
        address verifier = address(VERIFIER);
        bytes4 verifySel = ILeanSphincsVerifier.verify.selector;
        bytes4 magicOk = IERC7913SignatureVerifier.verify.selector;
        assembly ("memory-safe") {
            let sigLen := signature.length
            let paddedSigLen := and(add(sigLen, 31), not(31))
            let ptr := mload(0x40)
            mstore(ptr, verifySel)
            mstore(add(ptr, 0x04), calldataload(key.offset))
            mstore(add(ptr, 0x24), hash)
            mstore(add(ptr, 0x44), 0x60)
            mstore(add(ptr, 0x64), sigLen)
            let sigDst := add(ptr, 0x84)
            let sigRem := and(sigLen, 31)
            if sigRem { mstore(add(sigDst, sub(sigLen, sigRem)), 0) }
            calldatacopy(sigDst, signature.offset, sigLen)

            mstore(0x00, 0)
            let ok := staticcall(gas(), verifier, ptr, add(0x84, paddedSigLen), 0x00, 0x20)
            switch and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
            case 1 { magic := magicOk }
            default { magic := shl(224, 0xffffffff) }
        }
    }
}
