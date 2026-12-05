// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

interface ILeanSphincsVerifier {
    /// @param publicKey The exact 32-byte upstream encoding, PK.seed followed by PK.root.
    /// @param digest The exact 32-byte message consumed by leanSPHINCS.
    /// @param signature The unwrapped 7,740-byte upstream signature.
    function verify(bytes32 publicKey, bytes32 digest, bytes calldata signature) external view returns (bool);
}
