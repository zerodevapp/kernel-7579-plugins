// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ILeanSphincsAggregateVerifier {
    /// @param claims Sorted, distinct 68-byte (`publicKey(36) || digest(32)`) records, with no length prefix.
    /// @param proof The aggregate proof in the configured backend's transport.
    function verifyAggregate(bytes calldata claims, bytes calldata proof) external view returns (bool);
}
