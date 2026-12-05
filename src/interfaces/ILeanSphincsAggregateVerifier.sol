// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

interface ILeanSphincsAggregateVerifier {
    /// @param claims Sorted, distinct 64-byte (public key || digest) records, with no length prefix.
    /// @param proof The leanVM protocol v2 proof in the configured backend's transport.
    function verifyAggregate(bytes calldata claims, bytes calldata proof) external view returns (bool);
}
