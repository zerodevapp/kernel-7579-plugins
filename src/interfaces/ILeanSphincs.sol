// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Finalized Ethereum leanSPHINCS stateless signature verifier interface
/// (`ethereum/lean-sphincs` commit `164608f`, parameter set `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`).
/// @dev Parameter summary:
/// - Public key: 36 bytes `P(18 bytes) || root(18 bytes)`, passed as two left-aligned `bytes32` words
///   whose 14 low bytes MUST be zero.
/// - Message: 36 bytes `m0(32 bytes) || m1(4 bytes)`, where `m1`'s 28 low bytes MUST be zero.
///   For 32-byte Ethereum digests (`userOpHash`, ERC-1271 `hash`, domain-separated digest), callers pass
///   `m0 = hash` and `m1 = bytes32(0)` (canonical zero-padded 36-byte message `hash || 0x00000000`).
/// - Signature: 5,646 bytes.
interface ILeanSphincs {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external pure returns (bool);
}
