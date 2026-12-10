// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Eip7702Support} from "account-abstraction/core/Eip7702Support.sol";
import {UserOperationLib} from "account-abstraction/core/UserOperationLib.sol";
import {paymasterDataKeccak} from "account-abstraction/core/Helpers.sol";
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LibSort} from "solady/utils/LibSort.sol";
import {ILeanSphincs} from "../interfaces/ILeanSphincs.sol";
import {ILeanSphincsAggregateVerifier} from "../interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "../utils/LeanSphincsEncoding.sol";

/// @notice ERC-4337 `IAggregator` for Ethereum's finalized leanSPHINCS specification
/// (36-byte public keys, 5,646-byte direct signatures, 68-byte sorted `(publicKey(36) || digest(32))` claims).
/// @dev Caches EntryPoint v0.9's EIP-712 `domainSeparatorV4` as an immutable so `claimsFor` and
/// `validateUserOpSignature` compute canonical EntryPoint v0.9 `userOpHash` values locally in scratch memory
/// with ZERO per-op external `ENTRY_POINT.getUserOpHash(op)` calls and ZERO `Claim[]` heap allocations.
contract LeanSphincsAggregator is IAggregator {
    uint256 public constant MAX_BATCH = 256;
    uint256 public constant MAX_PROOF_BYTES = 1024 * 1024;
    uint256 public constant CLAIM_BYTES = 68;

    /// @dev `keccak256("")` fast-path constant for empty `initCode` / `callData` / `paymasterAndData`.
    bytes32 private constant _EMPTY_HASH = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;
    /// @dev `EntryPoint.getDomainSeparatorV4.selector` (`0xed24911d`).
    bytes4 private constant _GET_DOMAIN_SEPARATOR_V4_SELECTOR = 0xed24911d;

    IEntryPoint public immutable ENTRY_POINT;
    ILeanSphincs public immutable DIRECT_VERIFIER;
    ILeanSphincsAggregateVerifier public immutable AGGREGATE_VERIFIER;
    address public immutable STAKE_CONTROLLER = msg.sender;

    uint256 private immutable _CACHED_CHAIN_ID;
    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;

    error InvalidConfiguration();
    error UnsupportedOperation();
    error InvalidEnvelope();
    error InvalidSignature();
    error InvalidBatch();
    error DuplicateOperation();
    error InvalidProof();
    error UseNativeProver();
    error NotStakeController();

    constructor(IEntryPoint entryPoint, ILeanSphincs directVerifier, ILeanSphincsAggregateVerifier aggregateVerifier) {
        if (
            address(entryPoint).code.length == 0 || address(directVerifier).code.length == 0
                || address(aggregateVerifier).code.length == 0
        ) revert InvalidConfiguration();
        ENTRY_POINT = entryPoint;
        DIRECT_VERIFIER = directVerifier;
        AGGREGATE_VERIFIER = aggregateVerifier;
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR = _tryFetchDomainSeparator(address(entryPoint));
    }

    modifier onlyStakeController() {
        if (msg.sender != STAKE_CONTROLLER) revert NotStakeController();
        _;
    }

    function addStake(uint32 delaySeconds) external payable onlyStakeController {
        ENTRY_POINT.addStake{value: msg.value}(delaySeconds);
    }

    function unlockStake() external onlyStakeController {
        ENTRY_POINT.unlockStake();
    }

    function withdrawStake(address payable recipient) external onlyStakeController {
        ENTRY_POINT.withdrawStake(recipient);
    }

    function validateUserOpSignature(PackedUserOperation calldata op) external view returns (bytes memory) {
        (bytes calldata payload, uint256 parts) = Encoding.unwrap(op.signature, _validationType(op));
        (uint8 mode, bytes32 pkWord0, bytes4 pkTail) = Encoding.decode(payload);
        if (mode != Encoding.ORIGINAL) revert InvalidEnvelope();

        bytes32 domainSep = _activeDomainSeparator();
        bytes32 digest = Encoding.userOpDigest(_computeUserOpHash(op, domainSep));
        if (!_verifyDirect(pkWord0, pkTail, digest, payload[Encoding.HEADER_SIZE:])) {
            revert InvalidSignature();
        }

        bytes memory replacement = Encoding.compact(pkWord0, pkTail);
        if (parts == 0) return replacement;
        bytes[] memory wrapped = abi.decode(op.signature, (bytes[]));
        wrapped[parts - 1] = replacement;
        return abi.encode(wrapped);
    }

    function validateSignatures(PackedUserOperation[] calldata userOps, bytes calldata proof) external view {
        if (proof.length == 0 || proof.length > MAX_PROOF_BYTES) revert InvalidProof();
        bytes memory statement = claimsFor(userOps);
        address verifier = address(AGGREGATE_VERIFIER);
        bytes4 sel = ILeanSphincsAggregateVerifier.verifyAggregate.selector;
        bool valid;
        assembly ("memory-safe") {
            let stLen := mload(statement)
            let paddedSt := and(add(stLen, 31), not(31))
            let prLen := proof.length
            let paddedPr := and(add(prLen, 31), not(31))

            let ptr := mload(0x40)
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), 0x40)
            mstore(add(ptr, 0x24), add(0x60, paddedSt))
            mstore(add(ptr, 0x44), stLen)
            let stDst := add(ptr, 0x64)
            let stRem := and(stLen, 31)
            if stRem { mstore(add(stDst, sub(stLen, stRem)), 0) }
            mcopy(stDst, add(statement, 32), stLen)

            let prLenPos := add(stDst, paddedSt)
            mstore(prLenPos, prLen)
            let prDst := add(prLenPos, 0x20)
            let prRem := and(prLen, 31)
            if prRem { mstore(add(prDst, sub(prLen, prRem)), 0) }
            calldatacopy(prDst, proof.offset, prLen)

            let ok := staticcall(gas(), verifier, ptr, add(add(0x84, paddedSt), paddedPr), 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
        }
        if (!valid) revert InvalidProof();
    }

    function aggregateSignatures(PackedUserOperation[] calldata) external pure returns (bytes memory) {
        revert UseNativeProver();
    }

    /// @notice Canonical verifier input reconstructed from the final compact operations:
    /// sorted, distinct 68-byte (`publicKey(36) || digest(32)`) records.
    function claimsFor(PackedUserOperation[] calldata userOps) public view returns (bytes memory statement) {
        uint256 count = userOps.length;
        if (count == 0 || count > MAX_BATCH) revert InvalidBatch();

        bytes32 domainSep = _activeDomainSeparator();
        statement = new bytes(CLAIM_BYTES * count);

        // Single-op fast path: zero sorting, zero duplicate array!
        if (count == 1) {
            PackedUserOperation calldata op = userOps[0];
            (bytes calldata payload,) = Encoding.unwrap(op.signature, _validationType(op));
            (uint8 mode, bytes32 pkWord0, bytes4 pkTail) = Encoding.decode(payload);
            if (mode != Encoding.COMPACT) revert InvalidEnvelope();
            bytes32 digest = Encoding.userOpDigest(_computeUserOpHash(op, domainSep));
            assembly ("memory-safe") {
                let record := add(statement, 32)
                mstore(record, pkWord0)
                mstore(add(record, 32), pkTail)
                mstore(add(record, 36), digest)
            }
            return statement;
        }

        bytes32[] memory digests = new bytes32[](count);
        for (uint256 i; i < count;) {
            PackedUserOperation calldata op = userOps[i];
            (bytes calldata payload,) = Encoding.unwrap(op.signature, _validationType(op));
            (uint8 mode, bytes32 pkWord0, bytes4 pkTail) = Encoding.decode(payload);
            if (mode != Encoding.COMPACT) revert InvalidEnvelope();
            bytes32 digest = Encoding.userOpDigest(_computeUserOpHash(op, domainSep));
            assembly ("memory-safe") {
                mstore(add(add(digests, 32), shl(5, i)), digest)
                let record := add(add(statement, 32), mul(i, 68))
                mstore(record, pkWord0)
                mstore(add(record, 32), pkTail)
                mstore(add(record, 36), digest)
            }
            unchecked {
                ++i;
            }
        }
        if (LibSort.hasDuplicate(digests)) revert DuplicateOperation();

        // In-place heap sort directly on the 68-byte records inside `statement` (zero `Claim[]` allocation!).
        unchecked {
            for (uint256 i = count >> 1; i > 0; --i) {
                _siftDownStatement(statement, i - 1, count);
            }
            for (uint256 end = count - 1; end > 0; --end) {
                _swapRecord(statement, 0, end);
                _siftDownStatement(statement, 0, end);
            }
        }
    }

    function _activeDomainSeparator() private view returns (bytes32) {
        if (block.chainid == _CACHED_CHAIN_ID && _CACHED_DOMAIN_SEPARATOR != bytes32(0)) {
            return _CACHED_DOMAIN_SEPARATOR;
        }
        return _tryFetchDomainSeparator(address(ENTRY_POINT));
    }

    function _tryFetchDomainSeparator(address ep) private view returns (bytes32 sep) {
        bytes4 sel = _GET_DOMAIN_SEPARATOR_V4_SELECTOR;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            let ok := staticcall(gas(), ep, 0x00, 0x04, 0x00, 0x20)
            if and(ok, iszero(lt(returndatasize(), 0x20))) {
                sep := mload(0x00)
            }
        }
    }

    /// @dev Computes EntryPoint v0.9's canonical `getUserOpHash(op)` locally in scratch memory
    /// (safe because `_validationType(op)` already rejected EIP-7702 `initCode`).
    function _computeUserOpHash(PackedUserOperation calldata op, bytes32 domainSep)
        private
        view
        returns (bytes32 userOpHash)
    {
        if (domainSep == bytes32(0)) {
            return ENTRY_POINT.getUserOpHash(op);
        }
        bytes32 hashInitCode = _calldataKeccakFast(op.initCode);
        bytes32 hashCallData = _calldataKeccakFast(op.callData);
        bytes32 hashPaymasterAndData =
            op.paymasterAndData.length == 0 ? _EMPTY_HASH : paymasterDataKeccak(op.paymasterAndData);
        bytes32 typeHash = UserOperationLib.PACKED_USEROP_TYPEHASH;
        address sender = op.sender;
        uint256 nonce = op.nonce;
        bytes32 accountGasLimits = op.accountGasLimits;
        uint256 preVerificationGas = op.preVerificationGas;
        bytes32 gasFees = op.gasFees;

        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), and(sender, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x40), nonce)
            mstore(add(ptr, 0x60), hashInitCode)
            mstore(add(ptr, 0x80), hashCallData)
            mstore(add(ptr, 0xa0), accountGasLimits)
            mstore(add(ptr, 0xc0), preVerificationGas)
            mstore(add(ptr, 0xe0), gasFees)
            mstore(add(ptr, 0x100), hashPaymasterAndData)
            let structHash := keccak256(ptr, 0x120)

            // EIP-712 digest: keccak256("\x19\x01" || domainSep || structHash) at scratch ptr..ptr+0x42
            mstore(ptr, 0x1901000000000000000000000000000000000000000000000000000000000000)
            mstore(add(ptr, 0x02), domainSep)
            mstore(add(ptr, 0x22), structHash)
            userOpHash := keccak256(ptr, 0x42)
        }
    }

    function _calldataKeccakFast(bytes calldata data) private pure returns (bytes32 h) {
        if (data.length == 0) return _EMPTY_HASH;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            h := keccak256(ptr, data.length)
        }
    }

    function _verifyDirect(bytes32 pkWord0, bytes4 pkTail, bytes32 digest, bytes calldata sig)
        private
        view
        returns (bool valid)
    {
        if (sig.length != Encoding.SIGNATURE_SIZE) return false;
        (bytes32 pWord, bytes32 rootWord) = Encoding.splitPublicKey(pkWord0, pkTail);
        address target = address(DIRECT_VERIFIER);
        bytes4 verifySel = ILeanSphincs.verify.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, verifySel)
            mstore(add(ptr, 0x04), pWord)
            mstore(add(ptr, 0x24), rootWord)
            mstore(add(ptr, 0x44), digest)
            mstore(add(ptr, 0x64), 0)
            mstore(add(ptr, 0x84), 0xa0)
            mstore(add(ptr, 0xa4), 5646)
            mstore(add(ptr, 0x16c4), 0)
            calldatacopy(add(ptr, 0xc4), sig.offset, 5646)

            let ok := staticcall(gas(), target, ptr, 0x16e4, 0x00, 0x20)
            valid := and(and(ok, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), 1))
        }
    }

    function _validationType(PackedUserOperation calldata op) private pure returns (uint8 kind) {
        kind = uint8(op.nonce >> 240);
        if (op.nonce >> 248 != 0 || kind > 2 || Eip7702Support._isEip7702InitCode(op.initCode)) {
            revert UnsupportedOperation();
        }
    }

    /// @dev In-place heap sift-down directly over packed 68-byte records in `statement`.
    function _siftDownStatement(bytes memory statement, uint256 parent, uint256 end) private pure {
        assembly ("memory-safe") {
            let base := add(statement, 32)
            let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
            for {} 1 {} {
                let child := add(shl(1, parent), 1)
                if iszero(lt(child, end)) { break }

                let cPtr := add(base, mul(child, 68))
                let cW0 := mload(cPtr)
                let cT := and(mload(add(cPtr, 32)), mask4)
                let cD := mload(add(cPtr, 36))

                let right := add(child, 1)
                if lt(right, end) {
                    let rPtr := add(cPtr, 68)
                    let rW0 := mload(rPtr)
                    let rT := and(mload(add(rPtr, 32)), mask4)
                    let rD := mload(add(rPtr, 36))
                    let childLtRight := 0
                    switch eq(cW0, rW0)
                    case 0 { childLtRight := lt(cW0, rW0) }
                    default {
                        switch eq(cT, rT)
                        case 0 { childLtRight := lt(cT, rT) }
                        default { childLtRight := lt(cD, rD) }
                    }
                    if childLtRight {
                        child := right
                        cPtr := rPtr
                        cW0 := rW0
                        cT := rT
                        cD := rD
                    }
                }

                let pPtr := add(base, mul(parent, 68))
                let pW0 := mload(pPtr)
                let pT := and(mload(add(pPtr, 32)), mask4)
                let pD := mload(add(pPtr, 36))
                let parentLtChild := 0
                switch eq(pW0, cW0)
                case 0 { parentLtChild := lt(pW0, cW0) }
                default {
                    switch eq(pT, cT)
                    case 0 { parentLtChild := lt(pT, cT) }
                    default { parentLtChild := lt(pD, cD) }
                }
                if iszero(parentLtChild) { break }

                // Swap 68-byte records at pPtr and cPtr (save trailing 28 bytes past record end only if needed:
                // writing 32B at +36 touches exact bytes +36..+67, zero spillover past 68B!).
                mstore(pPtr, cW0)
                mstore(add(pPtr, 32), cT)
                mstore(add(pPtr, 36), cD)
                mstore(cPtr, pW0)
                mstore(add(cPtr, 32), pT)
                mstore(add(cPtr, 36), pD)

                parent := child
            }
        }
    }

    function _swapRecord(bytes memory statement, uint256 a, uint256 b) private pure {
        assembly ("memory-safe") {
            let base := add(statement, 32)
            let mask4 := 0xffffffff00000000000000000000000000000000000000000000000000000000
            let aPtr := add(base, mul(a, 68))
            let bPtr := add(base, mul(b, 68))
            let aW0 := mload(aPtr)
            let aT := and(mload(add(aPtr, 32)), mask4)
            let aD := mload(add(aPtr, 36))
            let bW0 := mload(bPtr)
            let bT := and(mload(add(bPtr, 32)), mask4)
            let bD := mload(add(bPtr, 36))
            mstore(aPtr, bW0)
            mstore(add(aPtr, 32), bT)
            mstore(add(aPtr, 36), bD)
            mstore(bPtr, aW0)
            mstore(add(bPtr, 32), aT)
            mstore(add(bPtr, 36), aD)
        }
    }
}
