// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsValidatorSuite, LeanSphincsEnvelopes, ILeanSphincsValidator} from "./LeanSphincsValidatorSuite.sol";
import {VerityArtifacts} from "./VerityArtifacts.sol";
import {DifferentialBase, HashVerifier} from "./DifferentialBase.sol";

contract SolcLeanSphincsValidatorTest is LeanSphincsValidatorSuite {
    function _creationCode() internal pure override returns (bytes memory) {
        return type(LeanSphincsValidator).creationCode;
    }
}

contract VerityLeanSphincsValidatorTest is LeanSphincsValidatorSuite {
    function _creationCode() internal view override returns (bytes memory) {
        return VerityArtifacts.creationCode(vm, "LeanSphincsValidator");
    }
}

/// @dev The two builds, given the same call from the same account, answer the same bytes.
contract LeanSphincsValidatorDifferentialTest is DifferentialBase {
    function setUp() public {
        address hashVerifier = address(new HashVerifier());
        solc = address(new LeanSphincsValidator(ILeanSphincsVerifier(hashVerifier), hashVerifier));
        verity = _deployVerity("LeanSphincsValidator", abi.encode(hashVerifier, hashVerifier));
    }

    /// A random walk over the key lifecycle from two accounts, comparing every answer.
    function testFuzz_LifecycleAgrees(uint256 seed) public {
        for (uint256 step; step < 12; ++step) {
            seed = uint256(keccak256(abi.encode(seed)));
            address from = (seed >> 8) % 2 == 0 ? address(0xa11ce) : address(0xb0b);
            bytes32 key = bytes32((seed >> 16) % 3);
            uint256 value = (seed >> 24) % 4 == 0 ? 1 : 0;
            uint256 action = seed % 6;
            if (action == 0) {
                _same(from, value, abi.encodeCall(ILeanSphincsValidator.onInstall, (abi.encodePacked(key))));
            } else if (action == 1) {
                _same(from, value, abi.encodeCall(ILeanSphincsValidator.onUninstall, ("")));
            } else if (action == 2) {
                bytes32 other = bytes32((seed >> 32) % 3);
                _same(from, value, abi.encodeCall(ILeanSphincsValidator.replaceKey, (key, other)));
            } else if (action == 3) {
                bytes memory data = new bytes((seed >> 32) % 40);
                _same(from, value, abi.encodeCall(ILeanSphincsValidator.onInstall, (data)));
            } else if (action == 4) {
                _same(from, 0, abi.encodeCall(ILeanSphincsValidator.onUninstall, (hex"00")));
            }
            _same(from, 0, abi.encodeCall(ILeanSphincsValidator.keyOf, (address(0xa11ce))));
            _same(from, 0, abi.encodeCall(ILeanSphincsValidator.isInitialized, (address(0xb0b))));
        }
    }

    /// Any envelope, nonce, sender and hash, with the key installed or not. The seed is hashed
    /// so that every choice below is independent, and most cases reach the verifier or the
    /// aggregator: the two builds must agree there, not only on malformed input.
    function testFuzz_ValidationAgrees(
        uint256 seed,
        bytes3 profile,
        uint8 mode,
        uint256 nonce,
        bytes32 hash,
        bytes calldata junk
    ) public {
        seed = uint256(keccak256(abi.encode(seed)));
        address account = address(0xa11ce);
        bytes32 installedKey = bytes32(uint256(1));
        if (_roll(seed, 0) % 8 != 0) {
            _same(account, 0, abi.encodeCall(ILeanSphincsValidator.onInstall, (abi.encodePacked(installedKey))));
        }
        bytes32 key = _roll(seed, 1) % 4 == 0 ? bytes32(uint256(_roll(seed, 13) % 2 * 2)) : installedKey;
        if (_roll(seed, 2) % 8 != 0) profile = PROFILE;
        if (_roll(seed, 3) % 8 != 0) mode = _roll(seed, 4) % 3;
        if (_roll(seed, 5) % 8 != 0) nonce = uint256(_roll(seed, 6) % 3 * 8) << 248 | (nonce >> 8);

        bytes memory signature;
        uint256 shape = _roll(seed, 7) % 8;
        if (shape < 3) signature = abi.encodePacked(profile, mode, key);
        else if (shape < 6) signature = abi.encodePacked(profile, mode, key, _witness(hash));
        else if (shape == 6) signature = abi.encodePacked(profile, mode, key, junk);
        else signature = junk;

        PackedUserOperation memory op = _op(nonce, signature);
        op.sender = _roll(seed, 8) % 8 == 0 ? address(0xb0b) : account;
        op.initCode = junk;
        op.paymasterAndData = junk;
        _same(account, _roll(seed, 9) % 2, abi.encodeCall(ILeanSphincsValidator.validateUserOp, (op, hash)));
        _same(account, 0, abi.encodeCall(ILeanSphincsValidator.isValidSignatureWithSender, (address(7), hash, signature)));
    }

    function _calls(uint256 seed, bytes32 hash, bytes calldata junk) private view returns (bytes memory) {
        uint256 pick = _roll(seed, 15) % 9;
        bytes memory envelope = _roll(seed, 16) % 2 == 0
            ? abi.encodePacked(PROFILE, uint8(_roll(seed, 17) % 3), bytes32(uint256(1)))
            : abi.encodePacked(PROFILE, uint8(_roll(seed, 17) % 3), bytes32(uint256(1)), _witness(hash));
        if (pick == 0) return abi.encodeCall(ILeanSphincsValidator.onInstall, (abi.encodePacked(bytes32(uint256(1)))));
        if (pick == 1) return abi.encodeCall(ILeanSphincsValidator.onUninstall, (""));
        if (pick == 2) return abi.encodeCall(ILeanSphincsValidator.replaceKey, (bytes32(uint256(1)), hash));
        if (pick == 3) return abi.encodeCall(ILeanSphincsValidator.keyOf, (address(0xa11ce)));
        if (pick == 4) return abi.encodeCall(ILeanSphincsValidator.isInitialized, (address(0xa11ce)));
        if (pick == 5) return abi.encodeCall(ILeanSphincsValidator.isModuleType, (uint256(_roll(seed, 18) % 8)));
        if (pick == 6) {
            PackedUserOperation memory op = _op(uint256(_roll(seed, 18) % 3 * 8) << 248, envelope);
            op.sender = address(0xa11ce);
            op.initCode = junk;
            return abi.encodeCall(ILeanSphincsValidator.validateUserOp, (op, hash));
        }
        if (pick == 7) {
            return abi.encodeCall(ILeanSphincsValidator.isValidSignatureWithSender, (address(7), hash, envelope));
        }
        return _roll(seed, 18) % 2 == 0
            ? abi.encodeCall(ILeanSphincsValidator.VERIFIER, ())
            : abi.encodeCall(ILeanSphincsValidator.AGGREGATOR, ());
    }

    /// Valid calls, truncated, extended or with a byte replaced, with and without a key
    /// installed and with and without value. The builds agree, except that one may revert
    /// where the other answers that validation failed (see `_sameOrRejected`).
    function testFuzz_MangledCalldataAgrees(uint256 seed, bytes32 hash, bytes calldata junk) public {
        seed = uint256(keccak256(abi.encode(seed)));
        address account = address(0xa11ce);
        if (_roll(seed, 0) % 4 != 0) {
            _same(account, 0, abi.encodeCall(ILeanSphincsValidator.onInstall, (abi.encodePacked(bytes32(uint256(1))))));
        }
        bytes memory data = _calls(seed, hash, junk);
        data = _roll(seed, 19) % 2 == 0 ? _mangle(data, seed) : _mangleHead(data, seed);
        bytes memory rejection;
        if (bytes4(data) == ILeanSphincsValidator.validateUserOp.selector) rejection = abi.encode(uint256(1));
        if (bytes4(data) == ILeanSphincsValidator.isValidSignatureWithSender.selector) {
            rejection = abi.encode(bytes4(0xffffffff));
        }
        _sameOrRejected(account, _roll(seed, 23) % 4 == 0 ? 1 : 0, data, rejection);
    }

    /// Arbitrary bytes as calldata, including unknown selectors and no calldata at all.
    function testFuzz_ArbitraryCalldataAgrees(bytes calldata data, bool withValue) public {
        _same(address(0xa11ce), withValue ? 1 : 0, data);
    }
}
