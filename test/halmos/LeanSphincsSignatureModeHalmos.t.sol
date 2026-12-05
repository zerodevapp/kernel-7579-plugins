// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";

// An always-accepting direct verifier is deliberately stronger than an honest one for
// these dispatch checks. No property here establishes cryptographic verification.
contract AcceptingDirectModel is ILeanSphincsVerifier {
    function verify(bytes32, bytes32, bytes calldata) external pure returns (bool) {
        return true;
    }
}

contract LeanSphincsSignatureModeHalmos is Test {
    bytes32 private constant KEY = keccak256("test-account-key");
    bytes4 private constant PERMISSION = 0x12345678;
    bytes3 private constant PROFILE = 0x4c0101;

    LeanSphincsValidator private validator;
    LeanSphincsValidator private directOnly;
    LeanSphincsSigner private signer;
    address private expectedAggregator;

    function setUp() external {
        AcceptingDirectModel oracle = new AcceptingDirectModel();
        // This code address satisfies the module constructor. It is never called as an aggregator.
        expectedAggregator = address(oracle);
        validator = new LeanSphincsValidator(oracle, expectedAggregator);
        directOnly = new LeanSphincsValidator(oracle, address(0));
        signer = new LeanSphincsSigner(oracle, expectedAggregator);
        validator.onInstall(abi.encodePacked(KEY));
        directOnly.onInstall(abi.encodePacked(KEY));
        signer.onInstall(abi.encodePacked(PERMISSION, KEY));
    }

    function check_CompactLengthDispatch(bytes3 profile, uint8 mode, bytes32 key, uint256 nonce, address sender)
        external
    {
        PackedUserOperation memory op;
        op.sender = sender;
        op.nonce = nonce;
        op.signature = abi.encodePacked(profile, mode, key);

        uint256 expected = 1;
        if (profile == PROFILE && mode == 2 && key == KEY && nonce >> 248 == 0 && sender == address(this)) {
            expected = uint256(uint160(expectedAggregator));
        }

        assertEq(validator.validateUserOp(op, 0), expected);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, 0), expected);
        assertEq(directOnly.validateUserOp(op, 0), 1);
    }

    function check_CompactLengthNeverSucceedsAsERC1271(bytes3 profile, uint8 mode, bytes32 key, bytes32 hash)
        external
        view
    {
        bytes memory payload = abi.encodePacked(profile, mode, key);
        assertEq(validator.isValidSignatureWithSender(address(this), hash, payload), bytes4(0xffffffff));
        assertEq(signer.checkSignature(bytes32(PERMISSION), address(this), hash, payload), bytes4(0xffffffff));
    }
}
