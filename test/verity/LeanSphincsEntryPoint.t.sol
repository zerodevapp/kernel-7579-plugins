// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {EntryPointLib} from "test/utils/EntryPointLib.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {ILeanSphincsAggregateVerifier} from "src/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsAggregator} from "src/aggregators/LeanSphincsAggregator.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {LeanSphincsEnvelopes, ExpectingVerifier, ILeanSphincsValidator} from "./LeanSphincsValidatorSuite.sol";
import {VerityArtifacts} from "./VerityArtifacts.sol";

/// @dev A minimal ERC-4337 account that asks a validator module, as Kernel does: the module
/// sees the account as `msg.sender` and must find it as `op.sender`.
contract ModuleAccount {
    IEntryPoint public immutable ENTRY_POINT;
    ILeanSphincsValidator public immutable VALIDATOR;
    uint256 public counter;

    constructor(IEntryPoint entryPoint, ILeanSphincsValidator validator, bytes32 key) {
        ENTRY_POINT = entryPoint;
        VALIDATOR = validator;
        validator.onInstall(abi.encodePacked(key));
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingFunds)
        external
        returns (uint256 validationData)
    {
        require(msg.sender == address(ENTRY_POINT), "not the entry point");
        validationData = VALIDATOR.validateUserOp(op, userOpHash);
        if (missingFunds != 0) {
            (bool ok,) = msg.sender.call{value: missingFunds}("");
            ok;
        }
    }

    function bump(uint256 by) external {
        require(msg.sender == address(ENTRY_POINT), "not the entry point");
        counter += by;
    }

    receive() external payable {}
}

/// @dev Accepts exactly one claims statement.
contract ExpectingAggregateVerifier is ILeanSphincsAggregateVerifier {
    bytes32 public expected;

    function expect(bytes calldata claims) external {
        expected = keccak256(claims);
    }

    function verifyAggregate(bytes calldata claims, bytes calldata) external view returns (bool) {
        return keccak256(claims) == expected;
    }
}

/// @dev The validator inside the real ERC-4337 flow: the EntryPoint computes the hash, the
/// account asks the module, and for aggregated envelopes the EntryPoint asks the aggregator.
abstract contract LeanSphincsEntryPointSuite is LeanSphincsEnvelopes {
    IEntryPoint internal entryPoint;
    ExpectingVerifier internal verifier;
    ExpectingAggregateVerifier internal aggregateVerifier;
    LeanSphincsAggregator internal aggregator;
    ILeanSphincsValidator internal validator;
    ModuleAccount internal account;
    address payable internal constant BENEFICIARY = payable(address(0xbe9e));
    /// The EntryPoint only takes operations from an externally owned account.
    address internal constant BUNDLER = address(0xb07d1e5);

    function _creationCode() internal view virtual returns (bytes memory);

    function setUp() public {
        entryPoint = EntryPointLib.deploy();
        verifier = new ExpectingVerifier();
        aggregateVerifier = new ExpectingAggregateVerifier();
        aggregator = new LeanSphincsAggregator(entryPoint, verifier, aggregateVerifier);
        bytes memory code = bytes.concat(_creationCode(), abi.encode(address(verifier), address(aggregator)));
        address deployed;
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        require(deployed != address(0), "deployment failed");
        validator = ILeanSphincsValidator(deployed);
        account = new ModuleAccount(entryPoint, validator, KEY);
        entryPoint.depositTo{value: 10 ether}(address(account));
    }

    function _userOp(bytes memory signature, uint256 by) internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.nonce = entryPoint.getNonce(address(account), 0);
        op.callData = abi.encodeCall(ModuleAccount.bump, (by));
        op.accountGasLimits = bytes32(uint256(2_000_000) << 128 | 200_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(uint256(1 gwei) << 128 | 1 gwei);
        op.signature = signature;
    }

    function _digest(PackedUserOperation memory op) internal view returns (bytes32) {
        return keccak256(abi.encode(USER_OP_TYPEHASH, entryPoint.getUserOpHash(op)));
    }

    function test_DirectSignatureExecutesTheOperation() public {
        bytes memory witness = _witness("w");
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _userOp(_envelope(0, KEY, witness), 3);
        verifier.expect(KEY, _digest(ops[0]), witness);
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
        assertEq(account.counter(), 3);
        assertGt(BENEFICIARY.balance, 0);
    }

    function test_DirectSignatureTheVerifierRejectsFailsTheOperation() public {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _userOp(_envelope(0, KEY, _witness("w")), 3);
        // the verifier expects another witness
        verifier.expect(KEY, _digest(ops[0]), _witness("x"));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
        assertEq(account.counter(), 0);
    }

    function test_SignatureForAnotherOperationFails() public {
        bytes memory witness = _witness("w");
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _userOp(_envelope(0, KEY, witness), 3);
        verifier.expect(KEY, _digest(ops[0]), witness);
        // the same signature on a different call
        ops[0].callData = abi.encodeCall(ModuleAccount.bump, (1000));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
    }

    function _aggregated(PackedUserOperation memory op)
        private
        view
        returns (IEntryPoint.UserOpsPerAggregator[] memory groups)
    {
        groups = new IEntryPoint.UserOpsPerAggregator[](1);
        groups[0].userOps = new PackedUserOperation[](1);
        groups[0].userOps[0] = op;
        groups[0].aggregator = IAggregator(address(aggregator));
        groups[0].signature = hex"01";
    }

    function test_CompactEnvelopeExecutesThroughTheAggregator() public {
        PackedUserOperation memory op = _userOp(_envelope(2, KEY, ""), 5);
        aggregateVerifier.expect(abi.encodePacked(KEY, _digest(op)));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleAggregatedOps(_aggregated(op), BENEFICIARY);
        assertEq(account.counter(), 5);
    }

    function test_CompactEnvelopeNeedsTheAggregatorsProof() public {
        PackedUserOperation memory op = _userOp(_envelope(2, KEY, ""), 5);
        // the claims the aggregate verifier expects are for another key
        aggregateVerifier.expect(abi.encodePacked(OTHER_KEY, _digest(op)));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(aggregator)));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleAggregatedOps(_aggregated(op), BENEFICIARY);
        assertEq(account.counter(), 0);
    }

    function test_CompactEnvelopeCannotSkipTheAggregator() public {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _userOp(_envelope(2, KEY, ""), 5);
        aggregateVerifier.expect(abi.encodePacked(KEY, _digest(ops[0])));
        // submitted without its aggregator, the operation's signature is not accepted
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
        assertEq(account.counter(), 0);
    }

    function test_DirectEnvelopeCannotRideAnAggregatedBatch() public {
        bytes memory witness = _witness("w");
        PackedUserOperation memory op = _userOp(_envelope(0, KEY, witness), 5);
        verifier.expect(KEY, _digest(op), witness);
        aggregateVerifier.expect(abi.encodePacked(KEY, _digest(op)));
        // the aggregator only takes compact envelopes, so the group is refused before any account runs
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(aggregator)));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleAggregatedOps(_aggregated(op), BENEFICIARY);
    }
}

contract SolcLeanSphincsEntryPointTest is LeanSphincsEntryPointSuite {
    function _creationCode() internal pure override returns (bytes memory) {
        return type(LeanSphincsValidator).creationCode;
    }
}

contract VerityLeanSphincsEntryPointTest is LeanSphincsEntryPointSuite {
    function _creationCode() internal view override returns (bytes memory) {
        return VerityArtifacts.creationCode(vm, "LeanSphincsValidator");
    }
}
