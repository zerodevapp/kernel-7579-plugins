// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, console} from "forge-std/Test.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {EntryPointLib} from "test/utils/EntryPointLib.sol";
import {Install, IKernel, IKernelFactory, KernelLib} from "test/utils/KernelLib.sol";
import {VerityArtifacts} from "test/verity/VerityArtifacts.sol";
import {IPolicy} from "src/interfaces/IERC7579Modules.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {ILeanSphincsAggregateVerifier} from "src/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";
import {LeanSphincsVerifierEVM} from "src/utils/LeanSphincsVerifierEVM.sol";
import {LeanSphincsAggregator} from "src/aggregators/LeanSphincsAggregator.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";

/// @dev ASSUMPTION OF THIS SUITE. Stands in for the Stylus aggregate verifier, which the EVM
/// cannot run. It accepts exactly one `(claims, proof)`: the pair that the pinned backend's Rust
/// core accepted off chain when the fixture was generated. Nothing on chain checks the proof.
contract HostVerifiedAggregate is ILeanSphincsAggregateVerifier {
    bytes32 private immutable CLAIMS;
    bytes32 private immutable PROOF;

    constructor(bytes memory claims, bytes memory proof) {
        CLAIMS = keccak256(claims);
        PROOF = keccak256(proof);
    }

    function verifyAggregate(bytes calldata claims, bytes calldata proof) external view returns (bool) {
        return keccak256(claims) == CLAIMS && keccak256(proof) == PROOF;
    }
}

contract Counter {
    mapping(address => uint256) public total;

    function add(uint256 amount) external {
        total[msg.sender] += amount;
    }
}

/// @dev Allows an operation when its own element of the permission wrapper is the marker.
contract MarkerPolicy is IPolicy {
    bytes1 internal constant MARKER = 0xa1;

    function onInstall(bytes calldata) external payable {}
    function onUninstall(bytes calldata) external payable {}

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 5;
    }

    function isInitialized(address) external pure returns (bool) {
        return true;
    }

    function checkUserOpPolicy(bytes32, PackedUserOperation calldata op) external payable returns (uint256) {
        return op.sender == msg.sender && op.signature.length == 1 && op.signature[0] == MARKER ? 0 : 1;
    }

    function checkSignaturePolicy(bytes32, address, bytes32, bytes calldata) external pure returns (uint256) {
        return 1;
    }
}

/// @dev One call of an ERC-7579 batch execution.
struct Call {
    address to;
    uint256 value;
    bytes data;
}

/// @dev The operations of the suite, shared with the run on Nitro (`LeanSphincsNitro.s.sol`).
library KernelOps {
    /// `account` adds `amount` to its total on `counter`.
    function operation(IEntryPoint entryPoint, Counter counter, IKernel account, uint256 amount, bytes memory signature)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return PackedUserOperation({
            sender: address(account),
            // key 0: Kernel's root lane, in standard mode
            nonce: entryPoint.getNonce(address(account), 0),
            initCode: "",
            callData: abi.encodeCall(
                IKernel.execute,
                (bytes32(0), abi.encodePacked(address(counter), uint256(0), abi.encodeCall(Counter.add, (amount))))
            ),
            accountGasLimits: bytes32(uint256(1_000_000) << 128 | 1_000_000),
            preVerificationGas: 100_000,
            gasFees: bytes32(uint256(1 gwei) << 128 | 1 gwei),
            paymasterAndData: "",
            signature: signature
        });
    }

    /// Gas a user operation asks for. ERC-7562 wants `verification` below 500,000.
    struct Limits {
        uint256 verification;
        uint256 call;
        uint256 preVerification;
    }

    /// An operation of `account` on Kernel's root lane, under nonce key `key`.
    function operation(
        IEntryPoint entryPoint,
        IKernel account,
        uint192 key,
        bytes memory callData,
        Limits memory limits,
        bytes memory signature
    ) internal view returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: address(account),
            nonce: entryPoint.getNonce(address(account), key),
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32(limits.verification << 128 | limits.call),
            preVerificationGas: limits.preVerification,
            gasFees: bytes32(uint256(1 gwei) << 128 | 1 gwei),
            paymasterAndData: "",
            signature: signature
        });
    }

    /// Kernel calldata for `calls` calls of `counter.add(1)`: one call, or one batch.
    function adds(Counter counter, uint256 calls) internal pure returns (bytes memory) {
        bytes memory add = abi.encodeCall(Counter.add, (1));
        if (calls == 1) {
            return abi.encodeCall(IKernel.execute, (bytes32(0), abi.encodePacked(address(counter), uint256(0), add)));
        }
        Call[] memory batch = new Call[](calls);
        for (uint256 i; i < calls; ++i) {
            batch[i] = Call(address(counter), 0, add);
        }
        return abi.encodeCall(IKernel.execute, (bytes32(bytes1(0x01)), abi.encode(batch)));
    }

    /// A direct envelope: the operation carries its own signature.
    function direct(bytes32 publicKey, bytes memory signature) internal pure returns (bytes memory) {
        return abi.encodePacked(Encoding.PROFILE, Encoding.DIRECT, publicKey, signature);
    }

    /// The permission wrapper: one element for the policy, then the signer's.
    function wrapped(bytes memory policyPart, bytes memory signerPart) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](2);
        parts[0] = policyPart;
        parts[1] = signerPart;
        return abi.encode(parts);
    }
}

/// @dev leanSPHINCS aggregate authorization through the real Kernel and the real EntryPoint.
///
/// Two Kernel accounts: `rootAccount` has the leanSPHINCS validator as its root, and
/// `permissionAccount` has a root permission made of a policy and the leanSPHINCS signer. Each
/// sends one compact operation. The aggregate proof in the fixture is a real leanVM proof of
/// leanSPHINCS signatures over exactly the two claims these operations make, generated and
/// checked by `test/formal/generate_lean_sphincs_kernel_fixture.py proof`.
///
/// What is real: Kernel, EntryPoint, the modules, the aggregator, the signatures and the proof.
/// What is assumed: `HostVerifiedAggregate`.
abstract contract LeanSphincsKernelAggregateSuite is Test {
    bytes4 internal constant PERMISSION = 0x5eed0001;
    address internal constant BUNDLER = address(0xB0B);
    address payable internal constant BENEFICIARY = payable(address(0xFEE));

    IEntryPoint internal entryPoint;
    LeanSphincsAggregator internal aggregator;
    LeanSphincsAggregator internal otherAggregator;
    LeanSphincsValidator internal validator;
    LeanSphincsSigner internal signer;
    Counter internal counter;
    IKernel internal rootAccount;
    IKernel internal permissionAccount;

    bytes32 internal rootKey;
    bytes32 internal permissionKey;
    /// The statement the backend accepted, and the proof it accepted it with.
    bytes internal provenClaims;
    bytes internal proof;

    function _moduleCode(string memory name) internal view virtual returns (bytes memory);

    function setUp() public {
        bytes memory fixture = vm.readFileBinary("test/fixtures/lean_sphincs_kernel_aggregate.bin");
        provenClaims = _slice(fixture, 0, 128);
        proof = _slice(fixture, 128, fixture.length);
        rootKey = bytes32(_slice(fixture, 0, 32));
        permissionKey = bytes32(_slice(fixture, 64, 96));

        // Every address below follows from this order of deployments, and the claims follow
        // from the addresses. Changing the order means regenerating the proof.
        entryPoint = EntryPointLib.deploy();
        IKernelFactory factory = KernelLib.deployFactory(vm, entryPoint);
        ILeanSphincsVerifier direct = new LeanSphincsVerifierEVM();
        ILeanSphincsAggregateVerifier host = new HostVerifiedAggregate(provenClaims, proof);
        aggregator = new LeanSphincsAggregator(entryPoint, direct, host);
        validator = LeanSphincsValidator(_module("LeanSphincsValidator", direct));
        signer = LeanSphincsSigner(_module("LeanSphincsSigner", direct));
        counter = new Counter();
        MarkerPolicy policy = new MarkerPolicy();
        otherAggregator = new LeanSphincsAggregator(entryPoint, direct, host);

        Install[] memory packages = new Install[](1);
        packages[0] = Install(1, address(validator), abi.encodePacked(rootKey), "");
        rootAccount = factory.deploy(packages, 0);

        packages = new Install[](2);
        packages[0] = Install(5, address(policy), "", abi.encodePacked(PERMISSION));
        packages[1] =
            Install(6, address(signer), abi.encodePacked(PERMISSION, permissionKey), abi.encodePacked(PERMISSION));
        permissionAccount = factory.deploy(packages, 0);

        entryPoint.depositTo{value: 1 ether}(address(rootAccount));
        entryPoint.depositTo{value: 1 ether}(address(permissionAccount));
    }

    function _module(string memory name, ILeanSphincsVerifier direct) private returns (address deployed) {
        bytes memory code = bytes.concat(_moduleCode(name), abi.encode(direct, aggregator));
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        require(deployed != address(0), "module deployment failed");
    }

    function _slice(bytes memory data, uint256 from, uint256 to) private pure returns (bytes memory part) {
        part = new bytes(to - from);
        for (uint256 i; i < part.length; ++i) {
            part[i] = data[from + i];
        }
    }

    // ---- the two operations ----

    function _operation(IKernel account, uint256 amount, bytes memory signature)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return KernelOps.operation(entryPoint, counter, account, amount, signature);
    }

    function _wrapped(bytes memory policyPart, bytes memory signerPart) internal pure returns (bytes memory) {
        return KernelOps.wrapped(policyPart, signerPart);
    }

    function _operations() internal view returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](2);
        ops[0] = _operation(rootAccount, 1, Encoding.compact(rootKey));
        ops[1] = _operation(permissionAccount, 2, _wrapped(hex"a1", Encoding.compact(permissionKey)));
    }

    function _bundle(PackedUserOperation[] memory ops, IAggregator with, bytes memory proof_)
        internal
        pure
        returns (IEntryPoint.UserOpsPerAggregator[] memory groups)
    {
        groups = new IEntryPoint.UserOpsPerAggregator[](1);
        groups[0] = IEntryPoint.UserOpsPerAggregator(ops, with, proof_);
    }

    function _handle(PackedUserOperation[] memory ops) internal {
        IEntryPoint.UserOpsPerAggregator[] memory groups = _bundle(ops, aggregator, proof);
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleAggregatedOps(groups, BENEFICIARY);
    }

    function _rejected(PackedUserOperation[] memory ops, IAggregator with, bytes memory proof_, bytes memory reason)
        internal
    {
        IEntryPoint.UserOpsPerAggregator[] memory groups = _bundle(ops, with, proof_);
        vm.expectRevert(reason);
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleAggregatedOps(groups, BENEFICIARY);
        _nothingHappened();
    }

    function _failedOp(uint256 index, string memory reason) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IEntryPoint.FailedOp.selector, index, reason);
    }

    function _badProof() internal view returns (bytes memory) {
        return abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(aggregator));
    }

    function _nothingHappened() internal view {
        assertEq(counter.total(address(rootAccount)), 0);
        assertEq(counter.total(address(permissionAccount)), 0);
        assertEq(entryPoint.getNonce(address(rootAccount), 0), 0);
        assertEq(entryPoint.getNonce(address(permissionAccount), 0), 0);
        assertEq(BENEFICIARY.balance, 0);
    }

    function _executed() internal view {
        assertEq(counter.total(address(rootAccount)), 1);
        assertEq(counter.total(address(permissionAccount)), 2);
        assertEq(entryPoint.getNonce(address(rootAccount), 0), 1);
        assertEq(entryPoint.getNonce(address(permissionAccount), 0), 1);
        assertGt(BENEFICIARY.balance, 0);
        // the keys are where they were
        (bytes32 key, bool installed) = validator.keyOf(address(rootAccount));
        assertTrue(installed && key == rootKey);
        (key, installed) = signer.keyOf(address(permissionAccount), PERMISSION);
        assertTrue(installed && key == permissionKey);
    }

    // ---- the claims ----

    /// Read by the fixture generator.
    function test_LogClaims() public view {
        console.log("claims", vm.toString(aggregator.claimsFor(_operations())));
    }

    /// The claims are derived here from the keys the modules hold and from the EntryPoint's
    /// hash alone, and are the statement the backend accepted.
    function test_AccountsClaimTheProvenStatement() public view {
        PackedUserOperation[] memory ops = _operations();
        (bytes32 keyA,) = validator.keyOf(address(rootAccount));
        (bytes32 keyB,) = signer.keyOf(address(permissionAccount), PERMISSION);
        bytes memory a = abi.encodePacked(keyA, Encoding.userOpDigest(entryPoint.getUserOpHash(ops[0])));
        bytes memory b = abi.encodePacked(keyB, Encoding.userOpDigest(entryPoint.getUserOpHash(ops[1])));
        // the fixture holds the keys in increasing order
        assertLt(uint256(keyA), uint256(keyB));
        assertEq(bytes.concat(a, b), provenClaims, "regenerate the fixture");
        assertEq(aggregator.claimsFor(ops), provenClaims);
        // Kernel has the modules where the suite says
        assertEq(rootAccount.root(), bytes21(abi.encodePacked(bytes1(0x01), address(validator))));
        assertEq(permissionAccount.root(), bytes21(abi.encodePacked(bytes1(0x02), PERMISSION)));
    }

    // ---- execution ----

    function test_AggregatedOperationsExecute() public {
        _handle(_operations());
        _executed();
    }

    function test_OrderOfTheBatchDoesNotMatter() public {
        PackedUserOperation[] memory ops = _operations();
        (ops[0], ops[1]) = (ops[1], ops[0]);
        _handle(ops);
        _executed();
    }

    function test_ConsumedNonceIsRejected() public {
        PackedUserOperation[] memory ops = _operations();
        _handle(ops);
        IEntryPoint.UserOpsPerAggregator[] memory groups = _bundle(ops, aggregator, proof);
        vm.expectRevert(_failedOp(0, "AA25 invalid account nonce"));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleAggregatedOps(groups, BENEFICIARY);
        _executed();
    }

    // ---- rejection ----

    function test_CompactSignaturesAreRejectedByHandleOps() public {
        PackedUserOperation[] memory ops = _operations();
        vm.expectRevert(_failedOp(0, "AA24 signature error"));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
        // and the permission account's alone
        (ops[0], ops[1]) = (ops[1], ops[0]);
        vm.expectRevert(_failedOp(0, "AA24 signature error"));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
        _nothingHappened();
    }

    /// The policy's element is not part of the operation hash: the claims, and so the proof,
    /// still match, and the policy alone stops the operation.
    function test_PolicyDenialIsNotOverriddenByTheProof() public {
        PackedUserOperation[] memory ops = _operations();
        ops[1].signature = _wrapped(hex"a2", Encoding.compact(permissionKey));
        assertEq(aggregator.claimsFor(ops), provenClaims);
        _rejected(ops, aggregator, proof, _failedOp(1, "AA24 signature error"));
    }

    /// The policy is given the first element and the signer the last, not the other way round.
    function test_PolicyAndSignerEachGetTheirOwnElement() public {
        PackedUserOperation[] memory ops = _operations();
        // the marker in the signer's place: no envelope, so no claim
        ops[1].signature = _wrapped(Encoding.compact(permissionKey), hex"a1");
        _rejected(ops, aggregator, proof, _badProof());
        // the envelope in both places: the claims match, and the policy refuses the envelope
        ops[1].signature = _wrapped(Encoding.compact(permissionKey), Encoding.compact(permissionKey));
        assertEq(aggregator.claimsFor(ops), provenClaims);
        _rejected(ops, aggregator, proof, _failedOp(1, "AA24 signature error"));
    }

    function test_ChangedOperationIsRejected() public {
        PackedUserOperation[] memory ops = _operations();
        ops[0] = _operation(rootAccount, 7, Encoding.compact(rootKey));
        _rejected(ops, aggregator, proof, _badProof());

        ops = _operations();
        ops[1].preVerificationGas += 1;
        _rejected(ops, aggregator, proof, _badProof());
    }

    function test_ChangedKeyIsRejected() public {
        // an envelope naming a key the account does not hold
        PackedUserOperation[] memory ops = _operations();
        ops[0].signature = Encoding.compact(permissionKey);
        _rejected(ops, aggregator, proof, _badProof());

        // the account's key replaced: the proof still matches the old envelope, and the account
        // refuses it,
        vm.prank(address(rootAccount));
        validator.replaceKey(rootKey, permissionKey);
        ops = _operations();
        assertEq(aggregator.claimsFor(ops), provenClaims);
        _rejected(ops, aggregator, proof, _failedOp(0, "AA24 signature error"));
        // and the new one, which the account accepts, is not what was proven
        ops[0].signature = Encoding.compact(permissionKey);
        _rejected(ops, aggregator, proof, _badProof());
    }

    function test_ChangedAggregatorIsRejected() public {
        // the same aggregator code and the same verifiers at another address
        _rejected(_operations(), otherAggregator, proof, _failedOp(0, "AA24 signature error"));
    }

    function test_ChangedProofIsRejected() public {
        bytes memory other = proof;
        other[other.length - 1] ^= 0x01;
        _rejected(_operations(), aggregator, other, _badProof());
        other = proof;
        other[0] ^= 0x80;
        _rejected(_operations(), aggregator, other, _badProof());
        _rejected(_operations(), aggregator, "", _badProof());
    }

    function test_PartOfTheBatchIsRejected() public {
        PackedUserOperation[] memory ops = _operations();
        _rejected(_only(ops[0]), aggregator, proof, _badProof());
        _rejected(_only(ops[1]), aggregator, proof, _badProof());
    }

    function _only(PackedUserOperation memory op) private pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = op;
    }
}

contract SolcLeanSphincsKernelAggregateTest is LeanSphincsKernelAggregateSuite {
    function _moduleCode(string memory name) internal pure override returns (bytes memory) {
        return keccak256(bytes(name)) == keccak256("LeanSphincsValidator")
            ? type(LeanSphincsValidator).creationCode
            : type(LeanSphincsSigner).creationCode;
    }
}

/// @dev The same accounts with the modules built from the Verity sources. The deployments are
/// in the same order, so the addresses, the claims and the proof are the same.
contract VerityLeanSphincsKernelAggregateTest is LeanSphincsKernelAggregateSuite {
    function _moduleCode(string memory name) internal view override returns (bytes memory) {
        return VerityArtifacts.creationCode(vm, name);
    }
}
