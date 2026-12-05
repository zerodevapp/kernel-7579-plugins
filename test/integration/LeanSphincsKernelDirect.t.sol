// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, console} from "forge-std/Test.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {EntryPointLib} from "test/utils/EntryPointLib.sol";
import {Install, IKernel, IKernelFactory, KernelLib} from "test/utils/KernelLib.sol";
import {VerityArtifacts} from "test/verity/VerityArtifacts.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";
import {LeanSphincsVerifierEVM} from "src/utils/LeanSphincsVerifierEVM.sol";
import {LeanSphincsVerifierUnrolled} from "src/utils/LeanSphincsVerifierUnrolled.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";
import {Counter, MarkerPolicy, KernelOps} from "./LeanSphincsKernelAggregate.t.sol";

/// @dev leanSPHINCS direct verification through the real Kernel and the real EntryPoint, with
/// no aggregator: the path that works on any EVM chain today. Everything on chain is real,
/// including `LeanSphincsVerifierEVM` and the signatures, which the pinned native signer made
/// over these operations (`test/formal/generate_lean_sphincs_kernel_fixture.py direct`).
///
/// `rootAccount` has the validator as its root. `permissionAccount` has a root permission of a
/// policy and the signer. A third operation is one batch of eight calls from `rootAccount`.
abstract contract LeanSphincsKernelDirectSuite is Test {
    bytes4 internal constant PERMISSION = 0x5eed0001;
    address internal constant BUNDLER = address(0xB0B);
    address payable internal constant BENEFICIARY = payable(address(0xFEE));

    /// ERC-7562, LIM-010 and LIM-060.
    uint256 internal constant MAX_USEROP_SIZE = 8192;
    uint256 internal constant MAX_VERIFICATION_GAS = 500_000;

    IEntryPoint internal entryPoint;
    LeanSphincsValidator internal validator;
    LeanSphincsSigner internal signer;
    Counter internal counter;
    IKernel internal rootAccount;
    IKernel internal permissionAccount;

    bytes32 internal rootKey;
    bytes32 internal permissionKey;
    /// Signatures over the root account's call, the permission account's call, and the root
    /// account's batch of eight calls.
    bytes[3] internal signatures;

    function _moduleCode(string memory name) internal view virtual returns (bytes memory);

    function _verifier() internal virtual returns (ILeanSphincsVerifier) {
        return new LeanSphincsVerifierEVM();
    }

    function setUp() public {
        bytes memory fixture = vm.readFileBinary("test/fixtures/lean_sphincs_kernel_direct.bin");
        rootKey = bytes32(_slice(fixture, 0, 32));
        permissionKey = bytes32(_slice(fixture, 32, 64));
        for (uint256 i; i < 3; ++i) {
            signatures[i] = _slice(fixture, 64 + 7740 * i, 64 + 7740 * (i + 1));
        }

        // The signatures are over hashes that follow from these addresses: keep the order.
        entryPoint = EntryPointLib.deploy();
        IKernelFactory factory = KernelLib.deployFactory(vm, entryPoint);
        ILeanSphincsVerifier verifier = _verifier();
        validator = LeanSphincsValidator(_module("LeanSphincsValidator", verifier));
        signer = LeanSphincsSigner(_module("LeanSphincsSigner", verifier));
        counter = new Counter();
        MarkerPolicy policy = new MarkerPolicy();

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

    /// No aggregator: the modules answer a direct signature themselves.
    function _module(string memory name, ILeanSphincsVerifier verifier) private returns (address deployed) {
        bytes memory code = bytes.concat(_moduleCode(name), abi.encode(verifier, address(0)));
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

    // ---- the operations ----

    /// Limits a wallet would sign: verification inside ERC-7562's 500,000, and a
    /// pre-verification share that covers 8.5 KiB of calldata.
    function _limits(uint256 calls) internal pure returns (KernelOps.Limits memory) {
        return KernelOps.Limits({verification: 450_000, call: 60_000 + 30_000 * calls, preVerification: 180_000});
    }

    function _rootOp(bytes memory signature) internal view returns (PackedUserOperation memory) {
        return KernelOps.operation(
            entryPoint, rootAccount, 0, KernelOps.adds(counter, 1), _limits(1), KernelOps.direct(rootKey, signature)
        );
    }

    function _permissionOp(bytes memory marker, bytes memory signature)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return KernelOps.operation(
            entryPoint,
            permissionAccount,
            0,
            KernelOps.adds(counter, 1),
            _limits(1),
            KernelOps.wrapped(marker, KernelOps.direct(permissionKey, signature))
        );
    }

    /// Eight calls in one Kernel batch, under nonce key 1 so it does not depend on `_rootOp`.
    function _batchOp(bytes memory signature) internal view returns (PackedUserOperation memory) {
        return KernelOps.operation(
            entryPoint, rootAccount, 1, KernelOps.adds(counter, 8), _limits(8), KernelOps.direct(rootKey, signature)
        );
    }

    function _only(PackedUserOperation memory op) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = op;
    }

    function _handle(PackedUserOperation[] memory ops) internal returns (uint256 gasUsed) {
        vm.prank(BUNDLER, BUNDLER);
        uint256 before = gasleft();
        entryPoint.handleOps(ops, BENEFICIARY);
        gasUsed = before - gasleft();
    }

    function _rejected(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = _only(op);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
        assertEq(counter.total(address(rootAccount)) + counter.total(address(permissionAccount)), 0);
    }

    /// Read by the fixture generator: the digest each signature is over.
    function test_LogDigests() public view {
        bytes memory digests = abi.encodePacked(
            Encoding.userOpDigest(entryPoint.getUserOpHash(_rootOp(""))),
            Encoding.userOpDigest(entryPoint.getUserOpHash(_permissionOp(hex"a1", ""))),
            Encoding.userOpDigest(entryPoint.getUserOpHash(_batchOp("")))
        );
        console.log("digests", vm.toString(digests));
    }

    // ---- execution ----

    function test_RootValidatorOperationExecutes() public {
        _handle(_only(_rootOp(signatures[0])));
        assertEq(counter.total(address(rootAccount)), 1);
        assertEq(entryPoint.getNonce(address(rootAccount), 0), 1);
    }

    function test_PermissionOperationExecutes() public {
        _handle(_only(_permissionOp(hex"a1", signatures[1])));
        assertEq(counter.total(address(permissionAccount)), 1);
        assertEq(entryPoint.getNonce(address(permissionAccount), 0), 1);
    }

    function test_BothInOneBundle() public {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _rootOp(signatures[0]);
        ops[1] = _permissionOp(hex"a1", signatures[1]);
        _handle(ops);
        assertEq(counter.total(address(rootAccount)), 1);
        assertEq(counter.total(address(permissionAccount)), 1);
    }

    /// One signature authorizes eight calls.
    function test_BatchOfEightCallsUnderOneSignature() public {
        _handle(_only(_batchOp(signatures[2])));
        assertEq(counter.total(address(rootAccount)), 8);
    }

    // ---- rejection ----

    function test_ChangedSignatureIsRejected() public {
        bytes memory changed = signatures[0];
        changed[4000] ^= 0x01;
        _rejected(_rootOp(changed));
        changed = signatures[1];
        changed[7739] ^= 0x80;
        _rejected(_permissionOp(hex"a1", changed));
    }

    function test_SignatureOfAnotherOperationIsRejected() public {
        _rejected(_rootOp(signatures[2]));
        _rejected(_batchOp(signatures[0]));
    }

    function test_SignatureUnderAnotherKeyIsRejected() public {
        // the permission account's signature, in an envelope naming the root key
        PackedUserOperation memory op = _rootOp(signatures[1]);
        _rejected(op);
        // and in an envelope naming its own key, which the root account does not hold
        op.signature = KernelOps.direct(permissionKey, signatures[1]);
        _rejected(op);
    }

    /// The signature is valid and the policy still decides.
    function test_PolicyDenialIsNotOverriddenByTheSignature() public {
        _rejected(_permissionOp(hex"a2", signatures[1]));
    }

    function test_ConsumedNonceIsRejected() public {
        PackedUserOperation[] memory ops = _only(_rootOp(signatures[0]));
        _handle(ops);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
    }

    // ---- what a bundler checks ----

    /// ERC-7562 LIM-010: a packed, ABI-encoded operation is at most 8,192 bytes. The fixed
    /// fields and the four length words take 416 bytes and the direct envelope 7,776, so a
    /// direct operation is over the limit whatever it calls. A canonical-mempool bundler must
    /// refuse every one of these.
    function test_DirectOperationsExceedTheCanonicalMempoolSize() public view {
        uint256 root = abi.encode(_rootOp(signatures[0])).length - 32;
        uint256 permission = abi.encode(_permissionOp(hex"a1", signatures[1])).length - 32;
        uint256 batch = abi.encode(_batchOp(signatures[2])).length - 32;
        console.log("packed root operation, bytes", root);
        console.log("packed permission operation, bytes", permission);
        console.log("packed batch operation, bytes", batch);
        assertEq(root, 8416);
        assertEq(permission, 8640);
        assertGt(batch, root);
        assertGt(root, MAX_USEROP_SIZE);

        // with no calldata at all
        PackedUserOperation memory empty = _rootOp(signatures[0]);
        empty.callData = "";
        assertEq(abi.encode(empty).length - 32, MAX_USEROP_SIZE);
    }

    /// ERC-7562 LIM-060: the verification gas limit is below 500,000. These operations ask for
    /// 450,000 and execute, so verification fits. What it actually uses is measured on a chain by
    /// `test/formal/bundler_admission_lean_sphincs.py`, where the bundler estimates the limit.
    function test_VerificationFitsTheCanonicalGasLimit() public {
        assertLt(_limits(1).verification, MAX_VERIFICATION_GAS);
        assertLt(_limits(8).verification, MAX_VERIFICATION_GAS);
        _handle(_only(_permissionOp(hex"a1", signatures[1])));
        _handle(_only(_batchOp(signatures[2])));
        assertEq(counter.total(address(permissionAccount)), 1);
        assertEq(counter.total(address(rootAccount)), 8);
    }
}

contract SolcLeanSphincsKernelDirectTest is LeanSphincsKernelDirectSuite {
    function _moduleCode(string memory name) internal pure override returns (bytes memory) {
        return keccak256(bytes(name)) == keccak256("LeanSphincsValidator")
            ? type(LeanSphincsValidator).creationCode
            : type(LeanSphincsSigner).creationCode;
    }
}

/// @dev The same accounts with the modules built from the Verity sources, at the same
/// addresses, so under the same signatures.
contract VerityLeanSphincsKernelDirectTest is LeanSphincsKernelDirectSuite {
    function _moduleCode(string memory name) internal view override returns (bytes memory) {
        return VerityArtifacts.creationCode(vm, name);
    }
}

/// @dev The same accounts and signatures, verified by `LeanSphincsVerifierUnrolled`.
contract UnrolledLeanSphincsKernelDirectTest is SolcLeanSphincsKernelDirectTest {
    function _verifier() internal override returns (ILeanSphincsVerifier) {
        return new LeanSphincsVerifierUnrolled();
    }
}
