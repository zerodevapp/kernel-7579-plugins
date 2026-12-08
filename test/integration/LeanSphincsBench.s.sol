// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {EntryPointLib, ENTRYPOINT_0_9} from "test/utils/EntryPointLib.sol";
import {Install, IKernel, IKernelFactory, KernelLib} from "test/utils/KernelLib.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {ILeanSphincsAggregateVerifier} from "src/interfaces/ILeanSphincsAggregateVerifier.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";
import {LeanSphincsVerifierEVM} from "src/utils/LeanSphincsVerifierEVM.sol";
import {LeanSphincsVerifierUnrolled} from "src/utils/LeanSphincsVerifierUnrolled.sol";
import {LeanSphincsAggregator} from "src/aggregators/LeanSphincsAggregator.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {ECDSAValidator} from "src/validators/ECDSAValidator.sol";
import {Counter, KernelOps} from "./LeanSphincsKernelAggregate.t.sol";

/// @dev Gas a verifier's `verify` uses when called from a contract: its execution alone,
/// without a transaction's base cost or calldata.
contract GasProbe {
    function verify(ILeanSphincsVerifier verifier, bytes32 publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (uint256 gasUsed, bool valid)
    {
        uint256 before = gasleft();
        valid = verifier.verify(publicKey, digest, signature);
        gasUsed = before - gasleft();
    }

    /// The validation phase of one operation. An account takes `validateUserOp` only from its
    /// EntryPoint, so the benchmark runs this code at the EntryPoint's address, in an
    /// `eth_call` with a state override.
    function validate(IKernel account, PackedUserOperation calldata op, bytes32 userOpHash)
        external
        returns (uint256 gasUsed, uint256 validationData)
    {
        uint256 before = gasleft();
        validationData = account.validateUserOp(op, userOpHash, 0);
        gasUsed = before - gasleft();
    }
}

/// @dev A root validator that accepts every operation without reading its signature. An
/// operation through it costs what its bytes cost, with no verification: the part of a
/// signature profile's cost that is known from the signature's size alone.
contract SizeOnlyValidator {
    function onInstall(bytes calldata) external payable {}

    function onUninstall(bytes calldata) external payable {}

    function isModuleType(uint256 typeID) external pure returns (bool) {
        return typeID == 1;
    }

    function isInitialized(address) external pure returns (bool) {
        return true;
    }

    function validateUserOp(PackedUserOperation calldata, bytes32) external payable returns (uint256) {
        return 0;
    }
}

/// @dev Creates and funds many Kernel accounts in one transaction.
contract Provisioner {
    function provision(
        IKernelFactory factory,
        IEntryPoint entryPoint,
        address validator,
        bytes32[] calldata keys,
        uint256 salt,
        bytes calldata shared
    ) external payable {
        uint256 deposit = msg.value / keys.length;
        Install[] memory packages = new Install[](1);
        for (uint256 i; i < keys.length; ++i) {
            // `shared`, when given, is every account's install data in place of its key.
            packages[0] = Install(1, validator, shared.length == 0 ? bytes(abi.encodePacked(keys[i])) : shared, "");
            entryPoint.depositTo{value: deposit}(address(factory.deploy(packages, salt + i)));
        }
    }
}

/// @dev Contracts and calldata for `test/formal/bench_lean_sphincs.py`. Forge cannot run a
/// Stylus program, so this only creates contracts and prints calldata for the driver to send.
///
/// Every account is a real Kernel account with a root validator, of one of six kinds. Four
/// are leanSPHINCS: 0 verifies with `LeanSphincsVerifierEVM`, 1 with the Stylus direct
/// verifier, 2 with the Stylus direct verifier and an aggregator, 3 with
/// `LeanSphincsVerifierUnrolled`. Kind 4 is `ECDSAValidator` with one owner, for comparison.
/// Kind 5 is `SizeOnlyValidator`, whose operations carry the bytes given as their signature.
/// Account `i` of a group is
/// `factory.getAddress` of key `i` and salt `salt + i`.
contract LeanSphincsBench is Script {
    address payable internal constant BENEFICIARY = payable(address(0xFEE));
    uint256 internal constant ECDSA = 4;
    uint256 internal constant ECDSA_OWNER_KEY = 0xEC;
    uint256 internal constant SIZE_ONLY = 5;

    struct Deployment {
        IEntryPoint entryPoint;
        IKernelFactory factory;
        Counter counter;
        Provisioner provisioner;
        GasProbe probe;
        address evmVerifier;
        LeanSphincsAggregator aggregator;
        address[6] validators;
        address unrolledVerifier;
    }

    /// `stylusDirect` and `aggregateVerifier` are zero on a chain without Stylus.
    function deploy(address stylusDirect, address aggregateVerifier) external {
        Deployment memory d;
        d.entryPoint = IEntryPoint(ENTRYPOINT_0_9);
        vm.startBroadcast();
        if (ENTRYPOINT_0_9.code.length == 0) EntryPointLib.deploy();
        d.factory = KernelLib.deployFactory(vm, d.entryPoint);
        d.counter = new Counter();
        d.provisioner = new Provisioner();
        d.probe = new GasProbe();
        d.evmVerifier = address(new LeanSphincsVerifierEVM());
        d.validators[0] = address(new LeanSphincsValidator(ILeanSphincsVerifier(d.evmVerifier), address(0)));
        d.unrolledVerifier = address(new LeanSphincsVerifierUnrolled());
        d.validators[3] = address(new LeanSphincsValidator(ILeanSphincsVerifier(d.unrolledVerifier), address(0)));
        d.validators[ECDSA] = address(new ECDSAValidator());
        d.validators[SIZE_ONLY] = address(new SizeOnlyValidator());
        if (stylusDirect != address(0)) {
            d.validators[1] = address(new LeanSphincsValidator(ILeanSphincsVerifier(stylusDirect), address(0)));
            d.aggregator = new LeanSphincsAggregator(
                d.entryPoint, ILeanSphincsVerifier(stylusDirect), ILeanSphincsAggregateVerifier(aggregateVerifier)
            );
            d.validators[2] =
                address(new LeanSphincsValidator(ILeanSphincsVerifier(stylusDirect), address(d.aggregator)));
        }
        vm.stopBroadcast();
        console.log("deployment", vm.toString(abi.encode(d)));
        console.log("entryPoint", vm.toString(address(d.entryPoint)));
        console.log("probe", vm.toString(address(d.probe)));
        console.log("evmVerifier", vm.toString(d.evmVerifier));
        console.log("unrolledVerifier", vm.toString(d.unrolledVerifier));
        console.log("aggregator", vm.toString(address(d.aggregator)));
        console.log("counter", vm.toString(address(d.counter)));
    }

    function provision(bytes calldata deployment, uint256 kind, bytes32[] calldata keys, uint256 salt) external {
        Deployment memory d = abi.decode(deployment, (Deployment));
        vm.broadcast();
        d.provisioner.provision{value: 0.05 ether * keys.length}(
            d.factory, d.entryPoint, d.validators[kind], keys, salt, kind == ECDSA ? _install(kind, 0) : bytes("")
        );
    }

    function _install(uint256 kind, bytes32 key) private pure returns (bytes memory) {
        return kind == ECDSA ? abi.encodePacked(vm.addr(ECDSA_OWNER_KEY)) : abi.encodePacked(key);
    }

    function _account(Deployment memory d, uint256 kind, bytes32 key, uint256 salt) private view returns (IKernel) {
        Install[] memory packages = new Install[](1);
        packages[0] = Install(1, d.validators[kind], _install(kind, key), "");
        return IKernel(d.factory.getAddress(packages, salt));
    }

    /// Limits a wallet would sign. A direct operation needs about 350,000 gas of verification
    /// and pays for 8.5 KiB of calldata; a compact one needs neither.
    function _limits(bool direct, uint256 calls) private pure returns (KernelOps.Limits memory) {
        return KernelOps.Limits({
            verification: direct ? 450_000 : 150_000,
            call: 60_000 + 30_000 * calls,
            preVerification: direct ? 180_000 : 60_000
        });
    }

    function _operations(
        Deployment memory d,
        uint256 kind,
        bytes32[] calldata keys,
        uint256 salt,
        uint256 calls,
        bool direct
    ) private view returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](keys.length);
        for (uint256 i; i < keys.length; ++i) {
            ops[i] = KernelOps.operation(
                d.entryPoint,
                _account(d, kind, keys[i], salt + i),
                0,
                KernelOps.adds(d.counter, calls),
                _limits(direct, calls),
                Encoding.compact(keys[i])
            );
        }
    }

    function _digests(Deployment memory d, PackedUserOperation[] memory ops) private view returns (bytes memory out) {
        for (uint256 i; i < ops.length; ++i) {
            out = bytes.concat(out, Encoding.userOpDigest(d.entryPoint.getUserOpHash(ops[i])));
        }
    }

    /// The digests a direct signature of each account's next operation is over, in order.
    function directDigests(
        bytes calldata deployment,
        uint256 kind,
        bytes32[] calldata keys,
        uint256 salt,
        uint256 calls
    ) external view {
        Deployment memory d = abi.decode(deployment, (Deployment));
        console.log("digests", vm.toString(_digests(d, _operations(d, kind, keys, salt, calls, true))));
    }

    /// `handleOps` for those operations, each carrying its signature.
    function direct(
        bytes calldata deployment,
        uint256 kind,
        bytes32[] calldata keys,
        uint256 salt,
        uint256 calls,
        bytes[] calldata signatures
    ) external view {
        Deployment memory d = abi.decode(deployment, (Deployment));
        PackedUserOperation[] memory ops = _operations(d, kind, keys, salt, calls, true);
        for (uint256 i; i < ops.length; ++i) {
            if (kind == ECDSA) {
                (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_OWNER_KEY, d.entryPoint.getUserOpHash(ops[i]));
                ops[i].signature = abi.encodePacked(r, s, v);
            } else if (kind == SIZE_ONLY) {
                ops[i].signature = signatures[i];
            } else {
                ops[i].signature = KernelOps.direct(keys[i], signatures[i]);
            }
        }
        console.log("handleOps", vm.toString(abi.encodeCall(IEntryPoint.handleOps, (ops, BENEFICIARY))));
        console.log("packedBytes", vm.toString(abi.encodePacked(uint32(abi.encode(ops[0]).length - 32))));
        console.log(
            "validation",
            vm.toString(
                abi.encodeCall(GasProbe.validate, (IKernel(ops[0].sender), ops[0], d.entryPoint.getUserOpHash(ops[0])))
            )
        );
    }

    /// The claims of the accounts' next compact operations, their digests in account order, and
    /// `handleAggregatedOps` with `proof`.
    function aggregated(bytes calldata deployment, bytes32[] calldata keys, uint256 salt, bytes calldata proof)
        external
        view
    {
        Deployment memory d = abi.decode(deployment, (Deployment));
        PackedUserOperation[] memory ops = _operations(d, 2, keys, salt, 1, false);
        IEntryPoint.UserOpsPerAggregator[] memory groups = new IEntryPoint.UserOpsPerAggregator[](1);
        groups[0] = IEntryPoint.UserOpsPerAggregator(ops, d.aggregator, proof);
        console.log("claims", vm.toString(d.aggregator.claimsFor(ops)));
        console.log("digests", vm.toString(_digests(d, ops)));
        console.log("aggregated", vm.toString(abi.encodeCall(IEntryPoint.handleAggregatedOps, (groups, BENEFICIARY))));
        console.log(
            "validateSignatures", vm.toString(abi.encodeCall(LeanSphincsAggregator.validateSignatures, (ops, proof)))
        );
    }
}
