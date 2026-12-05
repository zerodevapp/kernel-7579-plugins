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
import {LeanSphincsAggregator} from "src/aggregators/LeanSphincsAggregator.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";
import {Counter, MarkerPolicy, KernelOps} from "./LeanSphincsKernelAggregate.t.sol";

/// @dev The accounts and operations of `LeanSphincsKernelAggregate.t.sol` on a local Nitro
/// chain, with the Stylus verifiers in place of the EVM adapter. Driven by
/// `test/formal/run_lean_sphincs_nitro.py`.
///
/// Forge cannot execute a Stylus program, so this script never calls one. `deploy` only
/// creates contracts, and `calls` only prints calldata for the driver to send to the chain.
contract LeanSphincsNitro is Script {
    bytes4 internal constant PERMISSION = 0x5eed0001;
    address payable internal constant BENEFICIARY = payable(address(0xFEE));

    struct Deployment {
        IEntryPoint entryPoint;
        LeanSphincsAggregator aggregator;
        LeanSphincsValidator validator;
        LeanSphincsSigner signer;
        Counter counter;
        IKernel rootAccount;
        IKernel permissionAccount;
        bytes32 rootKey;
        bytes32 permissionKey;
    }

    function deploy(bytes32 rootKey, bytes32 permissionKey, address direct, address aggregate) external {
        Deployment memory d;
        d.rootKey = rootKey;
        d.permissionKey = permissionKey;
        d.entryPoint = IEntryPoint(ENTRYPOINT_0_9);

        vm.startBroadcast();
        if (ENTRYPOINT_0_9.code.length == 0) EntryPointLib.deploy();
        IKernelFactory factory = KernelLib.deployFactory(vm, d.entryPoint);
        d.aggregator = new LeanSphincsAggregator(
            d.entryPoint, ILeanSphincsVerifier(direct), ILeanSphincsAggregateVerifier(aggregate)
        );
        d.validator = new LeanSphincsValidator(ILeanSphincsVerifier(direct), address(d.aggregator));
        d.signer = new LeanSphincsSigner(ILeanSphincsVerifier(direct), address(d.aggregator));
        d.counter = new Counter();
        MarkerPolicy policy = new MarkerPolicy();

        Install[] memory packages = new Install[](1);
        packages[0] = Install(1, address(d.validator), abi.encodePacked(rootKey), "");
        d.rootAccount = factory.deploy(packages, 0);

        packages = new Install[](2);
        packages[0] = Install(5, address(policy), "", abi.encodePacked(PERMISSION));
        packages[1] =
            Install(6, address(d.signer), abi.encodePacked(PERMISSION, permissionKey), abi.encodePacked(PERMISSION));
        d.permissionAccount = factory.deploy(packages, 0);

        d.entryPoint.depositTo{value: 1 ether}(address(d.rootAccount));
        d.entryPoint.depositTo{value: 1 ether}(address(d.permissionAccount));
        vm.stopBroadcast();

        console.log("deployment", vm.toString(abi.encode(d)));
    }

    function _operations(Deployment memory d) private view returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](2);
        ops[0] = KernelOps.operation(d.entryPoint, d.counter, d.rootAccount, 1, Encoding.compact(d.rootKey));
        ops[1] = KernelOps.operation(
            d.entryPoint,
            d.counter,
            d.permissionAccount,
            2,
            KernelOps.wrapped(hex"a1", Encoding.compact(d.permissionKey))
        );
    }

    function _aggregated(Deployment memory d, PackedUserOperation[] memory ops, bytes memory proof)
        private
        pure
        returns (bytes memory)
    {
        IEntryPoint.UserOpsPerAggregator[] memory groups = new IEntryPoint.UserOpsPerAggregator[](1);
        groups[0] = IEntryPoint.UserOpsPerAggregator(ops, d.aggregator, proof);
        return abi.encodeCall(IEntryPoint.handleAggregatedOps, (groups, BENEFICIARY));
    }

    function _only(PackedUserOperation memory op) private pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = op;
    }

    /// The claims the accounts make now, and calldata for the EntryPoint: the batch, and
    /// batches that must be rejected.
    function calls(bytes calldata deployment, bytes calldata proof) external view {
        Deployment memory d = abi.decode(deployment, (Deployment));
        PackedUserOperation[] memory ops = _operations(d);
        console.log("claims", vm.toString(d.aggregator.claimsFor(ops)));
        console.log("aggregated", vm.toString(_aggregated(d, ops, proof)));
        console.log("handleOps", vm.toString(abi.encodeCall(IEntryPoint.handleOps, (ops, BENEFICIARY))));
        console.log("partOfTheBatch", vm.toString(_aggregated(d, _only(ops[0]), proof)));

        ops[1].signature = KernelOps.wrapped(hex"a2", Encoding.compact(d.permissionKey));
        console.log("policyDenied", vm.toString(_aggregated(d, ops, proof)));

        ops = _operations(d);
        ops[0] = KernelOps.operation(d.entryPoint, d.counter, d.rootAccount, 7, Encoding.compact(d.rootKey));
        console.log("changedOperation", vm.toString(_aggregated(d, ops, proof)));

        console.log("counter", vm.toString(address(d.counter)));
        console.log("entryPoint", vm.toString(address(d.entryPoint)));
        console.log("aggregator", vm.toString(address(d.aggregator)));
        console.log("rootAccount", vm.toString(address(d.rootAccount)));
        console.log("permissionAccount", vm.toString(address(d.permissionAccount)));
    }
}
