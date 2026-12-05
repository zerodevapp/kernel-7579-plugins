// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

/// @dev Kernel's `Install`: `internalData` is Kernel's own configuration for the module.
struct Install {
    uint256 moduleType;
    address module;
    bytes moduleData;
    bytes internalData;
}

interface IKernel {
    function execute(bytes32 mode, bytes calldata executionData) external payable;
    function root() external view returns (bytes21);
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        payable
        returns (uint256);
}

interface IKernelFactory {
    function deploy(Install[] calldata packages, uint256 nonce) external payable returns (IKernel);
    function getAddress(Install[] calldata packages, uint256 nonce) external view returns (address);
}

/// @dev The real Kernel, from creation code compiled by its own repository at the revision in
/// `upstream.lock` (`test/formal/generate_lean_sphincs_kernel_fixture.py kernel`).
library KernelLib {
    /// Creation code of Kernel's UUPS implementation for `entryPoint`.
    function implementationCreationCode(Vm vm, IEntryPoint entryPoint) internal view returns (bytes memory) {
        return _code(vm, "KernelUUPS", abi.encode(entryPoint));
    }

    function deployFactory(Vm vm, IEntryPoint entryPoint) internal returns (IKernelFactory) {
        address implementation = _create(implementationCreationCode(vm, entryPoint));
        // The factory only requires code at its second implementation, which `deploy` never uses.
        return IKernelFactory(_create(_code(vm, "KernelFactory", abi.encode(implementation, implementation))));
    }

    function _code(Vm vm, string memory name, bytes memory arguments) private view returns (bytes memory) {
        return bytes.concat(
            vm.parseBytes(string.concat("0x", vm.readFile(string.concat("test/fixtures/kernel/", name, ".hex")))),
            arguments
        );
    }

    function _create(bytes memory code) private returns (address deployed) {
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        require(deployed != address(0), "Kernel deployment failed");
    }
}
