// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";

/// @dev Creation bytecode of a Verity build, as written by `verity/scripts/build-evm.sh`.
library VerityArtifacts {
    function creationCode(Vm vm, string memory name) internal view returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.readFile(string.concat("verity/artifacts/", name, ".bin"))));
    }
}
