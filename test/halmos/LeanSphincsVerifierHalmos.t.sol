// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincsVerifierEVM} from "src/utils/LeanSphincsVerifierEVM.sol";

contract LeanSphincsVerifierHalmos {
    LeanSphincsVerifierEVM private verifier;

    function setUp() external {
        verifier = new LeanSphincsVerifierEVM();
    }

    /// @custom:halmos --array-lengths signature={0,1,32,7739,7741,7776}
    function check_WrongLengthReturnsFalse(bytes32 key, bytes32 digest, bytes calldata signature) external view {
        assert(signature.length != 7740);
        (bool ok, bytes memory result) =
            address(verifier).staticcall(abi.encodeCall(verifier.verify, (key, digest, signature)));
        assert(ok && !abi.decode(result, (bool)));
    }
}
