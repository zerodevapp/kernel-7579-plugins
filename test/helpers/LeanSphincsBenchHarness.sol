// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {ILeanSphincsAggregateVerifier} from "src/interfaces/ILeanSphincsAggregateVerifier.sol";

/// @notice Measures true warm `staticcall` gas inside a single transaction (warmup + timed call).
contract BenchGasMeter {
    function measureWarm(address target, bytes calldata data)
        external
        view
        returns (bool ok, bytes32 word, uint256 warmGas)
    {
        // Warmup call (loads code / warms Stylus activation within this tx)
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            pop(staticcall(gas(), target, ptr, data.length, 0x00, 0x20))
        }
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            ok := staticcall(gas(), target, ptr, data.length, 0x00, 0x20)
            word := mload(0x00)
        }
        warmGas = g0 - gasleft();
    }
}

/// @notice Minimal ERC-4337 smart account delegating validation to `LeanSphincsValidator`.
contract BenchERC4337Account is IAccount {
    IEntryPoint public immutable ENTRY_POINT;
    LeanSphincsValidator public immutable VALIDATOR;

    constructor(IEntryPoint entryPoint_, LeanSphincsValidator validator_, bytes memory pk) payable {
        ENTRY_POINT = entryPoint_;
        VALIDATOR = validator_;
        validator_.onInstall(pk);
    }

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        override
        returns (uint256 validationData)
    {
        require(msg.sender == address(ENTRY_POINT), "only ep");
        if (missingAccountFunds != 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            require(ok, "prefund");
        }
        return VALIDATOR.validateUserOp(userOp, userOpHash);
    }

    function execute(address target, uint256 value) external {
        require(msg.sender == address(ENTRY_POINT), "only ep");
        (bool ok,) = target.call{value: value}("");
        require(ok, "exec");
    }

    receive() external payable {}
}

/// @notice Deploys and pre-funds batches of `BenchERC4337Account`s for N=1..64 benchmarks.
contract BenchAccountFactory {
    function createMany(
        IEntryPoint ep,
        LeanSphincsValidator validator,
        bytes calldata pk,
        uint256 count,
        uint256 depositEach
    ) external payable returns (address[] memory accounts) {
        accounts = new address[](count);
        for (uint256 i; i < count; ++i) {
            BenchERC4337Account acc = new BenchERC4337Account{value: 1 ether}(ep, validator, pk);
            ep.depositTo{value: depositEach}(address(acc));
            accounts[i] = address(acc);
        }
    }
}

/// @notice 0-gas mock aggregate verifier isolating pure EntryPoint + `LeanSphincsAggregator` overhead.
contract BenchZeroCostAggregateVerifier is ILeanSphincsAggregateVerifier {
    function verifyAggregate(bytes calldata claims, bytes calldata proof) external pure returns (bool) {
        return claims.length > 0 && claims.length % 68 == 0 && proof.length > 0;
    }
}

/// @notice Constant-size Groth16-equivalent aggregate verifier executing a real 4-pair BN254 `ecPairing`
/// precompile (0x08, 181,000 gas) + 1 `ecMul` (0x07, 6,000 gas) + `keccak256(claims)` over a 256-byte proof.
contract BenchGroth16CostAggregateVerifier is ILeanSphincsAggregateVerifier {
    function verifyAggregate(bytes calldata claims, bytes calldata proof) external view returns (bool) {
        if (claims.length == 0 || claims.length % 68 != 0 || proof.length != 256) return false;
        bytes32 digest = keccak256(claims);
        // Perform 1 ecMul (0x07) + 4-pair ecPairing (0x08) on the BN254 generator points (trivial valid identity):
        // e(G1, G2) * e(-G1, G2) * e(G1, G2) * e(-G1, G2) == 1
        // Matches the exact precompile cost of a 1-public-input Groth16 verifier (~195k-210k gas).
        uint256 scalar = (uint256(digest) % 1000) + 1;
        uint256[3] memory mulIn = [uint256(1), uint256(2), scalar];
        uint256[2] memory mulOut;
        bool mulOk;
        assembly ("memory-safe") {
            mulOk := staticcall(gas(), 0x07, mulIn, 96, mulOut, 64)
        }
        if (!mulOk) return false;

        // BN254 G2 generator (x_im, x_re, y_im, y_re) and -G1 = (1, p - 2)
        uint256 pMinus2 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45;
        uint256 g2x1 = 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2;
        uint256 g2x0 = 0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed;
        uint256 g2y1 = 0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b;
        uint256 g2y0 = 0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa;

        uint256[24] memory pairIn;
        // Pair 0: (G1, G2)
        pairIn[0] = 1;
        pairIn[1] = 2;
        pairIn[2] = g2x1;
        pairIn[3] = g2x0;
        pairIn[4] = g2y1;
        pairIn[5] = g2y0;
        // Pair 1: (-G1, G2)
        pairIn[6] = 1;
        pairIn[7] = pMinus2;
        pairIn[8] = g2x1;
        pairIn[9] = g2x0;
        pairIn[10] = g2y1;
        pairIn[11] = g2y0;
        // Pair 2: (G1, G2)
        pairIn[12] = 1;
        pairIn[13] = 2;
        pairIn[14] = g2x1;
        pairIn[15] = g2x0;
        pairIn[16] = g2y1;
        pairIn[17] = g2y0;
        // Pair 3: (-G1, G2)
        pairIn[18] = 1;
        pairIn[19] = pMinus2;
        pairIn[20] = g2x1;
        pairIn[21] = g2x0;
        pairIn[22] = g2y1;
        pairIn[23] = g2y0;

        uint256[1] memory pairOut;
        bool pairOk;
        assembly ("memory-safe") {
            pairOk := staticcall(gas(), 0x08, pairIn, 768, pairOut, 32)
        }
        return pairOk && pairOut[0] == 1;
    }
}
