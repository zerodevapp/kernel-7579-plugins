// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "openzeppelin-contracts/contracts/interfaces/IERC7913.sol";
import {ILeanSphincs} from "src/interfaces/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {ERC7913LeanSphincsVerifier} from "src/utils/ERC7913LeanSphincsVerifier.sol";
import {LeanSphincsVerifierHandrolled} from "src/utils/LeanSphincsVerifierHandrolled.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SIG_VALIDATION_SUCCESS_UINT, SIG_VALIDATION_FAILED_UINT} from "src/types/Constants.sol";

/// @notice Differential equivalence & gas benchmark suite comparing our hand-rolled EVM verifier
/// (`LeanSphincsVerifierHandrolled`) against Ethereum's verbatim `LeanSphincs.sol` (`b8baf1b`, `leanSPHINCS:160-v1`)
/// and `ERC7913LeanSphincsVerifier`.
contract LeanSphincsHandrolledTest is Test {
    string private constant UPSTREAM_VEC = "test/fixtures/lean_sphincs_upstream_key0_0.hex";
    string private constant KAT_VEC = "test/fixtures/lean_sphincs_known_answer.hex";
    bytes32 private constant KAT_MESSAGE = 0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc;
    bytes4 private constant MAGIC_OK = IERC7913SignatureVerifier.verify.selector;
    bytes4 private constant MAGIC_INVALID = 0xffffffff;

    LeanSphincs private upstream;
    ERC7913LeanSphincsVerifier private erc7913Adapter;
    address private handrolled;

    function setUp() public {
        upstream = new LeanSphincs();
        erc7913Adapter = new ERC7913LeanSphincsVerifier(ILeanSphincs(address(upstream)));
        handrolled = address(new LeanSphincsVerifierHandrolled());
    }

    function _upstreamVec() private returns (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) {
        P = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        root = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        m0 = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        m1 = vm.parseBytes32(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        sig = vm.parseBytes(string.concat("0x", vm.readLine(UPSTREAM_VEC)));
        vm.closeFile(UPSTREAM_VEC);
    }

    function _katVec() private returns (bytes memory pk, bytes memory sig) {
        pk = vm.parseBytes(string.concat("0x", vm.readLine(KAT_VEC)));
        sig = vm.parseBytes(string.concat("0x", vm.readLine(KAT_VEC)));
        vm.closeFile(KAT_VEC);
    }

    function _measureCall(address target, bytes memory cd) internal view returns (bool ok, bytes32 word, uint256 used) {
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            mstore(0x00, 0)
            ok := staticcall(gas(), target, add(cd, 32), mload(cd), 0x00, 0x20)
            word := mload(0x00)
        }
        used = g0 - gasleft();
    }

    function test_handrolledDifferentialAndGasVsUpstream() public {
        (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) = _upstreamVec();
        ILeanSphincs hr = ILeanSphincs(handrolled);

        // Warm both contracts
        assertTrue(upstream.verify(P, root, m0, m1, sig));
        assertTrue(hr.verify(P, root, m0, m1, sig));

        bytes memory cd = abi.encodeCall(ILeanSphincs.verify, (P, root, m0, m1, sig));
        (bool okUp, bytes32 wUp, uint256 gasUp) = _measureCall(address(upstream), cd);
        (bool okHr, bytes32 wHr, uint256 gasHr) = _measureCall(handrolled, cd);
        assertTrue(okUp && wUp == bytes32(uint256(1)));
        assertTrue(okHr && wHr == bytes32(uint256(1)));
        console2.log("Upstream LeanSphincs.verify gas (isolated):              ", gasUp);
        console2.log("Handrolled ILeanSphincs.verify gas (isolated):           ", gasHr);
        console2.log("Upstream runtime bytes:                                  ", address(upstream).code.length);
        console2.log("Handrolled runtime bytes:                                ", handrolled.code.length);

        // Differential checks: non-zero low padding bytes on P, root, m1
        assertEq(hr.verify(P | bytes32(uint256(1)), root, m0, m1, sig), false);
        assertEq(hr.verify(P, root | bytes32(uint256(1)), m0, m1, sig), false);
        assertEq(hr.verify(P, root, m0, m1 | bytes32(uint256(1)), sig), false);

        // Differential checks: bit flips in P, root, m0, m1, sig (FORS, WOTS counters, WOTS chains, hypertree)
        assertFalse(hr.verify(P ^ bytes32(uint256(1) << 255), root, m0, m1, sig));
        assertFalse(hr.verify(P, root ^ bytes32(uint256(1) << 255), m0, m1, sig));
        assertFalse(hr.verify(P, root, m0 ^ bytes32(uint256(1)), m1, sig));
        assertFalse(hr.verify(P, root, m0, m1 ^ bytes32(uint256(1) << 255), sig));

        uint256[7] memory probeOffsets = [uint256(0), 20, 1500, 3760, 4664, 5568, 6771];
        for (uint256 i; i < probeOffsets.length; ++i) {
            bytes memory bad = bytes.concat(sig);
            bad[probeOffsets[i]] ^= bytes1(0x01);
            assertEq(hr.verify(P, root, m0, m1, bad), upstream.verify(P, root, m0, m1, bad));
            assertFalse(hr.verify(P, root, m0, m1, bad));
        }

        // Wrong lengths return false (do not revert)
        assertFalse(hr.verify(P, root, m0, m1, bytes.concat(sig, hex"00")));
        assertFalse(hr.verify(P, root, m0, m1, new bytes(6771)));
        assertFalse(hr.verify(P, root, m0, m1, ""));

        // Unknown selector reverts
        (bool unkOk,) = handrolled.staticcall(hex"deadbeef");
        assertFalse(unkOk);
    }

    function test_handrolledNativeERC7913AndGasVsAdapter() public {
        (bytes memory pk, bytes memory sig) = _katVec();
        IERC7913SignatureVerifier hr7913 = IERC7913SignatureVerifier(handrolled);

        assertEq(erc7913Adapter.verify(pk, KAT_MESSAGE, sig), MAGIC_OK);
        assertEq(hr7913.verify(pk, KAT_MESSAGE, sig), MAGIC_OK);

        bytes memory cd = abi.encodeCall(IERC7913SignatureVerifier.verify, (pk, KAT_MESSAGE, sig));
        vm.record();
        (bool okAdp, bytes32 wAdp, uint256 gasAdp) = _measureCall(address(erc7913Adapter), cd);
        (bool okHr, bytes32 wHr, uint256 gasHr) = _measureCall(handrolled, cd);
        (bytes32[] memory hrReads, bytes32[] memory hrWrites) = vm.accesses(handrolled);

        assertTrue(okAdp && bytes4(wAdp) == MAGIC_OK);
        assertTrue(okHr && bytes4(wHr) == MAGIC_OK);
        assertEq(hrReads.length, 0);
        assertEq(hrWrites.length, 0);

        console2.log("ERC7913LeanSphincsVerifier adapter gas (isolated):       ", gasAdp);
        console2.log("Handrolled native ERC-7913 verify gas (isolated):        ", gasHr);

        // Rejects bad key lengths, bad sig lengths, wrong hash, tampered key, tampered sig
        assertEq(hr7913.verify("", KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(hr7913.verify(new bytes(32), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(hr7913.verify(new bytes(39), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(hr7913.verify(bytes.concat(pk, hex"00"), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(hr7913.verify(pk, KAT_MESSAGE, ""), MAGIC_INVALID);
        assertEq(hr7913.verify(pk, KAT_MESSAGE, new bytes(6771)), MAGIC_INVALID);
        assertEq(hr7913.verify(pk, KAT_MESSAGE, bytes.concat(sig, hex"00")), MAGIC_INVALID);
        assertEq(hr7913.verify(pk, ~KAT_MESSAGE, sig), MAGIC_INVALID);

        bytes memory badPk = bytes.concat(pk);
        badPk[0] ^= 0x01;
        assertEq(hr7913.verify(badPk, KAT_MESSAGE, sig), MAGIC_INVALID);
        badPk[0] ^= 0x01;
        badPk[39] ^= 0x01;
        assertEq(hr7913.verify(badPk, KAT_MESSAGE, sig), MAGIC_INVALID);

        bytes memory badSig = bytes.concat(sig);
        badSig[2000] ^= 0x01;
        assertEq(hr7913.verify(pk, KAT_MESSAGE, badSig), MAGIC_INVALID);
    }

    function testFuzz_handrolledMatchesUpstreamOnBitFlips(uint16 rawPos, uint8 mask) public {
        vm.assume(mask != 0);
        uint256 pos = uint256(rawPos) % 6772;
        (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) = _upstreamVec();
        sig[pos] ^= bytes1(mask);
        bool upRes = upstream.verify(P, root, m0, m1, sig);
        bool hrRes = ILeanSphincs(handrolled).verify(P, root, m0, m1, sig);
        assertEq(hrRes, upRes);
        assertFalse(hrRes);
    }

    function testFuzz_handrolledMatchesUpstreamOnPaddingAndLengths(
        uint96 padP,
        uint96 padRoot,
        uint192 padM1,
        uint16 badLen
    ) public {
        (bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes memory sig) = _upstreamVec();
        bytes32 p2 = P | bytes32(uint256(padP));
        bytes32 r2 = root | bytes32(uint256(padRoot));
        bytes32 m12 = m1 | bytes32(uint256(padM1));
        assertEq(ILeanSphincs(handrolled).verify(p2, r2, m0, m12, sig), upstream.verify(p2, r2, m0, m12, sig));

        uint256 len = uint256(badLen) % 7000;
        if (len != 6772) {
            bytes memory bogus = new bytes(len);
            assertEq(ILeanSphincs(handrolled).verify(P, root, m0, m1, bogus), false);
            assertEq(IERC7913SignatureVerifier(handrolled).verify(new bytes(40), m0, bogus), MAGIC_INVALID);
        }
    }

    function test_handrolledWorksWithLeanSphincsValidator() public {
        bytes memory pk1 = hex"26d5c51aef56153068ec03cbadb0a15cdaabdc3b0471a79cbdfd57ff8bc4d1e40780b82f7c05314f";
        bytes32 userOpHash1 = keccak256("lean-sphincs-module-userop-1");
        bytes memory blob = vm.readFileBinary("test/fixtures/lean_sphincs_modules.bin");
        bytes memory sig0 = new bytes(6772);
        for (uint256 i; i < 6772; ++i) {
            sig0[i] = blob[i];
        }

        LeanSphincsValidator validator = new LeanSphincsValidator(ILeanSphincs(handrolled), address(0));
        address account = makeAddr("handrolledAccount");

        vm.prank(account);
        validator.onInstall(pk1);
        (bytes memory storedPk, bool installed) = validator.keyOf(account);
        assertTrue(installed);
        assertEq(storedPk, pk1);

        PackedUserOperation memory op;
        op.sender = account;
        op.signature = abi.encodePacked(Encoding.PROFILE, Encoding.DIRECT, pk1, sig0);

        vm.prank(account);
        uint256 validRes = validator.validateUserOp(op, userOpHash1);
        assertEq(validRes, SIG_VALIDATION_SUCCESS_UINT);

        op.signature[100] ^= 0x01;
        vm.prank(account);
        uint256 invalidRes = validator.validateUserOp(op, userOpHash1);
        assertEq(invalidRes, SIG_VALIDATION_FAILED_UINT);
    }
}
