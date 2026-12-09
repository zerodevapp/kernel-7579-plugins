// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "openzeppelin-contracts/contracts/interfaces/IERC7913.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsVerifierUnrolled} from "src/utils/LeanSphincsVerifierUnrolled.sol";
import {ERC7913LeanSphincsVerifier} from "src/utils/ERC7913LeanSphincsVerifier.sol";

contract RevertingLeanSphincsVerifier is ILeanSphincsVerifier {
    error Boom();

    function verify(bytes32, bytes32, bytes calldata) external pure returns (bool) {
        revert Boom();
    }
}

contract ERC7913LeanSphincsVerifierTest is Test {
    string private constant KAT = "test/fixtures/lean_sphincs_known_answer.hex";
    bytes32 private constant KAT_MESSAGE = 0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc;
    bytes4 private constant MAGIC_OK = IERC7913SignatureVerifier.verify.selector;
    bytes4 private constant MAGIC_INVALID = 0xffffffff;

    LeanSphincsVerifierUnrolled private unrolled;
    ERC7913LeanSphincsVerifier private erc7913;

    function setUp() public {
        unrolled = new LeanSphincsVerifierUnrolled();
        erc7913 = new ERC7913LeanSphincsVerifier(unrolled);
    }

    function _kat() private returns (bytes32 pk, bytes memory signature) {
        pk = vm.parseBytes32(string.concat("0x", vm.readLine(KAT)));
        signature = vm.parseBytes(string.concat("0x", vm.readLine(KAT)));
        vm.closeFile(KAT);
    }

    function test_constructorRejectsZeroOrEOA() public {
        vm.expectRevert(ERC7913LeanSphincsVerifier.InvalidVerifier.selector);
        new ERC7913LeanSphincsVerifier(ILeanSphincsVerifier(address(0)));

        vm.expectRevert(ERC7913LeanSphincsVerifier.InvalidVerifier.selector);
        new ERC7913LeanSphincsVerifier(ILeanSphincsVerifier(address(0xCAFE)));
    }

    function test_verifyKnownAnswerAndRejectsInvalidInputs() public {
        (bytes32 pk, bytes memory sig) = _kat();

        // Valid 32-byte key + KAT signature returns ERC-7913 magic value
        assertEq(erc7913.verify(abi.encodePacked(pk), KAT_MESSAGE, sig), MAGIC_OK);

        // Wrong digest, wrong key, wrong key lengths, truncated/empty sig all return 0xffffffff
        assertEq(erc7913.verify(abi.encodePacked(pk), ~KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(erc7913.verify(abi.encodePacked(~pk), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(erc7913.verify(hex"", KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(erc7913.verify(abi.encodePacked(pk, bytes1(0x01)), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(erc7913.verify(abi.encodePacked(pk), KAT_MESSAGE, hex"1234"), MAGIC_INVALID);
    }

    function test_nativeUnrolledERC7913AndRejectsInvalidInputs() public {
        (bytes32 pk, bytes memory sig) = _kat();
        IERC7913SignatureVerifier native = IERC7913SignatureVerifier(address(unrolled));

        // Native IERC7913SignatureVerifier on LeanSphincsVerifierUnrolled (zero wrapper hop)
        uint256 g0 = gasleft();
        bytes4 res = native.verify(abi.encodePacked(pk), KAT_MESSAGE, sig);
        uint256 nativeGas = g0 - gasleft();
        assertEq(res, MAGIC_OK);
        emit log_named_uint("native unrolled ERC-7913 verify gas", nativeGas);

        // Wrong digest, wrong key, wrong key lengths, truncated/empty sig all return 0xffffffff
        assertEq(native.verify(abi.encodePacked(pk), ~KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(native.verify(abi.encodePacked(~pk), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(native.verify(hex"", KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(native.verify(abi.encodePacked(pk, bytes1(0x01)), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(native.verify(abi.encodePacked(pk), KAT_MESSAGE, hex"1234"), MAGIC_INVALID);
    }

    function test_revertingUnderlyingVerifierReturnsInvalidWithoutReverting() public {
        RevertingLeanSphincsVerifier rev = new RevertingLeanSphincsVerifier();
        ERC7913LeanSphincsVerifier adapter = new ERC7913LeanSphincsVerifier(rev);
        assertEq(adapter.verify(abi.encodePacked(bytes32(uint256(1))), KAT_MESSAGE, hex"01"), MAGIC_INVALID);
    }
}
