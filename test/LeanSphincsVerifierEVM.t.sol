// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsVerifierEVM} from "src/utils/LeanSphincsVerifierEVM.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";
import {LeanSphincsValidator} from "src/validators/LeanSphincsValidator.sol";

contract LeanSphincsVerifierEVMTest is Test {
    // Upstream leanVM known-answer vector (leanEthereum/leanVM@de5d74a, crates/lean_sphincs/tests).
    string private constant KAT = "test/fixtures/lean_sphincs_known_answer.hex";
    bytes32 private constant KAT_MESSAGE = 0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc;

    // Output of project-sphincs tests/differential/evm/reference (EthLib vectors + generated cases,
    // each judged by native lean_sphincs): repeated pk(32) | digest(32) | valid(1) | sigLength(2) | sig.
    // ponytail: frozen vectors, not live ffi; regenerate there if the pinned leanVM revision changes.
    string private constant REFERENCE_CASES = "test/fixtures/lean_sphincs_reference_cases.bin";

    LeanSphincsVerifierEVM private verifier;

    function setUp() public {
        verifier = new LeanSphincsVerifierEVM();
    }

    function _kat() private returns (bytes32 pk, bytes memory signature) {
        pk = vm.parseBytes32(string.concat("0x", vm.readLine(KAT)));
        signature = vm.parseBytes(string.concat("0x", vm.readLine(KAT)));
        vm.closeFile(KAT);
    }

    function checkReferenceCases(bytes calldata cases) external view returns (uint256 count) {
        uint256 cursor;
        while (cursor < cases.length) {
            bytes32 pk = bytes32(cases[cursor:cursor + 32]);
            bytes32 digest = bytes32(cases[cursor + 32:cursor + 64]);
            bool expected = cases[cursor + 64] == 0x01;
            uint256 sigLength = uint16(bytes2(cases[cursor + 65:cursor + 67]));
            cursor += 67;
            assertEq(verifier.verify(pk, digest, cases[cursor:cursor + sigLength]), expected, vm.toString(count));
            cursor += sigLength;
            ++count;
        }
    }

    function testDifferentialEthLibAndNativeCases() public view {
        assertEq(this.checkReferenceCases(vm.readFileBinary(REFERENCE_CASES)), 36);
    }

    function testKnownAnswer() public {
        (bytes32 pk, bytes memory signature) = _kat();
        assertTrue(verifier.verify(pk, KAT_MESSAGE, signature));
        assertFalse(verifier.verify(pk, ~KAT_MESSAGE, signature));
        assertFalse(verifier.verify(~pk, KAT_MESSAGE, signature));
    }

    function testFuzzRejectsAnySingleBitSignatureMutation(uint256 offset, uint8 bit) public {
        (bytes32 pk, bytes memory signature) = _kat();
        offset = bound(offset, 0, signature.length - 1);
        signature[offset] ^= bytes1(uint8(1) << (bit % 8));
        assertFalse(verifier.verify(pk, KAT_MESSAGE, signature));
    }

    // Validator wired to the real verifier: a valid signature over the wrong digest must not pass.
    function testValidatorRejectsKatSignatureForOtherDigest() public {
        (bytes32 pk, bytes memory signature) = _kat();
        LeanSphincsValidator validator = new LeanSphincsValidator(verifier, address(0));
        validator.onInstall(abi.encodePacked(pk));

        PackedUserOperation memory op;
        op.sender = address(this);
        op.signature = abi.encodePacked(Encoding.PROFILE, Encoding.DIRECT, pk, signature);
        assertEq(validator.validateUserOp(op, KAT_MESSAGE), 1);
        assertEq(validator.isValidSignatureWithSender(address(this), KAT_MESSAGE, op.signature), bytes4(0xffffffff));
    }
}
