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

    // A second key (seed 0x5a..5a) and two signatures made by the upstream Rust `lean_sphincs`
    // over digests chosen here, independent of the upstream vectors above.
    string private constant END_TO_END = "test/fixtures/lean_sphincs_end_to_end.hex";
    bytes32 private constant DIGEST_1 = 0xb3bcea8a353c5c315afc44c79de9082a23f7064c529a28dd8ce79d25d98e7b4b;
    bytes32 private constant DIGEST_2 = 0x80168bcaf135e7bc5598f3155c7f462d631237f6db08cbdcd3ad0f7d8afe0d05;

    function _endToEnd() private returns (bytes32 pk, bytes memory first, bytes memory second) {
        pk = vm.parseBytes32(string.concat("0x", vm.readLine(END_TO_END)));
        first = vm.parseBytes(string.concat("0x", vm.readLine(END_TO_END)));
        second = vm.parseBytes(string.concat("0x", vm.readLine(END_TO_END)));
        vm.closeFile(END_TO_END);
    }

    function testIndependentSignaturesVerify() public {
        (bytes32 pk, bytes memory first, bytes memory second) = _endToEnd();
        assertTrue(verifier.verify(pk, DIGEST_1, first));
        assertTrue(verifier.verify(pk, DIGEST_2, second));
        // each signature is for its own digest, and for this key
        assertFalse(verifier.verify(pk, DIGEST_2, first));
        assertFalse(verifier.verify(pk, DIGEST_1, second));
        (bytes32 other,) = _kat();
        assertFalse(verifier.verify(other, DIGEST_1, first));
    }

    function testFuzzRejectsAnyOtherKeyOrDigest(bytes32 pk, bytes32 digest) public {
        (bytes32 realKey, bytes memory signature,) = _endToEnd();
        vm.assume(pk != realKey || digest != DIGEST_1);
        assertFalse(verifier.verify(pk, digest, signature));
    }

    function testFuzzRejectsAnyOtherLength(uint16 length, uint8 filler) public {
        vm.assume(length != 7740);
        (bytes32 pk, bytes memory signature,) = _endToEnd();
        bytes memory resized = new bytes(length);
        for (uint256 i; i < length; ++i) {
            resized[i] = i < signature.length ? signature[i] : bytes1(filler);
        }
        assertFalse(verifier.verify(pk, DIGEST_1, resized));
    }

    function testFuzzRejectsRandomSignatures(bytes32 seed) public {
        (bytes32 pk,,) = _endToEnd();
        bytes memory signature = new bytes(7740);
        for (uint256 i; i < 7740; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            for (uint256 j; j < 32 && i + j < 7740; ++j) {
                signature[i + j] = word[j];
            }
        }
        assertFalse(verifier.verify(pk, DIGEST_1, signature));
    }

    function testVerifyIgnoresDirtyMemoryAndIsRepeatable() public {
        (bytes32 pk, bytes memory signature,) = _endToEnd();
        // fill scratch space and free memory with ones before each call
        assembly ("memory-safe") {
            mstore(0, not(0))
            mstore(0x20, not(0))
            let free := mload(0x40)
            for { let i := 0 } lt(i, 2048) { i := add(i, 32) } { mstore(add(free, i), not(0)) }
        }
        assertTrue(verifier.verify(pk, DIGEST_1, signature));
        assertTrue(verifier.verify(pk, DIGEST_1, signature));
        assertFalse(verifier.verify(pk, DIGEST_2, signature));
        assertTrue(verifier.verify(pk, DIGEST_1, signature));
    }
}
