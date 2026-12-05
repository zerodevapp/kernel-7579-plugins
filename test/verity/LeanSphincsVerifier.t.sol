// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsVerifierEVM} from "src/utils/LeanSphincsVerifierEVM.sol";
import {VerityArtifacts} from "./VerityArtifacts.sol";

/// @dev The Verity verifier against the upstream vectors and against the Solidity verifier.
contract VerityLeanSphincsVerifierTest is Test {
    string private constant KAT = "test/fixtures/lean_sphincs_known_answer.hex";
    string private constant REFERENCE_CASES = "test/fixtures/lean_sphincs_reference_cases.bin";
    string private constant END_TO_END = "test/fixtures/lean_sphincs_end_to_end.hex";
    bytes32 private constant KAT_MESSAGE = 0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc;
    bytes32 private constant DIGEST_1 = 0xb3bcea8a353c5c315afc44c79de9082a23f7064c529a28dd8ce79d25d98e7b4b;
    bytes32 private constant DIGEST_2 = 0x80168bcaf135e7bc5598f3155c7f462d631237f6db08cbdcd3ad0f7d8afe0d05;

    ILeanSphincsVerifier private verity;
    ILeanSphincsVerifier private solc;

    function setUp() public {
        bytes memory code = VerityArtifacts.creationCode(vm, "LeanSphincsVerifier");
        address deployed;
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        require(deployed != address(0), "verity build did not deploy");
        verity = ILeanSphincsVerifier(deployed);
        solc = new LeanSphincsVerifierEVM();
    }

    function _kat() private returns (bytes32 pk, bytes memory signature) {
        pk = vm.parseBytes32(string.concat("0x", vm.readLine(KAT)));
        signature = vm.parseBytes(string.concat("0x", vm.readLine(KAT)));
        vm.closeFile(KAT);
    }

    function _endToEnd() private returns (bytes32 pk, bytes memory first, bytes memory second) {
        pk = vm.parseBytes32(string.concat("0x", vm.readLine(END_TO_END)));
        first = vm.parseBytes(string.concat("0x", vm.readLine(END_TO_END)));
        second = vm.parseBytes(string.concat("0x", vm.readLine(END_TO_END)));
        vm.closeFile(END_TO_END);
    }

    /// Both verifiers, same call: same success flag and same return data.
    function _agree(bytes32 pk, bytes32 digest, bytes memory signature) private view returns (bool valid) {
        bytes memory data = abi.encodeCall(ILeanSphincsVerifier.verify, (pk, digest, signature));
        (bool okS, bytes memory outS) = address(solc).staticcall(data);
        (bool okV, bytes memory outV) = address(verity).staticcall(data);
        assertTrue(okS && okV, "a verifier reverted");
        assertEq(outV, outS, "the verifiers disagree");
        valid = abi.decode(outV, (bool));
    }

    function test_KnownAnswer() public {
        (bytes32 pk, bytes memory signature) = _kat();
        assertTrue(verity.verify(pk, KAT_MESSAGE, signature));
        assertFalse(verity.verify(pk, ~KAT_MESSAGE, signature));
        assertFalse(verity.verify(~pk, KAT_MESSAGE, signature));
    }

    function checkReferenceCases(bytes calldata cases) external view returns (uint256 count) {
        uint256 cursor;
        while (cursor < cases.length) {
            bytes32 pk = bytes32(cases[cursor:cursor + 32]);
            bytes32 digest = bytes32(cases[cursor + 32:cursor + 64]);
            bool expected = cases[cursor + 64] == 0x01;
            uint256 sigLength = uint16(bytes2(cases[cursor + 65:cursor + 67]));
            cursor += 67;
            assertEq(verity.verify(pk, digest, cases[cursor:cursor + sigLength]), expected, vm.toString(count));
            cursor += sigLength;
            ++count;
        }
    }

    /// The 36 cases the native Rust `lean_sphincs` judged (EthLib vectors and generated ones).
    function test_ReferenceCases() public view {
        assertEq(this.checkReferenceCases(vm.readFileBinary(REFERENCE_CASES)), 36);
    }

    function test_IndependentSignatures() public {
        (bytes32 pk, bytes memory first, bytes memory second) = _endToEnd();
        assertTrue(_agree(pk, DIGEST_1, first));
        assertTrue(_agree(pk, DIGEST_2, second));
        assertFalse(_agree(pk, DIGEST_2, first));
        assertFalse(_agree(pk, DIGEST_1, second));
    }

    function testFuzz_AgreesOnBitFlips(uint256 at, uint8 bit, bool flipKey, bool flipDigest) public {
        (bytes32 pk, bytes memory signature,) = _endToEnd();
        bytes32 digest = DIGEST_1;
        if (flipKey) pk ^= bytes32(uint256(1) << (at % 256));
        else if (flipDigest) digest ^= bytes32(uint256(1) << (at % 256));
        else signature[at % signature.length] ^= bytes1(uint8(1) << (bit % 8));
        assertFalse(_agree(pk, digest, signature));
    }

    /// A flipped bit in the known-answer signature, too: another key, other tree indices.
    function testFuzz_AgreesOnKnownAnswerBitFlips(uint256 at, uint8 bit) public {
        (bytes32 pk, bytes memory signature) = _kat();
        signature[at % signature.length] ^= bytes1(uint8(1) << (bit % 8));
        assertFalse(_agree(pk, KAT_MESSAGE, signature));
    }

    function testFuzz_AgreesOnAnyKeyAndDigest(bytes32 pk, bytes32 digest) public {
        (, bytes memory signature,) = _endToEnd();
        _agree(pk, digest, signature);
    }

    function testFuzz_AgreesOnRandomSignatures(bytes32 seed, bytes32 pk, bytes32 digest) public view {
        bytes memory signature = new bytes(7740);
        for (uint256 i; i < 7740; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            for (uint256 j; j < 32 && i + j < 7740; ++j) {
                signature[i + j] = word[j];
            }
        }
        assertFalse(_agree(pk, digest, signature));
    }

    function testFuzz_AgreesOnAnyLength(uint16 length, uint8 filler) public {
        (bytes32 pk, bytes memory signature,) = _endToEnd();
        bytes memory resized = new bytes(length);
        for (uint256 i; i < length; ++i) {
            resized[i] = i < signature.length ? signature[i] : bytes1(filler);
        }
        assertEq(_agree(pk, DIGEST_1, resized), length == 7740);
    }

    /// Dirty memory before the call must not matter: the verifier only reads what it wrote.
    function test_RepeatableFromDirtyMemory() public {
        (bytes32 pk, bytes memory signature,) = _endToEnd();
        assertTrue(verity.verify(pk, DIGEST_1, signature));
        assertFalse(verity.verify(pk, DIGEST_2, signature));
        assertTrue(verity.verify(pk, DIGEST_1, signature));
    }

    function test_Gas() public {
        (bytes32 pk, bytes memory signature,) = _endToEnd();
        uint256 before = gasleft();
        verity.verify(pk, DIGEST_1, signature);
        emit log_named_uint("Verity verify gas", before - gasleft());
        before = gasleft();
        solc.verify(pk, DIGEST_1, signature);
        emit log_named_uint("Solidity verify gas", before - gasleft());
    }
}
