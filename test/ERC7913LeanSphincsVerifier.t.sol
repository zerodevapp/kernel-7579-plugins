// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "openzeppelin-contracts/contracts/interfaces/IERC7913.sol";
import {ILeanSphincs} from "src/interfaces/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {ERC7913LeanSphincsVerifier} from "src/utils/ERC7913LeanSphincsVerifier.sol";

contract RevertingLeanSphincs is ILeanSphincs {
    error Boom();

    function verify(bytes32, bytes32, bytes32, bytes32, bytes calldata) external pure returns (bool) {
        revert Boom();
    }
}

contract ERC7913LeanSphincsVerifierTest is Test {
    string private constant KAT = "test/fixtures/lean_sphincs_known_answer.hex";
    bytes32 private constant KAT_MESSAGE = 0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc;
    bytes4 private constant MAGIC_OK = IERC7913SignatureVerifier.verify.selector;
    bytes4 private constant MAGIC_INVALID = 0xffffffff;

    LeanSphincs private verifier;
    ERC7913LeanSphincsVerifier private erc7913;

    function setUp() public {
        verifier = new LeanSphincs();
        erc7913 = new ERC7913LeanSphincsVerifier(ILeanSphincs(address(verifier)));
    }

    function _kat() private returns (bytes memory pk, bytes memory signature) {
        pk = vm.parseBytes(string.concat("0x", vm.readLine(KAT)));
        signature = vm.parseBytes(string.concat("0x", vm.readLine(KAT)));
        vm.closeFile(KAT);
    }

    function test_constructorRejectsZeroOrEOA() public {
        vm.expectRevert(ERC7913LeanSphincsVerifier.InvalidVerifier.selector);
        new ERC7913LeanSphincsVerifier(ILeanSphincs(address(0)));

        vm.expectRevert(ERC7913LeanSphincsVerifier.InvalidVerifier.selector);
        new ERC7913LeanSphincsVerifier(ILeanSphincs(address(0xCAFE)));
    }

    function test_verifyKnownAnswerZeroStorageAndRejectsInvalidInputs() public {
        (bytes memory pk, bytes memory sig) = _kat();
        assertEq(pk.length, 36);
        assertEq(sig.length, 5646);

        bytes memory cd = abi.encodeCall(erc7913.verify, (pk, KAT_MESSAGE, sig));
        assertEq(erc7913.verify(pk, KAT_MESSAGE, sig), MAGIC_OK);

        address adapter = address(erc7913);
        bytes4 res;
        vm.record();
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            let success := staticcall(gas(), adapter, add(cd, 32), mload(cd), 0, 32)
            if success { res := mload(0) }
        }
        uint256 callGas = g0 - gasleft();
        assertEq(res, MAGIC_OK);
        console2.log("ERC7913LeanSphincsVerifier.verify bare staticcall gas:", callGas);

        (bytes32[] memory vReads, bytes32[] memory vWrites) = vm.accesses(address(verifier));
        (bytes32[] memory aReads, bytes32[] memory aWrites) = vm.accesses(address(erc7913));
        assertEq(vReads.length, 0);
        assertEq(vWrites.length, 0);
        assertEq(aReads.length, 0);
        assertEq(aWrites.length, 0);

        // Wrong digest, wrong key bytes, wrong key lengths, wrong sig lengths all return 0xffffffff
        assertEq(erc7913.verify(pk, ~KAT_MESSAGE, sig), MAGIC_INVALID);

        bytes memory badPk = bytes.concat(pk);
        badPk[0] ^= bytes1(0x01);
        assertEq(erc7913.verify(badPk, KAT_MESSAGE, sig), MAGIC_INVALID);
        badPk[0] ^= bytes1(0x01);
        badPk[18] ^= bytes1(0x01);
        assertEq(erc7913.verify(badPk, KAT_MESSAGE, sig), MAGIC_INVALID);
        badPk[18] ^= bytes1(0x01);
        badPk[35] ^= bytes1(0x01);
        assertEq(erc7913.verify(badPk, KAT_MESSAGE, sig), MAGIC_INVALID);

        assertEq(erc7913.verify("", KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(erc7913.verify(new bytes(32), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(erc7913.verify(new bytes(35), KAT_MESSAGE, sig), MAGIC_INVALID);
        assertEq(erc7913.verify(bytes.concat(pk, bytes1(0x01)), KAT_MESSAGE, sig), MAGIC_INVALID);

        assertEq(erc7913.verify(pk, KAT_MESSAGE, hex"1234"), MAGIC_INVALID);
        assertEq(erc7913.verify(pk, KAT_MESSAGE, new bytes(5645)), MAGIC_INVALID);
        assertEq(erc7913.verify(pk, KAT_MESSAGE, bytes.concat(sig, bytes1(0x00))), MAGIC_INVALID);
        assertEq(erc7913.verify(pk, KAT_MESSAGE, new bytes(7740)), MAGIC_INVALID);
    }

    function test_revertingUnderlyingVerifierReturnsInvalidWithoutReverting() public {
        RevertingLeanSphincs rev = new RevertingLeanSphincs();
        ERC7913LeanSphincsVerifier adapter = new ERC7913LeanSphincsVerifier(rev);
        bytes memory dummyPk = new bytes(36);
        dummyPk[0] = 0x01;
        assertEq(adapter.verify(dummyPk, KAT_MESSAGE, new bytes(5646)), MAGIC_INVALID);
    }
}
