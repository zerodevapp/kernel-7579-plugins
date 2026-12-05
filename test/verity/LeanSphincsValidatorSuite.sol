// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";

interface ILeanSphincsValidator {
    error InvalidConfiguration();
    error InvalidKeyData();
    error KeyAlreadyInstalled();
    error UnexpectedKey();

    event KeyInstalled(address indexed account, bytes4 indexed permission, bytes32 publicKey);
    event KeyReplaced(address indexed account, bytes4 indexed permission, bytes32 oldKey, bytes32 newKey);
    event KeyRemoved(address indexed account, bytes4 indexed permission, bytes32 oldKey);

    function VERIFIER() external view returns (address);
    function AGGREGATOR() external view returns (address);
    function onInstall(bytes calldata data) external payable;
    function onUninstall(bytes calldata data) external payable;
    function replaceKey(bytes32 expected, bytes32 replacement) external;
    function keyOf(address account) external view returns (bytes32, bool);
    function isModuleType(uint256 moduleTypeId) external pure returns (bool);
    function isInitialized(address account) external view returns (bool);
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash) external payable returns (uint256);
    function isValidSignatureWithSender(address sender, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4);
}

/// @dev Accepts exactly one (publicKey, digest, signature) and rejects everything else, so a
/// build that passes the wrong key, digest or signature bytes cannot be accepted.
contract ExpectingVerifier is ILeanSphincsVerifier {
    bytes32 public expected;

    function expect(bytes32 publicKey, bytes32 digest, bytes calldata signature) external {
        expected = keccak256(abi.encode(publicKey, digest, signature));
    }

    function verify(bytes32 publicKey, bytes32 digest, bytes calldata signature) external view returns (bool) {
        // The call must be byte for byte what Solidity would send: selector, three head words,
        // length, and a tail padded with zeros.
        require(
            keccak256(msg.data) == keccak256(abi.encodeCall(this.verify, (publicKey, digest, signature))),
            "non-canonical call"
        );
        return keccak256(abi.encode(publicKey, digest, signature)) == expected;
    }
}

/// @dev Answers with whatever bytes it was given: a revert, a short answer, a non-bool word.
contract RawVerifier {
    bytes public answer;
    bool public fail;

    function set(bytes calldata answer_, bool fail_) external {
        answer = answer_;
        fail = fail_;
    }

    fallback() external {
        bytes memory out = answer;
        bool failing = fail;
        assembly ("memory-safe") {
            if failing { revert(add(out, 32), mload(out)) }
            return(add(out, 32), mload(out))
        }
    }
}

/// @dev Envelopes, witnesses and user operations shared by the suites.
abstract contract LeanSphincsEnvelopes is Test {
    bytes3 internal constant PROFILE = 0x4c0101;
    bytes32 internal constant KEY = keccak256("test-account-key");
    bytes32 internal constant OTHER_KEY = keccak256("another-key");
    bytes32 internal constant USER_OP_TYPEHASH = keccak256("LeanSphincsUserOperationV1(bytes32 userOpHash)");
    bytes32 internal constant KERNEL_TYPEHASH =
        keccak256("LeanSphincsKernelDigestV1(uint256 chainId,address account,bytes32 hash)");

    function _envelope(uint8 mode, bytes32 key, bytes memory witness) internal pure returns (bytes memory) {
        return abi.encodePacked(PROFILE, mode, key, witness);
    }

    function _witness(bytes32 seed) internal pure returns (bytes memory witness) {
        witness = new bytes(7740);
        for (uint256 i; i < 7740; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            assembly ("memory-safe") {
                mstore(add(add(witness, 32), i), word)
            }
        }
        // The loop's last word runs 4 bytes past the array; restore the free-memory pointer's slack.
        assembly ("memory-safe") {
            mstore(0x40, add(add(witness, 32), 7776))
        }
    }

    function _cut(bytes memory data, uint256 length) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = data[i];
        }
    }

    function _revertsEmpty(address target, bytes memory data) internal {
        (bool ok, bytes memory out) = target.call(data);
        assertFalse(ok, "malformed calldata was accepted");
        assertEq(out.length, 0);
    }

    function _op(uint256 nonce, bytes memory signature) internal view returns (PackedUserOperation memory op) {
        op.sender = address(this);
        op.nonce = nonce;
        op.callData = hex"deadbeef";
        op.signature = signature;
    }
}

/// @dev One suite, run unchanged against the solc build and the Verity build.
abstract contract LeanSphincsValidatorSuite is LeanSphincsEnvelopes {
    ExpectingVerifier internal verifier;
    address internal aggregator;
    ILeanSphincsValidator internal validator;
    ILeanSphincsValidator internal directOnly;

    function _creationCode() internal view virtual returns (bytes memory);

    function _create(address verifier_, address aggregator_) internal returns (address deployed, bytes memory data) {
        bytes memory code = bytes.concat(_creationCode(), abi.encode(verifier_, aggregator_));
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
            data := mload(0x40)
            mstore(data, returndatasize())
            returndatacopy(add(data, 32), 0, returndatasize())
            mstore(0x40, add(add(data, 32), returndatasize()))
        }
    }

    function setUp() public virtual {
        verifier = new ExpectingVerifier();
        aggregator = address(new RawVerifier());
        (address a,) = _create(address(verifier), aggregator);
        (address b,) = _create(address(verifier), address(0));
        validator = ILeanSphincsValidator(a);
        directOnly = ILeanSphincsValidator(b);
        validator.onInstall(abi.encodePacked(KEY));
        directOnly.onInstall(abi.encodePacked(KEY));
    }

    // ---- deployment ----

    function test_ConstructorStoresImmutables() public view {
        assertEq(validator.VERIFIER(), address(verifier));
        assertEq(validator.AGGREGATOR(), aggregator);
        assertEq(directOnly.AGGREGATOR(), address(0));
    }

    function test_ConstructorRejectsCodelessVerifierOrAggregator() public {
        (address a, bytes memory data) = _create(address(0xbeef), aggregator);
        assertEq(a, address(0));
        assertEq(data, abi.encodeWithSelector(ILeanSphincsValidator.InvalidConfiguration.selector));
        (a, data) = _create(address(verifier), address(0xbeef));
        assertEq(a, address(0));
        assertEq(data, abi.encodeWithSelector(ILeanSphincsValidator.InvalidConfiguration.selector));
    }

    // ---- key lifecycle ----

    function test_InstallStoresKeyAndEmits() public {
        vm.startPrank(address(0xa11ce));
        assertFalse(validator.isInitialized(address(0xa11ce)));
        vm.expectEmit(address(validator));
        emit ILeanSphincsValidator.KeyInstalled(address(0xa11ce), bytes4(0), OTHER_KEY);
        validator.onInstall(abi.encodePacked(OTHER_KEY));
        (bytes32 key, bool installed) = validator.keyOf(address(0xa11ce));
        assertEq(key, OTHER_KEY);
        assertTrue(installed);
        assertTrue(validator.isInitialized(address(0xa11ce)));
        // the other account is untouched
        (key, installed) = validator.keyOf(address(this));
        assertEq(key, KEY);
        assertTrue(installed);
    }

    function test_InstallAcceptsValueAndZeroKey() public {
        vm.deal(address(0xa11ce), 1 ether);
        vm.prank(address(0xa11ce));
        validator.onInstall{value: 1}(abi.encodePacked(bytes32(0)));
        (bytes32 key, bool installed) = validator.keyOf(address(0xa11ce));
        assertEq(key, bytes32(0));
        assertTrue(installed);
    }

    function testFuzz_InstallRejectsOtherLengths(bytes calldata data) public {
        vm.assume(data.length != 32);
        vm.prank(address(0xa11ce));
        vm.expectRevert(ILeanSphincsValidator.InvalidKeyData.selector);
        validator.onInstall(data);
    }

    function test_InstallTwiceReverts() public {
        vm.expectRevert(ILeanSphincsValidator.KeyAlreadyInstalled.selector);
        validator.onInstall(abi.encodePacked(OTHER_KEY));
    }

    function test_UninstallClearsKeyAndEmits() public {
        vm.expectEmit(address(validator));
        emit ILeanSphincsValidator.KeyRemoved(address(this), bytes4(0), KEY);
        validator.onUninstall("");
        (bytes32 key, bool installed) = validator.keyOf(address(this));
        assertEq(key, bytes32(0));
        assertFalse(installed);
        assertFalse(validator.isInitialized(address(this)));
        validator.onInstall(abi.encodePacked(OTHER_KEY));
        (key,) = validator.keyOf(address(this));
        assertEq(key, OTHER_KEY);
    }

    function test_UninstallRejectsDataAndMissingKey() public {
        vm.expectRevert(ILeanSphincsValidator.InvalidKeyData.selector);
        validator.onUninstall(hex"00");
        vm.prank(address(0xa11ce));
        vm.expectRevert(ILeanSphincsValidator.UnexpectedKey.selector);
        validator.onUninstall("");
    }

    function test_ReplaceKey() public {
        vm.expectRevert(ILeanSphincsValidator.UnexpectedKey.selector);
        validator.replaceKey(OTHER_KEY, KEY);
        vm.prank(address(0xa11ce));
        vm.expectRevert(ILeanSphincsValidator.UnexpectedKey.selector);
        validator.replaceKey(bytes32(0), KEY);

        vm.expectEmit(address(validator));
        emit ILeanSphincsValidator.KeyReplaced(address(this), bytes4(0), KEY, OTHER_KEY);
        validator.replaceKey(KEY, OTHER_KEY);
        (bytes32 key, bool installed) = validator.keyOf(address(this));
        assertEq(key, OTHER_KEY);
        assertTrue(installed);
    }

    function test_ReplaceKeyIsNotPayable() public {
        (bool ok, bytes memory data) =
            address(validator).call{value: 1}(abi.encodeCall(ILeanSphincsValidator.replaceKey, (KEY, OTHER_KEY)));
        assertFalse(ok);
        assertEq(data.length, 0);
    }

    function testFuzz_ModuleType(uint256 id) public view {
        assertEq(validator.isModuleType(id), id == 1);
    }

    // ---- validateUserOp ----

    function test_DirectSignatureIsCheckedByTheVerifier() public {
        bytes memory witness = _witness("w");
        bytes32 hash = keccak256("userOpHash");
        PackedUserOperation memory op = _op(0, _envelope(0, KEY, witness));

        // nothing expected yet: the verifier says no
        assertEq(validator.validateUserOp(op, hash), 1);

        verifier.expect(KEY, keccak256(abi.encode(USER_OP_TYPEHASH, hash)), witness);
        assertEq(validator.validateUserOp(op, hash), 0);
        assertEq(directOnly.validateUserOp(op, hash), 0);
        assertEq(validator.validateUserOp{value: 1}(op, hash), 0);
        // another hash is another digest
        assertEq(validator.validateUserOp(op, keccak256("other")), 1);
        // nonce mode 0x08 is the other direct mode
        op.nonce = uint256(0x08) << 248 | 7;
        assertEq(validator.validateUserOp(op, hash), 0);
        op.nonce = uint256(0x01) << 248;
        assertEq(validator.validateUserOp(op, hash), 1);
    }

    function test_DirectSignatureNeedsSenderInstalledKeyAndMatchingKey() public {
        bytes memory witness = _witness("w");
        bytes32 hash = keccak256("userOpHash");
        verifier.expect(KEY, keccak256(abi.encode(USER_OP_TYPEHASH, hash)), witness);
        PackedUserOperation memory op = _op(0, _envelope(0, KEY, witness));

        op.sender = address(0xa11ce);
        assertEq(validator.validateUserOp(op, hash), 1);
        op.sender = address(this);

        vm.prank(address(0xa11ce));
        assertEq(validator.validateUserOp(op, hash), 1);

        validator.replaceKey(KEY, OTHER_KEY);
        assertEq(validator.validateUserOp(op, hash), 1);
    }

    /// An account without a key holds the zero word where its key would be. An envelope
    /// naming the zero key must still be rejected: "installed" is not "key is non-zero".
    function test_UninstalledAccountIsRejectedEvenWithTheZeroKey() public {
        address account = address(0xa11ce);
        bytes memory witness = _witness("w");
        bytes32 hash = keccak256("userOpHash");
        PackedUserOperation memory op = _op(0, _envelope(0, bytes32(0), witness));
        op.sender = account;
        verifier.expect(bytes32(0), keccak256(abi.encode(USER_OP_TYPEHASH, hash)), witness);
        vm.startPrank(account);
        assertEq(validator.validateUserOp(op, hash), 1);
        op.signature = _envelope(2, bytes32(0), "");
        assertEq(validator.validateUserOp(op, hash), 1);
        op.signature = _envelope(1, bytes32(0), witness);
        assertEq(validator.validateUserOp(op, hash), 1);

        verifier.expect(bytes32(0), keccak256(abi.encode(KERNEL_TYPEHASH, block.chainid, account, hash)), witness);
        assertEq(
            validator.isValidSignatureWithSender(address(1), hash, _envelope(0, bytes32(0), witness)),
            bytes4(0xffffffff)
        );

        // once the zero key is installed, the same envelopes are that account's
        validator.onInstall(abi.encodePacked(bytes32(0)));
        assertEq(
            validator.isValidSignatureWithSender(address(1), hash, _envelope(0, bytes32(0), witness)),
            bytes4(0x1626ba7e)
        );
        assertEq(validator.validateUserOp(op, hash), uint256(uint160(aggregator)));
        // and no longer after uninstalling it
        validator.onUninstall("");
        assertEq(validator.validateUserOp(op, hash), 1);
        assertEq(
            validator.isValidSignatureWithSender(address(1), hash, _envelope(0, bytes32(0), witness)),
            bytes4(0xffffffff)
        );
    }

    /// Calldata the Solidity ABI decoder rejects must revert, not be read as something else.
    function test_MalformedUserOperationCalldataReverts() public {
        PackedUserOperation memory op = _op(0, _envelope(0, KEY, _witness("w")));
        bytes memory data = abi.encodeCall(ILeanSphincsValidator.validateUserOp, (op, bytes32(0)));
        // the struct starts at byte 68 and its head is 288 bytes
        _revertsEmpty(address(validator), _cut(data, 68 + 287));
        _revertsEmpty(address(validator), _cut(data, 68 + 32));
        // a sender with a bit set above its 160
        bytes memory dirty = bytes.concat(data);
        dirty[68 + 11] = 0x01;
        _revertsEmpty(address(validator), dirty);
        // a signature that runs one byte past the end of calldata
        _revertsEmpty(address(validator), _cut(data, data.length - 32));
        // a struct offset beyond 64 bits
        bytes memory far = bytes.concat(data);
        far[4 + 23] = 0x01;
        _revertsEmpty(address(validator), far);
        // untouched, the call is fine
        (bool ok,) = address(validator).call(data);
        assertTrue(ok);
        // a truncated head reverts even for a caller the validator would reject anyway
        vm.startPrank(address(0xa11ce));
        _revertsEmpty(address(validator), _cut(data, 68 + 287));
        _revertsEmpty(address(validator), _cut(data, 68 + 32));
        vm.stopPrank();
    }

    function test_AggregatedModesReturnTheAggregator() public {
        bytes32 hash = keccak256("userOpHash");
        PackedUserOperation memory compact = _op(0, _envelope(2, KEY, ""));
        PackedUserOperation memory original = _op(0, _envelope(1, KEY, _witness("w")));
        assertEq(validator.validateUserOp(compact, hash), uint256(uint160(aggregator)));
        assertEq(validator.validateUserOp(original, hash), uint256(uint160(aggregator)));
        assertEq(directOnly.validateUserOp(compact, hash), 1);
        assertEq(directOnly.validateUserOp(original, hash), 1);
        compact.nonce = uint256(0x08) << 248;
        assertEq(validator.validateUserOp(compact, hash), 1);
    }

    function testFuzz_CompactLengthDispatch(bytes3 profile, uint8 mode, bytes32 key, uint256 nonce, address sender)
        public
    {
        PackedUserOperation memory op = _op(nonce, abi.encodePacked(profile, mode, key));
        op.sender = sender;
        uint256 expected = 1;
        if (profile == PROFILE && mode == 2 && key == KEY && nonce >> 248 == 0 && sender == address(this)) {
            expected = uint256(uint160(aggregator));
        }
        assertEq(validator.validateUserOp(op, 0), expected);
        assertEq(directOnly.validateUserOp(op, 0), 1);
    }

    function testFuzz_MalformedEnvelopesFail(bytes calldata signature) public {
        vm.assume(signature.length != 36 && signature.length != 7776);
        assertEq(validator.validateUserOp(_op(0, signature), 0), 1);
        assertEq(validator.isValidSignatureWithSender(address(this), 0, signature), bytes4(0xffffffff));
    }

    function test_VerifierFailuresRevert() public {
        RawVerifier raw = new RawVerifier();
        (address a,) = _create(address(raw), address(0));
        ILeanSphincsValidator v = ILeanSphincsValidator(a);
        v.onInstall(abi.encodePacked(KEY));
        PackedUserOperation memory op = _op(0, _envelope(0, KEY, _witness("w")));

        raw.set(abi.encode(true), false);
        assertEq(v.validateUserOp(op, 0), 0);
        assertEq(v.isValidSignatureWithSender(address(this), 0, op.signature), bytes4(0x1626ba7e));
        raw.set(abi.encode(false), false);
        assertEq(v.validateUserOp(op, 0), 1);
        assertEq(v.isValidSignatureWithSender(address(this), 0, op.signature), bytes4(0xffffffff));

        // a revert is bubbled, byte for byte
        raw.set(abi.encodeWithSignature("Error(string)", "nope"), true);
        vm.expectRevert(bytes("nope"));
        v.validateUserOp(op, 0);
        vm.expectRevert(bytes("nope"));
        v.isValidSignatureWithSender(address(this), 0, op.signature);

        // a word that is not a bool, and a short answer, revert with no data
        raw.set(abi.encode(uint256(2)), false);
        vm.expectRevert(bytes(""));
        v.validateUserOp(op, 0);
        raw.set(hex"01", false);
        vm.expectRevert(bytes(""));
        v.validateUserOp(op, 0);
    }

    /// A verifier that answers nothing must revert, whatever is left in memory. Accounts 0 and
    /// 1 matter: their address is the last word written to scratch memory, where a careless
    /// decoder would read the "answer".
    function test_EmptyVerifierAnswerRevertsForAnyAccount() public {
        RawVerifier raw = new RawVerifier();
        (address a,) = _create(address(raw), address(0));
        ILeanSphincsValidator v = ILeanSphincsValidator(a);
        raw.set("", false);
        address[3] memory accounts = [address(0), address(1), address(0xa11ce)];
        for (uint256 i; i < accounts.length; ++i) {
            vm.startPrank(accounts[i]);
            v.onInstall(abi.encodePacked(KEY));
            PackedUserOperation memory op = _op(0, _envelope(0, KEY, _witness("w")));
            op.sender = accounts[i];
            vm.expectRevert(bytes(""));
            v.validateUserOp(op, 0);
            vm.expectRevert(bytes(""));
            v.isValidSignatureWithSender(address(this), 0, op.signature);
            vm.stopPrank();
        }
    }

    // ---- ERC-1271 ----

    function test_ERC1271DirectSignature() public {
        bytes memory witness = _witness("w");
        bytes32 hash = keccak256("message");
        bytes memory signature = _envelope(0, KEY, witness);
        assertEq(validator.isValidSignatureWithSender(address(1), hash, signature), bytes4(0xffffffff));

        verifier.expect(KEY, keccak256(abi.encode(KERNEL_TYPEHASH, block.chainid, address(this), hash)), witness);
        assertEq(validator.isValidSignatureWithSender(address(1), hash, signature), bytes4(0x1626ba7e));
        // bound to the chain, the account and the hash
        assertEq(validator.isValidSignatureWithSender(address(1), keccak256("other"), signature), bytes4(0xffffffff));
        vm.prank(address(0xa11ce));
        assertEq(validator.isValidSignatureWithSender(address(1), hash, signature), bytes4(0xffffffff));
        vm.chainId(block.chainid + 1);
        assertEq(validator.isValidSignatureWithSender(address(1), hash, signature), bytes4(0xffffffff));
    }

    function testFuzz_AggregatedModesNeverSucceedAsERC1271(bytes3 profile, uint8 mode, bytes32 key, bytes32 hash)
        public
        view
    {
        bytes memory compact = abi.encodePacked(profile, mode, key);
        assertEq(validator.isValidSignatureWithSender(address(this), hash, compact), bytes4(0xffffffff));
        vm.assume(mode != 0);
        bytes memory full = abi.encodePacked(profile, mode, key, new bytes(7740));
        assertEq(validator.isValidSignatureWithSender(address(this), hash, full), bytes4(0xffffffff));
    }
}
