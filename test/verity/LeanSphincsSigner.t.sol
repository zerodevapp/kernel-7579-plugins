// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsSigner} from "src/signers/LeanSphincsSigner.sol";
import {ILeanSphincsVerifier} from "src/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincsEnvelopes, ExpectingVerifier, RawVerifier} from "./LeanSphincsValidatorSuite.sol";
import {VerityArtifacts} from "./VerityArtifacts.sol";
import {DifferentialBase, HashVerifier} from "./DifferentialBase.sol";

interface ILeanSphincsSigner {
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
    function replaceKey(bytes4 permission, bytes32 expected, bytes32 replacement) external;
    function keyOf(address account, bytes4 permission) external view returns (bytes32, bool);
    function isModuleType(uint256 moduleTypeId) external pure returns (bool);
    function isInitialized(address account) external view returns (bool);
    function checkUserOpSignature(bytes32 id, PackedUserOperation calldata op, bytes32 userOpHash)
        external
        payable
        returns (uint256);
    function checkSignature(bytes32 id, address sender, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4);
}

/// @dev One suite, run unchanged against the solc build and the Verity build.
abstract contract LeanSphincsSignerSuite is LeanSphincsEnvelopes {
    bytes4 internal constant PERMISSION = 0x12345678;
    bytes4 internal constant OTHER_PERMISSION = 0x9abcdef0;

    ExpectingVerifier internal verifier;
    address internal aggregator;
    ILeanSphincsSigner internal signer;
    ILeanSphincsSigner internal directOnly;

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
        signer = ILeanSphincsSigner(a);
        directOnly = ILeanSphincsSigner(b);
        signer.onInstall(abi.encodePacked(PERMISSION, KEY));
        directOnly.onInstall(abi.encodePacked(PERMISSION, KEY));
    }

    // ---- deployment ----

    function test_ConstructorStoresImmutables() public view {
        assertEq(signer.VERIFIER(), address(verifier));
        assertEq(signer.AGGREGATOR(), aggregator);
        assertEq(directOnly.AGGREGATOR(), address(0));
    }

    function test_ConstructorRejectsCodelessVerifierOrAggregator() public {
        (address a, bytes memory data) = _create(address(0xbeef), aggregator);
        assertEq(a, address(0));
        assertEq(data, abi.encodeWithSelector(ILeanSphincsSigner.InvalidConfiguration.selector));
        (a, data) = _create(address(verifier), address(0xbeef));
        assertEq(a, address(0));
        assertEq(data, abi.encodeWithSelector(ILeanSphincsSigner.InvalidConfiguration.selector));
    }

    // ---- key lifecycle ----

    function test_InstallStoresKeyPerPermissionAndEmits() public {
        vm.expectEmit(address(signer));
        emit ILeanSphincsSigner.KeyInstalled(address(this), OTHER_PERMISSION, OTHER_KEY);
        signer.onInstall(abi.encodePacked(OTHER_PERMISSION, OTHER_KEY));
        (bytes32 key, bool installed) = signer.keyOf(address(this), OTHER_PERMISSION);
        assertEq(key, OTHER_KEY);
        assertTrue(installed);
        (key, installed) = signer.keyOf(address(this), PERMISSION);
        assertEq(key, KEY);
        assertTrue(installed);
        // another account has nothing under either permission
        (key, installed) = signer.keyOf(address(0xa11ce), PERMISSION);
        assertEq(key, bytes32(0));
        assertFalse(installed);
        assertFalse(signer.isInitialized(address(0xa11ce)));
    }

    function testFuzz_InstallRejectsOtherLengths(bytes calldata data) public {
        vm.assume(data.length != 36);
        vm.expectRevert(ILeanSphincsSigner.InvalidKeyData.selector);
        signer.onInstall(data);
    }

    function test_InstallTwiceReverts() public {
        vm.expectRevert(ILeanSphincsSigner.KeyAlreadyInstalled.selector);
        signer.onInstall(abi.encodePacked(PERMISSION, OTHER_KEY));
    }

    function test_InitializedCountsInstalledPermissions() public {
        assertTrue(signer.isInitialized(address(this)));
        signer.onInstall(abi.encodePacked(OTHER_PERMISSION, OTHER_KEY));
        signer.onUninstall(abi.encodePacked(PERMISSION));
        assertTrue(signer.isInitialized(address(this)));
        vm.expectEmit(address(signer));
        emit ILeanSphincsSigner.KeyRemoved(address(this), OTHER_PERMISSION, OTHER_KEY);
        signer.onUninstall(abi.encodePacked(OTHER_PERMISSION));
        assertFalse(signer.isInitialized(address(this)));
        (bytes32 key, bool installed) = signer.keyOf(address(this), OTHER_PERMISSION);
        assertEq(key, bytes32(0));
        assertFalse(installed);
    }

    function test_UninstallRejectsBadDataAndMissingKey() public {
        vm.expectRevert(ILeanSphincsSigner.InvalidKeyData.selector);
        signer.onUninstall("");
        vm.expectRevert(ILeanSphincsSigner.InvalidKeyData.selector);
        signer.onUninstall(abi.encodePacked(PERMISSION, bytes1(0)));
        vm.expectRevert(ILeanSphincsSigner.UnexpectedKey.selector);
        signer.onUninstall(abi.encodePacked(OTHER_PERMISSION));
        vm.prank(address(0xa11ce));
        vm.expectRevert(ILeanSphincsSigner.UnexpectedKey.selector);
        signer.onUninstall(abi.encodePacked(PERMISSION));
    }

    function test_ReplaceKey() public {
        vm.expectRevert(ILeanSphincsSigner.UnexpectedKey.selector);
        signer.replaceKey(PERMISSION, OTHER_KEY, KEY);
        vm.expectRevert(ILeanSphincsSigner.UnexpectedKey.selector);
        signer.replaceKey(OTHER_PERMISSION, KEY, OTHER_KEY);

        vm.expectEmit(address(signer));
        emit ILeanSphincsSigner.KeyReplaced(address(this), PERMISSION, KEY, OTHER_KEY);
        signer.replaceKey(PERMISSION, KEY, OTHER_KEY);
        (bytes32 key, bool installed) = signer.keyOf(address(this), PERMISSION);
        assertEq(key, OTHER_KEY);
        assertTrue(installed);
    }

    function test_DirtyBytes4ArgumentsRevert() public {
        // a bytes4 argument with bits set below its four bytes is not valid ABI
        bytes memory data = abi.encodeWithSelector(
            ILeanSphincsSigner.replaceKey.selector, bytes32(PERMISSION) | bytes32(uint256(1)), KEY, OTHER_KEY
        );
        (bool ok, bytes memory out) = address(signer).call(data);
        assertFalse(ok);
        assertEq(out.length, 0);
        data = abi.encodeWithSelector(
            ILeanSphincsSigner.keyOf.selector, address(this), bytes32(PERMISSION) | bytes32(uint256(1))
        );
        (ok, out) = address(signer).staticcall(data);
        assertFalse(ok);
        assertEq(out.length, 0);
    }

    function testFuzz_ModuleType(uint256 id) public view {
        assertEq(signer.isModuleType(id), id == 6);
    }

    // ---- checkUserOpSignature ----

    function test_DirectSignatureIsCheckedByTheVerifier() public {
        bytes memory witness = _witness("w");
        bytes32 hash = keccak256("userOpHash");
        PackedUserOperation memory op = _op(0, _envelope(0, KEY, witness));
        bytes32 id = bytes32(PERMISSION);

        assertEq(signer.checkUserOpSignature(id, op, hash), 1);
        verifier.expect(KEY, keccak256(abi.encode(USER_OP_TYPEHASH, hash)), witness);
        assertEq(signer.checkUserOpSignature(id, op, hash), 0);
        assertEq(directOnly.checkUserOpSignature(id, op, hash), 0);
        assertEq(signer.checkUserOpSignature{value: 1}(id, op, hash), 0);
        assertEq(signer.checkUserOpSignature(id, op, keccak256("other")), 1);
        op.nonce = uint256(0x08) << 248 | 7;
        assertEq(signer.checkUserOpSignature(id, op, hash), 0);
        op.nonce = uint256(0x01) << 248;
        assertEq(signer.checkUserOpSignature(id, op, hash), 1);
    }

    function test_DirectSignatureNeedsThePermissionsOwnKey() public {
        bytes memory witness = _witness("w");
        bytes32 hash = keccak256("userOpHash");
        verifier.expect(KEY, keccak256(abi.encode(USER_OP_TYPEHASH, hash)), witness);
        PackedUserOperation memory op = _op(0, _envelope(0, KEY, witness));

        // the key sits under PERMISSION only
        assertEq(signer.checkUserOpSignature(bytes32(OTHER_PERMISSION), op, hash), 1);
        // an id with any of its last 28 bytes set names no permission
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION) | bytes32(uint256(1)), op, hash), 1);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION) | bytes32(uint256(1) << 223), op, hash), 1);

        op.sender = address(0xa11ce);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, hash), 1);
        op.sender = address(this);
        vm.prank(address(0xa11ce));
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, hash), 1);

        signer.replaceKey(PERMISSION, KEY, OTHER_KEY);
        assertEq(signer.checkUserOpSignature(bytes32(PERMISSION), op, hash), 1);
    }

    /// A permission without a key holds the zero word where its key would be. An envelope
    /// naming the zero key must still be rejected.
    function test_UninstalledPermissionIsRejectedEvenWithTheZeroKey() public {
        bytes32 id = bytes32(OTHER_PERMISSION);
        bytes memory witness = _witness("w");
        bytes32 hash = keccak256("userOpHash");
        PackedUserOperation memory op = _op(0, _envelope(0, bytes32(0), witness));
        verifier.expect(bytes32(0), keccak256(abi.encode(USER_OP_TYPEHASH, hash)), witness);
        assertEq(signer.checkUserOpSignature(id, op, hash), 1);
        op.signature = _envelope(2, bytes32(0), "");
        assertEq(signer.checkUserOpSignature(id, op, hash), 1);

        verifier.expect(
            bytes32(0), keccak256(abi.encode(KERNEL_TYPEHASH, block.chainid, address(this), hash)), witness
        );
        bytes memory direct = _envelope(0, bytes32(0), witness);
        assertEq(signer.checkSignature(id, address(1), hash, direct), bytes4(0xffffffff));

        signer.onInstall(abi.encodePacked(OTHER_PERMISSION, bytes32(0)));
        assertEq(signer.checkSignature(id, address(1), hash, direct), bytes4(0x1626ba7e));
        assertEq(signer.checkUserOpSignature(id, op, hash), uint256(uint160(aggregator)));
        signer.onUninstall(abi.encodePacked(OTHER_PERMISSION));
        assertEq(signer.checkUserOpSignature(id, op, hash), 1);
        assertEq(signer.checkSignature(id, address(1), hash, direct), bytes4(0xffffffff));
    }

    /// Calldata the Solidity ABI decoder rejects must revert, not be read as something else.
    function test_MalformedUserOperationCalldataReverts() public {
        PackedUserOperation memory op = _op(0, _envelope(0, KEY, _witness("w")));
        bytes memory data =
            abi.encodeCall(ILeanSphincsSigner.checkUserOpSignature, (bytes32(PERMISSION), op, bytes32(0)));
        // the struct starts at byte 100 and its head is 288 bytes
        _revertsEmpty(address(signer), _cut(data, 100 + 287));
        _revertsEmpty(address(signer), _cut(data, 100 + 32));
        bytes memory dirty = bytes.concat(data);
        dirty[100 + 11] = 0x01;
        _revertsEmpty(address(signer), dirty);
        _revertsEmpty(address(signer), _cut(data, data.length - 32));
        bytes memory far = bytes.concat(data);
        far[36 + 23] = 0x01;
        _revertsEmpty(address(signer), far);
        (bool ok,) = address(signer).call(data);
        assertTrue(ok);
        // a truncated head reverts even for a caller, or an id, the signer would reject anyway
        vm.startPrank(address(0xa11ce));
        _revertsEmpty(address(signer), _cut(data, 100 + 287));
        _revertsEmpty(address(signer), _cut(data, 100 + 32));
        vm.stopPrank();
        bytes memory badId = bytes.concat(data);
        badId[4 + 31] = 0x01;
        _revertsEmpty(address(signer), _cut(badId, 100 + 287));
    }

    function test_AggregatedModesReturnTheAggregator() public {
        bytes32 id = bytes32(PERMISSION);
        PackedUserOperation memory compact = _op(0, _envelope(2, KEY, ""));
        PackedUserOperation memory original = _op(0, _envelope(1, KEY, _witness("w")));
        assertEq(signer.checkUserOpSignature(id, compact, 0), uint256(uint160(aggregator)));
        assertEq(signer.checkUserOpSignature(id, original, 0), uint256(uint160(aggregator)));
        assertEq(directOnly.checkUserOpSignature(id, compact, 0), 1);
        assertEq(directOnly.checkUserOpSignature(id, original, 0), 1);
        compact.nonce = uint256(0x08) << 248;
        assertEq(signer.checkUserOpSignature(id, compact, 0), 1);
    }

    function testFuzz_CompactLengthDispatch(
        bytes32 id,
        bytes3 profile,
        uint8 mode,
        bytes32 key,
        uint256 nonce,
        address sender
    ) public {
        PackedUserOperation memory op = _op(nonce, abi.encodePacked(profile, mode, key));
        op.sender = sender;
        uint256 expected = 1;
        if (
            id == bytes32(PERMISSION) && profile == PROFILE && mode == 2 && key == KEY && nonce >> 248 == 0
                && sender == address(this)
        ) expected = uint256(uint160(aggregator));
        assertEq(signer.checkUserOpSignature(id, op, 0), expected);
        assertEq(directOnly.checkUserOpSignature(id, op, 0), 1);
    }

    function testFuzz_MalformedEnvelopesFail(bytes calldata signature) public {
        vm.assume(signature.length != 36 && signature.length != 7776);
        bytes32 id = bytes32(PERMISSION);
        assertEq(signer.checkUserOpSignature(id, _op(0, signature), 0), 1);
        assertEq(signer.checkSignature(id, address(this), 0, signature), bytes4(0xffffffff));
    }

    function test_VerifierFailuresRevert() public {
        RawVerifier raw = new RawVerifier();
        (address a,) = _create(address(raw), address(0));
        ILeanSphincsSigner s = ILeanSphincsSigner(a);
        s.onInstall(abi.encodePacked(PERMISSION, KEY));
        bytes32 id = bytes32(PERMISSION);
        PackedUserOperation memory op = _op(0, _envelope(0, KEY, _witness("w")));

        raw.set(abi.encode(true), false);
        assertEq(s.checkUserOpSignature(id, op, 0), 0);
        assertEq(s.checkSignature(id, address(this), 0, op.signature), bytes4(0x1626ba7e));
        raw.set(abi.encode(false), false);
        assertEq(s.checkUserOpSignature(id, op, 0), 1);
        assertEq(s.checkSignature(id, address(this), 0, op.signature), bytes4(0xffffffff));

        raw.set(abi.encodeWithSignature("Error(string)", "nope"), true);
        vm.expectRevert(bytes("nope"));
        s.checkUserOpSignature(id, op, 0);
        vm.expectRevert(bytes("nope"));
        s.checkSignature(id, address(this), 0, op.signature);

        raw.set(abi.encode(uint256(2)), false);
        vm.expectRevert(bytes(""));
        s.checkUserOpSignature(id, op, 0);
        raw.set(hex"01", false);
        vm.expectRevert(bytes(""));
        s.checkUserOpSignature(id, op, 0);
    }

    /// A verifier that answers nothing must revert, whatever is left in scratch memory.
    function test_EmptyVerifierAnswerRevertsForAnyAccount() public {
        RawVerifier raw = new RawVerifier();
        (address a,) = _create(address(raw), address(0));
        ILeanSphincsSigner s = ILeanSphincsSigner(a);
        raw.set("", false);
        address[3] memory accounts = [address(0), address(1), address(0xa11ce)];
        bytes4[2] memory permissions = [bytes4(0), PERMISSION];
        for (uint256 i; i < accounts.length; ++i) {
            for (uint256 j; j < permissions.length; ++j) {
                vm.startPrank(accounts[i]);
                s.onInstall(abi.encodePacked(permissions[j], KEY));
                PackedUserOperation memory op = _op(0, _envelope(0, KEY, _witness("w")));
                op.sender = accounts[i];
                vm.expectRevert(bytes(""));
                s.checkUserOpSignature(bytes32(permissions[j]), op, 0);
                vm.expectRevert(bytes(""));
                s.checkSignature(bytes32(permissions[j]), address(this), 0, op.signature);
                vm.stopPrank();
            }
        }
    }

    // ---- ERC-1271 ----

    function test_ERC1271DirectSignature() public {
        bytes memory witness = _witness("w");
        bytes32 hash = keccak256("message");
        bytes32 id = bytes32(PERMISSION);
        bytes memory signature = _envelope(0, KEY, witness);
        assertEq(signer.checkSignature(id, address(1), hash, signature), bytes4(0xffffffff));

        verifier.expect(KEY, keccak256(abi.encode(KERNEL_TYPEHASH, block.chainid, address(this), hash)), witness);
        assertEq(signer.checkSignature(id, address(1), hash, signature), bytes4(0x1626ba7e));
        assertEq(signer.checkSignature(bytes32(OTHER_PERMISSION), address(1), hash, signature), bytes4(0xffffffff));
        assertEq(
            signer.checkSignature(id | bytes32(uint256(1)), address(1), hash, signature), bytes4(0xffffffff)
        );
        assertEq(signer.checkSignature(id, address(1), keccak256("other"), signature), bytes4(0xffffffff));
        vm.prank(address(0xa11ce));
        assertEq(signer.checkSignature(id, address(1), hash, signature), bytes4(0xffffffff));
        vm.chainId(block.chainid + 1);
        assertEq(signer.checkSignature(id, address(1), hash, signature), bytes4(0xffffffff));
    }

    function testFuzz_AggregatedModesNeverSucceedAsERC1271(bytes3 profile, uint8 mode, bytes32 key, bytes32 hash)
        public
        view
    {
        bytes32 id = bytes32(PERMISSION);
        bytes memory compact = abi.encodePacked(profile, mode, key);
        assertEq(signer.checkSignature(id, address(this), hash, compact), bytes4(0xffffffff));
        vm.assume(mode != 0);
        bytes memory full = abi.encodePacked(profile, mode, key, new bytes(7740));
        assertEq(signer.checkSignature(id, address(this), hash, full), bytes4(0xffffffff));
    }
}

contract SolcLeanSphincsSignerTest is LeanSphincsSignerSuite {
    function _creationCode() internal pure override returns (bytes memory) {
        return type(LeanSphincsSigner).creationCode;
    }
}

contract VerityLeanSphincsSignerTest is LeanSphincsSignerSuite {
    function _creationCode() internal view override returns (bytes memory) {
        return VerityArtifacts.creationCode(vm, "LeanSphincsSigner");
    }
}

/// @dev The two builds, given the same call from the same account, answer the same bytes.
contract LeanSphincsSignerDifferentialTest is DifferentialBase {
    function setUp() public {
        address hashVerifier = address(new HashVerifier());
        solc = address(new LeanSphincsSigner(ILeanSphincsVerifier(hashVerifier), hashVerifier));
        verity = _deployVerity("LeanSphincsSigner", abi.encode(hashVerifier, hashVerifier));
    }

    function _permission(uint8 roll) private pure returns (bytes4) {
        return roll % 3 == 0 ? bytes4(0) : roll % 3 == 1 ? bytes4(0x12345678) : bytes4(0xffffffff);
    }

    /// A random walk over the key lifecycle from two accounts and three permissions.
    function testFuzz_LifecycleAgrees(uint256 seed) public {
        for (uint256 step; step < 16; ++step) {
            seed = uint256(keccak256(abi.encode(seed)));
            address from = _roll(seed, 0) % 2 == 0 ? address(0xa11ce) : address(0xb0b);
            bytes4 permission = _permission(_roll(seed, 1));
            bytes32 key = bytes32(uint256(_roll(seed, 2) % 3));
            uint256 value = _roll(seed, 3) % 4 == 0 ? 1 : 0;
            uint256 action = _roll(seed, 4) % 6;
            if (action == 0 || action == 1) {
                _same(from, value, abi.encodeCall(ILeanSphincsSigner.onInstall, (abi.encodePacked(permission, key))));
            } else if (action == 2) {
                _same(from, value, abi.encodeCall(ILeanSphincsSigner.onUninstall, (abi.encodePacked(permission))));
            } else if (action == 3) {
                bytes32 other = bytes32(uint256(_roll(seed, 5) % 3));
                _same(from, value, abi.encodeCall(ILeanSphincsSigner.replaceKey, (permission, key, other)));
            } else if (action == 4) {
                bytes memory data = new bytes(_roll(seed, 5) % 44);
                _same(from, value, abi.encodeCall(ILeanSphincsSigner.onInstall, (data)));
                _same(from, value, abi.encodeCall(ILeanSphincsSigner.onUninstall, (data)));
            }
            _same(from, 0, abi.encodeCall(ILeanSphincsSigner.keyOf, (address(0xa11ce), permission)));
            _same(from, 0, abi.encodeCall(ILeanSphincsSigner.keyOf, (address(0xb0b), permission)));
            _same(from, 0, abi.encodeCall(ILeanSphincsSigner.isInitialized, (address(0xa11ce))));
            _same(from, 0, abi.encodeCall(ILeanSphincsSigner.isInitialized, (address(0xb0b))));
        }
    }

    /// Any id, envelope, nonce, sender and hash, with the key installed or not.
    function testFuzz_ValidationAgrees(
        uint256 seed,
        bytes32 id,
        bytes3 profile,
        uint8 mode,
        uint256 nonce,
        bytes32 hash,
        bytes calldata junk
    ) public {
        seed = uint256(keccak256(abi.encode(seed)));
        address account = address(0xa11ce);
        bytes4 permission = 0x12345678;
        bytes32 installedKey = bytes32(uint256(1));
        if (_roll(seed, 0) % 8 != 0) {
            _same(
                account, 0, abi.encodeCall(ILeanSphincsSigner.onInstall, (abi.encodePacked(permission, installedKey)))
            );
        }
        if (_roll(seed, 10) % 8 != 0) id = bytes32(permission);
        else if (_roll(seed, 11) % 2 == 0) id = bytes32(permission) | bytes32(uint256(1) << (_roll(seed, 12) % 224));
        bytes32 key = _roll(seed, 1) % 4 == 0 ? bytes32(uint256(_roll(seed, 13) % 2 * 2)) : installedKey;
        if (_roll(seed, 2) % 8 != 0) profile = PROFILE;
        if (_roll(seed, 3) % 8 != 0) mode = _roll(seed, 4) % 3;
        if (_roll(seed, 5) % 8 != 0) nonce = uint256(_roll(seed, 6) % 3 * 8) << 248 | (nonce >> 8);

        bytes memory signature;
        uint256 shape = _roll(seed, 7) % 8;
        if (shape < 3) signature = abi.encodePacked(profile, mode, key);
        else if (shape < 6) signature = abi.encodePacked(profile, mode, key, _witness(hash));
        else if (shape == 6) signature = abi.encodePacked(profile, mode, key, junk);
        else signature = junk;

        PackedUserOperation memory op = _op(nonce, signature);
        op.sender = _roll(seed, 8) % 8 == 0 ? address(0xb0b) : account;
        op.initCode = junk;
        op.paymasterAndData = junk;
        _same(account, _roll(seed, 9) % 2, abi.encodeCall(ILeanSphincsSigner.checkUserOpSignature, (id, op, hash)));
        _same(account, 0, abi.encodeCall(ILeanSphincsSigner.checkSignature, (id, address(7), hash, signature)));
    }

    function _calls(uint256 seed, bytes32 hash, bytes calldata junk) private view returns (bytes memory) {
        bytes4 permission = 0x12345678;
        bytes32 key = bytes32(uint256(1));
        uint256 pick = _roll(seed, 15) % 9;
        bytes memory envelope = _roll(seed, 16) % 2 == 0
            ? abi.encodePacked(PROFILE, uint8(_roll(seed, 17) % 3), key)
            : abi.encodePacked(PROFILE, uint8(_roll(seed, 17) % 3), key, _witness(hash));
        if (pick == 0) return abi.encodeCall(ILeanSphincsSigner.onInstall, (abi.encodePacked(permission, key)));
        if (pick == 1) return abi.encodeCall(ILeanSphincsSigner.onUninstall, (abi.encodePacked(permission)));
        if (pick == 2) return abi.encodeCall(ILeanSphincsSigner.replaceKey, (permission, key, hash));
        if (pick == 3) return abi.encodeCall(ILeanSphincsSigner.keyOf, (address(0xa11ce), permission));
        if (pick == 4) return abi.encodeCall(ILeanSphincsSigner.isInitialized, (address(0xa11ce)));
        if (pick == 5) return abi.encodeCall(ILeanSphincsSigner.isModuleType, (uint256(_roll(seed, 18) % 8)));
        if (pick == 6) {
            PackedUserOperation memory op = _op(uint256(_roll(seed, 18) % 3 * 8) << 248, envelope);
            op.sender = address(0xa11ce);
            op.initCode = junk;
            return abi.encodeCall(ILeanSphincsSigner.checkUserOpSignature, (bytes32(permission), op, hash));
        }
        if (pick == 7) {
            return abi.encodeCall(ILeanSphincsSigner.checkSignature, (bytes32(permission), address(7), hash, envelope));
        }
        return _roll(seed, 18) % 2 == 0
            ? abi.encodeCall(ILeanSphincsSigner.VERIFIER, ())
            : abi.encodeCall(ILeanSphincsSigner.AGGREGATOR, ());
    }

    /// Valid calls, truncated, extended or with a byte replaced, with and without a key
    /// installed and with and without value. The builds agree, except that one may revert
    /// where the other answers that validation failed (see `_sameOrRejected`).
    function testFuzz_MangledCalldataAgrees(uint256 seed, bytes32 hash, bytes calldata junk) public {
        seed = uint256(keccak256(abi.encode(seed)));
        address account = address(0xa11ce);
        if (_roll(seed, 0) % 4 != 0) {
            _same(
                account,
                0,
                abi.encodeCall(
                    ILeanSphincsSigner.onInstall, (abi.encodePacked(bytes4(0x12345678), bytes32(uint256(1))))
                )
            );
        }
        bytes memory data = _calls(seed, hash, junk);
        data = _roll(seed, 19) % 2 == 0 ? _mangle(data, seed) : _mangleHead(data, seed);
        bytes memory rejection;
        if (bytes4(data) == ILeanSphincsSigner.checkUserOpSignature.selector) rejection = abi.encode(uint256(1));
        if (bytes4(data) == ILeanSphincsSigner.checkSignature.selector) rejection = abi.encode(bytes4(0xffffffff));
        _sameOrRejected(account, _roll(seed, 23) % 4 == 0 ? 1 : 0, data, rejection);
    }

    /// Arbitrary bytes as calldata, including unknown selectors and no calldata at all.
    function testFuzz_ArbitraryCalldataAgrees(bytes calldata data, bool withValue) public {
        _same(address(0xa11ce), withValue ? 1 : 0, data);
    }
}
