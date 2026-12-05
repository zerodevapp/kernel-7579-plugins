// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {ExpectingVerifier, ILeanSphincsValidator} from "./LeanSphincsValidatorSuite.sol";
import {ILeanSphincsSigner} from "./LeanSphincsSigner.t.sol";
import {VerityArtifacts} from "./VerityArtifacts.sol";

/// @dev Drives the Verity builds through random installs, replacements and removals from a
/// few accounts, and keeps its own record of what each account should hold.
contract LifecycleHandler is Test {
    ILeanSphincsValidator public immutable VALIDATOR;
    ILeanSphincsSigner public immutable SIGNER;

    address[3] public accounts = [address(0xa11ce), address(0xb0b), address(0xca11)];
    bytes4[3] public permissions = [bytes4(0), bytes4(0x12345678), bytes4(0xffffffff)];

    mapping(address => bool) public validatorInstalled;
    mapping(address => bytes32) public validatorKey;
    mapping(address => mapping(bytes4 => bool)) public signerInstalled;
    mapping(address => mapping(bytes4 => bytes32)) public signerKey;
    mapping(address => uint256) public signerCount;
    uint256 public calls;
    uint256 public reverts;

    constructor(ILeanSphincsValidator validator, ILeanSphincsSigner signer) {
        VALIDATOR = validator;
        SIGNER = signer;
    }

    function _try(address from, address target, bytes memory data) private returns (bool ok) {
        ++calls;
        vm.prank(from);
        (ok,) = target.call(data);
        if (!ok) ++reverts;
    }

    function validatorInstall(uint256 who, bytes32 key) external {
        address a = accounts[who % 3];
        bool ok = _try(a, address(VALIDATOR), abi.encodeCall(ILeanSphincsValidator.onInstall, (abi.encodePacked(key))));
        assertEq(ok, !validatorInstalled[a], "install succeeds exactly when nothing is installed");
        if (ok) (validatorInstalled[a], validatorKey[a]) = (true, key);
    }

    function validatorReplace(uint256 who, bool guessRight, bytes32 wrong, bytes32 replacement) external {
        address a = accounts[who % 3];
        bytes32 expected = guessRight ? validatorKey[a] : wrong;
        bool ok =
            _try(a, address(VALIDATOR), abi.encodeCall(ILeanSphincsValidator.replaceKey, (expected, replacement)));
        assertEq(ok, validatorInstalled[a] && expected == validatorKey[a], "replace needs the installed key");
        if (ok) validatorKey[a] = replacement;
    }

    function validatorUninstall(uint256 who) external {
        address a = accounts[who % 3];
        bool ok = _try(a, address(VALIDATOR), abi.encodeCall(ILeanSphincsValidator.onUninstall, ("")));
        assertEq(ok, validatorInstalled[a], "uninstall succeeds exactly when a key is installed");
        if (ok) (validatorInstalled[a], validatorKey[a]) = (false, bytes32(0));
    }

    function signerInstall(uint256 who, uint256 which, bytes32 key) external {
        address a = accounts[who % 3];
        bytes4 p = permissions[which % 3];
        bool ok = _try(a, address(SIGNER), abi.encodeCall(ILeanSphincsSigner.onInstall, (abi.encodePacked(p, key))));
        assertEq(ok, !signerInstalled[a][p], "install succeeds exactly when nothing is installed");
        if (ok) {
            (signerInstalled[a][p], signerKey[a][p]) = (true, key);
            ++signerCount[a];
        }
    }

    function signerReplace(uint256 who, uint256 which, bool guessRight, bytes32 wrong, bytes32 replacement) external {
        address a = accounts[who % 3];
        bytes4 p = permissions[which % 3];
        bytes32 expected = guessRight ? signerKey[a][p] : wrong;
        bool ok = _try(a, address(SIGNER), abi.encodeCall(ILeanSphincsSigner.replaceKey, (p, expected, replacement)));
        assertEq(ok, signerInstalled[a][p] && expected == signerKey[a][p], "replace needs the installed key");
        if (ok) signerKey[a][p] = replacement;
    }

    function signerUninstall(uint256 who, uint256 which) external {
        address a = accounts[who % 3];
        bytes4 p = permissions[which % 3];
        bool ok = _try(a, address(SIGNER), abi.encodeCall(ILeanSphincsSigner.onUninstall, (abi.encodePacked(p))));
        assertEq(ok, signerInstalled[a][p], "uninstall succeeds exactly when a key is installed");
        if (ok) {
            (signerInstalled[a][p], signerKey[a][p]) = (false, bytes32(0));
            --signerCount[a];
        }
    }
}

/// @dev After any sequence of lifecycle calls, the Verity builds hold exactly what the record
/// says: each account's key and flag, per permission for the signer, and `isInitialized` is
/// "at least one key installed".
contract VerityLeanSphincsInvariantTest is Test {
    LifecycleHandler internal handler;
    ILeanSphincsValidator internal validator;
    ILeanSphincsSigner internal signer;

    function _deploy(string memory name, address verifier) private returns (address deployed) {
        bytes memory code = bytes.concat(VerityArtifacts.creationCode(vm, name), abi.encode(verifier, address(0)));
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        require(deployed != address(0), "deployment failed");
    }

    function setUp() public {
        address verifier = address(new ExpectingVerifier());
        validator = ILeanSphincsValidator(_deploy("LeanSphincsValidator", verifier));
        signer = ILeanSphincsSigner(_deploy("LeanSphincsSigner", verifier));
        handler = new LifecycleHandler(validator, signer);
        targetContract(address(handler));
    }

    function invariant_StorageMatchesTheRecord() public view {
        for (uint256 i; i < 3; ++i) {
            address a = handler.accounts(i);
            (bytes32 key, bool installed) = validator.keyOf(a);
            assertEq(installed, handler.validatorInstalled(a));
            assertEq(key, handler.validatorKey(a));
            assertEq(validator.isInitialized(a), installed);

            uint256 count;
            for (uint256 j; j < 3; ++j) {
                bytes4 p = handler.permissions(j);
                (key, installed) = signer.keyOf(a, p);
                assertEq(installed, handler.signerInstalled(a, p));
                assertEq(key, handler.signerKey(a, p));
                if (installed) ++count;
            }
            assertEq(count, handler.signerCount(a));
            assertEq(signer.isInitialized(a), count != 0);
        }
    }

    function invariant_ModulesHoldNoEther() public view {
        assertEq(address(validator).balance, 0);
        assertEq(address(signer).balance, 0);
    }
}
