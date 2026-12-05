// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincsHalmosBase} from "test/halmos/LeanSphincsHalmosBase.sol";
import {LeanSphincsEncoding as Encoding} from "src/utils/LeanSphincsEncoding.sol";

contract LeanSphincsEncodingHalmos is LeanSphincsHalmosBase {
    function decode(bytes calldata payload) external pure returns (uint8, bytes32) {
        return Encoding.decode(payload);
    }

    function unwrap(bytes calldata input, uint8 lane) external pure returns (bytes memory, uint256) {
        return Encoding.unwrap(input, lane);
    }

    function check_Envelope(bytes3 profile, uint8 mode, bytes32 key, bool fullLength) external view {
        bytes memory witness = new bytes(fullLength ? 7740 : 0);
        bytes memory payload = abi.encodePacked(profile, mode, key, witness);
        (bool ok, bytes memory result) = address(this).staticcall(abi.encodeCall(this.decode, (payload)));
        assert(ok);
        (uint8 actualMode, bytes32 actualKey) = abi.decode(result, (uint8, bytes32));
        bool canonical = profile == 0x4c0101 && (fullLength ? mode <= 1 : mode == 2);
        assert(actualMode == (canonical ? mode : 255));
        assert(actualKey == (canonical ? key : bytes32(0)));
    }

    function check_CompactEncoder(bytes32 key) external view {
        bytes memory compact = Encoding.compact(key);
        assert(compact.length == 36 && bytes4(compact) == 0x4c010102);
        (uint8 mode, bytes32 recovered) = this.decode(compact);
        assert(mode == 2 && recovered == key);
    }

    function check_CanonicalWrapperAndLane(bytes32 firstPolicy, bytes1 secondPolicy, bytes32 key, uint8 lane) external {
        bytes[] memory parts = new bytes[](3);
        parts[0] = abi.encodePacked(firstPolicy);
        parts[1] = abi.encodePacked(secondPolicy);
        parts[2] = abi.encodePacked(bytes4(0x4c010102), key);
        bytes memory wrapped = abi.encode(parts);
        if (lane == 1) {
            _expectRevert(
                address(this), abi.encodeCall(this.unwrap, (wrapped, lane)), Encoding.InvalidPermissionWrapper.selector
            );
        } else {
            _assertUnwrap(wrapped, lane, parts[2], 3);
        }
        if (lane == 2) {
            _expectRevert(
                address(this), abi.encodeCall(this.unwrap, (parts[2], lane)), Encoding.InvalidPermissionWrapper.selector
            );
        } else {
            _assertUnwrap(parts[2], lane, parts[2], 0);
        }
    }

    function check_WrapperOffsetAndPadding(uint256 outerOffset, uint256 itemOffset, bytes28 padding, bytes32 word)
        external
    {
        // One 36-byte array element, with independently symbolic offsets and tail padding.
        bytes memory wrapped =
            abi.encodePacked(outerOffset, uint256(1), itemOffset, uint256(36), word, bytes4(0), padding);
        if (outerOffset == 32 && itemOffset == 32 && padding == 0) {
            _assertUnwrap(wrapped, 2, abi.encodePacked(word, bytes4(0)), 1);
        } else {
            _expectRevert(
                address(this), abi.encodeCall(this.unwrap, (wrapped, 2)), Encoding.InvalidPermissionWrapper.selector
            );
        }
    }

    function _assertUnwrap(bytes memory input, uint8 lane, bytes memory expected, uint256 count) private view {
        (bool ok, bytes memory result) = address(this).staticcall(abi.encodeCall(this.unwrap, (input, lane)));
        assert(ok);
        (bytes memory payload, uint256 parts) = abi.decode(result, (bytes, uint256));
        assert(parts == count && payload.length == expected.length && keccak256(payload) == keccak256(expected));
    }
}
