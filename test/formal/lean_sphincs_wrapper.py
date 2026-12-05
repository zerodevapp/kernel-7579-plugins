"""Inductive proof of canonical permission signature parsing across 1..32 parts."""

import argparse
import json
from pathlib import Path

import z3

from lean_sphincs_arithmetic import named, prove
from lean_sphincs_source import source_layout


SOURCE = "src/utils/LeanSphincsEncoding.sol"
PROFILE = 0x4C0101
MAX_PARTS = 32
MAX_BYTES = 64 * 1024


def require_source_layout(artifact):
    contract, check = source_layout(artifact, SOURCE, "LeanSphincsEncoding")
    check(named(contract["nodes"], "PROFILE"), "bytes3 internal constant PROFILE = 0x4c0101")
    check(named(contract["nodes"], "MAX_PERMISSION_PARTS"), "uint256 internal constant MAX_PERMISSION_PARTS = 32")
    check(named(contract["nodes"], "MAX_PERMISSION_BYTES"), "uint256 internal constant MAX_PERMISSION_BYTES = 64 * 1024")
    check(named(contract["nodes"], "_word"), """
        function _word(bytes calldata data, uint256 offset) private pure returns (uint256 result) {
            assembly ("memory-safe") { result := calldataload(add(data.offset, offset)) }
        }
    """)
    check(named(contract["nodes"], "unwrap"), """
        function unwrap(bytes calldata signature, uint8 validationType)
            internal pure returns (bytes calldata payload, uint256 parts)
        {
            if (validationType != 2 && signature.length >= 3 && bytes3(signature[:3]) == PROFILE) {
                return (signature, 0);
            }
            if (validationType == 1 || signature.length < 96 || signature.length > MAX_PERMISSION_BYTES
                || _word(signature, 0) != 32) revert InvalidPermissionWrapper();
            parts = _word(signature, 32);
            if (parts == 0 || parts > MAX_PERMISSION_PARTS) revert InvalidPermissionWrapper();
            payload = signature[:0];
            uint256 tail = 64 + 32 * parts;
            for (uint256 i; i < parts; ++i) {
                if (tail + 32 > signature.length || _word(signature, 64 + 32 * i) != tail - 64) {
                    revert InvalidPermissionWrapper();
                }
                uint256 length = _word(signature, tail);
                tail += 32;
                if (length > signature.length - tail) revert InvalidPermissionWrapper();
                payload = signature[tail:tail + length];
                tail += length;
                uint256 padding = (32 - (length & 31)) & 31;
                if (tail + padding > signature.length) revert InvalidPermissionWrapper();
                if (padding != 0 && (_word(signature, tail) >> (8 * (32 - padding))) != 0) {
                    revert InvalidPermissionWrapper();
                }
                tail += padding;
            }
            if (tail != signature.length) revert InvalidPermissionWrapper();
        }
    """)


def prove_lane_dispatch():
    lane, size, count = z3.Ints("lane size count")
    first_word = z3.BitVec("head_word", 256)
    profile = z3.Extract(255, 232, first_word) == PROFILE
    bare = z3.And(lane != 2, size >= 3, profile)
    wrapped = z3.And(lane != 1, size >= 96, size <= MAX_BYTES, first_word == 32, 1 <= count, count <= MAX_PARTS)
    prove("bare signatures and canonical array headers are disjoint", z3.Not(z3.And(bare, wrapped)))
    prove("explicit validator lane takes only bare envelopes", z3.Not(wrapped), lane == 1)
    prove("explicit permission lane takes only wrappers", z3.Not(bare), lane == 2)


def prove_padding():
    length, data = z3.BitVecs("length_word padding_word", 256)
    pad = (32 - (length & 31)) & 31
    prove("actual padding is the smallest aligned extension", z3.And(z3.ULE(pad, 31), ((length + pad) & 31) == 0))

    # CALLDATALOAD reads 32 bytes, but only the padding prefix contributes.
    for size in range(1, 32):
        check = z3.LShR(data, 8 * (32 - size)) == 0
        prove(f"only the {size} padding bytes must be zero", check == (z3.Extract(255, 256 - 8 * size, data) == 0))


def prove_wrapper_induction():
    size, count, i, tail, offset, length, pad = z3.Ints("size count i tail offset length pad")
    padding_zero = z3.Bool("padding_zero")
    first_tail = 64 + 32 * count
    head_word = 64 + 32 * i
    data_start = tail + 32
    data_end = data_start + length
    next_tail = data_end + pad
    bounds = (96 <= size, size <= MAX_BYTES, 1 <= count, count <= MAX_PARTS)
    invariant = (0 <= i, i <= count, first_tail <= tail, tail <= MAX_BYTES, tail % 32 == 0, z3.Or(i == 0, tail <= size))
    step = (*bounds, *invariant, i < count, 0 <= length)

    prove("first tail is the end of the complete offset table", z3.And(96 <= first_tail, first_tail <= 1088), *bounds)
    prove("first tail fits space and aligns", z3.And(first_tail <= MAX_BYTES, first_tail % 32 == 0), *bounds)
    prove("part header arithmetic fits uint256", z3.And(64 <= head_word, head_word + 32 <= first_tail, data_start <= MAX_BYTES + 32), *step)
    prove("only in-bounds head and length words can be read", z3.And(head_word + 32 <= size, 0 <= tail, data_start <= size),
          *step, data_start <= size)
    prove("length check implies a valid Solidity slice and no checked addition overflow",
          z3.And(0 <= data_start, data_start <= data_end, data_end <= size), *step, data_start <= size, length <= size - data_start)

    # The bit-vector lemma proves that pad lies below 32 and aligns the sum.
    # Here we use those facts to relate the guards to a rounded ABI length.
    rounded = ((length + 31) / 32) * 32
    pad_facts = (0 <= pad, pad < 32, (length + pad) % 32 == 0)
    prove("unique aligned extension equals ABI rounding", length + pad == rounded, *pad_facts, 0 <= length)

    accepts = z3.And(data_start <= size, offset == tail - 64, length <= size - data_start,
                     next_tail <= size, z3.Or(pad == 0, padding_zero))
    canonical = z3.And(64 + offset == tail, data_start + rounded <= size,
                       z3.Or(rounded == length, padding_zero))
    prove("single parser step accepts exactly one canonical ABI tail", accepts == canonical, *step, *pad_facts)
    prove("accepted tail advances without gaps or overlap", next_tail == data_start + rounded, *step, *pad_facts, accepts)
    prove("successful step preserves the invariant and decreases remaining parts",
          z3.And(0 <= i + 1, i + 1 <= count, 0 <= count - (i + 1), count - (i + 1) < count - i,
                 first_tail <= next_tail, tail < next_tail, next_tail <= size, next_tail % 32 == 0),
          *step, *pad_facts, accepts)
    prove("last slice is in the final tail and contains no padding",
          z3.And(data_start == tail + 32, data_end - data_start == length, data_end <= next_tail),
          *step, *pad_facts, accepts, i + 1 == count)
    prove("final check rejects exactly an unread suffix", (tail != size) == (tail < size), *bounds, *invariant, i == count)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, nargs="?", default=Path("out/LeanSphincsEncoding.sol/LeanSphincsEncoding.json"))
    args = parser.parse_args()
    require_source_layout(json.loads(args.artifact.read_text()))
    prove_lane_dispatch()
    prove_padding()
    prove_wrapper_induction()
    print("Proved canonical wrapper parsing and final-element slicing by induction for 1..32 parts.")


if __name__ == "__main__":
    main()
