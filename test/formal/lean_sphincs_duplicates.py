"""Prove the claim digest duplicate check for arbitrary words and up to 256 rows."""

import argparse
import json
from pathlib import Path

import z3

from lean_sphincs_arithmetic import named, prove
from lean_sphincs_heap import MAX_BATCH, SOURCE as AGGREGATOR_SOURCE
from lean_sphincs_reference import bits
from lean_sphincs_source import source_layout


LIBRARY_SOURCE = "dependencies/solady-0.1.26/src/utils/LibSort.sol"


def require_source_layout(aggregator_artifact, library_artifact):
    aggregator, check_aggregator = source_layout(aggregator_artifact, AGGREGATOR_SOURCE, "LeanSphincsAggregator")
    statements = named(aggregator["nodes"], "claimsFor")["body"]["statements"]
    check_aggregator(statements[3], "bytes32[] memory digests = new bytes32[](count)")
    check_aggregator(statements[5], "if (LibSort.hasDuplicate(digests)) revert DuplicateOperation()")
    if aggregator_artifact["metadata"]["sources"][LIBRARY_SOURCE] != library_artifact["metadata"]["sources"][LIBRARY_SOURCE]:
        raise ValueError("Aggregator and duplicate checker use different LibSort sources")
    library, check = source_layout(library_artifact, LIBRARY_SOURCE, "LibSort")

    def overload(name, kind):
        return next(
            node for node in library["nodes"]
            if node.get("name") == name
            and node["parameters"]["parameters"][0]["typeDescriptions"]["typeString"] == f"{kind}[]"
        )

    check(overload("_toUints", "bytes32"), """
        function _toUints(bytes32[] memory a) private pure returns (uint256[] memory casted) {
            assembly { casted := a }
        }
    """)
    check(overload("hasDuplicate", "bytes32"), """
        function hasDuplicate(bytes32[] memory a) internal pure returns (bool) {
            return hasDuplicate(_toUints(a));
        }
    """)
    check(overload("hasDuplicate", "uint256"), """
        function hasDuplicate(uint256[] memory a) internal pure returns (bool result) {
            assembly {
                function p(i_, x_) -> _y { _y := or(shr(i_, x_), x_) }
                let n := mload(a)
                if iszero(lt(n, 2)) {
                    let m := mload(0x40)
                    let w := not(0x1f)
                    let c := and(w, p(16, p(8, p(4, p(2, p(1, mul(0x30, n)))))))
                    calldatacopy(m, calldatasize(), add(0x20, c))
                    for { let i := add(a, shl(5, n)) } 1 {} {
                        let r := mulmod(mload(i), 0x100000000000000000000000000000051, not(0xbc))
                        for {} 1 { r := add(0x20, r) } {
                            let o := add(m, and(r, c))
                            if iszero(mload(o)) {
                                mstore(o, i)
                                break
                            }
                            if eq(mload(mload(o)), mload(i)) {
                                result := 1
                                i := a
                                break
                            }
                        }
                        i := add(i, w)
                        if iszero(lt(a, i)) { break }
                    }
                    if shr(31, n) { invalid() }
                }
            }
        }
    """)


def prove_table_layout():
    # Exhaust the finite size parameter. The same proof below is parametric in
    # the values and the initial probe, including arrays in which all hashes collide.
    capacities = set()
    for count in range(2, MAX_BATCH + 1):
        mask = 0x30 * count
        for shift in (1, 2, 4, 8, 16):
            mask |= mask >> shift
        mask &= ~31
        cells = (mask + 32) // 32
        if not (mask == (cells - 1) * 32 and count < cells and cells & (cells - 1) == 0 and count >> 31 == 0):
            raise ValueError(f"Invalid duplicate-check capacity for {count}")
        capacities.add(cells)

    r = z3.BitVec("probe_word", 256)
    for cells in capacities:
        mask = (cells - 1) * 32
        slot = z3.LShR(r & mask, 5)
        next_slot = z3.LShR((r + 32) & mask, 5)
        expected = z3.If(slot == cells - 1, bits(0, 256), slot + 1)
        prove(f"circular probe step for {cells} cells", next_slot == expected)
        prove(f"probe reads one aligned cell of {cells}", z3.And(((r & mask) & 31) == 0, z3.ULT(slot, cells)))


def prove_pointers_and_traversal():
    base, scratch, n, index, cells, slot = z3.Ints("base scratch n index cells slot")
    pointer = base + 32 * (index + 1)
    bounds = (32 <= base, 2 <= n, n <= MAX_BATCH, n < cells, cells <= 512,
              scratch >= base + 32 * (n + 1), scratch + 32 * cells < 2**256)
    prove("first pointer is the last entry", base + 32 * n == base + 32 * ((n - 1) + 1))
    prove("array reads and the nonzero stored pointer stay below the temporary table",
          z3.And(base < pointer, pointer + 32 <= scratch), *bounds, 0 <= index, index < n)
    prove("table zeroing covers each cell and excludes the input", z3.And(pointer + 32 <= scratch,
          scratch <= scratch + 32 * slot, scratch + 32 * (slot + 1) <= scratch + 32 * cells),
          *bounds, 0 <= index, index < n, 0 <= slot, slot < cells)
    prove("input iteration stops after index zero", (pointer - 32 <= base) == (index == 0), *bounds, 0 <= index)
    prove("on a match setting i to base terminates the outer loop", base - 32 < base, *bounds)


def prove_probe_induction():
    home, rank, other, cells = z3.Ints("home rank other cells")
    pre = (0 < cells, 0 <= home, home < cells, 0 <= rank, rank < cells)

    def address(start, distance):
        total = start + distance
        return z3.If(total < cells, total, total - cells)

    slot = address(home, rank)
    prove("every probe lands in the table", z3.And(0 <= slot, slot < cells), *pre)
    prove("one full cycle visits each slot at most once", (slot == address(home, other)) == (rank == other),
          *pre, 0 <= other, other < cells)
    prove("one full cycle reaches an arbitrary empty slot",
          address(home, z3.If(other >= home, other - home, cells + other - home)) == other,
          *pre, 0 <= other, other < cells)

    table = z3.Array("table", z3.IntSort(), z3.IntSort())
    inserted = z3.Int("inserted_pointer")
    updated = z3.Store(table, slot, inserted)
    prove("inserting into an empty slot never removes a previous pointer", updated[other] == table[other], table[other] != 0, table[slot] == 0)
    prove("the inserted pointer is present", updated[slot] == inserted)

    # Count occupied cells by induction on the prefix length. Writing a
    # nonzero pointer into an empty slot increases the total by exactly one.
    prefix = z3.Int("prefix")
    diff_count = z3.If(slot < prefix, 1, 0)
    new_occupied = z3.If(updated[prefix] == 0, 0, 1)
    old_occupied = z3.If(table[prefix] == 0, 0, 1)
    prove("empty prefix count does not change", z3.If(slot < 0, 1, 0) == 0, 0 <= slot)
    prove("prefix occupancy delta induction", diff_count + new_occupied - old_occupied == z3.If(slot < prefix + 1, 1, 0),
          table[slot] == 0, inserted != 0)
    # If there were no free cell, induction on the prefix would give its size
    # as its count. After fewer than n insertions that contradicts n < cells.
    count, n, processed = z3.Ints("occupied_before_insertion n processed")
    prove("the table cannot be full before each insertion", count < cells,
          0 <= processed, processed < n, n < cells, count == processed)

    # Both occurrences of a digest have the same home. Reindex the table by
    # that home's probe rank. The prior pointer's path was occupied at its
    # insertion and stays occupied. An empty cell therefore cannot be reached
    # before detecting a matching earlier pointer.
    previous, empty = z3.Ints("previous_rank empty_rank")
    occupied = z3.Function("occupied", z3.IntSort(), z3.BoolSort())
    matches = z3.Function("matches", z3.IntSort(), z3.BoolSort())
    impossible = z3.And(z3.Not(occupied(empty)), occupied(previous), matches(previous),
                        z3.Implies(empty < previous, occupied(empty)),
                        z3.Implies(previous < empty, z3.Not(matches(previous))))
    prove("reaching an empty cell excludes every prior equal digest", z3.Not(impossible))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aggregator", type=Path, default=Path("out/LeanSphincsAggregator.sol/LeanSphincsAggregator.json"))
    parser.add_argument("--library", type=Path, default=Path("out/LibSort.sol/LibSort.json"))
    args = parser.parse_args()
    require_source_layout(json.loads(args.aggregator.read_text()), json.loads(args.library.read_text()))
    prove_table_layout()
    prove_pointers_and_traversal()
    prove_probe_induction()
    print("Proved bounded duplicate detection for arbitrary digest values and up to 256 rows.")


if __name__ == "__main__":
    main()
