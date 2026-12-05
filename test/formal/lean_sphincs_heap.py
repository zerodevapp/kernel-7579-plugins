"""Inductive heap-sort obligations for LeanSphincsAggregator's claim array."""

import argparse
import json
from pathlib import Path

import z3

from lean_sphincs_arithmetic import named, prove
from lean_sphincs_source import source_layout


SOURCE = "src/aggregators/LeanSphincsAggregator.sol"
MAX_BATCH = 256


def require_source_layout(artifact):
    """Bind the transition model to the reviewed Solidity fragments.

    Use compiler source spans so a same-named fragment elsewhere cannot satisfy
    the check. Comments and formatting have no effect on the linkage.
    """
    contract, check = source_layout(artifact, SOURCE, "LeanSphincsAggregator")
    count = named(contract["nodes"], "MAX_BATCH")
    if not count["constant"] or count["value"]["value"] != str(MAX_BATCH):
        raise ValueError("Heap proof batch limit changed")
    body = named(contract["nodes"], "claimsFor")["body"]["statements"]
    if len(body) != 10:
        raise ValueError("The claimsFor statement layout changed")
    check(body[0], "uint256 count = userOps.length")
    check(body[1], "if (count == 0 || count > MAX_BATCH) revert InvalidBatch()")
    check(body[2], "Claim[] memory claims = new Claim[](count)")
    check(body[4], """
        for (uint256 i; i < count; ++i) {
            PackedUserOperation calldata op = userOps[i];
            (bytes calldata payload,) = Encoding.unwrap(op.signature, _validationType(op));
            (uint8 mode, bytes32 publicKey) = Encoding.decode(payload);
            if (mode != Encoding.COMPACT) revert InvalidEnvelope();
            bytes32 digest = Encoding.userOpDigest(ENTRY_POINT.getUserOpHash(op));
            digests[i] = digest;
            claims[i] = Claim(publicKey, digest);
        }
    """)
    check(body[6], """
        for (uint256 i = count / 2; i > 0; --i) {
            _siftDown(claims, i - 1, count);
        }
    """)
    check(body[7], """
        for (uint256 end = count - 1; end > 0; --end) {
            (claims[0], claims[end]) = (claims[end], claims[0]);
            _siftDown(claims, 0, end);
        }
    """)
    check(body[8], "statement = new bytes(64 * count)")
    check(body[9], """
        for (uint256 i; i < count; ++i) {
            bytes32 publicKey = claims[i].publicKey;
            bytes32 digest = claims[i].digest;
            assembly ("memory-safe") {
                let record := add(add(statement, 32), mul(i, 64))
                mstore(record, publicKey)
                mstore(add(record, 32), digest)
            }
        }
    """)
    check(named(contract["nodes"], "_siftDown"), """
        function _siftDown(Claim[] memory claims, uint256 parent, uint256 end) private pure {
            for (uint256 child = 2 * parent + 1; child < end; child = 2 * parent + 1) {
                if (child + 1 < end && _less(claims[child], claims[child + 1])) ++child;
                if (!_less(claims[parent], claims[child])) return;
                (claims[parent], claims[child]) = (claims[child], claims[parent]);
                parent = child;
            }
        }
    """)
    check(named(contract["nodes"], "_less"), """
        function _less(Claim memory a, Claim memory b) private pure returns (bool) {
            return a.publicKey == b.publicKey ? a.digest < b.digest : a.publicKey < b.publicKey;
        }
    """)


def parent(index):
    return (index - 1) / 2  # EVM unsigned division has this meaning for positive child indices.


def swap(values, left, right):
    return z3.Store(z3.Store(values, left, values[right]), right, values[left])


def swapped_index(index, left, right):
    return z3.If(index == left, right, z3.If(index == right, left, index))


def heap_edge(values, start, end, hole, child):
    """Instance at an arbitrary child of the invariant quantified over children."""
    up = parent(child)
    return z3.Implies(z3.And(0 < child, child < end, start <= up, up != hole), values[up] >= values[child])


def cross_edge(values, start, end, hole, child):
    """The hole's incoming edge still holds if a child is moved into the hole."""
    crosses_hole = z3.And(hole != start, 0 < child, child < end, parent(child) == hole)
    return z3.Implies(crosses_hole, values[parent(hole)] >= values[child])


def prove_swap():
    start, end, left, right, index = z3.Ints("start end left right index")
    values = z3.Array("values", z3.IntSort(), z3.IntSort())
    origin = swapped_index(index, left, right)
    allowed = (start <= left, left < end, start <= right, right < end)
    prove("swap maps every output row to its input row", swap(values, left, right)[index] == values[origin])
    prove("swap is an involution", swapped_index(origin, left, right) == index)
    prove("swap stays inside its range", z3.And(start <= origin, origin < end), *allowed, start <= index, index < end)
    prove("swap leaves other rows unchanged", origin == index, *allowed, z3.Or(index < start, index >= end))


def prove_sift():
    start, hole, end, child = z3.Ints("start hole end child")
    values = z3.Array("values", z3.IntSort(), z3.IntSort())
    left = 2 * hole + 1
    right = left + 1
    chosen = z3.If(z3.And(right < end, values[left] < values[right]), right, left)
    after = swap(values, hole, chosen)
    bounds = (0 <= start, start <= hole, hole < end, end <= MAX_BATCH)

    prove("sift starts with a vacuous cross-edge property", cross_edge(values, start, end, start, child))
    prove("sift child arithmetic fits uint256", z3.And(1 <= left, right <= 2 * MAX_BATCH), *bounds)
    prove("sift selects a child and decreases its rank", z3.And(hole < chosen, chosen < end, parent(chosen) == hole),
          *bounds, left < end)
    prove("selected child is maximal", values[child] <= values[chosen],
          *bounds, left < end, 0 < child, child < end, parent(child) == hole)

    # The invariant is universal in `child`. Each step below instantiates it
    # only at the arbitrary edge being proved or at the selected child.
    pre_edge = heap_edge(values, start, end, hole, child)
    prove("sift exit with no children restores every edge", heap_edge(values, start, end, -1, child),
          *bounds, end <= left, pre_edge)
    prove("sift exit with ordered children restores every edge", heap_edge(values, start, end, -1, child),
          *bounds, left < end, values[hole] >= values[chosen], pre_edge)
    swapped = (*bounds, left < end, values[hole] < values[chosen], pre_edge, cross_edge(values, start, end, hole, chosen))
    prove("sift swap preserves edges outside the new hole", heap_edge(after, start, end, chosen, child), *swapped)
    prove("sift swap preserves cross edges at the new hole", cross_edge(after, start, end, chosen, child), *swapped)


def prove_heap_build():
    n, i, child = z3.Ints("n i child")
    values = z3.Array("unsorted", z3.IntSort(), z3.IntSort())
    # Nodes at or above floor(n/2) in index order are leaves. Starting the
    # bottom-up loop there establishes the invariant without assumptions on values.
    prove("heap build begins with only leaf parents", heap_edge(values, n / 2, n, -1, child), 1 <= n, n <= MAX_BATCH)
    prove("heap build invariant initializes a sift at i-1", heap_edge(values, i - 1, n, i - 1, child),
          0 < i, i <= n / 2, heap_edge(values, i, n, -1, child))
    prove("heap build rank and index bounds", z3.And(0 <= i - 1, i - 1 < i, i - 1 < n), 0 < i, i <= n / 2, n <= MAX_BATCH)


def ordered_suffix(values, end, n, i, j):
    return z3.Implies(z3.And(end <= i, i < j, j < n), values[i] <= values[j])


def prefix_below_suffix(values, end, n, i, j):
    return z3.Implies(z3.And(0 <= i, i < end, end <= j, j < n), values[i] <= values[j])


def prove_heap_extraction():
    n, end, i, j = z3.Ints("n end i j")
    values = z3.Array("heap", z3.IntSort(), z3.IntSort())
    pre = (1 < end, end <= n, n <= MAX_BATCH)
    last = end - 1
    after = swap(values, 0, last)

    # Well-founded induction on i proves root maximality: the parent is a
    # smaller index and the heap edge orders its value above its child's value.
    prove("heap root is maximal at index zero", values[0] <= values[0])
    prove("heap parent induction uses a smaller index", z3.And(0 <= parent(i), parent(i) < i), 0 < i)
    prove("heap root maximality extends to every child", values[i] <= values[0],
          0 < i, i < end, values[parent(i)] <= values[0], heap_edge(values, 0, end, -1, i))

    prove("extract initializes suffix order", ordered_suffix(values, n, n, i, j))
    prove("extract initializes prefix separation", prefix_below_suffix(values, n, n, i, j))
    prove("extract decrements heap size", z3.And(0 < last, last < end), *pre)
    prove("extract root swap makes a sift hole", heap_edge(after, 0, last, 0, i),
          *pre, heap_edge(values, 0, end, -1, i))
    prove("extract extends the sorted suffix by the root", ordered_suffix(after, last, n, i, j),
          *pre, ordered_suffix(values, end, n, i, j), prefix_below_suffix(values, end, n, 0, j))
    origin = swapped_index(i, 0, last)
    prove("extract moves only old heap rows into the new heap", z3.And(0 <= origin, origin < end),
          *pre, 0 <= i, i < last)
    prove("extract gives separation between remaining heap and suffix", prefix_below_suffix(after, last, n, i, j),
          *pre, values[origin] <= values[0], prefix_below_suffix(values, end, n, origin, j))

    # The sift preserves separation because each swap permutes only the prefix.
    a, b = z3.Ints("a b")
    permuted = swap(after, a, b)
    origin = swapped_index(i, a, b)
    prove("sift swap preserves the suffix and separation", prefix_below_suffix(permuted, last, n, i, j),
          *pre, 0 <= a, a < last, 0 <= b, b < last, prefix_below_suffix(after, last, n, origin, j))
    prove("a singleton heap and ordered suffix finish sorting", values[i] <= values[j],
          0 <= i, i < j, j < n, ordered_suffix(values, 1, n, i, j), prefix_below_suffix(values, 1, n, i, j))


def prove_serialization():
    count, index = z3.Ints("count index")
    length = 64 * count
    at = 64 * index
    prove("each pair of word writes fits the allocated statement",
          z3.And(0 <= at, at + 32 < at + 64, at + 64 <= length, length <= 16384),
          1 <= count, count <= MAX_BATCH, 0 <= index, index < count)
    prove("successive records occupy adjacent, disjoint byte ranges", at + 64 == 64 * (index + 1))
    prove("the first record starts at the first content byte", at == 0, index == 0)
    prove("serialization fills the statement exactly", at == length, index == count)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, nargs="?", default=Path("out/LeanSphincsAggregator.sol/LeanSphincsAggregator.json"))
    args = parser.parse_args()
    require_source_layout(json.loads(args.artifact.read_text()))

    key_a, digest_a, key_b, digest_b = z3.BitVecs("key_a digest_a key_b digest_b", 256)
    rank_a, rank_b = z3.Concat(key_a, digest_a), z3.Concat(key_b, digest_b)
    expected_order = z3.If(key_a == key_b, z3.ULT(digest_a, digest_b), z3.ULT(key_a, key_b))
    prove("the Solidity comparison orders full records", z3.ULT(rank_a, rank_b) == expected_order)
    prove_swap()
    prove_sift()
    prove_heap_build()
    prove_heap_extraction()
    prove_serialization()
    print("Proved claim heap sort and serialization preserve every row in lexicographic order for batches of 1..256.")


if __name__ == "__main__":
    main()
