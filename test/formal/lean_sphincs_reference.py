"""Byte-level specification of verification at the leanVM revision in upstream.lock.

The Rust scheme.rs, hash.rs, fors.rs and wots.rs define the serialization,
address fields and verifier relation. Keccak is a parameter of this model.
"""

import z3


def concat(*parts):
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def bits(value, width):
    if isinstance(value, int):
        return z3.BitVecVal(value, width)
    if value.size() < width:
        return z3.ZeroExt(width - value.size(), value)
    return z3.Extract(width - 1, 0, value) if value.size() > width else value


def high128(word):
    return z3.Extract(255, 128, word)


def radix4(digest):
    return tuple(z3.Extract(high, high - 1, digest) for high in range(127, 0, -2))


def sum_digits(digits):
    # 64 digits of at most 3 fit in one byte.
    return sum(bits(digit, 8) for digit in digits)


def select(index, options):
    result = options[-1]
    for i in range(len(options) - 2, -1, -1):
        if not z3.eq(options[i], result):
            result = z3.If(index == i, options[i], result)
    return z3.simplify(result)


def address(layer, tree, kind, key=0, middle=0, last=0):
    return concat(bits(layer, 32), bits(tree, 96), *(bits(x, 32) for x in (kind, key, middle, last)))


def path_fold(hash_node, index, value, path):
    for height, sibling in enumerate(path, 1):
        left = z3.Extract(height - 1, height - 1, index) == 0
        children = concat(z3.If(left, value, sibling), z3.If(left, sibling, value))
        value = hash_node(height, z3.LShR(index, height), children)
    return value


def reference_verify(public_key, message, signature, hash_, reject_codeword):
    """Evaluate one verification case with a signature byte-slice oracle.

    The caller supplies the codeword branch outcomes. An equivalence check must
    prove that the implementation makes the same decision in every such case.
    """
    cursor = 0

    def take(length):
        nonlocal cursor
        value = signature(cursor, length)
        cursor += length
        return value

    seed = high128(public_key)
    root = bits(public_key, 128)

    def th(adrs, *payload):
        return high128(hash_(concat(seed, adrs, *payload)))

    r = take(16)
    digest = concat(*(hash_(concat(r, seed, root, message, bits(counter, 32))) for counter in range(2)))
    # digest_fields in scheme.rs: 240 FORS bits, three tree bytes, one leaf byte.
    # The tree field retains its low 18 bits.
    index = concat(z3.Extract(265, 248, digest), z3.Extract(247, 240, digest))
    bottom_tree = z3.LShR(index, 8)
    bottom_leaf = bits(index, 8)

    roots = []
    for tree in range(24):
        top = 511 - 10 * tree
        leaf_index = z3.Extract(top, top - 9, digest)

        def fors_node(height, parent, payload):
            forest_index = (tree << (10 - height)) + bits(parent, 32)
            return th(address(0, bottom_tree, 3, bottom_leaf, height, forest_index), payload)

        leaf = fors_node(0, leaf_index, take(16))
        roots.append(path_fold(fors_node, leaf_index, leaf, [take(16) for _ in range(10)]))

    node = th(address(0, bottom_tree, 4, bottom_leaf), *roots)
    below = 0
    for layer, height in enumerate((8, 8, 10)):
        tree = z3.LShR(index, below + height)
        leaf_index = bits(z3.LShR(index, below), height)
        counter = take(4)
        digits = radix4(th(address(layer, tree, 7, leaf_index), node, counter))
        if reject_codeword(sum_digits(digits) != 128):
            return z3.BoolVal(False)

        ends = []
        for chain, digit in enumerate(digits):
            opening = take(16)
            ends_by_digit = []
            for start in range(4):
                value = opening
                for step in range(start, 3):
                    value = th(address(layer, tree, 0, leaf_index, chain, step), value)
                ends_by_digit.append(value)
            ends.append(select(digit, ends_by_digit))

        leaf = th(address(layer, tree, 1, leaf_index), *ends)

        def xmss_node(level, parent, payload):
            return th(address(layer, tree, 2, 0, level, parent), payload)

        node = path_fold(xmss_node, leaf_index, leaf, [take(16) for _ in range(height)])
        below += height

    if cursor != 7740:
        raise ValueError(f"Native signature layout consumed {cursor} bytes")
    return node == root
