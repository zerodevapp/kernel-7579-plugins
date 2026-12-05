"""Check leanSPHINCS verifier arithmetic against the Yul in the Foundry AST."""

import argparse
import json
from pathlib import Path

import z3


def named(nodes, name):
    return next(node for node in nodes if node.get("name") == name)


def initializer(block, variable):
    return next(
        stmt["value"]
        for stmt in block["statements"]
        if [node["name"] for node in stmt.get("variables", [])] == [variable]
    )


def evaluate(expr, values):
    match expr["nodeType"]:
        case "YulIdentifier":
            return values[expr["name"]]
        case "YulLiteral" if expr["kind"] == "number":
            return z3.BitVecVal(int(expr["value"], 0), 256)
        case "YulFunctionCall":
            left, right = (evaluate(arg, values) for arg in expr["arguments"])
            match expr["functionName"]["name"]:
                case "add":
                    return left + right
                case "sub":
                    return left - right
                case "mul":
                    return left * right
                case "and":
                    return left & right
                case "or":
                    return left | right
                case "shl":
                    return right << left
                case "shr":
                    return z3.LShR(right, left)
    raise ValueError(f"Unsupported Yul expression: {expr}")


def prove(description, property_, *assumptions):
    if z3.is_true(z3.simplify(property_)):
        return
    solver = z3.Solver()
    solver.set(timeout=10_000)
    solver.add(*assumptions, z3.Not(property_))
    result = solver.check()
    if result != z3.unsat:
        detail = solver.model() if result == z3.sat else solver.reason_unknown()
        raise SystemExit(f"{description}: {result}: {detail}")


def digit_sum_expressions(function, digits):
    values = {"digits": z3.ZeroExt(128, digits)}
    for stmt in function["body"]["statements"]:
        value = evaluate(stmt["value"], values)
        if stmt["nodeType"] == "YulVariableDeclaration":
            (variable,) = stmt["variables"]
            values[variable["name"]] = value
        else:
            if stmt["nodeType"] != "YulAssignment" or stmt["variableNames"][0]["name"] != "sum":
                raise ValueError(f"Unsupported Yul statement: {stmt}")
            result = value
    return values["group"], result


def prove_digit_sum(function):
    digits = z3.BitVec("digits", 128)
    group, result = digit_sum_expressions(function, digits)
    prove("packed digit sums have no high half", z3.Extract(255, 128, group) == 0)
    for i in range(16):
        byte = z3.Extract(8 * i + 7, 8 * i, group)
        expected = sum(z3.ZeroExt(6, z3.Extract(bit + 1, bit, digits)) for bit in range(8 * i, 8 * i + 8, 2))
        prove(f"radix-4 group {i}", byte == expected)

    # Each byte groups four digits, so its range is 0..12. Prove the reduction
    # over this entire range independently of the bit packing above.
    groups = [z3.BitVec(f"group_{i}", 4) for i in range(16)]
    packed = z3.ZeroExt(128, z3.Concat(*(z3.ZeroExt(4, byte) for byte in reversed(groups))))
    reduction = z3.substitute(result, (group, packed))
    expected = sum(z3.ZeroExt(252, byte) for byte in groups)
    prove("packed digit sum reduction", reduction == expected, *(z3.ULE(byte, 12) for byte in groups))
    print("Proved Yul digitSum equals the sum of all 64 radix-4 digits.")


def prove_digest_indices(assembly):
    signature = named(assembly, "verifySignature")["body"]
    first, second = z3.BitVecs("firstDigest secondDigest", 256)
    index = evaluate(initializer(signature, "index"), {"firstDigest": first, "secondDigest": second})
    tree = z3.Concat(z3.Extract(9, 0, first), z3.Extract(255, 248, second))
    leaf = z3.Extract(247, 240, second)
    prove("hypertree address", index == z3.ZeroExt(230, z3.Concat(tree, leaf)))

    fors = named(assembly, "recoverFors")["body"]
    loop, = (stmt for stmt in fors["statements"] if stmt["nodeType"] == "YulForLoop")
    expression = initializer(loop["body"], "leaf")
    for i in range(24):
        leaf = evaluate(expression, {"tree": z3.BitVecVal(i, 256), "firstDigest": first})
        expected = z3.ZeroExt(246, z3.Extract(255 - 10 * i, 246 - 10 * i, first))
        prove(f"FORS index {i}", leaf == expected)
    print("Proved Yul extraction of the hypertree address and all 24 FORS indices.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "artifact", type=Path, nargs="?", default=Path("out/LeanSphincsVerifierEVM.sol/LeanSphincsVerifierEVM.json")
    )
    args = parser.parse_args()
    ast = json.loads(args.artifact.read_text())["ast"]
    contract = named(ast["nodes"], "LeanSphincsVerifierEVM")
    verify = named(contract["nodes"], "verify")
    assembly, = (
        stmt["AST"]["statements"] for stmt in verify["body"]["statements"] if stmt["nodeType"] == "InlineAssembly"
    )
    prove_digit_sum(named(assembly, "digitSum"))
    prove_digest_indices(assembly)


if __name__ == "__main__":
    main()
