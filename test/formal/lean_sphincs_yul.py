"""Executable semantics for the Yul subset used by the leanSPHINCS verifier."""

import operator

import z3

from lean_sphincs_arithmetic import prove
from lean_sphincs_reference import bits, concat, radix4, select, sum_digits


WORD = 256
ARITHMETIC = {
    "add": operator.add,
    "sub": operator.sub,
    "mul": operator.mul,
    "and": operator.and_,
    "or": operator.or_,
    "xor": operator.xor,
}


class Leave(Exception):
    """Yul leave unwinds only the current function."""


def truth(value):
    return z3.simplify(value != 0)


def bounded_offset(address, base):
    delta = z3.simplify(address - base)
    if not z3.is_bv_value(delta):
        raise ValueError(f"Address is not a fixed offset from its region: {address}")
    return delta.as_signed_long()


class SymbolicBytes:
    """Arbitrary bytes, including bytes preceding or following a calldata slice."""

    def __init__(self, name):
        self.name = name
        self.words = {}

    def read(self, start, size):
        if size <= 0:
            raise ValueError(f"Invalid read width: {size}")
        parts = []
        while size:
            block, offset = divmod(start, 16)
            if block not in self.words:
                self.words[block] = z3.BitVec(f"{self.name}_{block}", 128)
            width = min(size, 16 - offset)
            parts.append(z3.Extract(127 - offset * 8, 128 - (offset + width) * 8, self.words[block]))
            start += width
            size -= width
        return z3.simplify(concat(*parts))


class Scratch:
    """Byte-addressed temporary memory. Every 32-byte write models its overlaps."""

    def __init__(self, before, limit=1184):
        self.before = before
        self.limit = limit
        self.bytes = {}
        self.touched = set()

    def get(self, at):
        if at in self.bytes:
            return self.bytes[at]
        return self.before.read(at, 1)

    def read(self, offset, size):
        if offset < 0 or size <= 0 or offset + size > self.limit:
            raise ValueError(f"Read exceeds verifier scratch memory: {offset}, {size}")
        return z3.simplify(concat(*(self.get(at) for at in range(offset, offset + size))))

    def write_word(self, offset, word):
        if offset < 0 or offset + 32 > self.limit:
            raise ValueError(f"Write exceeds verifier scratch memory: {offset}")
        for i in range(32):
            high = 255 - 8 * i
            self.bytes[offset + i] = z3.simplify(z3.Extract(high, high - 7, word))
            self.touched.add(offset + i)

    def fork(self):
        copy = Scratch(self.before, self.limit)
        copy.bytes = self.bytes.copy()
        return copy

    def merge(self, pick, forks):
        for offset in set.union(*(fork.touched for fork in forks)):
            self.bytes[offset] = pick(tuple(fork.get(offset) for fork in forks))
            self.touched.add(offset)


class VerifierYul:
    def __init__(self, assembly, calldata, transcript, memory=None):
        self.functions = {
            node["name"]: node for node in assembly if node["nodeType"] == "YulFunctionDefinition"
        }
        self.entry = [node for node in assembly if node["nodeType"] != "YulFunctionDefinition"]
        self.calldata = calldata
        self.transcript = transcript
        self.memory = memory if memory is not None else Scratch(SymbolicBytes("initial_memory"))
        self.work_base = z3.BitVec("work_base", WORD)
        self.calldata_base = z3.BitVec("signature_offset", WORD)

    def verify(self, key, message):
        values = {"publicKey": key, "digest": message, "signature.offset": self.calldata_base, "valid": bits(0, WORD)}
        self.block({"statements": self.entry}, values)
        return truth(values["valid"])

    def call(self, name, args):
        if name in ARITHMETIC and len(args) == 2:
            return z3.simplify(ARITHMETIC[name](*args))
        match name, args:
            case "shl", (count, value):
                return z3.simplify(value << count)
            case "shr", (count, value):
                return z3.simplify(z3.LShR(value, count))
            case "eq", (left, right):
                return z3.simplify(z3.If(left == right, bits(1, WORD), bits(0, WORD)))
            case "iszero", (value,):
                return self.call("eq", (value, bits(0, WORD)))
            case "lt", (left, right):
                return z3.simplify(z3.If(z3.ULT(left, right), bits(1, WORD), bits(0, WORD)))
            case "gt", (left, right):
                return self.call("lt", (right, left))
            case "mload", (addr,) if z3.is_bv_value(addr) and addr.as_long() == 0x40:
                return self.work_base
            case "mstore", (addr, word):
                self.memory.write_word(bounded_offset(addr, self.work_base), word)
                return ()
            case "calldataload", (addr,):
                return self.calldata.read(bounded_offset(addr, self.calldata_base), 32)
            case "keccak256", (addr, size) if z3.is_bv_value(size):
                data = self.memory.read(bounded_offset(addr, self.work_base), size.as_long())
                return self.transcript.hash_yul(data)
            case "digitSum", (digits,):
                # The separate digitSum lemma checks the body in this same AST.
                prove("digitSum input is 128 bits", z3.Extract(255, 128, digits) == 0)
                return bits(sum_digits(radix4(bits(digits, 128))), WORD)
            case _ if name in self.functions:
                function = self.functions[name]
                returns = [item["name"] for item in function.get("returnVariables", [])]
                values = dict(zip((item["name"] for item in function.get("parameters", [])), args, strict=True))
                values.update(dict.fromkeys(returns, bits(0, WORD)))
                try:
                    self.block(function["body"], values)
                except Leave:
                    pass
                return tuple(values[result] for result in returns)
        raise ValueError(f"Unsupported Yul call: {name}/{len(args)}")

    def evaluate(self, expr, values):
        match expr["nodeType"]:
            case "YulIdentifier":
                return values[expr["name"]]
            case "YulLiteral" if expr["kind"] == "number":
                return bits(int(expr["value"], 0), WORD)
            case "YulFunctionCall":
                args = tuple(self.scalar(arg, values) for arg in expr["arguments"])
                return self.call(expr["functionName"]["name"], args)
        raise ValueError(f"Unsupported Yul expression: {expr}")

    def scalar(self, expr, values):
        value = self.evaluate(expr, values)
        if isinstance(value, tuple):
            (value,) = value
        return value

    def block(self, block, values):
        for stmt in block["statements"]:
            match stmt["nodeType"]:
                case "YulVariableDeclaration" | "YulAssignment":
                    declaration = stmt["nodeType"] == "YulVariableDeclaration"
                    variables = stmt["variables" if declaration else "variableNames"]
                    if "value" in stmt:
                        result = self.evaluate(stmt["value"], values)
                        words = result if isinstance(result, tuple) else (result,)
                    elif declaration:
                        words = (bits(0, WORD),) * len(variables)
                    else:
                        raise ValueError("Yul assignment has no value")
                    for variable, word in zip(variables, words, strict=True):
                        name = variable["name"]
                        if (name in values) == declaration:
                            raise ValueError(f"Unexpected Yul variable scope: {name}")
                        values[name] = word
                case "YulExpressionStatement":
                    result = self.evaluate(stmt["expression"], values)
                    if not isinstance(result, tuple) or result:
                        raise ValueError("Yul statement discards a return value")
                case "YulIf":
                    self.if_statement(stmt, values)
                case "YulForLoop":
                    self.loop(stmt, values)
                case "YulLeave":
                    raise Leave()
                case _:
                    raise ValueError(f"Unsupported Yul statement: {stmt}")

    def scoped(self, block, values):
        old_names = set(values)
        self.block(block, values)
        for name in values.keys() - old_names:
            del values[name]

    def if_statement(self, stmt, values):
        condition = truth(self.scalar(stmt["condition"], values))
        body = stmt["body"]
        if z3.is_true(condition):
            self.scoped(body, values)
        elif not z3.is_false(condition):
            if [item["nodeType"] for item in body["statements"]] == ["YulLeave"]:
                if self.transcript.branch_yul(condition):
                    raise Leave()
            else:
                base = self.memory
                taken = values.copy()
                cursor = self.transcript.cursor
                self.memory = base.fork()
                self.scoped(body, taken)
                branch, self.memory = self.memory, base
                if branch.touched or self.transcript.cursor != cursor:
                    raise ValueError("Symbolic if has effects outside the modeled verifier subset")
                for name in values:
                    if not z3.eq(values[name], taken[name]):
                        values[name] = z3.simplify(z3.If(condition, taken[name], values[name]))

    def loop(self, stmt, values):
        inner = values.copy()
        self.block(stmt["pre"], inner)
        condition = truth(self.scalar(stmt["condition"], inner))
        if z3.is_true(condition) or z3.is_false(condition):
            self.run_loop(stmt, inner)
        else:
            # The only data-dependent loop starts with a radix-4 digit.
            (declaration,) = stmt["pre"]["statements"]
            (variable,) = declaration["variables"]
            start = inner[variable["name"]]
            prove("symbolic loop starts in 0..3", z3.ULE(start, 3))
            base = self.memory
            results, memories = [], []
            for digit in range(4):
                self.memory = base.fork()
                branch = inner | {variable["name"]: bits(digit, WORD)}
                self.run_loop(stmt, branch)
                results.append(branch)
                memories.append(self.memory)
            self.memory = base
            self.memory.merge(lambda options: select(start, options), memories)
            for name in values:
                inner[name] = select(start, tuple(branch[name] for branch in results))
        for name in values:
            values[name] = inner[name]

    def run_loop(self, stmt, values):
        for _ in range(257):
            condition = truth(self.scalar(stmt["condition"], values))
            if z3.is_false(condition):
                return
            if not z3.is_true(condition):
                raise ValueError("Loop continuation did not reduce to a concrete Boolean")
            self.scoped(stmt["body"], values)
            self.scoped(stmt["post"], values)
        raise ValueError("Yul loop did not terminate within the modeled range")
