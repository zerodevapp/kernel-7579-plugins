"""Check that an inductive model applies to the Solidity in a Foundry artifact."""

from pathlib import Path
import re

from eth_hash.auto import keccak

from lean_sphincs_arithmetic import named


def source_layout(artifact, path, contract_name):
    source = Path(path).read_bytes()
    if artifact["metadata"]["sources"][path]["keccak256"] != "0x" + keccak(source).hex():
        raise ValueError(f"Rebuild {contract_name} before checking the proof")
    contract = named(artifact["ast"]["nodes"], contract_name)

    def tokens(text):
        pattern = r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\w+|[^\s]'
        result = [item for item in re.findall(pattern, text, flags=re.DOTALL) if not item.startswith(("//", "/*"))]
        if result and result[-1] == ";":
            result.pop()
        return result

    def check(node, expected):
        start, count, _ = map(int, node["src"].split(":"))
        actual = source[start:start + count].decode()
        if tokens(actual) != tokens(expected):
            raise ValueError(f"Proof model no longer matches {contract_name} at {node['src']}: {actual}")

    return contract, check
