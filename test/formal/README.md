# leanSPHINCS verification

Run from the repository root with Foundry, Halmos 0.3.3, and Python 3.10 or later with `z3-solver` installed. The arithmetic proof reads the Foundry artifact generated with AST output enabled.

```sh
forge build
halmos --match-contract '^LeanSphincs.*Halmos$' --loop 4
python3 test/formal/lean_sphincs_arithmetic.py
forge test --match-contract 'LeanSphincs(EncodingSecurity|VerifierEVMTest)'
```

Certora checks the EVM verifier's rejection of non-7,740-byte signatures over a symbolic length and checks that an oversized signature can reach the rejection path. Run it with `certora-cli`, `solc8.30` on `PATH`, and a Certora account.

```sh
certoraRun certora/LeanSphincsVerifierEVM.conf --wait_for_results all
```

| Target | Properties checked | Scope |
| --- | --- | --- |
| `LeanSphincsSigner`, `LeanSphincsValidator`, and inherited `LeanSphincsModule` | Account and permission isolation, install/replace/uninstall/reinstall, initialization, UserOperation routing, ERC-1271 authorization, and exact verifier call arguments | Lifecycle traces use two permissions and test neighboring input lengths. Dispatch uses a symbolic accept/reject flag and a verifier model that compares the key, domain-separated digest, and witness. |
| `LeanSphincsEncoding` | Envelope profile, modes and public key decoding, compact round trip, lane separation, canonical offsets and zero padding | Symbolic envelope headers at lengths 36 and 7,776. Canonical three-part wrappers and a one-part wrapper with symbolic offset words and tail padding. Foundry also exercises malformed lengths and wrappers. |
| `LeanSphincsAggregator` | Compaction after successful direct verification, preservation of policy bytes, compact-only claims, sorting and membership, duplicate digest rejection, proof and statement binding, disallowed lanes and EIP-7702 markers, batch bounds, native-only proving, and stake controller access | Sorting uses a three-operation batch with symbolic keys and fixed distinct digests. The duplicate check fixes the repeated digest because Halmos requires concrete memory offsets. Backend binding uses one claim with a symbolic nonce, key, and proof. The EntryPoint model derives the hash from the low 64 nonce bits. Foundry also exercises the real EntryPoint with batches up to 16. |
| `LeanSphincsVerifierEVM` | Wrong-length rejection, WOTS+C digit summation, hypertree address extraction, and FORS index extraction | Halmos checks lengths 0, 1, 32, 7,739, 7,741, and 7,776 with symbolic contents. Z3 reads the Yul expressions from the compiler AST, proving digit summation over all 128-bit inputs and address/index extraction over arbitrary digest words. Foundry exercises the complete verifier with known-answer and native reference vectors. |

Halmos uses a collision-free abstraction for Keccak. The direct and aggregate verifier interfaces define external dependencies for the dispatch and aggregation checks. Cryptographic security, full EVM verifier equivalence to native leanSPHINCS, general heap-sort correctness through batch size 256, and the aggregate proof backend remain open verification obligations.
