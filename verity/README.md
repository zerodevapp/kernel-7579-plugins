# leanSPHINCS modules in Verity

`LeanSphincsValidator`, `LeanSphincsSigner` and `LeanSphincsVerifier`, written in
[Verity](https://github.com/lfglabs-dev/verity) (a Lean 4 language for smart contracts), with
Lean proofs of their properties and Foundry suites that run against these builds and the
Solidity builds in `src/`. The aggregator's heap sort is proved here too, on a transcription.

| Path | What it is |
|---|---|
| `LeanSphincs/Validator.lean`, `LeanSphincs/Signer.lean`, `LeanSphincs/Verifier.lean` | The contracts |
| `LeanSphincs/VerifyModule.lean` | The call to `ILeanSphincsVerifier.verify`, as a Verity external call module |
| `LeanSphincs/Spec.lean`, `LeanSphincs/SignerSpec.lean` | Validator and signer specification: storage views, the envelope, the digests, what each answer means |
| `LeanSphincs/LifecycleProofs.lean`, `LeanSphincs/SignerLifecycleProofs.lean` | `onInstall`, `replaceKey`, `onUninstall`, the views |
| `LeanSphincs/ValidatorProofs.lean`, `LeanSphincs/SignerProofs.lean` | User-operation and ERC-1271 validation |
| `LeanSphincs/VerifierSpec.lean` | leanSPHINCS verification as a function, with no memory and no state |
| `LeanSphincs/VerifierProofs.lean` | The verifier contract computes that function |
| `VerifierSpecCheck.lean` | Runs the specification and the contract's model on the natively judged vectors |
| `LeanSphincs/Authorization.lean` | The chain from an executed operation to a signature, with every assumption outside Lean named |
| `LeanSphincs/HeapSort.lean` | The aggregator's heap sort, transcribed, and its correctness for every batch size |
| `LeanSphincs/Witness.lean` | The validator and signer models run on concrete worlds: every answer the theorems speak of is reached |
| `LeanSphincs/Kit.lean`, `LeanSphincs/Memory.lean`, `LeanSphincs/VerifierKit.lean` | Lemmas the proofs share |
| `artifacts/` | Generated Yul, ABI, creation bytecode and Verity's trust report |
| `scripts/build-evm.sh` | Verity → Yul → bytecode (solc 0.8.30 `--strict-assembly`, prague) |
| `scripts/Axioms.lean` | The axioms every theorem below depends on |
| `scripts/gates.sh` | Runs every check except the mutants; silent, exit 0 = all pass |
| `scripts/mutate.py` | 58 mutants, each checked against the tests and the proofs |
| `../test/verity/` | The Foundry suites |

## The contracts

The validator and the signer have the same ABI, events, errors and wire format as the Solidity
contracts. Three choices differ:

- The envelope is parsed as a 4-byte tag (`PROFILE ‖ mode`) and a 32-byte key read at byte 4,
  instead of a profile, a mode and a calldata slice. The accepted envelopes are the same.
- Storage is one mapping per field instead of a mapping to a struct. The layouts differ; the
  modules are not upgradeable, so nothing reads the old layout.
- `validateUserOp` and `checkUserOpSignature` check their own calldata before using it
  (`ABI strictness` in the sources). Verity's generated decoder accepts user-operation
  encodings that Solidity's rejects: a struct running past the end of calldata, a sender with
  dirty high bits, a signature running past the end. The differential fuzz found this. The
  guards reject them as Solidity does, in the same order.

The verifier implements `ILeanSphincsVerifier`, like `src/utils/LeanSphincsVerifierEVM.sol`,
with the same hash inputs and the same memory layout. It copies the signature to memory once
instead of reading calldata, and where the Solidity verifier returns `false` as soon as a
checksum fails, it finishes the computation first. It costs about 188,000 gas a call against
160,000.

## Proved

Each theorem holds for every state, every argument and every call context. The context's
adversary answers the one external call the contracts make, `verify`, so the validation
theorems hold for every verifier contract.

Validator (`LeanSphincs.LifecycleProofs`, `LeanSphincs.ValidatorProofs`):

| Theorem | Statement |
|---|---|
| `onInstall_success` | A successful install had 32 bytes of data and no key for the caller. Afterwards the caller's key is that data and is installed, and no other storage word changed. |
| `replaceKey_success` | A successful replace found the caller's key installed and equal to `expected`. Afterwards it is `replacement`, and no other storage word changed. |
| `onUninstall_success` | A successful uninstall had empty data and a key for the caller. Afterwards the caller has none, and no other storage word changed. |
| `views_keep_state` | `keyOf`, `isInitialized`, `isModuleType`, `VERIFIER` and `AGGREGATOR` change nothing and answer from storage. |
| `validateUserOp_result` | Every answer is 1, or 0 with `DirectUserOp`, or the aggregator's address with `AggregatedUserOp`. Storage is unchanged in every case. |
| `validateUserOp_zero` | **Authentication.** The answer is 0 only if the caller is `op.sender`, has a key installed, the envelope is a direct one (7,776 bytes, tag `0x4c010100`) naming that key, the nonce mode is 0 or 8, and the verifier answered `true` for that key, `keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash))`, and the 7,740 bytes after the header. |
| `isValidSignatureWithSender_result`, `…_magic` | **ERC-1271.** The magic value is returned only for a direct envelope naming the caller's installed key that the verifier accepted for `keccak256(abi.encode(KERNEL_TYPEHASH, chainid, msg.sender, hash))`. Storage is unchanged. |

Signer (`LeanSphincs.SignerLifecycleProofs`, `LeanSphincs.SignerProofs`): the same theorems for
the key of `(msg.sender, permission)`, named `onInstall_success`, `replaceKey_success`,
`onUninstall_success`, `checkUserOpSignature_result`, `checkUserOpSignature_zero`,
`checkSignature_result` and `checkSignature_magic`. In addition:

- an `id` whose last 28 bytes are not zero never validates (`IsPermission` is part of every
  accepting answer);
- install and uninstall move the caller's count of installed permissions by exactly one, and
  change nothing but that count and the key and flag of that one permission.

"No other storage word changed" is `Spec.OnlyAccountChanged` (`OnlyPermissionChanged` for the
signer): an account can only ever touch its own keys. "The verifier answered `true`" is
`Spec.Accepted`: the adversary was asked at the verifier's address with that key and digest, on
a state whose memory holds exactly those signature bytes at the offset passed, and answered the
word 1.

The validation theorems assume `hmem` (the free-memory pointer plus 8,192 is below 2^256; memory
that large cannot be paid for) and `hsig` (the signature is shorter than 2^256 bytes).

The two user-operation theorems are about `validateUserOp_registry` and
`checkUserOpSignature_registry`. Verity generates two executable models of a function; in the
`_registry` one, `calldataload` and `calldatasize` read the state's calldata, as the compiled
code does. In the other they are placeholders, under which the ABI guards would always revert
and every theorem would hold vacuously.

Every theorem depends only on Lean's standard axioms (`propext`, `Classical.choice`,
`Quot.sound`); there is no `sorry` and no `native_decide`.

### Authorization, end to end

`LeanSphincs/Authorization.lean` states what "the EntryPoint executed this operation" needs
in order to imply "a signature by the account's installed key exists over this operation".
The validator's part is `validateUserOp_result`, proved about its code. Every other link is a
named hypothesis, listed in the file with the evidence there is for it.

| Theorem | Statement |
|---|---|
| `Authorization.aggregated` | The validator's answer names the batch's aggregator, the aggregator's statement holds the operation's claim, and a sound aggregate verifier accepted the statement. Then the asking account is the operation's sender, has a key installed, and a signature by that key over the operation's digest exists. |
| `Authorization.direct` | The validator answers 0 and the contract at its verifier's address computes leanSPHINCS verification. Then the operation carries a signature by the sender's installed key over its digest. |

Kernel, the EntryPoint and the aggregator are not modeled in Lean, so the hypotheses about
them are assumptions here, tested in `../test/integration/` and checked by the Z3 and Halmos
work in `../test/formal/`. The aggregate verifier's soundness is the largest of them; see
`../test/formal/README.md`.

### The verifier

`VerifierProofs.verify_eq_spec`: for every public key, digest, signature and state, `verify`
succeeds and returns `VerifierSpec.verify publicKey digest signature`. The hypotheses are that
the free-memory pointer plus 9,100 is below 2^256 and that the signature is shorter than 2^256
bytes. This is total: `verify` never reverts.

`VerifierSpec.verify` is leanSPHINCS verification written as a function: `H_msg`, the 24 FORS
trees, and three hypertree layers of WOTS+C chains and authentication paths, over byte strings
and words. It has no memory, no pointers and no loops over state, so it can be read against
the scheme. The proof establishes that the contract's memory handling (overlapping writes,
the root and chain-end lists, the offsets into the signature) and its loops compute exactly
that function.

What makes the specification leanSPHINCS is not proved: `lake exe verifier-spec-check` runs it,
and the contract's executable model, on the 36 cases the native Rust `lean_sphincs` judged
(EthLib vectors and generated ones), the upstream known answer and three more, and both agree
with every native verdict.

### The aggregator's heap sort

`LeanSphincs/HeapSort.lean` transcribes `_siftDown` and the two loops of `claimsFor`, for any
linear order, and proves for every batch size:

| Theorem | Statement |
|---|---|
| `sort_perm` | The sorted claims are a permutation of the claims. |
| `sort_pairwise` | They are in non-decreasing order. |
| `sort_canonical` | Two batches holding the same claims, in any order, sort to the same list. |
| `less_iff_lex` | `_less` is the strict lexicographic order on `(publicKey, digest)`. |

The transcription is by hand; nothing ties it to the Solidity source or its bytecode except
`../test/verity/LeanSphincsAggregatorSort.t.sol`, which checks `claimsFor` against an
independent insertion sort up to the 256-operation limit, with many equal keys, and under
shuffles of the batch.

### Not vacuous

The validator and signer theorems say what a successful call implies.
`LeanSphincs/Witness.lean` runs the same model on concrete worlds and checks, by evaluation,
that each answer is reached: install, replace and uninstall succeed; a direct signature answers
0 when the verifier accepts and 1 when it does not; original and compact envelopes answer the
aggregator; ERC-1271 answers the magic value; a malformed `id`, another permission and an
uninstalled caller are rejected. These are `#guard`s, not theorems: there is no proof of when a
validator or signer call succeeds in general. (The verifier's theorem needs no such check: it
says `verify` always succeeds, and with which answer.)

## Tested, not proved

`../test/verity/` runs on the bytecode. One suite per contract is instantiated once per build.

- **Scenarios** (22 for the validator, 21 for the signer, per build): deployment checks, the
  key lifecycle with events and reverts, direct and aggregated validation, ERC-1271, an
  uninstalled account naming the zero key, dirty `bytes4` arguments, malformed user-operation
  calldata, and a verifier that reverts, answers a non-bool, answers short or answers nothing.
  The mock verifier accepts one exact `(key, digest, signature)` and requires the call to be
  byte for byte Solidity's encoding.
- **The verifier** (`LeanSphincsVerifier.t.sol`): the known answer, the 36 native cases and two
  more signatures; and the same call to the Verity and the Solidity verifier returns the same
  bytes, over bit flips in the signature, the key and the digest, random signatures, any
  length, and any key and digest.
- **Real signatures** (`LeanSphincsEndToEnd.t.sol`): the real `LeanSphincsVerifierEVM` and
  two signatures made by the upstream Rust `lean_sphincs` over the digests the contracts
  compute. Each build accepts them, and rejects any bit flip in the signature or the hash,
  the other domain, another chain and another account.
- **Kernel** (`../test/integration/LeanSphincsKernelAggregate.t.sol`): the Verity validator
  and signer installed in real Kernel accounts, validated through the real EntryPoint with a
  real aggregate proof; the same suite runs on the Solidity builds. See `../test/formal/README.md`.
- **ERC-4337 flow** (`LeanSphincsEntryPoint.t.sol`): a minimal account, the EntryPoint and
  the Solidity aggregator. Direct operations execute through `handleOps`, compact ones only
  through `handleAggregatedOps` with the aggregator's proof.
- **Differential fuzz** (`…DifferentialTest`): the same call from the same account to both
  builds returns the same success flag, return data and logs, over random key lifecycles,
  random envelopes, valid calls that were truncated, extended or had a byte replaced, and
  arbitrary bytes. One difference is allowed, on malformed calldata only: where one build
  reverts with no data, the other may answer that validation failed. (Solidity accepts a
  signature offset with its top bit set and reads an empty signature; Verity's decoder
  reverts.) Neither build ever validates what the other refuses.
- **Invariants** (`LeanSphincsInvariant.t.sol`): after any sequence of lifecycle calls from
  three accounts, storage is what an independent record says, and `isInitialized` is "at
  least one key installed".

`scripts/mutate.py` makes 58 mutants of the Verity sources, each weakening one check or one
step. Every mutant must fail the Foundry suite. Every mutant of a validator or signer check (V
and S) or of the verifier (W) must also break the proofs. Mutants of the ABI guards (G) and of
the verifier call module (M) cannot break the proofs, which say what a successful call implies
and trust that module; they are caught by the tests alone. Three mutants are equivalent to the
original and are listed as such in the script, with the reason. One is caught by the proofs
only: dropping the verifier's WOTS+C checksum passes every test, because an input that tells
the difference is a forgery nobody has; the specification has the checksum, so
`verify_eq_spec` no longer holds.

## Trust base

- **Lean and Verity** (pinned in `lakefile.lean`).
- **The Verity compiler**, from source to Yul. Its proved fragment does not cover memory,
  `keccak256`, events, custom errors, constructors, calldata reads or external call modules,
  all of which these contracts use. `artifacts/trust-report.json` lists each use. The tests
  are the only link between the proofs and the bytecode.
- **solc `--strict-assembly`**, from Yul to bytecode.
- **`LeanSphincs.verifyModule`**: hand-written Yul that encodes and makes the `verify` call.
  The proofs model it as a query to the adversary and say what memory holds when it is made;
  that the Yul sends that memory as the signature is checked by the tests, not proved.
- **The `Bytes4` coercions in `Signer.lean`**: a `bytes4` used as a mapping key or an event
  argument is modelled as its left-aligned word, which is what the generated Yul holds.
- **`free_memory_scratch`**, the contracts' local obligation: they write above the free-memory
  pointer without advancing it.

## Not proved

- **That the Solidity verifier computes leanSPHINCS, in Lean.** The theorem here is about the
  Verity verifier. `LeanSphincsVerifierEVM.sol` has its own check outside Lean:
  `../test/formal/lean_sphincs_bytecode.py` compares its deployed bytecode with a Python
  transcription of the Rust verifier, using Z3. `../test/formal/lean_sphincs_verity_yul.py`
  makes the same comparison for the Yul generated from the Verity verifier. So the Lean
  specification and that transcription agree on every input, and so do the two verifiers,
  given that Verity's compiler preserves the contract's meaning. The Yul check does not cover
  Verity's ABI decoder or solc's translation of the Yul.
- **That the specification is leanSPHINCS.** It agrees with the native implementation on 41
  cases.
- **The aggregator beyond its sort, in Lean.** Decoding, the duplicate check, and the calls to
  the EntryPoint and to the verifiers are covered by tests, by the Halmos checks in
  `../test/halmos/` and by the Z3 checks in `../test/formal/`. The sort is proved here on a
  transcription; `../test/formal/lean_sphincs_heap.py` checks it against the Solidity source
  for up to 256 claims.
- **Liveness of the validator and the signer in general.** See [Not vacuous](#not-vacuous).
- **The ABI guards.** They only add reverts, so no theorem depends on them. That they match
  Solidity's decoder is tested.
- **Equivalence of the validator and the signer with the Solidity builds.** Tested.
- **The cryptography.** That leanSPHINCS signatures cannot be forged is outside this work.

## Not ported

- **`LeanSphincsAggregator`** stays in Solidity. It takes an array of user operations, forwards
  each to `EntryPoint.getUserOpHash` and re-encodes a `bytes[]`; Verity today reads only the
  length of an array of dynamic structs. Its sort is proved on a transcription (above).

## Reproduce

```sh
cd verity
lake exe cache get      # once: prebuilt Mathlib
scripts/gates.sh        # silent, exit 0 = every check passed (about two minutes once built)
scripts/mutate.py       # slow: rebuilds bytecode and proofs once per mutant
```

The first `lake build` compiles Verity and EVMYulLean from source, which is slow.
