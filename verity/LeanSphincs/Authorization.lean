import LeanSphincs.ValidatorProofs
import LeanSphincs.VerifierProofs

/-!
# Authorization, end to end

What it takes for "the EntryPoint executed this operation" to imply "a leanSPHINCS signature
by the account's installed key exists over this operation". The validator's part is the
theorem proved about its code. Everything else in the chain is outside Lean, and enters here
as a named hypothesis, so that the argument's glue is checked and its assumptions are exact.

| Hypothesis | What it says | Evidence for it, outside this file |
|---|---|---|
| `h : validateUserOp_registry … = .success r s'` | Kernel asked the validator about this operation and this hash, as the account | Kernel's source; `test/integration/LeanSphincsKernelAggregate.t.sol` |
| `hr : r = addressToWord batch` | The account's answer names the aggregator the batch was sent to. The EntryPoint requires this | EntryPoint's source; the same suite |
| `hclaim` | The aggregator's statement holds this operation's claim: the key in its envelope and the digest of its hash | `test/formal/lean_sphincs_wrapper.py`, `lean_sphincs_heap.py`, the Halmos checks |
| `haccept` | The aggregate verifier accepted that statement. The EntryPoint requires `validateSignatures` not to revert | EntryPoint's and the aggregator's source |
| `BackendSound` | An accepted statement has a signature for each claim | leanVM's own Lean proofs, and the assumptions listed in `test/formal/README.md` |
| `VerifierComputes` | The contract at the verifier's address computes leanSPHINCS verification | `VerifierProofs.verify_eq_spec` for the Verity verifier, the Z3 checks for the Solidity one |
-/

namespace LeanSphincs.Authorization

open Verity Contracts Contracts.ProofKit LeanSphincs

/-- A claim, as the aggregator states it: a public key and a digest. -/
abbrev Claim := Nat × Nat

/-- The aggregate verifier accepts a statement only if every claim in it has a signature that
leanSPHINCS verification accepts. -/
def BackendSound (verifyAggregate : List Claim → ByteArray → Bool) : Prop :=
  ∀ claims proof, verifyAggregate claims proof = true →
    ∀ c ∈ claims, ∃ signature : ByteArray,
      VerifierSpec.verify (Verity.Core.Uint256.ofNat c.1) (Verity.Core.Uint256.ofNat c.2)
        signature = true

/-- Whatever answers calls to `verifier` answers 1 only when leanSPHINCS verification accepts
the 7,740 bytes it was shown. -/
def VerifierComputes (adv : Compiler.CompilationModel.DenoteExternalCalls.AdversaryModel)
    (verifier : Address) : Prop :=
  ∀ (pk dg off : Uint256) (paid : ContractState) (answer : Nat),
    adv.result (Spec.verifySite verifier pk dg off) paid = .success [answer] →
    Verity.Core.Uint256.ofNat answer = 1 →
    VerifierSpec.verify pk dg ⟨(physicalSlice paid off.val 7740).toArray⟩ = true

/-- **Aggregated authorization.** If the validator's answer for an operation names the
aggregator of the batch, the aggregator's statement holds the operation's claim, and a sound
aggregate verifier accepted that statement, then the account that asked is the operation's
sender, it has a key installed, and a signature by that key over the operation's digest
exists. -/
theorem aggregated (ctx : ExecutableCallContext)
    (op : LeanSphincsValidator.PackedUserOperation) (userOpHash : Bytes32)
    (s s' : ContractState) (r : Uint256)
    (h : LeanSphincsValidator.validateUserOp_registry ctx op userOpHash s = .success r s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : op.signature.size < 2 ^ 256)
    (batch : Address) (hr : r = addressToWord batch)
    (h0 : addressToWord batch ≠ 0) (h1 : addressToWord batch ≠ 1)
    (verifyAggregate : List Claim → ByteArray → Bool) (hsound : BackendSound verifyAggregate)
    (claims : List Claim) (proof : ByteArray)
    (hclaim : (Spec.envelopeKey op.signature, Spec.userOpDigest userOpHash.val) ∈ claims)
    (haccept : verifyAggregate claims proof = true) :
    op.sender = s.sender ∧ Spec.Installed s s.sender ∧
      ∃ signature : ByteArray,
        VerifierSpec.verify (Verity.Core.Uint256.ofNat (Spec.key s s.sender).val)
          (Verity.Core.Uint256.ofNat (Spec.userOpDigest userOpHash.val)) signature = true := by
  obtain ⟨-, hfail | ⟨hzero, -⟩ | ⟨-, hagg⟩⟩ :=
    ValidatorProofs.validateUserOp_result ctx op userOpHash s s' r h hmem hsig
  · exact absurd (hr ▸ hfail) h1
  · exact absurd (hr ▸ hzero) h0
  · obtain ⟨signature, hv⟩ := hsound claims proof haccept _ hclaim
    exact ⟨hagg.sender, hagg.installed, signature, by rw [← hagg.keyMatches]; exact hv⟩

/-- **Direct authorization.** If the validator answers 0 and the contract at its verifier's
address computes leanSPHINCS verification, then the account that asked is the operation's
sender, it has a key installed, and the operation carries a signature by that key over the
operation's digest. -/
theorem direct (ctx : ExecutableCallContext)
    (op : LeanSphincsValidator.PackedUserOperation) (userOpHash : Bytes32)
    (s s' : ContractState)
    (h : LeanSphincsValidator.validateUserOp_registry ctx op userOpHash s = .success 0 s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : op.signature.size < 2 ^ 256)
    (hverifier : VerifierComputes ctx.adversary (Spec.verifier s)) :
    op.sender = s.sender ∧ Spec.Installed s s.sender ∧
      VerifierSpec.verify (Verity.Core.Uint256.ofNat (Spec.key s s.sender).val)
        (Verity.Core.Uint256.ofNat (Spec.userOpDigest userOpHash.val))
        ⟨(Spec.witness op.signature).toArray⟩ = true := by
  have hd := ValidatorProofs.validateUserOp_zero ctx op userOpHash s s' h hmem hsig
  obtain ⟨paid, off, -, hslice, answer, hres, hone⟩ := hd.accepted
  have := hverifier _ _ off paid answer hres hone
  rw [hslice] at this
  exact ⟨hd.sender, hd.installed, this⟩

end LeanSphincs.Authorization
