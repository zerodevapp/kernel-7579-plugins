import LeanSphincs.Spec

/-!
# The envelope in memory

Both validation paths copy the envelope to `free + 160`, read its tag and key back, hash a
digest preimage at `free`, and hand the verifier the bytes at `free + 196`. These lemmas say
what each read sees.
-/

namespace LeanSphincs.Memory

open Verity Contracts Contracts.ProofKit LeanSphincs LeanSphincs.Kit

/-- `base + c` does not wrap when `base + 8192` fits in a word. -/
theorem add_small (base : Uint256) (c : Nat) (hc : c ≤ 8192) (hb : base.val + 8192 < 2 ^ 256) :
    (EVM.Uint256.add base (Verity.Core.Uint256.ofNat c)).val = base.val + c := by
  rw [add_val base c (by omega)]; exact Nat.mod_eq_of_lt (by omega)

/-- After the envelope is copied to `base + 160`, the word at `base + 160` is its first word and
the word at `base + 164` is its public key. -/
theorem envelope_words {sig : ByteArray} {base : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.copyBytes sig (EVM.Uint256.add base 160) s = .success u s1)
    (hsize : 36 ≤ sig.size) (hb : base.val + 8192 < 2 ^ 256) :
    (EVM.Uint256.shr 224 (s1.memory (EVM.Uint256.add base 160).val)).val = Spec.tag sig ∧
      (s1.memory (EVM.Uint256.add base 164).val).val = Spec.envelopeKey sig := by
  have e160 := add_small base 160 (by norm_num) hb
  have e164 := add_small base 164 (by norm_num) hb
  have h0 := memory_after_copyBytes h 0 (by omega)
  have h4 := memory_after_copyBytes h 4 (by omega)
  rw [show (160 : Uint256) = Verity.Core.Uint256.ofNat 160 from rfl] at h h0 h4 ⊢
  rw [show (164 : Uint256) = Verity.Core.Uint256.ofNat 164 from rfl]
  rw [e160] at h0 h4
  refine ⟨?_, ?_⟩
  · rw [shr_val, e160, ← Nat.add_zero (base.val + 160), h0]; rfl
  · rw [e164, show base.val + 164 = base.val + 160 + 4 by omega, h4]; rfl

/-- An `mstore` leaves the bytes outside its word alone. -/
theorem slice_after_mstore {o v : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.mstore o v s = .success u s1) (q n : Nat) (hd : q + n ≤ o.val ∨ o.val + 32 ≤ q) :
    physicalSlice s1 q n = physicalSlice s q n := by
  rw [mstore_ok h]; exact physicalSlice_writePhysicalMemoryValue_outside s o.val v q n hd

/-- After the envelope is copied to `base + 160`, the 7,740 bytes at `base + 196` are its
witness. -/
theorem witness_after_copy {sig : ByteArray} {base : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.copyBytes sig (EVM.Uint256.add base 160) s = .success u s1)
    (hsize : sig.size = 7776) (hb : base.val + 8192 < 2 ^ 256) :
    physicalSlice s1 (base.val + 196) 7740 = Spec.witness sig := by
  have e160 := add_small base 160 (by norm_num) hb
  rw [show (160 : Uint256) = Verity.Core.Uint256.ofNat 160 from rfl] at h
  have hall : physicalSlice s1 (base.val + 160) (36 + 7740) = sig.data.toList := by
    rw [copyBytes_ok h, e160, show 36 + 7740 = sig.size by omega]
    exact slice_copyFrom_dataByte s.byteMemory sig (base.val + 160)
  rw [physicalSlice_add] at hall
  unfold Spec.witness
  rw [← hall, List.drop_left' (length_physicalSlice _ _ _)]

end LeanSphincs.Memory
