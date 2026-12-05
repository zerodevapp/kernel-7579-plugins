import LeanSphincs.Kit

/-!
# Loops and byte-level memory, for the verifier proof

- `loopList_sim`: a `forEach` whose body simulates a pure step simulates the fold of that step.
- Bytes of memory (`physicalSlice`) after an `mstore`, inside and outside the written word, and
  the bytes a loaded word stands for.
-/

namespace LeanSphincs.VerifierKit

open Verity Contracts Contracts.ProofKit
open Compiler.CompilationModel.DenoteMemory Compiler.CompilationModel.PhysicalMemory

/-! ## Loops -/

theorem loopList_nil {σ : Type} (a : σ) (body : Nat → σ → Contract σ) (s : ContractState) :
    loopList [] a body s = .success a s := rfl

theorem loopList_cons {σ : Type} (i : Nat) (l : List Nat) (a : σ) (body : Nat → σ → Contract σ) :
    loopList (i :: l) a body = (body i a >>= fun a' => loopList l a' body) := rfl

/-- A loop over `k, k + 1, …, k + m - 1` whose body, from related states, succeeds into related
states: the loop succeeds, and ends related to the fold of the pure step. `R i` relates the
loop's state, the pure state and the contract state before iteration `i`. -/
theorem loopList_sim_range' {σ τ : Type} (R : Nat → σ → τ → ContractState → Prop)
    (body : Nat → σ → Contract σ) (f : Nat → τ → τ) (n : Nat)
    (hstep : ∀ i a b s, i < n → R i a b s →
      ∃ a' s', body i a s = .success a' s' ∧ R (i + 1) a' (f i b) s') :
    ∀ m k a b s, k + m ≤ n → R k a b s →
      ∃ a' s', loopList (List.range' k m) a body s = .success a' s' ∧
        R (k + m) a' ((List.range' k m).foldl (fun b i => f i b) b) s' := by
  intro m
  induction m with
  | zero => intro k a b s _ h; exact ⟨a, s, rfl, h⟩
  | succ m ih =>
    intro k a b s hk h
    obtain ⟨a1, s1, h1, hR⟩ := hstep k a b s (by omega) h
    obtain ⟨a2, s2, h2, hR2⟩ := ih (k + 1) a1 (f k b) s1 (by omega) hR
    refine ⟨a2, s2, ?_, ?_⟩
    · rw [List.range'_succ, loopList_cons, bind_step h1]; exact h2
    · rw [List.range'_succ, List.foldl_cons, show k + (m + 1) = k + 1 + m by omega]; exact hR2

/-- `loopList_sim_range'` for a whole `forEach`: indices `0 … n - 1`. -/
theorem loopList_sim {σ τ : Type} (R : Nat → σ → τ → ContractState → Prop)
    (body : Nat → σ → Contract σ) (f : Nat → τ → τ) (n : Nat)
    (hstep : ∀ i a b s, i < n → R i a b s →
      ∃ a' s', body i a s = .success a' s' ∧ R (i + 1) a' (f i b) s')
    (a : σ) (b : τ) (s : ContractState) (h : R 0 a b s) :
    ∃ a' s', loopList (List.range n) a body s = .success a' s' ∧
      R n a' ((List.range n).foldl (fun b i => f i b) b) s' := by
  have := loopList_sim_range' R body f n hstep n 0 a b s (by omega) h
  rwa [Nat.zero_add, ← List.range_eq_range'] at this

/-! ## Bytes of memory -/

/-- The 32 bytes a loaded word stands for are the 32 physical bytes at its offset. -/
theorem toBE_memory (s : ContractState) (h : Coherent s) (q : Nat) :
    toBE 32 (s.memory q).val = physicalSlice s q 32 := by
  apply List.ext_getElem (by simp)
  intro j hj _
  simp only [toBE_length] at hj
  rw [getElem_toBE 32 _ j hj, h q, digit_wordValue_readWord _ _ _ hj]
  simp [physicalSlice, Memory.slice]

/-- The first 16 bytes of a word's 32 are its top half. -/
theorem take16_toBE32 (x : Nat) : (toBE 32 x).take 16 = toBE 16 (x / 2 ^ 128) := by
  rw [show (32 : Nat) = 16 + 16 from rfl, toBE_append,
    List.take_left' (toBE_length 16 _)]
  norm_num

/-- The first 4 bytes of a word's 32. -/
theorem take4_toBE32 (x : Nat) : (toBE 32 x).take 4 = toBE 4 (x / 2 ^ 224) := by
  rw [show (32 : Nat) = 4 + 28 from rfl, toBE_append, List.take_left' (toBE_length 4 _)]
  norm_num

/-- A slice of a slice. -/
theorem physicalSlice_sub (s : ContractState) (o total off n : Nat) (h : off + n ≤ total) :
    physicalSlice s (o + off) n = ((physicalSlice s o total).drop off).take n := by
  obtain ⟨rest, rfl⟩ : ∃ rest, total = off + (n + rest) := ⟨total - off - n, by omega⟩
  rw [physicalSlice_add s o off, List.drop_left' (length_physicalSlice _ _ _),
    physicalSlice_add s (o + off) n, List.take_left' (length_physicalSlice _ _ _)]

/-- After `mstore(o, v)`, the first `k ≤ 32` bytes at `o` are the first `k` bytes of `v`. -/
theorem slice_mstore_at {o v : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.mstore o v s = .success u s1) (k : Nat) (hk : k ≤ 32) :
    physicalSlice s1 o.val k = (toBE 32 v.val).take k := by
  have ht := physicalSlice_take (s.writePhysicalMemoryValue o.val v) o.val k (32 - k)
  rw [show k + (32 - k) = 32 by omega, physicalSlice_writePhysicalMemoryValue_at] at ht
  rw [mstore_ok h]; exact ht.symm

/-- An `mstore` leaves the bytes outside its word alone. -/
theorem slice_mstore_outside {o v : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.mstore o v s = .success u s1) (q n : Nat)
    (hd : q + n ≤ o.val ∨ o.val + 32 ≤ q) : physicalSlice s1 q n = physicalSlice s q n := by
  rw [mstore_ok h]; exact physicalSlice_writePhysicalMemoryValue_outside s o.val v q n hd

/-- An `mstore` produces a coherent state. -/
theorem coherent_mstore {o v : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.mstore o v s = .success u s1) : Coherent s1 := by
  rw [mstore_ok h]; exact writePhysicalMemoryValue_coherent _ _ _

/-- A `copyBytes` produces a coherent state. -/
theorem coherent_copyBytes {data : ByteArray} {o : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.copyBytes data o s = .success u s1) : Coherent s1 := by
  rw [copyBytes_ok h]; exact copyPhysicalMemory_coherent _ _ _ _ _

/-- `keccak256(o, n)` in a coherent state hashes the `n` physical bytes at `o`. -/
theorem keccak_slice {o n : Uint256} {s : ContractState} (h : Coherent s)
    (hb : o.val + n.val ≤ 2 ^ 256) :
    Contracts.keccak256Live o n s =
      .success (Verity.Core.Uint256.ofNat (keccakBytes (physicalSlice s o.val n.val))) s :=
  keccak256Live_physical o n s h hb

end LeanSphincs.VerifierKit
