import LeanSphincs.VerifierSpec
import LeanSphincs.VerifierKit

/-!
# The verifier computes leanSPHINCS verification

`verify_eq_spec`: for every public key, digest, signature and state, `verify` succeeds and
returns `VerifierSpec.verify`. The only hypothesis is that the free-memory pointer leaves room
for the verifier's 9,100 bytes of scratch below 2^256.

The proof follows the contract's functions. `Frame` is what every step keeps: memory is
coherent, `PK.seed` sits at `work` and at `list`, and the signature at `work + 1280`.
-/

namespace LeanSphincs.VerifierProofs

open Verity Contracts Contracts.ProofKit LeanSphincs LeanSphincs.Kit LeanSphincs.VerifierKit
open Compiler.CompilationModel.DenoteMemory Compiler.CompilationModel.PhysicalMemory
open LeanSphincs.VerifierSpec (H top16 seedAdrs sigBytes)

/-- What every step of the verifier keeps: memory is coherent, `PK.seed` sits at `work` and at
`list`, the signature at `work + 1280`, and the list being built (FORS roots or chain ends, 16
bytes each) holds the bytes `L` from `list + 48`. -/
structure Frame (work pk : Uint256) (sig : ByteArray) (L : List UInt8) (s : ContractState) :
    Prop where
  coherent : Coherent s
  seedWork : physicalSlice s work.val 16 = top16 pk
  seedList : physicalSlice s (work.val + 96) 16 = top16 pk
  sig : physicalSlice s (work.val + 1280) 7740 = sig.data.toList
  list : physicalSlice s (work.val + 144) L.length = L

/-- `x + c` does not wrap when it stays below 2^256. -/
theorem addc (x : Uint256) (c : Nat) (h : x.val + c < 2 ^ 256) :
    (EVM.Uint256.add x (Verity.Core.Uint256.ofNat c)).val = x.val + c := by
  rw [add_val x c (by omega)]; exact Nat.mod_eq_of_lt h

/-- `a * b` on small numbers. -/
theorem mulc (a b : Nat) (ha : a < 2 ^ 256) (hb : b < 2 ^ 256) (h : a * b < 2 ^ 256) :
    (EVM.Uint256.mul (Verity.Core.Uint256.ofNat a) (Verity.Core.Uint256.ofNat b)).val = a * b := by
  show (Verity.Core.Uint256.ofNat
    ((Verity.Core.Uint256.ofNat a).val * (Verity.Core.Uint256.ofNat b).val)).val = a * b
  simp only [Verity.Core.Uint256.val_ofNat]
  rw [Nat.mod_eq_of_lt (show a < Verity.Core.Uint256.modulus from ha),
    Nat.mod_eq_of_lt (show b < Verity.Core.Uint256.modulus from hb),
    Nat.mod_eq_of_lt (show a * b < Verity.Core.Uint256.modulus from h)]

section

variable {work pk : Uint256} {sig : ByteArray} {L : List UInt8}

/-- A write to the scratch area, `work + 16 … work + 96`, keeps the frame. -/
theorem Frame.mstore {s s1 : ContractState} {o v : Uint256} {u : Unit}
    (F : Frame work pk sig L s) (h : Contracts.mstore o v s = .success u s1)
    (ho : work.val + 16 ≤ o.val ∧ o.val + 32 ≤ work.val + 96) :
    Frame work pk sig L s1 := by
  refine ⟨coherent_mstore h, ?_, ?_, ?_, ?_⟩
  · rw [slice_mstore_outside h _ _ (by omega)]; exact F.seedWork
  · rw [slice_mstore_outside h _ _ (by omega)]; exact F.seedList
  · rw [slice_mstore_outside h _ _ (by omega)]; exact F.sig
  · rw [slice_mstore_outside h _ _ (by omega)]; exact F.list

/-- `seed ‖ adrs ‖ a`: the bytes at `work` after writing `adrs` and `a`. -/
theorem two_writes {s s1 s2 : ContractState} {x a : Uint256} {u1 u2 : Unit}
    (F : Frame work pk sig L s) (hw : work.val + 9100 < 2 ^ 256)
    (h1 : Contracts.mstore (EVM.Uint256.add work 16) x s = .success u1 s1)
    (h2 : Contracts.mstore (EVM.Uint256.add work 48) a s1 = .success u2 s2) :
    Frame work pk sig L s2 ∧ ∀ k, k ≤ 32 →
      physicalSlice s2 work.val (48 + k) = seedAdrs pk x ++ (toBE 32 a.val).take k := by
  have e16 : (EVM.Uint256.add work 16).val = work.val + 16 := addc work 16 (by omega)
  have e48 : (EVM.Uint256.add work 48).val = work.val + 48 := addc work 48 (by omega)
  have F1 := F.mstore h1 (by omega)
  have F2 := F1.mstore h2 (by omega)
  refine ⟨F2, fun k hk => ?_⟩
  rw [show 48 + k = 16 + (32 + k) by omega, physicalSlice_add, physicalSlice_add, F2.seedWork]
  have hadrs : physicalSlice s2 (work.val + 16) 32 = toBE 32 x.val := by
    rw [slice_mstore_outside h2 _ _ (by omega), ← e16, slice_mstore_at h1 32 le_rfl]
    exact List.take_of_length_le (by simp)
  have ha : physicalSlice s2 (work.val + 16 + 32) k = (toBE 32 a.val).take k := by
    rw [show work.val + 16 + 32 = (EVM.Uint256.add work 48).val by omega]
    exact slice_mstore_at h2 k hk
  rw [hadrs, ha]; simp [seedAdrs, List.append_assoc]

/-- `seed ‖ adrs ‖ top16 a ‖ b`: the bytes at `work` after writing `adrs`, `a` and `b`. -/
theorem three_writes {s s1 s2 s3 : ContractState} {x a b : Uint256} {u1 u2 u3 : Unit}
    (F : Frame work pk sig L s) (hw : work.val + 9100 < 2 ^ 256)
    (h1 : Contracts.mstore (EVM.Uint256.add work 16) x s = .success u1 s1)
    (h2 : Contracts.mstore (EVM.Uint256.add work 48) a s1 = .success u2 s2)
    (h3 : Contracts.mstore (EVM.Uint256.add work 64) b s2 = .success u3 s3) :
    Frame work pk sig L s3 ∧ ∀ k, k ≤ 32 →
      physicalSlice s3 work.val (64 + k) =
        seedAdrs pk x ++ top16 a ++ (toBE 32 b.val).take k := by
  have e64 : (EVM.Uint256.add work 64).val = work.val + 64 := addc work 64 (by omega)
  obtain ⟨F2, h48⟩ := two_writes F hw h1 h2
  have F3 := F2.mstore h3 (by omega)
  refine ⟨F3, fun k hk => ?_⟩
  rw [show 64 + k = (48 + 16) + k by omega, physicalSlice_add,
    slice_mstore_outside h3 _ _ (by omega), h48 16 (by omega), take16_toBE32,
    show work.val + (48 + 16) = (EVM.Uint256.add work 64).val by omega, slice_mstore_at h3 k hk]
  rfl

/-- A word loaded from the copied signature: its first `k` bytes are the signature's. -/
theorem Frame.sigRead {s : ContractState} (F : Frame work pk sig L s) (off k : Nat)
    (hk : k ≤ 32) (h : off + k ≤ 7740) :
    (toBE 32 (s.memory (work.val + 1280 + off)).val).take k = sigBytes sig off k := by
  have ht := physicalSlice_take s (work.val + 1280 + off) k (32 - k)
  rw [show k + (32 - k) = 32 by omega] at ht
  rw [toBE_memory s F.coherent, ht, physicalSlice_sub s (work.val + 1280) 7740 off k h, F.sig]
  rfl

/-- `nodeHash` computes the specification's node hash and keeps the frame. -/
theorem nodeHash_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (adrs index node sibling : Uint256) :
    ∃ s', LeanSphincsVerifier.nodeHash work adrs index node sibling s =
        .success (VerifierSpec.nodeHash pk adrs index node ((toBE 32 sibling.val).take 16)) s' ∧
      Frame work pk sig L s' := by
  have hb : work.val + (80 : Uint256).val ≤ 2 ^ 256 := by
    rw [show (80 : Uint256).val = 80 from rfl]; omega
  obtain ⟨s1, h1⟩ : ∃ s1, Contracts.mstore (EVM.Uint256.add work 16) adrs s = .success () s1 :=
    ⟨_, mstore_eq _ _ _⟩
  unfold LeanSphincsVerifier.nodeHash VerifierSpec.nodeHash
  rw [bind_step h1]
  by_cases hc : (bitAnd index 1 == 0) = true
  · obtain ⟨s2, h2⟩ : ∃ s2, Contracts.mstore (EVM.Uint256.add work 48) node s1 = .success () s2 :=
      ⟨_, mstore_eq _ _ _⟩
    obtain ⟨s3, h3⟩ : ∃ s3, Contracts.mstore (EVM.Uint256.add work 64) sibling s2 =
        .success () s3 := ⟨_, mstore_eq _ _ _⟩
    obtain ⟨F3, hs⟩ := three_writes F hw h1 h2 h3
    refine ⟨s3, ?_, F3⟩
    rw [if_pos hc, if_pos hc, bind_step h2, bind_step h3]
    beta_reduce
    rw [bind_step (keccak_slice F3.coherent hb)]
    show ContractResult.success _ _ = _
    rw [show (80 : Uint256).val = 64 + 16 from rfl, hs 16 (by omega)]
    simp only [take16_toBE32]
    rfl
  · obtain ⟨s2, h2⟩ : ∃ s2, Contracts.mstore (EVM.Uint256.add work 48) sibling s1 =
        .success () s2 := ⟨_, mstore_eq _ _ _⟩
    obtain ⟨s3, h3⟩ : ∃ s3, Contracts.mstore (EVM.Uint256.add work 64) node s2 = .success () s3 :=
      ⟨_, mstore_eq _ _ _⟩
    obtain ⟨F3, hs⟩ := three_writes F hw h1 h2 h3
    refine ⟨s3, ?_, F3⟩
    rw [if_neg hc, if_neg hc, bind_step h2, bind_step h3]
    beta_reduce
    rw [bind_step (keccak_slice F3.coherent hb)]
    show ContractResult.success _ _ = _
    rw [show (80 : Uint256).val = 64 + 16 from rfl, hs 16 (by omega)]
    simp only [take16_toBE32]
    rfl

/-- `seed ‖ adrs ‖ top16 value`, hashed: one chain step, or a FORS leaf. The three steps
are given one by one, to be replayed in any `do` block. -/
theorem hash64_steps {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (adrs value : Uint256) :
    ∃ s1 s2, Contracts.mstore (EVM.Uint256.add work 16) adrs s = .success () s1 ∧
      Contracts.mstore (EVM.Uint256.add work 48) value s1 = .success () s2 ∧
      Contracts.keccak256Live work 64 s2 = .success (H (seedAdrs pk adrs ++ top16 value)) s2 ∧
      Frame work pk sig L s2 := by
  have hb : work.val + (64 : Uint256).val ≤ 2 ^ 256 := by
    rw [show (64 : Uint256).val = 64 from rfl]; omega
  obtain ⟨s1, h1⟩ : ∃ s1, Contracts.mstore (EVM.Uint256.add work 16) adrs s = .success () s1 :=
    ⟨_, mstore_eq _ _ _⟩
  obtain ⟨s2, h2⟩ : ∃ s2, Contracts.mstore (EVM.Uint256.add work 48) value s1 = .success () s2 :=
    ⟨_, mstore_eq _ _ _⟩
  obtain ⟨F2, hs⟩ := two_writes F hw h1 h2
  refine ⟨s1, s2, h1, h2, ?_, F2⟩
  rw [keccak_slice F2.coherent hb, show (64 : Uint256).val = 48 + 16 from rfl, hs 16 (by omega),
    take16_toBE32]
  rfl

/-- `chainEnd` computes the specification's chain end, in the top half of its result. -/
theorem chainEnd_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (layerKey digits : Uint256) (chain off : Nat)
    (hoff : off + 16 ≤ 7740) (opening : Uint256) (hop : opening.val = work.val + 1280 + off) :
    ∃ v s', LeanSphincsVerifier.chainEnd work layerKey digits (Verity.Core.Uint256.ofNat chain)
        opening s = .success v s' ∧ Frame work pk sig L s' ∧
      top16 v = VerifierSpec.chainEnd pk layerKey digits sig chain off := by
  obtain ⟨v, s', hloop, F', hv⟩ := loopList_sim
    (fun _ (a : Uint256) (b : List UInt8) st => Frame work pk sig L st ∧ top16 a = b)
    (fun (i : Nat) (value : Uint256) => (do
      Contracts.mstore (EVM.Uint256.add work 16) (bitOr (bitOr layerKey
        (EVM.Uint256.shl 32 (Verity.Core.Uint256.ofNat chain)))
        (EVM.Uint256.add (VerifierSpec.digitOf digits chain) (Verity.Core.Uint256.ofNat i)))
      Contracts.mstore (EVM.Uint256.add work 48) value
      let x ← Contracts.keccak256Live work 64
      Pure.pure x : Contract Uint256))
    (fun i b => top16 (H (seedAdrs pk (bitOr (bitOr layerKey
      (EVM.Uint256.shl 32 (Verity.Core.Uint256.ofNat chain)))
      (EVM.Uint256.add (VerifierSpec.digitOf digits chain) (Verity.Core.Uint256.ofNat i))) ++ b)))
    (EVM.Uint256.sub 3 (VerifierSpec.digitOf digits chain)).val
    (by
      intro i a b st _ ⟨Fst, hab⟩
      obtain ⟨s1, s2, e1, e2, e3, F2⟩ := hash64_steps Fst hw (bitOr (bitOr layerKey
        (EVM.Uint256.shl 32 (Verity.Core.Uint256.ofNat chain)))
        (EVM.Uint256.add (VerifierSpec.digitOf digits chain) (Verity.Core.Uint256.ofNat i))) a
      refine ⟨H (seedAdrs pk (bitOr (bitOr layerKey
        (EVM.Uint256.shl 32 (Verity.Core.Uint256.ofNat chain)))
        (EVM.Uint256.add (VerifierSpec.digitOf digits chain) (Verity.Core.Uint256.ofNat i))) ++
        top16 a), s2, ?_, F2, ?_⟩
      · rw [bind_step e1, bind_step e2, bind_step e3]; rfl
      · rw [hab])
    (s.memory opening.val) (sigBytes sig off 16) s
    ⟨F, by
      rw [hop]; unfold top16
      rw [← take16_toBE32]; exact F.sigRead off 16 (by omega) hoff⟩
  refine ⟨v, s', ?_, F', hv⟩
  unfold LeanSphincsVerifier.chainEnd
  rw [bind_step (mloadLive_eq opening s)]
  erw [bind_step hloop]
  rfl

/-- `x + y` on words does not wrap when the sum stays below 2^256. -/
theorem addv (x y : Uint256) (h : x.val + y.val < 2 ^ 256) :
    (EVM.Uint256.add x y).val = x.val + y.val := by
  have := addc x y.val h
  rwa [ofNat_val] at this

/-- The pointer `p + 16 i` into the copied signature. -/
theorem ptr16 {p : Uint256} {off : Nat} (hp : p.val = work.val + 1280 + off) (i : Nat)
    (hw : work.val + 9100 < 2 ^ 256) (hi : off + 16 * i ≤ 7740) :
    (EVM.Uint256.add p (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i))).val =
      work.val + 1280 + (off + 16 * i) := by
  have hm : (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i)).val = 16 * i :=
    mulc 16 i (by norm_num) (by omega) (by omega)
  rw [addv _ _ (by omega), hm, hp]; omega

/-- The body of the loops that walk up a tree, as `forsTreeRoot` and `pathRoot` have it. -/
def climbBody (work base p : Uint256) (i : Nat) (st : Uint256 × Uint256) :
    Contract (Uint256 × Uint256) :=
  match st with
  | (node, idx) => do
    let x ← Contracts.mloadLive
      (EVM.Uint256.add p (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i)))
    let next ← LeanSphincsVerifier.nodeHash work
      (bitOr base (bitOr (EVM.Uint256.shl 32
        (EVM.Uint256.add (Verity.Core.Uint256.ofNat i) 1)) (EVM.Uint256.shr 1 idx)))
      idx node x
    Pure.pure (next, EVM.Uint256.shr 1 idx)

/-- Walking `n` levels up a tree, with the siblings read from the signature at `off`. -/
theorem climb_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (base p : Uint256) (off n : Nat)
    (hp : p.val = work.val + 1280 + off) (hoff : off + 16 * n ≤ 7740) (node idx : Uint256) :
    ∃ s', Contracts.loopList (List.range n) (node, idx) (climbBody work base p) s =
        .success ((List.range n).foldl
          (fun st level => VerifierSpec.climb pk (VerifierSpec.levelAdrs base) sig off level st)
          (node, idx)) s' ∧ Frame work pk sig L s' := by
  obtain ⟨r, s', hloop, F', hr⟩ := loopList_sim
    (fun _ (a b : Uint256 × Uint256) st => Frame work pk sig L st ∧ a = b) (climbBody work base p)
    (fun level st => VerifierSpec.climb pk (VerifierSpec.levelAdrs base) sig off level st) n
    (by
      intro i a b st hi ⟨Fst, hab⟩
      subst hab
      obtain ⟨node, idx⟩ := a
      have hptr := ptr16 hp i hw (by nlinarith)
      obtain ⟨st', hrun, Fst'⟩ := nodeHash_run Fst hw
        (bitOr base (bitOr (EVM.Uint256.shl 32
          (EVM.Uint256.add (Verity.Core.Uint256.ofNat i) 1)) (EVM.Uint256.shr 1 idx)))
        idx node (st.memory (EVM.Uint256.add p
          (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i))).val)
      refine ⟨_, st', ?_, Fst', rfl⟩
      show (Contracts.mloadLive _ >>= _) st = _
      rw [bind_step (mloadLive_eq _ st), bind_step hrun, hptr,
        Fst.sigRead (off + 16 * i) 16 (by omega) (by nlinarith)]
      rfl)
    (node, idx) (node, idx) s ⟨F, rfl⟩
  exact ⟨s', hr ▸ hloop, F'⟩

/-- `forsTreeRoot` computes the specification's FORS tree root. -/
theorem forsTreeRoot_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (first forsTree : Uint256) (tree off : Nat)
    (hoff : off + 176 ≤ 7740) (opening : Uint256) (hop : opening.val = work.val + 1280 + off) :
    ∃ s', LeanSphincsVerifier.forsTreeRoot work first forsTree (Verity.Core.Uint256.ofNat tree)
        opening s = .success (VerifierSpec.forsTreeRoot pk first forsTree sig tree off) s' ∧
      Frame work pk sig L s' := by
  have hb : work.val + (64 : Uint256).val ≤ 2 ^ 256 := by
    rw [show (64 : Uint256).val = 64 from rfl]; omega
  have e16 : (EVM.Uint256.add work 16).val = work.val + 16 := addc work 16 (by omega)
  obtain ⟨s1, h1⟩ : ∃ s1, Contracts.mstore (EVM.Uint256.add work 16)
      (bitOr forsTree (bitOr (EVM.Uint256.shl 10 (Verity.Core.Uint256.ofNat tree))
        (bitAnd (EVM.Uint256.shr (EVM.Uint256.sub 246
          (EVM.Uint256.mul 10 (Verity.Core.Uint256.ofNat tree))) first) 1023))) s =
      .success () s1 := ⟨_, mstore_eq _ _ _⟩
  have F1 := F.mstore h1 (by omega)
  obtain ⟨s2, h2⟩ : ∃ s2, Contracts.mstore (EVM.Uint256.add work 48) (s1.memory opening.val) s1 =
      .success () s2 := ⟨_, mstore_eq _ _ _⟩
  obtain ⟨F2, hs⟩ := two_writes F hw h1 h2
  have hk := keccak_slice F2.coherent hb
  rw [show (64 : Uint256).val = 48 + 16 from rfl, hs 16 (by omega), hop,
    F1.sigRead off 16 (by omega) (by omega)] at hk
  have p16 : (EVM.Uint256.add opening 16).val = work.val + 1280 + (off + 16) := by
    have := addc opening 16 (by omega)
    rw [hop] at this; omega
  obtain ⟨s3, hloop, F3⟩ := climb_run F2 hw forsTree (EVM.Uint256.add opening 16) (off + 16) 10
    p16 (by omega) _ _
  refine ⟨s3, ?_, F3⟩
  unfold LeanSphincsVerifier.forsTreeRoot VerifierSpec.forsTreeRoot
  rw [bind_step h1, bind_step (mloadLive_eq opening s1), bind_step h2, bind_step hk]
  erw [bind_step hloop]
  rfl

/-- `pathRoot` computes the specification's walk up a layer's tree. -/
theorem pathRoot_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (pathAdrs height leaf0 leafNode : Uint256) (off : Nat)
    (hoff : off + 16 * height.val ≤ 7740) (opening : Uint256)
    (hop : opening.val = work.val + 1280 + off) :
    ∃ s', LeanSphincsVerifier.pathRoot work pathAdrs height leaf0 leafNode opening s =
        .success ((List.range height.val).foldl
          (fun st level => VerifierSpec.climb pk (VerifierSpec.levelAdrs pathAdrs) sig off level st)
          (leafNode, leaf0)).1 s' ∧ Frame work pk sig L s' := by
  obtain ⟨s1, hloop, F1⟩ := climb_run F hw pathAdrs opening off height.val hop hoff leafNode leaf0
  refine ⟨s1, ?_, F1⟩
  unfold LeanSphincsVerifier.pathRoot
  erw [bind_step hloop]
  rfl

/-! ## The list of roots or chain ends -/

theorem top16_length (w : Uint256) : (top16 w).length = 16 := toBE_length 16 _

/-- A new list starts empty. -/
theorem Frame.nil {s : ContractState} (F : Frame work pk sig L s) : Frame work pk sig [] s :=
  ⟨F.coherent, F.seedWork, F.seedList, F.sig, by simp [physicalSlice, Memory.slice]⟩

/-- Writing a value right after the list appends its 16 bytes. -/
theorem Frame.push {s s1 : ContractState} {o v : Uint256} {u : Unit}
    (F : Frame work pk sig L s) (h : Contracts.mstore o v s = .success u s1)
    (ho : o.val = work.val + 144 + L.length) (hl : L.length + 32 ≤ 1136) :
    Frame work pk sig (L ++ top16 v) s1 := by
  refine ⟨coherent_mstore h, ?_, ?_, ?_, ?_⟩
  · rw [slice_mstore_outside h _ _ (by omega)]; exact F.seedWork
  · rw [slice_mstore_outside h _ _ (by omega)]; exact F.seedList
  · rw [slice_mstore_outside h _ _ (by omega)]; exact F.sig
  · rw [List.length_append, top16_length, physicalSlice_add,
      slice_mstore_outside h _ _ (by omega), F.list, ← ho, slice_mstore_at h 16 (by omega),
      take16_toBE32]
    rfl

/-- Writing the list's address and hashing: `seed ‖ adrs ‖ list`. -/
theorem list_hash {s s1 : ContractState} {adrs n : Uint256} {u : Unit}
    (F : Frame work pk sig L s) (hw : work.val + 9100 < 2 ^ 256)
    (h : Contracts.mstore (EVM.Uint256.add (EVM.Uint256.add work 96) 16) adrs s = .success u s1)
    (hn : n.val = 48 + L.length) (hl : L.length ≤ 1104) :
    Contracts.keccak256Live (EVM.Uint256.add work 96) n s1 =
      .success (H (seedAdrs pk adrs ++ L)) s1 ∧ Frame work pk sig L s1 := by
  have e96 : (EVM.Uint256.add work 96).val = work.val + 96 := addc work 96 (by omega)
  have e112 : (EVM.Uint256.add (EVM.Uint256.add work 96) 16).val = work.val + 112 := by
    have h16 := addc (EVM.Uint256.add work 96) 16 (by omega)
    rw [e96] at h16; exact h16.trans (by omega)
  have F1 : Frame work pk sig L s1 := by
    refine ⟨coherent_mstore h, ?_, ?_, ?_, ?_⟩
    · rw [slice_mstore_outside h _ _ (by omega)]; exact F.seedWork
    · rw [slice_mstore_outside h _ _ (by omega)]; exact F.seedList
    · rw [slice_mstore_outside h _ _ (by omega)]; exact F.sig
    · rw [slice_mstore_outside h _ _ (by omega)]; exact F.list
  refine ⟨?_, F1⟩
  rw [keccak_slice F1.coherent (by omega), e96, hn,
    show 48 + L.length = 16 + (32 + L.length) by omega, physicalSlice_add, physicalSlice_add,
    F1.seedList, show work.val + 96 + 16 + 32 = work.val + 144 by omega, F1.list,
    show work.val + 96 + 16 = (EVM.Uint256.add (EVM.Uint256.add work 96) 16).val by omega,
    slice_mstore_at h 32 le_rfl, List.take_of_length_le (by simp)]
  simp [H, seedAdrs, List.append_assoc]

/-- Folding a sum and an appended list at once. -/
theorem foldl_pair (g : Nat → Uint256) (h : Nat → List UInt8) (z : Uint256) (n : Nat) :
    (List.range n).foldl
        (fun (b : Uint256 × List UInt8) i => (EVM.Uint256.add b.1 (g i), b.2 ++ h i)) (z, []) =
      ((List.range n).foldl (fun sum i => EVM.Uint256.add sum (g i)) z,
        ((List.range n).map h).flatten) := by
  induction n with
  | zero => rfl
  | succ n ih => simp [List.range_succ, ih]

/-- The pointer `list + 48 + 16 i`. -/
theorem listPtr (hw : work.val + 9100 < 2 ^ 256) (i : Nat) (hi : i < 64) :
    (EVM.Uint256.add (EVM.Uint256.add (EVM.Uint256.add work 96) 48)
      (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i))).val = work.val + 144 + 16 * i := by
  have e96 : (EVM.Uint256.add work 96).val = work.val + 96 := addc work 96 (by omega)
  have e144 : (EVM.Uint256.add (EVM.Uint256.add work 96) 48).val = work.val + 144 := by
    have h48 := addc (EVM.Uint256.add work 96) 48 (by omega)
    rw [e96] at h48; exact h48.trans (by omega)
  have hm : (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i)).val = 16 * i :=
    mulc 16 i (by norm_num) (by omega) (by omega)
  rw [addv _ _ (by omega), hm, e144]

/-- The body of `layerRoot`'s loop over the 64 chains. -/
def chainsBody (work layerKey digits opening : Uint256) (i : Nat) (sum : Uint256) :
    Contract Uint256 := do
  let value ← LeanSphincsVerifier.chainEnd work layerKey digits (Verity.Core.Uint256.ofNat i)
    (EVM.Uint256.add (EVM.Uint256.add opening 4)
      (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i)))
  Contracts.mstore (EVM.Uint256.add (EVM.Uint256.add (EVM.Uint256.add work 96) 48)
    (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i))) value
  Pure.pure (EVM.Uint256.add sum (VerifierSpec.digitOf digits i))

/-- The 64 chains: the digit sum, and the chain ends in the list. -/
theorem chains_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (layerKey digits opening : Uint256) (off : Nat)
    (hoff : off + 1028 ≤ 7740) (hop : opening.val = work.val + 1280 + off) :
    ∃ s', Contracts.loopList (List.range 64) (0 : Uint256)
        (chainsBody work layerKey digits opening) s =
        .success (VerifierSpec.digitSum digits) s' ∧
      Frame work pk sig (((List.range 64).map fun chain =>
        VerifierSpec.chainEnd pk layerKey digits sig chain (off + 4 + 16 * chain)).flatten) s' ∧
      (((List.range 64).map fun chain =>
        VerifierSpec.chainEnd pk layerKey digits sig chain (off + 4 + 16 * chain)).flatten).length =
        1024 := by
  have p4 : (EVM.Uint256.add opening 4).val = work.val + 1280 + (off + 4) := by
    have h4 := addc opening 4 (by omega)
    rw [hop] at h4; exact h4.trans (by omega)
  obtain ⟨sum, s', hloop, hsum, hlen, F'⟩ := loopList_sim
    (fun i (a : Uint256) (b : Uint256 × List UInt8) st =>
      a = b.1 ∧ b.2.length = 16 * i ∧ Frame work pk sig b.2 st)
    (chainsBody work layerKey digits opening)
    (fun i b => (EVM.Uint256.add b.1 (VerifierSpec.digitOf digits i),
      b.2 ++ VerifierSpec.chainEnd pk layerKey digits sig i (off + 4 + 16 * i))) 64
    (by
      intro i a b st hi ⟨hab, hlen, Fst⟩
      obtain ⟨v, st1, hrun, F1, hv⟩ := chainEnd_run Fst hw layerKey digits i (off + 4 + 16 * i)
        (by omega) _ (ptr16 p4 i hw (by omega))
      obtain ⟨st2, h2⟩ : ∃ st2, Contracts.mstore
          (EVM.Uint256.add (EVM.Uint256.add (EVM.Uint256.add work 96) 48)
            (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i))) v st1 = .success () st2 :=
        ⟨_, mstore_eq _ _ _⟩
      have F2 := F1.push h2 (by rw [listPtr hw i hi, hlen]) (by omega)
      rw [hv] at F2
      refine ⟨EVM.Uint256.add a (VerifierSpec.digitOf digits i), st2, ?_, by rw [hab], ?_, F2⟩
      · unfold chainsBody
        rw [bind_step hrun, bind_step h2]; rfl
      · rw [List.length_append, hlen, ← hv, top16_length]; omega)
    0 (0, []) s ⟨rfl, rfl, F.nil⟩
  rw [foldl_pair] at hsum hlen F'
  rw [hsum] at hloop
  exact ⟨s', hloop, F', hlen⟩

/-- `layerRoot`, with the layer's address fields as parameters. -/
def layerBody (work height leaf0 treeAdrs layerKey node opening : Uint256) :
    Contract (Uint256 × Uint256) := do
  Contracts.mstore (EVM.Uint256.add work 16) (bitOr layerKey (EVM.Uint256.shl 96 7))
  Contracts.mstore (EVM.Uint256.add work 48) node
  let x ← Contracts.mloadLive opening
  Contracts.mstore (EVM.Uint256.add work 64) x
  let x ← Contracts.keccak256Live work 68
  let sum ← Contracts.loopList (List.range 64) (0 : Uint256)
    (chainsBody work layerKey (EVM.Uint256.shr 128 x) opening)
  Contracts.mstore (EVM.Uint256.add (EVM.Uint256.add work 96) 16)
    (bitOr layerKey (EVM.Uint256.shl 96 1))
  let leafNode ← Contracts.keccak256Live (EVM.Uint256.add work 96) 1072
  let top ← LeanSphincsVerifier.pathRoot work (bitOr treeAdrs (EVM.Uint256.shl 96 2)) height leaf0
    leafNode (EVM.Uint256.add opening 1028)
  Pure.pure (top, sum)

/-- One layer: the digits, the 64 chains, the leaf and the path. -/
theorem layerBody_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (height leaf0 treeAdrs layerKey node opening : Uint256)
    (off : Nat) (hoff : off + 1028 + 16 * height.val ≤ 7740)
    (hop : opening.val = work.val + 1280 + off) :
    ∃ L' s', layerBody work height leaf0 treeAdrs layerKey node opening s =
        .success
          (let digits := EVM.Uint256.shr 128 (H (seedAdrs pk (bitOr layerKey (EVM.Uint256.shl 96 7)) ++
            top16 node ++ sigBytes sig off 4))
          let ends := (List.range 64).map fun chain =>
            VerifierSpec.chainEnd pk layerKey digits sig chain (off + 4 + 16 * chain)
          let leafNode := H (seedAdrs pk (bitOr layerKey (EVM.Uint256.shl 96 1)) ++ ends.flatten)
          (((List.range height.val).foldl
            (fun st level => VerifierSpec.climb pk
              (VerifierSpec.levelAdrs (bitOr treeAdrs (EVM.Uint256.shl 96 2))) sig (off + 1028)
              level st) (leafNode, leaf0)).1, VerifierSpec.digitSum digits)) s' ∧
      Frame work pk sig L' s' := by
  have hb : work.val + (68 : Uint256).val ≤ 2 ^ 256 := by
    rw [show (68 : Uint256).val = 68 from rfl]; omega
  obtain ⟨s1, h1⟩ : ∃ s1, Contracts.mstore (EVM.Uint256.add work 16)
      (bitOr layerKey (EVM.Uint256.shl 96 7)) s = .success () s1 := ⟨_, mstore_eq _ _ _⟩
  obtain ⟨s2, h2⟩ : ∃ s2, Contracts.mstore (EVM.Uint256.add work 48) node s1 = .success () s2 :=
    ⟨_, mstore_eq _ _ _⟩
  obtain ⟨F2, -⟩ := two_writes F hw h1 h2
  obtain ⟨s3, h3⟩ : ∃ s3, Contracts.mstore (EVM.Uint256.add work 64) (s2.memory opening.val) s2 =
      .success () s3 := ⟨_, mstore_eq _ _ _⟩
  obtain ⟨F3, hs⟩ := three_writes F hw h1 h2 h3
  have hk := keccak_slice F3.coherent hb
  rw [show (68 : Uint256).val = 64 + 4 from rfl, hs 4 (by omega), hop,
    F2.sigRead off 4 (by omega) (by omega)] at hk
  obtain ⟨s4, hloop, F4, hlen⟩ := chains_run F3 hw layerKey
    (EVM.Uint256.shr 128 (H (seedAdrs pk (bitOr layerKey (EVM.Uint256.shl 96 7)) ++
      top16 node ++ sigBytes sig off 4))) opening off (by omega) hop
  obtain ⟨s5, h5⟩ : ∃ s5, Contracts.mstore (EVM.Uint256.add (EVM.Uint256.add work 96) 16)
      (bitOr layerKey (EVM.Uint256.shl 96 1)) s4 = .success () s5 := ⟨_, mstore_eq _ _ _⟩
  obtain ⟨hk2, F5⟩ := list_hash (n := 1072) F4 hw h5 (by rw [hlen]; rfl) (by omega)
  have p1028 : (EVM.Uint256.add opening 1028).val = work.val + 1280 + (off + 1028) := by
    have h := addc opening 1028 (by omega)
    rw [hop] at h; exact h.trans (by omega)
  obtain ⟨s6, hpath, F6⟩ := pathRoot_run F5 hw (bitOr treeAdrs (EVM.Uint256.shl 96 2)) height
    leaf0 _ (off + 1028) (by omega) _ p1028
  refine ⟨_, s6, ?_, F6⟩
  unfold layerBody
  rw [bind_step h1, bind_step h2, bind_step (mloadLive_eq opening s2), bind_step h3,
    bind_step hk]
  erw [bind_step hloop]
  rw [bind_step h5, bind_step hk2, bind_step hpath]
  rfl

/-- `layerRoot` computes the specification's layer. -/
theorem layerRoot_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (layer index node opening : Uint256) (off : Nat)
    (hoff : off + 1028 + 16 * (VerifierSpec.layerHeight layer).val ≤ 7740)
    (hop : opening.val = work.val + 1280 + off) :
    ∃ L' s', LeanSphincsVerifier.layerRoot work layer index node opening s =
        .success (VerifierSpec.layerRoot pk sig layer index node off) s' ∧
      Frame work pk sig L' s' :=
  layerBody_run F hw _ _ _ _ node opening off hoff hop

/-! ## The top-level function -/

/-- The pointer `sig + c + m i` into the copied signature. -/
theorem sigPtr (hw : work.val + 9100 < 2 ^ 256) (c m i : Nat) (h : c + m * i ≤ 7740)
    (hm : m < 2 ^ 256) (hi : i < 2 ^ 256) :
    (EVM.Uint256.add (EVM.Uint256.add (EVM.Uint256.add work 1280) (Verity.Core.Uint256.ofNat c))
      (EVM.Uint256.mul (Verity.Core.Uint256.ofNat m) (Verity.Core.Uint256.ofNat i))).val =
      work.val + 1280 + (c + m * i) := by
  have e1280 : (EVM.Uint256.add work 1280).val = work.val + 1280 := addc work 1280 (by omega)
  have ec := addc (EVM.Uint256.add work 1280) c (by omega)
  have em := mulc m i hm hi (by omega)
  rw [addv _ _ (by omega), em, ec, e1280]; omega

/-- `R ‖ PK ‖ M`: the 80 bytes at `work` after the first three writes of `verify`. -/
theorem hmsg_prefix {s s1 s2 s3 : ContractState} {r key digest : Uint256} {u1 u2 u3 : Unit}
    (hw : work.val + 9100 < 2 ^ 256)
    (h1 : Contracts.mstore work r s = .success u1 s1)
    (h2 : Contracts.mstore (EVM.Uint256.add work 16) key s1 = .success u2 s2)
    (h3 : Contracts.mstore (EVM.Uint256.add work 48) digest s2 = .success u3 s3) :
    physicalSlice s3 work.val 80 =
      (toBE 32 r.val).take 16 ++ toBE 32 key.val ++ toBE 32 digest.val := by
  have e16 : (EVM.Uint256.add work 16).val = work.val + 16 := addc work 16 (by omega)
  have e48 : (EVM.Uint256.add work 48).val = work.val + 48 := addc work 48 (by omega)
  have hA : physicalSlice s3 work.val 16 = (toBE 32 r.val).take 16 := by
    rw [slice_mstore_outside h3 _ _ (by omega), slice_mstore_outside h2 _ _ (by omega),
      slice_mstore_at h1 16 (by omega)]
  have hB : physicalSlice s3 (work.val + 16) 32 = toBE 32 key.val := by
    rw [slice_mstore_outside h3 _ _ (by omega), ← e16, slice_mstore_at h2 32 le_rfl,
      List.take_of_length_le (by simp)]
  have hC : physicalSlice s3 (work.val + 16 + 32) 32 = toBE 32 digest.val := by
    rw [show work.val + 16 + 32 = (EVM.Uint256.add work 48).val by omega,
      slice_mstore_at h3 32 le_rfl, List.take_of_length_le (by simp)]
  rw [show (80 : Nat) = 16 + (32 + 32) from rfl, physicalSlice_add, physicalSlice_add, hA, hB, hC]
  simp [List.append_assoc]

/-- Writing the counter word after an 80-byte prefix: 84 bytes to hash. -/
theorem hmsg_counter {s s1 : ContractState} {c : Uint256} {u : Unit} {P : List UInt8}
    (hw : work.val + 9100 < 2 ^ 256) (hP : physicalSlice s work.val 80 = P)
    (h : Contracts.mstore (EVM.Uint256.add work 80) c s = .success u s1) :
    physicalSlice s1 work.val 84 = P ++ toBE 4 (c.val / 2 ^ 224) ∧
      physicalSlice s1 work.val 80 = P := by
  have e80 : (EVM.Uint256.add work 80).val = work.val + 80 := addc work 80 (by omega)
  have hpre : physicalSlice s1 work.val 80 = P := by
    rw [slice_mstore_outside h _ _ (by omega), hP]
  refine ⟨?_, hpre⟩
  rw [show (84 : Nat) = 80 + 4 from rfl, physicalSlice_add, hpre, ← e80,
    slice_mstore_at h 4 (by omega), take4_toBE32]

/-- A write below the copied signature leaves it alone. -/
theorem sig_kept {s s1 : ContractState} {o v : Uint256} {u : Unit}
    (h : Contracts.mstore o v s = .success u s1) (ho : o.val + 32 ≤ work.val + 1280) :
    physicalSlice s1 (work.val + 1280) 7740 = physicalSlice s (work.val + 1280) 7740 :=
  slice_mstore_outside h _ _ (by omega)

/-- Folding appends is flattening a map. -/
theorem foldl_append_map (h : Nat → List UInt8) (n : Nat) :
    (List.range n).foldl (fun (b : List UInt8) i => b ++ h i) [] =
      ((List.range n).map h).flatten := by
  induction n with
  | zero => rfl
  | succ n ih => simp [List.range_succ, ih]

/-- The body of `verify`'s loop over the 24 FORS trees. -/
def forsBody (work first forsTree : Uint256) (i : Nat) (_ : Unit) : Contract Unit := do
  let root ← LeanSphincsVerifier.forsTreeRoot work first forsTree (Verity.Core.Uint256.ofNat i)
    (EVM.Uint256.add (EVM.Uint256.add (EVM.Uint256.add work 1280) 16)
      (EVM.Uint256.mul 176 (Verity.Core.Uint256.ofNat i)))
  Contracts.mstore (EVM.Uint256.add (EVM.Uint256.add (EVM.Uint256.add work 96) 48)
    (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i))) root
  Pure.pure ()

/-- The 24 FORS trees: their roots end up in the list. -/
theorem fors_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (first forsTree : Uint256) :
    ∃ s', Contracts.loopList (List.range 24) () (forsBody work first forsTree) s =
        .success () s' ∧
      Frame work pk sig ((VerifierSpec.forsRoots pk first forsTree sig).flatMap top16) s' ∧
      ((VerifierSpec.forsRoots pk first forsTree sig).flatMap top16).length = 384 := by
  obtain ⟨u, s', hloop, hlen, F'⟩ := loopList_sim
    (fun i (_ : Unit) (b : List UInt8) st => b.length = 16 * i ∧ Frame work pk sig b st)
    (forsBody work first forsTree)
    (fun i b => b ++ top16 (VerifierSpec.forsTreeRoot pk first forsTree sig i (16 + 176 * i))) 24
    (by
      intro i a b st hi ⟨hlen, Fst⟩
      obtain ⟨st1, hrun, F1⟩ := forsTreeRoot_run Fst hw first forsTree i (16 + 176 * i)
        (by omega) _ (sigPtr hw 16 176 i (by omega) (by norm_num) (by omega))
      obtain ⟨st2, h2⟩ : ∃ st2, Contracts.mstore
          (EVM.Uint256.add (EVM.Uint256.add (EVM.Uint256.add work 96) 48)
            (EVM.Uint256.mul 16 (Verity.Core.Uint256.ofNat i)))
          (VerifierSpec.forsTreeRoot pk first forsTree sig i (16 + 176 * i)) st1 =
          .success () st2 := ⟨_, mstore_eq _ _ _⟩
      have F2 := F1.push h2 (by rw [listPtr hw i (by omega), hlen]) (by omega)
      refine ⟨(), st2, ?_, ?_, F2⟩
      · unfold forsBody
        erw [bind_step hrun]
        rw [bind_step h2]; rfl
      · rw [List.length_append, hlen, top16_length]; omega)
    () [] s ⟨rfl, F.nil⟩
  have hflat : (List.range 24).foldl (fun (b : List UInt8) i =>
      b ++ top16 (VerifierSpec.forsTreeRoot pk first forsTree sig i (16 + 176 * i))) [] =
      (VerifierSpec.forsRoots pk first forsTree sig).flatMap top16 := by
    rw [foldl_append_map]
    simp [VerifierSpec.forsRoots, List.flatMap, List.map_map, Function.comp_def]
  rw [hflat] at hlen F'
  exact ⟨s', hloop, F', hlen⟩

/-- The body of `verify`'s loop over the three hypertree layers. -/
def layersBody (work : Uint256) (i : Nat) (st : Nat × Uint256 × Uint256) :
    Contract (Nat × Uint256 × Uint256) :=
  match st with
  | (ok, node, index) => do
    let r ← LeanSphincsVerifier.layerRoot work (Verity.Core.Uint256.ofNat i) index node
      (EVM.Uint256.add (EVM.Uint256.add (EVM.Uint256.add work 1280) 4240)
        (EVM.Uint256.mul 1156 (Verity.Core.Uint256.ofNat i)))
    match r with
    | (top, sum) =>
      if (sum != 128) = true then do
        let _ ← (Pure.pure PUnit.unit : Contract PUnit)
        Pure.pure (0, top, EVM.Uint256.shr (EVM.Uint256.add 8 (EVM.Uint256.mul 2
          (EVM.Uint256.div (Verity.Core.Uint256.ofNat i) 2))) index)
      else do
        let _ ← (Pure.pure () : Contract Unit)
        Pure.pure (ok, top, EVM.Uint256.shr (EVM.Uint256.add 8 (EVM.Uint256.mul 2
          (EVM.Uint256.div (Verity.Core.Uint256.ofNat i) 2))) index)

theorem layerHeight_val (i : Nat) (hi : i < 3) :
    (VerifierSpec.layerHeight (Verity.Core.Uint256.ofNat i)).val = if i = 2 then 10 else 8 := by
  interval_cases i <;> rfl

/-- The three hypertree layers. -/
theorem layers_run {s : ContractState} (F : Frame work pk sig L s)
    (hw : work.val + 9100 < 2 ^ 256) (node index : Uint256) :
    ∃ L' s', Contracts.loopList (List.range 3) ((1 : Nat), node, index) (layersBody work) s =
        .success ((List.range 3).foldl (fun st layer => VerifierSpec.layerStep pk sig layer st)
          ((1 : Nat), node, index)) s' ∧ Frame work pk sig L' s' := by
  obtain ⟨r, s', hloop, hr, L', F'⟩ := loopList_sim
    (fun _ (a b : Nat × Uint256 × Uint256) st => a = b ∧ ∃ L', Frame work pk sig L' st)
    (layersBody work) (fun layer st => VerifierSpec.layerStep pk sig layer st) 3
    (by
      intro i a b st hi ⟨hab, Lst, Fst⟩
      subst hab
      obtain ⟨ok, node, index⟩ := a
      have hh := layerHeight_val i hi
      obtain ⟨L1, st1, hrun, F1⟩ := layerRoot_run Fst hw (Verity.Core.Uint256.ofNat i) index node
        _ (4240 + 1156 * i) (by rw [hh]; split_ifs <;> omega)
        (sigPtr hw 4240 1156 i (by omega) (by norm_num) (by omega))
      refine ⟨VerifierSpec.layerStep pk sig i (ok, node, index), st1, ?_, rfl, L1, F1⟩
      unfold layersBody VerifierSpec.layerStep
      dsimp only
      erw [bind_step hrun]
      generalize VerifierSpec.layerRoot pk sig (Verity.Core.Uint256.ofNat i) index node
        (4240 + 1156 * i) = res
      obtain ⟨top, sum⟩ := res
      by_cases hc : (sum != 128) = true
      · simp only [hc, if_true]; rfl
      · simp only [hc]; rfl)
    ((1 : Nat), node, index) ((1 : Nat), node, index) s ⟨rfl, L, F⟩
  rw [hr] at hloop
  exact ⟨L', s', hloop, F'⟩

end

/-- **The verifier computes leanSPHINCS verification.** For every public key, digest,
signature and state, `verify` succeeds and returns `VerifierSpec.verify`. -/
theorem verify_eq_spec (pk digest : Bytes32) (sig : ByteArray) (s : ContractState)
    (hw : (s.memory 64).val + 9100 < 2 ^ 256) (hsig : sig.size < 2 ^ 256) :
    ∃ s', LeanSphincsVerifier.verify pk digest sig s =
      .success (VerifierSpec.verify pk digest sig) s' := by
  by_cases hlen : (bytesLength sig != LeanSphincsVerifier.signatureBytes) = true
  · refine ⟨s, ?_⟩
    have hne : (sig.size != 7740) = true := by
      simp only [bne_iff_ne, ne_eq] at hlen ⊢
      intro h; apply hlen
      unfold bytesLength; rw [h]; rfl
    unfold LeanSphincsVerifier.verify VerifierSpec.verify
    rw [if_pos hlen, if_pos hne]; rfl
  have hsz : sig.size = 7740 := size_of_len hsig (by simpa using hlen)
  have hnot : ¬ (sig.size != 7740) = true := by simp [hsz]
  generalize hwork : s.memory 64 = work at hw
  have e1280 : (EVM.Uint256.add work 1280).val = work.val + 1280 := addc work 1280 (by omega)
  have e16 : (EVM.Uint256.add work 16).val = work.val + 16 := addc work 16 (by omega)
  have e48 : (EVM.Uint256.add work 48).val = work.val + 48 := addc work 48 (by omega)
  have e80 : (EVM.Uint256.add work 80).val = work.val + 80 := addc work 80 (by omega)
  have e96 : (EVM.Uint256.add work 96).val = work.val + 96 := addc work 96 (by omega)
  -- the signature, copied
  obtain ⟨s1, hc1⟩ : ∃ s1, Contracts.copyBytes sig (EVM.Uint256.add work 1280) s = .success () s1 :=
    ⟨_, copyBytes_run _ _ _⟩
  have coh1 := coherent_copyBytes hc1
  have sig1 : physicalSlice s1 (work.val + 1280) 7740 = sig.data.toList := by
    have h := slice_copyFrom_dataByte s.byteMemory sig (work.val + 1280)
    rw [hsz] at h
    rw [copyBytes_ok hc1, e1280, hsz]; exact h
  have hR : (toBE 32 (s1.memory (EVM.Uint256.add work 1280).val).val).take 16 =
      sigBytes sig 0 16 := by
    have ht := physicalSlice_take s1 (work.val + 1280) 16 16
    rw [e1280, toBE_memory s1 coh1, ht, ← Nat.add_zero (work.val + 1280),
      physicalSlice_sub s1 (work.val + 1280) 7740 0 16 (by omega), sig1]
    rfl
  -- H_msg, twice
  obtain ⟨s2, h2⟩ : ∃ s2, Contracts.mstore work (s1.memory (EVM.Uint256.add work 1280).val) s1 =
      .success () s2 := ⟨_, mstore_eq _ _ _⟩
  obtain ⟨s3, h3⟩ : ∃ s3, Contracts.mstore (EVM.Uint256.add work 16) pk s2 = .success () s3 :=
    ⟨_, mstore_eq _ _ _⟩
  obtain ⟨s4, h4⟩ : ∃ s4, Contracts.mstore (EVM.Uint256.add work 48) digest s3 = .success () s4 :=
    ⟨_, mstore_eq _ _ _⟩
  obtain ⟨s5, h5⟩ : ∃ s5, Contracts.mstore (EVM.Uint256.add work 80) 0 s4 = .success () s5 :=
    ⟨_, mstore_eq _ _ _⟩
  obtain ⟨s6, h6⟩ : ∃ s6, Contracts.mstore (EVM.Uint256.add work 80) (EVM.Uint256.shl 224 1) s5 =
      .success () s6 := ⟨_, mstore_eq _ _ _⟩
  have hP := hmsg_prefix hw h2 h3 h4
  rw [hR] at hP
  obtain ⟨c5, p5⟩ := hmsg_counter hw hP h5
  obtain ⟨c6, -⟩ := hmsg_counter hw p5 h6
  have hb84 : work.val + (84 : Uint256).val ≤ 2 ^ 256 := by
    rw [show (84 : Uint256).val = 84 from rfl]; omega
  have hk1 : Contracts.keccak256Live work 84 s5 =
      .success (VerifierSpec.hmsg pk digest sig 0) s5 := by
    rw [keccak_slice (coherent_mstore h5) hb84, show (84 : Uint256).val = 84 from rfl, c5]; rfl
  have hk2 : Contracts.keccak256Live work 84 s6 =
      .success (VerifierSpec.hmsg pk digest sig (EVM.Uint256.shl 224 1)) s6 := by
    rw [keccak_slice (coherent_mstore h6) hb84, show (84 : Uint256).val = 84 from rfl, c6]; rfl
  -- PK.seed in place: the frame
  obtain ⟨s7, h7⟩ : ∃ s7, Contracts.mstore work pk s6 = .success () s7 := ⟨_, mstore_eq _ _ _⟩
  obtain ⟨s8, h8⟩ : ∃ s8, Contracts.mstore (EVM.Uint256.add work 96) pk s7 = .success () s8 :=
    ⟨_, mstore_eq _ _ _⟩
  have F8 : Frame work pk sig [] s8 := by
    refine ⟨coherent_mstore h8, ?_, ?_, ?_, by simp [physicalSlice, Memory.slice]⟩
    · rw [slice_mstore_outside h8 _ _ (by omega), slice_mstore_at h7 16 (by omega),
        take16_toBE32]; rfl
    · rw [← e96, slice_mstore_at h8 16 (by omega), take16_toBE32]; rfl
    · rw [sig_kept h8 (by omega), sig_kept h7 (by omega), sig_kept h6 (by omega),
        sig_kept h5 (by omega), sig_kept h4 (by omega), sig_kept h3 (by omega),
        sig_kept h2 (by omega), sig1]
  -- FORS
  obtain ⟨s9, hfors, F9, hlen9⟩ := fors_run F8 hw (VerifierSpec.hmsg pk digest sig 0)
    (bitOr (VerifierSpec.forsKey (VerifierSpec.index0 (VerifierSpec.hmsg pk digest sig 0)
      (VerifierSpec.hmsg pk digest sig (EVM.Uint256.shl 224 1)))) (EVM.Uint256.shl 96 3))
  obtain ⟨s10, h10⟩ : ∃ s10, Contracts.mstore (EVM.Uint256.add (EVM.Uint256.add work 96) 16)
      (bitOr (VerifierSpec.forsKey (VerifierSpec.index0 (VerifierSpec.hmsg pk digest sig 0)
        (VerifierSpec.hmsg pk digest sig (EVM.Uint256.shl 224 1)))) (EVM.Uint256.shl 96 4)) s9 =
      .success () s10 := ⟨_, mstore_eq _ _ _⟩
  obtain ⟨hk3, F10⟩ := list_hash (n := 432) F9 hw h10 (by rw [hlen9]; rfl) (by omega)
  -- the hypertree
  obtain ⟨L', s11, hlayers, -⟩ := layers_run F10 hw
    (VerifierSpec.forsRoot pk (VerifierSpec.hmsg pk digest sig 0)
      (VerifierSpec.index0 (VerifierSpec.hmsg pk digest sig 0)
        (VerifierSpec.hmsg pk digest sig (EVM.Uint256.shl 224 1))) sig)
    (VerifierSpec.index0 (VerifierSpec.hmsg pk digest sig 0)
      (VerifierSpec.hmsg pk digest sig (EVM.Uint256.shl 224 1)))
  refine ⟨s11, ?_⟩
  unfold LeanSphincsVerifier.verify VerifierSpec.verify
  rw [if_neg hlen, if_neg hnot, bind_step (mloadLive_eq 64 s),
    show s.memory (Verity.Core.Uint256.val 64) = work from hwork, bind_step hc1,
    bind_step (mloadLive_eq _ s1), bind_step h2, bind_step h3, bind_step h4, bind_step h5,
    bind_step hk1, bind_step h6, bind_step hk2, bind_step h7, bind_step h8]
  erw [bind_step hfors]
  erw [bind_step h10]
  erw [bind_step hk3]
  erw [bind_step hlayers]
  rfl

end LeanSphincs.VerifierProofs
