import Contracts.ProofKit

/-!
# Stepping lemmas the leanSPHINCS proofs share

On top of `Contracts.ProofKit`: mapping reads and writes, custom-error guards, events of plain
words, the word read back from a copied byte string, and a static external-call-module
crossing that also says what memory the callee saw.
-/

namespace LeanSphincs.Kit

open Verity Contracts Contracts.ProofKit
open Compiler.CompilationModel.DenoteMemory Compiler.CompilationModel.PhysicalMemory

theorem getMapping_eq (sl : StorageSlot (Address → Uint256)) (k : Address) (s : ContractState) :
    getMapping sl k s = .success (s.storageMap sl.slot k) s := rfl

/-- A mapping write changes that one storage word, and nothing a later step reads besides. -/
theorem setMapping_ok {sl : StorageSlot (Address → Uint256)} {k : Address} {v : Uint256}
    {s s' : ContractState} {u : Unit} (h : setMapping sl k v s = .success u s') :
    s'.storageWords = (s.writeMap sl.slot k v).storageWords ∧ s'.sender = s.sender ∧
      s'.events = s.events := by
  change (setMapping sl k v).run s = _ at h
  rw [setMapping_run] at h; injection h with _ h; subst h; exact ⟨rfl, rfl, rfl⟩

theorem pure_eq {α : Type} (a : α) (s : ContractState) :
    (Pure.pure a : Contract α) s = .success a s := rfl

/-- A custom-error revert never continues. -/
theorem revertCustomError_bind {β : Type} {name : String} {args : List CustomErrorEncoded}
    {f : Unit → Contract β} {s s' : ContractState} {b : β}
    (h : (revertCustomError name args >>= f) s = .success b s') : False := by
  change Verity.bind (revertCustomError name args) f s = _ at h
  simp [Verity.bind, revertCustomError, requireWith] at h

/-- `requireError c E(); rest`: on success `c` held and `rest` ran from the same state. -/
theorem requireError_step {β : Type} {c : Bool} {name : String} {args : List CustomErrorEncoded}
    {f : Unit → Contract β} {s s' : ContractState} {b : β}
    (h : (if c = true then (Pure.pure () : Contract Unit) >>= f
          else revertCustomError name args >>= f) s = .success b s') :
    c = true ∧ f () s = .success b s' := by
  cases c
  · exact (revertCustomError_bind h).elim
  · exact ⟨rfl, h⟩

/-- An event of three plain words only appends to the log. -/
theorem emit3_eq (name : String) (a b c : Uint256) (s : ContractState) :
    emit name [EventArg.word (Pure.pure a), EventArg.word (Pure.pure b),
      EventArg.word (Pure.pure c)] s =
      .success () { s with events := s.events ++
        [{ name := name, args := [a, b, c], indexedArgs := [] }] } :=
  rfl

/-- An event of four plain words only appends to the log. -/
theorem emit4_eq (name : String) (a b c d : Uint256) (s : ContractState) :
    emit name [EventArg.word (Pure.pure a), EventArg.word (Pure.pure b),
      EventArg.word (Pure.pure c), EventArg.word (Pure.pure d)] s =
      .success () { s with events := s.events ++
        [{ name := name, args := [a, b, c, d], indexedArgs := [] }] } :=
  rfl

/-! ## Calldata guards

A contract may check its own calldata (`calldataload`, `calldatasize`) and revert with no data
when it is not valid ABI. These steps read the state's calldata and change nothing. -/

theorem calldataload_step {β : Type} {o : Uint256} {f : Uint256 → Contract β}
    {s s' : ContractState} {b : β} (h : (calldataloadLive o >>= f) s = .success b s') :
    ∃ a, f a s = .success b s' := by
  obtain ⟨a, s1, h1, h⟩ := bind_success h
  change ContractResult.success _ s = _ at h1
  injection h1 with _ hs; subst hs; exact ⟨a, h⟩

theorem calldatasize_step {β : Type} {f : Uint256 → Contract β}
    {s s' : ContractState} {b : β} (h : (calldatasizeLive >>= f) s = .success b s') :
    ∃ a, f a s = .success b s' := by
  obtain ⟨a, s1, h1, h⟩ := bind_success h
  change ContractResult.success _ s = _ at h1
  injection h1 with _ hs; subst hs; exact ⟨a, h⟩

theorem revertEmpty_bind {β : Type} {f : Unit → Contract β} {s s' : ContractState} {b : β}
    (h : (revertEmpty >>= f) s = .success b s') : False := by
  change Verity.bind revertEmpty f s = _ at h
  simp [Verity.bind, revertEmpty] at h

/-- `if p then revert(0, 0)`: on success `p` was false and execution went on unchanged. -/
theorem guard_step {β : Type} {p : Prop} [Decidable p] {f : Unit → Contract β}
    {s s' : ContractState} {b : β}
    (h : (if p then revertEmpty >>= f else (Pure.pure () : Contract Unit) >>= f) s =
      .success b s') : ¬ p ∧ f () s = .success b s' := by
  by_cases hp : p
  · rw [if_pos hp] at h; exact (revertEmpty_bind h).elim
  · rw [if_neg hp] at h; exact ⟨hp, h⟩

/-- `if p then () else revert(0, 0)`: on success `p` held and execution went on unchanged. -/
theorem guard_step' {β : Type} {p : Prop} [Decidable p] {f : Unit → Contract β}
    {s s' : ContractState} {b : β}
    (h : (if p then (Pure.pure () : Contract Unit) >>= f else revertEmpty >>= f) s =
      .success b s') : p ∧ f () s = .success b s' := by
  by_cases hp : p
  · rw [if_pos hp] at h; exact ⟨hp, h⟩
  · rw [if_neg hp] at h; exact (revertEmpty_bind h).elim

/-- A `Bytes` length equal to a word constant is that many bytes. -/
theorem size_of_len {data : ByteArray} {n : Uint256} (hdata : data.size < 2 ^ 256)
    (h : bytesLength data = n) : data.size = n.val := by
  rw [← h, bytesLength_val data hdata]

/-! ## Memory after `copyBytes` -/

/-- The 32 bytes of `data` from byte `k`, as the big-endian word `mload` reads. -/
theorem wordValue_dataByte (data : ByteArray) (k : Nat) :
    (wordValue (fun i : Fin 32 => dataByte data (k + i.val))).val =
      Contracts.byteArrayWordBE data k := by
  have hfold : (List.ofFn (fun i : Fin 32 => dataByte data (k + i.val))).foldl
      (fun acc byte => acc * 256 + byte.val) 0 = Contracts.byteArrayWordBE data k := by
    unfold Contracts.byteArrayWordBE
    rw [List.ofFn_eq_map, List.foldl_map]
    rw [show List.range 32 = (List.finRange 32).map Fin.val from by decide, List.foldl_map]
    rfl
  show (Verity.Core.Uint256.ofNat _).val = _
  rw [hfold, Verity.Core.Uint256.val_ofNat]
  exact Nat.mod_eq_of_lt (byteArrayWordBE_lt data k)

/-- After `copyBytes data d`, a word that lies wholly inside the copy is the word of `data` at
the same position: `mload(d + k) = data[k .. k + 32]`. -/
theorem memory_after_copyBytes {data : ByteArray} {d : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.copyBytes data d s = .success u s1) (k : Nat) (hk : k + 32 ≤ data.size) :
    (s1.memory (d.val + k)).val = Contracts.byteArrayWordBE data k := by
  rw [copyBytes_ok h, copyPhysicalMemory_coherent s (dataByte data) d.val 0 data.size (d.val + k)]
  rw [← wordValue_dataByte data k]
  congr 2
  funext i
  have := Compiler.CompilationModel.InitCodeExecution.copyFrom_readByte_at s.byteMemory
    (dataByte data) d.val 0 data.size ⟨k + i.val, by have := i.isLt; omega⟩
  show (s.byteMemory.copyFrom (dataByte data) d.val 0 data.size).readByte (d.val + k + i.val) = _
  rw [Nat.add_assoc]; simpa using this

/-- The top four bytes of a word, from its four leading base-256 digits. -/
theorem top_four (x : Nat) (hx : x < 2 ^ 256) :
    x / 2 ^ 224 = x / 256 ^ 31 % 256 * 2 ^ 24 + x / 256 ^ 30 % 256 * 2 ^ 16 +
      x / 256 ^ 29 % 256 * 2 ^ 8 + x / 256 ^ 28 % 256 := by
  norm_num at hx ⊢
  omega

/-- After `copyBytes data d`, byte `j` of the word at `d` is byte `j` of `data`, as long as the
copy reached it. -/
theorem memory_digit_after_copyBytes {data : ByteArray} {d : Uint256} {s s1 : ContractState}
    {u : Unit} (h : Contracts.copyBytes data d s = .success u s1) (j : Nat) (hj : j < 32)
    (hsize : j < data.size) :
    (s1.memory d.val).val / 256 ^ (31 - j) % 256 =
      Contracts.byteArrayWordBE data 0 / 256 ^ (31 - j) % 256 := by
  rw [copyBytes_ok h, copyPhysicalMemory_coherent s (dataByte data) d.val 0 data.size d.val,
    Compiler.Keccak.MemorySlice.digit_wordValue_readWord _ _ _ hj]
  have hbyte := Compiler.CompilationModel.InitCodeExecution.copyFrom_readByte_at s.byteMemory
    (dataByte data) d.val 0 data.size ⟨j, hsize⟩
  have hdigit := congrArg UInt8.toNat (digit_byteArrayWordBE data 0 j hj)
  rw [UInt8.toNat_ofNat', Nat.mod_eq_of_lt (Nat.mod_lt _ (by norm_num)), Nat.zero_add] at hdigit
  rw [hdigit]
  show ((s.byteMemory.copyFrom (dataByte data) d.val 0 data.size).readByte (d.val + j)).val = _
  rw [hbyte]; simp [dataByte]

/-- After `copyBytes data d` of at least four bytes, the top four bytes of the word at `d` are
the first four bytes of `data`. -/
theorem memory_top_four_after_copyBytes {data : ByteArray} {d : Uint256} {s s1 : ContractState}
    {u : Unit} (h : Contracts.copyBytes data d s = .success u s1) (hsize : 4 ≤ data.size) :
    (s1.memory d.val).val / 2 ^ 224 = Contracts.byteArrayWordBE data 0 / 2 ^ 224 := by
  rw [top_four _ (s1.memory d.val).isLt, top_four _ (byteArrayWordBE_lt data 0)]
  have h0 := memory_digit_after_copyBytes h 0 (by norm_num) (by omega)
  have h1 := memory_digit_after_copyBytes h 1 (by norm_num) (by omega)
  have h2 := memory_digit_after_copyBytes h 2 (by norm_num) (by omega)
  have h3 := memory_digit_after_copyBytes h 3 (by norm_num) (by omega)
  simp only [show 31 - 0 = 31 from rfl, show 31 - 1 = 30 from rfl, show 31 - 2 = 29 from rfl,
    show 31 - 3 = 28 from rfl] at h0 h1 h2 h3
  rw [h0, h1, h2, h3]

/-! ## Static external-call-module crossings -/

/-- A successful crossing of a static module returns the adversary's answer at `ecmSite`. The
adversary answered on a state with the caller's storage and physical memory, and storage is unchanged
afterwards, whatever the adversary. -/
theorem ecmCallWords_static {mod : Compiler.ECM.ExternalCallModule}
    {adv : Compiler.CompilationModel.DenoteExternalCalls.AdversaryModel}
    {args : List Uint256} {siteId : Nat} {s s' : ContractState} {x : Uint256}
    (hk : ecmKind mod = .staticcall)
    (h : Contracts.ecmCallWords mod adv args siteId s = .success x s') :
    ∃ paid ws, KeepsStorage s paid ∧ paid.byteMemory = s.byteMemory ∧
      adv.result (ecmSite mod args siteId) paid = .success ws ∧
      ws.length = mod.resultVars.length ∧
      x = ExternalResult.fromWords (ws.map Verity.Core.Uint256.ofNat) ∧ KeepsStorage s s' := by
  have hkeep := ecmCallTypedWords_keepsStorage_of_staticcall hk h
  unfold Contracts.ecmCallWords Contracts.ecmCallTypedWords at h
  dsimp only at h
  split at h
  · simp at h
  · rename_i paid hpaid
    have hmem : paid.byteMemory = s.byteMemory := by
      unfold Compiler.CompilationModel.DenoteFunctionCalls.debitEcmSelfBalance at hpaid
      split_ifs at hpaid <;> (injection hpaid with hpaid; subst hpaid; rfl)
    split at h
    · rename_i ws post hcall
      split at h
      · rename_i hlen
        injection h with hx hs'
        unfold Contracts.commonExternalCall at hcall
        change (Compiler.CompilationModel.DenoteExternalCalls.externalCall adv _).run paid = _
          at hcall
        rw [Compiler.CompilationModel.DenoteExternalCalls.externalCall_run] at hcall
        injection hcall with hres hpost
        exact ⟨paid, ws, keepsStorage_of_debitEcmSelfBalance hpaid, hmem, hres, hlen, hx.symm,
          hkeep⟩
      · simp at h
    all_goals simp at h

end LeanSphincs.Kit
