import LeanSphincs.SignerSpec
import LeanSphincs.Memory
import LeanSphincs.LifecycleProofs

/-!
# The key lifecycle of `LeanSphincsSigner`

`onInstall`, `replaceKey` and `onUninstall` act on the caller's key under one permission, and
on the caller's count of installed permissions. Each theorem says what a successful call
required, what it wrote, and that no other storage word changed.
-/

namespace LeanSphincs.SignerLifecycleProofs

open Verity Contracts Contracts.ProofKit LeanSphincs LeanSphincs.Kit LeanSphincs.Memory
open LeanSphincs.LifecycleProofs

/-- Every storage word except `account`'s key and flag under `permission`, and its count, is
the same in `s` and `t`. -/
def OnlyPermissionChanged (account : Address) (permission : Uint256) (s t : ContractState) :
    Prop :=
  ∀ k, k ≠ .mapChain 0 (SignerSpec.path account permission) 0 →
    k ≠ .mapChain 1 (SignerSpec.path account permission) 0 → k ≠ .map 2 account →
    t.storageWords k = s.storageWords k

theorem getMappingN_eq {α : Type} (field : StorageSlot α) (keys : List MappingKeyWord)
    (s : ContractState) :
    getMappingN field keys s =
      .success (s.readMapChain field.slot (MappingKeyWord.words keys) 0) s :=
  rfl

/-- Storage after a nested-mapping write, word by word. -/
theorem storageWords_after_setMappingN {α : Type} {field : StorageSlot α}
    {keys : List MappingKeyWord} {v : Uint256} {s s' : ContractState} {u : Unit}
    (h : setMappingN field keys v s = .success u s') :
    s'.storageWords = fun k =>
      if k = .mapChain field.slot (MappingKeyWord.words keys) 0 then v else s.storageWords k := by
  change (setMappingN field keys v).run s = _ at h
  rw [setMappingN_run] at h; injection h with _ h; subst h
  funext k; exact ContractState.storageWords_writeMapChain _ _ _ _ _ _

/-- The left-aligned word of the first four bytes of a copied byte string. -/
theorem permission_word {data : ByteArray} {d : Uint256} {s s1 : ContractState} {u : Unit}
    (h : Contracts.copyBytes data d s = .success u s1) (hsize : 4 ≤ data.size) :
    EVM.Uint256.shl 224 (EVM.Uint256.shr 224 (s1.memory d.val)) =
      Verity.Core.Uint256.ofNat (SignerSpec.permissionOf data) := by
  have hlt := byteArrayWordBE_lt data 0
  have hle := Nat.div_mul_le_self (byteArrayWordBE data 0) (2 ^ 224)
  apply Verity.Core.Uint256.ext
  rw [show (224 : Uint256) = Verity.Core.Uint256.ofNat 224 from rfl, shl_val 224 (by norm_num),
    shr_val, show (Verity.Core.Uint256.ofNat 224).val = 224 from rfl,
    memory_top_four_after_copyBytes h hsize, Verity.Core.Uint256.val_ofNat]
  unfold SignerSpec.permissionOf
  show byteArrayWordBE data 0 / 2 ^ 224 % 2 ^ 32 * 2 ^ 224 = _ % 2 ^ 256
  rw [Nat.mod_eq_of_lt (show byteArrayWordBE data 0 / 2 ^ 224 < 2 ^ 32 by omega),
    Nat.mod_eq_of_lt (by omega)]

/-- **Install.** A successful `onInstall(permission ‖ key)` had 36 bytes of data and no key for
the caller under that permission; afterwards that key is installed there, the caller's count
is one higher, and nothing else changed. -/
theorem onInstall_success (data : ByteArray) (s s' : ContractState)
    (h : LeanSphincsSigner.onInstall data s = .success () s') (hdata : data.size < 2 ^ 256)
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) :
    let p : Uint256 := Verity.Core.Uint256.ofNat (SignerSpec.permissionOf data)
    data.size = 36 ∧ ¬ SignerSpec.Installed s s.sender p ∧
    (SignerSpec.key s' s.sender p).val = byteArrayWordBE data 4 ∧
    SignerSpec.Installed s' s.sender p ∧
    SignerSpec.count s' s.sender = EVM.Uint256.add (SignerSpec.count s s.sender) 1 ∧
    OnlyPermissionChanged s.sender p s s' := by
  intro p
  unfold LeanSphincsSigner.onInstall at h
  obtain ⟨_, s1, h1, h⟩ := bind_success h
  obtain ⟨_, s2, h2, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with _ hs1; subst hs1
  rw [getStorageAddr_eq] at h2; injection h2 with _ hs2; subst hs2
  obtain ⟨hlen, h⟩ := requireError_step h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  obtain ⟨base, s5, h5, h⟩ := bind_success h
  rw [mloadLive_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  simp only [show Verity.Core.Uint256.val 64 = 64 from rfl] at h
  obtain ⟨_, s6, h6, h⟩ := bind_success h
  obtain ⟨x, s7, h7, h⟩ := bind_success h
  rw [mloadLive_eq] at h7; injection h7 with e7 hs7; subst hs7 e7
  obtain ⟨key, s8, h8, h⟩ := bind_success h
  rw [mloadLive_eq] at h8; injection h8 with e8 hs8; subst hs8 e8
  have hsize : data.size = 36 := size_of_len hdata (beq_iff_eq.mp hlen)
  have hp : EVM.Uint256.shl 224 (EVM.Uint256.shr 224 (s6.memory (s.memory 64).val)) = p :=
    permission_word h6 (by omega)
  rw [hp] at h
  obtain ⟨flag, s9, h9, h⟩ := bind_success h
  rw [getMappingN_eq] at h9; injection h9 with e9 hs9; subst hs9 e9
  obtain ⟨hfree, h⟩ := requireError_step h
  obtain ⟨_, s10, h10, h⟩ := bind_success h
  obtain ⟨_, s11, h11, h⟩ := bind_success h
  obtain ⟨count, s12, h12, h⟩ := bind_success h
  rw [getMapping_eq] at h12; injection h12 with e12 hs12; subst hs12 e12
  obtain ⟨_, s13, h13, h⟩ := bind_success h
  rw [emit3_eq] at h; injection h with _ h; subst h
  have w6 : s6.storageWords = s.storageWords := (keepsStorage_of_copyBytes h6).storageWords
  have w10 := storageWords_after_setMappingN h10
  have w11 := storageWords_after_setMappingN h11
  have w13 := storageWords_after_setMapping h13
  rw [show LeanSphincsSigner.installedCount.slot = 2 from rfl] at w13
  replace w10 : s10.storageWords = fun k =>
      if k = .mapChain 0 (SignerSpec.path s.sender p) 0 then
        s6.memory (EVM.Uint256.add (s.memory 64) 4).val
      else s6.storageWords k := w10
  replace w11 : s11.storageWords = fun k =>
      if k = .mapChain 1 (SignerSpec.path s.sender p) 0 then 1 else s10.storageWords k := w11
  have hkey : (s6.memory (EVM.Uint256.add (s.memory 64) 4).val).val = byteArrayWordBE data 4 := by
    rw [show (4 : Uint256) = Verity.Core.Uint256.ofNat 4 from rfl,
      add_small (s.memory 64) 4 (by norm_num) hmem]
    exact memory_after_copyBytes h6 4 (by omega)
  have hfree' : s.storageWords (.mapChain 1 (SignerSpec.path s.sender p) 0) = 0 := by
    rw [← w6]; exact beq_iff_eq.mp hfree
  refine ⟨hsize, fun hinst => hinst hfree', ?_, ?_, ?_, ?_⟩
  · show (s13.storageWords (.mapChain 0 (SignerSpec.path s.sender p) 0)).val = _
    rw [w13, w11, w10]; simpa using hkey
  · show s13.storageWords (.mapChain 1 (SignerSpec.path s.sender p) 0) ≠ 0
    rw [w13, w11]; simp only [beq_iff_eq, reduceCtorEq, if_false, if_true]; decide
  · show s13.storageWords (.map 2 s.sender) = _
    rw [w13]
    simp only [beq_self_eq_true, if_true]
    show EVM.Uint256.add (s11.storageWords (.map 2 s.sender)) 1 = _
    rw [w11, w10, w6]; simp [SignerSpec.count, ContractState.storageMap]
  · intro k hk0 hk1 hk2
    show s13.storageWords k = _
    rw [w13, w11, w10, w6]; simp [hk0, hk1, hk2]

/-- **Replace.** A successful `replaceKey(permission, expected, replacement)` found the caller's
key under `permission` installed and equal to `expected`; afterwards it is `replacement`, and
nothing else changed (the count included). -/
theorem replaceKey_success (permission : Contracts.Bytes4) (expected replacement : Bytes32)
    (s s' : ContractState)
    (h : LeanSphincsSigner.replaceKey permission expected replacement s = .success () s') :
    let p : Uint256 := permission.toUint256
    SignerSpec.Installed s s.sender p ∧ SignerSpec.key s s.sender p = expected ∧
    SignerSpec.key s' s.sender p = replacement ∧ SignerSpec.Installed s' s.sender p ∧
    ∀ k, k ≠ .mapChain 0 (SignerSpec.path s.sender p) 0 → s'.storageWords k = s.storageWords k := by
  intro p
  unfold LeanSphincsSigner.replaceKey at h
  obtain ⟨_, s1, h1, h⟩ := bind_success h
  obtain ⟨_, s2, h2, h⟩ := bind_success h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  obtain ⟨flag, s4, h4, h⟩ := bind_success h
  obtain ⟨key, s5, h5, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with _ hs1; subst hs1
  rw [getStorageAddr_eq] at h2; injection h2 with _ hs2; subst hs2
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  rw [getMappingN_eq] at h4; injection h4 with e4 hs4; subst hs4 e4
  rw [getMappingN_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  obtain ⟨hc, h⟩ := requireError_step h
  obtain ⟨_, s6, h6, h⟩ := bind_success h
  rw [emit4_eq] at h; injection h with _ h; subst h
  simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq] at hc
  have w6 : s6.storageWords = fun k =>
      if k = .mapChain 0 (SignerSpec.path s.sender p) 0 then replacement
      else s.storageWords k := storageWords_after_setMappingN h6
  refine ⟨hc.1, hc.2, ?_, ?_, ?_⟩
  · show s6.storageWords (.mapChain 0 (SignerSpec.path s.sender p) 0) = _
    rw [w6]; simp
  · show s6.storageWords (.mapChain 1 (SignerSpec.path s.sender p) 0) ≠ 0
    rw [w6]
    show (if StorageKey.mapChain 1 (SignerSpec.path s.sender p) 0 =
        StorageKey.mapChain 0 (SignerSpec.path s.sender p) 0 then replacement
      else s.storageWords (.mapChain 1 (SignerSpec.path s.sender p) 0)) ≠ 0
    rw [if_neg (by intro hk; injection hk with h01; exact absurd h01 (by decide))]
    exact hc.1
  · intro k hk0
    show s6.storageWords k = _
    rw [w6]; simp [hk0]

/-- **Uninstall.** A successful `onUninstall(permission)` had four bytes of data and a key for
the caller under that permission; afterwards there is none, the caller's count is one lower,
and nothing else changed. -/
theorem onUninstall_success (data : ByteArray) (s s' : ContractState)
    (h : LeanSphincsSigner.onUninstall data s = .success () s') (hdata : data.size < 2 ^ 256) :
    let p : Uint256 := Verity.Core.Uint256.ofNat (SignerSpec.permissionOf data)
    data.size = 4 ∧ SignerSpec.Installed s s.sender p ∧
    SignerSpec.key s' s.sender p = 0 ∧ ¬ SignerSpec.Installed s' s.sender p ∧
    SignerSpec.count s' s.sender = EVM.Uint256.sub (SignerSpec.count s s.sender) 1 ∧
    OnlyPermissionChanged s.sender p s s' := by
  intro p
  unfold LeanSphincsSigner.onUninstall at h
  obtain ⟨_, s1, h1, h⟩ := bind_success h
  obtain ⟨_, s2, h2, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with _ hs1; subst hs1
  rw [getStorageAddr_eq] at h2; injection h2 with _ hs2; subst hs2
  obtain ⟨hlen, h⟩ := requireError_step h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  obtain ⟨base, s5, h5, h⟩ := bind_success h
  rw [mloadLive_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  simp only [show Verity.Core.Uint256.val 64 = 64 from rfl] at h
  obtain ⟨_, s6, h6, h⟩ := bind_success h
  obtain ⟨x, s7, h7, h⟩ := bind_success h
  rw [mloadLive_eq] at h7; injection h7 with e7 hs7; subst hs7 e7
  have hsize : data.size = 4 := size_of_len hdata (beq_iff_eq.mp hlen)
  have hp : EVM.Uint256.shl 224 (EVM.Uint256.shr 224 (s6.memory (s.memory 64).val)) = p :=
    permission_word h6 (by omega)
  rw [hp] at h
  obtain ⟨flag, s9, h9, h⟩ := bind_success h
  rw [getMappingN_eq] at h9; injection h9 with e9 hs9; subst hs9 e9
  obtain ⟨hinst, h⟩ := requireError_step h
  obtain ⟨oldKey, s10, h10, h⟩ := bind_success h
  rw [getMappingN_eq] at h10; injection h10 with e10 hs10; subst hs10 e10
  obtain ⟨_, s11, h11, h⟩ := bind_success h
  obtain ⟨_, s12, h12, h⟩ := bind_success h
  obtain ⟨count, s13, h13, h⟩ := bind_success h
  rw [getMapping_eq] at h13; injection h13 with e13 hs13; subst hs13 e13
  obtain ⟨_, s14, h14, h⟩ := bind_success h
  rw [emit3_eq] at h; injection h with _ h; subst h
  have w6 : s6.storageWords = s.storageWords := (keepsStorage_of_copyBytes h6).storageWords
  have w11 : s11.storageWords = fun k =>
      if k = .mapChain 0 (SignerSpec.path s.sender p) 0 then 0 else s6.storageWords k :=
    storageWords_after_setMappingN h11
  have w12 : s12.storageWords = fun k =>
      if k = .mapChain 1 (SignerSpec.path s.sender p) 0 then 0 else s11.storageWords k :=
    storageWords_after_setMappingN h12
  have w14 := storageWords_after_setMapping h14
  rw [show LeanSphincsSigner.installedCount.slot = 2 from rfl] at w14
  have hinst' : s.storageWords (.mapChain 1 (SignerSpec.path s.sender p) 0) ≠ 0 := by
    rw [← w6]; exact bne_iff_ne.mp hinst
  refine ⟨hsize, hinst', ?_, ?_, ?_, ?_⟩
  · show s14.storageWords (.mapChain 0 (SignerSpec.path s.sender p) 0) = _
    rw [w14, w12, w11]; simp
  · show ¬ s14.storageWords (.mapChain 1 (SignerSpec.path s.sender p) 0) ≠ 0
    rw [w14, w12]; simp
  · show s14.storageWords (.map 2 s.sender) = _
    rw [w14]
    simp only [beq_self_eq_true, if_true]
    show EVM.Uint256.sub (s12.storageWords (.map 2 s.sender)) 1 = _
    rw [w12, w11, w6]; simp [SignerSpec.count, ContractState.storageMap]
  · intro k hk0 hk1 hk2
    show s14.storageWords k = _
    rw [w14, w12, w11, w6]; simp [hk0, hk1, hk2]

end LeanSphincs.SignerLifecycleProofs
