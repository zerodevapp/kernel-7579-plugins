import LeanSphincs.Spec

/-!
# The key lifecycle of `LeanSphincsValidator`

`onInstall`, `replaceKey` and `onUninstall` act on the caller's key only: each theorem says what
a successful call required, what it wrote, and that no other storage word changed. The views
change nothing.
-/

namespace LeanSphincs.LifecycleProofs

open Verity Contracts Contracts.ProofKit LeanSphincs LeanSphincs.Kit

/-- Storage after a mapping write, word by word. -/
theorem storageWords_after_setMapping {sl : StorageSlot (Address → Uint256)} {k : Address}
    {v : Uint256} {s s' : ContractState} {u : Unit} (h : setMapping sl k v s = .success u s') :
    s'.storageWords = fun key => if key == .map sl.slot k then v else s.storageWords key :=
  (setMapping_ok h).1

/-- **Install.** A successful `onInstall(data)` had 32 bytes of data and no key installed for
the caller; afterwards the caller's key is `data`, it is installed, and nothing else changed. -/
theorem onInstall_success (data : ByteArray) (s s' : ContractState)
    (h : LeanSphincsValidator.onInstall data s = .success () s') (hdata : data.size < 2 ^ 256) :
    data.size = 32 ∧ ¬ Spec.Installed s s.sender ∧
    (Spec.key s' s.sender).val = byteArrayWordBE data 0 ∧ Spec.Installed s' s.sender ∧
    Spec.OnlyAccountChanged s.sender s s' := by
  unfold LeanSphincsValidator.onInstall at h
  obtain ⟨_, s1, h1, h⟩ := bind_success h
  obtain ⟨_, s2, h2, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with _ hs1; subst hs1
  rw [getStorageAddr_eq] at h2; injection h2 with _ hs2; subst hs2
  obtain ⟨hlen, h⟩ := requireError_step h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  obtain ⟨flag, s4, h4, h⟩ := bind_success h
  rw [getMapping_eq] at h4; injection h4 with e4 hs4; subst hs4 e4
  obtain ⟨hfree, h⟩ := requireError_step h
  obtain ⟨base, s5, h5, h⟩ := bind_success h
  rw [mloadLive_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  obtain ⟨_, s6, h6, h⟩ := bind_success h
  obtain ⟨key, s7, h7, h⟩ := bind_success h
  rw [mloadLive_eq] at h7; injection h7 with e7 hs7; subst hs7 e7
  obtain ⟨_, s8, h8, h⟩ := bind_success h
  obtain ⟨_, s9, h9, h⟩ := bind_success h
  rw [emit3_eq] at h; injection h with _ h; subst h
  have hsize : data.size = 32 := size_of_len hdata (beq_iff_eq.mp hlen)
  have hkey := memory_after_copyBytes h6 0 (by omega)
  have w6 : s6.storageWords = s.storageWords := (keepsStorage_of_copyBytes h6).storageWords
  have w8 := storageWords_after_setMapping h8
  have w9 := storageWords_after_setMapping h9
  rw [show LeanSphincsValidator.publicKeys.slot = 0 from rfl] at w8
  rw [show LeanSphincsValidator.installed.slot = 1 from rfl] at w9
  refine ⟨hsize, ?_, ?_, ?_, ?_⟩
  · intro hinst; exact hinst (beq_iff_eq.mp hfree)
  · show (s9.storageWords (.map 0 s.sender)).val = _
    rw [w9, w8]; simpa using hkey
  · show s9.storageWords (.map 1 s.sender) ≠ 0
    rw [w9]; simp only [beq_self_eq_true, if_true]; decide
  · intro k hk0 hk1
    show s9.storageWords k = _
    rw [w9, w8, w6]
    simp [hk0, hk1]

/-- **Replace.** A successful `replaceKey(expected, replacement)` found the caller's key
installed and equal to `expected`; afterwards it is `replacement`, still installed, and nothing
else changed. -/
theorem replaceKey_success (expected replacement : Bytes32) (s s' : ContractState)
    (h : LeanSphincsValidator.replaceKey expected replacement s = .success () s') :
    Spec.Installed s s.sender ∧ Spec.key s s.sender = expected ∧
    Spec.key s' s.sender = replacement ∧ Spec.Installed s' s.sender ∧
    Spec.OnlyAccountChanged s.sender s s' := by
  unfold LeanSphincsValidator.replaceKey at h
  obtain ⟨_, s1, h1, h⟩ := bind_success h
  obtain ⟨_, s2, h2, h⟩ := bind_success h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  obtain ⟨flag, s4, h4, h⟩ := bind_success h
  obtain ⟨key, s5, h5, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with _ hs1; subst hs1
  rw [getStorageAddr_eq] at h2; injection h2 with _ hs2; subst hs2
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  rw [getMapping_eq] at h4; injection h4 with e4 hs4; subst hs4 e4
  rw [getMapping_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  obtain ⟨hc, h⟩ := requireError_step h
  obtain ⟨_, s6, h6, h⟩ := bind_success h
  rw [emit4_eq] at h; injection h with _ h; subst h
  simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq] at hc
  have w6 := storageWords_after_setMapping h6
  rw [show LeanSphincsValidator.publicKeys.slot = 0 from rfl] at w6
  refine ⟨hc.1, hc.2, ?_, ?_, ?_⟩
  · show s6.storageWords (.map 0 s.sender) = _
    rw [w6]; simp
  · show s6.storageWords (.map 1 s.sender) ≠ 0
    rw [w6]; simp; exact hc.1
  · intro k hk0 _
    show s6.storageWords k = _
    rw [w6]; simp [hk0]

/-- **Uninstall.** A successful `onUninstall(data)` had empty data and a key installed for the
caller; afterwards the caller has no key, and nothing else changed. -/
theorem onUninstall_success (data : ByteArray) (s s' : ContractState)
    (h : LeanSphincsValidator.onUninstall data s = .success () s') (hdata : data.size < 2 ^ 256) :
    data.size = 0 ∧ Spec.Installed s s.sender ∧
    Spec.key s' s.sender = 0 ∧ ¬ Spec.Installed s' s.sender ∧
    Spec.OnlyAccountChanged s.sender s s' := by
  unfold LeanSphincsValidator.onUninstall at h
  obtain ⟨_, s1, h1, h⟩ := bind_success h
  obtain ⟨_, s2, h2, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with _ hs1; subst hs1
  rw [getStorageAddr_eq] at h2; injection h2 with _ hs2; subst hs2
  obtain ⟨hlen, h⟩ := requireError_step h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  obtain ⟨flag, s4, h4, h⟩ := bind_success h
  rw [getMapping_eq] at h4; injection h4 with e4 hs4; subst hs4 e4
  obtain ⟨hinst, h⟩ := requireError_step h
  obtain ⟨oldKey, s5, h5, h⟩ := bind_success h
  rw [getMapping_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  obtain ⟨_, s6, h6, h⟩ := bind_success h
  obtain ⟨_, s7, h7, h⟩ := bind_success h
  rw [emit3_eq] at h; injection h with _ h; subst h
  have w6 := storageWords_after_setMapping h6
  have w7 := storageWords_after_setMapping h7
  rw [show LeanSphincsValidator.publicKeys.slot = 0 from rfl] at w6
  rw [show LeanSphincsValidator.installed.slot = 1 from rfl] at w7
  have hinst' : s.storageMap LeanSphincsValidator.installed.slot s.sender ≠ 0 := by
    simpa using hinst
  refine ⟨size_of_len hdata (beq_iff_eq.mp hlen), hinst', ?_, ?_, ?_⟩
  · show s7.storageWords (.map 0 s.sender) = _
    rw [w7, w6]; simp
  · show ¬ s7.storageWords (.map 1 s.sender) ≠ 0
    rw [w7]; simp
  · intro k hk0 hk1
    show s7.storageWords k = _
    rw [w7, w6]; simp [hk0, hk1]

/-! ## Views -/

/-- `keyOf`, `isInitialized`, `isModuleType`, `VERIFIER` and `AGGREGATOR` change nothing, and
answer from storage. -/
theorem views_keep_state (s : ContractState) (account : Address) (id : Uint256) :
    LeanSphincsValidator.keyOf account s =
      .success (Spec.key s account, s.storageMap 1 account != 0) s ∧
    LeanSphincsValidator.isInitialized account s = .success (s.storageMap 1 account != 0) s ∧
    LeanSphincsValidator.isModuleType id s = .success (id == 1) s ∧
    LeanSphincsValidator.VERIFIER s = .success (Spec.verifier s) s ∧
    LeanSphincsValidator.AGGREGATOR s = .success (Spec.aggregator s) s :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

end LeanSphincs.LifecycleProofs
