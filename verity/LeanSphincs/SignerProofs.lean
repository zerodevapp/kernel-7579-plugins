import LeanSphincs.SignerSpec
import LeanSphincs.ValidatorProofs

/-!
# Properties of `LeanSphincsSigner`, proved on the executable semantics

The validator's theorems, for the key of `(msg.sender, permission)`: see
`LeanSphincs.ValidatorProofs`. An `id` that is not a permission is always rejected.
-/

namespace LeanSphincs.SignerProofs

open Verity Contracts Contracts.ProofKit LeanSphincs LeanSphincs.Kit LeanSphincs.Memory
open LeanSphincs.ValidatorProofs

theorem getMappingN_eq {α : Type} (field : StorageSlot α) (keys : List MappingKeyWord)
    (s : ContractState) :
    getMappingN field keys s = .success (s.readMapChain field.slot (MappingKeyWord.words keys) 0) s :=
  rfl

/-- `shl(32, id) = 0` says the last 28 bytes of `id` are zero. -/
theorem isPermission_of_shl {id : Uint256} (h : EVM.Uint256.shl 32 id = 0) :
    SignerSpec.IsPermission id := by
  have := congrArg (·.val) h
  rw [show (32 : Uint256) = Verity.Core.Uint256.ofNat 32 from rfl, shl_val 32 (by norm_num)] at this
  have h0 : id.val % 2 ^ (256 - 32) * 2 ^ 32 = 0 := this
  unfold SignerSpec.IsPermission
  omega

/-- Every answer of `checkUserOpSignature`: 1 (rejected), 0 with a direct signature the verifier
accepted, or the aggregator's address with an envelope deferred to it. -/
theorem checkUserOpSignature_result (ctx : ExecutableCallContext)
    (op : LeanSphincsSigner.PackedUserOperation) (id userOpHash : Bytes32)
    (s s' : ContractState) (r : Uint256)
    (h : LeanSphincsSigner.checkUserOpSignature_registry ctx id op userOpHash s = .success r s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : op.signature.size < 2 ^ 256) :
    KeepsStorage s s' ∧ (r = 1 ∨
    (r = 0 ∧ SignerSpec.DirectUserOp ctx.adversary s id op.sender op.nonce op.signature userOpHash.val) ∨
    (r = addressToWord (SignerSpec.aggregator s) ∧
      SignerSpec.AggregatedUserOp s id op.sender op.nonce op.signature)) := by
  unfold LeanSphincsSigner.checkUserOpSignature_registry at h
  obtain ⟨va, s1, h1, h⟩ := bind_success h
  obtain ⟨ag, s2, h2, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with e1 hs1; subst hs1 e1
  rw [getStorageAddr_eq] at h2; injection h2 with e2 hs2; subst hs2 e2
  -- the calldata guards on the struct head: read-only, and passed
  obtain ⟨_, h⟩ := calldataload_step h
  obtain ⟨_, h⟩ := calldataload_step h
  obtain ⟨-, h⟩ := guard_step h
  obtain ⟨_, h⟩ := calldatasize_step h
  obtain ⟨-, h⟩ := guard_step h
  beta_reduce at h
  split at h
  · injection h with hr hs; subst hs; exact ⟨.refl _, Or.inl hr.symm⟩
  rename_i hid
  obtain ⟨_, h⟩ := calldataload_step h
  obtain ⟨_, h⟩ := calldataload_step h
  obtain ⟨-, h⟩ := guard_step h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  obtain ⟨flag, s4, h4, h⟩ := bind_success h
  obtain ⟨key, s5, h5, h⟩ := bind_success h
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  rw [getMappingN_eq] at h4; injection h4 with e4 hs4; subst hs4 e4
  rw [getMappingN_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  clear * - h hmem hsig hid
  split at h
  · injection h with hr hs; subst hs; exact ⟨.refl _, Or.inl hr.symm⟩
  rename_i hcs
  -- the calldata guards on the signature
  obtain ⟨_, h⟩ := calldataload_step h
  obtain ⟨_, h⟩ := calldataload_step h
  obtain ⟨_, h⟩ := calldatasize_step h
  obtain ⟨-, h⟩ := guard_step' h
  obtain ⟨_, h⟩ := calldataload_step h
  obtain ⟨-, h⟩ := guard_step h
  obtain ⟨_, h⟩ := calldatasize_step h
  obtain ⟨-, h⟩ := guard_step h
  clear * - h hmem hsig hcs hid
  beta_reduce at h
  dsimp only at h
  split at h
  · injection h with hr hs; subst hs; exact ⟨.refl _, Or.inl hr.symm⟩
  rename_i hc0
  obtain ⟨base, s6, h6, h⟩ := bind_success h
  rw [mloadLive_eq] at h6; injection h6 with e6 hs6; subst hs6 e6
  simp only [show Verity.Core.Uint256.val 64 = 64 from rfl] at h
  obtain ⟨_, s7, h7, h⟩ := bind_success h
  obtain ⟨head, s8, h8, h⟩ := bind_success h
  rw [mloadLive_eq] at h8; injection h8 with e8 hs8; subst hs8 e8
  obtain ⟨pk, s9, h9, h⟩ := bind_success h
  rw [mloadLive_eq] at h9; injection h9 with e9 hs9; subst hs9 e9
  have keep7 := keepsStorage_of_copyBytes h7
  split at h
  · injection h with hr hs; subst hs; exact ⟨keep7, Or.inl hr.symm⟩
  rename_i hc1
  -- what the guards established
  simp only [Bool.or_eq_true, Bool.and_eq_true, bne_iff_ne, beq_iff_eq, not_or, not_and,
    ne_eq, Decidable.not_not] at hid hcs hc0 hc1
  obtain ⟨hsender, hflag⟩ := hcs
  have hlen := hc0
  have hperm := isPermission_of_shl hid
  have hinst : SignerSpec.Installed s s.sender id := hflag
  have h36 : 36 ≤ op.signature.size := by
    by_cases hd : bytesLength op.signature = LeanSphincsSigner.directSize
    · rw [size_of_len hsig hd]; decide
    · rw [size_of_len hsig (hlen hd)]; decide
  obtain ⟨htag, hkey⟩ := envelope_words h7 h36 hmem
  have hkey' : Spec.envelopeKey op.signature = (SignerSpec.key s s.sender id).val := by
    rw [← hkey, hc1]; rfl
  split at h
  · -- a direct envelope
    rename_i hc2
    simp only [Bool.and_eq_true, beq_iff_eq] at hc2
    obtain ⟨hdt, hds⟩ := hc2
    have hsize := size_of_len hsig hds
    split at h
    · injection h with hr hs; subst hs; exact ⟨keep7, Or.inl hr.symm⟩
    rename_i hc3
    obtain ⟨_, s10, h10, h⟩ := bind_success h
    obtain ⟨_, s11, h11, h⟩ := bind_success h
    obtain ⟨dg, s12, h12, h⟩ := bind_success h
    rw [keccak256Live_eq] at h12; injection h12 with e12 hs12; subst hs12
    obtain ⟨ok, s13, h13, h⟩ := bind_success h
    have keep11 : KeepsStorage s s11 :=
      (keep7.trans (keepsStorage_of_mstore h10)).trans (keepsStorage_of_mstore h11)
    have keep13 : KeepsStorage s11 s13 :=
      ecmCallTypedWords_keepsStorage_of_staticcall (verifyModule_static _) h13
    split at h
    · rename_i hok
      injection h with hr hs; subst hs
      refine ⟨keep11.trans keep13, Or.inr (Or.inl ⟨hr.symm, ?_⟩)⟩
      have hkeep := keep11
      have e32 := add_small (s.memory 64) 32 (by norm_num) hmem
      have hslice : physicalSlice s11 ((s.memory 64).val + 196) 7740 =
          Spec.witness op.signature := by
        rw [slice_after_mstore h11 _ _ (Or.inr (by
            show (EVM.Uint256.add (s.memory 64) (Verity.Core.Uint256.ofNat 32)).val + 32 ≤ _
            omega)),
          slice_after_mstore h10 _ _ (Or.inr (by omega)), witness_after_copy h7 hsize hmem]
      have hdg : dg.val = Spec.userOpDigest userOpHash.val := by
        rw [← e12]
        show (Verity.Core.Uint256.ofNat (Compiler.Keccak.MemorySlice.keccak _ _ 64)).val = _
        rw [userOp_digest h10 h11]; unfold Spec.userOpDigest; exact val_ofNat_keccakBytes _
      have hacc := verify_accepted hkeep hslice hmem h13 (beq_iff_eq.mp hok)
      rw [hdg, hc1] at hacc
      simp only [Bool.and_eq_true, bne_iff_ne, ne_eq, not_and, Decidable.not_not] at hc3
      refine ⟨hperm, hsender.symm, hinst, hsize, by rw [← htag, hdt]; rfl, hkey', ?_, hacc⟩
      by_cases hz : EVM.Uint256.shr 248 op.nonce = 0
      · left; have := congrArg (·.val) hz; rw [shr_val] at this; exact this
      · right; have := congrArg (·.val) (hc3 hz); rw [shr_val] at this; exact this
    · injection h with hr hs; subst hs; exact ⟨keep11.trans keep13, Or.inl hr.symm⟩
  · -- an envelope for the aggregator, or neither
    split at h
    · rename_i hc4
      split at h
      · injection h with hr hs; subst hs; exact ⟨keep7, Or.inl hr.symm⟩
      rename_i hc5
      injection h with hr hs; subst hs
      refine ⟨keep7, Or.inr (Or.inr ⟨hr.symm, ?_⟩)⟩
      simp only [Bool.or_eq_true, Bool.and_eq_true, bne_iff_ne, beq_iff_eq, not_or, ne_eq,
        Decidable.not_not] at hc4 hc5
      refine ⟨hperm, hsender.symm, hinst, ?_, hkey', ?_, hc5.2⟩
      · rcases hc4 with ⟨ht, hs⟩ | ⟨ht, hs⟩
        · exact Or.inl ⟨by rw [← htag, ht]; rfl, size_of_len hsig hs⟩
        · exact Or.inr ⟨by rw [← htag, ht]; rfl, size_of_len hsig hs⟩
      · have := congrArg (·.val) hc5.1; rw [shr_val] at this; exact this
    · injection h with hr hs; subst hs; exact ⟨keep7, Or.inl hr.symm⟩

/-- **Authentication.** `checkUserOpSignature` answers 0 only for a direct signature that the
verifier accepted for the caller's installed key and the digest of `userOpHash`. -/
theorem checkUserOpSignature_zero (ctx : ExecutableCallContext)
    (op : LeanSphincsSigner.PackedUserOperation) (id userOpHash : Bytes32)
    (s s' : ContractState)
    (h : LeanSphincsSigner.checkUserOpSignature_registry ctx id op userOpHash s = .success 0 s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : op.signature.size < 2 ^ 256) :
    SignerSpec.DirectUserOp ctx.adversary s id op.sender op.nonce op.signature userOpHash.val := by
  obtain ⟨-, h1 | ⟨-, hd⟩ | ⟨hr, ha⟩⟩ := checkUserOpSignature_result ctx op id userOpHash s s' 0 h hmem hsig
  · exact absurd h1 (by decide)
  · exact hd
  · exact absurd hr.symm (addressToWord_ne_zero ha.aggregator)

/-- `checkUserOpSignature` never changes storage. -/
theorem checkUserOpSignature_keepsStorage (ctx : ExecutableCallContext)
    (op : LeanSphincsSigner.PackedUserOperation) (id userOpHash : Bytes32)
    (s s' : ContractState) (r : Uint256)
    (h : LeanSphincsSigner.checkUserOpSignature_registry ctx id op userOpHash s = .success r s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : op.signature.size < 2 ^ 256) :
    KeepsStorage s s' :=
  (checkUserOpSignature_result ctx op id userOpHash s s' r h hmem hsig).1

/-! ## ERC-1271 -/

/-- Every answer of `checkSignature`: the ERC-1271 magic value for a direct
signature the verifier accepted, and `0xffffffff` otherwise. Storage never changes. -/
theorem checkSignature_result (ctx : ExecutableCallContext) (id : Bytes32)
    (requester : Address) (hash : Bytes32) (sig : ByteArray) (s s' : ContractState) (r : Uint256)
    (h : LeanSphincsSigner.checkSignature ctx id requester hash sig s = .success r s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : sig.size < 2 ^ 256) :
    KeepsStorage s s' ∧ (r = LeanSphincsSigner.erc1271Invalid ∨
      (r = LeanSphincsSigner.erc1271Magic ∧ SignerSpec.ValidSignature ctx.adversary s id sig hash.val)) := by
  unfold LeanSphincsSigner.checkSignature at h
  obtain ⟨va, s1, h1, h⟩ := bind_success h
  obtain ⟨ag, s2, h2, h⟩ := bind_success h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  obtain ⟨flag, s4, h4, h⟩ := bind_success h
  obtain ⟨key, s5, h5, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with e1 hs1; subst hs1 e1
  rw [getStorageAddr_eq] at h2; injection h2 with e2 hs2; subst hs2 e2
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  rw [getMappingN_eq] at h4; injection h4 with e4 hs4; subst hs4 e4
  rw [getMappingN_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  clear * - h hmem hsig
  dsimp only at h
  split at h
  · injection h with hr hs; subst hs; exact ⟨.refl _, Or.inl hr.symm⟩
  rename_i hc0
  obtain ⟨base, s6, h6, h⟩ := bind_success h
  rw [mloadLive_eq] at h6; injection h6 with e6 hs6; subst hs6 e6
  simp only [show Verity.Core.Uint256.val 64 = 64 from rfl] at h
  obtain ⟨_, s7, h7, h⟩ := bind_success h
  obtain ⟨head, s8, h8, h⟩ := bind_success h
  rw [mloadLive_eq] at h8; injection h8 with e8 hs8; subst hs8 e8
  obtain ⟨pk, s9, h9, h⟩ := bind_success h
  rw [mloadLive_eq] at h9; injection h9 with e9 hs9; subst hs9 e9
  have keep7 := keepsStorage_of_copyBytes h7
  split at h
  · injection h with hr hs; subst hs; exact ⟨keep7, Or.inl hr.symm⟩
  rename_i hc1
  simp only [Bool.or_eq_true, bne_iff_ne, beq_iff_eq, not_or, ne_eq, Decidable.not_not]
    at hc0 hc1
  obtain ⟨⟨hid, hflag⟩, hlen⟩ := hc0
  obtain ⟨hdt, hpk⟩ := hc1
  have hsize := size_of_len hsig hlen
  obtain ⟨htag, hkey⟩ := envelope_words h7 (by rw [hsize]; decide) hmem
  obtain ⟨cid, s10, h10, h⟩ := bind_success h
  rw [chainid_eq] at h10; injection h10 with e10 hs10; subst hs10 e10
  obtain ⟨_, s11, h11, h⟩ := bind_success h
  obtain ⟨_, s12, h12, h⟩ := bind_success h
  obtain ⟨_, s13, h13, h⟩ := bind_success h
  obtain ⟨_, s14, h14, h⟩ := bind_success h
  obtain ⟨dg, s15, h15, h⟩ := bind_success h
  rw [keccak256Live_eq] at h15; injection h15 with e15 hs15; subst hs15
  obtain ⟨ok, s16, h16, h⟩ := bind_success h
  have keep14 : KeepsStorage s s14 := (((keep7.trans (keepsStorage_of_mstore h11)).trans
    (keepsStorage_of_mstore h12)).trans (keepsStorage_of_mstore h13)).trans
    (keepsStorage_of_mstore h14)
  have keep16 : KeepsStorage s14 s16 :=
    ecmCallTypedWords_keepsStorage_of_staticcall (verifyModule_static _) h16
  split at h
  · rename_i hok
    injection h with hr hs; subst hs
    refine ⟨keep14.trans keep16, Or.inr ⟨hr.symm, ?_⟩⟩
    have e32 := add_small (s.memory 64) 32 (by norm_num) hmem
    have e64 := add_small (s.memory 64) 64 (by norm_num) hmem
    have e96 := add_small (s.memory 64) 96 (by norm_num) hmem
    have hslice : physicalSlice s14 ((s.memory 64).val + 196) 7740 = Spec.witness sig := by
      rw [slice_after_mstore h14 _ _ (Or.inr (by
          show (EVM.Uint256.add (s.memory 64) (Verity.Core.Uint256.ofNat 96)).val + 32 ≤ _
          omega)),
        slice_after_mstore h13 _ _ (Or.inr (by
          show (EVM.Uint256.add (s.memory 64) (Verity.Core.Uint256.ofNat 64)).val + 32 ≤ _
          omega)),
        slice_after_mstore h12 _ _ (Or.inr (by
          show (EVM.Uint256.add (s.memory 64) (Verity.Core.Uint256.ofNat 32)).val + 32 ≤ _
          omega)),
        slice_after_mstore h11 _ _ (Or.inr (by omega)), witness_after_copy h7 hsize hmem]
    have hdg : dg.val = Spec.kernelDigest s.chainId.val s.sender hash.val := by
      rw [← e15]
      show (Verity.Core.Uint256.ofNat (Compiler.Keccak.MemorySlice.keccak _ _ 128)).val = _
      rw [kernel_digest h11 h12 h13 h14, val_ofNat_keccakBytes, keep7.chainId]
      rfl
    have hacc := verify_accepted keep14 hslice hmem h16 (beq_iff_eq.mp hok)
    rw [hdg, hpk] at hacc
    exact ⟨isPermission_of_shl hid, hflag, hsize, by rw [← htag, hdt]; rfl, by rw [← hkey, hpk]; rfl, hacc⟩
  · injection h with hr hs; subst hs; exact ⟨keep14.trans keep16, Or.inl hr.symm⟩

/-- **ERC-1271 soundness.** The magic value is returned only for a direct signature that the
verifier accepted for the caller's installed key and the digest of `hash` on this chain. -/
theorem checkSignature_magic (ctx : ExecutableCallContext) (id : Bytes32)
    (requester : Address) (hash : Bytes32) (sig : ByteArray) (s s' : ContractState)
    (h : LeanSphincsSigner.checkSignature ctx id requester hash sig s =
      .success LeanSphincsSigner.erc1271Magic s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : sig.size < 2 ^ 256) :
    SignerSpec.ValidSignature ctx.adversary s id sig hash.val := by
  obtain ⟨-, h1 | ⟨-, hv⟩⟩ :=
    checkSignature_result ctx id requester hash sig s s' _ h hmem hsig
  · exact absurd h1 (by decide)
  · exact hv

end LeanSphincs.SignerProofs
