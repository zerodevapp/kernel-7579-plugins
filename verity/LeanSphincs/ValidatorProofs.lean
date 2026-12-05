import LeanSphincs.Memory

/-!
# Properties of `LeanSphincsValidator`, proved on the executable semantics

Every theorem holds for every state, every argument and every call context `ctx`, whose
adversary answers the one external call the contract makes (`verify`). So the validation
theorems hold for every verifier.
-/

namespace LeanSphincs.ValidatorProofs

open Verity Contracts Contracts.ProofKit LeanSphincs LeanSphincs.Kit LeanSphincs.Memory

/-- The two `mstore`s and the `keccak256(base, 64)` of `validateUserOp` compute the user-operation
digest. -/
theorem userOp_digest {base hash : Uint256} {s0 s1 s2 : ContractState} {u0 u1 : Unit}
    (h0 : Contracts.mstore base LeanSphincsValidator.userOpTypeHash s0 = .success u0 s1)
    (h1 : Contracts.mstore (EVM.Uint256.add base 32) hash s1 = .success u1 s2) :
    Compiler.Keccak.MemorySlice.keccak (fun a => (s2.memory a).val) base.val 64 =
      Spec.userOpDigest hash.val := by
  exact keccak_after_mstores base [LeanSphincsValidator.userOpTypeHash, hash]
    (fun i => [s0, s1, s2].getD i s0) (fun i => [base, EVM.Uint256.add base 32].getD i 0)
    (by
      intro i hi; simp only [List.length_cons, List.length_nil] at hi
      interval_cases i
      · exact (Nat.mod_eq_of_lt base.isLt).symm
      · exact add_val base _ (by norm_num))
    (by
      intro i hi; simp only [List.length_cons, List.length_nil] at hi
      interval_cases i <;> assumption)
    (by norm_num)

/-- The verifier module is a static call. -/
theorem verifyModule_static (name : String) : ecmKind (verifyModule name) = .staticcall := rfl

/-- The verifier's answer, once the envelope is in memory and the digest hashed: an answer of
1 means the verifier accepted this key, digest and witness. -/
theorem verify_accepted {adv : Compiler.CompilationModel.DenoteExternalCalls.AdversaryModel}
    {s sCall s' : ContractState} {verifier : Address} {pk dg base ok : Uint256}
    {sig : List UInt8} (hkeep : KeepsStorage s sCall)
    (hslice : physicalSlice sCall (base.val + 196) 7740 = sig)
    (hb : base.val + 8192 < 2 ^ 256)
    (h : Contracts.ecmCallWords (verifyModule "__verity_ecm_result") adv
      [addressToWord verifier, pk, dg, EVM.Uint256.add base 196, 7740] 0 sCall = .success ok s')
    (hok : ok = 1) : Spec.Accepted adv s verifier pk.val dg.val sig := by
  obtain ⟨paid, ws, hpaid, hmem, hres, hlen, hx, -⟩ :=
    ecmCallWords_static (verifyModule_static _) h
  have e196 := add_small base 196 (by norm_num) hb
  rw [show (196 : Uint256) = Verity.Core.Uint256.ofNat 196 from rfl] at hres
  obtain ⟨w, rfl⟩ : ∃ w, ws = [w] := by
    match ws, hlen with
    | [w], _ => exact ⟨w, rfl⟩
  refine ⟨paid, EVM.Uint256.add base (Verity.Core.Uint256.ofNat 196), hkeep.trans hpaid, ?_, w,
    ?_, ?_⟩
  · rw [e196, ← hslice]; unfold physicalSlice; rw [hmem]
  · rw [ofNat_val, ofNat_val]; exact hres
  · rw [← hok, hx]; rfl

/-- Every answer of `validateUserOp`: 1 (rejected), 0 with a direct signature the verifier
accepted, or the aggregator's address with an envelope deferred to it. -/
theorem validateUserOp_result (ctx : ExecutableCallContext)
    (op : LeanSphincsValidator.PackedUserOperation) (userOpHash : Bytes32)
    (s s' : ContractState) (r : Uint256)
    (h : LeanSphincsValidator.validateUserOp_registry ctx op userOpHash s = .success r s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : op.signature.size < 2 ^ 256) :
    KeepsStorage s s' ∧ (r = 1 ∨
    (r = 0 ∧ Spec.DirectUserOp ctx.adversary s op.sender op.nonce op.signature userOpHash.val) ∨
    (r = addressToWord (Spec.aggregator s) ∧
      Spec.AggregatedUserOp s op.sender op.nonce op.signature)) := by
  unfold LeanSphincsValidator.validateUserOp_registry at h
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
  obtain ⟨_, h⟩ := calldataload_step h
  obtain ⟨-, h⟩ := guard_step h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  obtain ⟨flag, s4, h4, h⟩ := bind_success h
  obtain ⟨key, s5, h5, h⟩ := bind_success h
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  rw [getMapping_eq] at h4; injection h4 with e4 hs4; subst hs4 e4
  rw [getMapping_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
  clear * - h hmem hsig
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
  clear * - h hmem hsig hcs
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
    ne_eq, Decidable.not_not] at hcs hc0 hc1
  obtain ⟨hsender, hflag⟩ := hcs
  have hlen := hc0
  have hinst : Spec.Installed s s.sender := hflag
  have h36 : 36 ≤ op.signature.size := by
    by_cases hd : bytesLength op.signature = LeanSphincsValidator.directSize
    · rw [size_of_len hsig hd]; decide
    · rw [size_of_len hsig (hlen hd)]; decide
  obtain ⟨htag, hkey⟩ := envelope_words h7 h36 hmem
  have hkey' : Spec.envelopeKey op.signature = (Spec.key s s.sender).val := by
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
      refine ⟨hsender.symm, hinst, hsize, by rw [← htag, hdt]; rfl, hkey', ?_, hacc⟩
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
      refine ⟨hsender.symm, hinst, ?_, hkey', ?_, hc5.2⟩
      · rcases hc4 with ⟨ht, hs⟩ | ⟨ht, hs⟩
        · exact Or.inl ⟨by rw [← htag, ht]; rfl, size_of_len hsig hs⟩
        · exact Or.inr ⟨by rw [← htag, ht]; rfl, size_of_len hsig hs⟩
      · have := congrArg (·.val) hc5.1; rw [shr_val] at this; exact this
    · injection h with hr hs; subst hs; exact ⟨keep7, Or.inl hr.symm⟩

theorem addressToWord_ne_zero {a : Address} (h : a ≠ 0) : addressToWord a ≠ 0 := by
  intro hz
  apply h
  rw [← wordToAddress_ofNat_val a]
  show wordToAddress (addressToWord a) = 0
  rw [hz]; rfl

/-- **Authentication.** `validateUserOp` answers 0 only for a direct signature that the
verifier accepted for the caller's installed key and the digest of `userOpHash`. -/
theorem validateUserOp_zero (ctx : ExecutableCallContext)
    (op : LeanSphincsValidator.PackedUserOperation) (userOpHash : Bytes32)
    (s s' : ContractState)
    (h : LeanSphincsValidator.validateUserOp_registry ctx op userOpHash s = .success 0 s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : op.signature.size < 2 ^ 256) :
    Spec.DirectUserOp ctx.adversary s op.sender op.nonce op.signature userOpHash.val := by
  obtain ⟨-, h1 | ⟨-, hd⟩ | ⟨hr, ha⟩⟩ := validateUserOp_result ctx op userOpHash s s' 0 h hmem hsig
  · exact absurd h1 (by decide)
  · exact hd
  · exact absurd hr.symm (addressToWord_ne_zero ha.aggregator)

/-- `validateUserOp` never changes storage. -/
theorem validateUserOp_keepsStorage (ctx : ExecutableCallContext)
    (op : LeanSphincsValidator.PackedUserOperation) (userOpHash : Bytes32)
    (s s' : ContractState) (r : Uint256)
    (h : LeanSphincsValidator.validateUserOp_registry ctx op userOpHash s = .success r s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : op.signature.size < 2 ^ 256) :
    KeepsStorage s s' :=
  (validateUserOp_result ctx op userOpHash s s' r h hmem hsig).1

/-! ## ERC-1271 -/

/-- The four `mstore`s and the `keccak256(base, 128)` of `isValidSignatureWithSender` compute
the ERC-1271 digest. -/
theorem kernel_digest {base cid account hash : Uint256}
    {s0 s1 s2 s3 s4 : ContractState} {u0 u1 u2 u3 : Unit}
    (h0 : Contracts.mstore base LeanSphincsValidator.kernelTypeHash s0 = .success u0 s1)
    (h1 : Contracts.mstore (EVM.Uint256.add base 32) cid s1 = .success u1 s2)
    (h2 : Contracts.mstore (EVM.Uint256.add base 64) account s2 = .success u2 s3)
    (h3 : Contracts.mstore (EVM.Uint256.add base 96) hash s3 = .success u3 s4) :
    Compiler.Keccak.MemorySlice.keccak (fun a => (s4.memory a).val) base.val 128 =
      keccakBytes (encodeWords
        [LeanSphincsValidator.kernelTypeHash.val, cid.val, account.val, hash.val]) := by
  exact keccak_after_mstores base [LeanSphincsValidator.kernelTypeHash, cid, account, hash]
    (fun i => [s0, s1, s2, s3, s4].getD i s0)
    (fun i => [base, EVM.Uint256.add base 32, EVM.Uint256.add base 64,
      EVM.Uint256.add base 96].getD i 0)
    (by
      intro i hi; simp only [List.length_cons, List.length_nil] at hi
      interval_cases i
      · exact (Nat.mod_eq_of_lt base.isLt).symm
      all_goals exact add_val base _ (by norm_num))
    (by
      intro i hi; simp only [List.length_cons, List.length_nil] at hi
      interval_cases i <;> assumption)
    (by norm_num)

/-- Every answer of `isValidSignatureWithSender`: the ERC-1271 magic value for a direct
signature the verifier accepted, and `0xffffffff` otherwise. Storage never changes. -/
theorem isValidSignatureWithSender_result (ctx : ExecutableCallContext) (requester : Address)
    (hash : Bytes32) (sig : ByteArray) (s s' : ContractState) (r : Uint256)
    (h : LeanSphincsValidator.isValidSignatureWithSender ctx requester hash sig s = .success r s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : sig.size < 2 ^ 256) :
    KeepsStorage s s' ∧ (r = LeanSphincsValidator.erc1271Invalid ∨
      (r = LeanSphincsValidator.erc1271Magic ∧ Spec.ValidSignature ctx.adversary s sig hash.val)) := by
  unfold LeanSphincsValidator.isValidSignatureWithSender at h
  obtain ⟨va, s1, h1, h⟩ := bind_success h
  obtain ⟨ag, s2, h2, h⟩ := bind_success h
  obtain ⟨sender, s3, h3, h⟩ := bind_success h
  obtain ⟨flag, s4, h4, h⟩ := bind_success h
  obtain ⟨key, s5, h5, h⟩ := bind_success h
  rw [getStorageAddr_eq] at h1; injection h1 with e1 hs1; subst hs1 e1
  rw [getStorageAddr_eq] at h2; injection h2 with e2 hs2; subst hs2 e2
  rw [msgSender_eq] at h3; injection h3 with e3 hs3; subst hs3 e3
  rw [getMapping_eq] at h4; injection h4 with e4 hs4; subst hs4 e4
  rw [getMapping_eq] at h5; injection h5 with e5 hs5; subst hs5 e5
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
  obtain ⟨hflag, hlen⟩ := hc0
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
    exact ⟨hflag, hsize, by rw [← htag, hdt]; rfl, by rw [← hkey, hpk]; rfl, hacc⟩
  · injection h with hr hs; subst hs; exact ⟨keep14.trans keep16, Or.inl hr.symm⟩

/-- **ERC-1271 soundness.** The magic value is returned only for a direct signature that the
verifier accepted for the caller's installed key and the digest of `hash` on this chain. -/
theorem isValidSignatureWithSender_magic (ctx : ExecutableCallContext) (requester : Address)
    (hash : Bytes32) (sig : ByteArray) (s s' : ContractState)
    (h : LeanSphincsValidator.isValidSignatureWithSender ctx requester hash sig s =
      .success LeanSphincsValidator.erc1271Magic s')
    (hmem : (s.memory 64).val + 8192 < 2 ^ 256) (hsig : sig.size < 2 ^ 256) :
    Spec.ValidSignature ctx.adversary s sig hash.val := by
  obtain ⟨-, h1 | ⟨-, hv⟩⟩ :=
    isValidSignatureWithSender_result ctx requester hash sig s s' _ h hmem hsig
  · exact absurd h1 (by decide)
  · exact hv

end LeanSphincs.ValidatorProofs
