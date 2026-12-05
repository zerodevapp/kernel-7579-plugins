import LeanSphincs.Validator
import LeanSphincs.Signer

/-!
# The theorems are not vacuous

The theorems in this directory say what a successful call implies; a contract that always
reverted would satisfy them. Here the executable model is run on concrete worlds, and each
answer the theorems speak of is reached: a key is installed, a direct signature validates
when the verifier accepts, is rejected when it does not, an aggregated envelope returns the
aggregator, ERC-1271 returns the magic value, and the key lifecycle runs end to end.

These are evaluations (`#guard`), not proofs: they show the hypotheses of the theorems can
hold, for the model the theorems are about.
-/

namespace LeanSphincs.Witness

open Verity Contracts
open Compiler.CompilationModel.DenoteExternalCalls

/-- A world whose every external call succeeds with the one word `answer`. -/
def world (answer : Nat) : ExecutableCallContext :=
  ExecutableCallContext.ofAdversary
    { stateTransition := fun _ w => w, result := fun _ _ => .success [answer],
      gasUsed := fun _ _ => 0 }

def alice : Address := 0xa11ce
def keyWord : Nat := 0x2a

/-- 32 bytes holding `keyWord`. -/
def keyBytes : ByteArray := ⟨Array.replicate 31 0 ++ #[0x2a]⟩

/-- `PROFILE ‖ mode ‖ key`, then `witness` bytes of 7. -/
def envelope (mode : UInt8) (witness : Nat) : ByteArray :=
  ⟨#[0x4c, 0x01, 0x01, mode] ++ keyBytes.data ++ Array.replicate witness 7⟩

/-- Calldata of `f(op, hash)`-shaped calls whose struct sits `lead` words in, with a signature
of `sigSize` bytes: only the words the ABI guards read matter. -/
def calldataWords (lead : Nat) (sender : Address) (sigSize : Nat) : List Nat :=
  List.replicate lead 0 ++
    [sender.val, 0, 0x120, 0x140, 0, 0, 0, 0x160, 0x180, 0, 0, 0, sigSize]

/-- A state where `alice` calls with calldata shaped as above. -/
def callState (offsetWord lead sigSize : Nat) (base : ContractState) : ContractState :=
  { base with
    sender := alice
    calldata := (calldataWords lead alice sigSize).set offsetWord (32 * lead)
    calldataSize := Verity.Core.Uint256.ofNat (4 + 32 * (lead + 13) + sigSize + 64) }

def answerOf {α : Type} (r : ContractResult α) : Option α :=
  match r with
  | .success a _ => some a
  | .revert _ _ => none

def stateOf {α : Type} (r : ContractResult α) (orElse : ContractState) : ContractState :=
  match r with
  | .success _ s => s
  | .revert _ _ => orElse

/-! ## Validator -/

/-- `alice` has installed `keyWord`; the aggregator immutable is `0xbeef`. -/
def installed : ContractState :=
  let s0 := { (Verity.defaultState.writeAddrSlot
      LeanSphincsValidator.__verity_immutable_slot_aggregatorAddr.slot 0xbeef) with
    sender := alice }
  stateOf (LeanSphincsValidator.onInstall keyBytes s0) s0

def userOp (mode : UInt8) (witness : Nat) : LeanSphincsValidator.PackedUserOperation :=
  { sender := alice, nonce := 0, initCode := .empty, callData := .empty, accountGasLimits := 0,
    preVerificationGas := 0, gasFees := 0, paymasterAndData := .empty,
    signature := envelope mode witness }

def validate (answer : Nat) (mode : UInt8) (witness : Nat) : Option Nat :=
  (answerOf (LeanSphincsValidator.validateUserOp_registry (world answer) (userOp mode witness) 5
    (callState 0 2 (36 + witness) installed))).map (·.val)

-- the key is installed
#guard (installed.storageMap 0 alice).val == keyWord && (installed.storageMap 1 alice).val == 1
-- a direct signature: 0 when the verifier accepts, 1 when it does not
#guard validate 1 0 7740 == some 0
#guard validate 0 0 7740 == some 1
-- original and compact envelopes: the aggregator
#guard validate 1 1 7740 == some 0xbeef
#guard validate 1 2 0 == some 0xbeef
-- a compact envelope with a direct tag, and an uninstalled caller: 1
#guard validate 1 0 0 == some 1
#guard (answerOf (LeanSphincsValidator.validateUserOp_registry (world 1) (userOp 0 7740) 5
    (callState 0 2 7776 { Verity.defaultState with sender := alice }))).map (·.val) == some 1
-- ERC-1271: the magic value when the verifier accepts
#guard (answerOf (LeanSphincsValidator.isValidSignatureWithSender (world 1) 0 5
    (envelope 0 7740) installed)) == some LeanSphincsValidator.erc1271Magic
#guard (answerOf (LeanSphincsValidator.isValidSignatureWithSender (world 0) 0 5
    (envelope 0 7740) installed)) == some LeanSphincsValidator.erc1271Invalid
-- replace, then uninstall
#guard
  let replaced := stateOf (LeanSphincsValidator.replaceKey 0x2a 0x2b installed) installed
  let removed := stateOf (LeanSphincsValidator.onUninstall .empty replaced) replaced
  (replaced.storageMap 0 alice).val == 0x2b && (removed.storageMap 1 alice).val == 0 &&
    (removed.storageMap 0 alice).val == 0

/-! ## Signer -/

/-- The permission `0x12345678`, as its left-aligned word. -/
def permission : Uint256 := 0x1234567800000000000000000000000000000000000000000000000000000000

/-- `permission ‖ key`. -/
def permissionKey : ByteArray := ⟨#[0x12, 0x34, 0x56, 0x78] ++ keyBytes.data⟩

def signerPath : List Nat := [alice.val, permission.val]

/-- `alice` has installed `keyWord` under `permission`; the aggregator immutable is `0xbeef`. -/
def signerInstalled : ContractState :=
  let s0 := { (Verity.defaultState.writeAddrSlot
      LeanSphincsSigner.__verity_immutable_slot_aggregatorAddr.slot 0xbeef) with
    sender := alice }
  stateOf (LeanSphincsSigner.onInstall permissionKey s0) s0

def signerOp (mode : UInt8) (witness : Nat) : LeanSphincsSigner.PackedUserOperation :=
  { sender := alice, nonce := 0, initCode := .empty, callData := .empty, accountGasLimits := 0,
    preVerificationGas := 0, gasFees := 0, paymasterAndData := .empty,
    signature := envelope mode witness }

def check (answer : Nat) (id : Uint256) (mode : UInt8) (witness : Nat) : Option Nat :=
  (answerOf (LeanSphincsSigner.checkUserOpSignature_registry (world answer) id
    (signerOp mode witness) 5 (callState 1 3 (36 + witness) signerInstalled))).map (·.val)

-- the key is installed under the permission, and counted
#guard (signerInstalled.readMapChain 0 signerPath 0).val == keyWord &&
  (signerInstalled.readMapChain 1 signerPath 0).val == 1 &&
  (signerInstalled.storageMap 2 alice).val == 1
-- a direct signature: 0 when the verifier accepts, 1 when it does not
#guard check 1 permission 0 7740 == some 0
#guard check 0 permission 0 7740 == some 1
-- aggregated envelopes: the aggregator
#guard check 1 permission 1 7740 == some 0xbeef
#guard check 1 permission 2 0 == some 0xbeef
-- an id that is not a permission, and another permission: 1
#guard check 1 (permission + 1) 0 7740 == some 1
#guard check 1 0 0 7740 == some 1
-- ERC-1271
#guard (answerOf (LeanSphincsSigner.checkSignature (world 1) permission 0 5
    (envelope 0 7740) signerInstalled)) == some LeanSphincsSigner.erc1271Magic
#guard (answerOf (LeanSphincsSigner.checkSignature (world 1) (permission + 1) 0 5
    (envelope 0 7740) signerInstalled)) == some LeanSphincsSigner.erc1271Invalid
-- uninstall: the key, the flag and the count are cleared
#guard
  let removed := stateOf
    (LeanSphincsSigner.onUninstall ⟨#[0x12, 0x34, 0x56, 0x78]⟩ signerInstalled) signerInstalled
  (removed.readMapChain 0 signerPath 0).val == 0 && (removed.readMapChain 1 signerPath 0).val == 0 &&
    (removed.storageMap 2 alice).val == 0

end LeanSphincs.Witness
