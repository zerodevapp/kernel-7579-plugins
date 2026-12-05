import LeanSphincs.Signer
import LeanSphincs.Spec

/-!
# What the leanSPHINCS permission signer is meant to do

The signer holds one key per account and permission. A permission is a `bytes4`, kept as its
left-aligned word. The envelope, the digests and the question put to the verifier are the
validator's (`LeanSphincs.Spec`).
-/

namespace LeanSphincs.SignerSpec

open Verity Contracts Contracts.ProofKit

/-- The storage key path of `(account, permission)`. -/
def path (account : Address) (permission : Uint256) : List Nat :=
  MappingKeyWord.words [(account : MappingKeyWord), (permission : MappingKeyWord)]

/-- The public key held for `account` under `permission` (nested mapping at slot 0). -/
def key (s : ContractState) (account : Address) (permission : Uint256) : Uint256 :=
  s.readMapChain 0 (path account permission) 0

/-- Whether `account` has a key installed under `permission` (nested mapping at slot 1). -/
def Installed (s : ContractState) (account : Address) (permission : Uint256) : Prop :=
  s.readMapChain 1 (path account permission) 0 ≠ 0

/-- How many permissions `account` has a key under (mapping at slot 2). -/
def count (s : ContractState) (account : Address) : Uint256 := s.storageMap 2 account

/-- The verifier fixed at deployment. -/
def verifier (s : ContractState) : Address :=
  s.storageAddr LeanSphincsSigner.__verity_immutable_slot_verifierAddr.slot

/-- The aggregator fixed at deployment (zero: none). -/
def aggregator (s : ContractState) : Address :=
  s.storageAddr LeanSphincsSigner.__verity_immutable_slot_aggregatorAddr.slot

/-- A 32-byte id names a permission when its last 28 bytes are zero: it is then the
left-aligned word of its first four bytes. -/
def IsPermission (id : Uint256) : Prop := id.val % 2 ^ 224 = 0

/-- The left-aligned word of the first four bytes of `data`. -/
def permissionOf (data : ByteArray) : Nat := byteArrayWordBE data 0 / 2 ^ 224 * 2 ^ 224

/-- A user operation validated directly under permission `id` (see `Spec.DirectUserOp`). -/
structure DirectUserOp (adv : Compiler.CompilationModel.DenoteExternalCalls.AdversaryModel)
    (s : ContractState) (id : Uint256) (sender : Address) (nonce : Uint256) (sig : ByteArray)
    (userOpHash : Nat) : Prop where
  permission : IsPermission id
  sender : sender = s.sender
  installed : Installed s s.sender id
  size : sig.size = Spec.directSize
  tag : Spec.tag sig = Spec.directTag
  keyMatches : Spec.envelopeKey sig = (key s s.sender id).val
  nonce : Spec.nonceMode nonce = 0 ∨ Spec.nonceMode nonce = 8
  accepted : Spec.Accepted adv s (verifier s) (key s s.sender id).val
    (Spec.userOpDigest userOpHash) (Spec.witness sig)

/-- A user operation deferred to the aggregator under permission `id`. -/
structure AggregatedUserOp (s : ContractState) (id : Uint256) (sender : Address)
    (nonce : Uint256) (sig : ByteArray) : Prop where
  permission : IsPermission id
  sender : sender = s.sender
  installed : Installed s s.sender id
  shape : (Spec.tag sig = Spec.originalTag ∧ sig.size = Spec.directSize) ∨
    (Spec.tag sig = Spec.compactTag ∧ sig.size = Spec.headerSize)
  keyMatches : Spec.envelopeKey sig = (key s s.sender id).val
  nonce : Spec.nonceMode nonce = 0
  aggregator : aggregator s ≠ 0

/-- An ERC-1271 signature the signer accepts under permission `id`. -/
structure ValidSignature (adv : Compiler.CompilationModel.DenoteExternalCalls.AdversaryModel)
    (s : ContractState) (id : Uint256) (sig : ByteArray) (hash : Nat) : Prop where
  permission : IsPermission id
  installed : Installed s s.sender id
  size : sig.size = Spec.directSize
  tag : Spec.tag sig = Spec.directTag
  keyMatches : Spec.envelopeKey sig = (key s s.sender id).val
  accepted : Spec.Accepted adv s (verifier s) (key s s.sender id).val
    (Spec.kernelDigest s.chainId.val s.sender hash) (Spec.witness sig)

end LeanSphincs.SignerSpec
