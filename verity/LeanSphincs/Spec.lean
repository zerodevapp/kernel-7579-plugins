import LeanSphincs.Validator
import LeanSphincs.Kit

/-!
# What the leanSPHINCS validator is meant to do

Storage views, the signature envelope, the two domain-separated digests and the question put to
the verifier, stated over byte strings and numbers and independent of the contract's code.
-/

namespace LeanSphincs.Spec

open Verity Contracts Contracts.ProofKit

/-! ## Storage -/

/-- The public key held for `account` (mapping at slot 0). -/
def key (s : ContractState) (account : Address) : Uint256 := s.storageMap 0 account

/-- Whether `account` has a key installed (mapping at slot 1). -/
def Installed (s : ContractState) (account : Address) : Prop := s.storageMap 1 account ≠ 0

/-- The verifier fixed at deployment. -/
def verifier (s : ContractState) : Address :=
  s.storageAddr LeanSphincsValidator.__verity_immutable_slot_verifierAddr.slot

/-- The aggregator fixed at deployment (zero: none). -/
def aggregator (s : ContractState) : Address :=
  s.storageAddr LeanSphincsValidator.__verity_immutable_slot_aggregatorAddr.slot

/-- Every storage word except `account`'s key and installed flag is the same in `s` and `t`. -/
def OnlyAccountChanged (account : Address) (s t : ContractState) : Prop :=
  ∀ k, k ≠ .map 0 account → k ≠ .map 1 account → t.storageWords k = s.storageWords k

/-! ## The signature envelope: `PROFILE(3) ‖ mode(1) ‖ publicKey(32) ‖ witness` -/

/-- The first four bytes, `PROFILE ‖ mode`, as a number. -/
def tag (sig : ByteArray) : Nat := byteArrayWordBE sig 0 / 2 ^ 224

/-- Bytes 4 to 36: the public key the signature claims. -/
def envelopeKey (sig : ByteArray) : Nat := byteArrayWordBE sig 4

/-- Everything after the 36-byte header: the leanSPHINCS signature proper. -/
def witness (sig : ByteArray) : List UInt8 := sig.data.toList.drop 36

/-- `PROFILE = 0x4c0101` followed by mode 0 (direct), 1 (original) and 2 (compact). -/
def directTag : Nat := 0x4c010100
def originalTag : Nat := 0x4c010101
def compactTag : Nat := 0x4c010102

/-- Envelope lengths: header only, and header plus the 7,740-byte signature. -/
def headerSize : Nat := 36
def directSize : Nat := 7776

/-! ## Digests -/

/-- `keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash))`. -/
def userOpDigest (userOpHash : Nat) : Nat :=
  keccakBytes (encodeWords [LeanSphincsValidator.userOpTypeHash.val, userOpHash])

/-- `keccak256(abi.encode(KERNEL_TYPEHASH, chainId, account, hash))`. -/
def kernelDigest (chainId : Nat) (account : Address) (hash : Nat) : Nat :=
  keccakBytes (encodeWords
    [LeanSphincsValidator.kernelTypeHash.val, chainId, (addressToWord account).val, hash])

/-! ## The verifier -/

/-- The call `verify(publicKey, digest, signature)` as the outside world sees it: the verifier's
address and the module's word arguments. The signature is the 7,740 bytes of memory at
`sigOffset`. -/
def verifySite (verifier : Address) (publicKey digest sigOffset : Uint256) :
    Compiler.CompilationModel.DenoteExternalCalls.CallSite :=
  ecmSite (LeanSphincs.verifyModule "__verity_ecm_result")
    [addressToWord verifier, publicKey, digest, sigOffset, 7740]

/-- The verifier at `verifier` answered `true` to `verify(publicKey, digest, signature)`, asked
from a state with `s`'s storage whose memory holds `signature`. `adv` is the outside world: it
answers every external call, so a theorem with this conclusion holds for every verifier. -/
def Accepted (adv : Compiler.CompilationModel.DenoteExternalCalls.AdversaryModel)
    (s : ContractState) (verifier : Address) (publicKey digest : Nat) (signature : List UInt8) :
    Prop :=
  ∃ (paid : ContractState) (sigOffset : Uint256), KeepsStorage s paid ∧
    physicalSlice paid sigOffset.val 7740 = signature ∧
    ∃ answer, adv.result (verifySite verifier (Verity.Core.Uint256.ofNat publicKey)
      (Verity.Core.Uint256.ofNat digest) sigOffset) paid = .success [answer] ∧
      Verity.Core.Uint256.ofNat answer = 1

/-! ## What each answer of `validateUserOp` means -/

/-- The ERC-4337 nonce's top byte, which selects how the account treats the operation. -/
def nonceMode (nonce : Uint256) : Nat := nonce.val / 2 ^ 248

/-- A user operation validated directly: the caller is the operation's sender and has a key
installed, the envelope is a direct one naming that key, and the verifier accepted the witness
for that key and the domain-separated digest of `userOpHash`. -/
structure DirectUserOp (adv : Compiler.CompilationModel.DenoteExternalCalls.AdversaryModel)
    (s : ContractState) (sender : Address) (nonce : Uint256) (sig : ByteArray)
    (userOpHash : Nat) : Prop where
  sender : sender = s.sender
  installed : Installed s s.sender
  size : sig.size = directSize
  tag : tag sig = directTag
  keyMatches : envelopeKey sig = (key s s.sender).val
  nonce : nonceMode nonce = 0 ∨ nonceMode nonce = 8
  accepted : Accepted adv s (verifier s) (key s s.sender).val (userOpDigest userOpHash)
    (witness sig)

/-- A user operation deferred to the aggregator: the caller is the operation's sender and has a
key installed, the envelope is an original or compact one naming that key, the nonce mode is 0,
and an aggregator is configured. -/
structure AggregatedUserOp (s : ContractState) (sender : Address) (nonce : Uint256)
    (sig : ByteArray) : Prop where
  sender : sender = s.sender
  installed : Installed s s.sender
  shape : (tag sig = originalTag ∧ sig.size = directSize) ∨
    (tag sig = compactTag ∧ sig.size = headerSize)
  keyMatches : envelopeKey sig = (key s s.sender).val
  nonce : nonceMode nonce = 0
  aggregator : aggregator s ≠ 0

/-- An ERC-1271 signature the validator accepts: the caller has a key installed, the envelope is
a direct one naming that key, and the verifier accepted the witness for that key and the digest
of `hash` bound to this chain and to the caller. -/
structure ValidSignature (adv : Compiler.CompilationModel.DenoteExternalCalls.AdversaryModel)
    (s : ContractState) (sig : ByteArray) (hash : Nat) : Prop where
  installed : Installed s s.sender
  size : sig.size = directSize
  tag : tag sig = directTag
  keyMatches : envelopeKey sig = (key s s.sender).val
  accepted : Accepted adv s (verifier s) (key s s.sender).val
    (kernelDigest s.chainId.val s.sender hash) (witness sig)

end LeanSphincs.Spec
