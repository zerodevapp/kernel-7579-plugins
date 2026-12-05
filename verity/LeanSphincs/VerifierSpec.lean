import LeanSphincs.Verifier
import Contracts.ProofKit

/-!
# leanSPHINCS verification, as a function

What `verify(publicKey, digest, signature)` computes, with no memory and no state: byte strings
are hashed, and words are combined with the EVM's word operations.

Every hash input is `PK.seed ‖ ADRS ‖ values`. A 16-byte value is the top half of a word
(`top16`); the signature is read 16 bytes at a time at a byte offset.

- **H_msg** hashes `R ‖ PK ‖ M ‖ BE32(counter)` for counters 0 and 1. The first digest gives
  the 24 FORS leaf indices (10 bits each); its last two bytes and the first two of the second
  give the 26-bit hypertree index.
- **FORS**: for each of 24 trees, the opened secret is hashed to a leaf and walked up 10
  levels; the 24 roots are hashed to the FORS public key.
- **Hypertree**: three layers of heights 8, 8 and 10. In each, the current node is hashed
  with a 4-byte counter to 64 base-4 digits that must sum to 128; chain `i` is advanced
  `3 - digit i` times; the 64 chain ends are hashed to a leaf, which is walked up the layer's
  tree.
- The signature is valid when every checksum held and the final node is `PK.root`.

`LeanSphincs/VerifierSpecCheck.lean` runs this function on the upstream vectors.
`LeanSphincs/VerifierProofs.lean` proves the contract computes it.
-/

namespace LeanSphincs.VerifierSpec

open Verity Contracts Contracts.ProofKit
open Verity.EVM.Uint256

/-- Keccak-256 of a byte string, as a word. -/
def H (bytes : List UInt8) : Uint256 := Verity.Core.Uint256.ofNat (keccakBytes bytes)

/-- The 16-byte value a word carries in its top half. -/
def top16 (w : Uint256) : List UInt8 := toBE 16 (w.val / 2 ^ 128)

/-- `n` bytes of the signature from byte `off`. -/
def sigBytes (sig : ByteArray) (off n : Nat) : List UInt8 := (sig.data.toList.drop off).take n

/-- What every hash input starts with: `PK.seed ‖ ADRS`. -/
def seedAdrs (pk adrs : Uint256) : List UInt8 := top16 pk ++ toBE 32 adrs.val

/-- A tree node from its two children: `node` is the left child when `index` is even. -/
def nodeHash (pk adrs index node : Uint256) (sibling : List UInt8) : Uint256 :=
  if bitAnd index 1 == 0 then H (seedAdrs pk adrs ++ top16 node ++ sibling)
  else H (seedAdrs pk adrs ++ sibling ++ top16 node)

/-- `H_msg` with a 4-byte counter. -/
def hmsg (pk digest : Uint256) (sig : ByteArray) (counter : Uint256) : Uint256 :=
  H (sigBytes sig 0 16 ++ toBE 32 pk.val ++ toBE 32 digest.val ++ toBE 4 (counter.val / 2 ^ 224))

/-- The 26-bit hypertree index. -/
def index0 (first second : Uint256) : Uint256 :=
  bitAnd (bitOr (shl 16 first) (shr 240 second)) 67108863

/-- The address fields every FORS hash shares: the bottom tree and leaf. -/
def forsKey (index0 : Uint256) : Uint256 :=
  bitOr (shl 128 (shr 8 index0)) (shl 64 (bitAnd index0 255))

/-- One level up a tree: the state is the node and its index; the sibling is 16 bytes of the
signature. `adrsOf level parent` is the address of the parent at `level`. -/
def climb (pk : Uint256) (adrsOf : Uint256 → Uint256 → Uint256) (sig : ByteArray) (off : Nat)
    (level : Nat) (st : Uint256 × Uint256) : Uint256 × Uint256 :=
  let parent := shr 1 st.2
  (nodeHash pk (adrsOf (add (Verity.Core.Uint256.ofNat level) 1) parent) st.2 st.1
    (sigBytes sig (off + 16 * level) 16), parent)

/-- The address of a node `level` levels up, at `parent`, in the tree addressed by `base`. -/
def levelAdrs (base level parent : Uint256) : Uint256 := bitOr base (bitOr (shl 32 level) parent)

/-- The root of FORS tree `tree`, opened at signature offset `off`: a secret value, then 10
siblings. -/
def forsTreeRoot (pk first forsTree : Uint256) (sig : ByteArray) (tree off : Nat) : Uint256 :=
  let t := Verity.Core.Uint256.ofNat tree
  let leaf := bitAnd (shr (sub 246 (mul 10 t)) first) 1023
  let idx := bitOr (shl 10 t) leaf
  let node := H (seedAdrs pk (bitOr forsTree idx) ++ sigBytes sig off 16)
  ((List.range 10).foldl (fun st level => climb pk (levelAdrs forsTree) sig (off + 16) level st)
    (node, idx)).1

/-- The 24 FORS roots. Tree `t` is opened at offset `16 + 176 t`. -/
def forsRoots (pk first forsTree : Uint256) (sig : ByteArray) : List Uint256 :=
  (List.range 24).map fun tree => forsTreeRoot pk first forsTree sig tree (16 + 176 * tree)

/-- The FORS public key. -/
def forsRoot (pk first index0 : Uint256) (sig : ByteArray) : Uint256 :=
  let key := forsKey index0
  H (seedAdrs pk (bitOr key (shl 96 4)) ++
    (forsRoots pk first (bitOr key (shl 96 3)) sig).flatMap top16)

/-- Digit `chain` of the 64 base-4 message digits. -/
def digitOf (digits : Uint256) (chain : Nat) : Uint256 :=
  bitAnd (shr (sub 126 (mul 2 (Verity.Core.Uint256.ofNat chain))) digits) 3

/-- The end of chain `chain`: the 16 bytes at `off`, advanced `3 - digit` times. -/
def chainEnd (pk layerKey digits : Uint256) (sig : ByteArray) (chain off : Nat) : List UInt8 :=
  let c := Verity.Core.Uint256.ofNat chain
  let digit := digitOf digits chain
  (List.range (sub 3 digit).val).foldl
    (fun value step => top16 (H (seedAdrs pk (bitOr (bitOr layerKey (shl 32 c))
      (add digit (Verity.Core.Uint256.ofNat step))) ++ value)))
    (sigBytes sig off 16)

/-- The sum of the 64 message digits. -/
def digitSum (digits : Uint256) : Uint256 :=
  (List.range 64).foldl (fun sum chain => add sum (digitOf digits chain)) 0

/-- The height of a layer's tree: 8, 8, 10. -/
def layerHeight (layer : Uint256) : Uint256 := add 8 (mul 2 (div layer 2))

/-- One hypertree layer, opened at signature offset `off`: a 4-byte counter, 64 chain values
and the authentication path. Returns the layer's root and the sum of the message digits. -/
def layerRoot (pk : Uint256) (sig : ByteArray) (layer index node : Uint256) (off : Nat) :
    Uint256 × Uint256 :=
  let height := layerHeight layer
  let leaf0 := bitAnd index (sub (shl height 1) 1)
  let treeAdrs := bitOr (shl 224 layer) (shl 128 (shr height index))
  let layerKey := bitOr treeAdrs (shl 64 leaf0)
  let digits := shr 128 (H (seedAdrs pk (bitOr layerKey (shl 96 7)) ++ top16 node ++
    sigBytes sig off 4))
  let ends := (List.range 64).map fun chain =>
    chainEnd pk layerKey digits sig chain (off + 4 + 16 * chain)
  let leafNode := H (seedAdrs pk (bitOr layerKey (shl 96 1)) ++ ends.flatten)
  let top := (List.range height.val).foldl
    (fun st level => climb pk (levelAdrs (bitOr treeAdrs (shl 96 2))) sig (off + 1028) level st)
    (leafNode, leaf0)
  (top.1, digitSum digits)

/-- One step of the hypertree walk. The state is whether every checksum held so far (1 or 0),
the current node and the remaining index. Layer `l` is opened at offset `4240 + 1156 l`. -/
def layerStep (pk : Uint256) (sig : ByteArray) (layer : Nat)
    (st : Nat × Uint256 × Uint256) : Nat × Uint256 × Uint256 :=
  let l := Verity.Core.Uint256.ofNat layer
  let r := layerRoot pk sig l st.2.2 st.2.1 (4240 + 1156 * layer)
  (if r.2 != 128 then 0 else st.1, r.1, shr (layerHeight l) st.2.2)

/-- leanSPHINCS verification. -/
def verify (pk digest : Uint256) (sig : ByteArray) : Bool :=
  if sig.size != 7740 then false
  else
    let first := hmsg pk digest sig 0
    let second := hmsg pk digest sig (shl 224 1)
    let i0 := index0 first second
    let st := (List.range 3).foldl (fun s layer => layerStep pk sig layer s)
      ((1 : Nat), forsRoot pk first i0 sig, i0)
    st.1 == 1 && shr 128 st.2.1 == bitAnd pk LeanSphincsVerifier.low128

end LeanSphincs.VerifierSpec
