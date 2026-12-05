import Contracts.Common

open Contracts
open Verity hiding pure bind chainid contractAddress
open Verity.EVM.Uint256

/-!
# LeanSphincsVerifier

Direct verifier for the leanVM Keccak-256 leanSPHINCS profile: the algorithm of
`src/utils/LeanSphincsVerifierEVM.sol`, with the same hash inputs.

A public key is `PK.seed ‖ PK.root` (16 bytes each). A signature is 7,740 bytes:
a 16-byte randomizer, 24 FORS openings (a secret value and 10 siblings, 16 bytes each), then
three hypertree layers (a 4-byte counter, 64 WOTS+C chain values, and an authentication path
of 8, 8 and 10 siblings).

Every hash input is `PK.seed ‖ ADRS(32) ‖ values`, and every hash value is the top 16 bytes of
its Keccak-256. A 16-byte value is carried in the top half of a word.

Memory, from the free-memory pointer `work`: hash inputs of up to 96 bytes at `work`; the
24 FORS roots, then the 64 chain ends of each layer, at `work + 96` (`list`); the signature
copied to `work + 1280`. The free-memory pointer is never advanced. `PK.seed` is written once
at `work` and at `list`, and every later write starts 16 bytes further.

Where the Solidity verifier returns `false` as soon as a layer's checksum fails, this one
finishes the computation and then returns `false`.
-/
verity_contract LeanSphincsVerifier where
  storage

  constants
    signatureBytes : Uint256 := 7740
    low128 : Uint256 := 0xffffffffffffffffffffffffffffffff

  -- A tree node from its two children: `node` is the left child when `index` is even.
  function internal view nodeHash
    (work : Uint256, adrs : Uint256, index : Uint256, node : Uint256, sibling : Uint256)
    local_obligations [free_memory_scratch := assumed "The hash input is written above the free-memory pointer and hashed at once."]
    : Uint256 := do
    mstore (add work 16) adrs
    if bitAnd index 1 == 0 then
      mstore (add work 48) node
      mstore (add work 64) sibling
    else
      mstore (add work 48) sibling
      mstore (add work 64) node
    let parent := keccak256 work 80
    return parent

  -- The root of FORS tree `tree`, opened at `opening`: the secret value, then 10 siblings.
  function internal view forsTreeRoot
    (work : Uint256, first : Uint256, forsTree : Uint256, tree : Uint256, opening : Uint256)
    local_obligations [free_memory_scratch := assumed "The hash input is written above the free-memory pointer and hashed at once."]
    : Uint256 := do
    -- H_msg begins with 24 consecutive 10-bit leaf indices, most significant first
    let leaf := bitAnd (shr (sub 246 (mul 10 tree)) first) 1023
    let mut idx := bitOr (shl 10 tree) leaf
    mstore (add work 16) (bitOr forsTree idx)
    mstore (add work 48) (mload opening)
    let mut node := keccak256 work 64
    forEach "level" 10 (do
      let parent := shr 1 idx
      let sibling := mload (add (add opening 16) (mul 16 level))
      let next ← nodeHash work (bitOr forsTree (bitOr (shl 32 (add level 1)) parent)) idx node sibling
      node := next
      idx := parent)
    return node

  -- The end of WOTS+C chain `chain`: the value at `opening`, advanced `3 - digit` times.
  function internal view chainEnd
    (work : Uint256, layerKey : Uint256, digits : Uint256, chain : Uint256, opening : Uint256)
    local_obligations [free_memory_scratch := assumed "The hash input is written above the free-memory pointer and hashed at once."]
    : Uint256 := do
    let digit := bitAnd (shr (sub 126 (mul 2 chain)) digits) 3
    let mut value := mload opening
    forEach "step" (sub 3 digit) (do
      mstore (add work 16) (bitOr (bitOr layerKey (shl 32 chain)) (add digit step))
      mstore (add work 48) value
      value := keccak256 work 64)
    return value

  -- The root of a layer's tree, from a leaf and the `height` siblings at `opening`.
  function internal view pathRoot
    (work : Uint256, pathAdrs : Uint256, height : Uint256, leaf0 : Uint256, leafNode : Uint256,
      opening : Uint256)
    local_obligations [free_memory_scratch := assumed "The hash input is written above the free-memory pointer and hashed at once."]
    : Uint256 := do
    let mut node := leafNode
    let mut leaf := leaf0
    forEach "level" height (do
      let parent := shr 1 leaf
      let sibling := mload (add opening (mul 16 level))
      let next ← nodeHash work (bitOr pathAdrs (bitOr (shl 32 (add level 1)) parent)) leaf node sibling
      node := next
      leaf := parent)
    return node

  -- One hypertree layer, opened at `opening`: a 4-byte counter, 64 chain values, the path.
  -- Returns the layer's root and the sum of the 64 message digits, which must be 128.
  function internal view layerRoot
    (work : Uint256, layer : Uint256, index : Uint256, node : Uint256, opening : Uint256)
    local_obligations [free_memory_scratch := assumed "Hash inputs and the chain-end list are written above the free-memory pointer; each value is consumed before it is overwritten."]
    : Tuple [Uint256, Uint256] := do
    let list := add work 96
    let height := add 8 (mul 2 (div layer 2))
    let leaf0 := bitAnd index (sub (shl height 1) 1)
    let treeAdrs := bitOr (shl 224 layer) (shl 128 (shr height index))
    let layerKey := bitOr treeAdrs (shl 64 leaf0)
    mstore (add work 16) (bitOr layerKey (shl 96 7))
    mstore (add work 48) node
    mstore (add work 64) (mload opening)
    let digits := shr 128 (keccak256 work 68)
    let mut sum := 0
    forEach "chain" 64 (do
      sum := add sum (bitAnd (shr (sub 126 (mul 2 chain)) digits) 3)
      let value ← chainEnd work layerKey digits chain (add (add opening 4) (mul 16 chain))
      mstore (add (add list 48) (mul 16 chain)) value)
    mstore (add list 16) (bitOr layerKey (shl 96 1))
    let leafNode := keccak256 list 1072
    let top ← pathRoot work (bitOr treeAdrs (shl 96 2)) height leaf0 leafNode (add opening 1028)
    return (top, sum)

  function view verify (publicKey : Bytes32, digest : Bytes32, signature : Bytes)
    local_obligations [free_memory_scratch := assumed "Hash inputs, the root and chain-end lists and the signature are written at and above the free-memory pointer without advancing it; each value is consumed before it is overwritten."]
    : Bool := do
    if bytesLength signature != signatureBytes then
      return false
    else
      let work := mload 64
      let list := add work 96
      let sig := add work 1280
      copyBytes signature sig
      -- H_msg = Keccak(R ‖ PK.seed ‖ PK.root ‖ M ‖ BE32(counter)), counters 0 and 1
      mstore work (mload sig)
      mstore (add work 16) publicKey
      mstore (add work 48) digest
      mstore (add work 80) 0
      let first := keccak256 work 84
      mstore (add work 80) (shl 224 1)
      let second := keccak256 work 84
      -- 26 bits: an 18-bit tree index and an 8-bit leaf index
      let index0 := bitAnd (bitOr (shl 16 first) (shr 240 second)) 0x3ffffff
      -- PK.seed prefixes every later hash input
      mstore work publicKey
      mstore list publicKey
      -- FORS: 24 trees of height 10, 176 bytes each
      let key := bitOr (shl 128 (shr 8 index0)) (shl 64 (bitAnd index0 255))
      forEach "tree" 24 (do
        let root ← forsTreeRoot work first (bitOr key (shl 96 3)) tree
          (add (add sig 16) (mul 176 tree))
        mstore (add (add list 48) (mul 16 tree)) root)
      mstore (add list 16) (bitOr key (shl 96 4))
      let mut node := keccak256 list 432
      -- hypertree: three layers; the first two are 1,156 bytes each
      let mut index := index0
      let mut ok := 1
      forEach "layer" 3 (do
        let (top, sum) ← layerRoot work layer index node (add (add sig 4240) (mul 1156 layer))
        if sum != 128 then
          ok := 0
        node := top
        index := shr (add 8 (mul 2 (div layer 2))) index)
      return (ok == 1 && shr 128 node == bitAnd publicKey low128)
