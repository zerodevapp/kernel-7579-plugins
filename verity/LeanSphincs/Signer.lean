import Contracts.Common
import LeanSphincs.VerifyModule

open Contracts
open Verity hiding pure bind chainid contractAddress BytesN
open Verity.EVM.Uint256

/-- A `bytes4` used as a mapping key or an event argument is its ABI word: the four bytes
left-aligned, which is what the compiled code holds for a `Bytes4` parameter. -/
instance : Coe (Verity.Core.BytesN 4) MappingKeyWord where
  coe value := ⟨value.toUint256.val⟩

instance : Coe (Verity.Core.BytesN 4) EventArg where
  coe value := EventArg.word (Pure.pure value.toUint256)

/-!
# LeanSphincsSigner

ERC-7579 permission signer (module type 6): one leanSPHINCS public key per account and
permission. Validation is `LeanSphincsValidator`'s, on the key of `(msg.sender, permission)`.

A permission is a `bytes4`, kept as its left-aligned word (the four bytes, then 28 zero bytes).
The 32-byte `id` an account passes names a permission only when its last 28 bytes are zero.

Storage: `publicKeys` (slot 0) and `installed` (slot 1), keyed by account and permission word;
`installedCount` (slot 2), keyed by account.
-/
verity_contract LeanSphincsSigner where
  storage
    publicKeys : Address → Uint256 → Uint256 := slot 0
    installed : Address → Uint256 → Uint256 := slot 1
    installedCount : Address → Uint256 := slot 2

  struct PackedUserOperation where
    sender : Address,
    nonce : Uint256,
    initCode : Bytes,
    callData : Bytes,
    accountGasLimits : Bytes32,
    preVerificationGas : Uint256,
    gasFees : Bytes32,
    paymasterAndData : Bytes,
    signature : Bytes

  errors
    error InvalidConfiguration()
    error InvalidKeyData()
    error KeyAlreadyInstalled()
    error UnexpectedKey()

  event_defs
    event KeyInstalled(@indexed account : Address, @indexed permission : Bytes4, publicKey : Bytes32)
    event KeyReplaced(@indexed account : Address, @indexed permission : Bytes4, oldKey : Bytes32, newKey : Bytes32)
    event KeyRemoved(@indexed account : Address, @indexed permission : Bytes4, oldKey : Bytes32)

  constants
    userOpTypeHash : Uint256 := keccakString "LeanSphincsUserOperationV1(bytes32 userOpHash)"
    kernelTypeHash : Uint256 :=
      keccakString "LeanSphincsKernelDigestV1(uint256 chainId,address account,bytes32 hash)"
    -- envelope: PROFILE (0x4c0101) ‖ mode in the first four bytes, then the 32-byte public key
    directTag : Uint256 := 0x4c010100
    originalTag : Uint256 := 0x4c010101
    compactTag : Uint256 := 0x4c010102
    headerSize : Uint256 := 36
    directSize : Uint256 := 7776
    signatureSize : Uint256 := 7740
    erc1271Magic : Uint256 := 0x1626ba7e00000000000000000000000000000000000000000000000000000000
    erc1271Invalid : Uint256 := 0xffffffff00000000000000000000000000000000000000000000000000000000

  immutables
    verifierAddr : Address := verifier
    aggregatorAddr : Address := aggregator

  constructor (verifier : Address, aggregator : Address) := do
    unsafe "extcodesize: the verifier, and the aggregator when set, must be contracts" do
      requireError (extcodesize (addressToWord verifier) != 0) InvalidConfiguration()
      requireError (aggregator == 0 || extcodesize (addressToWord aggregator) != 0) InvalidConfiguration()

  function view VERIFIER () : Address := do
    return verifierAddr

  function view AGGREGATOR () : Address := do
    return aggregatorAddr

  function payable onInstall (data : Bytes)
    local_obligations [free_memory_scratch := assumed "The permission and key are copied to the free-memory pointer and read back at once; the pointer is not advanced."]
    : Unit := do
    requireError (bytesLength data == 36) InvalidKeyData()
    let sender ← msgSender
    let base := mload 64
    unsafe "copy permission ‖ key to free memory to read them as words" do
      copyBytes data base
    let permission := shl 224 (shr 224 (mload base))
    let key := mload (add base 4)
    let flag ← getMappingN installed [sender, permission]
    requireError (flag == 0) KeyAlreadyInstalled()
    setMappingN publicKeys [sender, permission] key
    setMappingN installed [sender, permission] 1
    let count ← getMapping installedCount sender
    setMapping installedCount sender (add count 1)
    emit "KeyInstalled" [sender, permission, key]

  function payable onUninstall (data : Bytes)
    local_obligations [free_memory_scratch := assumed "The permission is copied to the free-memory pointer and read back at once; the pointer is not advanced."]
    : Unit := do
    requireError (bytesLength data == 4) InvalidKeyData()
    let sender ← msgSender
    let base := mload 64
    unsafe "copy the permission to free memory to read it as a word" do
      copyBytes data base
    let permission := shl 224 (shr 224 (mload base))
    let flag ← getMappingN installed [sender, permission]
    requireError (flag != 0) UnexpectedKey()
    let oldKey ← getMappingN publicKeys [sender, permission]
    setMappingN publicKeys [sender, permission] 0
    setMappingN installed [sender, permission] 0
    let count ← getMapping installedCount sender
    setMapping installedCount sender (sub count 1)
    emit "KeyRemoved" [sender, permission, oldKey]

  function replaceKey (permission : Bytes4, expected : Bytes32, replacement : Bytes32) : Unit := do
    let sender ← msgSender
    let flag ← getMappingN installed [sender, permission]
    let key ← getMappingN publicKeys [sender, permission]
    requireError (flag != 0 && key == expected) UnexpectedKey()
    setMappingN publicKeys [sender, permission] replacement
    emit "KeyReplaced" [sender, permission, expected, replacement]

  function view keyOf (account : Address, permission : Bytes4) : Tuple [Uint256, Bool] := do
    let key ← getMappingN publicKeys [account, permission]
    let flag ← getMappingN installed [account, permission]
    return (key, flag != 0)

  function pure isModuleType (moduleTypeId : Uint256) : Bool := do
    return (moduleTypeId == 6)

  function view isInitialized (account : Address) : Bool := do
    let count ← getMapping installedCount account
    return (count != 0)

  function payable reentrancy_trusted checkUserOpSignature
    (id : Bytes32, op : PackedUserOperation, userOpHash : Bytes32)
    local_obligations [free_memory_scratch := assumed "The digest preimage and the signature envelope are written at and above the free-memory pointer without advancing it; each value is consumed before the next write."]
    : Uint256 := do
    -- Calldata the Solidity ABI decoder rejects is rejected here too, in the same order: the
    -- struct head must lie in calldata; its address must be clean once the id names a
    -- permission; the signature is only looked at, and must lie in calldata, once the sender
    -- and the installed key are known.
    unsafe "ABI strictness: the user-operation head lies in calldata" do
      let start := add 4 (calldataload 36)
      if calldataload 36 > 0xffffffffffffffff then
        revertEmpty
      if slt (sub calldatasize start) 288 then
        revertEmpty
    -- an id with any of its last 28 bytes set names no permission
    if shl 32 id != 0 then
      return 1
    else
      unsafe "ABI strictness: a clean sender" do
        let head := add 4 (calldataload 36)
        if shr 160 (calldataload head) != 0 then
          revertEmpty
      let sender ← msgSender
      let flag ← getMappingN installed [sender, id]
      let key ← getMappingN publicKeys [sender, id]
      let nonceMode := shr 248 op.nonce
      if sender != op.sender || flag == 0 then
        return 1
      else
        unsafe "ABI strictness: the signature lies in calldata" do
          let tail := add 4 (calldataload 36)
          let rel := calldataload (add tail 256)
          if slt rel (sub (sub calldatasize tail) 31) then
            pure ()
          else
            revertEmpty
          let length := calldataload (add tail rel)
          if length > 0xffffffffffffffff then
            revertEmpty
          if sgt (add (add tail rel) 32) (sub calldatasize length) then
            revertEmpty
        let size := bytesLength op.signature
        if size != directSize && size != headerSize then
          return 1
        else
          let base := mload 64
          unsafe "copy the envelope above the digest preimage and the verifier module's head room" do
            copyBytes op.signature (add base 160)
          let tag := shr 224 (mload (add base 160))
          let publicKey := mload (add base 164)
          if publicKey != key then
            return 1
          else
            if tag == directTag && size == directSize then
              if nonceMode != 0 && nonceMode != 8 then
                return 1
              else
                -- digest = keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash))
                unsafe "abi.encode of the user-operation digest preimage at free memory" do
                  mstore base userOpTypeHash
                  mstore (add base 32) userOpHash
                let digest := keccak256 base 64
                let ok ← ecmCall LeanSphincs.verifyModule
                  [addressToWord verifierAddr, publicKey, digest, add base 196, signatureSize]
                if ok == 1 then
                  return 0
                else
                  return 1
            else
              if (tag == originalTag && size == directSize) || (tag == compactTag && size == headerSize) then
                if nonceMode != 0 || aggregatorAddr == 0 then
                  return 1
                else
                  return (addressToWord aggregatorAddr)
              else
                return 1

  function view reentrancy_trusted checkSignature
    (id : Bytes32, _requester : Address, hash : Bytes32, signature : Bytes)
    local_obligations [free_memory_scratch := assumed "The digest preimage and the signature envelope are written at and above the free-memory pointer without advancing it; each value is consumed before the next write."]
    : Uint256 := do
    let sender ← msgSender
    let flag ← getMappingN installed [sender, id]
    let key ← getMappingN publicKeys [sender, id]
    if shl 32 id != 0 || flag == 0 || bytesLength signature != directSize then
      return erc1271Invalid
    else
      let base := mload 64
      unsafe "copy the envelope above the digest preimage and the verifier module's head room" do
        copyBytes signature (add base 160)
      let tag := shr 224 (mload (add base 160))
      let publicKey := mload (add base 164)
      if tag != directTag || publicKey != key then
        return erc1271Invalid
      else
        let cid ← chainid
        -- digest = keccak256(abi.encode(KERNEL_TYPEHASH, chainid, msg.sender, hash))
        unsafe "abi.encode of the ERC-1271 digest preimage at free memory" do
          mstore base kernelTypeHash
          mstore (add base 32) cid
          mstore (add base 64) (addressToWord sender)
          mstore (add base 96) hash
        let digest := keccak256 base 128
        let ok ← ecmCall LeanSphincs.verifyModule
          [addressToWord verifierAddr, publicKey, digest, add base 196, signatureSize]
        if ok == 1 then
          return erc1271Magic
        else
          return erc1271Invalid
