import Contracts.Common
import LeanSphincs.VerifyModule

open Contracts
open Verity hiding pure bind chainid contractAddress
open Verity.EVM.Uint256

/-!
# LeanSphincsValidator

ERC-7579 validator (module type 1) holding one leanSPHINCS public key per account.

A signature is a 36-byte envelope header `PROFILE(3) ‖ mode(1) ‖ publicKey(32)`, followed by
the 7,740-byte leanSPHINCS signature in modes 0 (direct) and 1 (original), and by nothing in
mode 2 (compact). A direct signature is checked by the verifier. Modes 1 and 2 are deferred to
the aggregator, whose address is returned as the ERC-4337 authorizer.

Storage: `publicKeys` (slot 0) and `installed` (slot 1), both keyed by account.

Memory, from the free-memory pointer `free`: the digest preimage is hashed at `free` (at most
128 bytes); the envelope is copied to `free + 160`, so the signature starts at `free + 196` and
the verifier module's 132 bytes of head room are `free + 64 .. free + 196`, written only after
the digest is taken. The free-memory pointer is never advanced.
-/
verity_contract LeanSphincsValidator where
  storage
    publicKeys : Address → Uint256 := slot 0
    installed : Address → Uint256 := slot 1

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
    -- the validator's single key is reported under permission 0
    rootPermission : Uint256 := 0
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
    local_obligations [free_memory_scratch := assumed "The key is copied to the free-memory pointer and read back at once; the pointer is not advanced."]
    : Unit := do
    requireError (bytesLength data == 32) InvalidKeyData()
    let sender ← msgSender
    let flag ← getMapping installed sender
    requireError (flag == 0) KeyAlreadyInstalled()
    let base := mload 64
    unsafe "copy the 32-byte key to free memory to read it as a word" do
      copyBytes data base
    let key := mload base
    setMapping publicKeys sender key
    setMapping installed sender 1
    emit "KeyInstalled" [sender, rootPermission, key]

  function payable onUninstall (data : Bytes) : Unit := do
    requireError (bytesLength data == 0) InvalidKeyData()
    let sender ← msgSender
    let flag ← getMapping installed sender
    requireError (flag != 0) UnexpectedKey()
    let oldKey ← getMapping publicKeys sender
    setMapping publicKeys sender 0
    setMapping installed sender 0
    emit "KeyRemoved" [sender, rootPermission, oldKey]

  function replaceKey (expected : Bytes32, replacement : Bytes32) : Unit := do
    let sender ← msgSender
    let flag ← getMapping installed sender
    let key ← getMapping publicKeys sender
    requireError (flag != 0 && key == expected) UnexpectedKey()
    setMapping publicKeys sender replacement
    emit "KeyReplaced" [sender, rootPermission, expected, replacement]

  function view keyOf (account : Address) : Tuple [Uint256, Bool] := do
    let key ← getMapping publicKeys account
    let flag ← getMapping installed account
    return (key, flag != 0)

  function pure isModuleType (moduleTypeId : Uint256) : Bool := do
    return (moduleTypeId == 1)

  function view isInitialized (account : Address) : Bool := do
    let flag ← getMapping installed account
    return (flag != 0)

  function payable reentrancy_trusted validateUserOp (op : PackedUserOperation, userOpHash : Bytes32)
    local_obligations [free_memory_scratch := assumed "The digest preimage and the signature envelope are written at and above the free-memory pointer without advancing it; each value is consumed before the next write."]
    : Uint256 := do
    -- Calldata the Solidity ABI decoder rejects is rejected here too, in the same order: the
    -- struct head must lie in calldata and hold a clean address; the signature is only looked
    -- at, and must lie in calldata, once the sender and the installed key are known.
    unsafe "ABI strictness: the user-operation head lies in calldata, with a clean sender" do
      let start := add 4 (calldataload 4)
      if calldataload 4 > 0xffffffffffffffff then
        revertEmpty
      if slt (sub calldatasize start) 288 then
        revertEmpty
      if shr 160 (calldataload start) != 0 then
        revertEmpty
    let sender ← msgSender
    let flag ← getMapping installed sender
    let key ← getMapping publicKeys sender
    let nonceMode := shr 248 op.nonce
    if sender != op.sender || flag == 0 then
      return 1
    else
      unsafe "ABI strictness: the signature lies in calldata" do
        let tail := add 4 (calldataload 4)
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

  function view reentrancy_trusted isValidSignatureWithSender (_requester : Address, hash : Bytes32, signature : Bytes)
    local_obligations [free_memory_scratch := assumed "The digest preimage and the signature envelope are written at and above the free-memory pointer without advancing it; each value is consumed before the next write."]
    : Uint256 := do
    let sender ← msgSender
    let flag ← getMapping installed sender
    let key ← getMapping publicKeys sender
    if flag == 0 || bytesLength signature != directSize then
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
