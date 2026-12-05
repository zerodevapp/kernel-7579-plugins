import Contracts.Common

/-!
# `ILeanSphincsVerifier.verify` as an external call module

`verify(bytes32 publicKey, bytes32 digest, bytes signature) returns (bool)` over a signature
that already sits in memory. The caller keeps 132 free bytes below `sigOffset`: the module
writes the selector and the ABI head there, so the signature is never copied twice.

In the executable semantics the answer is the call context's adversary's, queried at
`(verifier, publicKey, digest, sigOffset, sigSize)`: the theorems hold for every verifier.
The Yul below is trusted to make that call (`lean_sphincs_verifier_interface`).
-/

namespace LeanSphincs

open Compiler Compiler.Yul Compiler.ECM

/-- `bytes4(keccak256("verify(bytes32,bytes32,bytes)"))`, checked by the Foundry suite
against `ILeanSphincsVerifier.verify.selector`. -/
def verifySelector : Nat := 0xde12c640

/-- Arguments: `[verifier, publicKey, digest, sigOffset, sigSize]`. Binds the returned bool.
Reverts with the verifier's revert data when the call fails, and with empty data when the
answer is not an ABI bool, as a Solidity typed call does. -/
def verifyModule (resultVar : String) : ExternalCallModule where
  name := "leanSphincsVerify"
  numArgs := 5
  resultVars := [resultVar]
  writesState := false
  readsState := true
  axioms := ["lean_sphincs_verifier_interface"]
  targetArg := some 0
  compile := fun _ctx args => do
    let (target, pk, digest, sigOffset, sigSize) ← match args with
      | [t, p, d, o, n] => pure (t, p, d, o, n)
      | _ => throw "leanSphincsVerify expects 5 arguments (verifier, publicKey, digest, sigOffset, sigSize)"
    let id := YulExpr.ident
    let lit := YulExpr.lit
    let call (f : String) (xs : List YulExpr) := YulExpr.call f xs
    let stmt (f : String) (xs : List YulExpr) := YulStmt.exprStmt (call f xs)
    pure [YulStmt.let_ resultVar (lit 0), YulStmt.block [
      YulStmt.let_ "__lsv_sig" sigOffset,
      YulStmt.let_ "__lsv_len" sigSize,
      YulStmt.let_ "__lsv_ptr" (call "sub" [id "__lsv_sig", lit 132]),
      -- zero the ABI padding after the signature, then selector and head before it
      stmt "mstore" [call "add" [id "__lsv_sig", id "__lsv_len"], lit 0],
      stmt "mstore" [id "__lsv_ptr", call "shl" [lit 224, lit verifySelector]],
      stmt "mstore" [call "add" [id "__lsv_ptr", lit 4], pk],
      stmt "mstore" [call "add" [id "__lsv_ptr", lit 36], digest],
      stmt "mstore" [call "add" [id "__lsv_ptr", lit 68], lit 96],
      stmt "mstore" [call "add" [id "__lsv_ptr", lit 100], id "__lsv_len"],
      YulStmt.let_ "__lsv_ok" (call "staticcall" [
        call "gas" [], target, id "__lsv_ptr",
        call "add" [lit 132, call "and" [call "add" [id "__lsv_len", lit 31], call "not" [lit 31]]],
        lit 0, lit 32]),
      YulStmt.if_ (call "iszero" [id "__lsv_ok"]) [
        stmt "returndatacopy" [lit 0, lit 0, call "returndatasize" []],
        stmt "revert" [lit 0, call "returndatasize" []]],
      YulStmt.if_ (call "lt" [call "returndatasize" [], lit 32]) [stmt "revert" [lit 0, lit 0]],
      YulStmt.assign resultVar (call "mload" [lit 0]),
      YulStmt.if_ (call "gt" [id resultVar, lit 1]) [stmt "revert" [lit 0, lit 0]]]]

end LeanSphincs
