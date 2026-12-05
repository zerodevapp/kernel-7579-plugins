import LeanSphincs.VerifierSpec

/-!
Runs `LeanSphincs.VerifierSpec.verify`, and the contract's executable model, on the cases the
native Rust `lean_sphincs` judged: `lake exe verifier-spec-check ../test/fixtures`.

`lean_sphincs_reference_cases.bin` repeats `pk(32) ‖ digest(32) ‖ valid(1) ‖ length(2) ‖ sig`.
`lean_sphincs_known_answer.hex` and `lean_sphincs_end_to_end.hex` hold a key then signatures.
-/

open Verity

def wordAt (data : ByteArray) (at_ : Nat) : Uint256 :=
  Verity.Core.Uint256.ofNat ((List.range 32).foldl (fun acc j => acc * 256 + (data.get! (at_ + j)).toNat) 0)

def unhex (text : String) : ByteArray :=
  let digit (c : Char) : Nat :=
    if c.isDigit then c.toNat - '0'.toNat else c.toLower.toNat - 'a'.toNat + 10
  let rec go (cs : List Char) (acc : ByteArray) : ByteArray :=
    match cs with
    | a :: b :: rest => go rest (acc.push (UInt8.ofNat (digit a * 16 + digit b)))
    | _ => acc
  go text.trim.toList ByteArray.empty

/-- The contract's executable model, run from the default state. -/
def model (pk digest : Uint256) (sig : ByteArray) : Option Bool :=
  match LeanSphincsVerifier.verify pk digest sig Verity.defaultState with
  | .success valid _ => some valid
  | .revert _ _ => none

def check (label : String) (pk digest : Uint256) (sig : ByteArray) (expected : Bool) :
    IO Bool := do
  let spec := LeanSphincs.VerifierSpec.verify pk digest sig
  let run := model pk digest sig
  if spec == expected && run == some expected then pure true
  else do
    IO.eprintln s!"{label}: expected {expected}, specification {spec}, model {run}"
    pure false

def main (args : List String) : IO UInt32 := do
  let dir := args.headD "../test/fixtures"
  let mut ok := true
  let mut count := 0
  -- the reference cases
  let cases ← IO.FS.readBinFile s!"{dir}/lean_sphincs_reference_cases.bin"
  let mut cursor := 0
  while cursor < cases.size do
    let length := (cases.get! (cursor + 65)).toNat * 256 + (cases.get! (cursor + 66)).toNat
    let sig := cases.extract (cursor + 67) (cursor + 67 + length)
    ok := (← check s!"reference case {count}" (wordAt cases cursor) (wordAt cases (cursor + 32)) sig
      (cases.get! (cursor + 64) == 1)) && ok
    cursor := cursor + 67 + length
    count := count + 1
  -- the known answer
  let kat := (← IO.FS.readFile s!"{dir}/lean_sphincs_known_answer.hex").splitOn "\n"
  let katKey := wordAt (unhex kat[0]!) 0
  let katMessage : Uint256 := 0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc
  ok := (← check "known answer" katKey katMessage (unhex kat[1]!) true) && ok
  ok := (← check "known answer, other message" katKey (katMessage + 1) (unhex kat[1]!) false) && ok
  -- two more signatures under another key
  let e2e := (← IO.FS.readFile s!"{dir}/lean_sphincs_end_to_end.hex").splitOn "\n"
  let key := wordAt (unhex e2e[0]!) 0
  let d1 : Uint256 := 0xb3bcea8a353c5c315afc44c79de9082a23f7064c529a28dd8ce79d25d98e7b4b
  let d2 : Uint256 := 0x80168bcaf135e7bc5598f3155c7f462d631237f6db08cbdcd3ad0f7d8afe0d05
  ok := (← check "end to end 1" key d1 (unhex e2e[1]!) true) && ok
  ok := (← check "end to end 2" key d2 (unhex e2e[2]!) true) && ok
  ok := (← check "end to end, swapped" key d2 (unhex e2e[1]!) false) && ok
  if count != 36 then
    IO.eprintln s!"expected 36 reference cases, found {count}"
    return 1
  if ok then
    IO.println s!"{count + 5} cases: the specification and the model agree with the native verdicts"
    return 0
  return 1
