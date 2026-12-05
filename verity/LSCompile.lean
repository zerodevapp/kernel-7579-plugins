import Compiler.CompileDriver
import LeanSphincs.Validator
import LeanSphincs.Signer
import LeanSphincs.Verifier

def main (args : List String) : IO UInt32 := do
  let out := args.headD "artifacts"
  IO.FS.createDirAll out
  Compiler.compileSpecsWithOptions
    [LeanSphincsValidator.spec, LeanSphincsSigner.spec, LeanSphincsVerifier.spec]
    out false [] {} none (some s!"{out}/trust-report.json") none (some out)
  pure 0
