import Lake
open Lake DSL

package «lean-sphincs» where
  version := v!"0.1.0"

-- Verity: upstream lfglabs-dev/verity main at 1b6b768 (2026-12-05).
require verity from git
  "https://github.com/lfglabs-dev/verity.git"@"1b6b768daa5868e3dc90bd96774fe242faec838e"

@[default_target]
lean_lib «LeanSphincs» where
  globs := #[.andSubmodules `LeanSphincs]

/-- Emits Yul + ABI: `lake exe ls-compile OUT_DIR`. -/
lean_exe «ls-compile» where
  root := `LSCompile
  supportInterpreter := true
