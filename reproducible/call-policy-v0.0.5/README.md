# CallPolicy v0.0.5 — reproducible build

Deployed at `0x85770b902D1e503D5f5141d9eaC16d0d08eEaDd2` (CREATE2 via `0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt 0).

The original source was never committed. `src/CallPolicy.sol` was reconstructed from the deployed bytecode
and compiles byte-for-byte to it: runtime SHA-256 `4002722d8397959ea2c98034e38e85d0caf74d7e3579e99219d3dbe7af443802`
(11,455 bytes), and salt 0 + creation code equals the input of the Ethereum mainnet deploy tx.
Identifiers, comments and formatting are not recoverable from bytecode, so this may differ cosmetically from the original.

## Settings
solc 0.8.26–0.8.31 (identical output), `viaIR: true`, optimizer **off**, `evmVersion: cancun`,
`bytecodeHash: none`, `appendCBOR: false`. Deps: `zerodevapp/kernel` @ `379417c7`, `forge-std` @ `e4aef94c`.

## Reproduce
`standard-json-input.json` is self-contained (all 9 sources inlined):

    solc-0.8.30 --standard-json < standard-json-input.json \
      | jq -r '.contracts["src/CallPolicy.sol"].CallPolicy.evm.deployedBytecode.object' \
      | xxd -r -p | shasum -a 256

## Changes vs v0.0.3 (`8e1d4f6`) — see `v0.0.3-to-v0.0.5.diff`
- `ParamCondition.SUBSTR_EQUAL` (=7; SDK `SLICE_EQUAL`), params `[start, length, keccak(slice)]`
- errors `ParamTooShort()`, `CallViolatesTargetRule()` (replaces `InvalidCallData()` when no permission matches)
- storage is the plain `encodedPermissions` mapping again — v0.0.4's custom storage slot was **not** carried over
