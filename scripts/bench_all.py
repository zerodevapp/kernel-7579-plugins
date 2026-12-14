#!/usr/bin/env python3
"""End-to-end real-chain benchmark suite for finalized Ethereum leanSPHINCS (`164608f`).

Runs against:
  1. Anvil 1.9.0 `--hardfork osaka`     (EIP-7623 calldata floor: 21k + 10*z + 40*nz)
  2. Anvil 1.9.0 `--hardfork amsterdam` (EIP-7976 floor: 21k + 15*z + 60*nz + EIP-8037 state gas)
  3. Arbitrum Nitro `v3.12.2`           (L2 execution gas = gasUsed - gasUsedForL1, + Stylus WASM)

Measures:
  - Bare warm `verify()` gas across Upstream LeanSphincs.sol, ERC7913LeanSphincsVerifier,
    LeanSphincsVerifierHandrolled (ILeanSphincs + native ERC-7913), and Stylus WASM
    (default `native_keccak256` hostio + `--features wasm-keccak`).
  - Real EntryPoint v0.9 `handleOps` direct verification (N = 1 fresh, 1 warm, 8, 16, 32, 64)
    using genuine cryptographically valid finalized leanSPHINCS signatures over real userOpHashes.
  - Real EntryPoint v0.9 `handleAggregatedOps` via `LeanSphincsAggregator` (N = 1, 8, 16, 32, 64)
    with both 0-gas mock verifier and real BN254 Groth16-cost (`ecMul` + 4-pair `ecPairing`, 256B proof).
"""

import json
import os
import subprocess
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SIGNER_BIN = "/tmp/lean_sphincs_signer"
KEY_CACHE = "/tmp/lean_sphincs_bench_key.bin"

ANVIL_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
NITRO_PK = "0x0000000000000000000000000000000000000000000000000000000000000003"
NITRO_ADDR = "0x6813Eb9362372EEF6200f3b1dbC3f819671cBA69"

PROFILE_HEX = "4c0201"
MODE_DIRECT = "00"
MODE_COMPACT = "02"
USER_OP_TYPEHASH = None
RECIPIENT = "0x000000000000000000000000000000000000dEaD"
BATCH_SIZES = [1, 8, 16, 32, 64]


def rpc(url: str, method: str, params: list):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        res = json.loads(resp.read())
    if "error" in res:
        raise RuntimeError(f"RPC {method} error: {res['error']}")
    return res["result"]


def cast_out(args: list[str]) -> str:
    return subprocess.check_output(["cast", *args], text=True).strip()


def load_bytecode(artifact_rel: str) -> str:
    with open(os.path.join(ROOT, "out", artifact_rel)) as f:
        data = json.load(f)
    bc = data["bytecode"]["object"]
    return bc if bc.startswith("0x") else "0x" + bc


def deploy_contract(rpc_url: str, pk: str, artifact_rel: str, ctor_sig: str = None, ctor_args: list[str] = None, gas_limit: int = None) -> str:
    initcode = load_bytecode(artifact_rel)
    if ctor_sig and ctor_args:
        enc = cast_out(["abi-encode", ctor_sig, *ctor_args])
        initcode = initcode + enc[2:]
    cmd = ["cast", "send", "--rpc-url", rpc_url, "--private-key", pk, "--json"]
    if gas_limit is not None:
        cmd.extend(["--gas-limit", str(gas_limit)])
    cmd.extend(["--create", initcode])
    out = subprocess.check_output(cmd, text=True)
    rc = json.loads(out)
    assert int(rc["status"], 16) == 1, f"deploy failed for {artifact_rel}"
    return rc["contractAddress"]


def send_tx_raw(rpc_url: str, pk: str, to: str, data_hex: str, value: str = None, gas_limit: int = None):
    cmd = ["cast", "send", "--rpc-url", rpc_url, "--private-key", pk, "--json"]
    if value is not None:
        cmd.extend(["--value", value])
    if gas_limit is not None:
        cmd.extend(["--gas-limit", str(gas_limit)])
    cmd.extend([to, data_hex])
    out = subprocess.check_output(cmd, text=True)
    rc = json.loads(out)
    txh = rc["transactionHash"]
    raw = rpc(rpc_url, "eth_getTransactionReceipt", [txh])
    assert int(raw["status"], 16) == 1, f"tx reverted: {txh}"
    gu = int(raw["gasUsed"], 16)
    l1 = int(raw.get("gasUsedForL1", "0x0"), 16)
    raw_bytes = bytes.fromhex(data_hex[2:])
    z = raw_bytes.count(0)
    nz = len(raw_bytes) - z
    return {
        "txHash": txh,
        "gasUsed": gu,
        "gasUsedForL1": l1,
        "l2Gas": gu - l1,
        "calldataBytes": len(raw_bytes),
        "zeroBytes": z,
        "nonzeroBytes": nz,
        "floor7623": 21000 + 10 * z + 40 * nz,
        "floor7976": 21000 + 15 * z + 60 * nz,
    }


def ensure_signer() -> str:
    if not os.path.exists(SIGNER_BIN):
        subprocess.check_call(
            ["rustc", "--edition", "2024", "-O", os.path.join(ROOT, "scripts", "lean_sphincs_signer.rs"), "-o", SIGNER_BIN]
        )
    if not os.path.exists(KEY_CACHE):
        pk_hex = subprocess.check_output([SIGNER_BIN, "keygen", "42", KEY_CACHE], text=True).strip()
        return pk_hex
    with open(KEY_CACHE, "rb") as f:
        blob = f.read(18 * 4)
    p_seed = blob[18:36]
    root = blob[36 + 18 : 36 + 36]
    return (p_seed + root).hex()


def sign_digests(digests_hex: list[str]) -> list[str]:
    out = subprocess.check_output([SIGNER_BIN, "sign", KEY_CACHE, *digests_hex], text=True).strip()
    return [line.strip() for line in out.splitlines() if line.strip()]


def pack_u128_pair(hi: int, lo: int) -> str:
    return "0x" + ((hi << 128) | lo).to_bytes(32, "big").hex()


def encode_userop_tuple(op: dict) -> str:
    return (
        f"({op['sender']},{op['nonce']},{op['initCode']},{op['callData']},"
        f"{op['accountGasLimits']},{op['preVerificationGas']},{op['gasFees']},"
        f"{op['paymasterAndData']},{op['signature']})"
    )


def build_exec_calldata() -> str:
    return cast_out(["calldata", "execute(address,uint256)", RECIPIENT, "1"])


def get_userop_hash(rpc_url: str, ep: str, op: dict) -> str:
    tup = encode_userop_tuple(op)
    sig = "getUserOpHash((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))(bytes32)"
    return cast_out(["call", "--rpc-url", rpc_url, ep, sig, tup])


def userop_digest(user_op_hash: str) -> str:
    global USER_OP_TYPEHASH
    if USER_OP_TYPEHASH is None:
        USER_OP_TYPEHASH = cast_out(["keccak", "LeanSphincsUserOperationV2(bytes32 userOpHash)"])
    enc = cast_out(["abi-encode", "f(bytes32,bytes32)", USER_OP_TYPEHASH, user_op_hash])
    return cast_out(["keccak", enc])


def encode_handle_ops(ops: list[dict], beneficiary: str) -> str:
    arr = "[" + ",".join(encode_userop_tuple(o) for o in ops) + "]"
    sig = "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"
    return cast_out(["calldata", sig, arr, beneficiary])


def encode_handle_agg_ops(ops: list[dict], aggregator: str, proof_hex: str, beneficiary: str) -> str:
    arr = "[" + ",".join(encode_userop_tuple(o) for o in ops) + "]"
    grp = f"[({arr},{aggregator},{proof_hex})]"
    sig = "handleAggregatedOps(((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address,bytes)[],address)"
    return cast_out(["calldata", sig, grp, beneficiary])


def measure_bare_verifiers(rpc_url: str, gas_meter: str, verifiers: list[tuple[str, str, str]]):
    """verifiers: list of (label, address, mode 'lean'|'erc7913')"""
    with open(os.path.join(ROOT, "test/fixtures/lean_sphincs_upstream_key0_0.hex")) as f:
        P, root, m0, m1, sig = [l.strip() for l in f]
    cd_lean = cast_out(["calldata", "verify(bytes32,bytes32,bytes32,bytes32,bytes)", "0x" + P, "0x" + root, "0x" + m0, "0x" + m1, "0x" + sig])

    with open(os.path.join(ROOT, "test/fixtures/lean_sphincs_known_answer.hex")) as f:
        pk_kat, sig_kat = [l.strip() for l in f]
    kat_msg = "0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc"
    cd_7913 = cast_out(["calldata", "verify(bytes,bytes32,bytes)", "0x" + pk_kat, kat_msg, "0x" + sig_kat])

    results = {}
    for label, addr, mode in verifiers:
        cd = cd_lean if mode == "lean" else cd_7913
        out = cast_out(["call", "--rpc-url", rpc_url, gas_meter, "measureWarm(address,bytes)(bool,bytes32,uint256)", addr, cd])
        lines = [l.strip() for l in out.splitlines()]
        ok = lines[0] == "true"
        word = lines[1]
        warm_gas = int(lines[2].split()[0])
        if mode == "lean":
            assert ok and word.endswith("1"), f"{label} verify failed: {lines}"
        else:
            assert ok and word.startswith("0x024ad318"), f"{label} 7913 verify failed: {lines}"
        code_hex = rpc(rpc_url, "eth_getCode", [addr, "latest"])
        code_bytes = (len(code_hex) - 2) // 2
        results[label] = {"warmGas": warm_gas, "runtimeBytes": code_bytes}
    return results


def bench_chain(name: str, rpc_url: str, pk: str, sender_addr: str, is_nitro: bool, stylus_addrs: dict = None, is_amsterdam: bool = False):
    print(f"\n=== Benchmarking {name} ({rpc_url}) ===", flush=True)
    pk_hex = ensure_signer()
    pk_0x = "0x" + pk_hex
    deploy_gl = 50_000_000 if is_amsterdam else None

    # Deploy core contracts
    gas_meter = deploy_contract(rpc_url, pk, "LeanSphincsBenchHarness.sol/BenchGasMeter.json", gas_limit=deploy_gl)
    ep = deploy_contract(rpc_url, pk, "EntryPoint.sol/EntryPoint.json", gas_limit=deploy_gl)
    upstream = deploy_contract(rpc_url, pk, "LeanSphincs.sol/LeanSphincs.json", gas_limit=deploy_gl)
    adapter = deploy_contract(rpc_url, pk, "ERC7913LeanSphincsVerifier.sol/ERC7913LeanSphincsVerifier.json", "f(address)", [upstream], gas_limit=deploy_gl)
    handrolled = deploy_contract(rpc_url, pk, "LeanSphincsVerifierHandrolled.sol/LeanSphincsVerifierHandrolled.json", gas_limit=deploy_gl)
    factory = deploy_contract(rpc_url, pk, "LeanSphincsBenchHarness.sol/BenchAccountFactory.json", gas_limit=deploy_gl)
    zero_agg_v = deploy_contract(rpc_url, pk, "LeanSphincsBenchHarness.sol/BenchZeroCostAggregateVerifier.json", gas_limit=deploy_gl)
    groth_agg_v = deploy_contract(rpc_url, pk, "LeanSphincsBenchHarness.sol/BenchGroth16CostAggregateVerifier.json", gas_limit=deploy_gl)

    bare_targets = [
        ("Upstream LeanSphincs.sol (ILeanSphincs)", upstream, "lean"),
        ("ERC7913LeanSphincsVerifier adapter", adapter, "erc7913"),
        ("LeanSphincsVerifierHandrolled (ILeanSphincs)", handrolled, "lean"),
        ("LeanSphincsVerifierHandrolled (native ERC-7913)", handrolled, "erc7913"),
    ]
    if stylus_addrs:
        bare_targets.append(("Stylus WASM native_keccak256 (ILeanSphincs)", stylus_addrs["native"], "lean"))
        bare_targets.append(("Stylus WASM native_keccak256 (native ERC-7913)", stylus_addrs["native"], "erc7913"))
        bare_targets.append(("Stylus WASM wasm-keccak (ILeanSphincs)", stylus_addrs["wasm"], "lean"))
        bare_targets.append(("Stylus WASM wasm-keccak (native ERC-7913)", stylus_addrs["wasm"], "erc7913"))

    bare = measure_bare_verifiers(rpc_url, gas_meter, bare_targets)
    for k, v in bare.items():
        print(f"  [bare] {k:48s}: {v['warmGas']:>7,} warm gas ({v['runtimeBytes']:,} B)", flush=True)

    # Fund recipient with 1 wei so ETH transfer to RECIPIENT is always warm/existing account
    send_tx_raw(rpc_url, pk, RECIPIENT, "0x", value="1wei")

    # Setup direct validators & accounts for each direct verifier backend
    direct_backends = [
        ("upstream", upstream),
        ("handrolled", handrolled),
    ]
    if stylus_addrs:
        direct_backends.append(("stylus_native", stylus_addrs["native"]))

    exec_cd = build_exec_calldata()
    # Gas limits in PackedUserOperation: verificationGasLimit=450k, callGasLimit=60k
    acc_gas_limits = pack_u128_pair(450_000, 60_000)
    gas_fees = pack_u128_pair(1_000_000_000, 1_000_000_000) if not is_nitro else pack_u128_pair(100_000_000, 100_000_000)

    def create_accounts(validator_addr: str, count: int) -> list[str]:
        accounts = []
        # Create in chunks (smaller chunks on Amsterdam due to EIP-8037 state gas for CREATE)
        chunk_max = 4 if is_amsterdam else 16
        rem = count
        while rem > 0:
            step = min(rem, chunk_max)
            total_val = str(step * 2) + "ether"
            cd = cast_out(["calldata", "createMany(address,address,bytes,uint256,uint256)", ep, validator_addr, pk_0x, str(step), "1000000000000000000"])
            nonce_before = int(rpc(rpc_url, "eth_getTransactionCount", [factory, "latest"]), 16)
            send_tx_raw(rpc_url, pk, factory, cd, value=total_val, gas_limit=deploy_gl)
            for idx in range(step):
                acc_addr = cast_out(["compute-address", factory, "--nonce", str(nonce_before + idx)]).split()[-1]
                accounts.append(acc_addr)
            rem -= step
        return accounts

    direct_results = {}
    for bname, vaddr in direct_backends:
        validator = deploy_contract(rpc_url, pk, "LeanSphincsValidator.sol/LeanSphincsValidator.json", "f(address,address)", [vaddr, "0x0000000000000000000000000000000000000000"], gas_limit=deploy_gl)
        accounts = create_accounts(validator, 64)
        nonces = [0] * 64

        def run_direct_batch(n: int, tag: str):
            ops = []
            hashes = []
            for i in range(n):
                op = {
                    "sender": accounts[i],
                    "nonce": nonces[i],
                    "initCode": "0x",
                    "callData": exec_cd,
                    "accountGasLimits": acc_gas_limits,
                    "preVerificationGas": 60_000,
                    "gasFees": gas_fees,
                    "paymasterAndData": "0x",
                    "signature": "0x",
                }
                h = get_userop_hash(rpc_url, ep, op)
                ops.append(op)
                hashes.append(userop_digest(h))
            sigs = sign_digests(hashes)
            for i in range(n):
                ops[i]["signature"] = "0x" + PROFILE_HEX + MODE_DIRECT + pk_hex + sigs[i]
                nonces[i] += 1
            cd = encode_handle_ops(ops, sender_addr)
            # Respect EIP-7825 16,777,216 tx gas cap on Osaka/Amsterdam; record if a batch exceeds it.
            try:
                rc = send_tx_raw(rpc_url, pk, ep, cd)
                rc["perOpL2Gas"] = rc["l2Gas"] / n
                rc["perOpTotalGas"] = rc["gasUsed"] / n
                print(f"  [direct:{bname:13s}] {tag:8s} N={n:2d} | L2={rc['l2Gas']:>10,} ({rc['perOpL2Gas']:>9,.1f}/op) | cd={rc['calldataBytes']:>7,}B | fl7623={rc['floor7623']:>10,} | fl7976={rc['floor7976']:>10,}", flush=True)
                return rc
            except Exception as exc:
                raw_bytes = bytes.fromhex(cd[2:])
                z = raw_bytes.count(0)
                nz = len(raw_bytes) - z
                fl7623 = 21000 + 10 * z + 40 * nz
                fl7976 = 21000 + 15 * z + 60 * nz
                print(f"  [direct:{bname:13s}] {tag:8s} N={n:2d} | EXCEEDED TX LIMIT ({str(exc)[:80]}) | cd={len(raw_bytes):,}B | fl7623={fl7623:,} | fl7976={fl7976:,}", flush=True)
                return {"exceededTxCap": True, "error": str(exc), "calldataBytes": len(raw_bytes), "zeroBytes": z, "nonzeroBytes": nz, "floor7623": fl7623, "floor7976": fl7976}

        res_b = {}
        # 1st op on account 0 is cold/first-use (allocates EntryPoint nonce slot 0 -> 1!)
        res_b["N1_cold"] = run_direct_batch(1, "cold")
        # Warm up accounts 1..63 by running a 64-op batch (or run warm N=1 first on account 0!)
        res_b["N1_warm"] = run_direct_batch(1, "warm")
        # Warm up all 64 accounts' nonce slots (0 -> 1) so N=8,16,32,64 measure pure steady-state warm!
        # Keep warmup batches <= 8 ops on Nitro (95 KB max tx size) and <= 16 on Amsterdam (EIP-8037).
        warm_step = 8 if is_nitro else (16 if is_amsterdam else 32)
        for chunk_start in range(1, 64, warm_step):
            chunk_ops = []
            chunk_hashes = []
            for i in range(chunk_start, min(chunk_start + warm_step, 64)):
                op = {
                    "sender": accounts[i],
                    "nonce": nonces[i],
                    "initCode": "0x",
                    "callData": exec_cd,
                    "accountGasLimits": acc_gas_limits,
                    "preVerificationGas": 60_000,
                    "gasFees": gas_fees,
                    "paymasterAndData": "0x",
                    "signature": "0x",
                }
                chunk_ops.append(op)
                chunk_hashes.append(userop_digest(get_userop_hash(rpc_url, ep, op)))
            chunk_sigs = sign_digests(chunk_hashes)
            for idx, i in enumerate(range(chunk_start, min(chunk_start + warm_step, 64))):
                chunk_ops[idx]["signature"] = "0x" + PROFILE_HEX + MODE_DIRECT + pk_hex + chunk_sigs[idx]
                nonces[i] += 1
            cd = encode_handle_ops(chunk_ops, sender_addr)
            send_tx_raw(rpc_url, pk, ep, cd, gas_limit=deploy_gl)

        for n in [8, 16, 32, 64]:
            res_b[f"N{n}_warm"] = run_direct_batch(n, "warm")
        direct_results[bname] = res_b

    # Part 3: Aggregated `handleAggregatedOps` via `LeanSphincsAggregator`!
    agg_results = {}
    for agg_name, agg_v_addr, proof_bytes in [
        ("agg_zero_mock", zero_agg_v, 32),
        ("agg_groth16_bn254", groth_agg_v, 256),
    ]:
        agg = deploy_contract(rpc_url, pk, "LeanSphincsAggregator.sol/LeanSphincsAggregator.json", "f(address,address,address)", [ep, handrolled, agg_v_addr], gas_limit=deploy_gl)
        validator = deploy_contract(rpc_url, pk, "LeanSphincsValidator.sol/LeanSphincsValidator.json", "f(address,address)", [handrolled, agg], gas_limit=deploy_gl)
        accounts = create_accounts(validator, 64)
        nonces = [0] * 64
        compact_sig = "0x" + PROFILE_HEX + MODE_COMPACT + pk_hex
        proof_hex = "0x" + ("ab" * proof_bytes)

        def run_agg_batch(n: int, tag: str):
            ops = []
            for i in range(n):
                ops.append({
                    "sender": accounts[i],
                    "nonce": nonces[i],
                    "initCode": "0x",
                    "callData": exec_cd,
                    "accountGasLimits": acc_gas_limits,
                    "preVerificationGas": 60_000,
                    "gasFees": gas_fees,
                    "paymasterAndData": "0x",
                    "signature": compact_sig,
                })
                nonces[i] += 1
            cd = encode_handle_agg_ops(ops, agg, proof_hex, sender_addr)
            rc = send_tx_raw(rpc_url, pk, ep, cd)
            rc["perOpL2Gas"] = rc["l2Gas"] / n
            rc["perOpTotalGas"] = rc["gasUsed"] / n
            print(f"  [agg:{agg_name:17s}] {tag:4s} N={n:2d} | L2={rc['l2Gas']:>10,} ({rc['perOpL2Gas']:>9,.1f}/op) | cd={rc['calldataBytes']:>7,}B | fl7623={rc['floor7623']:>10,} | fl7976={rc['floor7976']:>10,}", flush=True)
            return rc

        res_a = {}
        res_a["N1_cold"] = run_agg_batch(1, "cold")
        res_a["N1_warm"] = run_agg_batch(1, "warm")
        # Warm up accounts 1..63 in one single 63-op aggregated tx (super fast!)
        warm_ops = []
        for i in range(1, 64):
            warm_ops.append({
                "sender": accounts[i],
                "nonce": nonces[i],
                "initCode": "0x",
                "callData": exec_cd,
                "accountGasLimits": acc_gas_limits,
                "preVerificationGas": 60_000,
                "gasFees": gas_fees,
                "paymasterAndData": "0x",
                "signature": compact_sig,
            })
            nonces[i] += 1
        send_tx_raw(rpc_url, pk, ep, encode_handle_agg_ops(warm_ops, agg, proof_hex, sender_addr), gas_limit=deploy_gl)

        for n in [8, 16, 32, 64]:
            res_a[f"N{n}_warm"] = run_agg_batch(n, "warm")
        agg_results[agg_name] = res_a

    return {"bare": bare, "direct": direct_results, "aggregated": agg_results}


def start_anvil(port: int, hardfork: str):
    gl = "100000000" if hardfork == "amsterdam" else "30000000"
    proc = subprocess.Popen(
        ["anvil", "--port", str(port), "--hardfork", hardfork, "--gas-limit", gl, "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            rpc(url, "eth_chainId", [])
            return proc, url
        except Exception:
            time.sleep(0.2)
    proc.kill()
    raise RuntimeError(f"anvil {hardfork} failed to start")


def main():
    all_results = {"meta": {"spec": "ethereum/lean-sphincs@164608f", "profile": "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340", "sigBytes": 5646, "pkBytes": 36}}

    # 1. Anvil Osaka (EIP-7623)
    p_osaka, url_osaka = start_anvil(18545, "osaka")
    try:
        all_results["osaka"] = bench_chain("Anvil 1.9.0 Osaka (EIP-7623)", url_osaka, ANVIL_PK, ANVIL_ADDR, is_nitro=False)
    finally:
        p_osaka.terminate()
        p_osaka.wait()

    # 2. Anvil Amsterdam (EIP-7976 + EIP-8037)
    p_amst, url_amst = start_anvil(18546, "amsterdam")
    try:
        all_results["amsterdam"] = bench_chain("Anvil 1.9.0 Amsterdam (EIP-7976 + EIP-8037)", url_amst, ANVIL_PK, ANVIL_ADDR, is_nitro=False, is_amsterdam=True)
    finally:
        p_amst.terminate()
        p_amst.wait()

    # 3. Arbitrum Nitro v3.12.2 (fresh devnode with deployed Stylus verifiers)
    subprocess.run(["docker", "rm", "-f", "sphincs-nitro"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    nitro_url = subprocess.check_output([os.path.join(ROOT, "stylus/scripts/nitro-local.sh")], text=True).strip()
    stylus_native = subprocess.check_output([os.path.join(ROOT, "stylus/scripts/deploy.sh"), "direct-verifier"], text=True).strip().splitlines()[-1]
    stylus_wasm = subprocess.check_output([os.path.join(ROOT, "stylus/scripts/deploy.sh"), "direct-verifier-wasm-keccak"], text=True).strip().splitlines()[-1]
    all_results["nitro"] = bench_chain(
        "Arbitrum Nitro v3.12.2",
        nitro_url,
        NITRO_PK,
        NITRO_ADDR,
        is_nitro=True,
        stylus_addrs={"native": stylus_native, "wasm": stylus_wasm},
    )

    out_dir = os.path.join(ROOT, "bench")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "results.json")
    with open(out_path, "w") as f:
        json.dump(all_results, f, indent=2)
    print(f"\nSaved full raw benchmark results to {out_path}")


if __name__ == "__main__":
    main()
