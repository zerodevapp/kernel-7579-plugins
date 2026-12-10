// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency, zero-allocation `no_std` Arbitrum Stylus (WASM) verifier for Ethereum's
//! finalized leanSPHINCS specification (`ethereum/lean-sphincs@164608f`:
//! `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`, 36-byte public key, 5,646-byte signature).
//!
//! Natively implements BOTH selectors with zero ABI framework overhead:
//!   - `ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) -> bool` (`0xf2fd7e98`)
//!   - `IERC7913SignatureVerifier.verify(bytes calldata key, bytes32 hash, bytes calldata sig) -> bytes4` (`0x024ad318`)
//!
//! Build variants:
//!   - Default: delegates Keccak-256 to Nitro's `vm_hooks::native_keccak256` hostio (~39.7k exec gas,
//!     only ~4.1k above the 35,664 gas Keccak floor, 3.9 KB compressed WASM).
//!   - `--features wasm-keccak`: pure in-WASM unrolled Keccak-f[1600] (~105.0k exec gas) for comparison.
#![cfg_attr(target_arch = "wasm32", no_std, no_main)]

const N: usize = 18;
const PK_SIZE: usize = 36;
const SIG_SIZE: usize = 5646;
#[cfg(target_arch = "wasm32")]
const MAX_CALLDATA: usize = 6144;

const SEL_LEAN_SPHINCS: [u8; 4] = [0xf2, 0xfd, 0x7e, 0x98];
const SEL_ERC7913: [u8; 4] = [0x02, 0x4a, 0xd3, 0x18];
const ERC7913_FAIL: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

const CONTEXT_PREFIX: &[u8; 42] = b"\x00\x28leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "vm_hooks")]
unsafe extern "C" {
    fn read_args(dest: *mut u8);
    fn write_result(data: *const u8, len: usize);
    #[cfg(not(feature = "wasm-keccak"))]
    fn native_keccak256(bytes: *const u8, len: usize, output: *mut u8);
    fn pay_for_memory_grow(pages: u16);
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic_handler(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Static calldata buffer (6 KB, well inside a single 64 KB WASM page -> zero memory growth).
#[cfg(target_arch = "wasm32")]
static mut CALLDATA_BUF: [u8; MAX_CALLDATA] = [0u8; MAX_CALLDATA];

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn mark_used() {
    unsafe {
        pay_for_memory_grow(0);
    }
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn user_entrypoint(len: usize) -> usize {
    if len < 4 || len > MAX_CALLDATA {
        return 1;
    }
    let cd = unsafe {
        let ptr = core::ptr::addr_of_mut!(CALLDATA_BUF) as *mut u8;
        read_args(ptr);
        core::slice::from_raw_parts(ptr, len)
    };
    let mut out = [0u8; 32];
    if dispatch_calldata(cd, &mut out) {
        unsafe {
            write_result(out.as_ptr(), 32);
        }
        0
    } else {
        1
    }
}

// =============================================================================
// Keccak-256 (either Nitro `native_keccak256` hostio or fast in-WASM `keccak_f1600`)
// =============================================================================

#[cfg(all(target_arch = "wasm32", not(feature = "wasm-keccak")))]
#[inline(always)]
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe {
        native_keccak256(data.as_ptr(), data.len(), out.as_mut_ptr());
    }
    out
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-keccak"))]
const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-keccak"))]
#[inline(always)]
fn keccak_f1600(s: &mut [u64; 25]) {
    let mut a0 = s[0];
    let mut a1 = s[1];
    let mut a2 = s[2];
    let mut a3 = s[3];
    let mut a4 = s[4];
    let mut a5 = s[5];
    let mut a6 = s[6];
    let mut a7 = s[7];
    let mut a8 = s[8];
    let mut a9 = s[9];
    let mut a10 = s[10];
    let mut a11 = s[11];
    let mut a12 = s[12];
    let mut a13 = s[13];
    let mut a14 = s[14];
    let mut a15 = s[15];
    let mut a16 = s[16];
    let mut a17 = s[17];
    let mut a18 = s[18];
    let mut a19 = s[19];
    let mut a20 = s[20];
    let mut a21 = s[21];
    let mut a22 = s[22];
    let mut a23 = s[23];
    let mut a24 = s[24];

    for &rc in &RC {
        // Theta
        let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        // Rho + Pi (fused directly into registers!)
        let b0 = a0 ^ d0;
        let b10 = (a1 ^ d1).rotate_left(1);
        let b20 = (a2 ^ d2).rotate_left(62);
        let b5 = (a3 ^ d3).rotate_left(28);
        let b15 = (a4 ^ d4).rotate_left(27);

        let b16 = (a5 ^ d0).rotate_left(36);
        let b1 = (a6 ^ d1).rotate_left(44);
        let b11 = (a7 ^ d2).rotate_left(6);
        let b21 = (a8 ^ d3).rotate_left(55);
        let b6 = (a9 ^ d4).rotate_left(20);

        let b7 = (a10 ^ d0).rotate_left(3);
        let b17 = (a11 ^ d1).rotate_left(10);
        let b2 = (a12 ^ d2).rotate_left(43);
        let b12 = (a13 ^ d3).rotate_left(25);
        let b22 = (a14 ^ d4).rotate_left(39);

        let b23 = (a15 ^ d0).rotate_left(41);
        let b8 = (a16 ^ d1).rotate_left(45);
        let b18 = (a17 ^ d2).rotate_left(15);
        let b3 = (a18 ^ d3).rotate_left(21);
        let b13 = (a19 ^ d4).rotate_left(8);

        let b14 = (a20 ^ d0).rotate_left(18);
        let b24 = (a21 ^ d1).rotate_left(2);
        let b9 = (a22 ^ d2).rotate_left(61);
        let b19 = (a23 ^ d3).rotate_left(56);
        let b4 = (a24 ^ d4).rotate_left(14);

        // Chi + Iota
        a0 = b0 ^ ((!b1) & b2) ^ rc;
        a1 = b1 ^ ((!b2) & b3);
        a2 = b2 ^ ((!b3) & b4);
        a3 = b3 ^ ((!b4) & b0);
        a4 = b4 ^ ((!b0) & b1);

        a5 = b5 ^ ((!b6) & b7);
        a6 = b6 ^ ((!b7) & b8);
        a7 = b7 ^ ((!b8) & b9);
        a8 = b8 ^ ((!b9) & b5);
        a9 = b9 ^ ((!b5) & b6);

        a10 = b10 ^ ((!b11) & b12);
        a11 = b11 ^ ((!b12) & b13);
        a12 = b12 ^ ((!b13) & b14);
        a13 = b13 ^ ((!b14) & b10);
        a14 = b14 ^ ((!b10) & b11);

        a15 = b15 ^ ((!b16) & b17);
        a16 = b16 ^ ((!b17) & b18);
        a17 = b17 ^ ((!b18) & b19);
        a18 = b18 ^ ((!b19) & b15);
        a19 = b19 ^ ((!b15) & b16);

        a20 = b20 ^ ((!b21) & b22);
        a21 = b21 ^ ((!b22) & b23);
        a22 = b22 ^ ((!b23) & b24);
        a23 = b23 ^ ((!b24) & b20);
        a24 = b24 ^ ((!b20) & b21);
    }

    s[0] = a0;
    s[1] = a1;
    s[2] = a2;
    s[3] = a3;
    s[4] = a4;
    s[5] = a5;
    s[6] = a6;
    s[7] = a7;
    s[8] = a8;
    s[9] = a9;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-keccak"))]
fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut off = 0usize;
    while off + RATE <= data.len() {
        for i in 0..17 {
            let chunk = &data[off + i * 8..off + i * 8 + 8];
            state[i] ^= u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
        }
        keccak_f1600(&mut state);
        off += RATE;
    }
    let rem = &data[off..];
    let mut last = [0u8; RATE];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] = 0x01;
    last[RATE - 1] |= 0x80;
    for i in 0..17 {
        state[i] ^= u64::from_le_bytes([
            last[i * 8],
            last[i * 8 + 1],
            last[i * 8 + 2],
            last[i * 8 + 3],
            last[i * 8 + 4],
            last[i * 8 + 5],
            last[i * 8 + 6],
            last[i * 8 + 7],
        ]);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&state[0].to_le_bytes());
    out[8..16].copy_from_slice(&state[1].to_le_bytes());
    out[16..24].copy_from_slice(&state[2].to_le_bytes());
    out[24..32].copy_from_slice(&state[3].to_le_bytes());
    out
}

/// Fast single-block Keccak-256 returning the first 18 bytes (`N = 18`), used for 808/812 calls
/// (`len <= 76 < 136` rate bytes).
#[inline(always)]
fn keccak18_short(data: &[u8]) -> [u8; N] {
    #[cfg(all(target_arch = "wasm32", not(feature = "wasm-keccak")))]
    {
        let h = keccak256(data);
        let mut out = [0u8; N];
        out.copy_from_slice(&h[..N]);
        out
    }
    #[cfg(any(not(target_arch = "wasm32"), feature = "wasm-keccak"))]
    {
        let mut state = [0u64; 25];
        let full_words = data.len() >> 3;
        for i in 0..full_words {
            let b = i * 8;
            state[i] ^= u64::from_le_bytes([
                data[b],
                data[b + 1],
                data[b + 2],
                data[b + 3],
                data[b + 4],
                data[b + 5],
                data[b + 6],
                data[b + 7],
            ]);
        }
        let rem_start = full_words * 8;
        let mut tail = 0u64;
        for j in 0..(data.len() - rem_start) {
            tail |= (data[rem_start + j] as u64) << (j * 8);
        }
        tail |= 0x01u64 << ((data.len() - rem_start) * 8);
        state[full_words] ^= tail;
        state[16] ^= 1u64 << 63;
        keccak_f1600(&mut state);
        let mut out = [0u8; N];
        out[0..8].copy_from_slice(&state[0].to_le_bytes());
        out[8..16].copy_from_slice(&state[1].to_le_bytes());
        let w2 = state[2].to_le_bytes();
        out[16] = w2[0];
        out[17] = w2[1];
        out
    }
}

// =============================================================================
// Finalized leanSPHINCS:n18:h5.5.18:k16a10w16v36T340 Verifier
// =============================================================================

#[inline(always)]
fn set_adrs_header(buf: &mut [u8], layer: u8, tree: u64, typ: u8, leaf: u32) {
    buf[18] = layer;
    buf[19..27].copy_from_slice(&tree.to_be_bytes());
    buf[27] = typ;
    buf[28..32].copy_from_slice(&leaf.to_be_bytes());
    buf[32..40].fill(0);
}

#[inline(always)]
fn set_adrs_tail(buf: &mut [u8], height_or_chain: u32, index_or_step: u32) {
    buf[32..36].copy_from_slice(&height_or_chain.to_be_bytes());
    buf[36..40].copy_from_slice(&index_or_step.to_be_bytes());
}

fn verify_fors_tree(buf: &mut [u8; 76], mut t: u32, slice: &[u8]) -> [u8; N] {
    set_adrs_tail(buf, 0, t);
    buf[40..58].copy_from_slice(&slice[0..18]);
    let mut h = keccak18_short(&buf[..58]);
    for lvl in 1u32..=10u32 {
        let sib = &slice[(lvl as usize) * 18..(lvl as usize + 1) * 18];
        if (t & 1) == 0 {
            buf[40..58].copy_from_slice(&h);
            buf[58..76].copy_from_slice(sib);
        } else {
            buf[40..58].copy_from_slice(sib);
            buf[58..76].copy_from_slice(&h);
        }
        t >>= 1;
        set_adrs_tail(buf, lvl, t);
        h = keccak18_short(&buf[..76]);
    }
    h
}

fn verify_wots(
    p_seed: &[u8; N],
    layer: u8,
    tree: u64,
    leaf: u32,
    msg: &[u8; N],
    wots_sig: &[u8],
) -> Option<[u8; N]> {
    let mut buf = [0u8; 62];
    buf[..N].copy_from_slice(p_seed);
    set_adrs_header(&mut buf, layer, tree, 7, leaf);
    buf[40..58].copy_from_slice(msg);
    buf[58..62].copy_from_slice(&wots_sig[0..4]);
    let digits = keccak256(&buf[..62]);

    // Check sum of 36 nibbles (18 bytes) == 340
    let mut sum = 0u32;
    for &b in &digits[..18] {
        sum += ((b >> 4) as u32) + ((b & 0x0f) as u32);
    }
    if sum != 340 {
        return None;
    }

    let mut pk_buf = [0u8; 40 + 36 * N];
    pk_buf[..N].copy_from_slice(p_seed);
    set_adrs_header(&mut pk_buf, layer, tree, 1, leaf);

    // Chain buffer reuses `buf[..58]` with type = 0
    buf[27] = 0;
    buf[32..40].fill(0);

    for i in 0..36usize {
        let byte = digits[i >> 1];
        let d = if (i & 1) == 0 { byte >> 4 } else { byte & 0x0f };
        let mut v = [0u8; N];
        let off = 4 + i * N;
        v.copy_from_slice(&wots_sig[off..off + N]);
        buf[35] = i as u8;
        for step in d..15 {
            buf[39] = step;
            buf[40..58].copy_from_slice(&v);
            v = keccak18_short(&buf[..58]);
        }
        pk_buf[40 + i * N..40 + (i + 1) * N].copy_from_slice(&v);
    }

    let h = keccak256(&pk_buf);
    let mut out = [0u8; N];
    out.copy_from_slice(&h[..N]);
    Some(out)
}

fn verify_merkle_path(
    buf: &mut [u8; 76],
    layer: u8,
    tree: u64,
    mut idx: u32,
    height: u32,
    mut h: [u8; N],
    path: &[u8],
) -> [u8; N] {
    set_adrs_header(buf, layer, tree, 2, 0);
    for lvl in 1..=height {
        let sib = &path[((lvl - 1) as usize) * N..(lvl as usize) * N];
        if (idx & 1) == 0 {
            buf[40..58].copy_from_slice(&h);
            buf[58..76].copy_from_slice(sib);
        } else {
            buf[40..58].copy_from_slice(sib);
            buf[58..76].copy_from_slice(&h);
        }
        idx >>= 1;
        set_adrs_tail(buf, lvl, idx);
        h = keccak18_short(&buf[..76]);
    }
    h
}

/// Core leanSPHINCS verification for 18-byte `p_seed`, 18-byte `root`, 36-byte `msg`, and 5,646-byte `sig`.
pub fn verify_core(p_seed: &[u8; N], root: &[u8; N], msg: &[u8; 36], sig: &[u8]) -> bool {
    if sig.len() != SIG_SIZE {
        return false;
    }

    // 1. Message digest: keccak256(R(18) || P(18) || root(18) || 0x00 || 0x28 || context(40) || msg(36))
    let mut dig_in = [0u8; 132];
    dig_in[0..18].copy_from_slice(&sig[0..18]);
    dig_in[18..36].copy_from_slice(p_seed);
    dig_in[36..54].copy_from_slice(root);
    dig_in[54..96].copy_from_slice(CONTEXT_PREFIX);
    dig_in[96..132].copy_from_slice(msg);
    let d0 = keccak256(&dig_in);

    // Extract 16 × 10-bit FORS indices (top 160 bits = d0[0..20]) and tree(23b) / leaf(5b)
    // In big-endian 256-bit word `d0`:
    //   bits 72..94 (23 bits) = tree, bits 64..68 (5 bits) = leaf.
    //   d0[20..24] holds bits 64..95! Specifically:
    //   word = u32::from_be_bytes(d0[20..24]): leaf = word & 0x1f, tree = (word >> 8) & 0x7fffff.
    let idx_word = u32::from_be_bytes([d0[20], d0[21], d0[22], d0[23]]);
    let mut tree = ((idx_word >> 8) & 0x7f_ffff) as u64;
    let mut leaf = idx_word & 0x1f;

    // 2. FORS (16 trees of height 10)
    let mut fors_buf = [0u8; 76];
    fors_buf[..N].copy_from_slice(p_seed);
    set_adrs_header(&mut fors_buf, 0, tree, 3, leaf);

    let mut fors_pk_in = [0u8; 40 + 16 * N];
    fors_pk_in[..N].copy_from_slice(p_seed);
    set_adrs_header(&mut fors_pk_in, 0, tree, 4, leaf);

    for i in 0..16usize {
        // 10 bits starting at bit offset `10 * i` from MSB of `d0`
        let bit_pos = i * 10;
        let byte_idx = bit_pos >> 3;
        let bit_off = bit_pos & 7;
        let raw24 = ((d0[byte_idx] as u32) << 16)
            | ((d0[byte_idx + 1] as u32) << 8)
            | (d0[byte_idx + 2] as u32);
        let idx10 = (raw24 >> (14 - bit_off)) & 0x3ff;
        let t = ((i as u32) << 10) | idx10;
        let r = verify_fors_tree(&mut fors_buf, t, &sig[18 + i * 198..18 + (i + 1) * 198]);
        fors_pk_in[40 + i * N..40 + (i + 1) * N].copy_from_slice(&r);
    }

    let h_full = keccak256(&fors_pk_in);
    let mut h = [0u8; N];
    h.copy_from_slice(&h_full[..N]);

    // 3. Hypertree Layer 0 (height 5)
    let Some(w0) = verify_wots(p_seed, 0, tree, leaf, &h, &sig[3186..3838]) else {
        return false;
    };
    h = verify_merkle_path(&mut fors_buf, 0, tree, leaf, 5, w0, &sig[3838..3928]);

    // 4. Hypertree Layer 1 (height 5)
    leaf = (tree & 0x1f) as u32;
    tree >>= 5;
    let Some(w1) = verify_wots(p_seed, 1, tree, leaf, &h, &sig[3928..4580]) else {
        return false;
    };
    h = verify_merkle_path(&mut fors_buf, 1, tree, leaf, 5, w1, &sig[4580..4670]);

    // 5. Hypertree Layer 2 (height 18)
    leaf = (tree & 0x3_ffff) as u32;
    tree >>= 18;
    let Some(w2) = verify_wots(p_seed, 2, tree, leaf, &h, &sig[4670..5322]) else {
        return false;
    };
    h = verify_merkle_path(&mut fors_buf, 2, tree, leaf, 18, w2, &sig[5322..5646]);

    h == *root
}

// =============================================================================
// Strict ABI Dual-Selector Dispatch
// =============================================================================

#[inline(always)]
fn read_abi_u32_word(cd: &[u8], pos: usize) -> Option<usize> {
    if pos + 32 > cd.len() {
        return None;
    }
    if cd[pos..pos + 28].iter().any(|&b| b != 0) {
        return None;
    }
    Some(u32::from_be_bytes([cd[pos + 28], cd[pos + 29], cd[pos + 30], cd[pos + 31]]) as usize)
}

#[inline(always)]
fn read_abi_bytes<'a>(cd: &'a [u8], head_word_pos: usize) -> Option<&'a [u8]> {
    let rel_off = read_abi_u32_word(cd, head_word_pos)?;
    let len_pos = 4usize.checked_add(rel_off)?;
    let byte_len = read_abi_u32_word(cd, len_pos)?;
    let data_start = len_pos.checked_add(32)?;
    let data_end = data_start.checked_add(byte_len)?;
    if data_end > cd.len() {
        return None;
    }
    Some(&cd[data_start..data_end])
}

/// Dispatches raw ABI calldata for BOTH `ILeanSphincs.verify` and `IERC7913SignatureVerifier.verify`.
/// Returns `true` and fills `out` (32-byte ABI return word), or `false` to revert on bad selector / malformed ABI.
pub fn dispatch_calldata(cd: &[u8], out: &mut [u8; 32]) -> bool {
    if cd.len() < 4 {
        return false;
    }
    let sel = [cd[0], cd[1], cd[2], cd[3]];
    out.fill(0);

    if sel == SEL_LEAN_SPHINCS {
        // verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes sig)
        if cd.len() < 164 {
            return false;
        }
        let Some(sig) = read_abi_bytes(cd, 0x84) else {
            return false;
        };
        let p_word = &cd[0x04..0x24];
        let root_word = &cd[0x24..0x44];
        let m0_word = &cd[0x44..0x64];
        let m1_word = &cd[0x64..0x84];

        // Reject non-zero low padding bytes on P (14B), root (14B), m1 (28B)
        let pad_ok = p_word[18..32].iter().all(|&b| b == 0)
            && root_word[18..32].iter().all(|&b| b == 0)
            && m1_word[4..32].iter().all(|&b| b == 0);

        let valid = if pad_ok {
            let mut p = [0u8; N];
            let mut root = [0u8; N];
            let mut msg = [0u8; 36];
            p.copy_from_slice(&p_word[..N]);
            root.copy_from_slice(&root_word[..N]);
            msg[0..32].copy_from_slice(m0_word);
            msg[32..36].copy_from_slice(&m1_word[..4]);
            verify_core(&p, &root, &msg, sig)
        } else {
            false
        };
        out[31] = u8::from(valid);
        true
    } else if sel == SEL_ERC7913 {
        // verify(bytes key, bytes32 hash, bytes sig)
        if cd.len() < 100 {
            return false;
        }
        let Some(key) = read_abi_bytes(cd, 0x04) else {
            return false;
        };
        let Some(sig) = read_abi_bytes(cd, 0x44) else {
            return false;
        };
        let valid = if key.len() == PK_SIZE {
            let mut p = [0u8; N];
            let mut root = [0u8; N];
            let mut msg = [0u8; 36];
            p.copy_from_slice(&key[0..18]);
            root.copy_from_slice(&key[18..36]);
            msg[0..32].copy_from_slice(&cd[0x24..0x44]);
            verify_core(&p, &root, &msg, sig)
        } else {
            false
        };
        out[0..4].copy_from_slice(if valid { &SEL_ERC7913 } else { &ERC7913_FAIL });
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        let s = s.trim();
        s.as_bytes()
            .chunks_exact(2)
            .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    fn abi_encode_lean_sphincs(
        p: &[u8; 32],
        root: &[u8; 32],
        m0: &[u8; 32],
        m1: &[u8; 32],
        sig: &[u8],
    ) -> Vec<u8> {
        let mut cd = Vec::with_capacity(4 + 160 + 32 + sig.len() + 32);
        cd.extend_from_slice(&SEL_LEAN_SPHINCS);
        cd.extend_from_slice(p);
        cd.extend_from_slice(root);
        cd.extend_from_slice(m0);
        cd.extend_from_slice(m1);
        let mut off = [0u8; 32];
        off[31] = 160;
        cd.extend_from_slice(&off);
        let mut len_word = [0u8; 32];
        len_word[28..32].copy_from_slice(&(sig.len() as u32).to_be_bytes());
        cd.extend_from_slice(&len_word);
        cd.extend_from_slice(sig);
        while (cd.len() - 4) % 32 != 0 {
            cd.push(0);
        }
        cd
    }

    fn abi_encode_erc7913(key: &[u8], hash: &[u8; 32], sig: &[u8]) -> Vec<u8> {
        let key_padded = (key.len() + 31) & !31;
        let sig_off = 96 + 32 + key_padded;
        let mut cd = Vec::new();
        cd.extend_from_slice(&SEL_ERC7913);
        let mut w = [0u8; 32];
        w[31] = 96;
        cd.extend_from_slice(&w);
        cd.extend_from_slice(hash);
        w.fill(0);
        w[28..32].copy_from_slice(&(sig_off as u32).to_be_bytes());
        cd.extend_from_slice(&w);
        w.fill(0);
        w[28..32].copy_from_slice(&(key.len() as u32).to_be_bytes());
        cd.extend_from_slice(&w);
        cd.extend_from_slice(key);
        cd.resize(cd.len() + (key_padded - key.len()), 0);
        w.fill(0);
        w[28..32].copy_from_slice(&(sig.len() as u32).to_be_bytes());
        cd.extend_from_slice(&w);
        cd.extend_from_slice(sig);
        while (cd.len() - 4) % 32 != 0 {
            cd.push(0);
        }
        cd
    }

    #[test]
    fn verifies_upstream_python_key0_0_and_rejects_mutations() {
        let text = include_str!("../../../test/fixtures/lean_sphincs_upstream_key0_0.hex");
        let mut lines = text.lines().map(decode_hex);
        let p_word: [u8; 32] = lines.next().unwrap().try_into().unwrap();
        let root_word: [u8; 32] = lines.next().unwrap().try_into().unwrap();
        let m0_word: [u8; 32] = lines.next().unwrap().try_into().unwrap();
        let m1_word: [u8; 32] = lines.next().unwrap().try_into().unwrap();
        let sig = lines.next().unwrap();
        assert_eq!(sig.len(), SIG_SIZE);

        let cd = abi_encode_lean_sphincs(&p_word, &root_word, &m0_word, &m1_word, &sig);
        let mut out = [0u8; 32];
        assert!(dispatch_calldata(&cd, &mut out));
        assert_eq!(out[31], 1);

        // Non-zero padding rejected
        let mut bad_p = p_word;
        bad_p[31] = 1;
        assert!(dispatch_calldata(
            &abi_encode_lean_sphincs(&bad_p, &root_word, &m0_word, &m1_word, &sig),
            &mut out
        ));
        assert_eq!(out[31], 0);

        let mut bad_m1 = m1_word;
        bad_m1[31] = 1;
        assert!(dispatch_calldata(
            &abi_encode_lean_sphincs(&p_word, &root_word, &m0_word, &bad_m1, &sig),
            &mut out
        ));
        assert_eq!(out[31], 0);

        // Signature bit-flips across FORS, WOTS, and hypertree rejected
        for &pos in &[0usize, 18, 1500, 3186, 3928, 4670, 5645] {
            let mut bad = sig.clone();
            bad[pos] ^= 1;
            assert!(dispatch_calldata(
                &abi_encode_lean_sphincs(&p_word, &root_word, &m0_word, &m1_word, &bad),
                &mut out
            ));
            assert_eq!(out[31], 0);
        }

        // Wrong length returns false (does not revert)
        assert!(dispatch_calldata(
            &abi_encode_lean_sphincs(&p_word, &root_word, &m0_word, &m1_word, &sig[..5645]),
            &mut out
        ));
        assert_eq!(out[31], 0);

        // Unknown selector reverts
        assert!(!dispatch_calldata(&[0xde, 0xad, 0xbe, 0xef], &mut out));
    }

    #[test]
    fn verifies_kat_via_native_erc7913() {
        let text = include_str!("../../../test/fixtures/lean_sphincs_known_answer.hex");
        let mut lines = text.lines().map(decode_hex);
        let pk = lines.next().unwrap();
        let sig = lines.next().unwrap();
        let hash: [u8; 32] = core::array::from_fn(|i| (7 * i + 3) as u8);

        let cd = abi_encode_erc7913(&pk, &hash, &sig);
        let mut out = [0u8; 32];
        assert!(dispatch_calldata(&cd, &mut out));
        assert_eq!(&out[0..4], &SEL_ERC7913);

        // Wrong key length, wrong sig length, wrong hash return 0xffffffff
        assert!(dispatch_calldata(&abi_encode_erc7913(&pk[..35], &hash, &sig), &mut out));
        assert_eq!(&out[0..4], &ERC7913_FAIL);

        let mut bad_hash = hash;
        bad_hash[0] ^= 1;
        assert!(dispatch_calldata(&abi_encode_erc7913(&pk, &bad_hash, &sig), &mut out));
        assert_eq!(&out[0..4], &ERC7913_FAIL);
    }
}
