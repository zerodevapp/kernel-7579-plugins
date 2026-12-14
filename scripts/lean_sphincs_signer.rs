// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency multithreaded keygen & signer for Ethereum's finalized leanSPHINCS profile
//! (`ethereum/lean-sphincs@b8baf1b`: `leanSPHINCS:160-v1`, n=20, h=20+5+5, FORS 17x10, WOTS+C v=40,w=16,T=375).
//! Uses the STANDARD (b=10) pruned top-tree profile (1,024 top leaves + 10 surrogates) for sub-second keygen.
//!
//! Usage:
//!   rustc -O scripts/lean_sphincs_signer.rs -o /tmp/lean_sphincs_signer
//!   /tmp/lean_sphincs_signer keygen <seed_u64> <cache.bin>
//!   /tmp/lean_sphincs_signer sign <cache.bin> <msg32_hex> [msg32_hex ...]

use std::env;
use std::fs;
use std::thread;

const N: usize = 20;
const PK_SIZE: usize = 40;
const SIG_SIZE: usize = 6772;
const B_PRUNE: usize = 10;
const KEPT_LEAVES: usize = 1 << B_PRUNE; // 1024
const SURROGATES: usize = 20 - B_PRUNE;  // 10
const CONTEXT_PREFIX: &[u8; 20] = b"\x00\x12leanSPHINCS:160-v1";

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

#[inline(always)]
fn keccak_f1600(s: &mut [u64; 25]) {
    let mut a0 = s[0]; let mut a1 = s[1]; let mut a2 = s[2]; let mut a3 = s[3]; let mut a4 = s[4];
    let mut a5 = s[5]; let mut a6 = s[6]; let mut a7 = s[7]; let mut a8 = s[8]; let mut a9 = s[9];
    let mut a10 = s[10]; let mut a11 = s[11]; let mut a12 = s[12]; let mut a13 = s[13]; let mut a14 = s[14];
    let mut a15 = s[15]; let mut a16 = s[16]; let mut a17 = s[17]; let mut a18 = s[18]; let mut a19 = s[19];
    let mut a20 = s[20]; let mut a21 = s[21]; let mut a22 = s[22]; let mut a23 = s[23]; let mut a24 = s[24];
    for &rc in &RC {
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
        a0 = b0 ^ ((!b1) & b2) ^ rc; a1 = b1 ^ ((!b2) & b3); a2 = b2 ^ ((!b3) & b4); a3 = b3 ^ ((!b4) & b0); a4 = b4 ^ ((!b0) & b1);
        a5 = b5 ^ ((!b6) & b7); a6 = b6 ^ ((!b7) & b8); a7 = b7 ^ ((!b8) & b9); a8 = b8 ^ ((!b9) & b5); a9 = b9 ^ ((!b5) & b6);
        a10 = b10 ^ ((!b11) & b12); a11 = b11 ^ ((!b12) & b13); a12 = b12 ^ ((!b13) & b14); a13 = b13 ^ ((!b14) & b10); a14 = b14 ^ ((!b10) & b11);
        a15 = b15 ^ ((!b16) & b17); a16 = b16 ^ ((!b17) & b18); a17 = b17 ^ ((!b18) & b19); a18 = b18 ^ ((!b19) & b15); a19 = b19 ^ ((!b15) & b16);
        a20 = b20 ^ ((!b21) & b22); a21 = b21 ^ ((!b22) & b23); a22 = b22 ^ ((!b23) & b24); a23 = b23 ^ ((!b24) & b20); a24 = b24 ^ ((!b20) & b21);
    }
    s[0]=a0; s[1]=a1; s[2]=a2; s[3]=a3; s[4]=a4; s[5]=a5; s[6]=a6; s[7]=a7; s[8]=a8; s[9]=a9;
    s[10]=a10; s[11]=a11; s[12]=a12; s[13]=a13; s[14]=a14; s[15]=a15; s[16]=a16; s[17]=a17; s[18]=a18; s[19]=a19;
    s[20]=a20; s[21]=a21; s[22]=a22; s[23]=a23; s[24]=a24;
}

#[inline(always)]
fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    while offset + 136 <= input.len() {
        for i in 0..17 {
            let chunk = &input[offset + i * 8..offset + (i + 1) * 8];
            state[i] ^= u64::from_le_bytes(chunk.try_into().unwrap());
        }
        keccak_f1600(&mut state);
        offset += 136;
    }
    let mut block = [0u8; 136];
    let rem = input.len() - offset;
    block[..rem].copy_from_slice(&input[offset..]);
    block[rem] ^= 0x01;
    block[135] ^= 0x80;
    for i in 0..17 {
        state[i] ^= u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

#[inline(always)]
fn keccak20_short(input: &[u8]) -> [u8; N] {
    debug_assert!(input.len() < 136);
    let mut block = [0u8; 136];
    block[..input.len()].copy_from_slice(input);
    block[input.len()] = 0x01;
    block[135] |= 0x80;
    let mut state = [0u64; 25];
    for i in 0..17 {
        state[i] = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; N];
    out[0..8].copy_from_slice(&state[0].to_le_bytes());
    out[8..16].copy_from_slice(&state[1].to_le_bytes());
    out[16..20].copy_from_slice(&state[2].to_le_bytes()[0..4]);
    out
}

// 22-byte ADRS at bytes [20..42] of buf (P is at [0..20]):
// [20]: layer (1B)
// [21..29]: tree (8B BE)
// [29]: type (1B)
// [30..34]: leaf (4B BE)
// [34..38]: chain / height (4B BE)
// [38..42]: step / index (4B BE)
#[inline(always)]
fn set_adrs(buf: &mut [u8], layer: u8, tree: u64, typ: u8, leaf: u32, a: u32, b: u32) {
    buf[20] = layer;
    buf[21..29].copy_from_slice(&tree.to_be_bytes());
    buf[29] = typ;
    buf[30..34].copy_from_slice(&leaf.to_be_bytes());
    buf[34..38].copy_from_slice(&a.to_be_bytes());
    buf[38..42].copy_from_slice(&b.to_be_bytes());
}

#[inline(always)]
fn prf(sk_seed: &[u8; N], p_seed: &[u8; N], layer: u8, tree: u64, typ: u8, leaf: u32, chain: u32, step: u32) -> [u8; N] {
    let mut buf = [0u8; 62];
    buf[..N].copy_from_slice(p_seed);
    set_adrs(&mut buf, layer, tree, typ, leaf, chain, step);
    buf[42..62].copy_from_slice(sk_seed);
    keccak20_short(&buf)
}

fn wots_pk(sk_seed: &[u8; N], p_seed: &[u8; N], layer: u8, tree: u64, leaf: u32) -> [u8; N] {
    let mut pk_buf = [0u8; 42 + 40 * N];
    pk_buf[..N].copy_from_slice(p_seed);
    set_adrs(&mut pk_buf, layer, tree, 1, leaf, 0, 0);

    let mut cbuf = [0u8; 62];
    cbuf[..N].copy_from_slice(p_seed);
    set_adrs(&mut cbuf, layer, tree, 0, leaf, 0, 0);

    for i in 0..40u32 {
        let mut v = prf(sk_seed, p_seed, layer, tree, 5, leaf, i, 0);
        cbuf[37] = i as u8;
        for step in 0..15u8 {
            cbuf[41] = step;
            cbuf[42..62].copy_from_slice(&v);
            v = keccak20_short(&cbuf);
        }
        pk_buf[42 + (i as usize) * N..42 + (i as usize + 1) * N].copy_from_slice(&v);
    }
    let h = keccak256(&pk_buf);
    let mut out = [0u8; N];
    out.copy_from_slice(&h[..N]);
    out
}

fn wots_sign(sk_seed: &[u8; N], p_seed: &[u8; N], layer: u8, tree: u64, leaf: u32, msg: &[u8; N]) -> [u8; 4 + 40 * N] {
    let mut dbuf = [0u8; 66];
    dbuf[..N].copy_from_slice(p_seed);
    set_adrs(&mut dbuf, layer, tree, 7, leaf, 0, 0);
    dbuf[42..62].copy_from_slice(msg);

    let mut ctr = 0u32;
    let digits = loop {
        dbuf[62..66].copy_from_slice(&ctr.to_be_bytes());
        let d = keccak256(&dbuf);
        let mut sum = 0u32;
        for &b in &d[..20] {
            sum += ((b >> 4) as u32) + ((b & 0x0f) as u32);
        }
        if sum == 375 {
            break d;
        }
        ctr += 1;
    };

    let mut sig = [0u8; 4 + 40 * N];
    sig[0..4].copy_from_slice(&ctr.to_be_bytes());

    let mut cbuf = [0u8; 62];
    cbuf[..N].copy_from_slice(p_seed);
    set_adrs(&mut cbuf, layer, tree, 0, leaf, 0, 0);

    for i in 0..40usize {
        let byte = digits[i >> 1];
        let d = if (i & 1) == 0 { byte >> 4 } else { byte & 0x0f };
        let mut v = prf(sk_seed, p_seed, layer, tree, 5, leaf, i as u32, 0);
        cbuf[37] = i as u8;
        for step in 0..d {
            cbuf[41] = step;
            cbuf[42..62].copy_from_slice(&v);
            v = keccak20_short(&cbuf);
        }
        sig[4 + i * N..4 + (i + 1) * N].copy_from_slice(&v);
    }
    sig
}

fn merkle_tree_height5(sk_seed: &[u8; N], p_seed: &[u8; N], layer: u8, tree: u64) -> (Vec<[u8; N]>, [u8; N]) {
    let mut nodes = vec![[0u8; N]; 64];
    for i in 0..32usize {
        nodes[32 + i] = wots_pk(sk_seed, p_seed, layer, tree, i as u32);
    }
    let mut buf = [0u8; 82];
    buf[..N].copy_from_slice(p_seed);
    set_adrs(&mut buf, layer, tree, 2, 0, 0, 0);
    for lvl in 1..=5u32 {
        let count = 32 >> lvl;
        let base = count;
        for idx in 0..count {
            let l = nodes[2 * (base + idx)];
            let r = nodes[2 * (base + idx) + 1];
            buf[42..62].copy_from_slice(&l);
            buf[62..82].copy_from_slice(&r);
            set_adrs(&mut buf, layer, tree, 2, 0, lvl, idx as u32);
            nodes[base + idx] = keccak20_short(&buf);
        }
    }
    let root = nodes[1];
    (nodes, root)
}

fn extract_path(nodes: &[[u8; N]], height: usize, mut idx: usize) -> Vec<u8> {
    let mut path = Vec::with_capacity(height * N);
    let mut base = 1usize << height;
    for _ in 0..height {
        path.extend_from_slice(&nodes[base + (idx ^ 1)]);
        idx >>= 1;
        base >>= 1;
    }
    path
}

fn build_pruned_top_tree(sk_seed: &[u8; N], p_seed: &[u8; N]) -> (Vec<[u8; N]>, [[u8; N]; SURROGATES], [u8; N]) {
    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
    let mut leaves = vec![[0u8; N]; KEPT_LEAVES];
    let chunk = (KEPT_LEAVES + n_threads - 1) / n_threads;
    thread::scope(|s| {
        for (ti, slice) in leaves.chunks_mut(chunk).enumerate() {
            let start = ti * chunk;
            s.spawn(move || {
                for (j, slot) in slice.iter_mut().enumerate() {
                    *slot = wots_pk(sk_seed, p_seed, 2, 0, (start + j) as u32);
                }
            });
        }
    });

    let mut nodes = vec![[0u8; N]; KEPT_LEAVES * 2];
    nodes[KEPT_LEAVES..].copy_from_slice(&leaves);
    let mut buf = [0u8; 82];
    buf[..N].copy_from_slice(p_seed);
    for lvl in 1..=(B_PRUNE as u32) {
        let count = KEPT_LEAVES >> lvl;
        let base = count;
        for idx in 0..count {
            let l = nodes[2 * (base + idx)];
            let r = nodes[2 * (base + idx) + 1];
            buf[42..62].copy_from_slice(&l);
            buf[62..82].copy_from_slice(&r);
            set_adrs(&mut buf, 2, 0, 2, 0, lvl, idx as u32);
            nodes[base + idx] = keccak20_short(&buf);
        }
    }

    let mut surrogates = [[0u8; N]; SURROGATES];
    let mut cur = nodes[1];
    for z in 0..SURROGATES {
        let s = prf(sk_seed, p_seed, 2, 0, 8, 0, 0, z as u32);
        surrogates[z] = s;
        buf[42..62].copy_from_slice(&cur);
        buf[62..82].copy_from_slice(&s);
        set_adrs(&mut buf, 2, 0, 2, 0, (B_PRUNE + 1 + z) as u32, 0);
        cur = keccak20_short(&buf);
    }
    (nodes, surrogates, cur)
}

fn sign_msg(
    sk_seed: &[u8; N],
    p_seed: &[u8; N],
    kept_nodes: &[[u8; N]],
    surrogates: &[[u8; N]; SURROGATES],
    root: &[u8; N],
    msg32: &[u8; 32],
) -> Vec<u8> {
    // Grind deterministic R so top-tree leaf2 < KEPT_LEAVES (1024)
    let mut r_in = [0u8; N + 32 + 8];
    r_in[..N].copy_from_slice(sk_seed);
    r_in[N..N + 32].copy_from_slice(msg32);

    let mut dig_in = [0u8; 120];
    dig_in[20..40].copy_from_slice(p_seed);
    dig_in[40..60].copy_from_slice(root);
    dig_in[60..80].copy_from_slice(CONTEXT_PREFIX);
    dig_in[80..112].copy_from_slice(msg32);
    // dig_in[112..120] = 0 (m1 = 0)

    let mut attempt = 0u64;
    let (r_bytes, d0, mut tree, mut leaf) = loop {
        r_in[N + 32..].copy_from_slice(&attempt.to_be_bytes());
        let r_full = keccak256(&r_in);
        let mut r = [0u8; N];
        r.copy_from_slice(&r_full[..N]);
        dig_in[0..20].copy_from_slice(&r);
        let d0 = keccak256(&dig_in);
        // tree = (d0 >> 48) & 0x1ffffff, leaf = (d0 >> 40) & 0x1f
        // bytes 22..26 = bits [80..48] (Wait: d0[0] is bits 255..248, d0[25] is bits 55..48, d0[26] is bits 47..40!)
        let t_raw = u32::from_be_bytes([d0[22], d0[23], d0[24], d0[25]]);
        let tree0 = (t_raw & 0x01ff_ffff) as u64;
        let leaf0 = (d0[26] & 0x1f) as u32;
        let leaf2 = (tree0 >> 5) & 0xfffff;
        if (leaf2 as usize) < KEPT_LEAVES {
            break (r, d0, tree0, leaf0);
        }
        attempt += 1;
    };

    let mut sig = Vec::with_capacity(SIG_SIZE);
    sig.extend_from_slice(&r_bytes);

    // FORS: 17 trees of height 10
    let mut fors_pk_in = [0u8; 42 + 17 * N];
    fors_pk_in[..N].copy_from_slice(p_seed);
    set_adrs(&mut fors_pk_in, 0, tree, 4, leaf, 0, 0);

    let mut fbuf = [0u8; 82];
    fbuf[..N].copy_from_slice(p_seed);
    set_adrs(&mut fbuf, 0, tree, 3, leaf, 0, 0);

    for i in 0..17usize {
        let bit_pos = i * 10;
        let byte_idx = bit_pos >> 3;
        let bit_off = bit_pos & 7;
        let raw24 = ((d0[byte_idx] as u32) << 16) | ((d0[byte_idx + 1] as u32) << 8) | (d0[byte_idx + 2] as u32);
        let idx10 = ((raw24 >> (14 - bit_off)) & 0x3ff) as usize;

        let mut fnodes = vec![[0u8; N]; 2048];
        let mut sk_leaf = [0u8; N];
        for j in 0..1024usize {
            let t = ((i as u32) << 10) | (j as u32);
            let sk = prf(sk_seed, p_seed, 0, tree, 6, leaf, 0, t);
            if j == idx10 {
                sk_leaf = sk;
            }
            set_adrs(&mut fbuf, 0, tree, 3, leaf, 0, t);
            fbuf[42..62].copy_from_slice(&sk);
            fnodes[1024 + j] = keccak20_short(&fbuf[..62]);
        }
        for lvl in 1..=10u32 {
            let count = 1024 >> lvl;
            let base = count;
            for j in 0..count {
                let t = ((i as u32) << (10 - lvl)) | (j as u32);
                fbuf[42..62].copy_from_slice(&fnodes[2 * (base + j)]);
                fbuf[62..82].copy_from_slice(&fnodes[2 * (base + j) + 1]);
                set_adrs(&mut fbuf, 0, tree, 3, leaf, lvl, t);
                fnodes[base + j] = keccak20_short(&fbuf);
            }
        }
        fors_pk_in[42 + i * N..42 + (i + 1) * N].copy_from_slice(&fnodes[1]);
        sig.extend_from_slice(&sk_leaf);
        sig.extend_from_slice(&extract_path(&fnodes, 10, idx10));
    }

    let fh = keccak256(&fors_pk_in);
    let mut h = [0u8; N];
    h.copy_from_slice(&fh[..N]);

    // Layer 0 (height 5)
    let w0 = wots_sign(sk_seed, p_seed, 0, tree, leaf, &h);
    let (n0, r0) = merkle_tree_height5(sk_seed, p_seed, 0, tree);
    sig.extend_from_slice(&w0);
    sig.extend_from_slice(&extract_path(&n0, 5, leaf as usize));
    h = r0;

    // Layer 1 (height 5)
    leaf = (tree & 0x1f) as u32;
    tree >>= 5;
    let w1 = wots_sign(sk_seed, p_seed, 1, tree, leaf, &h);
    let (n1, r1) = merkle_tree_height5(sk_seed, p_seed, 1, tree);
    sig.extend_from_slice(&w1);
    sig.extend_from_slice(&extract_path(&n1, 5, leaf as usize));
    h = r1;

    // Layer 2 (height 20: 10 kept levels + 10 surrogates)
    leaf = (tree & 0xf_ffff) as u32;
    tree >>= 20;
    let w2 = wots_sign(sk_seed, p_seed, 2, tree, leaf, &h);
    sig.extend_from_slice(&w2);
    sig.extend_from_slice(&extract_path(kept_nodes, B_PRUNE, leaf as usize));
    for s in surrogates {
        sig.extend_from_slice(s);
    }
    assert_eq!(sig.len(), SIG_SIZE);
    sig
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn from_hex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    s.as_bytes()
        .chunks_exact(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("keygen") => {
            let seed: u64 = args[2].parse().unwrap();
            let cache_path = &args[3];
            let h1 = keccak256(&seed.to_be_bytes());
            let h2 = keccak256(&h1);
            let mut sk_seed = [0u8; N];
            let mut p_seed = [0u8; N];
            sk_seed.copy_from_slice(&h1[..N]);
            p_seed.copy_from_slice(&h2[..N]);
            let (kept, surrogates, root) = build_pruned_top_tree(&sk_seed, &p_seed);
            let mut blob = Vec::with_capacity((3 + SURROGATES + kept.len()) * N);
            blob.extend_from_slice(&sk_seed);
            blob.extend_from_slice(&p_seed);
            blob.extend_from_slice(&root);
            for s in &surrogates {
                blob.extend_from_slice(s);
            }
            for node in &kept {
                blob.extend_from_slice(node);
            }
            fs::write(cache_path, &blob).unwrap();
            let mut pk = [0u8; PK_SIZE];
            pk[0..N].copy_from_slice(&p_seed);
            pk[N..PK_SIZE].copy_from_slice(&root);
            println!("{}", to_hex(&pk));
        }
        Some("sign") => {
            let cache_path = &args[2];
            let blob = fs::read(cache_path).unwrap();
            let mut sk_seed = [0u8; N];
            let mut p_seed = [0u8; N];
            let mut root = [0u8; N];
            sk_seed.copy_from_slice(&blob[0..N]);
            p_seed.copy_from_slice(&blob[N..2 * N]);
            root.copy_from_slice(&blob[2 * N..3 * N]);
            let mut surrogates = [[0u8; N]; SURROGATES];
            for i in 0..SURROGATES {
                surrogates[i].copy_from_slice(&blob[(3 + i) * N..(4 + i) * N]);
            }
            let kept: Vec<[u8; N]> = blob[(3 + SURROGATES) * N..]
                .chunks_exact(N)
                .map(|c| c.try_into().unwrap())
                .collect();
            let msgs: Vec<[u8; 32]> = args[3..]
                .iter()
                .map(|s| from_hex(s).try_into().unwrap())
                .collect();
            let sigs: Vec<Vec<u8>> = thread::scope(|s| {
                let handles: Vec<_> = msgs
                    .iter()
                    .map(|m| s.spawn(|| sign_msg(&sk_seed, &p_seed, &kept, &surrogates, &root, m)))
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            for sig in sigs {
                println!("{}", to_hex(&sig));
            }
        }
        _ => {
            eprintln!("usage: lean_sphincs_signer keygen <seed> <cache> | sign <cache> <msg32_hex>...");
            std::process::exit(2);
        }
    }
}
