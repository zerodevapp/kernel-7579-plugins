// SPDX-License-Identifier: MIT OR Apache-2.0

use verifier::{Digest, E, Proof, keccak_hash};

pub const LOG_GUEST_WORDS: usize = 23;
pub const LOG_INVERSE_RATE: usize = 4;
pub const GUEST_IV: [u8; 32] = [
    0x1e, 0x2e, 0xbb, 0xeb, 0x81, 0x70, 0x75, 0x52, 0xd1, 0x10, 0x5b, 0x08, 0xc6, 0x7f, 0xb6, 0x63,
    0xd1, 0x62, 0xbf, 0xb4, 0xb4, 0x16, 0xa0, 0x3b, 0x39, 0xf8, 0xf9, 0x3b, 0x37, 0x5d, 0xc5, 0xdc,
];
// Set by deriving the stable WHIR commitment of the whole pinned guest; see guest-export.
pub const GUEST_WHIR_ROOT: [u8; 32] = [
    0x5c, 0xfa, 0x4a, 0x84, 0xb2, 0x34, 0xd9, 0x31, 0x44, 0xc9, 0x0e, 0xc6, 0xc1, 0xa6, 0x7d, 0x8d,
    0xb3, 0x93, 0x26, 0x1c, 0xcf, 0x67, 0x27, 0xc4, 0xb4, 0xc5, 0x43, 0xab, 0xef, 0xf1, 0x13, 0xed,
];
pub const MAX_USER_OPERATIONS: usize = 256;
pub const MAX_PROOF_BYTES: usize = 1024 * 1024;
pub const OPENING_ENVELOPE: &[u8; 4] = b"LVO1";
pub const BYTECODE_OPENING_IV: &[u8] = b"project-sphincs/leanvm-v2/bytecode-openings/v1";
const SCALAR_SIZE: usize = 16;

pub type Point = [E; LOG_GUEST_WORDS];

pub fn serialize_scalar(value: E) -> [u8; SCALAR_SIZE] {
    let mut out = [0; SCALAR_SIZE];
    out[..8].copy_from_slice(&value.c0.to_le_bytes());
    out[8..].copy_from_slice(&value.c1.to_le_bytes());
    out
}

pub fn deserialize_scalar(bytes: &[u8; SCALAR_SIZE]) -> E {
    let (lo, hi) = bytes
        .split_first_chunk::<8>()
        .expect("both limbs are present");
    E::new(
        u64::from_le_bytes(*lo),
        u64::from_le_bytes(hi.try_into().expect("8-byte limb")),
    )
}

pub fn take_point(input: &[u8]) -> Option<(Point, &[u8])> {
    let (point, rest) = input.split_first_chunk::<{ SCALAR_SIZE * LOG_GUEST_WORDS }>()?;
    Some((
        core::array::from_fn(|i| deserialize_scalar(&point.as_chunks::<16>().0[i])),
        rest,
    ))
}

pub fn split_native_proof(proof: &[u8]) -> Option<(Point, &[u8])> {
    let (count, rest) = proof.split_first_chunk::<8>()?;
    if u64::from_le_bytes(*count) != LOG_GUEST_WORDS as u64 {
        return None;
    }
    take_point(rest)
}

pub fn valid_claims(claims: &[u8]) -> bool {
    let (records, remainder) = claims.as_chunks::<64>();
    remainder.is_empty()
        && (1..=MAX_USER_OPERATIONS).contains(&records.len())
        && records.windows(2).all(|pair| pair[0] < pair[1])
}

pub fn aggregate_statement(claims: &[u8], deferred_point: &Point, deferred_value: E) -> Digest {
    let mut public = Vec::with_capacity(128 + (LOG_GUEST_WORDS + 1) * SCALAR_SIZE);
    public.extend(GUEST_IV);
    public.extend(keccak_hash(&[]).0); // empty separate leanXMSS claim list
    public.extend(keccak_hash(claims).0); // flat leanSPHINCS claim records, in canonical order
    public.extend([0; 32]); // None from verifier::da::digest
    public.extend(deferred_point.iter().copied().flat_map(serialize_scalar));
    public.extend(serialize_scalar(deferred_value));
    keccak_hash(&public)
}

pub fn opening_statement(openings: &[(&[E], E)]) -> Digest {
    let mut public = Vec::with_capacity(33 + openings.len() * (LOG_GUEST_WORDS + 1) * SCALAR_SIZE);
    public.extend(GUEST_IV);
    public.push(openings.len() as u8);
    for &(point, value) in openings {
        public.extend(point.iter().copied().flat_map(serialize_scalar));
        public.extend(serialize_scalar(value));
    }
    keccak_hash(&public)
}

pub fn verify_openings(
    openings: &[(&[E], E)],
    proof: &Proof,
) -> Result<(), verifier::VerifierError> {
    verifier::verify_fixed_openings(
        keccak_hash(BYTECODE_OPENING_IV),
        opening_statement(openings),
        Digest(GUEST_WHIR_ROOT),
        LOG_GUEST_WORDS,
        LOG_INVERSE_RATE,
        openings,
        proof,
    )
}
