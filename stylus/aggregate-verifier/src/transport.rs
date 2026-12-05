// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::statement::MAX_PROOF_BYTES;
use stylus_sdk::{alloy_primitives::Address, prelude::*};

pub const EXTERNAL_ENVELOPE: &[u8; 4] = b"LVC1";
const CHUNK_BYTES: usize = 24_575;

pub fn read_proof(host: &impl Host, locator: &[u8]) -> Option<Vec<u8>> {
    let locator = locator.strip_prefix(EXTERNAL_ENVELOPE)?;
    let (length, locator) = locator.split_first_chunk::<4>()?;
    let (hash, addresses) = locator.split_first_chunk::<32>()?;
    let length = u32::from_le_bytes(*length) as usize;
    if length == 0 || length > MAX_PROOF_BYTES {
        return None;
    }

    let (addresses, remainder) = addresses.as_chunks::<20>();
    if !remainder.is_empty() || addresses.len() != length.div_ceil(CHUNK_BYTES) {
        return None;
    }
    let mut proof = Vec::with_capacity(length);
    for address in addresses {
        let expected = (length - proof.len()).min(CHUNK_BYTES) + 1;
        let address = Address::from(*address);
        if host.code_size(address) != expected {
            return None;
        }
        let chunk = host.code(address);
        if chunk.len() != expected || chunk.first() != Some(&0) {
            return None;
        }
        proof.extend_from_slice(&chunk[1..]);
    }
    if host.native_keccak256(&proof).0 != *hash {
        return None;
    }
    Some(proof)
}
