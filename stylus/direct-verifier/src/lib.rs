// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg_attr(target_arch = "wasm32", no_std, no_main)]

extern crate alloc;

#[cfg(target_arch = "wasm32")]
use alloc::{vec, vec::Vec};

#[cfg(any(test, target_arch = "wasm32"))]
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, SIG_SIZE};
#[cfg(target_arch = "wasm32")]
use stylus_sdk::{abi::Bytes, alloy_primitives::B256, prelude::*};

#[cfg(target_arch = "wasm32")]
#[storage]
#[entrypoint]
pub struct LeanSphincsVerifierStylus;

#[cfg(target_arch = "wasm32")]
#[public]
impl LeanSphincsVerifierStylus {
    /// Verify the pinned leanSPHINCS profile over the exact 32-byte digest.
    pub fn verify(&self, public_key: B256, digest: B256, signature: Bytes) -> bool {
        verify_raw(&public_key.0, &digest.0, &signature.0)
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
fn verify_raw(public_key: &[u8; 32], digest: &[u8; 32], signature: &[u8]) -> bool {
    let Ok(encoded) = <&[u8; SIG_SIZE]>::try_from(signature) else {
        return false;
    };
    let key = LeanSphincsPublicKey::from_bytes(public_key);
    let signature = LeanSphincsSignature::from_bytes(encoded);
    lean_sphincs::verify(&key, digest, &signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ([u8; 32], [u8; 32], Vec<u8>) {
        let text = include_str!(
            "../../../.upstream/leanVM/crates/lean_sphincs/tests/lean_sphincs/known_answer.hex"
        );
        let mut lines = text.lines().map(|line| {
            line.as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        });
        let public_key = lines.next().unwrap().try_into().unwrap();
        let signature = lines.next().unwrap();
        let digest = core::array::from_fn(|i| (7 * i + 3) as u8);
        (public_key, digest, signature)
    }

    #[test]
    fn verifies_upstream_known_answer() {
        let (key, digest, signature) = fixture();
        assert!(verify_raw(&key, &digest, &signature));
    }

    #[test]
    fn rejects_truncation_trailing_data_and_mutations() {
        let (mut key, mut digest, mut signature) = fixture();
        assert!(!verify_raw(&key, &digest, &signature[1..]));

        signature.push(0);
        assert!(!verify_raw(&key, &digest, &signature));
        signature.pop();

        signature[0] ^= 1;
        assert!(!verify_raw(&key, &digest, &signature));
        signature[0] ^= 1;

        key[0] ^= 1;
        assert!(!verify_raw(&key, &digest, &signature));
        key[0] ^= 1;

        digest[0] ^= 1;
        assert!(!verify_raw(&key, &digest, &signature));
    }
}
