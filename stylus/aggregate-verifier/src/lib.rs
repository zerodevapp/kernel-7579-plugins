// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg_attr(target_arch = "wasm32", no_main)]

#[cfg(target_arch = "wasm32")]
extern crate alloc;

#[cfg(any(test, target_arch = "wasm32"))]
mod statement;

#[cfg(target_arch = "wasm32")]
mod transport;

#[cfg(any(test, target_arch = "wasm32"))]
use statement::*;
#[cfg(target_arch = "wasm32")]
use stylus_sdk::{abi::Bytes, prelude::*};
#[cfg(any(test, target_arch = "wasm32"))]
use verifier::{Bytecode, E, Proof, VerifierError};

#[cfg(target_arch = "wasm32")]
#[storage]
#[entrypoint]
pub struct LeanSphincsAggregateVerifierStylus;

#[cfg(target_arch = "wasm32")]
#[public]
impl LeanSphincsAggregateVerifierStylus {
    pub fn verify_aggregate(&self, claims: Bytes, proof: Bytes) -> bool {
        if proof.0.starts_with(transport::EXTERNAL_ENVELOPE) {
            return transport::read_proof(self.vm(), &proof.0)
                .is_some_and(|envelope| verify(&claims.0, &envelope).is_some());
        }
        verify(&claims.0, &proof.0).is_some()
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
fn verify(claims: &[u8], envelope: &[u8]) -> Option<()> {
    if envelope.len() > MAX_PROOF_BYTES || !valid_claims(claims) {
        return None;
    }
    let header = envelope.strip_prefix(OPENING_ENVELOPE)?;
    let (length, rest) = header.split_first_chunk::<4>()?;
    let (native, rest) = rest.split_at_checked(u32::from_le_bytes(*length) as usize)?;
    let (deferred, execution) = split_native_proof(native)?;
    let (bus_point, rest) = take_point(rest)?;
    let (bus_value, rest) = take_scalar(rest)?;
    let (deferred_value, code_openings) = take_scalar(rest)?;
    let execution = Proof::from_bytes(execution)?;
    let code_openings = Proof::from_bytes(code_openings)?;

    let mut openings: Vec<(&[E], E)> = vec![(&bus_point, bus_value)];
    if deferred.iter().all(|coordinate| *coordinate == E::ZERO) {
        // The guest's first word, on the zero cube vertex, is zero.
        if deferred_value != E::ZERO {
            return None;
        }
    } else {
        openings.push((&deferred, deferred_value));
    }
    verify_openings(&openings, &code_openings).ok()?;

    // The checked execution transcript independently chooses its bytecode evaluation point.
    // The supplied opening must authenticate exactly that point and the value in the transcript.
    let evaluator = |point: &[E]| {
        if point == bus_point {
            Ok(bus_value)
        } else {
            Err(VerifierError::BytecodeValue)
        }
    };
    let bytecode = Bytecode::from_fixed_program(1 << LOG_GUEST_WORDS, GUEST_IV, &evaluator).ok()?;
    let statement = aggregate_statement(claims, &deferred, deferred_value);
    verifier::verify_execution(&bytecode, &statement.0, &execution).ok()?;
    Some(())
}

#[cfg(any(test, target_arch = "wasm32"))]
pub fn take_scalar(input: &[u8]) -> Option<(E, &[u8])> {
    let (bytes, rest) = input.split_first_chunk::<16>()?;
    Some((deserialize_scalar(bytes), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_claim_layouts_fail_before_proof_parsing() {
        let mut claims = [0; 128];
        assert!(!valid_claims(&claims));
        claims[127] = 1;
        assert!(valid_claims(&claims));
        assert!(!valid_claims(&claims[1..]));
        assert!(verify(&claims, &[]).is_none());
    }
}
