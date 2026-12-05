// SPDX-License-Identifier: MIT OR Apache-2.0
use primitives::{
    field::{F64, F128},
    transcript::ProverState,
};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, BufWriter, Read, Write},
};
use verifier::{E, keccak_hash};

#[path = "../../aggregate-verifier/src/statement.rs"]
mod statement;
use statement::*;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("export") => export_guest(args.next().ok_or("provide output path")?),
        Some("commitment") => {
            let program = aggregation::unified_guest();
            let words = verified_stack(
                program.stacked_bytecode(),
                program.bytecode().fiat_shamir_iv(),
            )?;
            let mut transcript = ProverState::new([0; 4], [0; 4]);
            pcs::commit(&mut transcript, &words, LOG_GUEST_WORDS, LOG_INVERSE_RATE);
            println!("0x{}", hex::encode(root(&transcript.into_proof())));
            Ok(())
        }
        Some("augment") => {
            let data: Value = serde_json::from_reader(
                io::stdin()
                    .lock()
                    .take((MAX_PROOF_BYTES * 2 + 64_000) as u64),
            )?;
            let claims = decode_field(&data, "claims")?;
            let native = decode_field(&data, "proof")?;
            let envelope = augment(&claims, &native)?;
            println!(
                "{}",
                json!({
                    "claims": format!("0x{}", hex::encode(claims)),
                    "proof": format!("0x{}", hex::encode(&envelope)),
                    "nativeBytes": native.len(),
                    "proofBytes": envelope.len(),
                }),
            );
            Ok(())
        }
        _ => {
            Err("usage: lean-sphincs-stylus-guest-export {export OUTPUT|commitment|augment}".into())
        }
    }
}

fn decode_field(data: &Value, field: &str) -> Result<Vec<u8>> {
    let value = data[field].as_str().ok_or("expected hex JSON field")?;
    Ok(hex::decode(
        value.strip_prefix("0x").ok_or("missing hex prefix")?,
    )?)
}

fn export_guest(path: std::ffi::OsString) -> Result<()> {
    let program = aggregation::unified_guest();
    let mut out = BufWriter::new(File::create(path)?);
    out.write_all(&program.bytecode().fiat_shamir_iv())?;
    for value in program.stacked_bytecode() {
        out.write_all(&value.to_le_bytes())?;
    }
    out.flush()?;
    Ok(())
}

fn verified_stack(stack: &[u64], iv: [u8; 32]) -> Result<Vec<F64>> {
    if stack.len() != 1 << LOG_GUEST_WORDS || stack[0] != 0 || iv != GUEST_IV {
        return Err("upstream guest does not match the pinned transport profile".into());
    }
    Ok(stack.iter().copied().map(F64).collect())
}

fn root(proof: &upstream_verifier::Proof) -> [u8; 32] {
    upstream_verifier::Digest::from_halves(proof.stream[0], proof.stream[1]).0
}

fn augment(claims: &[u8], native: &[u8]) -> Result<Vec<u8>> {
    if native.len() > MAX_PROOF_BYTES || !valid_claims(claims) {
        return Err("proof or claim limits exceeded".into());
    }
    let program = aggregation::unified_guest();
    let bytecode = program.bytecode();
    let stack = verified_stack(program.stacked_bytecode(), bytecode.fiat_shamir_iv())?;

    let (deferred, execution) = split_native_proof(native).ok_or("wrong native proof prefix")?;
    let execution =
        upstream_verifier::Proof::from_bytes(execution).ok_or("wrong native execution proof")?;
    let deferred_native = deferred.map(|x| upstream_verifier::E::new(x.c0, x.c1));
    let deferred_value = bytecode
        .evaluate(&deferred_native)
        .map_err(|e| e.to_string())?;
    let deferred_value = E::new(deferred_value.c0, deferred_value.c1);
    let public = aggregate_statement(claims, &deferred, deferred_value);
    let summary = upstream_verifier::verify_execution(bytecode, &public.0, &execution)
        .map_err(|e| format!("invalid native aggregate proof: {e}"))?;
    let opened = bytecode
        .evaluate(&summary.bytecode_point)
        .map_err(|e| e.to_string())?;
    let bus_value = E::new(opened.c0, opened.c1);
    let bus_point: Vec<_> = summary
        .bytecode_point
        .iter()
        .map(|x| E::new(x.c0, x.c1))
        .collect();

    let mut openings: Vec<(&[E], E)> = vec![(&bus_point, bus_value)];
    if deferred.iter().any(|coordinate| *coordinate != E::ZERO) {
        openings.push((&deferred, deferred_value));
    }
    let iv = keccak_hash(BYTECODE_OPENING_IV);
    let mut transcript = ProverState::new(iv.words(), opening_statement(&openings).words());
    let committed = pcs::commit(&mut transcript, &stack, LOG_GUEST_WORDS, LOG_INVERSE_RATE);
    let point_claims: Vec<_> = openings
        .iter()
        .map(|(point, _)| pcs::StackClaim {
            offset: 0,
            low_point: point.iter().map(|x| F128::new(x.c0, x.c1)).collect(),
        })
        .collect();
    let rings = pcs::RingSwitchOpen {
        offset: 0,
        points: vec![],
    };
    pcs::open(&mut transcript, committed, stack, &point_claims, &rings);
    let opening_proof = transcript.into_proof();
    if root(&opening_proof) != GUEST_WHIR_ROOT {
        return Err(
            "upstream proof commitment does not match the verifier's pinned guest root".into(),
        );
    }
    let opening_proof = opening_proof.to_bytes();
    let decoded = verifier::Proof::from_bytes(&opening_proof).ok_or("opening proof decoding")?;
    verify_openings(&openings, &decoded)
        .map_err(|e| format!("local WHIR opening verification failed: {e}"))?;

    let mut envelope = Vec::new();
    envelope.extend(OPENING_ENVELOPE);
    envelope.extend(u32::try_from(native.len())?.to_le_bytes());
    envelope.extend(native);
    envelope.extend(bus_point.into_iter().flat_map(serialize_scalar));
    envelope.extend(serialize_scalar(bus_value));
    envelope.extend(serialize_scalar(deferred_value));
    envelope.extend(opening_proof);
    if envelope.len() > MAX_PROOF_BYTES {
        return Err("combined proof exceeds verifier limit".into());
    }
    Ok(envelope)
}
