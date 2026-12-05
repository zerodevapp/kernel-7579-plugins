#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use sphincs_aa_native::{
    self as native, CLAIM_BYTES, ChildProof, Claim, DIGEST_BYTES, KEY_BYTES, MAX_BATCH,
    MAX_CHILDREN, MAX_PROOF_BYTES, ProvedBatch, ProverConfig, SEED_BYTES, SIGNATURE_BYTES,
    SecretSeed, SignedClaim,
};
use zeroize::Zeroizing;

const SIGNATURE_JSON_LIMIT: usize = 2 * (KEY_BYTES + DIGEST_BYTES + SIGNATURE_BYTES) + 256;
const CHILD_JSON_LIMIT: usize = 2 * (MAX_BATCH * CLAIM_BYTES + MAX_PROOF_BYTES) + 256;

#[derive(Serialize)]
struct Failure {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    index: Option<usize>,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            index: None,
        }
    }

    fn hex(field: &'static str) -> Self {
        Self::new("invalid_hex", format!("invalid length or hex in {field}"))
    }

    fn at(mut self, index: usize) -> Self {
        self.index = Some(index);
        self
    }
}

impl From<native::Error> for Failure {
    fn from(error: native::Error) -> Self {
        Self {
            code: error.code(),
            message: error.to_string(),
            index: error.index(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedRequest<'a> {
    seed: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignRequest<'a> {
    seed: &'a str,
    digest: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignatureRequest<'a> {
    public_key: &'a str,
    digest: &'a str,
    signature: &'a str,
}

impl SignatureRequest<'_> {
    fn claim(&self) -> Result<Claim, Failure> {
        Ok(Claim {
            public_key: fixed_hex(self.public_key, "publicKey")?,
            digest: fixed_hex(self.digest, "digest")?,
        })
    }

    fn decode(&self) -> Result<SignedClaim, Failure> {
        let claim = self.claim()?;
        let signature = sized_hex(self.signature, SIGNATURE_BYTES, "signature")?
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Failure::hex("signature"))?;
        Ok(SignedClaim { claim, signature })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequest<'a> {
    #[serde(borrow)]
    signatures: Vec<SignatureRequest<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofRequest<'a> {
    claims: &'a str,
    proof: &'a str,
}

impl ProofRequest<'_> {
    fn decode(&self) -> Result<(Vec<u8>, Vec<u8>), Failure> {
        Ok((
            sized_hex(self.claims, CLAIM_BYTES * MAX_BATCH, "claims")?,
            sized_hex(self.proof, MAX_PROOF_BYTES, "proof")?,
        ))
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProveRequest<'a> {
    #[serde(borrow, default)]
    children: Vec<ProofRequest<'a>>,
    #[serde(borrow, default)]
    signatures: Vec<SignatureRequest<'a>>,
    threads: Option<usize>,
    log_inv_rate: Option<usize>,
}

fn main() -> ExitCode {
    if let Err(error) = run() {
        let _ = emit(&serde_json::json!({ "error": error }));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<(), Failure> {
    let command = std::env::args_os()
        .nth(1)
        .and_then(|command| command.into_string().ok())
        .unwrap_or_default();
    let max_bytes = match command.as_str() {
        "keygen" | "public-key" | "sign" => 4 * 1024,
        "verify" => SIGNATURE_JSON_LIMIT,
        "prove" | "verify-batch" => MAX_BATCH * SIGNATURE_JSON_LIMIT + 1024,
        "verify-proof" => CHILD_JSON_LIMIT,
        "recurse" => MAX_CHILDREN * CHILD_JSON_LIMIT + MAX_BATCH * SIGNATURE_JSON_LIMIT + 1024,
        _ => {
            return Err(Failure::new(
                "unknown_command",
                "expected keygen, public-key, sign, verify, verify-batch, prove, verify-proof or recurse",
            ));
        }
    };
    if std::env::args_os().len() != 2 {
        return Err(Failure::new(
            "unexpected_argument",
            "pass the JSON request on stdin",
        ));
    }
    let mut input = Zeroizing::new(Vec::with_capacity((max_bytes + 1).min(4 * 1024 + 1)));
    io::stdin()
        .lock()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|_| Failure::new("input_error", "could not read stdin"))?;
    if input.len() > max_bytes {
        return Err(Failure::new(
            "input_too_large",
            "JSON request exceeds the byte limit",
        ));
    }

    let input = std::str::from_utf8(&input)
        .map_err(|_| Failure::new("invalid_request", "JSON request must be UTF-8"))?;

    match command.as_str() {
        "keygen" => {
            let _: Empty = request(input)?;
            emit_key(SecretSeed::generate()?)
        }
        "public-key" => {
            let request: SeedRequest<'_> = request(input)?;
            let seed = decode_seed(request.seed)?;
            emit(&serde_json::json!({ "publicKey": output_hex(&seed.public_key()) }))
        }
        "sign" => {
            let request: SignRequest<'_> = request(input)?;
            let seed = decode_seed(request.seed)?;
            let digest = fixed_hex::<DIGEST_BYTES>(request.digest, "digest")?;
            emit(&serde_json::json!({ "signature": output_hex(&seed.sign(&digest)) }))
        }
        "verify" => {
            let request: SignatureRequest<'_> = request(input)?;
            let valid = request
                .decode()
                .is_ok_and(|entry| native::verify_signature(&entry.claim, &entry.signature[..]));
            emit(&serde_json::json!({ "valid": valid }))
        }
        "verify-batch" => {
            let request: BatchRequest<'_> = request(input)?;
            let invalid_indices =
                native::invalid_signatures(&decode_signatures(&request.signatures)?)?;
            emit(&serde_json::json!({
                "valid": invalid_indices.is_empty(),
                "invalidIndices": invalid_indices
            }))
        }
        "prove" | "recurse" => {
            let request: ProveRequest<'_> = request(input)?;
            if command == "prove" && !request.children.is_empty() {
                return Err(Failure::new(
                    "invalid_request",
                    "use recurse for child proofs",
                ));
            }
            emit_batch(prove(&request)?)
        }
        "verify-proof" => {
            let request: ProofRequest<'_> = request(input)?;
            let valid = request
                .decode()
                .is_ok_and(|(claims, proof)| native::verify_proof(&claims, &proof));
            emit(&serde_json::json!({ "valid": valid }))
        }
        _ => unreachable!("command name was checked before reading"),
    }
}

fn prove(input: &ProveRequest<'_>) -> Result<ProvedBatch, Failure> {
    if input.children.len() > MAX_CHILDREN {
        return Err(native::Error::ChildCount.into());
    }
    let children: Vec<_> = input
        .children
        .iter()
        .enumerate()
        .map(|(index, child)| child.decode().map_err(|error| error.at(index)))
        .collect::<Result<_, _>>()?;
    let children: Vec<_> = children
        .iter()
        .map(|(claims, proof)| ChildProof { claims, proof })
        .collect();
    let signatures = decode_signatures(&input.signatures)?;
    let defaults = ProverConfig::default();
    let config = ProverConfig {
        threads: input.threads.unwrap_or(defaults.threads),
        log_inv_rate: input.log_inv_rate.unwrap_or(defaults.log_inv_rate),
    };
    Ok(native::prove(&signatures, &children, config)?)
}

fn request<'a, T: Deserialize<'a>>(input: &'a str) -> Result<T, Failure> {
    // Avoid serde error excerpts that may contain input material.
    serde_json::from_str(input)
        .map_err(|_| Failure::new("invalid_request", "invalid JSON request schema"))
}

fn emit<T: Serialize>(response: &T) -> Result<(), Failure> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, response)
        .map_err(|_| Failure::new("output_error", "could not write JSON response"))?;
    out.write_all(b"\n")
        .and_then(|_| out.flush())
        .map_err(|_| Failure::new("output_error", "could not write JSON response"))
}

fn emit_key(seed: SecretSeed) -> Result<(), Failure> {
    let mut seed_hex = Zeroizing::new([b'0'; 2 + 2 * SEED_BYTES]);
    seed_hex[1] = b'x';
    hex::encode_to_slice(seed.expose_bytes(), &mut seed_hex[2..]).expect("fixed seed hex length");
    let seed_hex = std::str::from_utf8(&seed_hex[..]).expect("hex is ASCII");
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct KeyResponse<'a> {
        seed: &'a str,
        public_key: String,
    }
    emit(&KeyResponse {
        seed: seed_hex,
        public_key: output_hex(&seed.public_key()),
    })
}

fn emit_batch(batch: ProvedBatch) -> Result<(), Failure> {
    emit(&serde_json::json!({
        "claims": output_hex(&batch.claims),
        "proof": output_hex(&batch.proof),
        "metrics": batch.metrics
    }))
}

fn output_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn sized_hex(input: &str, max: usize, field: &'static str) -> Result<Vec<u8>, Failure> {
    let raw = input
        .strip_prefix("0x")
        .ok_or_else(|| Failure::hex(field))?;
    if raw.len() > 2 * max {
        return Err(Failure::hex(field));
    }
    hex::decode(raw).map_err(|_| Failure::hex(field))
}

fn decode_into(input: &str, bytes: &mut [u8], field: &'static str) -> Result<(), Failure> {
    let raw = input
        .strip_prefix("0x")
        .ok_or_else(|| Failure::hex(field))?;
    hex::decode_to_slice(raw, bytes).map_err(|_| Failure::hex(field))
}

fn fixed_hex<const N: usize>(input: &str, field: &'static str) -> Result<[u8; N], Failure> {
    let mut bytes = [0; N];
    decode_into(input, &mut bytes, field)?;
    Ok(bytes)
}

fn decode_seed(input: &str) -> Result<SecretSeed, Failure> {
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    decode_into(input, seed.as_mut(), "seed")?;
    Ok(SecretSeed::from_protected_bytes(seed))
}

fn decode_signatures(requests: &[SignatureRequest<'_>]) -> Result<Vec<SignedClaim>, Failure> {
    if requests.len() > MAX_BATCH {
        return Err(native::Error::BatchSize.into());
    }
    requests
        .iter()
        .enumerate()
        .map(|(index, request)| request.decode().map_err(|error| error.at(index)))
        .collect()
}
