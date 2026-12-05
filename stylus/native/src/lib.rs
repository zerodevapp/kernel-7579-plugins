#![forbid(unsafe_code)]

//! Wallet primitives and a bounded leanVM protocol-v2 proof worker for the ERC-4337 profile.
//! Domain separation and UserOperation hashing belong to the caller.

use std::sync::OnceLock;
use std::time::Instant;

use lean_vm::lean_sphincs::{self, LeanSphincsPublicKey, LeanSphincsSignature};
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims};
use serde::Serialize;
use thiserror::Error;
use zeroize::Zeroizing;

pub const KEY_BYTES: usize = lean_sphincs::PUB_KEY_SIZE;
pub const DIGEST_BYTES: usize = lean_sphincs::MESSAGE_LEN;
pub const SEED_BYTES: usize = lean_sphincs::SECRET_KEY_LEN;
pub const SIGNATURE_BYTES: usize = lean_sphincs::SIG_SIZE;
pub const CLAIM_BYTES: usize = KEY_BYTES + DIGEST_BYTES;
pub const MAX_BATCH: usize = 256;
pub const MAX_PROOF_BYTES: usize = 1024 * 1024;
pub const MAX_CHILDREN: usize = lean_vm::MAX_RECURSIONS;
pub const MAX_THREADS: usize = 32;
pub const PROOF_PROTOCOL_VERSION: u32 = lean_vm::PROTOCOL_VERSION;

// The pinned guest has 2^23 stacked bytecode entries. Even leaf proofs carry this point.
const DEFERRED_POINT_COORDINATES: usize = 23;
const AGGREGATE_PREFIX_BYTES: usize = 8 + 16 * DEFERRED_POINT_COORDINATES;
const MIN_VERIFIER_ENCODING_BYTES: usize = 8;

const _: () = assert!(KEY_BYTES == 32 && DIGEST_BYTES == 32 && SEED_BYTES == 32);
const _: () = assert!(SIGNATURE_BYTES == 7_740 && PROOF_PROTOCOL_VERSION == 2);

#[derive(Debug, Error)]
pub enum Error {
    #[error("the OS failed to supply cryptographic entropy")]
    Entropy,
    #[error("batch must contain between 1 and {MAX_BATCH} claims")]
    BatchSize,
    #[error("cannot combine more than {MAX_CHILDREN} child proofs")]
    ChildCount,
    #[error("claim data must contain distinct, strictly sorted 64-byte records")]
    ClaimsEncoding,
    #[error("duplicate public-key and digest pair")]
    DuplicateClaim,
    #[error("signature {index} failed native verification")]
    InvalidSignature { index: usize },
    #[error("child proof {index} failed native verification")]
    InvalidChild { index: usize },
    #[error("thread count must be between 1 and {MAX_THREADS}")]
    ThreadCount,
    #[error("worker is already initialized with {threads} threads")]
    ThreadConfiguration { threads: usize },
    #[error(
        "log inverse rate must be between {} and {}",
        lean_vm::MIN_LOG_INV_RATE,
        lean_vm::MAX_LOG_INV_RATE
    )]
    LogInverseRate,
    #[error("upstream leanVM proving failed: {0}")]
    Proving(#[from] lean_vm::AggregateError),
    #[error("prover output did not match the requested claims and proof limits")]
    ProverOutput,
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Entropy => "entropy_unavailable",
            Self::BatchSize => "batch_size",
            Self::ChildCount => "child_count",
            Self::ClaimsEncoding => "invalid_claims",
            Self::DuplicateClaim => "duplicate_claim",
            Self::InvalidSignature { .. } => "invalid_signature",
            Self::InvalidChild { .. } => "invalid_child",
            Self::ThreadCount | Self::ThreadConfiguration { .. } => "thread_configuration",
            Self::LogInverseRate => "log_inverse_rate",
            Self::Proving(_) | Self::ProverOutput => "prover_failed",
        }
    }

    pub fn index(&self) -> Option<usize> {
        match self {
            Self::InvalidSignature { index } | Self::InvalidChild { index } => Some(*index),
            _ => None,
        }
    }
}

/// A signer seed whose owned storage is erased on drop. Keep it local to the wallet.
pub struct SecretSeed(Zeroizing<[u8; SEED_BYTES]>);

impl SecretSeed {
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; SEED_BYTES]);
        getrandom::fill(seed.as_mut()).map_err(|_| Error::Entropy)?;
        Ok(Self(seed))
    }

    pub fn from_bytes(bytes: [u8; SEED_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_protected_bytes(bytes: Zeroizing<[u8; SEED_BYTES]>) -> Self {
        Self(bytes)
    }

    /// For transfer to the wallet's local key store.
    pub fn expose_bytes(&self) -> &[u8; SEED_BYTES] {
        &self.0
    }

    pub fn public_key(&self) -> [u8; KEY_BYTES] {
        lean_sphincs::key_gen(&self.0).to_bytes()
    }

    pub fn sign(&self, digest: &[u8; DIGEST_BYTES]) -> [u8; SIGNATURE_BYTES] {
        lean_sphincs::sign(&self.0, digest).to_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Claim {
    pub public_key: [u8; KEY_BYTES],
    pub digest: [u8; DIGEST_BYTES],
}

impl Claim {
    fn upstream(self) -> lean_vm::LeanSphincsClaim {
        (
            LeanSphincsPublicKey::from_bytes(&self.public_key),
            self.digest,
        )
    }
}

#[derive(Clone)]
pub struct SignedClaim {
    pub claim: Claim,
    pub signature: Box<[u8; SIGNATURE_BYTES]>,
}

pub fn verify_signature(claim: &Claim, signature: &[u8]) -> bool {
    let Ok(bytes) = <&[u8; SIGNATURE_BYTES]>::try_from(signature) else {
        return false;
    };
    let (key, digest) = claim.upstream();
    lean_sphincs::verify(&key, &digest, &LeanSphincsSignature::from_bytes(bytes))
}

/// Input indices for signatures that failed verification. The batch bound applies here too.
pub fn invalid_signatures(signatures: &[SignedClaim]) -> Result<Vec<usize>, Error> {
    check_batch_size(signatures.len())?;
    Ok(signatures
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            (!verify_signature(&entry.claim, &entry.signature[..])).then_some(index)
        })
        .collect())
}

/// Canonical public inputs for the pinned upstream guest.
#[derive(Debug, PartialEq, Eq)]
pub struct Claims(Vec<Claim>);

impl Claims {
    pub fn sorted(mut claims: Vec<Claim>) -> Result<Self, Error> {
        check_batch_size(claims.len())?;
        claims.sort_unstable();
        if claims.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::DuplicateClaim);
        }
        Ok(Self(claims))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if !bytes.len().is_multiple_of(CLAIM_BYTES) {
            return Err(Error::ClaimsEncoding);
        }
        check_batch_size(bytes.len() / CLAIM_BYTES)?;
        let claims: Vec<_> = bytes
            .as_chunks::<CLAIM_BYTES>()
            .0
            .iter()
            .map(|record| {
                let (public_key, digest) = record.split_at(KEY_BYTES);
                Claim {
                    public_key: public_key.try_into().expect("fixed public-key field"),
                    digest: digest.try_into().expect("fixed digest field"),
                }
            })
            .collect();
        if !claims.is_sorted_by(|a, b| a < b) {
            return Err(Error::ClaimsEncoding);
        }
        Ok(Self(claims))
    }

    pub fn as_slice(&self) -> &[Claim] {
        &self.0
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.0.len() * CLAIM_BYTES);
        for claim in &self.0 {
            bytes.extend_from_slice(&claim.public_key);
            bytes.extend_from_slice(&claim.digest);
        }
        bytes
    }

    fn upstream(&self) -> AggregateClaims {
        AggregateClaims {
            lean_sphincs: self.0.iter().copied().map(Claim::upstream).collect(),
            ..AggregateClaims::default()
        }
    }
}

fn check_batch_size(count: usize) -> Result<(), Error> {
    if (1..=MAX_BATCH).contains(&count) {
        Ok(())
    } else {
        Err(Error::BatchSize)
    }
}

fn decode_proof(proof: &[u8]) -> Option<AggregateProof> {
    let min_bytes = AGGREGATE_PREFIX_BYTES + MIN_VERIFIER_ENCODING_BYTES;
    if !(min_bytes..=MAX_PROOF_BYTES).contains(&proof.len())
        || proof[..8] != (DEFERRED_POINT_COORDINATES as u64).to_le_bytes()
    {
        return None;
    }
    AggregateProof::from_bytes(proof)
}

pub fn verify_proof(claims: &[u8], proof: &[u8]) -> bool {
    let Ok(claims) = Claims::from_bytes(claims) else {
        return false;
    };
    decode_proof(proof).is_some_and(|proof| proof.verify(&claims.upstream()))
}

pub struct ChildProof<'a> {
    pub claims: &'a [u8],
    pub proof: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct ProverConfig {
    pub threads: usize,
    pub log_inv_rate: usize,
}

impl Default for ProverConfig {
    fn default() -> Self {
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            threads: threads.min(8),
            log_inv_rate: lean_vm::MIN_LOG_INV_RATE,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofMetrics {
    pub claim_count: usize,
    pub raw_signature_count: usize,
    pub child_count: usize,
    pub threads: usize,
    pub log_inv_rate: usize,
    pub proof_bytes: usize,
    pub input_validation_ms: f64,
    pub setup_ms: f64,
    pub prove_ms: f64,
    pub verify_ms: f64,
}

#[derive(Debug)]
pub struct ProvedBatch {
    pub claims: Vec<u8>,
    pub proof: Vec<u8>,
    pub metrics: ProofMetrics,
}

/// Uses one process-wide upstream prover pool. Use one process per concurrent job for isolation.
/// The native call is synchronous. A caller can terminate a CLI worker to cancel all its work.
pub fn prove(
    signatures: &[SignedClaim],
    children: &[ChildProof<'_>],
    config: ProverConfig,
) -> Result<ProvedBatch, Error> {
    let input_validation_start = Instant::now();
    if !(1..=MAX_THREADS).contains(&config.threads) {
        return Err(Error::ThreadCount);
    }
    if !(lean_vm::MIN_LOG_INV_RATE..=lean_vm::MAX_LOG_INV_RATE).contains(&config.log_inv_rate) {
        return Err(Error::LogInverseRate);
    }
    if children.len() > MAX_CHILDREN {
        return Err(Error::ChildCount);
    }
    if signatures.len() > MAX_BATCH {
        return Err(Error::BatchSize);
    }

    let child_claims: Vec<_> = children
        .iter()
        .enumerate()
        .map(|(index, child)| {
            Claims::from_bytes(child.claims).map_err(|_| Error::InvalidChild { index })
        })
        .collect::<Result<_, Error>>()?;
    let claim_count = signatures.len()
        + child_claims
            .iter()
            .map(|claims| claims.as_slice().len())
            .sum::<usize>();
    check_batch_size(claim_count)?;
    let expected = Claims::sorted(
        signatures
            .iter()
            .map(|entry| entry.claim)
            .chain(
                child_claims
                    .iter()
                    .flat_map(|claims| claims.as_slice().iter().copied()),
            )
            .collect(),
    )?;

    let raw: Vec<_> = signatures
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let (key, digest) = entry.claim.upstream();
            let signature = LeanSphincsSignature::from_bytes(&entry.signature);
            if !lean_sphincs::verify(&key, &digest, &signature) {
                return Err(Error::InvalidSignature { index });
            }
            Ok((key, digest, signature))
        })
        .collect::<Result<_, Error>>()?;
    let verified_children: Vec<_> = child_claims
        .iter()
        .zip(children)
        .enumerate()
        .map(|(index, (claims, child))| {
            let claims = claims.upstream();
            let proof = decode_proof(child.proof)
                .filter(|proof| proof.verify(&claims))
                .ok_or(Error::InvalidChild { index })?;
            Ok((claims, proof))
        })
        .collect::<Result<_, Error>>()?;
    let input_validation_ms = milliseconds(input_validation_start);

    let setup_start = Instant::now();
    static THREADS: OnceLock<usize> = OnceLock::new();
    let threads = *THREADS.get_or_init(|| {
        lean_vm::setup(config.threads);
        config.threads
    });
    if threads != config.threads {
        return Err(Error::ThreadConfiguration { threads });
    }
    let setup_ms = milliseconds(setup_start);

    let prove_start = Instant::now();
    let expected_upstream = expected.upstream();
    let (actual, proof) = lean_vm::aggregate(
        &verified_children,
        vec![],
        raw,
        None,
        OutputClaims::Only(&expected_upstream),
        config.log_inv_rate,
    )?;
    let claims = expected.to_bytes();
    let proof = proof.to_bytes();
    let prove_ms = milliseconds(prove_start);

    let verify_start = Instant::now();
    if actual != expected_upstream || !verify_proof(&claims, &proof) {
        return Err(Error::ProverOutput);
    }
    let verify_ms = milliseconds(verify_start);

    Ok(ProvedBatch {
        metrics: ProofMetrics {
            claim_count,
            raw_signature_count: signatures.len(),
            child_count: children.len(),
            threads,
            log_inv_rate: config.log_inv_rate,
            proof_bytes: proof.len(),
            input_validation_ms,
            setup_ms,
            prove_ms,
            verify_ms,
        },
        claims,
        proof,
    })
}

fn milliseconds(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}
