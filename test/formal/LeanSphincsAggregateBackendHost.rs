#[cfg(test)]
mod native_claim_binding {
    use super::{valid_claims, verify};
    use std::{env, fs, path::PathBuf};

    #[test]
    fn real_two_claim_proof_is_bound_to_the_statement() {
        let path = PathBuf::from(env::var_os("LEAN_SPHINCS_HOST_TEST_VECTORS").unwrap());
        let claims = fs::read(path.join("claims.bin")).unwrap();
        let proof = fs::read(path.join("proof.bin")).unwrap();
        assert_eq!(claims.len(), 128);
        assert!(valid_claims(&claims));
        assert!(verify(&claims, &proof).is_some());

        let mut other_digest = claims.clone();
        other_digest[63] ^= 1;
        assert!(valid_claims(&other_digest));
        assert!(verify(&other_digest, &proof).is_none());

        let mut other_key = claims.clone();
        other_key[31] ^= 1;
        assert!(valid_claims(&other_key));
        assert!(verify(&other_key, &proof).is_none());
        assert!(verify(&claims[..64], &proof).is_none());
        assert!(verify(&[&claims[64..], &claims[..64]].concat(), &proof).is_none());

        let mut other_proof = proof.clone();
        *other_proof.last_mut().unwrap() ^= 1;
        assert!(verify(&claims, &other_proof).is_none());
    }
}
