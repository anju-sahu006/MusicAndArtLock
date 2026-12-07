use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum KdfError {
    #[error("Argon2id key derivation failed")]
    Argon2Failed,
    #[error("HKDF expansion failed")]
    HkdfFailed,
}

/// Generates a 16-byte CSPRNG salt.
pub fn generate_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

/// Derives a 256-bit key from a password or PIN using Argon2id
/// (64 MiB memory, 3 iterations, 1 lane).
pub fn derive_key_argon2id(
    secret: &[u8],
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, KdfError> {
    let params = Params::new(65_536, 3, 1, Some(32)).map_err(|_| KdfError::Argon2Failed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(secret, salt, output.as_mut())
        .map_err(|_| KdfError::Argon2Failed)?;
    Ok(output)
}

/// Derives a 256-bit domain-separated key from high-entropy input key material
/// (e.g., 24-character Recovery Key or OS Hardware Key) via HKDF-SHA256.
pub fn derive_key_hkdf(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KdfError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .map_err(|_| KdfError::HkdfFailed)?;
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_is_deterministic_for_same_salt_and_secret() {
        let salt = [7u8; 16];
        let k1 = derive_key_argon2id(b"correct horse battery staple", &salt).unwrap();
        let k2 = derive_key_argon2id(b"correct horse battery staple", &salt).unwrap();
        let k3 = derive_key_argon2id(b"different secret", &salt).unwrap();
        assert_eq!(&*k1, &*k2);
        assert_ne!(&*k1, &*k3);
    }

    #[test]
    fn hkdf_domain_separation_produces_distinct_keys() {
        let ikm = [42u8; 32];
        let salt = [9u8; 16];
        let k_recovery = derive_key_hkdf(&ikm, &salt, b"drawtune-slot-recovery-v1").unwrap();
        let k_template = derive_key_hkdf(&ikm, &salt, b"drawtune-template-key-v1").unwrap();
        assert_ne!(&*k_recovery, &*k_template);
    }
}
