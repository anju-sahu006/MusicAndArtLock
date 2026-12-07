use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

pub const DTV_MAGIC: &[u8; 4] = b"DTV1";
pub const CHUNK_SIZE_BYTES: usize = 65_536; // 64 KiB authenticated chunks

#[derive(Debug, Error)]
pub enum StreamCipherError {
    #[error("Chunk encryption failed")]
    EncryptFailed,
    #[error("Chunk decryption or authentication tag verification failed")]
    DecryptFailed,
}

/// Derives a unique 192-bit XChaCha20 nonce per chunk index + file UUID
/// so chunk reordering or cross-file splicing is cryptographically impossible.
fn derive_chunk_nonce(file_id: &[u8; 16], chunk_index: u64) -> [u8; 24] {
    let hk = Hkdf::<Sha256>::new(Some(file_id), &chunk_index.to_le_bytes());
    let mut nonce = [0u8; 24];
    hk.expand(b"DTV1_CHUNK_NONCE", &mut nonce)
        .expect("24-byte HKDF expansion is always valid");
    nonce
}

pub fn encrypt_chunk(
    fek: &Zeroizing<[u8; 32]>,
    file_id: &[u8; 16],
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, StreamCipherError> {
    let cipher = XChaCha20Poly1305::new(fek.as_ref().into());
    let nonce_bytes = derive_chunk_nonce(file_id, chunk_index);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let mut aad = Vec::with_capacity(28);
    aad.extend_from_slice(DTV_MAGIC);
    aad.extend_from_slice(file_id);
    aad.extend_from_slice(&chunk_index.to_le_bytes());

    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad: &aad })
        .map_err(|_| StreamCipherError::EncryptFailed)
}

pub fn decrypt_chunk(
    fek: &Zeroizing<[u8; 32]>,
    file_id: &[u8; 16],
    chunk_index: u64,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StreamCipherError> {
    let cipher = XChaCha20Poly1305::new(fek.as_ref().into());
    let nonce_bytes = derive_chunk_nonce(file_id, chunk_index);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let mut aad = Vec::with_capacity(28);
    aad.extend_from_slice(DTV_MAGIC);
    aad.extend_from_slice(file_id);
    aad.extend_from_slice(&chunk_index.to_le_bytes());

    let plain = cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad: &aad })
        .map_err(|_| StreamCipherError::DecryptFailed)?;
    Ok(Zeroizing::new(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_encryption_detects_tampering_and_reordering() {
        let fek = Zeroizing::new([0x55u8; 32]);
        let file_id = [0x11u8; 16];
        let payload = b"Sensitive portrait raw bytes";

        let mut ct = encrypt_chunk(&fek, &file_id, 0, payload).unwrap();
        let pt = decrypt_chunk(&fek, &file_id, 0, &ct).unwrap();
        assert_eq!(pt.as_slice(), payload);

        // Wrong chunk index (reordering attack) must fail
        assert!(decrypt_chunk(&fek, &file_id, 1, &ct).is_err());

        // Single bit flip must fail Poly1305 tag verification
        ct[0] ^= 0x01;
        assert!(decrypt_chunk(&fek, &file_id, 0, &ct).is_err());
    }
}
