use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::stream_cipher::{
    decrypt_chunk, encrypt_chunk, CHUNK_SIZE_BYTES, DTV_MAGIC,
};

#[derive(Debug, Error)]
pub enum FileOpsError {
    #[error("Filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Metadata encryption failed")]
    MetadataEncrypt,
    #[error("Metadata decryption failed")]
    MetadataDecrypt,
    #[error("Invalid or corrupted .dtv vault container")]
    InvalidContainer,
    #[error("FEK key wrap or unwrap failed")]
    FekWrap,
    #[error("Chunk encryption or authentication failed")]
    StreamCipher(#[from] crate::crypto::stream_cipher::StreamCipherError),
}

pub struct EncryptedImportResult {
    pub blob_uuid: String,
    pub original_size_bytes: usize,
    pub encrypted_size_bytes: u64,
    pub sha256_plaintext_hex: String,
}

pub fn generate_hex_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes_to_hex(&bytes)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Encrypts sensitive metadata strings (filenames, original paths) under VMK.
pub fn encrypt_metadata_string(
    vmk: &Zeroizing<[u8; 32]>,
    context_aad: &[u8],
    plaintext: &str,
) -> Result<String, FileOpsError> {
    let cipher = XChaCha20Poly1305::new(vmk.as_ref().into());
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: context_aad,
            },
        )
        .map_err(|_| FileOpsError::MetadataEncrypt)?;

    let mut combined = Vec::with_capacity(24 + ct.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ct);
    Ok(bytes_to_hex(&combined))
}

/// Decrypts metadata strings previously encrypted under VMK.
pub fn decrypt_metadata_string(
    vmk: &Zeroizing<[u8; 32]>,
    context_aad: &[u8],
    hex_payload: &str,
) -> Result<String, FileOpsError> {
    let raw = hex_to_bytes(hex_payload).map_err(|_| FileOpsError::MetadataDecrypt)?;
    if raw.len() < 24 {
        return Err(FileOpsError::MetadataDecrypt);
    }
    let (nonce_bytes, ct) = raw.split_at(24);
    let cipher = XChaCha20Poly1305::new(vmk.as_ref().into());
    let nonce = XNonce::from_slice(nonce_bytes);

    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ct,
                aad: context_aad,
            },
        )
        .map_err(|_| FileOpsError::MetadataDecrypt)?;

    String::from_utf8(pt).map_err(|_| FileOpsError::MetadataDecrypt)
}

pub fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, ()> {
    if hex.len() % 2 != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let s = std::str::from_utf8(&bytes[i..i + 2]).map_err(|_| ())?;
        let val = u8::from_str_radix(s, 16).map_err(|_| ())?;
        out.push(val);
    }
    Ok(out)
}

/// Atomically encrypts raw file bytes into `<vault_dir>/<blob_uuid>.dtv`
/// using per-file FEK wrapped under VMK and 64 KiB authenticated chunks.
pub fn encrypt_bytes_to_vault_blob(
    vault_dir: &Path,
    vmk: &Zeroizing<[u8; 32]>,
    plaintext: &[u8],
) -> Result<EncryptedImportResult, FileOpsError> {
    fs::create_dir_all(vault_dir)?;

    let mut file_id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut file_id);
    let blob_uuid = bytes_to_hex(&file_id);

    let mut fek = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(fek.as_mut());

    // Wrap FEK under VMK
    let cipher = XChaCha20Poly1305::new(vmk.as_ref().into());
    let mut fek_nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut fek_nonce);
    let wrapped_fek = cipher
        .encrypt(
            XNonce::from_slice(&fek_nonce),
            Payload {
                msg: fek.as_ref(),
                aad: &file_id,
            },
        )
        .map_err(|_| FileOpsError::FekWrap)?;

    // Plaintext integrity digest
    let mut hasher = Sha256::new();
    hasher.update(plaintext);
    let sha256_plaintext_hex = bytes_to_hex(&hasher.finalize());

    let tmp_path = vault_dir.join(format!("{blob_uuid}.dtv.tmp"));
    let final_path = vault_dir.join(format!("{blob_uuid}.dtv"));

    let total_size = plaintext.len() as u64;
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[][..]]
    } else {
        plaintext.chunks(CHUNK_SIZE_BYTES).collect()
    };
    let chunk_count = chunks.len() as u64;

    {
        let mut out = File::create(&tmp_path)?;
        out.write_all(DTV_MAGIC)?;
        out.write_all(&file_id)?;
        out.write_all(&fek_nonce)?;
        out.write_all(&(wrapped_fek.len() as u32).to_le_bytes())?;
        out.write_all(&wrapped_fek)?;
        out.write_all(&total_size.to_le_bytes())?;
        out.write_all(&chunk_count.to_le_bytes())?;

        for (idx, chunk) in chunks.iter().enumerate() {
            let ct = encrypt_chunk(&fek, &file_id, idx as u64, chunk)?;
            out.write_all(&(ct.len() as u32).to_le_bytes())?;
            out.write_all(&ct)?;
        }
        out.sync_all()?;
    }

    fs::rename(&tmp_path, &final_path)?;
    let encrypted_size_bytes = fs::metadata(&final_path)?.len();

    Ok(EncryptedImportResult {
        blob_uuid,
        original_size_bytes: plaintext.len(),
        encrypted_size_bytes,
        sha256_plaintext_hex,
    })
}

/// Decrypts `<vault_dir>/<blob_uuid>.dtv` strictly in RAM inside a Zeroizing buffer.
pub fn decrypt_vault_blob_to_bytes(
    vault_dir: &Path,
    vmk: &Zeroizing<[u8; 32]>,
    blob_uuid: &str,
) -> Result<Zeroizing<Vec<u8>>, FileOpsError> {
    let path = safe_blob_path(vault_dir, blob_uuid)?;
    let mut file = File::open(path)?;

    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if &magic != DTV_MAGIC {
        return Err(FileOpsError::InvalidContainer);
    }

    let mut file_id = [0u8; 16];
    file.read_exact(&mut file_id)?;

    let mut fek_nonce = [0u8; 24];
    file.read_exact(&mut fek_nonce)?;

    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf)?;
    let wrapped_fek_len = u32::from_le_bytes(len_buf) as usize;
    if wrapped_fek_len > 256 {
        return Err(FileOpsError::InvalidContainer);
    }
    let mut wrapped_fek = vec![0u8; wrapped_fek_len];
    file.read_exact(&mut wrapped_fek)?;

    let cipher = XChaCha20Poly1305::new(vmk.as_ref().into());
    let fek_plain = cipher
        .decrypt(
            XNonce::from_slice(&fek_nonce),
            Payload {
                msg: &wrapped_fek,
                aad: &file_id,
            },
        )
        .map_err(|_| FileOpsError::FekWrap)?;

    if fek_plain.len() != 32 {
        return Err(FileOpsError::FekWrap);
    }
    let mut fek = Zeroizing::new([0u8; 32]);
    fek.copy_from_slice(&fek_plain);

    let mut u64_buf = [0u8; 8];
    file.read_exact(&mut u64_buf)?;
    let total_size = u64::from_le_bytes(u64_buf) as usize;

    file.read_exact(&mut u64_buf)?;
    let chunk_count = u64::from_le_bytes(u64_buf);

    let mut result = Zeroizing::new(Vec::with_capacity(total_size));
    for idx in 0..chunk_count {
        file.read_exact(&mut len_buf)?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len > CHUNK_SIZE_BYTES + 128 {
            return Err(FileOpsError::InvalidContainer);
        }
        let mut ct = vec![0u8; ct_len];
        file.read_exact(&mut ct)?;
        let chunk_pt = decrypt_chunk(&fek, &file_id, idx, &ct)?;
        result.extend_from_slice(&chunk_pt);
    }

    if result.len() != total_size {
        return Err(FileOpsError::InvalidContainer);
    }

    Ok(result)
}

pub fn remove_vault_blob(vault_dir: &Path, blob_uuid: &str) -> Result<(), FileOpsError> {
    let path = safe_blob_path(vault_dir, blob_uuid)?;
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub fn safe_blob_path(vault_dir: &Path, blob_uuid: &str) -> Result<PathBuf, FileOpsError> {
    if blob_uuid.len() != 32 || !blob_uuid.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(FileOpsError::InvalidContainer);
    }
    Ok(vault_dir.join(format!("{blob_uuid}.dtv")))
}

/// Verifies safe image & PDF formats using both extension and magic-byte header
/// so active/scriptable formats (e.g., SVG/HTML) cannot spoof preview MIME types.
pub fn detect_safe_viewer_mime(filename: &str, bytes: &[u8]) -> Option<&'static str> {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".png") && bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        return Some("image/png");
    }
    if (lower.ends_with(".jpg") || lower.ends_with(".jpeg"))
        && bytes.starts_with(&[0xFF, 0xD8, 0xFF])
    {
        return Some("image/jpeg");
    }
    if lower.ends_with(".webp")
        && bytes.len() >= 12
        && &bytes[0..4] == b"RIFF"
        && &bytes[8..12] == b"WEBP"
    {
        return Some("image/webp");
    }
    if lower.ends_with(".gif")
        && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"))
    {
        return Some("image/gif");
    }
    if lower.ends_with(".bmp") && bytes.starts_with(b"BM") {
        return Some("image/bmp");
    }
    if lower.ends_with(".pdf") && bytes.starts_with(b"%PDF-") {
        return Some("application/pdf");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_blob_uuids() {
        let base = Path::new("/tmp/vault_store");
        assert!(safe_blob_path(base, "../etc/passwd").is_err());
        assert!(safe_blob_path(base, "..\\secret.dtv").is_err());
        assert!(safe_blob_path(base, "0123456789abcdef0123456789abcdef").is_ok());
    }

    #[test]
    fn validates_image_and_pdf_magic_bytes_and_blocks_svg() {
        assert_eq!(
            detect_safe_viewer_mime("photo.png", &[0x89, 0x50, 0x4E, 0x47, 0x0D]),
            Some("image/png")
        );
        assert_eq!(
            detect_safe_viewer_mime("doc.pdf", b"%PDF-1.7\n"),
            Some("application/pdf")
        );
        // Mismatched magic bytes or SVG must be rejected
        assert_eq!(detect_safe_viewer_mime("fake.png", b"<svg>"), None);
        assert_eq!(detect_safe_viewer_mime("vector.svg", b"<svg>"), None);
    }
}
