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
    #[error("File size ({0} bytes) exceeds the {1}-byte JSON-IPC memory safety limit.")]
    PayloadTooLarge(u64, u64),
}

pub struct EncryptedImportResult {
    pub blob_uuid: String,
    pub original_size_bytes: usize,
    pub encrypted_size_bytes: u64,
    pub sha256_plaintext_hex: String,
}

/// Conservative 25 MiB plaintext cap while Tauri IPC transfers byte vectors as JSON
/// number arrays. Transient memory multiplies ~15-18x across Rust Zeroizing/Vec copies,
/// serde_json number-array text (~3.6-4x), JS number[] (~8x on 64-bit V8), Uint8Array,
/// Blob, and WebView2 decoding (~400-500 MiB peak for a 25 MiB file).
pub const MAX_DTV_PLAINTEXT_BYTES: u64 = 25 * 1024 * 1024; // 25 MiB
const POLY1305_TAG_BYTES: u64 = 16;
const CHUNK_LEN_PREFIX_BYTES: u64 = 4;
const CHUNK_OVERHEAD_BYTES: u64 = CHUNK_LEN_PREFIX_BYTES + POLY1305_TAG_BYTES;
const DTV_FIXED_HEADER_BYTES: u64 = 4 + 16 + 24 + 4 + (32 + POLY1305_TAG_BYTES) + 8 + 8;

pub fn max_dtv_container_bytes() -> u64 {
    let max_chunks = MAX_DTV_PLAINTEXT_BYTES.div_ceil(CHUNK_SIZE_BYTES as u64);
    DTV_FIXED_HEADER_BYTES + MAX_DTV_PLAINTEXT_BYTES + max_chunks * CHUNK_OVERHEAD_BYTES
}

pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    bytes_to_hex(&hasher.finalize())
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
    let total_size = plaintext.len() as u64;
    if total_size > MAX_DTV_PLAINTEXT_BYTES {
        return Err(FileOpsError::PayloadTooLarge(
            total_size,
            MAX_DTV_PLAINTEXT_BYTES,
        ));
    }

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
    let sha256_plaintext_hex = compute_sha256_hex(plaintext);

    let tmp_path = vault_dir.join(format!("{blob_uuid}.dtv.tmp"));
    let final_path = vault_dir.join(format!("{blob_uuid}.dtv"));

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

/// Decrypts `<vault_dir>/<blob_uuid>.dtv` strictly in RAM inside a Zeroizing buffer
/// after validating container framing, sizes, and chunk counts before allocation.
pub fn decrypt_vault_blob_to_bytes(
    vault_dir: &Path,
    vmk: &Zeroizing<[u8; 32]>,
    blob_uuid: &str,
) -> Result<Zeroizing<Vec<u8>>, FileOpsError> {
    let path = safe_blob_path(vault_dir, blob_uuid)?;
    let file = File::open(path)?;
    let actual_len = file.metadata()?.len();
    decrypt_reader_to_bytes_with_len(file, Some(actual_len), vmk)
}

pub fn decrypt_reader_to_bytes<R: Read>(
    reader: R,
    vmk: &Zeroizing<[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>, FileOpsError> {
    decrypt_reader_to_bytes_with_len(reader, None, vmk)
}

/// Validates and decrypts an arbitrary `.dtv` file path strictly in memory.
/// Rejects non-`.dtv` extensions, symlinks/directories, oversized containers, and invalid DTV1 framing.
pub fn decrypt_dtv_path_to_bytes(
    dtv_path: &Path,
    vmk: &Zeroizing<[u8; 32]>,
) -> Result<([u8; 16], Zeroizing<Vec<u8>>), FileOpsError> {
    let has_dtv_ext = dtv_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("dtv"))
        .unwrap_or(false);
    if !has_dtv_ext {
        return Err(FileOpsError::InvalidContainer);
    }

    let sym_meta = fs::symlink_metadata(dtv_path)?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return Err(FileOpsError::InvalidContainer);
    }

    let file = File::open(dtv_path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(FileOpsError::InvalidContainer);
    }
    let actual_len = meta.len();
    if actual_len > max_dtv_container_bytes() {
        return Err(FileOpsError::InvalidContainer);
    }

    decrypt_reader_to_bytes_with_len_and_id(file, Some(actual_len), vmk)
}

/// Core reader-based DTV1 decryptor validating all header invariants prior to allocation.
pub fn decrypt_reader_to_bytes_with_len<R: Read>(
    reader: R,
    actual_file_len: Option<u64>,
    vmk: &Zeroizing<[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>, FileOpsError> {
    let (_, bytes) = decrypt_reader_to_bytes_with_len_and_id(reader, actual_file_len, vmk)?;
    Ok(bytes)
}

pub fn decrypt_reader_to_bytes_with_len_and_id<R: Read>(
    mut reader: R,
    actual_file_len: Option<u64>,
    vmk: &Zeroizing<[u8; 32]>,
) -> Result<([u8; 16], Zeroizing<Vec<u8>>), FileOpsError> {
    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .map_err(|_| FileOpsError::InvalidContainer)?;
    if &magic != DTV_MAGIC {
        return Err(FileOpsError::InvalidContainer);
    }

    let mut file_id = [0u8; 16];
    reader
        .read_exact(&mut file_id)
        .map_err(|_| FileOpsError::InvalidContainer)?;

    let mut fek_nonce = [0u8; 24];
    reader
        .read_exact(&mut fek_nonce)
        .map_err(|_| FileOpsError::InvalidContainer)?;

    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|_| FileOpsError::InvalidContainer)?;
    let wrapped_fek_len = u32::from_le_bytes(len_buf) as usize;
    if wrapped_fek_len != 32 + POLY1305_TAG_BYTES as usize {
        return Err(FileOpsError::InvalidContainer);
    }
    let mut wrapped_fek = vec![0u8; wrapped_fek_len];
    reader
        .read_exact(&mut wrapped_fek)
        .map_err(|_| FileOpsError::InvalidContainer)?;

    let mut u64_buf = [0u8; 8];
    reader
        .read_exact(&mut u64_buf)
        .map_err(|_| FileOpsError::InvalidContainer)?;
    let total_size_u64 = u64::from_le_bytes(u64_buf);
    if total_size_u64 > MAX_DTV_PLAINTEXT_BYTES {
        return Err(FileOpsError::InvalidContainer);
    }
    let total_size =
        usize::try_from(total_size_u64).map_err(|_| FileOpsError::InvalidContainer)?;

    reader
        .read_exact(&mut u64_buf)
        .map_err(|_| FileOpsError::InvalidContainer)?;
    let chunk_count = u64::from_le_bytes(u64_buf);

    let expected_chunks = if total_size_u64 == 0 {
        1
    } else {
        total_size_u64.div_ceil(CHUNK_SIZE_BYTES as u64)
    };
    if chunk_count != expected_chunks {
        return Err(FileOpsError::InvalidContainer);
    }

    // Verify framing arithmetic cannot overflow before allocating any plaintext buffer
    let header_bytes = 4u64 + 16 + 24 + 4 + (wrapped_fek_len as u64) + 8 + 8;
    let total_chunk_overhead = chunk_count
        .checked_mul(CHUNK_OVERHEAD_BYTES)
        .ok_or(FileOpsError::InvalidContainer)?;
    let expected_container_len = header_bytes
        .checked_add(total_size_u64)
        .and_then(|v| v.checked_add(total_chunk_overhead))
        .ok_or(FileOpsError::InvalidContainer)?;

    if let Some(actual_len) = actual_file_len {
        if actual_len != expected_container_len {
            return Err(FileOpsError::InvalidContainer);
        }
    }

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

    let mut result = Zeroizing::new(Vec::with_capacity(total_size));
    for idx in 0..chunk_count {
        reader
            .read_exact(&mut len_buf)
            .map_err(|_| FileOpsError::InvalidContainer)?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;

        let expected_pt_len = if total_size == 0 {
            0
        } else if idx + 1 < chunk_count {
            CHUNK_SIZE_BYTES
        } else {
            let rem = total_size % CHUNK_SIZE_BYTES;
            if rem == 0 {
                CHUNK_SIZE_BYTES
            } else {
                rem
            }
        };
        let expected_ct_len = expected_pt_len + POLY1305_TAG_BYTES as usize;
        if ct_len != expected_ct_len {
            return Err(FileOpsError::InvalidContainer);
        }

        let mut ct = vec![0u8; ct_len];
        reader
            .read_exact(&mut ct)
            .map_err(|_| FileOpsError::InvalidContainer)?;
        let chunk_pt = decrypt_chunk(&fek, &file_id, idx, &ct)?;
        result.extend_from_slice(&chunk_pt);
    }

    if result.len() != total_size {
        return Err(FileOpsError::InvalidContainer);
    }

    // Reject any trailing unexpected bytes after the final authenticated chunk
    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(FileOpsError::InvalidContainer);
    }

    Ok((file_id, result))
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

/// Sniffs safe image & PDF content signatures strictly from decoded magic bytes.
/// Used for `.dtv` files opened directly when no encrypted DB filename metadata is attached.
pub fn detect_safe_viewer_mime_from_bytes(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.starts_with(b"BM") {
        return Some("image/bmp");
    }
    if bytes.starts_with(b"%PDF-") {
        return Some("application/pdf");
    }
    None
}

/// Verifies safe image & PDF formats using both extension and magic-byte header
/// so active/scriptable formats (e.g., SVG/HTML) cannot spoof preview MIME types.
pub fn detect_safe_viewer_mime(filename: &str, bytes: &[u8]) -> Option<&'static str> {
    let lower = filename.to_ascii_lowercase();
    let detected = detect_safe_viewer_mime_from_bytes(bytes)?;
    match detected {
        "image/png" if lower.ends_with(".png") => Some(detected),
        "image/jpeg" if lower.ends_with(".jpg") || lower.ends_with(".jpeg") => Some(detected),
        "image/webp" if lower.ends_with(".webp") => Some(detected),
        "image/gif" if lower.ends_with(".gif") => Some(detected),
        "image/bmp" if lower.ends_with(".bmp") => Some(detected),
        "application/pdf" if lower.ends_with(".pdf") => Some(detected),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_valid_dtv_bytes(vmk: &Zeroizing<[u8; 32]>, plaintext: &[u8]) -> Vec<u8> {
        let mut tmp_dir = std::env::temp_dir();
        tmp_dir.push(format!("dtv_test_{}", generate_hex_id()));
        let res = encrypt_bytes_to_vault_blob(&tmp_dir, vmk, plaintext).unwrap();
        let blob_path = safe_blob_path(&tmp_dir, &res.blob_uuid).unwrap();
        let bytes = fs::read(&blob_path).unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
        bytes
    }

    fn header_offsets(dtv_bytes: &[u8]) -> (usize, usize) {
        // magic(4) + file_id(16) + fek_nonce(24) + wrapped_fek_len(4)
        let wrapped_len = u32::from_le_bytes(dtv_bytes[44..48].try_into().unwrap()) as usize;
        let total_size_off = 48 + wrapped_len;
        let chunk_count_off = total_size_off + 8;
        (total_size_off, chunk_count_off)
    }

    #[test]
    fn roundtrips_valid_dtv_container() {
        let vmk = Zeroizing::new([0x33u8; 32]);
        let msg = b"Authenticated DTV1 payload";
        let container = build_valid_dtv_bytes(&vmk, msg);
        let decrypted = decrypt_reader_to_bytes(Cursor::new(container), &vmk).unwrap();
        assert_eq!(decrypted.as_slice(), msg);
    }

    #[test]
    fn rejects_invalid_header_magic() {
        let vmk = Zeroizing::new([0x33u8; 32]);
        let mut container = build_valid_dtv_bytes(&vmk, b"hello");
        container[0..4].copy_from_slice(b"BAD!");
        assert!(matches!(
            decrypt_reader_to_bytes(Cursor::new(container), &vmk),
            Err(FileOpsError::InvalidContainer)
        ));
    }

    #[test]
    fn rejects_u64_max_total_size_without_allocating() {
        let vmk = Zeroizing::new([0x33u8; 32]);
        let mut container = build_valid_dtv_bytes(&vmk, b"hello");
        let (total_size_off, _) = header_offsets(&container);
        container[total_size_off..total_size_off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            decrypt_reader_to_bytes(Cursor::new(container), &vmk),
            Err(FileOpsError::InvalidContainer)
        ));
    }

    #[test]
    fn rejects_oversized_declared_file_size() {
        let vmk = Zeroizing::new([0x33u8; 32]);
        let mut container = build_valid_dtv_bytes(&vmk, b"hello");
        let (total_size_off, _) = header_offsets(&container);
        let over = MAX_DTV_PLAINTEXT_BYTES + 1;
        container[total_size_off..total_size_off + 8].copy_from_slice(&over.to_le_bytes());
        assert!(matches!(
            decrypt_reader_to_bytes(Cursor::new(container), &vmk),
            Err(FileOpsError::InvalidContainer)
        ));

        // Also test size <= MAX_DTV_PLAINTEXT_BYTES but larger than actual container bytes
        let mut container2 = build_valid_dtv_bytes(&vmk, b"hello");
        let len2 = container2.len() as u64;
        container2[total_size_off..total_size_off + 8]
            .copy_from_slice(&(10u64 * 1024 * 1024).to_le_bytes());
        assert!(matches!(
            decrypt_reader_to_bytes_with_len(Cursor::new(container2), Some(len2), &vmk),
            Err(FileOpsError::InvalidContainer)
        ));
    }

    #[test]
    fn rejects_inconsistent_chunk_count() {
        let vmk = Zeroizing::new([0x33u8; 32]);
        let mut container = build_valid_dtv_bytes(&vmk, b"hello");
        let (_, chunk_count_off) = header_offsets(&container);
        container[chunk_count_off..chunk_count_off + 8].copy_from_slice(&2u64.to_le_bytes());
        assert!(matches!(
            decrypt_reader_to_bytes(Cursor::new(container), &vmk),
            Err(FileOpsError::InvalidContainer)
        ));
    }

    #[test]
    fn rejects_truncated_ciphertext() {
        let vmk = Zeroizing::new([0x33u8; 32]);
        let mut container = build_valid_dtv_bytes(&vmk, b"hello world");
        container.pop();
        assert!(matches!(
            decrypt_reader_to_bytes(Cursor::new(container), &vmk),
            Err(FileOpsError::InvalidContainer)
        ));
    }

    #[test]
    fn rejects_trailing_unexpected_bytes() {
        let vmk = Zeroizing::new([0x33u8; 32]);
        let mut container = build_valid_dtv_bytes(&vmk, b"hello world");
        container.extend_from_slice(b"EXTRA_TRAILING_BYTES");
        assert!(matches!(
            decrypt_reader_to_bytes(Cursor::new(container), &vmk),
            Err(FileOpsError::InvalidContainer)
        ));
    }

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
        assert_eq!(
            detect_safe_viewer_mime_from_bytes(&[0x89, 0x50, 0x4E, 0x47, 0x0D]),
            Some("image/png")
        );
        assert_eq!(detect_safe_viewer_mime_from_bytes(b"%PDF-1.7\n"), Some("application/pdf"));
        assert_eq!(detect_safe_viewer_mime_from_bytes(b"<svg><script>"), None);
    }

    #[test]
    fn decrypt_dtv_path_enforces_extension_regular_file_and_vmk_authentication() {
        let vmk = Zeroizing::new([0x44u8; 32]);
        let wrong_vmk = Zeroizing::new([0x55u8; 32]);
        let mut tmp_dir = std::env::temp_dir();
        tmp_dir.push(format!("dtv_path_test_{}", generate_hex_id()));
        let res = encrypt_bytes_to_vault_blob(&tmp_dir, &vmk, b"DTV path secret").unwrap();
        let valid_path = safe_blob_path(&tmp_dir, &res.blob_uuid).unwrap();

        let (file_id, decrypted) = decrypt_dtv_path_to_bytes(&valid_path, &vmk).unwrap();
        assert_eq!(bytes_to_hex(&file_id), res.blob_uuid);
        assert_eq!(decrypted.as_slice(), b"DTV path secret");

        // Wrong VMK must fail closed
        assert!(matches!(
            decrypt_dtv_path_to_bytes(&valid_path, &wrong_vmk),
            Err(FileOpsError::FekWrap)
        ));

        // Non-.dtv extension rejected even if bytes are identical
        let renamed_txt = tmp_dir.join("disguised.txt");
        fs::copy(&valid_path, &renamed_txt).unwrap();
        assert!(matches!(
            decrypt_dtv_path_to_bytes(&renamed_txt, &vmk),
            Err(FileOpsError::InvalidContainer)
        ));

        // Directory with .dtv name rejected
        let dir_dtv = tmp_dir.join("folder.dtv");
        fs::create_dir_all(&dir_dtv).unwrap();
        assert!(matches!(
            decrypt_dtv_path_to_bytes(&dir_dtv, &vmk),
            Err(FileOpsError::InvalidContainer)
        ));

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
