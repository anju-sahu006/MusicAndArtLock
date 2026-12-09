use rand::RngCore;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::ai::liveness::BehavioralSamplePayload;
use crate::ai::verifier::{
    build_encrypted_template, verify_attempt_against_template, VerificationOutcome,
};
use crate::auth::otp_client::{send_otp_request, send_otp_verify, OtpRequestResponse, OtpVerifyResponse};
use crate::crypto::kdf::{derive_key_argon2id, derive_key_hkdf, generate_salt};
use crate::crypto::key_slots::{generate_vmk, unwrap_vmk, wrap_vmk, SlotType};
use crate::os::keystore::default_security_provider;
use crate::vault::db::{
    create_user_and_slots, delete_vault_item_record, get_storage_stats, get_vault_item_record,
    insert_audit_log, insert_vault_item, list_audit_log_records, list_enrolled_modalities,
    list_vault_item_records, load_behavioral_template, load_enabled_slot_types,
    load_or_create_db_key, load_primary_user, load_slot_by_type, now_iso_like, now_unix_secs,
    open_encrypted_vault_db, record_failed_attempt, reset_failed_attempts, update_auth_policy,
    update_auth_slot, upsert_behavioral_template, VaultItemRecord,
};
use crate::vault::file_ops::{
    compute_sha256_hex, decrypt_metadata_string, decrypt_vault_blob_to_bytes,
    detect_safe_viewer_mime, encrypt_bytes_to_vault_blob, encrypt_metadata_string,
    generate_hex_id, remove_vault_blob, MAX_DTV_PLAINTEXT_BYTES,
};

const RECOVERY_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

#[derive(Default)]
pub struct VaultRuntimeState {
    pub active_vmk: Mutex<Option<Zeroizing<[u8; 32]>>>,
    pub active_user_id: Mutex<Option<String>>,
    pub verified_otp_reset: Mutex<Option<(String, i64)>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreStatusResponse {
    pub runtime: &'static str,
    pub os_platform: &'static str,
    pub hardware_keystore_ready: bool,
    pub sqlcipher_ready: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityPostureDto {
    pub score: Option<u8>,
    pub backend_confirmed: bool,
    pub cipher_suite: &'static str,
    pub kdf: &'static str,
    pub recovery_verified: bool,
    pub hardware_slot_bound: bool,
    pub backup_pin_configured: bool,
    pub behavioral_preference: String,
    pub rhythmic_modality: String,
    pub runtime_mode: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStateResponse {
    pub vault_exists: bool,
    pub is_unlocked: bool,
    pub display_name: Option<String>,
    pub email_masked: Option<String>,
    pub item_count: i64,
    pub total_encrypted_bytes: i64,
    pub failed_attempts: i64,
    pub locked_until: Option<String>,
    pub posture: SecurityPostureDto,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryKeyBundleResponse {
    pub blocks: Vec<String>,
    pub verify_indices: [usize; 2],
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItemDto {
    pub id: String,
    pub name: String,
    pub media_type: String,
    pub size_bytes: i64,
    pub locked_at: String,
    pub encrypted_blob_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntryDto {
    pub id: String,
    pub event_type: String,
    pub auth_method: String,
    pub confidence_score: Option<f64>,
    pub status: String,
    pub timestamp: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitAccountPayload {
    pub email: String,
    pub display_name: String,
    pub master_password: String,
    pub backup_pin: String,
    pub recovery_key: String,
    pub behavioral_preference: String,
    pub rhythmic_modality: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockCredentialPayload {
    pub method: String,
    pub secret: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportFilePayload {
    pub name: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePreferencesPayload {
    pub behavioral_preference: String,
    pub rhythmic_modality: String,
}

fn app_paths(app: &AppHandle) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let data_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let db_path = data_dir.join("drawtune_vault.sqlite");
    let vault_dir = data_dir.join("vault_store");
    Ok((data_dir, db_path, vault_dir))
}

fn open_db_with_sealed_key(app: &AppHandle) -> Result<rusqlite::Connection, String> {
    let (data_dir, db_path, _) = app_paths(app)?;
    let provider = default_security_provider();
    let hex_key = load_or_create_db_key(provider.as_ref(), &data_dir)?;
    let path_str = db_path
        .to_str()
        .ok_or_else(|| "Invalid vault database path".to_string())?;
    open_encrypted_vault_db(path_str, &hex_key).map_err(|e| e.to_string())
}

fn mask_email(email: &str) -> String {
    let Some((local, domain)) = email.split_once('@') else {
        return "***".to_string();
    };
    let visible: String = local.chars().take(2).collect();
    format!("{visible}***@{domain}")
}

fn parse_policy(policy: &str) -> (String, String) {
    let mut parts = policy.split(':');
    let pref = parts.next().unwrap_or("both").to_string();
    let rhythm = parts.next().unwrap_or("tap_rhythm").to_string();
    (pref, rhythm)
}

#[tauri::command]
pub fn get_core_status() -> CoreStatusResponse {
    let provider = default_security_provider();
    CoreStatusResponse {
        runtime: "tauri-native",
        os_platform: provider.platform_name(),
        hardware_keystore_ready: true,
        sqlcipher_ready: true,
    }
}

#[tauri::command]
pub fn generate_recovery_key() -> RecoveryKeyBundleResponse {
    let mut random_bytes = Zeroizing::new([0u8; 24]);
    rand::thread_rng().fill_bytes(random_bytes.as_mut());

    let mut blocks = Vec::with_capacity(6);
    for chunk in random_bytes.chunks(4) {
        let mut s = String::with_capacity(4);
        for &b in chunk {
            let idx = (b as usize) % RECOVERY_ALPHABET.len();
            s.push(RECOVERY_ALPHABET[idx] as char);
        }
        blocks.push(s);
    }

    let mut idx_rng = [0u32; 2];
    let mut raw_idx = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut raw_idx);
    idx_rng[0] = u32::from_le_bytes(raw_idx[0..4].try_into().unwrap());
    idx_rng[1] = u32::from_le_bytes(raw_idx[4..8].try_into().unwrap());

    let first = (idx_rng[0] as usize) % 6;
    let mut second = (idx_rng[1] as usize) % 6;
    if second == first {
        second = (first + 1) % 6;
    }
    let verify_indices = if first < second {
        [first, second]
    } else {
        [second, first]
    };

    RecoveryKeyBundleResponse {
        blocks,
        verify_indices,
    }
}

fn ensure_within_ipc_file_limit(size_bytes: u64, operation: &str) -> Result<(), String> {
    if size_bytes > MAX_DTV_PLAINTEXT_BYTES {
        return Err(format!(
            "Cannot {operation}: file ({size_bytes} bytes) exceeds the 25 MiB ({MAX_DTV_PLAINTEXT_BYTES}-byte) in-memory JSON IPC safety limit. Existing encrypted vault data remains untouched."
        ));
    }
    Ok(())
}

fn establish_runtime_session(
    state: &VaultRuntimeState,
    vmk: Zeroizing<[u8; 32]>,
    user_id: String,
) -> Result<(), String> {
    {
        let mut active_vmk = state
            .active_vmk
            .lock()
            .map_err(|_| "Session mutex poisoned".to_string())?;
        *active_vmk = Some(vmk);
    }
    {
        let mut active_uid = state
            .active_user_id
            .lock()
            .map_err(|_| "User mutex poisoned".to_string())?;
        *active_uid = Some(user_id);
    }
    // Always invalidate any earlier OTP reset proof when starting or unlocking a session
    {
        let mut otp_guard = state
            .verified_otp_reset
            .lock()
            .map_err(|_| "OTP state mutex poisoned".to_string())?;
        *otp_guard = None;
    }
    Ok(())
}

fn get_vault_state_with_conn(
    conn: &Connection,
    state: &VaultRuntimeState,
) -> Result<VaultStateResponse, String> {
    let user_opt = load_primary_user(conn).map_err(|e| e.to_string())?;

    let is_unlocked = state
        .active_vmk
        .lock()
        .map_err(|_| "Session lock poisoned".to_string())?
        .is_some();

    let Some(user) = user_opt else {
        return Ok(VaultStateResponse {
            vault_exists: false,
            is_unlocked: false,
            display_name: None,
            email_masked: None,
            item_count: 0,
            total_encrypted_bytes: 0,
            failed_attempts: 0,
            locked_until: None,
            posture: SecurityPostureDto {
                score: None,
                backend_confirmed: true,
                cipher_suite: "XChaCha20-Poly1305",
                kdf: "Argon2id (64 MiB)",
                recovery_verified: false,
                hardware_slot_bound: false,
                backup_pin_configured: false,
                behavioral_preference: "both".to_string(),
                rhythmic_modality: "tap_rhythm".to_string(),
                runtime_mode: "tauri-native",
            },
        });
    };

    let slots = load_enabled_slot_types(conn, &user.id).map_err(|e| e.to_string())?;
    let (item_count, total_encrypted_bytes) =
        get_storage_stats(conn, &user.id).map_err(|e| e.to_string())?;

    let has_pw = slots.iter().any(|s| s == "MASTER_PASSWORD");
    let has_hw = slots.iter().any(|s| s == "HARDWARE_BEHAVIORAL");
    let has_pin = slots.iter().any(|s| s == "BACKUP_PIN");
    let has_rec = slots.iter().any(|s| s == "RECOVERY_KEY");

    let mut score: u8 = 0;
    if has_pw {
        score += 25;
    }
    if has_hw {
        score += 25;
    }
    if has_pin {
        score += 25;
    }
    if has_rec {
        score += 25;
    }

    let (behavioral_preference, rhythmic_modality) = parse_policy(&user.auth_policy_mode);

    Ok(VaultStateResponse {
        vault_exists: true,
        is_unlocked,
        display_name: Some(user.display_name),
        email_masked: Some(mask_email(&user.email)),
        item_count,
        total_encrypted_bytes,
        failed_attempts: user.failed_attempts,
        locked_until: user.locked_until,
        posture: SecurityPostureDto {
            score: Some(score),
            backend_confirmed: true,
            cipher_suite: "XChaCha20-Poly1305",
            kdf: "Argon2id (64 MiB)",
            recovery_verified: has_rec,
            hardware_slot_bound: has_hw,
            backup_pin_configured: has_pin,
            behavioral_preference,
            rhythmic_modality,
            runtime_mode: "tauri-native",
        },
    })
}

#[tauri::command]
pub fn get_vault_state(
    app: AppHandle,
    state: State<'_, VaultRuntimeState>,
) -> Result<VaultStateResponse, String> {
    let conn = open_db_with_sealed_key(&app)?;
    get_vault_state_with_conn(&conn, &state)
}

#[tauri::command]
pub fn initialize_zero_knowledge_account(
    app: AppHandle,
    payload: InitAccountPayload,
    state: State<'_, VaultRuntimeState>,
) -> Result<VaultStateResponse, String> {
    let master_pw = Zeroizing::new(payload.master_password);
    let backup_pin = Zeroizing::new(payload.backup_pin);
    let recovery_key = Zeroizing::new(payload.recovery_key);

    if payload.display_name.trim().is_empty() || !payload.email.contains('@') {
        return Err("Valid display name and email are required.".into());
    }
    if master_pw.len() < 10 {
        return Err("Master password must be at least 10 characters.".into());
    }
    if backup_pin.len() != 6 || !backup_pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("Backup PIN must be 6 digits.".into());
    }
    let normalized_rec = Zeroizing::new(recovery_key.trim().to_uppercase());
    if normalized_rec.len() < 24 {
        return Err("Verified 24-character Offline Recovery Key is required.".into());
    }

    let mut conn = open_db_with_sealed_key(&app)?;
    if load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err(
            "An encrypted vault already exists on this device. Existing vault data will not be overwritten."
                .into(),
        );
    }

    let vmk = generate_vmk();

    // Slot A: Master Password (Argon2id)
    let pw_salt = generate_salt();
    let pw_kek = derive_key_argon2id(master_pw.as_bytes(), &pw_salt).map_err(|e| e.to_string())?;
    let slot_pw =
        wrap_vmk(SlotType::MasterPassword, &pw_kek, pw_salt, &vmk).map_err(|e| e.to_string())?;

    // Slot C: Backup PIN (Argon2id)
    let pin_salt = generate_salt();
    let pin_kek =
        derive_key_argon2id(backup_pin.as_bytes(), &pin_salt).map_err(|e| e.to_string())?;
    let slot_pin =
        wrap_vmk(SlotType::BackupPin, &pin_kek, pin_salt, &vmk).map_err(|e| e.to_string())?;

    // Slot D: 24-Char Offline Recovery Key (HKDF-SHA256)
    let rec_salt = generate_salt();
    let rec_kek = derive_key_hkdf(
        normalized_rec.as_bytes(),
        &rec_salt,
        b"drawtune-slot-recovery-v1",
    )
    .map_err(|e| e.to_string())?;
    let slot_rec =
        wrap_vmk(SlotType::RecoveryKey, &rec_kek, rec_salt, &vmk).map_err(|e| e.to_string())?;

    // Slot B: OS Hardware-Protected Key Slot (DPAPI on Windows)
    let (data_dir, _, _) = app_paths(&app)?;
    let provider = default_security_provider();
    let hw_secret = generate_vmk();
    let sealed_hw = provider
        .seal_device_secret("drawtune_hw_slot", hw_secret.as_ref())
        .map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
    std::fs::write(data_dir.join("hw_slot.sealed"), sealed_hw).map_err(|e| e.to_string())?;

    let hw_salt = generate_salt();
    let hw_kek = derive_key_hkdf(hw_secret.as_ref(), &hw_salt, b"drawtune-slot-hardware-v1")
        .map_err(|e| e.to_string())?;
    let slot_hw = wrap_vmk(SlotType::HardwareBehavioral, &hw_kek, hw_salt, &vmk)
        .map_err(|e| e.to_string())?;

    let policy_mode = format!(
        "{}:{}",
        payload.behavioral_preference, payload.rhythmic_modality
    );

    let user_id = create_user_and_slots(
        &mut conn,
        payload.email.trim(),
        payload.display_name.trim(),
        &policy_mode,
        &[slot_pw, slot_hw, slot_pin, slot_rec],
    )
    .map_err(|e| e.to_string())?;

    establish_runtime_session(&state, vmk, user_id)?;

    get_vault_state(app, state)
}

pub fn unlock_credential_with_conn(
    conn: &Connection,
    payload: UnlockCredentialPayload,
    state: &VaultRuntimeState,
) -> Result<VaultStateResponse, String> {
    let secret = Zeroizing::new(payload.secret);
    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "No local vault initialized yet.".to_string())?;

    if let Some(ref locked_until_str) = user.locked_until {
        if let Ok(until_secs) = locked_until_str.parse::<i64>() {
            let now = now_unix_secs();
            if now < until_secs {
                let remaining = until_secs - now;
                return Err(format!(
                    "Too many failed attempts. Try again in {remaining}s or use Recovery Key."
                ));
            }
        }
    }

    let (slot_type, method_label) = match payload.method.as_str() {
        "password" => (SlotType::MasterPassword, "Master Password"),
        "pin" => (SlotType::BackupPin, "Backup PIN"),
        "recovery_key" => (SlotType::RecoveryKey, "Offline Recovery Key"),
        _ => return Err("Unsupported credential method.".into()),
    };

    let slot = load_slot_by_type(conn, &user.id, slot_type)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{method_label} slot is not enabled."))?;

    let kek = match slot_type {
        SlotType::MasterPassword | SlotType::BackupPin => {
            derive_key_argon2id(secret.as_bytes(), &slot.salt).map_err(|e| e.to_string())?
        }
        SlotType::RecoveryKey => {
            let normalized = Zeroizing::new(secret.trim().to_uppercase());
            derive_key_hkdf(
                normalized.as_bytes(),
                &slot.salt,
                b"drawtune-slot-recovery-v1",
            )
            .map_err(|e| e.to_string())?
        }
        SlotType::HardwareBehavioral => return Err("Direct hardware unwrap disabled in Phase 2.".into()),
    };

    match unwrap_vmk(&slot, &kek) {
        Ok(vmk) => {
            reset_failed_attempts(conn, &user.id).map_err(|e| e.to_string())?;
            insert_audit_log(conn, &user.id, "Vault Unlocked", method_label, None, "verified")
                .map_err(|e| e.to_string())?;

            establish_runtime_session(state, vmk, user.id)?;
            get_vault_state_with_conn(conn, state)
        }
        Err(_) => {
            let (attempts, locked_until) =
                record_failed_attempt(conn, &user.id).map_err(|e| e.to_string())?;
            insert_audit_log(
                conn,
                &user.id,
                "Failed Unlock Attempt",
                method_label,
                None,
                "blocked",
            )
            .map_err(|e| e.to_string())?;

            if locked_until.is_some() {
                Err("Invalid credential. Too many failures — vault locked for 60 seconds.".into())
            } else {
                Err(format!(
                    "Invalid {method_label}. Attempt {attempts} of 5 before cooldown."
                ))
            }
        }
    }
}

#[tauri::command]
pub fn unlock_vault_with_credential(
    app: AppHandle,
    payload: UnlockCredentialPayload,
    state: State<'_, VaultRuntimeState>,
) -> Result<VaultStateResponse, String> {
    let conn = open_db_with_sealed_key(&app)?;
    unlock_credential_with_conn(&conn, payload, &state)
}

pub fn clear_runtime_session_state(state: &VaultRuntimeState) -> Result<Option<String>, String> {
    let mut poisoned = false;
    match state.active_vmk.lock() {
        Ok(mut guard) => *guard = None,
        Err(err) => {
            *err.into_inner() = None;
            poisoned = true;
        }
    }
    match state.verified_otp_reset.lock() {
        Ok(mut guard) => *guard = None,
        Err(err) => {
            *err.into_inner() = None;
            poisoned = true;
        }
    }
    let user_id_opt = match state.active_user_id.lock() {
        Ok(mut guard) => guard.take(),
        Err(err) => {
            let uid = err.into_inner().take();
            poisoned = true;
            uid
        }
    };
    if poisoned {
        return Err("Runtime session lock state was poisoned; sensitive session buffers cleared.".into());
    }
    Ok(user_id_opt)
}

#[tauri::command]
pub fn lock_vault_session(
    app: AppHandle,
    state: State<'_, VaultRuntimeState>,
) -> Result<(), String> {
    let user_id_opt = clear_runtime_session_state(&state)?;

    if let Some(uid) = user_id_opt {
        if let Ok(conn) = open_db_with_sealed_key(&app) {
            let _ = insert_audit_log(
                &conn,
                &uid,
                "Vault Locked",
                "Session Policy",
                None,
                "verified",
            );
        }
    }
    Ok(())
}

#[tauri::command]
pub fn import_files_to_vault(
    app: AppHandle,
    files: Vec<ImportFilePayload>,
    state: State<'_, VaultRuntimeState>,
) -> Result<Vec<VaultItemDto>, String> {
    if files.is_empty() {
        return Err("No files provided for encryption.".into());
    }
    for f in &files {
        ensure_within_ipc_file_limit(f.bytes.len() as u64, "import file")?;
    }

    let vmk = state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .as_ref()
        .ok_or_else(|| "Vault is locked. Unlock before importing files.".to_string())?
        .clone();

    let conn = open_db_with_sealed_key(&app)?;
    let user = load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault account not initialized.".to_string())?;

    let (_, _, vault_dir) = app_paths(&app)?;

    for f in files {
        let encrypted = encrypt_bytes_to_vault_blob(&vault_dir, &vmk, &f.bytes)
            .map_err(|e| e.to_string())?;

        let enc_name = encrypt_metadata_string(&vmk, b"DTV1_META_NAME", &f.name)
            .map_err(|e| e.to_string())?;
        let enc_path = encrypt_metadata_string(&vmk, b"DTV1_META_PATH", &f.name)
            .map_err(|e| e.to_string())?;

        let item = VaultItemRecord {
            id: generate_hex_id(),
            user_id: user.id.clone(),
            media_type: f.media_type,
            encrypted_filename: enc_name,
            encrypted_original_path: enc_path,
            vault_blob_uuid: encrypted.blob_uuid,
            original_size_bytes: encrypted.original_size_bytes as i64,
            sha256_plaintext_tag: encrypted.sha256_plaintext_hex,
            locked_at: now_iso_like(),
        };
        insert_vault_item(&conn, &item).map_err(|e| e.to_string())?;
        insert_audit_log(
            &conn,
            &user.id,
            "File Encrypted into Vault",
            "XChaCha20-Poly1305",
            None,
            "verified",
        )
        .map_err(|e| e.to_string())?;
    }

    list_vault_items(app, state)
}

#[tauri::command]
pub fn list_vault_items(
    app: AppHandle,
    state: State<'_, VaultRuntimeState>,
) -> Result<Vec<VaultItemDto>, String> {
    let vmk = state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .as_ref()
        .ok_or_else(|| "Vault is locked.".to_string())?
        .clone();

    let conn = open_db_with_sealed_key(&app)?;
    let user = load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    let records = list_vault_item_records(&conn, &user.id).map_err(|e| e.to_string())?;
    let mut items = Vec::with_capacity(records.len());
    for rec in records {
        let name = decrypt_metadata_string(&vmk, b"DTV1_META_NAME", &rec.encrypted_filename)
            .unwrap_or_else(|_| "[Encrypted Item]".to_string());
        items.push(VaultItemDto {
            id: rec.id,
            name,
            media_type: rec.media_type,
            size_bytes: rec.original_size_bytes,
            locked_at: rec.locked_at,
            encrypted_blob_id: format!(
                "{}...{}.dtv",
                &rec.vault_blob_uuid[..4],
                &rec.vault_blob_uuid[rec.vault_blob_uuid.len() - 4..]
            ),
        });
    }
    Ok(items)
}

pub fn verify_plaintext_sha256(plaintext: &[u8], expected_hex: &str) -> Result<(), String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 {
        return Err("Stored file integrity digest is invalid.".into());
    }
    let actual = compute_sha256_hex(plaintext);
    if actual.len() != expected.len() {
        return Err("File integrity verification failed.".into());
    }
    let mut diff: u8 = 0;
    for (a, b) in actual.bytes().zip(expected.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(
            "File integrity verification failed: decrypted digest does not match vault record."
                .into(),
        );
    }
    Ok(())
}

pub fn export_vault_item_with_deps(
    state: &VaultRuntimeState,
    conn: &Connection,
    vault_dir: &Path,
    item_id: &str,
) -> Result<Vec<u8>, String> {
    let vmk = require_unlocked_vmk(state)?;

    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    let rec = get_vault_item_record(conn, &user.id, item_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault item not found.".to_string())?;

    let expected_size = u64::try_from(rec.original_size_bytes)
        .map_err(|_| "Corrupted vault item size metadata.".to_string())?;
    ensure_within_ipc_file_limit(expected_size, "export file")?;

    let decrypted = decrypt_vault_blob_to_bytes(vault_dir, &vmk, &rec.vault_blob_uuid)
        .map_err(|e| e.to_string())?;

    if let Err(err) = verify_plaintext_sha256(&decrypted, &rec.sha256_plaintext_tag) {
        let _ = insert_audit_log(
            conn,
            &user.id,
            "Plaintext Integrity Check Failed",
            "SHA-256 Digest Mismatch",
            None,
            "blocked",
        );
        return Err(err);
    }

    let _ = insert_audit_log(
        conn,
        &user.id,
        "Vault Item Decrypted",
        "XChaCha20-Poly1305",
        None,
        "verified",
    );

    Ok(decrypted.to_vec())
}

#[tauri::command]
pub fn export_vault_item(
    app: AppHandle,
    item_id: String,
    state: State<'_, VaultRuntimeState>,
) -> Result<Vec<u8>, String> {
    let conn = open_db_with_sealed_key(&app)?;
    let (_, _, vault_dir) = app_paths(&app)?;
    export_vault_item_with_deps(&state, &conn, &vault_dir, &item_id)
}

#[tauri::command]
pub fn delete_vault_item(
    app: AppHandle,
    item_id: String,
    state: State<'_, VaultRuntimeState>,
) -> Result<(), String> {
    let is_unlocked = state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .is_some();
    if !is_unlocked {
        return Err("Vault is locked.".into());
    }

    let conn = open_db_with_sealed_key(&app)?;
    let user = load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    let rec = get_vault_item_record(&conn, &user.id, &item_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault item not found.".to_string())?;

    let (_, _, vault_dir) = app_paths(&app)?;
    remove_vault_blob(&vault_dir, &rec.vault_blob_uuid).map_err(|e| e.to_string())?;
    delete_vault_item_record(&conn, &user.id, &item_id).map_err(|e| e.to_string())?;
    let _ = insert_audit_log(
        &conn,
        &user.id,
        "Vault Item Deleted",
        "Session Policy",
        None,
        "verified",
    );
    Ok(())
}

#[tauri::command]
pub fn list_audit_logs(
    app: AppHandle,
    state: State<'_, VaultRuntimeState>,
) -> Result<Vec<AuditEntryDto>, String> {
    let is_unlocked = state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .is_some();
    if !is_unlocked {
        return Err("Vault is locked.".into());
    }

    let conn = open_db_with_sealed_key(&app)?;
    let user = load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    let logs = list_audit_log_records(&conn, &user.id).map_err(|e| e.to_string())?;
    Ok(logs
        .into_iter()
        .map(|l| AuditEntryDto {
            id: l.id,
            event_type: l.event_type,
            auth_method: l.auth_method_used,
            confidence_score: l.confidence_score,
            status: l.status,
            timestamp: l.timestamp,
        })
        .collect())
}

#[tauri::command]
pub fn update_security_preferences(
    app: AppHandle,
    payload: UpdatePreferencesPayload,
    state: State<'_, VaultRuntimeState>,
) -> Result<VaultStateResponse, String> {
    let is_unlocked = state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .is_some();
    if !is_unlocked {
        return Err("Vault is locked.".into());
    }

    let conn = open_db_with_sealed_key(&app)?;
    let user = load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    let policy = format!(
        "{}:{}",
        payload.behavioral_preference, payload.rhythmic_modality
    );
    update_auth_policy(&conn, &user.id, &policy).map_err(|e| e.to_string())?;
    let _ = insert_audit_log(
        &conn,
        &user.id,
        "Security Preferences Updated",
        &policy,
        None,
        "verified",
    );

    get_vault_state(app, state)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BehavioralEnrollResponse {
    pub modality: String,
    pub consistency_score: f32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BehavioralUnlockResponse {
    pub outcome: VerificationOutcome,
    pub confidence_score: f32,
    pub message: String,
    pub vault_state: Option<VaultStateResponse>,
}

fn unseal_hardware_secret(app: &AppHandle) -> Result<Zeroizing<Vec<u8>>, String> {
    let (data_dir, _, _) = app_paths(app)?;
    let hw_path = data_dir.join("hw_slot.sealed");
    let sealed = std::fs::read(&hw_path)
        .map_err(|_| "Hardware security slot not initialized on this device.".to_string())?;
    let provider = default_security_provider();
    provider
        .unseal_device_secret("drawtune_hw_slot", &sealed)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_enrolled_behavioral_modalities(app: AppHandle) -> Result<Vec<String>, String> {
    let conn = open_db_with_sealed_key(&app)?;
    let Some(user) = load_primary_user(&conn).map_err(|e| e.to_string())? else {
        return Ok(vec![]);
    };
    list_enrolled_modalities(&conn, &user.id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn enroll_behavioral_modality(
    app: AppHandle,
    samples: Vec<BehavioralSamplePayload>,
    state: State<'_, VaultRuntimeState>,
) -> Result<BehavioralEnrollResponse, String> {
    let is_unlocked = state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .is_some();
    if !is_unlocked {
        return Err("Unlock the vault before enrolling behavioral templates.".into());
    }

    let hw_secret = unseal_hardware_secret(&app)?;
    let tek = derive_key_hkdf(
        hw_secret.as_ref(),
        b"drawtune-tek-salt",
        b"drawtune-template-key-v1",
    )
    .map_err(|e| e.to_string())?;

    let (bundle, consistency_score) =
        build_encrypted_template(&tek, &samples).map_err(|e| e.to_string())?;

    let mut conn = open_db_with_sealed_key(&app)?;
    let user = load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    upsert_behavioral_template(
        &mut conn,
        &user.id,
        &bundle.modality,
        &bundle.encrypted_projection_seed,
        &bundle.encrypted_centroid_vec,
        &bundle.calibration_stats,
    )
    .map_err(|e| e.to_string())?;

    let _ = insert_audit_log(
        &conn,
        &user.id,
        "Behavioral Template Enrolled",
        &bundle.modality,
        Some(consistency_score as f64),
        "verified",
    );

    Ok(BehavioralEnrollResponse {
        modality: bundle.modality,
        consistency_score,
    })
}

#[tauri::command]
pub fn unlock_vault_with_behavioral(
    app: AppHandle,
    sample: BehavioralSamplePayload,
    state: State<'_, VaultRuntimeState>,
) -> Result<BehavioralUnlockResponse, String> {
    let conn = open_db_with_sealed_key(&app)?;
    let user = load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "No local vault initialized yet.".to_string())?;

    if let Some(ref locked_until_str) = user.locked_until {
        if let Ok(until_secs) = locked_until_str.parse::<i64>() {
            let now = now_unix_secs();
            if now < until_secs {
                let remaining = until_secs - now;
                return Err(format!(
                    "Too many failed attempts. Wait {remaining}s or use Password / Recovery Key."
                ));
            }
        }
    }

    let template = load_behavioral_template(&conn, &user.id, &sample.modality)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "{} is not enrolled yet. Use Master Password, Backup PIN, or Recovery Key.",
                sample.modality
            )
        })?;

    let hw_secret = unseal_hardware_secret(&app)?;
    let tek = derive_key_hkdf(
        hw_secret.as_ref(),
        b"drawtune-tek-salt",
        b"drawtune-template-key-v1",
    )
    .map_err(|e| e.to_string())?;

    let (outcome, score) = verify_attempt_against_template(
        &tek,
        &sample,
        &template.encrypted_projection_seed,
        &template.encrypted_centroid_vec,
    )
    .map_err(|e| e.to_string())?;

    match outcome {
        VerificationOutcome::Verified => {
            let slot = load_slot_by_type(&conn, &user.id, SlotType::HardwareBehavioral)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Hardware behavioral slot is unavailable.".to_string())?;

            let hw_kek = derive_key_hkdf(
                hw_secret.as_ref(),
                &slot.salt,
                b"drawtune-slot-hardware-v1",
            )
            .map_err(|e| e.to_string())?;

            let vmk = unwrap_vmk(&slot, &hw_kek).map_err(|e| e.to_string())?;
            reset_failed_attempts(&conn, &user.id).map_err(|e| e.to_string())?;
            let _ = insert_audit_log(
                &conn,
                &user.id,
                "Vault Unlocked (Behavioral)",
                &sample.modality,
                Some(score as f64),
                "verified",
            );

            establish_runtime_session(&state, vmk, user.id)?;

            let vault_state = get_vault_state(app, state)?;
            Ok(BehavioralUnlockResponse {
                outcome,
                confidence_score: score,
                message: "Behavioral pattern verified locally.".into(),
                vault_state: Some(vault_state),
            })
        }
        VerificationOutcome::StepUpRequired => {
            let _ = insert_audit_log(
                &conn,
                &user.id,
                "Behavioral Step-Up Prompted",
                &sample.modality,
                Some(score as f64),
                "step-up",
            );
            Ok(BehavioralUnlockResponse {
                outcome,
                confidence_score: score,
                message: "Borderline match. Retry naturally or use Master Password / Backup PIN."
                    .into(),
                vault_state: None,
            })
        }
        VerificationOutcome::Rejected => {
            let (attempts, locked_until) =
                record_failed_attempt(&conn, &user.id).map_err(|e| e.to_string())?;
            let _ = insert_audit_log(
                &conn,
                &user.id,
                "Behavioral Unlock Rejected",
                &sample.modality,
                Some(score as f64),
                "blocked",
            );
            let msg = if locked_until.is_some() {
                "Behavioral verification failed 5 times. Locked for 60s; use Password or Recovery Key."
                    .to_string()
            } else {
                format!(
                    "Pattern did not match (attempt {attempts} of 5). Try again or use fallback authentication."
                )
            };
            Ok(BehavioralUnlockResponse {
                outcome,
                confidence_score: score,
                message: msg,
                vault_state: None,
            })
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetMasterPasswordPayload {
    pub email: String,
    pub verification_proof: String,
    pub recovery_method: String, // "recovery_key" | "pin"
    pub recovery_secret: String,
    pub new_master_password: String,
}

#[tauri::command]
pub fn request_password_reset_otp(email: String) -> Result<OtpRequestResponse, String> {
    let trimmed = email.trim().to_lowercase();
    if !trimmed.contains('@') {
        return Err("Enter a valid email address.".into());
    }
    send_otp_request(&trimmed)
}

#[tauri::command]
pub fn verify_password_reset_otp(
    email: String,
    otp: String,
    challenge_token: String,
    state: State<'_, VaultRuntimeState>,
) -> Result<OtpVerifyResponse, String> {
    let trimmed = email.trim().to_lowercase();
    let resp = send_otp_verify(&trimmed, otp.trim(), &challenge_token)?;
    if resp.verified {
        let mut guard = state
            .verified_otp_reset
            .lock()
            .map_err(|_| "OTP state mutex poisoned".to_string())?;
        *guard = Some((trimmed, now_unix_secs() + 300));
    }
    Ok(resp)
}

/// Resets the Master Password ONLY after Email OTP proof AND local cryptographic
/// unwrap of the existing VMK using the Offline Recovery Key or Backup PIN.
/// Never unlocks the vault directly from Email OTP and never deletes an existing vault.
#[tauri::command]
pub fn reset_master_password_with_recovery(
    app: AppHandle,
    payload: ResetMasterPasswordPayload,
    state: State<'_, VaultRuntimeState>,
) -> Result<(), String> {
    if payload.verification_proof.trim().is_empty() {
        return Err("Email OTP verification proof is required.".into());
    }
    let normalized_email = payload.email.trim().to_lowercase();
    {
        let mut guard = state
            .verified_otp_reset
            .lock()
            .map_err(|_| "OTP state mutex poisoned".to_string())?;
        let valid_session_otp = match guard.take() {
            Some((verified_email, expires_at)) => {
                verified_email == normalized_email && now_unix_secs() <= expires_at
            }
            None => false,
        };
        if !valid_session_otp {
            return Err("Email OTP verification expired or not verified in this session.".into());
        }
    }
    let new_pw = Zeroizing::new(payload.new_master_password);
    if new_pw.len() < 10 {
        return Err("New Master Password must be at least 10 characters.".into());
    }

    let recovery_secret = Zeroizing::new(payload.recovery_secret);
    let conn = open_db_with_sealed_key(&app)?;
    let user = load_primary_user(&conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Recovery failed. Verify your email and local recovery credential.".to_string())?;

    if user.email.trim().to_lowercase() != payload.email.trim().to_lowercase() {
        return Err("Recovery failed. Verify your email and local recovery credential.".into());
    }

    let (slot_type, method_label) = match payload.recovery_method.as_str() {
        "recovery_key" => (SlotType::RecoveryKey, "Offline Recovery Key"),
        "pin" => (SlotType::BackupPin, "Backup PIN"),
        _ => return Err("Select Offline Recovery Key or Backup PIN to unwrap VMK.".into()),
    };

    let slot = load_slot_by_type(&conn, &user.id, slot_type)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{method_label} slot is unavailable."))?;

    let kek = match slot_type {
        SlotType::RecoveryKey => {
            let normalized = Zeroizing::new(recovery_secret.trim().to_uppercase());
            derive_key_hkdf(
                normalized.as_bytes(),
                &slot.salt,
                b"drawtune-slot-recovery-v1",
            )
            .map_err(|e| e.to_string())?
        }
        SlotType::BackupPin => {
            derive_key_argon2id(recovery_secret.as_bytes(), &slot.salt).map_err(|e| e.to_string())?
        }
        _ => return Err("Unsupported recovery slot.".into()),
    };

    let vmk = match unwrap_vmk(&slot, &kek) {
        Ok(k) => k,
        Err(_) => {
            let _ = record_failed_attempt(&conn, &user.id);
            let _ = insert_audit_log(
                &conn,
                &user.id,
                "Password Reset Rejected",
                method_label,
                None,
                "blocked",
            );
            return Err("Recovery credential did not match. Existing vault remains untouched.".into());
        }
    };

    let new_salt = generate_salt();
    let new_pw_kek =
        derive_key_argon2id(new_pw.as_bytes(), &new_salt).map_err(|e| e.to_string())?;
    let updated_slot = wrap_vmk(SlotType::MasterPassword, &new_pw_kek, new_salt, &vmk)
        .map_err(|e| e.to_string())?;

    update_auth_slot(&conn, &user.id, &updated_slot).map_err(|e| e.to_string())?;
    reset_failed_attempts(&conn, &user.id).map_err(|e| e.to_string())?;
    let _ = insert_audit_log(
        &conn,
        &user.id,
        "Master Password Reset",
        &format!("Email OTP + {method_label}"),
        None,
        "verified",
    );

    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedMediaPreviewDto {
    pub item_id: String,
    pub filename: String,
    pub mime_type: String,
    pub supported: bool,
    pub bytes: Vec<u8>,
}

fn require_unlocked_vmk(state: &VaultRuntimeState) -> Result<Zeroizing<[u8; 32]>, String> {
    state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .as_ref()
        .cloned()
        .ok_or_else(|| "Vault is locked. Viewer access denied.".to_string())
}

pub fn open_protected_media_preview_with_deps(
    state: &VaultRuntimeState,
    conn: &Connection,
    vault_dir: &Path,
    item_id: &str,
) -> Result<ProtectedMediaPreviewDto, String> {
    let vmk = require_unlocked_vmk(state)?;
    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    let rec = get_vault_item_record(conn, &user.id, item_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Protected item not found or unauthorized.".to_string())?;

    let expected_size = u64::try_from(rec.original_size_bytes)
        .map_err(|_| "Corrupted vault item size metadata.".to_string())?;
    ensure_within_ipc_file_limit(expected_size, "preview file")?;

    let filename = decrypt_metadata_string(&vmk, b"DTV1_META_NAME", &rec.encrypted_filename)
        .unwrap_or_else(|_| "protected_item".to_string());

    let decrypted = decrypt_vault_blob_to_bytes(vault_dir, &vmk, &rec.vault_blob_uuid)
        .map_err(|e| e.to_string())?;

    if let Err(err) = verify_plaintext_sha256(&decrypted, &rec.sha256_plaintext_tag) {
        let _ = insert_audit_log(
            conn,
            &user.id,
            "Preview Integrity Check Failed",
            "SHA-256 Digest Mismatch",
            None,
            "blocked",
        );
        return Err(err);
    }

    let mime_opt = detect_safe_viewer_mime(&filename, &decrypted);
    let _ = insert_audit_log(
        conn,
        &user.id,
        "In-App Media Preview Opened",
        mime_opt.unwrap_or("unsupported"),
        None,
        "verified",
    );

    match mime_opt {
        Some(mime) => Ok(ProtectedMediaPreviewDto {
            item_id: rec.id,
            filename,
            mime_type: mime.to_string(),
            supported: true,
            bytes: decrypted.to_vec(),
        }),
        None => Ok(ProtectedMediaPreviewDto {
            item_id: rec.id,
            filename,
            mime_type: "application/octet-stream".to_string(),
            supported: false,
            bytes: vec![],
        }),
    }
}

/// Decrypts an authorized protected image or PDF strictly in RAM without writing
/// temporary or public files. Access is immediately denied once the vault locks.
#[tauri::command]
pub fn open_protected_media_preview(
    app: AppHandle,
    item_id: String,
    state: State<'_, VaultRuntimeState>,
) -> Result<ProtectedMediaPreviewDto, String> {
    let conn = open_db_with_sealed_key(&app)?;
    let (_, _, vault_dir) = app_paths(&app)?;
    open_protected_media_preview_with_deps(&state, &conn, &vault_dir, &item_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewer_authorization_fails_when_vault_is_locked_and_revokes_on_wipe() {
        let state = VaultRuntimeState::default();
        assert!(require_unlocked_vmk(&state).is_err());

        {
            let mut active = state.active_vmk.lock().unwrap();
            *active = Some(generate_vmk());
        }
        assert!(require_unlocked_vmk(&state).is_ok());

        // Simulate vault lock wiping VMK
        {
            let mut active = state.active_vmk.lock().unwrap();
            *active = None;
        }
        assert!(require_unlocked_vmk(&state).is_err());
    }

    #[test]
    fn plaintext_sha256_verification_accepts_valid_and_rejects_mismatch() {
        let payload = b"Sensitive financial statement bytes";
        let valid_digest = compute_sha256_hex(payload);
        assert!(verify_plaintext_sha256(payload, &valid_digest).is_ok());

        let tampered_payload = b"Sensitive financial statement byteX";
        assert!(verify_plaintext_sha256(tampered_payload, &valid_digest).is_err());
        assert!(verify_plaintext_sha256(payload, "short_invalid_digest").is_err());
    }

    #[test]
    fn clear_runtime_session_state_wipes_vmk_user_and_pending_otp() {
        let state = VaultRuntimeState::default();
        {
            *state.active_vmk.lock().unwrap() = Some(generate_vmk());
            *state.active_user_id.lock().unwrap() = Some("user-123".into());
            *state.verified_otp_reset.lock().unwrap() =
                Some(("maya@studio.local".into(), now_unix_secs() + 300));
        }

        let cleared_uid = clear_runtime_session_state(&state).unwrap();
        assert_eq!(cleared_uid.as_deref(), Some("user-123"));
        assert!(state.active_vmk.lock().unwrap().is_none());
        assert!(state.active_user_id.lock().unwrap().is_none());
        assert!(state.verified_otp_reset.lock().unwrap().is_none());
    }

    #[test]
    fn stale_otp_reset_proof_is_cleared_on_session_init_and_credential_unlock() {
        let mut conn = open_encrypted_vault_db(
            ":memory:",
            "x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'",
        )
        .unwrap();
        let vmk = generate_vmk();
        let pw_salt = generate_salt();
        let pw_kek = derive_key_argon2id(b"StrongVaultPass#2026", &pw_salt).unwrap();
        let slot = wrap_vmk(SlotType::MasterPassword, &pw_kek, pw_salt, &vmk).unwrap();

        let uid = create_user_and_slots(
            &mut conn,
            "maya@studio.local",
            "Maya Lin",
            "both:tap_rhythm",
            &[slot],
        )
        .unwrap();

        let state = VaultRuntimeState::default();
        // Seed stale verified OTP proof from an earlier incomplete recovery flow
        {
            *state.verified_otp_reset.lock().unwrap() =
                Some(("maya@studio.local".into(), now_unix_secs() + 300));
        }

        // Establishing a new account/behavioral session must wipe stale OTP proof
        establish_runtime_session(&state, vmk.clone(), uid.clone()).unwrap();
        assert!(state.verified_otp_reset.lock().unwrap().is_none());

        // Seed stale proof again, lock, and unlock via credential command helper
        clear_runtime_session_state(&state).unwrap();
        {
            *state.verified_otp_reset.lock().unwrap() =
                Some(("maya@studio.local".into(), now_unix_secs() + 300));
        }

        let resp = unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "password".into(),
                secret: "StrongVaultPass#2026".into(),
            },
            &state,
        )
        .unwrap();
        assert!(resp.is_unlocked);
        assert!(state.verified_otp_reset.lock().unwrap().is_none());
    }

    #[test]
    fn export_and_preview_commands_enforce_sha256_integrity_and_size_limit_before_returning_plaintext() {
        let mut conn = open_encrypted_vault_db(
            ":memory:",
            "x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'",
        )
        .unwrap();
        let vmk = generate_vmk();
        let pw_salt = generate_salt();
        let pw_kek = derive_key_argon2id(b"StrongVaultPass#2026", &pw_salt).unwrap();
        let slot = wrap_vmk(SlotType::MasterPassword, &pw_kek, pw_salt, &vmk).unwrap();

        let uid = create_user_and_slots(
            &mut conn,
            "maya@studio.local",
            "Maya Lin",
            "both:tap_rhythm",
            &[slot],
        )
        .unwrap();

        let state = VaultRuntimeState::default();
        establish_runtime_session(&state, vmk.clone(), uid.clone()).unwrap();

        let mut vault_dir = std::env::temp_dir();
        vault_dir.push(format!("dtv_cmd_integrity_{}", generate_hex_id()));
        let png_bytes: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];
        let enc_valid = encrypt_bytes_to_vault_blob(&vault_dir, &vmk, &png_bytes).unwrap();
        let enc_mismatch = encrypt_bytes_to_vault_blob(&vault_dir, &vmk, &png_bytes).unwrap();
        let enc_huge =
            encrypt_bytes_to_vault_blob(&vault_dir, &vmk, b"oversized-item-placeholder").unwrap();
        assert_ne!(enc_valid.blob_uuid, enc_mismatch.blob_uuid);
        assert_ne!(enc_valid.blob_uuid, enc_huge.blob_uuid);
        assert_ne!(enc_mismatch.blob_uuid, enc_huge.blob_uuid);

        let enc_name = encrypt_metadata_string(&vmk, b"DTV1_META_NAME", "secret_photo.png").unwrap();
        let enc_path = encrypt_metadata_string(&vmk, b"DTV1_META_PATH", "secret_photo.png").unwrap();

        // Insert valid item first
        insert_vault_item(
            &conn,
            &VaultItemRecord {
                id: "itm-valid".into(),
                user_id: uid.clone(),
                media_type: "photo".into(),
                encrypted_filename: enc_name.clone(),
                encrypted_original_path: enc_path.clone(),
                vault_blob_uuid: enc_valid.blob_uuid,
                original_size_bytes: enc_valid.original_size_bytes as i64,
                sha256_plaintext_tag: enc_valid.sha256_plaintext_hex,
                locked_at: "1700000000".into(),
            },
        )
        .unwrap();

        let exported_ok = export_vault_item_with_deps(&state, &conn, &vault_dir, "itm-valid").unwrap();
        assert_eq!(exported_ok, png_bytes);
        let preview_ok =
            open_protected_media_preview_with_deps(&state, &conn, &vault_dir, "itm-valid").unwrap();
        assert!(preview_ok.supported);
        assert_eq!(preview_ok.mime_type, "image/png");
        assert_eq!(preview_ok.bytes, png_bytes);

        // Insert item referencing its own valid .dtv blob with a mismatched SHA-256 tag
        let bad_tag = "0".repeat(64);
        insert_vault_item(
            &conn,
            &VaultItemRecord {
                id: "itm-mismatch".into(),
                user_id: uid.clone(),
                media_type: "photo".into(),
                encrypted_filename: enc_name.clone(),
                encrypted_original_path: enc_path.clone(),
                vault_blob_uuid: enc_mismatch.blob_uuid,
                original_size_bytes: enc_mismatch.original_size_bytes as i64,
                sha256_plaintext_tag: bad_tag.clone(),
                locked_at: "1700000001".into(),
            },
        )
        .unwrap();

        let export_err =
            export_vault_item_with_deps(&state, &conn, &vault_dir, "itm-mismatch").unwrap_err();
        assert!(export_err.contains("integrity verification failed"));
        let preview_err =
            open_protected_media_preview_with_deps(&state, &conn, &vault_dir, "itm-mismatch")
                .unwrap_err();
        assert!(preview_err.contains("integrity verification failed"));

        // Verify audit logs recorded blocked events without leaking plaintext, filename, or digest
        let logs = list_audit_log_records(&conn, &uid).unwrap();
        assert!(logs.iter().any(|l| {
            l.event_type == "Plaintext Integrity Check Failed" && l.status == "blocked"
        }));
        assert!(logs.iter().any(|l| {
            l.event_type == "Preview Integrity Check Failed" && l.status == "blocked"
        }));
        for log in &logs {
            assert!(!log.event_type.contains("secret_photo.png"));
            assert!(!log.auth_method_used.contains("secret_photo.png"));
            assert!(!log.auth_method_used.contains(&bad_tag));
        }

        // Oversized metadata must fail before decrypting blob
        insert_vault_item(
            &conn,
            &VaultItemRecord {
                id: "itm-huge".into(),
                user_id: uid,
                media_type: "document".into(),
                encrypted_filename: enc_name,
                encrypted_original_path: enc_path,
                vault_blob_uuid: enc_huge.blob_uuid,
                original_size_bytes: (MAX_DTV_PLAINTEXT_BYTES + 1) as i64,
                sha256_plaintext_tag: enc_huge.sha256_plaintext_hex,
                locked_at: "1700000002".into(),
            },
        )
        .unwrap();
        let export_huge_err =
            export_vault_item_with_deps(&state, &conn, &vault_dir, "itm-huge").unwrap_err();
        assert!(export_huge_err.contains("25 MiB"));
        let preview_huge_err =
            open_protected_media_preview_with_deps(&state, &conn, &vault_dir, "itm-huge")
                .unwrap_err();
        assert!(preview_huge_err.contains("25 MiB"));

        let _ = std::fs::remove_dir_all(&vault_dir);
    }
}
