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
    open_encrypted_vault_db, record_failed_attempt, remove_behavioral_template_transactional,
    reset_failed_attempts, update_auth_policy, update_auth_slot,
    update_auth_slot_transactional, update_idle_timeout, upsert_behavioral_template,
    VaultItemRecord, DEFAULT_IDLE_TIMEOUT_MINUTES,
};
use crate::vault::file_ops::{
    bytes_to_hex, compute_sha256_hex, decrypt_dtv_path_to_bytes, decrypt_metadata_string,
    decrypt_vault_blob_to_bytes, detect_safe_viewer_mime, detect_safe_viewer_mime_from_bytes,
    encrypt_bytes_to_vault_blob, encrypt_metadata_string, generate_hex_id, remove_vault_blob,
    MAX_DTV_PLAINTEXT_BYTES,
};

const RECOVERY_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

#[derive(Default)]
pub struct VaultRuntimeState {
    pub active_vmk: Mutex<Option<Zeroizing<[u8; 32]>>>,
    pub active_user_id: Mutex<Option<String>>,
    pub verified_otp_reset: Mutex<Option<(String, i64)>>,
    pub last_activity_unix: Mutex<Option<i64>>,
    pub idle_timeout_minutes: Mutex<Option<i64>>,
    pub pending_dtv_open: Mutex<Option<PathBuf>>,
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
    pub idle_timeout_minutes: i64,
    pub has_pending_dtv_open: bool,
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeMasterPasswordPayload {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeBackupPinPayload {
    pub current_pin: String,
    pub new_pin: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSessionSettingsPayload {
    pub idle_timeout_minutes: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoveBehavioralResponse {
    pub enrolled_modalities: Vec<String>,
    pub vault_state: VaultStateResponse,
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

pub fn extract_dtv_path_from_args(args: &[String]) -> Option<PathBuf> {
    for raw in args.iter().skip(1) {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains("://") {
            continue;
        }
        let candidate = PathBuf::from(trimmed);
        let is_dtv = candidate
            .extension()
            .and_then(|e| e.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("dtv"))
            .unwrap_or(false);
        if is_dtv {
            return Some(candidate);
        }
    }
    None
}

pub fn set_pending_dtv_path(state: &VaultRuntimeState, path: PathBuf) -> Result<(), String> {
    let mut guard = state
        .pending_dtv_open
        .lock()
        .map_err(|_| "Pending DTV mutex poisoned".to_string())?;
    *guard = Some(path);
    Ok(())
}

pub fn has_pending_dtv_request(state: &VaultRuntimeState) -> Result<bool, String> {
    let guard = state
        .pending_dtv_open
        .lock()
        .map_err(|_| "Pending DTV mutex poisoned".to_string())?;
    Ok(guard.is_some())
}

fn clear_pending_dtv_request(state: &VaultRuntimeState) {
    match state.pending_dtv_open.lock() {
        Ok(mut guard) => *guard = None,
        Err(err) => *err.into_inner() = None,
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

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn establish_runtime_session_at(
    state: &VaultRuntimeState,
    vmk: Zeroizing<[u8; 32]>,
    user_id: String,
    idle_timeout_minutes: i64,
    now_secs: i64,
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
    {
        let mut last = state
            .last_activity_unix
            .lock()
            .map_err(|_| "Activity mutex poisoned".to_string())?;
        *last = Some(now_secs);
    }
    {
        let mut timeout_guard = state
            .idle_timeout_minutes
            .lock()
            .map_err(|_| "Idle timeout mutex poisoned".to_string())?;
        *timeout_guard = Some(idle_timeout_minutes);
    }
    Ok(())
}

fn establish_runtime_session(
    state: &VaultRuntimeState,
    vmk: Zeroizing<[u8; 32]>,
    user_id: String,
    idle_timeout_minutes: i64,
) -> Result<(), String> {
    establish_runtime_session_at(
        state,
        vmk,
        user_id,
        idle_timeout_minutes,
        now_unix_secs(),
    )
}

pub fn require_active_session_at(
    state: &VaultRuntimeState,
    conn_opt: Option<&Connection>,
    now_secs: i64,
    touch_activity: bool,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let vmk = state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .as_ref()
        .cloned()
        .ok_or_else(|| "Vault is locked. Unlock to access protected data.".to_string())?;

    let cached_timeout = *state
        .idle_timeout_minutes
        .lock()
        .map_err(|_| "Idle timeout mutex poisoned".to_string())?;

    let timeout_minutes = match cached_timeout {
        Some(m) => m,
        None => {
            let db_minutes = if let Some(conn) = conn_opt {
                load_primary_user(conn)
                    .map_err(|e| e.to_string())?
                    .map(|u| u.idle_timeout_minutes)
                    .unwrap_or(DEFAULT_IDLE_TIMEOUT_MINUTES)
            } else {
                DEFAULT_IDLE_TIMEOUT_MINUTES
            };
            let mut guard = state
                .idle_timeout_minutes
                .lock()
                .map_err(|_| "Idle timeout mutex poisoned".to_string())?;
            *guard = Some(db_minutes);
            db_minutes
        }
    };

    if timeout_minutes > 0 {
        let last_opt = *state
            .last_activity_unix
            .lock()
            .map_err(|_| "Activity mutex poisoned".to_string())?;
        if let Some(last_secs) = last_opt {
            let timeout_secs = timeout_minutes.saturating_mul(60);
            if now_secs.saturating_sub(last_secs) >= timeout_secs {
                let user_id_opt = clear_runtime_session_state(state)?;
                if let (Some(conn), Some(uid)) = (conn_opt, user_id_opt) {
                    let _ = insert_audit_log(
                        conn,
                        &uid,
                        "Vault Auto-Locked (Idle)",
                        &format!("{timeout_minutes}m Idle Policy"),
                        None,
                        "verified",
                    );
                }
                return Err(
                    "Session expired due to inactivity. Unlock the vault to continue.".into(),
                );
            }
        }
    }

    if touch_activity {
        let mut last = state
            .last_activity_unix
            .lock()
            .map_err(|_| "Activity mutex poisoned".to_string())?;
        *last = Some(now_secs);
    }

    Ok(vmk)
}

fn get_vault_state_with_conn(
    conn: &Connection,
    state: &VaultRuntimeState,
) -> Result<VaultStateResponse, String> {
    // Check idle expiry without updating last_activity_unix on passive state reads
    let _ = require_active_session_at(state, Some(conn), now_unix_secs(), false);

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
            idle_timeout_minutes: DEFAULT_IDLE_TIMEOUT_MINUTES,
            has_pending_dtv_open: has_pending_dtv_request(state)?,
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
        idle_timeout_minutes: user.idle_timeout_minutes,
        has_pending_dtv_open: has_pending_dtv_request(state)?,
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

    establish_runtime_session(&state, vmk, user_id, DEFAULT_IDLE_TIMEOUT_MINUTES)?;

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
                clear_pending_dtv_request(state);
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

            establish_runtime_session(state, vmk, user.id, user.idle_timeout_minutes)?;
            get_vault_state_with_conn(conn, state)
        }
        Err(_) => {
            clear_pending_dtv_request(state);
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
    match state.last_activity_unix.lock() {
        Ok(mut guard) => *guard = None,
        Err(err) => {
            *err.into_inner() = None;
            poisoned = true;
        }
    }
    match state.idle_timeout_minutes.lock() {
        Ok(mut guard) => *guard = None,
        Err(err) => {
            *err.into_inner() = None;
            poisoned = true;
        }
    }
    match state.pending_dtv_open.lock() {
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

    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    let vmk = require_active_session_at(&state, Some(&conn), now_unix_secs(), true)?;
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
    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    let vmk = require_active_session_at(&state, Some(&conn), now_unix_secs(), true)?;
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
    if !constant_time_eq_bytes(actual.as_bytes(), expected.as_bytes()) {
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
    let vmk = require_active_session_at(state, Some(conn), now_unix_secs(), true)?;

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
    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    let _vmk = require_active_session_at(&state, Some(&conn), now_unix_secs(), true)?;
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
    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    let _vmk = require_active_session_at(&state, Some(&conn), now_unix_secs(), true)?;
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
    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    let _vmk = require_active_session_at(&state, Some(&conn), now_unix_secs(), true)?;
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
    ensure_vmk_present(&state)?;
    let mut conn = open_db_with_sealed_key(&app)?;
    let _vmk = require_active_session_at(&state, Some(&conn), now_unix_secs(), true)?;

    let hw_secret = unseal_hardware_secret(&app)?;
    let tek = derive_key_hkdf(
        hw_secret.as_ref(),
        b"drawtune-tek-salt",
        b"drawtune-template-key-v1",
    )
    .map_err(|e| e.to_string())?;

    let (bundle, consistency_score) =
        build_encrypted_template(&tek, &samples).map_err(|e| e.to_string())?;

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
                clear_pending_dtv_request(&state);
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

            establish_runtime_session(&state, vmk, user.id, user.idle_timeout_minutes)?;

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
            clear_pending_dtv_request(&state);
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

const GENERIC_OTP_DISPATCH_MESSAGE: &str =
    "If an account is associated with this email, a 6-digit verification code has been dispatched.";

fn is_valid_email_syntax(email: &str) -> bool {
    let trimmed = email.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.contains('@') {
        return false;
    }
    let Some((host, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    !host.is_empty() && tld.len() >= 2
}

pub fn request_password_reset_otp_with_deps<F>(
    conn: Option<&Connection>,
    email: &str,
    send_fn: F,
) -> Result<OtpRequestResponse, String>
where
    F: FnOnce(&str) -> Result<OtpRequestResponse, String>,
{
    let trimmed = email.trim().to_lowercase();
    if !is_valid_email_syntax(&trimmed) {
        return Err("Enter a valid email address.".into());
    }

    let matches_local_user = match conn {
        Some(c) => match load_primary_user(c).map_err(|e| e.to_string())? {
            Some(user) => user.email.trim().to_lowercase() == trimmed,
            None => false,
        },
        None => false,
    };

    if !matches_local_user {
        // Avoid spamming unrelated addresses and avoid leaking whether an email is registered locally.
        return Ok(OtpRequestResponse {
            accepted: true,
            challenge_token: Some(format!("unmatched.{}", generate_hex_id())),
            cooldown_seconds: Some(60),
            message: GENERIC_OTP_DISPATCH_MESSAGE.to_string(),
        });
    }

    send_fn(&trimmed)
}

#[tauri::command]
pub fn request_password_reset_otp(
    app: AppHandle,
    email: String,
) -> Result<OtpRequestResponse, String> {
    let conn = open_db_with_sealed_key(&app)?;
    request_password_reset_otp_with_deps(Some(&conn), &email, send_otp_request)
}

pub fn verify_password_reset_otp_with_deps<F>(
    conn: Option<&Connection>,
    state: &VaultRuntimeState,
    email: &str,
    otp: &str,
    challenge_token: &str,
    verify_fn: F,
) -> Result<OtpVerifyResponse, String>
where
    F: FnOnce(&str, &str, &str) -> Result<OtpVerifyResponse, String>,
{
    let trimmed = email.trim().to_lowercase();
    if !is_valid_email_syntax(&trimmed) {
        return Err("Enter a valid email address.".into());
    }
    let cleaned_otp = otp.trim();
    if cleaned_otp.len() != 6 || !cleaned_otp.chars().all(|c| c.is_ascii_digit()) {
        return Err("Enter a valid 6-digit verification code.".into());
    }
    let cleaned_token = challenge_token.trim();
    if cleaned_token.is_empty() {
        return Err("Request a verification code first.".into());
    }

    let matches_local_user = match conn {
        Some(c) => match load_primary_user(c).map_err(|e| e.to_string())? {
            Some(user) => user.email.trim().to_lowercase() == trimmed,
            None => false,
        },
        None => false,
    };

    if cleaned_token.starts_with("unmatched.") || !matches_local_user {
        return Err("Verification code is invalid or has expired.".into());
    }

    let resp = verify_fn(&trimmed, cleaned_otp, cleaned_token)?;
    if resp.verified
        && resp
            .verification_proof
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
    {
        let mut guard = state
            .verified_otp_reset
            .lock()
            .map_err(|_| "OTP state mutex poisoned".to_string())?;
        *guard = Some((trimmed, now_unix_secs() + 300));
    }
    Ok(resp)
}

#[tauri::command]
pub fn verify_password_reset_otp(
    app: AppHandle,
    email: String,
    otp: String,
    challenge_token: String,
    state: State<'_, VaultRuntimeState>,
) -> Result<OtpVerifyResponse, String> {
    let conn = open_db_with_sealed_key(&app)?;
    verify_password_reset_otp_with_deps(
        Some(&conn),
        &state,
        &email,
        &otp,
        &challenge_token,
        send_otp_verify,
    )
}

pub fn reset_master_password_with_recovery_with_deps(
    state: &VaultRuntimeState,
    conn: &mut Connection,
    payload: ResetMasterPasswordPayload,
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
        match guard.as_ref() {
            Some((verified_email, expires_at)) if *verified_email == normalized_email => {
                if now_unix_secs() > *expires_at {
                    *guard = None;
                    return Err("Email OTP verification expired or not verified in this session.".into());
                }
            }
            _ => {
                return Err("Email OTP verification expired or not verified in this session.".into());
            }
        }
    }

    let new_pw = Zeroizing::new(payload.new_master_password);
    if new_pw.len() < 10 {
        return Err("New Master Password must be at least 10 characters.".into());
    }

    let recovery_secret = Zeroizing::new(payload.recovery_secret);
    if recovery_secret.trim().is_empty() {
        return Err("Enter your Offline Recovery Key or 6-digit Backup PIN.".into());
    }

    let (slot_type, method_label) = match payload.recovery_method.as_str() {
        "recovery_key" => (SlotType::RecoveryKey, "Offline Recovery Key"),
        "pin" => {
            if recovery_secret.len() != 6 || !recovery_secret.chars().all(|c| c.is_ascii_digit()) {
                return Err("Backup PIN must be exactly 6 digits.".into());
            }
            (SlotType::BackupPin, "Backup PIN")
        }
        _ => return Err("Select Offline Recovery Key or Backup PIN to unwrap VMK.".into()),
    };

    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Recovery failed. Verify your email and local recovery credential.".to_string())?;

    if user.email.trim().to_lowercase() != normalized_email {
        return Err("Recovery failed. Verify your email and local recovery credential.".into());
    }

    if let Some(ref locked_until_str) = user.locked_until {
        if let Ok(until_secs) = locked_until_str.parse::<i64>() {
            let now = now_unix_secs();
            if now < until_secs {
                let remaining = until_secs - now;
                return Err(format!(
                    "Too many failed attempts. Wait {remaining}s before trying recovery again."
                ));
            }
        }
    }

    let slot = load_slot_by_type(conn, &user.id, slot_type)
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
            let (attempts, locked_until) =
                record_failed_attempt(conn, &user.id).map_err(|e| e.to_string())?;
            let _ = insert_audit_log(
                conn,
                &user.id,
                "Password Reset Rejected",
                method_label,
                None,
                "blocked",
            );
            if locked_until.is_some() {
                if let Ok(mut guard) = state.verified_otp_reset.lock() {
                    *guard = None;
                }
                return Err(
                    "Too many failed recovery attempts. Locked for 60s and verification proof invalidated."
                        .into(),
                );
            }
            return Err(format!(
                "Recovery credential did not match (attempt {attempts} of 5). Existing vault remains untouched."
            ));
        }
    };

    let new_salt = generate_salt();
    let new_pw_kek =
        derive_key_argon2id(new_pw.as_bytes(), &new_salt).map_err(|e| e.to_string())?;
    let updated_slot = wrap_vmk(SlotType::MasterPassword, &new_pw_kek, new_salt, &vmk)
        .map_err(|e| e.to_string())?;

    update_auth_slot_transactional(
        conn,
        &user.id,
        &updated_slot,
        "Master Password Reset",
        &format!("Email OTP + {method_label}"),
    )
    .map_err(|e| format!("Failed to persist updated Master Password slot: {e}"))?;

    // Consume single-use OTP session proof only after transactional password update succeeds
    if let Ok(mut guard) = state.verified_otp_reset.lock() {
        *guard = None;
    }

    Ok(())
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
    let mut conn = open_db_with_sealed_key(&app)?;
    reset_master_password_with_recovery_with_deps(&state, &mut conn, payload)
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

fn ensure_vmk_present(state: &VaultRuntimeState) -> Result<(), String> {
    let is_unlocked = state
        .active_vmk
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?
        .is_some();
    if !is_unlocked {
        return Err("Vault is locked. Unlock to access protected data.".to_string());
    }
    Ok(())
}

fn require_unlocked_vmk(state: &VaultRuntimeState) -> Result<Zeroizing<[u8; 32]>, String> {
    require_active_session_at(state, None, now_unix_secs(), false)
}

pub fn open_protected_media_preview_with_deps(
    state: &VaultRuntimeState,
    conn: &Connection,
    vault_dir: &Path,
    item_id: &str,
) -> Result<ProtectedMediaPreviewDto, String> {
    let vmk = require_active_session_at(state, Some(conn), now_unix_secs(), true)?;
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
    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    let (_, _, vault_dir) = app_paths(&app)?;
    open_protected_media_preview_with_deps(&state, &conn, &vault_dir, &item_id)
}

fn sanitize_external_dtv_display_name(dtv_path: &Path, detected_mime: Option<&str>) -> String {
    let raw_stem = dtv_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("protected_file");
    let cleaned_stem: String = raw_stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = if cleaned_stem.trim().is_empty() {
        "protected_file".to_string()
    } else {
        cleaned_stem.trim().to_string()
    };
    let ext = match detected_mime {
        Some("image/png") => ".png",
        Some("image/jpeg") => ".jpg",
        Some("image/webp") => ".webp",
        Some("image/gif") => ".gif",
        Some("image/bmp") => ".bmp",
        Some("application/pdf") => ".pdf",
        _ => ".dtv",
    };
    format!("{stem}{ext}")
}

/// Validates and decrypts a pending OS-launched `.dtv` file strictly in RAM after authentication.
/// Never opens `.dtv` files while locked, never exports plaintext, and fails closed on tampering.
pub fn open_pending_dtv_preview_with_deps(
    state: &VaultRuntimeState,
    conn: &Connection,
    vault_dir: &Path,
) -> Result<ProtectedMediaPreviewDto, String> {
    let vmk = require_active_session_at(state, Some(conn), now_unix_secs(), true)?;
    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    let pending_path = state
        .pending_dtv_open
        .lock()
        .map_err(|_| "Pending DTV mutex poisoned".to_string())?
        .take()
        .ok_or_else(|| "No pending .dtv file open request.".to_string())?;

    let (file_id, decrypted) = match decrypt_dtv_path_to_bytes(&pending_path, &vmk) {
        Ok(res) => res,
        Err(_) => {
            let _ = insert_audit_log(
                conn,
                &user.id,
                "External DTV Open Rejected",
                "Invalid or Unauthorized Container",
                None,
                "blocked",
            );
            return Err(
                "Unable to open .dtv file: container is invalid, tampered, exceeds the 25 MiB safety limit, or does not belong to this vault."
                    .into(),
            );
        }
    };

    let blob_uuid_hex = bytes_to_hex(&file_id);
    let matching_rec = list_vault_item_records(conn, &user.id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|r| r.vault_blob_uuid == blob_uuid_hex);

    if let Some(rec) = matching_rec {
        if rec.original_size_bytes < 0 || rec.original_size_bytes as u64 != decrypted.len() as u64 {
            let _ = insert_audit_log(
                conn,
                &user.id,
                "DTV Preview Integrity Check Failed",
                "Size Metadata Mismatch",
                None,
                "blocked",
            );
            return Err("Vault item size metadata does not match decrypted payload.".into());
        }
        if let Err(err) = verify_plaintext_sha256(&decrypted, &rec.sha256_plaintext_tag) {
            let _ = insert_audit_log(
                conn,
                &user.id,
                "DTV Preview Integrity Check Failed",
                "SHA-256 Digest Mismatch",
                None,
                "blocked",
            );
            return Err(err);
        }
        let filename = decrypt_metadata_string(&vmk, b"DTV1_META_NAME", &rec.encrypted_filename)
            .unwrap_or_else(|_| "protected_item".to_string());
        let mime_opt = detect_safe_viewer_mime(&filename, &decrypted);
        let _ = insert_audit_log(
            conn,
            &user.id,
            "External DTV Preview Opened",
            mime_opt.unwrap_or("unsupported"),
            None,
            "verified",
        );

        return match mime_opt {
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
        };
    }

    // If the file resides directly inside vault_store without an active user DB record, refuse it.
    if let (Ok(canon_file), Ok(canon_vault)) = (
        std::fs::canonicalize(&pending_path),
        std::fs::canonicalize(vault_dir),
    ) {
        if canon_file.starts_with(&canon_vault) {
            let _ = insert_audit_log(
                conn,
                &user.id,
                "External DTV Open Rejected",
                "Unregistered Vault Store Blob",
                None,
                "blocked",
            );
            return Err("Protected vault file has no matching active ownership record.".into());
        }
    }

    let mime_opt = detect_safe_viewer_mime_from_bytes(&decrypted);
    let display_name = sanitize_external_dtv_display_name(&pending_path, mime_opt);
    let _ = insert_audit_log(
        conn,
        &user.id,
        "External DTV Preview Opened",
        mime_opt.unwrap_or("unsupported"),
        None,
        "verified",
    );

    match mime_opt {
        Some(mime) => Ok(ProtectedMediaPreviewDto {
            item_id: format!("dtv:{blob_uuid_hex}"),
            filename: display_name,
            mime_type: mime.to_string(),
            supported: true,
            bytes: decrypted.to_vec(),
        }),
        None => Ok(ProtectedMediaPreviewDto {
            item_id: format!("dtv:{blob_uuid_hex}"),
            filename: display_name,
            mime_type: "application/octet-stream".to_string(),
            supported: false,
            bytes: vec![],
        }),
    }
}

#[tauri::command]
pub fn open_pending_dtv_preview(
    app: AppHandle,
    state: State<'_, VaultRuntimeState>,
) -> Result<ProtectedMediaPreviewDto, String> {
    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    let (_, _, vault_dir) = app_paths(&app)?;
    open_pending_dtv_preview_with_deps(&state, &conn, &vault_dir)
}

fn check_in_session_cooldown(
    state: &VaultRuntimeState,
    locked_until: &Option<String>,
) -> Result<(), String> {
    if let Some(ref locked_until_str) = locked_until {
        if let Ok(until_secs) = locked_until_str.parse::<i64>() {
            let now = now_unix_secs();
            if now < until_secs {
                let remaining = until_secs - now;
                let _ = clear_runtime_session_state(state);
                return Err(format!(
                    "Too many failed verification attempts. Vault locked for {remaining}s."
                ));
            }
        }
    }
    Ok(())
}

fn handle_in_session_verification_failure(
    conn: &Connection,
    state: &VaultRuntimeState,
    user_id: &str,
    event_type: &str,
    method_label: &str,
) -> Result<String, String> {
    let (attempts, locked_until) =
        record_failed_attempt(conn, user_id).map_err(|e| e.to_string())?;
    let _ = insert_audit_log(conn, user_id, event_type, method_label, None, "blocked");
    if locked_until.is_some() {
        let _ = clear_runtime_session_state(state);
        Ok(format!(
            "Invalid {method_label}. Too many failures — vault locked for 60 seconds."
        ))
    } else {
        Ok(format!(
            "Invalid {method_label}. Attempt {attempts} of 5 before lockout."
        ))
    }
}

fn rotate_credential_slot_with_deps(
    state: &VaultRuntimeState,
    conn: &mut Connection,
    slot_type: SlotType,
    current_secret: Zeroizing<String>,
    new_secret: Zeroizing<String>,
) -> Result<(), String> {
    let (method_label, reject_event, success_event, success_method) = match slot_type {
        SlotType::MasterPassword => (
            "Master Password",
            "Master Password Change Rejected",
            "Master Password Changed",
            "Master Password Slot",
        ),
        SlotType::BackupPin => (
            "Backup PIN",
            "Backup PIN Change Rejected",
            "Backup PIN Changed",
            "Backup PIN Slot",
        ),
        _ => return Err("Unsupported credential rotation slot.".into()),
    };

    let active_vmk = require_active_session_at(state, Some(conn), now_unix_secs(), true)?;
    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    check_in_session_cooldown(state, &user.locked_until)?;

    if current_secret.is_empty() {
        return Err(format!("Current {method_label} is required."));
    }
    match slot_type {
        SlotType::MasterPassword => {
            if new_secret.len() < 10 {
                return Err("New Master Password must be at least 10 characters.".into());
            }
        }
        SlotType::BackupPin => {
            if new_secret.len() != 6 || !new_secret.chars().all(|c| c.is_ascii_digit()) {
                return Err("New Backup PIN must be exactly 6 digits.".into());
            }
        }
        _ => {}
    }

    let slot = load_slot_by_type(conn, &user.id, slot_type)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{method_label} slot is not enabled."))?;

    let current_kek =
        derive_key_argon2id(current_secret.as_bytes(), &slot.salt).map_err(|e| e.to_string())?;

    let unwrapped_vmk = match unwrap_vmk(&slot, &current_kek) {
        Ok(k) => k,
        Err(_) => {
            let msg = handle_in_session_verification_failure(
                conn,
                state,
                &user.id,
                reject_event,
                method_label,
            )?;
            return Err(msg);
        }
    };

    if !constant_time_eq_bytes(unwrapped_vmk.as_ref(), active_vmk.as_ref()) {
        let _ = insert_audit_log(conn, &user.id, reject_event, "Session VMK Mismatch", None, "blocked");
        let _ = clear_runtime_session_state(state);
        return Err("Active session key mismatch. Vault locked for safety.".into());
    }

    let new_salt = generate_salt();
    let new_kek =
        derive_key_argon2id(new_secret.as_bytes(), &new_salt).map_err(|e| e.to_string())?;
    let updated_slot =
        wrap_vmk(slot_type, &new_kek, new_salt, &unwrapped_vmk).map_err(|e| e.to_string())?;

    update_auth_slot_transactional(conn, &user.id, &updated_slot, success_event, success_method)
        .map_err(|e| format!("Failed to persist updated {method_label} slot: {e}"))?;

    Ok(())
}

pub fn change_master_password_with_deps(
    state: &VaultRuntimeState,
    conn: &mut Connection,
    payload: ChangeMasterPasswordPayload,
) -> Result<(), String> {
    rotate_credential_slot_with_deps(
        state,
        conn,
        SlotType::MasterPassword,
        Zeroizing::new(payload.current_password),
        Zeroizing::new(payload.new_password),
    )
}

#[tauri::command]
pub fn change_master_password(
    app: AppHandle,
    payload: ChangeMasterPasswordPayload,
    state: State<'_, VaultRuntimeState>,
) -> Result<(), String> {
    ensure_vmk_present(&state)?;
    let mut conn = open_db_with_sealed_key(&app)?;
    change_master_password_with_deps(&state, &mut conn, payload)
}

pub fn change_backup_pin_with_deps(
    state: &VaultRuntimeState,
    conn: &mut Connection,
    payload: ChangeBackupPinPayload,
) -> Result<(), String> {
    rotate_credential_slot_with_deps(
        state,
        conn,
        SlotType::BackupPin,
        Zeroizing::new(payload.current_pin),
        Zeroizing::new(payload.new_pin),
    )
}

#[tauri::command]
pub fn change_backup_pin(
    app: AppHandle,
    payload: ChangeBackupPinPayload,
    state: State<'_, VaultRuntimeState>,
) -> Result<(), String> {
    ensure_vmk_present(&state)?;
    let mut conn = open_db_with_sealed_key(&app)?;
    change_backup_pin_with_deps(&state, &mut conn, payload)
}

pub fn verify_recovery_key_with_deps(
    state: &VaultRuntimeState,
    conn: &Connection,
    recovery_key: String,
) -> Result<(), String> {
    let raw_key = Zeroizing::new(recovery_key);
    let active_vmk = require_active_session_at(state, Some(conn), now_unix_secs(), true)?;
    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    check_in_session_cooldown(state, &user.locked_until)?;

    let normalized = Zeroizing::new(raw_key.trim().to_uppercase());
    if normalized.is_empty() {
        return Err("Enter your 24-character Offline Recovery Key to verify.".into());
    }

    let slot = load_slot_by_type(conn, &user.id, SlotType::RecoveryKey)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Offline Recovery Key slot is not enabled.".to_string())?;

    let rec_kek = derive_key_hkdf(
        normalized.as_bytes(),
        &slot.salt,
        b"drawtune-slot-recovery-v1",
    )
    .map_err(|e| e.to_string())?;

    let unwrapped_vmk = match unwrap_vmk(&slot, &rec_kek) {
        Ok(k) => k,
        Err(_) => {
            let msg = handle_in_session_verification_failure(
                conn,
                state,
                &user.id,
                "Recovery Key Verification Failed",
                "Offline Recovery Key",
            )?;
            return Err(msg);
        }
    };

    if !constant_time_eq_bytes(unwrapped_vmk.as_ref(), active_vmk.as_ref()) {
        let _ = insert_audit_log(
            conn,
            &user.id,
            "Recovery Key Verification Failed",
            "Session VMK Mismatch",
            None,
            "blocked",
        );
        let _ = clear_runtime_session_state(state);
        return Err("Active session key mismatch. Vault locked for safety.".into());
    }

    reset_failed_attempts(conn, &user.id).map_err(|e| e.to_string())?;
    insert_audit_log(
        conn,
        &user.id,
        "Recovery Key Verified",
        "Offline Recovery Key",
        None,
        "verified",
    )
    .map_err(|e| e.to_string())?;

    Ok(())
}

#[tauri::command]
pub fn verify_recovery_key(
    app: AppHandle,
    recovery_key: String,
    state: State<'_, VaultRuntimeState>,
) -> Result<(), String> {
    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    verify_recovery_key_with_deps(&state, &conn, recovery_key)
}

fn validate_behavioral_modality_name(modality: &str) -> Result<(), String> {
    match modality {
        "DRAW_KINEMATIC" | "RHYTHM_TAP" | "MELODY_PITCH" => Ok(()),
        _ => Err("Unsupported behavioral modality identifier.".into()),
    }
}

fn compute_safe_policy_after_removal(
    current_policy: &str,
    remaining_modalities: &[String],
) -> Result<Option<String>, String> {
    if remaining_modalities.is_empty() {
        return Err(
            "Cannot remove the last enrolled behavioral template while behavioral lock policy is active. Enroll another behavioral template first; Master Password, Backup PIN, and Recovery Key remain active fallbacks."
                .into(),
        );
    }

    let (pref, rhythm) = parse_policy(current_policy);
    let has_draw = remaining_modalities.iter().any(|m| m == "DRAW_KINEMATIC");
    let has_tap = remaining_modalities.iter().any(|m| m == "RHYTHM_TAP");
    let has_mic = remaining_modalities.iter().any(|m| m == "MELODY_PITCH");
    let has_any_rhythm = has_tap || has_mic;
    let preferred_rhythm = if rhythm == "melody_mic" && has_mic {
        "melody_mic"
    } else if has_tap {
        "tap_rhythm"
    } else {
        "melody_mic"
    };
    let active_rhythm_ok =
        (rhythm == "tap_rhythm" && has_tap) || (rhythm == "melody_mic" && has_mic);

    let adapted = match pref.as_str() {
        "both" => {
            if !has_draw && has_any_rhythm {
                Some(format!("rhythm:{preferred_rhythm}"))
            } else if has_draw && !has_any_rhythm {
                Some(format!("draw:{rhythm}"))
            } else if has_draw && has_any_rhythm && !active_rhythm_ok {
                Some(format!("both:{preferred_rhythm}"))
            } else {
                None
            }
        }
        "draw" => {
            if !has_draw && has_any_rhythm {
                Some(format!("rhythm:{preferred_rhythm}"))
            } else {
                None
            }
        }
        "rhythm" => {
            if !active_rhythm_ok {
                if has_any_rhythm {
                    Some(format!("rhythm:{preferred_rhythm}"))
                } else if has_draw {
                    Some(format!("draw:{rhythm}"))
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    };

    Ok(adapted)
}

pub fn remove_behavioral_modality_with_deps(
    state: &VaultRuntimeState,
    conn: &mut Connection,
    modality: &str,
) -> Result<RemoveBehavioralResponse, String> {
    validate_behavioral_modality_name(modality)?;
    let _vmk = require_active_session_at(state, Some(conn), now_unix_secs(), true)?;
    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    let enrolled = list_enrolled_modalities(conn, &user.id).map_err(|e| e.to_string())?;
    if !enrolled.iter().any(|m| m == modality) {
        return Err("Selected behavioral template is not currently enrolled.".into());
    }

    let remaining: Vec<String> = enrolled.into_iter().filter(|m| m != modality).collect();
    let next_policy = compute_safe_policy_after_removal(&user.auth_policy_mode, &remaining)?;

    remove_behavioral_template_transactional(conn, &user.id, modality, next_policy.as_deref())
        .map_err(|e| e.to_string())?;

    let enrolled_modalities = list_enrolled_modalities(conn, &user.id).map_err(|e| e.to_string())?;
    let vault_state = get_vault_state_with_conn(conn, state)?;
    Ok(RemoveBehavioralResponse {
        enrolled_modalities,
        vault_state,
    })
}

#[tauri::command]
pub fn remove_behavioral_modality(
    app: AppHandle,
    modality: String,
    state: State<'_, VaultRuntimeState>,
) -> Result<RemoveBehavioralResponse, String> {
    ensure_vmk_present(&state)?;
    let mut conn = open_db_with_sealed_key(&app)?;
    remove_behavioral_modality_with_deps(&state, &mut conn, &modality)
}

pub fn update_session_settings_with_deps(
    state: &VaultRuntimeState,
    conn: &Connection,
    idle_timeout_minutes: i64,
) -> Result<VaultStateResponse, String> {
    let _vmk = require_active_session_at(state, Some(conn), now_unix_secs(), true)?;
    if idle_timeout_minutes != 0 && !(1..=240).contains(&idle_timeout_minutes) {
        return Err(
            "Idle auto-lock timeout must be 0 (disabled) or between 1 and 240 minutes.".into(),
        );
    }

    let user = load_primary_user(conn)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Vault not initialized.".to_string())?;

    update_idle_timeout(conn, &user.id, idle_timeout_minutes).map_err(|e| e.to_string())?;
    {
        let mut timeout_guard = state
            .idle_timeout_minutes
            .lock()
            .map_err(|_| "Idle timeout mutex poisoned".to_string())?;
        *timeout_guard = Some(idle_timeout_minutes);
    }
    let detail = if idle_timeout_minutes == 0 {
        "Auto-Lock Disabled".to_string()
    } else {
        format!("{idle_timeout_minutes} min Idle")
    };
    let _ = insert_audit_log(
        conn,
        &user.id,
        "Session Settings Updated",
        &detail,
        None,
        "verified",
    );

    get_vault_state_with_conn(conn, state)
}

#[tauri::command]
pub fn update_session_settings(
    app: AppHandle,
    payload: UpdateSessionSettingsPayload,
    state: State<'_, VaultRuntimeState>,
) -> Result<VaultStateResponse, String> {
    ensure_vmk_present(&state)?;
    let conn = open_db_with_sealed_key(&app)?;
    update_session_settings_with_deps(&state, &conn, payload.idle_timeout_minutes)
}

pub fn logout_session_with_deps(
    state: &VaultRuntimeState,
    conn_opt: Option<&Connection>,
) -> Result<(), String> {
    let user_id_opt = clear_runtime_session_state(state)?;
    if let (Some(conn), Some(uid)) = (conn_opt, user_id_opt) {
        let _ = insert_audit_log(
            conn,
            &uid,
            "User Logged Out",
            "Explicit Session Logout",
            None,
            "verified",
        );
    }
    Ok(())
}

#[tauri::command]
pub fn logout_session(
    app: AppHandle,
    state: State<'_, VaultRuntimeState>,
) -> Result<(), String> {
    let user_id_opt = clear_runtime_session_state(&state)?;
    if let Some(uid) = user_id_opt {
        if let Ok(conn) = open_db_with_sealed_key(&app) {
            let _ = insert_audit_log(
                &conn,
                &uid,
                "User Logged Out",
                "Explicit Session Logout",
                None,
                "verified",
            );
        }
    }
    Ok(())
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
        establish_runtime_session(
            &state,
            vmk.clone(),
            uid.clone(),
            DEFAULT_IDLE_TIMEOUT_MINUTES,
        )
        .unwrap();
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
        establish_runtime_session(
            &state,
            vmk.clone(),
            uid.clone(),
            DEFAULT_IDLE_TIMEOUT_MINUTES,
        )
        .unwrap();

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

    fn setup_full_test_vault() -> (
        Connection,
        VaultRuntimeState,
        String,
        Zeroizing<[u8; 32]>,
        String,
    ) {
        let mut conn = open_encrypted_vault_db(
            ":memory:",
            "x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'",
        )
        .unwrap();
        let vmk = generate_vmk();
        let pw_salt = generate_salt();
        let pw_kek = derive_key_argon2id(b"OriginalPass#2026", &pw_salt).unwrap();
        let slot_pw = wrap_vmk(SlotType::MasterPassword, &pw_kek, pw_salt, &vmk).unwrap();

        let pin_salt = generate_salt();
        let pin_kek = derive_key_argon2id(b"123456", &pin_salt).unwrap();
        let slot_pin = wrap_vmk(SlotType::BackupPin, &pin_kek, pin_salt, &vmk).unwrap();

        let rec_key = "A2BCD3EFG4HJK5LMN6PQR7ST".to_string();
        let rec_salt = generate_salt();
        let rec_kek =
            derive_key_hkdf(rec_key.as_bytes(), &rec_salt, b"drawtune-slot-recovery-v1").unwrap();
        let slot_rec = wrap_vmk(SlotType::RecoveryKey, &rec_kek, rec_salt, &vmk).unwrap();

        let hw_salt = generate_salt();
        let hw_kek = derive_key_hkdf(&[7u8; 32], &hw_salt, b"drawtune-slot-hardware-v1").unwrap();
        let slot_hw = wrap_vmk(SlotType::HardwareBehavioral, &hw_kek, hw_salt, &vmk).unwrap();

        let uid = create_user_and_slots(
            &mut conn,
            "maya@studio.local",
            "Maya Lin",
            "both:tap_rhythm",
            &[slot_pw, slot_hw, slot_pin, slot_rec],
        )
        .unwrap();

        let state = VaultRuntimeState::default();
        establish_runtime_session(&state, vmk.clone(), uid.clone(), DEFAULT_IDLE_TIMEOUT_MINUTES)
            .unwrap();
        (conn, state, uid, vmk, rec_key)
    }

    #[test]
    fn master_password_rotation_rewraps_same_vmk_preserves_other_slots_and_decrypts_existing_blobs() {
        let (mut conn, state, uid, vmk, rec_key) = setup_full_test_vault();
        let mut vault_dir = std::env::temp_dir();
        vault_dir.push(format!("dtv_pw_rotate_{}", generate_hex_id()));
        let secret_doc = b"%PDF-1.7\nEncrypted before password rotation";
        let enc = encrypt_bytes_to_vault_blob(&vault_dir, &vmk, secret_doc).unwrap();
        let enc_name = encrypt_metadata_string(&vmk, b"DTV1_META_NAME", "legacy.pdf").unwrap();
        let enc_path = encrypt_metadata_string(&vmk, b"DTV1_META_PATH", "legacy.pdf").unwrap();
        insert_vault_item(
            &conn,
            &VaultItemRecord {
                id: "itm-rot".into(),
                user_id: uid.clone(),
                media_type: "document".into(),
                encrypted_filename: enc_name,
                encrypted_original_path: enc_path,
                vault_blob_uuid: enc.blob_uuid,
                original_size_bytes: enc.original_size_bytes as i64,
                sha256_plaintext_tag: enc.sha256_plaintext_hex,
                locked_at: "1700000000".into(),
            },
        )
        .unwrap();

        // Wrong current password rejected
        assert!(change_master_password_with_deps(
            &state,
            &mut conn,
            ChangeMasterPasswordPayload {
                current_password: "WrongPassword#2026".into(),
                new_password: "RotatedStrongPass#2026".into(),
            },
        )
        .is_err());

        // Short new password rejected
        assert!(change_master_password_with_deps(
            &state,
            &mut conn,
            ChangeMasterPasswordPayload {
                current_password: "OriginalPass#2026".into(),
                new_password: "short".into(),
            },
        )
        .is_err());

        // Valid rotation succeeds
        change_master_password_with_deps(
            &state,
            &mut conn,
            ChangeMasterPasswordPayload {
                current_password: "OriginalPass#2026".into(),
                new_password: "RotatedStrongPass#2026".into(),
            },
        )
        .unwrap();

        // Old password fails; new password unlocks; pre-existing blob still decrypts cleanly
        clear_runtime_session_state(&state).unwrap();
        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "password".into(),
                secret: "OriginalPass#2026".into(),
            },
            &state,
        )
        .is_err());

        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "password".into(),
                secret: "RotatedStrongPass#2026".into(),
            },
            &state,
        )
        .unwrap()
        .is_unlocked);

        let exported = export_vault_item_with_deps(&state, &conn, &vault_dir, "itm-rot").unwrap();
        assert_eq!(exported.as_slice(), secret_doc);

        // Other slots (PIN & Recovery Key) remain preserved
        clear_runtime_session_state(&state).unwrap();
        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "pin".into(),
                secret: "123456".into(),
            },
            &state,
        )
        .unwrap()
        .is_unlocked);

        clear_runtime_session_state(&state).unwrap();
        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "recovery_key".into(),
                secret: rec_key,
            },
            &state,
        )
        .unwrap()
        .is_unlocked);

        let _ = std::fs::remove_dir_all(&vault_dir);
    }

    #[test]
    fn backup_pin_rotation_rewraps_same_vmk_and_preserves_password_and_recovery_slots() {
        let (mut conn, state, _uid, _vmk, rec_key) = setup_full_test_vault();

        // Invalid new PIN format rejected
        assert!(change_backup_pin_with_deps(
            &state,
            &mut conn,
            ChangeBackupPinPayload {
                current_pin: "123456".into(),
                new_pin: "12ab56".into(),
            },
        )
        .is_err());

        // Wrong current PIN rejected
        assert!(change_backup_pin_with_deps(
            &state,
            &mut conn,
            ChangeBackupPinPayload {
                current_pin: "000000".into(),
                new_pin: "654321".into(),
            },
        )
        .is_err());

        // Valid rotation succeeds
        change_backup_pin_with_deps(
            &state,
            &mut conn,
            ChangeBackupPinPayload {
                current_pin: "123456".into(),
                new_pin: "654321".into(),
            },
        )
        .unwrap();

        clear_runtime_session_state(&state).unwrap();
        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "pin".into(),
                secret: "123456".into(),
            },
            &state,
        )
        .is_err());

        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "pin".into(),
                secret: "654321".into(),
            },
            &state,
        )
        .unwrap()
        .is_unlocked);

        // Password and Recovery Key remain untouched
        clear_runtime_session_state(&state).unwrap();
        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "password".into(),
                secret: "OriginalPass#2026".into(),
            },
            &state,
        )
        .unwrap()
        .is_unlocked);

        clear_runtime_session_state(&state).unwrap();
        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "recovery_key".into(),
                secret: rec_key,
            },
            &state,
        )
        .unwrap()
        .is_unlocked);
    }

    #[test]
    fn recovery_key_verification_validates_without_modifying_slot_or_leaking_secrets() {
        let (conn, state, uid, _vmk, rec_key) = setup_full_test_vault();
        let before = load_slot_by_type(&conn, &uid, SlotType::RecoveryKey)
            .unwrap()
            .unwrap();

        verify_recovery_key_with_deps(&state, &conn, rec_key.clone()).unwrap();

        // Wrong recovery key fails cleanly and enforces lockout after 5 consecutive misses
        for _ in 0..4 {
            let err =
                verify_recovery_key_with_deps(&state, &conn, "WRONGKEYWRONGKEYWRONGKEY".into())
                    .unwrap_err();
            assert!(!err.contains(&rec_key));
        }
        let fifth_err =
            verify_recovery_key_with_deps(&state, &conn, "WRONGKEYWRONGKEYWRONGKEY".into())
                .unwrap_err();
        assert!(fifth_err.contains("locked"));
        assert!(require_unlocked_vmk(&state).is_err());

        let after = load_slot_by_type(&conn, &uid, SlotType::RecoveryKey)
            .unwrap()
            .unwrap();
        assert_eq!(before.salt, after.salt);
        assert_eq!(before.nonce, after.nonce);
        assert_eq!(before.ciphertext, after.ciphertext);

        let logs = list_audit_log_records(&conn, &uid).unwrap();
        assert!(logs.iter().any(|l| l.event_type == "Recovery Key Verified"));
        for log in &logs {
            assert!(!log.auth_method_used.contains(&rec_key));
        }
    }

    #[test]
    fn behavioral_removal_checks_policy_blocks_last_template_and_preserves_fallbacks() {
        let (mut conn, state, uid, _vmk, _rec_key) = setup_full_test_vault();
        upsert_behavioral_template(&mut conn, &uid, "DRAW_KINEMATIC", b"s1", b"c1", b"k1").unwrap();
        upsert_behavioral_template(&mut conn, &uid, "RHYTHM_TAP", b"s2", b"c2", b"k2").unwrap();

        // Policy is "both:tap_rhythm"; removing DRAW_KINEMATIC safely adapts policy to "rhythm:tap_rhythm"
        let res = remove_behavioral_modality_with_deps(&state, &mut conn, "DRAW_KINEMATIC").unwrap();
        assert_eq!(res.enrolled_modalities, vec!["RHYTHM_TAP".to_string()]);
        assert_eq!(res.vault_state.posture.behavioral_preference, "rhythm");
        assert_eq!(res.vault_state.posture.rhythmic_modality, "tap_rhythm");

        // Attempting to remove the last remaining template (RHYTHM_TAP) must reject cleanly
        let err = remove_behavioral_modality_with_deps(&state, &mut conn, "RHYTHM_TAP").unwrap_err();
        assert!(err.contains("last enrolled behavioral template"));
        assert_eq!(
            list_enrolled_modalities(&conn, &uid).unwrap(),
            vec!["RHYTHM_TAP".to_string()]
        );

        // Fallback slots stay intact
        assert!(load_slot_by_type(&conn, &uid, SlotType::MasterPassword)
            .unwrap()
            .is_some());
        assert!(load_slot_by_type(&conn, &uid, SlotType::BackupPin)
            .unwrap()
            .is_some());
        assert!(load_slot_by_type(&conn, &uid, SlotType::RecoveryKey)
            .unwrap()
            .is_some());
    }

    #[test]
    fn idle_timeout_expiry_and_logout_clear_runtime_state_while_preserving_vault_data() {
        let (conn, state, uid, vmk, _rec_key) = setup_full_test_vault();

        // Validate idle timeout bounds
        assert!(update_session_settings_with_deps(&state, &conn, -1).is_err());
        assert!(update_session_settings_with_deps(&state, &conn, 241).is_err());
        let updated_state = update_session_settings_with_deps(&state, &conn, 5).unwrap();
        assert_eq!(updated_state.idle_timeout_minutes, 5);

        // Advance time beyond 5 minutes -> protected command must fail & auto-lock session
        let future_secs = now_unix_secs() + 301;
        let expired_err =
            require_active_session_at(&state, Some(&conn), future_secs, true).unwrap_err();
        assert!(expired_err.contains("inactivity"));
        assert!(state.active_vmk.lock().unwrap().is_none());
        assert!(state.active_user_id.lock().unwrap().is_none());
        let logs = list_audit_log_records(&conn, &uid).unwrap();
        assert!(logs
            .iter()
            .any(|l| l.event_type == "Vault Auto-Locked (Idle)" && l.status == "verified"));

        // Re-establish session with disabled idle timeout (0) and test explicit logout
        establish_runtime_session(&state, vmk, uid.clone(), 0).unwrap();
        update_session_settings_with_deps(&state, &conn, 0).unwrap();
        assert!(
            require_active_session_at(&state, Some(&conn), now_unix_secs() + 10_000, true).is_ok()
        );

        {
            *state.verified_otp_reset.lock().unwrap() =
                Some(("maya@studio.local".into(), now_unix_secs() + 300));
        }
        logout_session_with_deps(&state, Some(&conn)).unwrap();

        assert!(state.active_vmk.lock().unwrap().is_none());
        assert!(state.active_user_id.lock().unwrap().is_none());
        assert!(state.verified_otp_reset.lock().unwrap().is_none());
        assert!(state.last_activity_unix.lock().unwrap().is_none());
        assert!(state.idle_timeout_minutes.lock().unwrap().is_none());

        // User, slots, and DB records remain completely preserved after logout
        assert!(load_primary_user(&conn).unwrap().is_some());
        assert_eq!(load_enabled_slot_types(&conn, &uid).unwrap().len(), 4);
        let post_logout_logs = list_audit_log_records(&conn, &uid).unwrap();
        assert!(post_logout_logs
            .iter()
            .any(|l| l.event_type == "User Logged Out"));
    }

    #[test]
    fn failed_db_update_during_password_rotation_leaves_original_slot_intact() {
        let (mut conn, state, uid, _vmk, _rec_key) = setup_full_test_vault();
        let before = load_slot_by_type(&conn, &uid, SlotType::MasterPassword)
            .unwrap()
            .unwrap();

        // Simulate DB write failure inside transactional slot rotation
        conn.execute_batch(
            "CREATE TRIGGER fail_slot_update BEFORE UPDATE ON auth_slots BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END;",
        )
        .unwrap();

        let err = change_master_password_with_deps(
            &state,
            &mut conn,
            ChangeMasterPasswordPayload {
                current_password: "OriginalPass#2026".into(),
                new_password: "NewPassword#2026".into(),
            },
        )
        .unwrap_err();
        assert!(err.contains("Failed to persist updated Master Password slot"));

        let after = load_slot_by_type(&conn, &uid, SlotType::MasterPassword)
            .unwrap()
            .unwrap();
        assert_eq!(before.salt, after.salt);
        assert_eq!(before.nonce, after.nonce);
        assert_eq!(before.ciphertext, after.ciphertext);
    }

    #[test]
    fn extract_dtv_path_from_args_accepts_dtv_and_ignores_flags_and_other_extensions() {
        assert_eq!(
            extract_dtv_path_from_args(&[
                "drawtune.exe".into(),
                "--minimized".into(),
                "C:\\vault\\photo.png".into(),
                "C:\\vault\\backup.DTV".into(),
            ]),
            Some(PathBuf::from("C:\\vault\\backup.DTV"))
        );
        assert_eq!(
            extract_dtv_path_from_args(&[
                "drawtune.exe".into(),
                "tauri://localhost".into(),
                "document.pdf".into(),
            ]),
            None
        );
    }

    #[test]
    fn pending_dtv_open_requires_auth_validates_ownership_and_clears_on_fail_lock_and_logout() {
        let (conn, state, uid, vmk, _rec_key) = setup_full_test_vault();
        clear_runtime_session_state(&state).unwrap();

        let mut vault_dir = std::env::temp_dir();
        vault_dir.push(format!("dtv_phase4_cmd_{}", generate_hex_id()));
        let png_bytes: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 9, 8, 7];
        let enc = encrypt_bytes_to_vault_blob(&vault_dir, &vmk, &png_bytes).unwrap();
        let enc_name = encrypt_metadata_string(&vmk, b"DTV1_META_NAME", "album_cover.png").unwrap();
        let enc_path = encrypt_metadata_string(&vmk, b"DTV1_META_PATH", "album_cover.png").unwrap();
        insert_vault_item(
            &conn,
            &VaultItemRecord {
                id: "itm-dtv-open".into(),
                user_id: uid.clone(),
                media_type: "photo".into(),
                encrypted_filename: enc_name,
                encrypted_original_path: enc_path,
                vault_blob_uuid: enc.blob_uuid.clone(),
                original_size_bytes: enc.original_size_bytes as i64,
                sha256_plaintext_tag: enc.sha256_plaintext_hex.clone(),
                locked_at: "1700000000".into(),
            },
        )
        .unwrap();

        let blob_path = vault_dir.join(format!("{}.dtv", enc.blob_uuid));
        set_pending_dtv_path(&state, blob_path.clone()).unwrap();

        // Cold locked state preserves pending flag without exposing raw path
        let locked_state = get_vault_state_with_conn(&conn, &state).unwrap();
        assert!(!locked_state.is_unlocked);
        assert!(locked_state.has_pending_dtv_open);

        // Unauthenticated open MUST fail closed and preserve pending request until unlock
        assert!(open_pending_dtv_preview_with_deps(&state, &conn, &vault_dir).is_err());
        assert!(has_pending_dtv_request(&state).unwrap());

        // Failed auth clears pending DTV request
        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "password".into(),
                secret: "WrongPassword#2026".into(),
            },
            &state,
        )
        .is_err());
        assert!(!has_pending_dtv_request(&state).unwrap());

        // Re-set pending request, unlock legitimately -> preserved -> consumes once in RAM
        set_pending_dtv_path(&state, blob_path.clone()).unwrap();
        let unlocked_state = unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "password".into(),
                secret: "OriginalPass#2026".into(),
            },
            &state,
        )
        .unwrap();
        assert!(unlocked_state.is_unlocked);
        assert!(unlocked_state.has_pending_dtv_open);

        let dto = open_pending_dtv_preview_with_deps(&state, &conn, &vault_dir).unwrap();
        assert_eq!(dto.filename, "album_cover.png");
        assert_eq!(dto.mime_type, "image/png");
        assert!(dto.supported);
        assert_eq!(dto.bytes, png_bytes);
        assert!(!has_pending_dtv_request(&state).unwrap());
        // One-shot consumed
        assert!(open_pending_dtv_preview_with_deps(&state, &conn, &vault_dir).is_err());

        // Wrong-VMK external .dtv fails closed and logs blocked event
        let other_vmk = generate_vmk();
        let mut ext_dir = std::env::temp_dir();
        ext_dir.push(format!("dtv_phase4_ext_{}", generate_hex_id()));
        let foreign = encrypt_bytes_to_vault_blob(&ext_dir, &other_vmk, &png_bytes).unwrap();
        let foreign_path = ext_dir.join(format!("{}.dtv", foreign.blob_uuid));
        set_pending_dtv_path(&state, foreign_path).unwrap();
        assert!(open_pending_dtv_preview_with_deps(&state, &conn, &vault_dir).is_err());

        // Unregistered blob inside vault_store (no active DB record for user) must be rejected
        let orphan = encrypt_bytes_to_vault_blob(&vault_dir, &vmk, &png_bytes).unwrap();
        let orphan_path = vault_dir.join(format!("{}.dtv", orphan.blob_uuid));
        set_pending_dtv_path(&state, orphan_path).unwrap();
        assert!(open_pending_dtv_preview_with_deps(&state, &conn, &vault_dir).is_err());

        // Lock / logout wipe pending DTV requests
        set_pending_dtv_path(&state, blob_path).unwrap();
        assert!(has_pending_dtv_request(&state).unwrap());
        logout_session_with_deps(&state, Some(&conn)).unwrap();
        assert!(!has_pending_dtv_request(&state).unwrap());

        let logs = list_audit_log_records(&conn, &uid).unwrap();
        assert!(logs
            .iter()
            .any(|l| l.event_type == "External DTV Preview Opened" && l.status == "verified"));
        assert!(logs
            .iter()
            .any(|l| l.event_type == "External DTV Open Rejected" && l.status == "blocked"));

        let _ = std::fs::remove_dir_all(&vault_dir);
        let _ = std::fs::remove_dir_all(&ext_dir);
    }

    #[test]
    fn forgot_password_otp_requests_prevent_enumeration_and_surface_delivery_failures() {
        let (conn, state, _uid, _vmk, _rec_key) = setup_full_test_vault();
        clear_runtime_session_state(&state).unwrap();

        // 1. Unmatched email must NOT dispatch an OTP to third-party inbox and must look generic
        let mut called_sender = false;
        let unmatched_resp = request_password_reset_otp_with_deps(
            Some(&conn),
            "stranger@example.com",
            |_email| {
                called_sender = true;
                unreachable!("OTP sender must not be invoked for non-matching email");
            },
        )
        .unwrap();
        assert!(!called_sender);
        assert!(unmatched_resp.accepted);
        let decoy_token = unmatched_resp.challenge_token.unwrap();
        assert!(decoy_token.starts_with("unmatched."));
        assert_eq!(unmatched_resp.message, GENERIC_OTP_DISPATCH_MESSAGE);

        // Decoy challenge verification fails generically without creating OTP reset session
        let decoy_verify_err = verify_password_reset_otp_with_deps(
            Some(&conn),
            &state,
            "stranger@example.com",
            "123456",
            &decoy_token,
            |_, _, _| unreachable!("Verify sender must not be called for unmatched token"),
        )
        .unwrap_err();
        assert!(decoy_verify_err.contains("invalid or has expired"));
        assert!(state.verified_otp_reset.lock().unwrap().is_none());

        // 2. Registered email invokes sender and NEVER fakes success on delivery failure
        let err = request_password_reset_otp_with_deps(
            Some(&conn),
            "Maya@Studio.local",
            |email| {
                assert_eq!(email, "maya@studio.local");
                Err("Email verification delivery service is temporarily unavailable.".into())
            },
        )
        .unwrap_err();
        assert!(err.contains("unavailable"));

        // 3. Successful dispatch + verify sets OTP reset state
        let ok_req = request_password_reset_otp_with_deps(
            Some(&conn),
            "maya@studio.local",
            |_| {
                Ok(OtpRequestResponse {
                    accepted: true,
                    challenge_token: Some("signed-chal.xyz".into()),
                    cooldown_seconds: Some(60),
                    message: GENERIC_OTP_DISPATCH_MESSAGE.into(),
                })
            },
        )
        .unwrap();
        assert!(ok_req.accepted);

        let ok_verify = verify_password_reset_otp_with_deps(
            Some(&conn),
            &state,
            "maya@studio.local",
            "482910",
            &ok_req.challenge_token.unwrap(),
            |email, otp, tok| {
                assert_eq!(email, "maya@studio.local");
                assert_eq!(otp, "482910");
                assert_eq!(tok, "signed-chal.xyz");
                Ok(OtpVerifyResponse {
                    verified: true,
                    verification_proof: Some("signed-proof.abc".into()),
                    message: "Email ownership verified.".into(),
                })
            },
        )
        .unwrap();
        assert!(ok_verify.verified);
        assert!(state.verified_otp_reset.lock().unwrap().is_some());
    }

    #[test]
    fn forgot_password_reset_preserves_vmk_other_slots_and_decrypts_prior_dtv_after_login() {
        let (mut conn, state, uid, vmk, rec_key) = setup_full_test_vault();

        // Encrypt a protected .dtv file BEFORE password reset
        let mut vault_dir = std::env::temp_dir();
        vault_dir.push(format!("dtv_pw_reset_{}", generate_hex_id()));
        let secret_pdf = b"%PDF-1.7\nConfidential financial recovery test\n%%EOF".to_vec();
        let enc = encrypt_bytes_to_vault_blob(&vault_dir, &vmk, &secret_pdf).unwrap();
        let enc_name = encrypt_metadata_string(&vmk, b"DTV1_META_NAME", "statement.pdf").unwrap();
        let enc_path = encrypt_metadata_string(&vmk, b"DTV1_META_PATH", "statement.pdf").unwrap();
        insert_vault_item(
            &conn,
            &VaultItemRecord {
                id: "itm-before-reset".into(),
                user_id: uid.clone(),
                media_type: "document".into(),
                encrypted_filename: enc_name,
                encrypted_original_path: enc_path,
                vault_blob_uuid: enc.blob_uuid.clone(),
                original_size_bytes: enc.original_size_bytes as i64,
                sha256_plaintext_tag: enc.sha256_plaintext_hex.clone(),
                locked_at: "1700000000".into(),
            },
        )
        .unwrap();

        clear_runtime_session_state(&state).unwrap();

        let pin_slot_before = load_slot_by_type(&conn, &uid, SlotType::BackupPin)
            .unwrap()
            .unwrap();
        let rec_slot_before = load_slot_by_type(&conn, &uid, SlotType::RecoveryKey)
            .unwrap()
            .unwrap();
        let hw_slot_before = load_slot_by_type(&conn, &uid, SlotType::HardwareBehavioral)
            .unwrap()
            .unwrap();

        // Reset without verified OTP must fail
        let no_otp_err = reset_master_password_with_recovery_with_deps(
            &state,
            &mut conn,
            ResetMasterPasswordPayload {
                email: "maya@studio.local".into(),
                verification_proof: "signed-proof.abc".into(),
                recovery_method: "recovery_key".into(),
                recovery_secret: rec_key.clone(),
                new_master_password: "RecoveredVault#2027".into(),
            },
        )
        .unwrap_err();
        assert!(no_otp_err.contains("expired or not verified"));

        // Verify OTP in session
        *state.verified_otp_reset.lock().unwrap() =
            Some(("maya@studio.local".into(), now_unix_secs() + 300));

        // Wrong recovery key typo fails WITHOUT wiping verified OTP proof
        let typo_err = reset_master_password_with_recovery_with_deps(
            &state,
            &mut conn,
            ResetMasterPasswordPayload {
                email: "maya@studio.local".into(),
                verification_proof: "signed-proof.abc".into(),
                recovery_method: "recovery_key".into(),
                recovery_secret: "WRONG-RECOVERY-KEY-0000".into(),
                new_master_password: "RecoveredVault#2027".into(),
            },
        )
        .unwrap_err();
        assert!(typo_err.contains("did not match"));
        assert!(state.verified_otp_reset.lock().unwrap().is_some());
        assert!(require_unlocked_vmk(&state).is_err());

        // Succeed using real Recovery Key; vault MUST remain locked until login
        reset_master_password_with_recovery_with_deps(
            &state,
            &mut conn,
            ResetMasterPasswordPayload {
                email: "maya@studio.local".into(),
                verification_proof: "signed-proof.abc".into(),
                recovery_method: "recovery_key".into(),
                recovery_secret: rec_key,
                new_master_password: "RecoveredVault#2027".into(),
            },
        )
        .unwrap();
        assert!(state.verified_otp_reset.lock().unwrap().is_none());
        assert!(require_unlocked_vmk(&state).is_err());

        // Replay of consumed OTP proof fails
        assert!(reset_master_password_with_recovery_with_deps(
            &state,
            &mut conn,
            ResetMasterPasswordPayload {
                email: "maya@studio.local".into(),
                verification_proof: "signed-proof.abc".into(),
                recovery_method: "pin".into(),
                recovery_secret: "123456".into(),
                new_master_password: "AnotherPass#2028".into(),
            },
        )
        .is_err());

        // Other authentication slots remain untouched (never regenerated or erased)
        let pin_slot_after = load_slot_by_type(&conn, &uid, SlotType::BackupPin)
            .unwrap()
            .unwrap();
        let rec_slot_after = load_slot_by_type(&conn, &uid, SlotType::RecoveryKey)
            .unwrap()
            .unwrap();
        let hw_slot_after = load_slot_by_type(&conn, &uid, SlotType::HardwareBehavioral)
            .unwrap()
            .unwrap();
        assert_eq!(pin_slot_before.ciphertext, pin_slot_after.ciphertext);
        assert_eq!(rec_slot_before.ciphertext, rec_slot_after.ciphertext);
        assert_eq!(hw_slot_before.ciphertext, hw_slot_after.ciphertext);

        // Old password MUST fail; new password MUST unlock and decrypt pre-existing .dtv files
        assert!(unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "password".into(),
                secret: "OriginalPass#2026".into(),
            },
            &state,
        )
        .is_err());

        let unlocked = unlock_credential_with_conn(
            &conn,
            UnlockCredentialPayload {
                method: "password".into(),
                secret: "RecoveredVault#2027".into(),
            },
            &state,
        )
        .unwrap();
        assert!(unlocked.is_unlocked);

        let preview =
            open_protected_media_preview_with_deps(&state, &conn, &vault_dir, "itm-before-reset")
                .unwrap();
        assert_eq!(preview.filename, "statement.pdf");
        assert_eq!(preview.mime_type, "application/pdf");
        assert_eq!(preview.bytes, secret_pdf);

        let exported =
            export_vault_item_with_deps(&state, &conn, &vault_dir, "itm-before-reset").unwrap();
        assert_eq!(exported, secret_pdf);

        let _ = std::fs::remove_dir_all(&vault_dir);
    }
}
