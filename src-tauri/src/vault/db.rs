use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, Result};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use crate::crypto::key_slots::{SealedKeySlot, SlotType};
use crate::os::keystore::OsSecurityProvider;
use crate::vault::file_ops::{bytes_to_hex, generate_hex_id};

pub const DEFAULT_IDLE_TIMEOUT_MINUTES: i64 = 15;

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub auth_policy_mode: String,
    pub failed_attempts: i64,
    pub locked_until: Option<String>,
    pub idle_timeout_minutes: i64,
}

#[derive(Debug, Clone)]
pub struct VaultItemRecord {
    pub id: String,
    pub user_id: String,
    pub media_type: String,
    pub encrypted_filename: String,
    pub encrypted_original_path: String,
    pub vault_blob_uuid: String,
    pub original_size_bytes: i64,
    pub sha256_plaintext_tag: String,
    pub locked_at: String,
}

#[derive(Debug, Clone)]
pub struct AuditLogRecord {
    pub id: String,
    pub event_type: String,
    pub auth_method_used: String,
    pub confidence_score: Option<f64>,
    pub status: String,
    pub timestamp: String,
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_iso_like() -> String {
    format!("{}", now_unix_secs())
}

/// Loads or creates the 256-bit SQLCipher database key sealed by the OS security provider.
pub fn load_or_create_db_key(
    provider: &dyn OsSecurityProvider,
    app_dir: &Path,
) -> std::result::Result<Zeroizing<String>, String> {
    fs::create_dir_all(app_dir).map_err(|e| e.to_string())?;
    let key_file = app_dir.join("db_key.sealed");

    let raw_key = if key_file.exists() {
        let sealed = fs::read(&key_file).map_err(|e| e.to_string())?;
        provider
            .unseal_device_secret("drawtune_sqlcipher_db_key", &sealed)
            .map_err(|e| e.to_string())?
    } else {
        let mut new_key = Zeroizing::new(vec![0u8; 32]);
        rand::thread_rng().fill_bytes(new_key.as_mut());
        let sealed = provider
            .seal_device_secret("drawtune_sqlcipher_db_key", &new_key)
            .map_err(|e| e.to_string())?;
        fs::write(&key_file, sealed).map_err(|e| e.to_string())?;
        new_key
    };

    Ok(Zeroizing::new(format!("x'{}'", bytes_to_hex(&raw_key))))
}

/// Initializes the encrypted SQLCipher database schema matching Section 12
/// of the DrawTune Lock Project Blueprint.
pub fn open_encrypted_vault_db(path: &str, hex_db_key: &str) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "key", hex_db_key)?;
    conn.execute_batch(
        "
        PRAGMA foreign_keys = ON;
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            kdf_salt BLOB NOT NULL,
            auth_policy_mode TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            idle_timeout_minutes INTEGER NOT NULL DEFAULT 15,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS auth_slots (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            slot_type TEXT NOT NULL,
            wrapped_vmk BLOB NOT NULL,
            salt_or_iv BLOB NOT NULL,
            is_enabled INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS behavioral_templates (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            modality TEXT NOT NULL,
            encrypted_projection_seed BLOB NOT NULL,
            encrypted_centroid_vec BLOB NOT NULL,
            calibration_stats BLOB NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            enrolled_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault_folders (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            parent_folder_id TEXT REFERENCES vault_folders(id) ON DELETE CASCADE,
            encrypted_name TEXT NOT NULL,
            original_path_hash TEXT NOT NULL,
            locked_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault_items (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            folder_id TEXT REFERENCES vault_folders(id) ON DELETE SET NULL,
            media_type TEXT NOT NULL,
            encrypted_filename TEXT NOT NULL,
            encrypted_original_path TEXT NOT NULL,
            vault_blob_uuid TEXT NOT NULL UNIQUE,
            original_size_bytes INTEGER NOT NULL,
            sha256_plaintext_tag TEXT NOT NULL,
            is_favorite INTEGER NOT NULL DEFAULT 0,
            locked_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            event_type TEXT NOT NULL,
            auth_method_used TEXT NOT NULL,
            confidence_score REAL,
            status TEXT NOT NULL,
            timestamp TEXT NOT NULL
        );
        ",
    )?;
    ensure_user_idle_timeout_column(&conn)?;
    Ok(conn)
}

fn ensure_user_idle_timeout_column(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(users)")?;
    let col_names = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<String>>>()?;
    if !col_names.iter().any(|c| c == "idle_timeout_minutes") {
        conn.execute(
            "ALTER TABLE users ADD COLUMN idle_timeout_minutes INTEGER NOT NULL DEFAULT 15",
            [],
        )?;
    }
    Ok(())
}

pub fn slot_type_to_str(slot: SlotType) -> &'static str {
    match slot {
        SlotType::MasterPassword => "MASTER_PASSWORD",
        SlotType::HardwareBehavioral => "HARDWARE_BEHAVIORAL",
        SlotType::BackupPin => "BACKUP_PIN",
        SlotType::RecoveryKey => "RECOVERY_KEY",
    }
}

pub fn create_user_and_slots(
    conn: &mut Connection,
    email: &str,
    display_name: &str,
    auth_policy_mode: &str,
    slots: &[SealedKeySlot],
) -> Result<String> {
    let tx = conn.transaction()?;
    let existing_count: i64 =
        tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if existing_count > 0 {
        return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "Existing vault account present; refusing to overwrite existing database contents.",
            ),
        )));
    }

    let user_id = generate_hex_id();
    let now = now_iso_like();

    tx.execute(
        "INSERT INTO users (id, email, display_name, kdf_salt, auth_policy_mode, failed_attempts, locked_until, idle_timeout_minutes, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL, ?6, ?7)",
        params![
            user_id,
            email,
            display_name,
            &slots[0].salt[..],
            auth_policy_mode,
            DEFAULT_IDLE_TIMEOUT_MINUTES,
            now
        ],
    )?;

    for slot in slots {
        let mut combined_wrapped = Vec::with_capacity(24 + slot.ciphertext.len());
        combined_wrapped.extend_from_slice(&slot.nonce);
        combined_wrapped.extend_from_slice(&slot.ciphertext);

        tx.execute(
            "INSERT INTO auth_slots (id, user_id, slot_type, wrapped_vmk, salt_or_iv, is_enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            params![
                generate_hex_id(),
                user_id,
                slot_type_to_str(slot.slot_type),
                combined_wrapped,
                &slot.salt[..],
                now
            ],
        )?;
    }

    tx.execute(
        "INSERT INTO audit_logs (id, user_id, event_type, auth_method_used, confidence_score, status, timestamp)
         VALUES (?1, ?2, 'Zero-Knowledge Vault Created', '4-Slot Key Hierarchy', NULL, 'verified', ?3)",
        params![generate_hex_id(), user_id, now],
    )?;

    tx.commit()?;
    Ok(user_id)
}

pub fn load_primary_user(conn: &Connection) -> Result<Option<UserRecord>> {
    conn.query_row(
        "SELECT id, email, display_name, auth_policy_mode, failed_attempts, locked_until, idle_timeout_minutes FROM users LIMIT 1",
        [],
        |row| {
            Ok(UserRecord {
                id: row.get(0)?,
                email: row.get(1)?,
                display_name: row.get(2)?,
                auth_policy_mode: row.get(3)?,
                failed_attempts: row.get(4)?,
                locked_until: row.get(5)?,
                idle_timeout_minutes: row.get(6)?,
            })
        },
    )
    .optional()
}

pub fn load_enabled_slot_types(conn: &Connection, user_id: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT slot_type FROM auth_slots WHERE user_id = ?1 AND is_enabled = 1",
    )?;
    let rows = stmt.query_map(params![user_id], |row| row.get::<_, String>(0))?;
    rows.collect()
}

pub fn load_slot_by_type(
    conn: &Connection,
    user_id: &str,
    slot_type: SlotType,
) -> Result<Option<SealedKeySlot>> {
    let row = conn
        .query_row(
            "SELECT wrapped_vmk, salt_or_iv FROM auth_slots WHERE user_id = ?1 AND slot_type = ?2 AND is_enabled = 1 LIMIT 1",
            params![user_id, slot_type_to_str(slot_type)],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;

    let Some((wrapped, salt_vec)) = row else {
        return Ok(None);
    };
    if wrapped.len() < 24 || salt_vec.len() != 16 {
        return Ok(None);
    }

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&wrapped[..24]);
    let ciphertext = wrapped[24..].to_vec();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_vec);

    Ok(Some(SealedKeySlot {
        slot_type,
        nonce,
        salt,
        ciphertext,
    }))
}

pub fn record_failed_attempt(conn: &Connection, user_id: &str) -> Result<(i64, Option<String>)> {
    let current: i64 = conn.query_row(
        "SELECT failed_attempts FROM users WHERE id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    let next_attempts = current + 1;
    let locked_until = if next_attempts >= 5 {
        Some((now_unix_secs() + 60).to_string())
    } else {
        None
    };

    conn.execute(
        "UPDATE users SET failed_attempts = ?1, locked_until = ?2 WHERE id = ?3",
        params![next_attempts, locked_until, user_id],
    )?;

    Ok((next_attempts, locked_until))
}

pub fn reset_failed_attempts(conn: &Connection, user_id: &str) -> Result<()> {
    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?1",
        params![user_id],
    )?;
    Ok(())
}

pub fn insert_vault_item(conn: &Connection, item: &VaultItemRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO vault_items (id, user_id, folder_id, media_type, encrypted_filename, encrypted_original_path, vault_blob_uuid, original_size_bytes, sha256_plaintext_tag, is_favorite, locked_at)
         VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
        params![
            item.id,
            item.user_id,
            item.media_type,
            item.encrypted_filename,
            item.encrypted_original_path,
            item.vault_blob_uuid,
            item.original_size_bytes,
            item.sha256_plaintext_tag,
            item.locked_at
        ],
    )?;
    Ok(())
}

pub fn list_vault_item_records(conn: &Connection, user_id: &str) -> Result<Vec<VaultItemRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, user_id, media_type, encrypted_filename, encrypted_original_path, vault_blob_uuid, original_size_bytes, sha256_plaintext_tag, locked_at
         FROM vault_items WHERE user_id = ?1 ORDER BY rowid DESC",
    )?;
    let rows = stmt.query_map(params![user_id], |row| {
        Ok(VaultItemRecord {
            id: row.get(0)?,
            user_id: row.get(1)?,
            media_type: row.get(2)?,
            encrypted_filename: row.get(3)?,
            encrypted_original_path: row.get(4)?,
            vault_blob_uuid: row.get(5)?,
            original_size_bytes: row.get(6)?,
            sha256_plaintext_tag: row.get(7)?,
            locked_at: row.get(8)?,
        })
    })?;
    rows.collect()
}

pub fn get_vault_item_record(
    conn: &Connection,
    user_id: &str,
    item_id: &str,
) -> Result<Option<VaultItemRecord>> {
    conn.query_row(
        "SELECT id, user_id, media_type, encrypted_filename, encrypted_original_path, vault_blob_uuid, original_size_bytes, sha256_plaintext_tag, locked_at
         FROM vault_items WHERE id = ?1 AND user_id = ?2 LIMIT 1",
        params![item_id, user_id],
        |row| {
            Ok(VaultItemRecord {
                id: row.get(0)?,
                user_id: row.get(1)?,
                media_type: row.get(2)?,
                encrypted_filename: row.get(3)?,
                encrypted_original_path: row.get(4)?,
                vault_blob_uuid: row.get(5)?,
                original_size_bytes: row.get(6)?,
                sha256_plaintext_tag: row.get(7)?,
                locked_at: row.get(8)?,
            })
        },
    )
    .optional()
}

pub fn delete_vault_item_record(conn: &Connection, user_id: &str, item_id: &str) -> Result<usize> {
    conn.execute(
        "DELETE FROM vault_items WHERE id = ?1 AND user_id = ?2",
        params![item_id, user_id],
    )
}

pub fn get_storage_stats(conn: &Connection, user_id: &str) -> Result<(i64, i64)> {
    conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(original_size_bytes), 0) FROM vault_items WHERE user_id = ?1",
        params![user_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
}

pub fn insert_audit_log(
    conn: &Connection,
    user_id: &str,
    event_type: &str,
    auth_method_used: &str,
    confidence_score: Option<f64>,
    status: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO audit_logs (id, user_id, event_type, auth_method_used, confidence_score, status, timestamp)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            generate_hex_id(),
            user_id,
            event_type,
            auth_method_used,
            confidence_score,
            status,
            now_iso_like()
        ],
    )?;
    Ok(())
}

pub fn list_audit_log_records(conn: &Connection, user_id: &str) -> Result<Vec<AuditLogRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, event_type, auth_method_used, confidence_score, status, timestamp
         FROM audit_logs WHERE user_id = ?1 ORDER BY rowid DESC LIMIT 50",
    )?;
    let rows = stmt.query_map(params![user_id], |row| {
        Ok(AuditLogRecord {
            id: row.get(0)?,
            event_type: row.get(1)?,
            auth_method_used: row.get(2)?,
            confidence_score: row.get(3)?,
            status: row.get(4)?,
            timestamp: row.get(5)?,
        })
    })?;
    rows.collect()
}

pub fn update_auth_policy(conn: &Connection, user_id: &str, policy_mode: &str) -> Result<()> {
    conn.execute(
        "UPDATE users SET auth_policy_mode = ?1 WHERE id = ?2",
        params![policy_mode, user_id],
    )?;
    Ok(())
}

pub fn update_auth_slot(conn: &Connection, user_id: &str, slot: &SealedKeySlot) -> Result<()> {
    let mut combined_wrapped = Vec::with_capacity(24 + slot.ciphertext.len());
    combined_wrapped.extend_from_slice(&slot.nonce);
    combined_wrapped.extend_from_slice(&slot.ciphertext);
    let now = now_iso_like();

    let updated = conn.execute(
        "UPDATE auth_slots SET wrapped_vmk = ?1, salt_or_iv = ?2, updated_at = ?3
         WHERE user_id = ?4 AND slot_type = ?5 AND is_enabled = 1",
        params![
            combined_wrapped,
            &slot.salt[..],
            now,
            user_id,
            slot_type_to_str(slot.slot_type)
        ],
    )?;
    if updated != 1 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok(())
}

/// Atomically rotates an authentication slot, clears failed attempt counters,
/// and writes an audit log inside a single SQLCipher transaction.
pub fn update_auth_slot_transactional(
    conn: &mut Connection,
    user_id: &str,
    slot: &SealedKeySlot,
    audit_event: &str,
    audit_method: &str,
) -> Result<()> {
    let tx = conn.transaction()?;
    update_auth_slot(&tx, user_id, slot)?;
    reset_failed_attempts(&tx, user_id)?;
    insert_audit_log(&tx, user_id, audit_event, audit_method, None, "verified")?;
    tx.commit()?;
    Ok(())
}

pub fn update_idle_timeout(conn: &Connection, user_id: &str, minutes: i64) -> Result<()> {
    let updated = conn.execute(
        "UPDATE users SET idle_timeout_minutes = ?1 WHERE id = ?2",
        params![minutes, user_id],
    )?;
    if updated != 1 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct BehavioralTemplateRecord {
    pub id: String,
    pub modality: String,
    pub encrypted_projection_seed: Vec<u8>,
    pub encrypted_centroid_vec: Vec<u8>,
    pub calibration_stats: Vec<u8>,
    pub version: i64,
}

pub fn upsert_behavioral_template(
    conn: &mut Connection,
    user_id: &str,
    modality: &str,
    encrypted_projection_seed: &[u8],
    encrypted_centroid_vec: &[u8],
    calibration_stats: &[u8],
) -> Result<()> {
    let tx = conn.transaction()?;
    tx.execute(
        "DELETE FROM behavioral_templates WHERE user_id = ?1 AND modality = ?2",
        params![user_id, modality],
    )?;
    tx.execute(
        "INSERT INTO behavioral_templates (id, user_id, modality, encrypted_projection_seed, encrypted_centroid_vec, calibration_stats, version, enrolled_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
        params![
            generate_hex_id(),
            user_id,
            modality,
            encrypted_projection_seed,
            encrypted_centroid_vec,
            calibration_stats,
            now_iso_like()
        ],
    )?;
    tx.commit()?;
    Ok(())
}

pub fn load_behavioral_template(
    conn: &Connection,
    user_id: &str,
    modality: &str,
) -> Result<Option<BehavioralTemplateRecord>> {
    conn.query_row(
        "SELECT id, modality, encrypted_projection_seed, encrypted_centroid_vec, calibration_stats, version
         FROM behavioral_templates WHERE user_id = ?1 AND modality = ?2 LIMIT 1",
        params![user_id, modality],
        |row| {
            Ok(BehavioralTemplateRecord {
                id: row.get(0)?,
                modality: row.get(1)?,
                encrypted_projection_seed: row.get(2)?,
                encrypted_centroid_vec: row.get(3)?,
                calibration_stats: row.get(4)?,
                version: row.get(5)?,
            })
        },
    )
    .optional()
}

pub fn list_enrolled_modalities(conn: &Connection, user_id: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT modality FROM behavioral_templates WHERE user_id = ?1",
    )?;
    let rows = stmt.query_map(params![user_id], |row| row.get::<_, String>(0))?;
    rows.collect()
}

pub fn delete_behavioral_template(
    conn: &Connection,
    user_id: &str,
    modality: &str,
) -> Result<usize> {
    conn.execute(
        "DELETE FROM behavioral_templates WHERE user_id = ?1 AND modality = ?2",
        params![user_id, modality],
    )
}

/// Atomically deletes a single behavioral template, applies a safe updated behavioral
/// policy if needed, and logs the change without modifying key slots.
pub fn remove_behavioral_template_transactional(
    conn: &mut Connection,
    user_id: &str,
    modality: &str,
    next_policy: Option<&str>,
) -> Result<usize> {
    let tx = conn.transaction()?;
    let deleted = delete_behavioral_template(&tx, user_id, modality)?;
    if deleted == 0 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    if let Some(policy) = next_policy {
        update_auth_policy(&tx, user_id, policy)?;
        insert_audit_log(
            &tx,
            user_id,
            "Behavioral Policy Adapted",
            policy,
            None,
            "verified",
        )?;
    }
    insert_audit_log(
        &tx,
        user_id,
        "Behavioral Template Removed",
        modality,
        None,
        "verified",
    )?;
    tx.commit()?;
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::key_slots::{generate_vmk, wrap_vmk, SlotType};
    use zeroize::Zeroizing;

    #[test]
    fn refuses_to_overwrite_existing_user_and_preserves_vault_items() {
        let mut conn = open_encrypted_vault_db(":memory:", "x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'").unwrap();
        let vmk = generate_vmk();
        let kek = Zeroizing::new([0x22u8; 32]);
        let slot = wrap_vmk(SlotType::MasterPassword, &kek, [1u8; 16], &vmk).unwrap();

        let uid = create_user_and_slots(
            &mut conn,
            "maya@studio.local",
            "Maya Lin",
            "both:tap_rhythm",
            &[slot.clone()],
        )
        .unwrap();

        insert_vault_item(
            &conn,
            &VaultItemRecord {
                id: "item-keep".into(),
                user_id: uid.clone(),
                media_type: "document".into(),
                encrypted_filename: "enc_name".into(),
                encrypted_original_path: "enc_path".into(),
                vault_blob_uuid: "0123456789abcdef0123456789abcdef".into(),
                original_size_bytes: 42,
                sha256_plaintext_tag: "abcd".into(),
                locked_at: "1700000000".into(),
            },
        )
        .unwrap();

        // Attempting to create another user must fail without deleting existing data
        let second = create_user_and_slots(
            &mut conn,
            "attacker@evil.local",
            "Attacker",
            "draw:tap_rhythm",
            &[slot],
        );
        assert!(second.is_err());

        let preserved_user = load_primary_user(&conn).unwrap().unwrap();
        assert_eq!(preserved_user.email, "maya@studio.local");
        let items = list_vault_item_records(&conn, &uid).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "item-keep");
    }

    #[test]
    fn migrates_legacy_users_table_with_idle_timeout_and_preserves_data() {
        let mut db_path = std::env::temp_dir();
        db_path.push(format!("dtv_migration_{}.sqlite", generate_hex_id()));
        let path_str = db_path.to_str().unwrap();
        let db_key = "x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'";

        // Create legacy schema without `idle_timeout_minutes`
        {
            let legacy = Connection::open(path_str).unwrap();
            legacy.pragma_update(None, "key", db_key).unwrap();
            legacy
                .execute_batch(
                    "
                    PRAGMA foreign_keys = ON;
                    CREATE TABLE users (
                        id TEXT PRIMARY KEY,
                        email TEXT NOT NULL UNIQUE,
                        display_name TEXT NOT NULL,
                        kdf_salt BLOB NOT NULL,
                        auth_policy_mode TEXT NOT NULL,
                        failed_attempts INTEGER NOT NULL DEFAULT 0,
                        locked_until TEXT,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE auth_slots (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        slot_type TEXT NOT NULL,
                        wrapped_vmk BLOB NOT NULL,
                        salt_or_iv BLOB NOT NULL,
                        is_enabled INTEGER NOT NULL DEFAULT 1,
                        updated_at TEXT NOT NULL
                    );
                    CREATE TABLE behavioral_templates (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        modality TEXT NOT NULL,
                        encrypted_projection_seed BLOB NOT NULL,
                        encrypted_centroid_vec BLOB NOT NULL,
                        calibration_stats BLOB NOT NULL,
                        version INTEGER NOT NULL DEFAULT 1,
                        enrolled_at TEXT NOT NULL
                    );
                    CREATE TABLE vault_folders (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        parent_folder_id TEXT REFERENCES vault_folders(id) ON DELETE CASCADE,
                        encrypted_name TEXT NOT NULL,
                        original_path_hash TEXT NOT NULL,
                        locked_at TEXT NOT NULL
                    );
                    CREATE TABLE vault_items (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        folder_id TEXT REFERENCES vault_folders(id) ON DELETE SET NULL,
                        media_type TEXT NOT NULL,
                        encrypted_filename TEXT NOT NULL,
                        encrypted_original_path TEXT NOT NULL,
                        vault_blob_uuid TEXT NOT NULL UNIQUE,
                        original_size_bytes INTEGER NOT NULL,
                        sha256_plaintext_tag TEXT NOT NULL,
                        is_favorite INTEGER NOT NULL DEFAULT 0,
                        locked_at TEXT NOT NULL
                    );
                    CREATE TABLE audit_logs (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        event_type TEXT NOT NULL,
                        auth_method_used TEXT NOT NULL,
                        confidence_score REAL,
                        status TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    );
                    INSERT INTO users (id, email, display_name, kdf_salt, auth_policy_mode, failed_attempts, locked_until, created_at)
                    VALUES ('u-legacy', 'maya@studio.local', 'Maya Lin', X'0102030405060708090a0b0c0d0e0f10', 'both:tap_rhythm', 0, NULL, '1700000000');
                    INSERT INTO vault_items (id, user_id, folder_id, media_type, encrypted_filename, encrypted_original_path, vault_blob_uuid, original_size_bytes, sha256_plaintext_tag, is_favorite, locked_at)
                    VALUES ('itm-legacy', 'u-legacy', NULL, 'photo', 'enc_n', 'enc_p', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 512, 'bbbb', 0, '1700000000');
                    ",
                )
                .unwrap();
        }

        // Re-open via production opener -> should migrate safely and keep all existing data
        let migrated = open_encrypted_vault_db(path_str, db_key).unwrap();
        let user = load_primary_user(&migrated).unwrap().unwrap();
        assert_eq!(user.id, "u-legacy");
        assert_eq!(user.idle_timeout_minutes, DEFAULT_IDLE_TIMEOUT_MINUTES);
        let items = list_vault_item_records(&migrated, "u-legacy").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "itm-legacy");

        drop(migrated);
        let _ = fs::remove_file(&db_path);
    }

    #[test]
    fn transactional_slot_update_rolls_back_on_db_failure_without_corrupting_slot() {
        let mut conn = open_encrypted_vault_db(
            ":memory:",
            "x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'",
        )
        .unwrap();
        let vmk = generate_vmk();
        let orig_kek = Zeroizing::new([0x11u8; 32]);
        let orig_slot = wrap_vmk(SlotType::MasterPassword, &orig_kek, [1u8; 16], &vmk).unwrap();

        let uid = create_user_and_slots(
            &mut conn,
            "maya@studio.local",
            "Maya Lin",
            "draw:tap_rhythm",
            &[orig_slot.clone()],
        )
        .unwrap();

        // Install a failing trigger on audit_logs so transaction aborts AFTER update_auth_slot executes
        conn.execute_batch(
            "CREATE TRIGGER abort_audit_insert BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT, 'simulated disk error'); END;",
        )
        .unwrap();

        let new_kek = Zeroizing::new([0x99u8; 32]);
        let new_slot = wrap_vmk(SlotType::MasterPassword, &new_kek, [2u8; 16], &vmk).unwrap();
        let res = update_auth_slot_transactional(
            &mut conn,
            &uid,
            &new_slot,
            "Master Password Changed",
            "Master Password Slot",
        );
        assert!(res.is_err());

        // Original slot must remain completely intact and decryptable with original KEK
        let loaded = load_slot_by_type(&conn, &uid, SlotType::MasterPassword)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.salt, [1u8; 16]);
        assert_eq!(loaded.ciphertext, orig_slot.ciphertext);
    }

    #[test]
    fn deletes_only_selected_behavioral_template_and_preserves_other_slots() {
        let mut conn = open_encrypted_vault_db(
            ":memory:",
            "x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'",
        )
        .unwrap();
        let vmk = generate_vmk();
        let kek = Zeroizing::new([0x22u8; 32]);
        let pw_slot = wrap_vmk(SlotType::MasterPassword, &kek, [1u8; 16], &vmk).unwrap();
        let pin_slot = wrap_vmk(SlotType::BackupPin, &kek, [2u8; 16], &vmk).unwrap();
        let rec_slot = wrap_vmk(SlotType::RecoveryKey, &kek, [3u8; 16], &vmk).unwrap();

        let uid = create_user_and_slots(
            &mut conn,
            "maya@studio.local",
            "Maya Lin",
            "both:tap_rhythm",
            &[pw_slot, pin_slot, rec_slot],
        )
        .unwrap();

        upsert_behavioral_template(&mut conn, &uid, "DRAW_KINEMATIC", b"s1", b"c1", b"k1").unwrap();
        upsert_behavioral_template(&mut conn, &uid, "RHYTHM_TAP", b"s2", b"c2", b"k2").unwrap();

        let removed = remove_behavioral_template_transactional(
            &mut conn,
            &uid,
            "DRAW_KINEMATIC",
            Some("rhythm:tap_rhythm"),
        )
        .unwrap();
        assert_eq!(removed, 1);

        let remaining = list_enrolled_modalities(&conn, &uid).unwrap();
        assert_eq!(remaining, vec!["RHYTHM_TAP".to_string()]);
        assert_eq!(
            load_primary_user(&conn).unwrap().unwrap().auth_policy_mode,
            "rhythm:tap_rhythm"
        );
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
}
