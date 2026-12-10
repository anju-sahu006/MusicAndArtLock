pub mod ai;
pub mod auth;
pub mod commands;
pub mod crypto;
pub mod os;
pub mod vault;

use commands::{
    change_backup_pin, change_master_password, delete_vault_item, enroll_behavioral_modality,
    export_vault_item, generate_recovery_key, get_core_status,
    get_enrolled_behavioral_modalities, get_vault_state, import_files_to_vault,
    initialize_zero_knowledge_account, list_audit_logs, list_vault_items, lock_vault_session,
    logout_session, open_protected_media_preview, remove_behavioral_modality,
    request_password_reset_otp, reset_master_password_with_recovery,
    unlock_vault_with_behavioral, unlock_vault_with_credential, update_security_preferences,
    update_session_settings, verify_password_reset_otp, verify_recovery_key, VaultRuntimeState,
};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(VaultRuntimeState::default())
        .invoke_handler(tauri::generate_handler![
            get_core_status,
            get_vault_state,
            generate_recovery_key,
            initialize_zero_knowledge_account,
            unlock_vault_with_credential,
            unlock_vault_with_behavioral,
            enroll_behavioral_modality,
            get_enrolled_behavioral_modalities,
            remove_behavioral_modality,
            change_master_password,
            change_backup_pin,
            verify_recovery_key,
            update_session_settings,
            request_password_reset_otp,
            verify_password_reset_otp,
            reset_master_password_with_recovery,
            open_protected_media_preview,
            lock_vault_session,
            logout_session,
            import_files_to_vault,
            list_vault_items,
            export_vault_item,
            delete_vault_item,
            list_audit_logs,
            update_security_preferences
        ])
        .run(tauri::generate_context!())
        .expect("error while running DrawTune Lock");
}
