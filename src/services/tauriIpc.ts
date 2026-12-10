import { invoke } from '@tauri-apps/api/core';
import type {
  AuditEntry,
  BehavioralEnrollResponse,
  BehavioralPreference,
  BehavioralUnlockResponse,
  OtpRequestResponse,
  OtpVerifyResponse,
  ProtectedMediaPreview,
  RecoveryKeyBundleResponse,
  RemoveBehavioralResponse,
  RhythmicModality,
  VaultItemSummary,
  VaultStateResponse,
} from '@/types/vault';
import type { BehavioralSamplePayload } from '@/utils/behavioralFeatures';
import {
  generateOfflineRecoveryBlocks,
  pickVerificationIndices,
} from '@/utils/recoveryKey';

/**
 * Conservative 25 MiB plaintext cap while Tauri IPC encodes `Vec<u8>` as a JSON
 * number array (`number[]`), multiplying transient RAM ~15-18x across Rust,
 * serde_json text (~3.6-4x), JS arrays (~8x), Uint8Array, Blob, and WebView2.
 */
export const MAX_SAFE_VAULT_FILE_BYTES = 25 * 1024 * 1024;

export class BackendUnavailableError extends Error {
  constructor(
    message = 'Native Rust vault backend is unavailable in browser preview mode. Launch the Tauri desktop app to perform cryptographic operations.',
  ) {
    super(message);
    this.name = 'BackendUnavailableError';
  }
}

export interface InitAccountPayload {
  email: string;
  displayName: string;
  masterPassword: string;
  backupPin: string;
  recoveryKey: string;
  behavioralPreference: BehavioralPreference;
  rhythmicModality: RhythmicModality;
}

export interface ImportFilePayload {
  name: string;
  mediaType: 'photo' | 'folder' | 'document';
  bytes: number[];
}

export interface CoreStatusResponse {
  runtime: 'tauri-native' | 'web-preview';
  osPlatform: string;
  hardwareKeystoreReady: boolean;
  sqlcipherReady: boolean;
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export async function fetchCoreStatus(): Promise<CoreStatusResponse> {
  if (!isTauriRuntime()) {
    return {
      runtime: 'web-preview',
      osPlatform: typeof navigator !== 'undefined' ? navigator.platform : 'Browser',
      hardwareKeystoreReady: false,
      sqlcipherReady: false,
    };
  }
  return invoke<CoreStatusResponse>('get_core_status');
}

export async function fetchVaultState(): Promise<VaultStateResponse> {
  if (!isTauriRuntime()) {
    return {
      vaultExists: false,
      isUnlocked: false,
      displayName: null,
      emailMasked: null,
      itemCount: 0,
      totalEncryptedBytes: 0,
      failedAttempts: 0,
      lockedUntil: null,
      idleTimeoutMinutes: 15,
      hasPendingDtvOpen: false,
      posture: {
        score: null,
        backendConfirmed: false,
        cipherSuite: 'XChaCha20-Poly1305',
        kdf: 'Argon2id (64 MiB)',
        recoveryVerified: false,
        hardwareSlotBound: false,
        backupPinConfigured: false,
        behavioralPreference: 'both',
        rhythmicModality: 'tap_rhythm',
        runtimeMode: 'web-preview',
      },
    };
  }
  return invoke<VaultStateResponse>('get_vault_state');
}

export async function generateRecoveryKeyBundle(): Promise<RecoveryKeyBundleResponse> {
  if (!isTauriRuntime()) {
    const blocks = generateOfflineRecoveryBlocks();
    const verifyIndices = pickVerificationIndices(blocks.length);
    return { blocks, verifyIndices };
  }
  return invoke<RecoveryKeyBundleResponse>('generate_recovery_key');
}

/**
 * Registers the local account & derives the 4-Slot VMK hierarchy inside Rust.
 * Never persists raw secrets in frontend state or browser storage.
 */
export async function initializeZeroKnowledgeAccount(
  payload: InitAccountPayload,
): Promise<VaultStateResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Cannot seal a Zero-Knowledge Vault in browser preview mode. Run the desktop Tauri app to create and persist an encrypted SQLCipher vault.',
    );
  }
  return invoke<VaultStateResponse>('initialize_zero_knowledge_account', { payload });
}

export async function unlockVaultWithCredential(
  method: 'password' | 'pin' | 'recovery_key',
  secret: string,
): Promise<VaultStateResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError();
  }
  return invoke<VaultStateResponse>('unlock_vault_with_credential', {
    payload: { method, secret },
  });
}

export async function sealVaultSession(): Promise<void> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Native Rust session lock requires the Tauri desktop runtime.',
    );
  }
  await invoke('lock_vault_session');
}

export async function importFilesToVault(
  files: ImportFilePayload[],
): Promise<VaultItemSummary[]> {
  for (const file of files) {
    if (file.bytes.length > MAX_SAFE_VAULT_FILE_BYTES) {
      throw new Error(
        `"${file.name}" exceeds the 25 MiB in-memory safety limit for local encryption. Larger files require streaming binary IPC.`,
      );
    }
  }
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'File encryption requires the native Rust XChaCha20-Poly1305 engine. Browser preview will not fake local file locking.',
    );
  }
  return invoke<VaultItemSummary[]>('import_files_to_vault', { files });
}

export async function fetchVaultItems(): Promise<VaultItemSummary[]> {
  if (!isTauriRuntime()) {
    return [];
  }
  const items = await invoke<VaultItemSummary[]>('list_vault_items');
  return Array.isArray(items) ? items : [];
}

export async function exportVaultItemBytes(itemId: string): Promise<Uint8Array> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError();
  }
  const bytes = await invoke<number[]>('export_vault_item', { itemId });
  return new Uint8Array(bytes);
}

export async function deleteVaultItem(itemId: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError();
  }
  await invoke('delete_vault_item', { itemId });
}

export async function fetchAuditLogs(): Promise<AuditEntry[]> {
  if (!isTauriRuntime()) {
    return [];
  }
  const logs = await invoke<AuditEntry[]>('list_audit_logs');
  return Array.isArray(logs) ? logs : [];
}

export async function updateSecurityPreferences(
  behavioralPreference: BehavioralPreference,
  rhythmicModality: RhythmicModality,
): Promise<VaultStateResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Persisting security preferences requires the encrypted SQLCipher backend.',
    );
  }
  return invoke<VaultStateResponse>('update_security_preferences', {
    payload: { behavioralPreference, rhythmicModality },
  });
}

export async function fetchEnrolledBehavioralModalities(): Promise<string[]> {
  if (!isTauriRuntime()) {
    return [];
  }
  const modalities = await invoke<string[]>('get_enrolled_behavioral_modalities');
  return Array.isArray(modalities) ? modalities : [];
}

export async function enrollBehavioralModality(
  samples: BehavioralSamplePayload[],
): Promise<BehavioralEnrollResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Sealing encrypted cancelable behavioral templates requires the native Rust backend.',
    );
  }
  return invoke<BehavioralEnrollResponse>('enroll_behavioral_modality', { samples });
}

export async function unlockVaultWithBehavioral(
  sample: BehavioralSamplePayload,
): Promise<BehavioralUnlockResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Behavioral verification and hardware key unwrapping require the native Rust backend.',
    );
  }
  return invoke<BehavioralUnlockResponse>('unlock_vault_with_behavioral', { sample });
}

export async function requestPasswordResetOtp(
  email: string,
): Promise<OtpRequestResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Email OTP dispatch requires the native Tauri backend connected to the stateless OTP service.',
    );
  }
  return invoke<OtpRequestResponse>('request_password_reset_otp', { email });
}

export async function verifyPasswordResetOtp(
  email: string,
  otp: string,
  challengeToken: string,
): Promise<OtpVerifyResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'OTP verification requires the native Tauri backend connected to the stateless OTP service.',
    );
  }
  return invoke<OtpVerifyResponse>('verify_password_reset_otp', {
    email,
    otp,
    challengeToken,
  });
}

export async function resetMasterPasswordWithRecovery(payload: {
  email: string;
  verificationProof: string;
  recoveryMethod: 'recovery_key' | 'pin';
  recoverySecret: string;
  newMasterPassword: string;
}): Promise<void> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Password reset and VMK re-wrapping require the native Rust backend.',
    );
  }
  await invoke('reset_master_password_with_recovery', { payload });
}

export async function openProtectedMediaPreview(
  itemId: string,
): Promise<ProtectedMediaPreview> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'In-app decrypted preview requires the native Rust cryptographic backend.',
    );
  }
  return invoke<ProtectedMediaPreview>('open_protected_media_preview', { itemId });
}

export async function openPendingDtvPreview(): Promise<ProtectedMediaPreview> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Opening protected .dtv containers requires the native Rust cryptographic backend.',
    );
  }
  return invoke<ProtectedMediaPreview>('open_pending_dtv_preview');
}

export async function changeMasterPassword(
  currentPassword: string,
  newPassword: string,
): Promise<void> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Changing Master Password requires the native Rust cryptographic backend.',
    );
  }
  await invoke('change_master_password', {
    payload: { currentPassword, newPassword },
  });
}

export async function changeBackupPin(
  currentPin: string,
  newPin: string,
): Promise<void> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Changing Backup PIN requires the native Rust cryptographic backend.',
    );
  }
  await invoke('change_backup_pin', {
    payload: { currentPin, newPin },
  });
}

export async function verifyRecoveryKey(recoveryKey: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Recovery Key verification requires the native Rust cryptographic backend.',
    );
  }
  await invoke('verify_recovery_key', { recoveryKey });
}

export async function removeBehavioralModality(
  modality: string,
): Promise<RemoveBehavioralResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Managing behavioral templates requires the encrypted SQLCipher backend.',
    );
  }
  return invoke<RemoveBehavioralResponse>('remove_behavioral_modality', { modality });
}

export async function updateSessionSettings(
  idleTimeoutMinutes: number,
): Promise<VaultStateResponse> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Persisting session timeout settings requires the encrypted SQLCipher backend.',
    );
  }
  return invoke<VaultStateResponse>('update_session_settings', {
    payload: { idleTimeoutMinutes },
  });
}

export async function logoutVaultSession(): Promise<void> {
  if (!isTauriRuntime()) {
    throw new BackendUnavailableError(
      'Native Rust session logout requires the Tauri desktop runtime.',
    );
  }
  await invoke('logout_session');
}
