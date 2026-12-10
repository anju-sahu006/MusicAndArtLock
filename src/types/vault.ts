export type NavSection =
  | 'dashboard'
  | 'files'
  | 'photos'
  | 'folders'
  | 'settings'
  | 'aura'
  | 'audit';

export const VALID_NAV_SECTIONS: readonly NavSection[] = [
  'dashboard',
  'files',
  'photos',
  'folders',
  'settings',
  'aura',
  'audit',
];

export type BehavioralPreference = 'draw' | 'rhythm' | 'both';
export type RhythmicModality = 'tap_rhythm' | 'melody_mic';
export type AuraVisualState = 'idle' | 'listening' | 'verifying' | 'success' | 'retry';
export type UnlockCredentialMethod = 'password' | 'pin' | 'recovery_key';
export type BehavioralVerificationOutcome = 'VERIFIED' | 'STEP_UP_REQUIRED' | 'REJECTED';
export type SessionEndedReason = 'locked' | 'logged_out' | null;

export interface BehavioralEnrollResponse {
  modality: string;
  consistencyScore: number;
}

export interface BehavioralUnlockResponse {
  outcome: BehavioralVerificationOutcome;
  confidenceScore: number;
  message: string;
  vaultState: VaultStateResponse | null;
}

export interface OtpRequestResponse {
  accepted: boolean;
  challengeToken?: string;
  cooldownSeconds?: number;
  message: string;
}

export interface OtpVerifyResponse {
  verified: boolean;
  verificationProof?: string;
  message: string;
}

export interface ProtectedMediaPreview {
  itemId: string;
  filename: string;
  mimeType: string;
  supported: boolean;
  bytes: number[];
}

export interface SecurityPosture {
  score: number | null;
  backendConfirmed: boolean;
  cipherSuite: 'XChaCha20-Poly1305' | 'AES-256-GCM';
  kdf: 'Argon2id (64 MiB)';
  recoveryVerified: boolean;
  hardwareSlotBound: boolean;
  backupPinConfigured: boolean;
  behavioralPreference: BehavioralPreference;
  rhythmicModality: RhythmicModality;
  runtimeMode: 'tauri-native' | 'web-preview';
}

export interface VaultStateResponse {
  vaultExists: boolean;
  isUnlocked: boolean;
  displayName: string | null;
  emailMasked: string | null;
  itemCount: number;
  totalEncryptedBytes: number;
  failedAttempts: number;
  lockedUntil: string | null;
  idleTimeoutMinutes: number;
  hasPendingDtvOpen?: boolean;
  posture: SecurityPosture;
}

export interface RemoveBehavioralResponse {
  enrolledModalities: string[];
  vaultState: VaultStateResponse;
}

export interface RecoveryKeyBundleResponse {
  blocks: string[];
  verifyIndices: [number, number];
}

export interface VaultItemSummary {
  id: string;
  name: string;
  mediaType: 'photo' | 'folder' | 'document';
  sizeBytes: number;
  lockedAt: string;
  encryptedBlobId: string;
}

export interface AuditEntry {
  id: string;
  eventType: string;
  authMethod: string;
  confidenceScore: number | null;
  status: 'verified' | 'step-up' | 'blocked';
  timestamp: string;
}
