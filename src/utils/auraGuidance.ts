export type AuraGuidanceEvent =
  | 'ONBOARDING_START'
  | 'ONBOARDING_BEHAVIORAL_CHOICE'
  | 'RECOVERY_KEY_STEP'
  | 'VAULT_CREATED'
  | 'ENROLL_CALIBRATION_READY'
  | 'AUTH_DRAW_READY'
  | 'AUTH_RHYTHM_READY'
  | 'AUTH_MIC_READY'
  | 'AUTH_PASSWORD_READY'
  | 'AUTH_PIN_READY'
  | 'AUTH_RECOVERY_READY'
  | 'RECOVERY_OTP_READY'
  | 'VAULT_LOCKED'
  | 'VAULT_UNLOCKED'
  | 'SESSION_EXPIRED'
  | 'USER_LOGGED_OUT'
  | 'PASSWORD_CHANGED'
  | 'PIN_CHANGED'
  | 'RECOVERY_KEY_VERIFIED'
  | 'BEHAVIORAL_REMOVED'
  | 'SESSION_SETTINGS_SAVED'
  | 'FILE_IMPORT_SUCCESS'
  | 'MEDIA_VIEWER_OPENED'
  | 'MEDIA_VIEWER_UNSUPPORTED'
  | 'NAV_DASHBOARD'
  | 'NAV_FILES'
  | 'NAV_PHOTOS'
  | 'NAV_FOLDERS'
  | 'NAV_SETTINGS'
  | 'NAV_AURA'
  | 'NAV_AUDIT'
  | 'ERROR_WARNING'
  | 'TEST_VOICE';

const GUIDANCE_CATALOG: Record<AuraGuidanceEvent, string> = {
  ONBOARDING_START:
    'Welcome to DrawTune Lock. Create your local account and set a strong Master Password.',
  ONBOARDING_BEHAVIORAL_CHOICE:
    'Choose whether to unlock with a hand-drawn pattern, rhythm, or both.',
  RECOVERY_KEY_STEP:
    'Save your offline recovery key securely, then verify two blocks to continue.',
  VAULT_CREATED:
    'Your zero-knowledge vault is sealed locally. You can now protect files or calibrate behavioral locks.',
  ENROLL_CALIBRATION_READY:
    'Provide three natural repetitions to calibrate your cancelable behavioral template.',
  AUTH_DRAW_READY:
    'Draw your signature pattern naturally inside the pad to unlock.',
  AUTH_RHYTHM_READY:
    'Tap the rhythm pad or press Spacebar in your personal cadence.',
  AUTH_MIC_READY:
    'Microphone melody is optional. Grant access only when ready to hum or play.',
  AUTH_PASSWORD_READY:
    'Enter your Master Password to unwrap your local vault key.',
  AUTH_PIN_READY:
    'Enter your 6-digit Backup PIN to unlock the vault.',
  AUTH_RECOVERY_READY:
    'Enter your 24-character Offline Recovery Key to unlock.',
  RECOVERY_OTP_READY:
    'Enter your email address to verify account ownership. Email alone never unlocks your files.',
  VAULT_LOCKED: 'Vault sealed and session keys cleared from memory.',
  VAULT_UNLOCKED: 'Vault unlocked locally. Your protected workspace is ready.',
  SESSION_EXPIRED: 'Session locked automatically due to inactivity. Keys cleared from memory.',
  USER_LOGGED_OUT: 'Signed out cleanly. Your local encrypted vault remains safely sealed.',
  PASSWORD_CHANGED: 'Master Password updated locally. Existing encrypted files remain intact.',
  PIN_CHANGED: 'Backup PIN updated locally without re-encrypting your vault.',
  RECOVERY_KEY_VERIFIED: 'Offline Recovery Key verified against your encrypted vault slot.',
  BEHAVIORAL_REMOVED: 'Behavioral template removed. Password and recovery fallbacks remain active.',
  SESSION_SETTINGS_SAVED: 'Session auto-lock settings updated in encrypted storage.',
  FILE_IMPORT_SUCCESS: 'Selected files encrypted locally into the protected vault.',
  MEDIA_VIEWER_OPENED: 'Protected preview opened strictly in memory.',
  MEDIA_VIEWER_UNSUPPORTED: 'This file format cannot be previewed inline.',
  NAV_DASHBOARD: 'Vault Command Dashboard.',
  NAV_FILES: 'All protected files.',
  NAV_PHOTOS: 'Encrypted photos.',
  NAV_FOLDERS: 'Locked folders.',
  NAV_SETTINGS: 'Security and authentication settings.',
  NAV_AURA: 'Aura voice guidance preferences.',
  NAV_AUDIT: 'Local security activity log.',
  ERROR_WARNING: 'Action could not be completed. Review the on-screen notice.',
  TEST_VOICE: 'Aura offline voice guidance is active and ready.',
};

const SENSITIVE_PATTERNS: RegExp[] = [
  /\b[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}(?:-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}){2,}\b/i, // Recovery keys
  /\b\d{6}\b/, // 6-digit OTPs / PINs
  /\.(pdf|png|jpe?g|webp|gif|bmp|docx?|xlsx?|txt|zip|dtv)\b/i, // Filenames
  /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i, // Email addresses
  /password\s*[:=]/i,
];

export function getSafeGuidanceMessage(event: AuraGuidanceEvent): string {
  return GUIDANCE_CATALOG[event];
}

export function containsSensitiveInfo(text: string): boolean {
  return SENSITIVE_PATTERNS.some((pattern) => pattern.test(text));
}

export function sanitizeSpokenText(text: string): string {
  const trimmed = text.trim();
  if (!trimmed || containsSensitiveInfo(trimmed)) {
    return GUIDANCE_CATALOG.ERROR_WARNING;
  }
  return trimmed;
}
