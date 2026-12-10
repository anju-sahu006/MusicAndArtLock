import { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  Mic,
  Music,
  PenTool,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserCheck,
} from 'lucide-react';
import { BehavioralEnrollPanel } from '@/components/auth/BehavioralEnrollPanel';
import { useAppStore } from '@/stores/appStore';
import type { BehavioralPreference, RhythmicModality } from '@/types/vault';
import type { BehavioralModality } from '@/utils/behavioralFeatures';

interface SecuritySettingsProps {
  onLaunchOnboardingTest: () => void;
}

const BEHAVIORAL_MODALITIES: Array<{
  id: BehavioralModality;
  label: string;
  description: string;
}> = [
  {
    id: 'DRAW_KINEMATIC',
    label: 'Hand-Drawn Canvas',
    description: 'Pointer stroke path, velocity, and timing template',
  },
  {
    id: 'RHYTHM_TAP',
    label: 'Silent Tap Rhythm',
    description: 'Private keystroke/tap cadence intervals',
  },
  {
    id: 'MELODY_PITCH',
    label: 'Melody Pitch',
    description: 'Optional microphone pitch-contour template',
  },
];

const IDLE_PRESETS = [
  { label: 'Disabled', minutes: 0 },
  { label: '5m', minutes: 5 },
  { label: '15m', minutes: 15 },
  { label: '30m', minutes: 30 },
  { label: '60m', minutes: 60 },
];

export function SecuritySettings({ onLaunchOnboardingTest }: SecuritySettingsProps) {
  const {
    vaultExists,
    isVaultUnlocked,
    displayName,
    emailMasked,
    failedAttempts,
    idleTimeoutMinutes,
    posture,
    enrolledModalities,
    isBusy,
    actionError,
    lastNotice,
    saveSecurityPreferences,
    removeBehavioralModality,
    changeMasterPassword,
    changeBackupPin,
    verifyRecoveryKey,
    updateSessionIdleTimeout,
    lockVault,
    logoutVault,
    clearFeedback,
    setActionError,
    triggerGuidance,
    interruptVoice,
  } = useAppStore();

  const [selectedPref, setSelectedPref] = useState<BehavioralPreference>(
    posture.behavioralPreference,
  );
  const [selectedRhythm, setSelectedRhythm] = useState<RhythmicModality>(
    posture.rhythmicModality,
  );
  const [showEnrollStudio, setShowEnrollStudio] = useState(false);
  const [enrollInitialModality, setEnrollInitialModality] =
    useState<BehavioralModality>('DRAW_KINEMATIC');
  const [confirmRemoveModality, setConfirmRemoveModality] =
    useState<BehavioralModality | null>(null);

  // Change Master Password form state (cleared immediately on submit)
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwSubmitting, setPwSubmitting] = useState(false);
  const [pwLocalError, setPwLocalError] = useState<string | null>(null);

  // Change Backup PIN form state (cleared immediately on submit)
  const [currentPin, setCurrentPin] = useState('');
  const [newPin, setNewPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [pinSubmitting, setPinSubmitting] = useState(false);
  const [pinLocalError, setPinLocalError] = useState<string | null>(null);

  // Recovery Key verification state (never echoed or persisted)
  const [recoveryKeyInput, setRecoveryKeyInput] = useState('');
  const [recoverySubmitting, setRecoverySubmitting] = useState(false);
  const [recoveryResult, setRecoveryResult] = useState<'verified' | 'failed' | null>(
    null,
  );

  // Idle Auto-Lock & Logout confirmation
  const [idleInput, setIdleInput] = useState<string>(String(idleTimeoutMinutes));
  const [idleLocalError, setIdleLocalError] = useState<string | null>(null);
  const [confirmLogout, setConfirmLogout] = useState(false);

  useEffect(() => {
    setSelectedPref(posture.behavioralPreference);
    setSelectedRhythm(posture.rhythmicModality);
  }, [posture.behavioralPreference, posture.rhythmicModality]);

  useEffect(() => {
    setIdleInput(String(idleTimeoutMinutes));
  }, [idleTimeoutMinutes]);

  const handleSave = async (
    pref: BehavioralPreference,
    rhythm: RhythmicModality,
  ) => {
    clearFeedback();
    setSelectedPref(pref);
    setSelectedRhythm(rhythm);
    await saveSecurityPreferences(pref, rhythm);
  };

  const handleOpenCalibration = (modality: BehavioralModality) => {
    clearFeedback();
    setEnrollInitialModality(modality);
    setShowEnrollStudio(true);
    triggerGuidance('ENROLL_CALIBRATION_READY');
  };

  const handleConfirmRemoveModality = async (modality: BehavioralModality) => {
    if (isBusy) return;
    setConfirmRemoveModality(null);
    await removeBehavioralModality(modality);
  };

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pwSubmitting || isBusy) return;
    clearFeedback();
    setPwLocalError(null);
    interruptVoice();

    const cur = currentPassword;
    const next = newPassword;
    const conf = confirmPassword;

    // Clear sensitive inputs immediately before async IPC
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');

    if (!cur) {
      const msg = 'Enter your current Master Password.';
      setPwLocalError(msg);
      setActionError(msg);
      return;
    }
    if (next.length < 10) {
      const msg = 'New Master Password must be at least 10 characters.';
      setPwLocalError(msg);
      setActionError(msg);
      return;
    }
    if (next !== conf) {
      const msg = 'New Master Password and confirmation do not match.';
      setPwLocalError(msg);
      setActionError(msg);
      return;
    }

    setPwSubmitting(true);
    try {
      await changeMasterPassword(cur, next);
    } finally {
      setPwSubmitting(false);
    }
  };

  const handlePinSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pinSubmitting || isBusy) return;
    clearFeedback();
    setPinLocalError(null);
    interruptVoice();

    const cur = currentPin;
    const next = newPin;
    const conf = confirmPin;

    // Clear PIN inputs immediately before async IPC
    setCurrentPin('');
    setNewPin('');
    setConfirmPin('');

    if (!/^\d{6}$/.test(cur)) {
      const msg = 'Enter your current 6-digit Backup PIN.';
      setPinLocalError(msg);
      setActionError(msg);
      return;
    }
    if (!/^\d{6}$/.test(next)) {
      const msg = 'New Backup PIN must be exactly 6 digits.';
      setPinLocalError(msg);
      setActionError(msg);
      return;
    }
    if (next !== conf) {
      const msg = 'New Backup PIN and confirmation do not match.';
      setPinLocalError(msg);
      setActionError(msg);
      return;
    }

    setPinSubmitting(true);
    try {
      await changeBackupPin(cur, next);
    } finally {
      setPinSubmitting(false);
    }
  };

  const handleRecoveryVerifySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (recoverySubmitting || isBusy) return;
    clearFeedback();
    setRecoveryResult(null);
    interruptVoice();

    const candidate = recoveryKeyInput.trim().toUpperCase();
    // Clear recovery key input immediately without persisting or echoing
    setRecoveryKeyInput('');

    if (!candidate) {
      setActionError('Enter your 24-character Offline Recovery Key to verify.');
      return;
    }

    setRecoverySubmitting(true);
    try {
      const ok = await verifyRecoveryKey(candidate);
      setRecoveryResult(ok ? 'verified' : 'failed');
    } finally {
      setRecoverySubmitting(false);
    }
  };

  const handleIdleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isBusy) return;
    clearFeedback();
    setIdleLocalError(null);

    const trimmed = idleInput.trim();
    if (!/^\d+$/.test(trimmed)) {
      const msg = 'Enter 0 (disabled) or a whole number between 1 and 240 minutes.';
      setIdleLocalError(msg);
      setActionError(msg);
      return;
    }
    const minutes = Number(trimmed);
    if (!Number.isInteger(minutes) || (minutes !== 0 && (minutes < 1 || minutes > 240))) {
      const msg = 'Idle timeout must be 0 (disabled) or between 1 and 240 minutes.';
      setIdleLocalError(msg);
      setActionError(msg);
      return;
    }
    await updateSessionIdleTimeout(minutes);
  };

  return (
    <section className="space-y-6 px-6 py-4 pb-24">
      <div>
        <h1 className="font-heading text-[24px] font-semibold tracking-[-0.015em] text-[#F8FAFC]">
          Security &amp; Authentication Settings
        </h1>
        <p className="mt-1 text-[14px] text-[#CBD5E1]">
          Manage account profile, credential rotation, behavioral lock methods, and session policy.
        </p>
      </div>

      {actionError && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-2xl border border-[#EF4444]/35 bg-[#EF4444]/10 px-4 py-3 text-[13px] text-[#FCA5A5]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
          <span>{actionError}</span>
        </div>
      )}
      {!actionError && lastNotice && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-2xl border border-[#10B981]/35 bg-[#10B981]/10 px-4 py-3 text-[13px] text-[#A7F3D0]"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#10B981]" />
          <span>{lastNotice}</span>
        </div>
      )}

      {showEnrollStudio && (
        <BehavioralEnrollPanel
          initialModality={enrollInitialModality}
          onClose={() => setShowEnrollStudio(false)}
        />
      )}

      {/* Account & Vault Profile Card */}
      <div className="dt-card rounded-2xl p-6" aria-label="Account and Vault Profile">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="dt-icon-glow flex h-11 w-11 items-center justify-center rounded-xl border border-[#22D3EE]/35 bg-[#121C36] text-[#22D3EE]">
              <UserCheck className="h-5 w-5" />
            </div>
            <div>
              <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
                Account &amp; Vault Profile
              </h2>
              <p className="text-[12px] text-[#94A3B8]">
                Local zero-knowledge identity and runtime vault status
              </p>
            </div>
          </div>
          <span
            className={`font-mono-tech rounded-full border px-3 py-1 text-[11px] font-medium ${
              posture.backendConfirmed && isVaultUnlocked
                ? 'border-[#10B981]/35 bg-[#10B981]/10 text-[#10B981]'
                : 'border-[#F59E0B]/35 bg-[#F59E0B]/10 text-[#F59E0B]'
            }`}
          >
            {posture.backendConfirmed
              ? isVaultUnlocked
                ? 'Session Unlocked'
                : 'Session Sealed'
              : 'Preview Mode'}
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-3.5 py-2.5">
            <p className="text-[11px] text-[#94A3B8]">Display Name</p>
            <p className="mt-0.5 truncate text-[14px] font-medium text-[#F8FAFC]">
              {displayName ?? (vaultExists ? 'Vault User' : 'Not Initialized')}
            </p>
          </div>
          <div className="rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-3.5 py-2.5">
            <p className="text-[11px] text-[#94A3B8]">Masked Email</p>
            <p className="font-mono-tech mt-0.5 truncate text-[13px] text-[#22D3EE]">
              {emailMasked ?? '—'}
            </p>
          </div>
          <div className="rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-3.5 py-2.5">
            <p className="text-[11px] text-[#94A3B8]">Vault Status</p>
            <p className="mt-0.5 text-[14px] font-medium text-[#F8FAFC]">
              {vaultExists
                ? posture.runtimeMode === 'tauri-native'
                  ? 'Encrypted SQLCipher'
                  : 'Initialized'
                : 'Not Initialized'}
            </p>
          </div>
          <div className="rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-3.5 py-2.5">
            <p className="text-[11px] text-[#94A3B8]">Security Score / Failures</p>
            <p className="font-mono-tech mt-0.5 text-[13px] text-[#CBD5E1]">
              {posture.backendConfirmed && posture.score !== null
                ? `${posture.score}/100`
                : 'Unconfirmed'}{' '}
              • {failedAttempts}/5 fails
            </p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Behavioral Mode & Template Management */}
        <div className="dt-card rounded-2xl p-6">
          <div className="flex items-center justify-between">
            <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
              Behavioral Authentication Mode
            </h2>
            {isBusy && <Loader2 className="h-4 w-4 animate-spin text-[#22D3EE]" />}
          </div>
          <p className="mt-1 text-[13px] text-[#94A3B8]">
            Choose your primary unlock flow persisted in encrypted SQLCipher.
          </p>

          <div className="mt-4 space-y-2.5">
            {[
              { id: 'draw' as const, label: 'Hand-Drawn Password Only', icon: PenTool },
              { id: 'rhythm' as const, label: 'Rhythm / Melody Only', icon: Music },
              {
                id: 'both' as const,
                label: 'Dual-Factor (Draw + Rhythm / Melody)',
                icon: Sparkles,
              },
            ].map((item) => {
              const Icon = item.icon;
              const selected = selectedPref === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  disabled={isBusy}
                  onClick={() => void handleSave(item.id, selectedRhythm)}
                  className={`flex w-full items-center justify-between rounded-xl border px-4 py-3 text-left transition-colors disabled:opacity-60 ${
                    selected
                      ? 'border-[#22D3EE] bg-[#121C36]'
                      : 'border-slate-400/15 bg-[#060B18]/70 hover:border-[#3B82F6]/45'
                  }`}
                >
                  <span className="flex items-center gap-3 text-[14px] font-medium text-[#F8FAFC]">
                    <Icon className="h-4 w-4 text-[#22D3EE]" />
                    {item.label}
                  </span>
                  {selected && (
                    <span className="text-[12px] font-medium text-[#22D3EE]">Selected</span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="mt-5 border-t border-slate-400/10 pt-4">
            <p className="text-[13px] font-medium text-[#CBD5E1]">Default Rhythmic Input</p>
            <div className="mt-2.5 flex flex-wrap gap-2.5">
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void handleSave(selectedPref, 'tap_rhythm')}
                className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-[13px] font-medium disabled:opacity-60 ${
                  selectedRhythm === 'tap_rhythm'
                    ? 'border-[#3B82F6] bg-[#121C36] text-[#F8FAFC]'
                    : 'border-slate-400/15 bg-[#060B18] text-[#94A3B8]'
                }`}
              >
                <Music className="h-4 w-4 text-[#22D3EE]" />
                Silent Tap Rhythm (Default)
              </button>

              <button
                type="button"
                disabled={isBusy}
                onClick={() => void handleSave(selectedPref, 'melody_mic')}
                className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-[13px] font-medium disabled:opacity-60 ${
                  selectedRhythm === 'melody_mic'
                    ? 'border-[#8B5CF6] bg-[#121C36] text-[#F8FAFC]'
                    : 'border-slate-400/15 bg-[#060B18] text-[#94A3B8]'
                }`}
              >
                <Mic className="h-4 w-4 text-[#8B5CF6]" />
                Microphone Melody (Optional)
              </button>
            </div>
          </div>

          {/* Per-Modality Enrollment Management */}
          <div className="mt-5 space-y-2.5 border-t border-slate-400/10 pt-4">
            <div className="flex items-center justify-between">
              <p className="text-[13px] font-medium text-[#CBD5E1]">
                Enrolled Behavioral Templates
              </p>
              <button
                type="button"
                onClick={() => {
                  const nextState = !showEnrollStudio;
                  setShowEnrollStudio(nextState);
                  if (nextState) triggerGuidance('ENROLL_CALIBRATION_READY');
                }}
                className="text-[12px] font-medium text-[#22D3EE] hover:underline"
              >
                {showEnrollStudio ? 'Hide Studio' : 'Open Studio'}
              </button>
            </div>

            {BEHAVIORAL_MODALITIES.map((mod) => {
              const isEnrolled = enrolledModalities.includes(mod.id);
              const confirming = confirmRemoveModality === mod.id;
              return (
                <div
                  key={mod.id}
                  className="rounded-xl border border-slate-400/12 bg-[#060B18]/75 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-[13px] font-medium text-[#F8FAFC]">
                        {mod.label}{' '}
                        <span className="font-mono-tech text-[11px] text-[#94A3B8]">
                          ({mod.id})
                        </span>
                      </p>
                      <p className="text-[11px] text-[#94A3B8]">{mod.description}</p>
                    </div>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                        isEnrolled
                          ? 'border border-[#10B981]/35 bg-[#10B981]/10 text-[#10B981]'
                          : 'border border-slate-600/40 bg-[#0C1428] text-[#94A3B8]'
                      }`}
                    >
                      {isEnrolled ? 'Enrolled' : 'Not Enrolled'}
                    </span>
                  </div>

                  <div className="mt-2.5 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => handleOpenCalibration(mod.id)}
                      aria-label={`${isEnrolled ? 'Recalibrate' : 'Enroll'} ${mod.label}`}
                      className="dt-btn-glass inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[12px] font-medium disabled:opacity-60"
                    >
                      <RefreshCw className="h-3.5 w-3.5 text-[#22D3EE]" />
                      <span>{isEnrolled ? 'Recalibrate' : 'Enroll'}</span>
                    </button>

                    {isEnrolled && !confirming && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => setConfirmRemoveModality(mod.id)}
                        aria-label={`Remove ${mod.label}`}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[#EF4444]/30 bg-[#EF4444]/10 px-2.5 py-1.5 text-[12px] font-medium text-[#FCA5A5] hover:bg-[#EF4444]/20 disabled:opacity-60"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>Remove</span>
                      </button>
                    )}

                    {isEnrolled && confirming && (
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleConfirmRemoveModality(mod.id)}
                          aria-label={`Confirm remove ${mod.label}`}
                          className="rounded-lg border border-[#EF4444]/50 bg-[#EF4444]/25 px-2.5 py-1 text-[11px] font-semibold text-[#FCA5A5] hover:bg-[#EF4444]/35 disabled:opacity-60"
                        >
                          Confirm Remove
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmRemoveModality(null)}
                          className="rounded-lg border border-slate-400/20 bg-[#0C1428] px-2.5 py-1 text-[11px] text-[#CBD5E1]"
                        >
                          Cancel
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Recovery Key Hierarchy & Read-Only Verification */}
        <div className="dt-card flex flex-col justify-between rounded-2xl p-6">
          <div>
            <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
              Zero-Knowledge Key Hierarchy
            </h2>
            <p className="mt-1 text-[13px] text-[#CBD5E1]">
              Keys are wrapped locally via{' '}
              <span className="font-mono-tech text-[#22D3EE]">{posture.kdf}</span> and never
              stored in plaintext.
            </p>

            <div className="mt-4 space-y-2.5 text-[13px]">
              <div className="flex items-center justify-between rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-3.5 py-2.5">
                <span className="text-[#CBD5E1]">Recovery Model</span>
                <span className="font-medium text-[#10B981]">Pure Zero-Knowledge</span>
              </div>
              <div className="flex items-center justify-between rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-3.5 py-2.5">
                <span className="text-[#CBD5E1]">Hardware Key Slot (DPAPI)</span>
                <span
                  className={`font-medium ${
                    posture.backendConfirmed && posture.hardwareSlotBound
                      ? 'text-[#10B981]'
                      : 'text-[#F59E0B]'
                  }`}
                >
                  {posture.backendConfirmed && posture.hardwareSlotBound
                    ? 'Bound & Confirmed'
                    : 'Unconfirmed'}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-3.5 py-2.5">
                <span className="text-[#CBD5E1]">Mandatory Recovery Key</span>
                <span
                  className={`flex items-center gap-1.5 font-medium ${
                    posture.backendConfirmed && posture.recoveryVerified
                      ? 'text-[#10B981]'
                      : 'text-[#F59E0B]'
                  }`}
                >
                  <ShieldCheck className="h-4 w-4" />
                  {posture.backendConfirmed && posture.recoveryVerified
                    ? 'Verified'
                    : 'Not Verified'}
                </span>
              </div>
            </div>

            {/* Verify Recovery Key Form (never displays or overwrites key) */}
            <form
              onSubmit={(e) => void handleRecoveryVerifySubmit(e)}
              className="mt-5 space-y-3 border-t border-slate-400/10 pt-4"
            >
              <div>
                <h3 className="font-heading text-[15px] font-semibold text-[#F8FAFC]">
                  Verify Saved Offline Recovery Key
                </h3>
                <p className="mt-0.5 text-[12px] text-[#94A3B8]">
                  Test your 24-character backup key against the existing slot without modifying or revealing it.
                </p>
              </div>
              <label className="block">
                <span className="text-[12px] font-medium text-[#CBD5E1]">
                  Offline Recovery Key
                </span>
                <input
                  type="password"
                  autoComplete="off"
                  value={recoveryKeyInput}
                  onChange={(e) => {
                    interruptVoice();
                    setRecoveryResult(null);
                    setRecoveryKeyInput(e.target.value);
                  }}
                  placeholder="Enter 24-character key to verify"
                  className="font-mono-tech mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[13px] tracking-wider text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
                />
              </label>

              {recoveryResult === 'verified' && (
                <p role="status" className="text-[12px] font-medium text-[#10B981]">
                  Recovery Key verified cleanly. Your recovery slot remains intact.
                </p>
              )}
              {recoveryResult === 'failed' && (
                <p role="alert" className="text-[12px] font-medium text-[#FCA5A5]">
                  Recovery Key verification failed.
                </p>
              )}

              <button
                type="submit"
                disabled={isBusy || recoverySubmitting || !recoveryKeyInput.trim()}
                className="dt-btn-glass inline-flex items-center gap-2 rounded-xl px-4 py-2 text-[13px] font-medium disabled:opacity-60"
              >
                {recoverySubmitting ? (
                  <Loader2 className="h-4 w-4 animate-spin text-[#22D3EE]" />
                ) : (
                  <ShieldCheck className="h-4 w-4 text-[#22D3EE]" />
                )}
                <span>Verify Recovery Key</span>
              </button>
            </form>
          </div>

          <div className="mt-6">
            {vaultExists ? (
              <p className="rounded-xl border border-[#10B981]/25 bg-[#10B981]/10 px-3.5 py-2.5 text-[12px] text-[#A7F3D0]">
                Vault already initialized. Existing encryption slots are protected against accidental overwrite.
              </p>
            ) : (
              <button
                type="button"
                onClick={onLaunchOnboardingTest}
                className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-[13px] font-medium"
              >
                <KeyRound className="h-4 w-4" />
                <span>Launch Setup &amp; Recovery Verification Wizard</span>
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Credential Rotation Row: Change Master Password + Change Backup PIN */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Change Master Password */}
        <form
          onSubmit={(e) => void handlePasswordSubmit(e)}
          className="dt-card space-y-4 rounded-2xl p-6"
          aria-label="Change Master Password"
        >
          <div>
            <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
              Change Master Password
            </h2>
            <p className="mt-1 text-[13px] text-[#94A3B8]">
              Rewraps your existing Vault Master Key with a fresh Argon2id salt. Existing `.dtv` files are not re-encrypted.
            </p>
          </div>

          <label className="block">
            <span className="text-[12px] font-medium text-[#CBD5E1]">
              Current Master Password
            </span>
            <input
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => {
                interruptVoice();
                setPwLocalError(null);
                setCurrentPassword(e.target.value);
              }}
              className="mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2 text-[13px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="text-[12px] font-medium text-[#CBD5E1]">
              New Master Password (min 10 characters)
            </span>
            <input
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => {
                interruptVoice();
                setPwLocalError(null);
                setNewPassword(e.target.value);
              }}
              className="mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2 text-[13px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="text-[12px] font-medium text-[#CBD5E1]">
              Confirm New Master Password
            </span>
            <input
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => {
                interruptVoice();
                setPwLocalError(null);
                setConfirmPassword(e.target.value);
              }}
              className="mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2 text-[13px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
            />
          </label>

          {pwLocalError && (
            <p className="text-[12px] font-medium text-[#FCA5A5]">{pwLocalError}</p>
          )}

          <button
            type="submit"
            disabled={isBusy || pwSubmitting || !currentPassword || !newPassword || !confirmPassword}
            className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-[13px] font-medium disabled:opacity-60"
          >
            {pwSubmitting ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <KeyRound className="h-4 w-4" />
            )}
            <span>Update Master Password</span>
          </button>
        </form>

        {/* Change Backup PIN */}
        <form
          onSubmit={(e) => void handlePinSubmit(e)}
          className="dt-card space-y-4 rounded-2xl p-6"
          aria-label="Change Backup PIN"
        >
          <div>
            <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
              Change Backup PIN
            </h2>
            <p className="mt-1 text-[13px] text-[#94A3B8]">
              Update your 6-digit fallback PIN while preserving Master Password and Recovery Key slots.
            </p>
          </div>

          <label className="block">
            <span className="text-[12px] font-medium text-[#CBD5E1]">
              Current 6-Digit Backup PIN
            </span>
            <input
              type="password"
              inputMode="numeric"
              maxLength={6}
              autoComplete="off"
              value={currentPin}
              onChange={(e) => {
                interruptVoice();
                setPinLocalError(null);
                setCurrentPin(e.target.value.replace(/\D/g, ''));
              }}
              className="font-mono-tech mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2 text-[13px] tracking-widest text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="text-[12px] font-medium text-[#CBD5E1]">
              New 6-Digit Backup PIN
            </span>
            <input
              type="password"
              inputMode="numeric"
              maxLength={6}
              autoComplete="off"
              value={newPin}
              onChange={(e) => {
                interruptVoice();
                setPinLocalError(null);
                setNewPin(e.target.value.replace(/\D/g, ''));
              }}
              className="font-mono-tech mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2 text-[13px] tracking-widest text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="text-[12px] font-medium text-[#CBD5E1]">
              Confirm New 6-Digit PIN
            </span>
            <input
              type="password"
              inputMode="numeric"
              maxLength={6}
              autoComplete="off"
              value={confirmPin}
              onChange={(e) => {
                interruptVoice();
                setPinLocalError(null);
                setConfirmPin(e.target.value.replace(/\D/g, ''));
              }}
              className="font-mono-tech mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2 text-[13px] tracking-widest text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
            />
          </label>

          {pinLocalError && (
            <p className="text-[12px] font-medium text-[#FCA5A5]">{pinLocalError}</p>
          )}

          <button
            type="submit"
            disabled={isBusy || pinSubmitting || !currentPin || !newPin || !confirmPin}
            className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-[13px] font-medium disabled:opacity-60"
          >
            {pinSubmitting ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <KeyRound className="h-4 w-4" />
            )}
            <span>Update Backup PIN</span>
          </button>
        </form>
      </div>

      {/* Session Management & Idle Auto-Lock Card */}
      <div className="dt-card rounded-2xl p-6" aria-label="Session Management">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
              Session &amp; Idle Auto-Lock
            </h2>
            <p className="mt-1 text-[13px] text-[#94A3B8]">
              Enforced by both the native Rust runtime and UI inactivity watcher (0 = disabled, 1–240 minutes).
            </p>
          </div>
          <span className="font-mono-tech inline-flex items-center gap-1.5 rounded-full border border-[#3B82F6]/30 bg-[#3B82F6]/10 px-3 py-1 text-[11px] font-medium text-[#22D3EE]">
            <Clock className="h-3.5 w-3.5" />
            <span>
              Active: {idleTimeoutMinutes === 0 ? 'Disabled' : `${idleTimeoutMinutes} min`}
            </span>
          </span>
        </div>

        <form
          onSubmit={(e) => void handleIdleSubmit(e)}
          className="mt-4 flex flex-wrap items-end gap-3 border-b border-slate-400/10 pb-5"
        >
          <div className="flex flex-wrap gap-1.5">
            {IDLE_PRESETS.map((preset) => (
              <button
                key={preset.minutes}
                type="button"
                disabled={isBusy}
                onClick={() => {
                  setIdleLocalError(null);
                  setIdleInput(String(preset.minutes));
                }}
                className={`rounded-lg border px-2.5 py-1.5 text-[12px] font-medium transition-colors disabled:opacity-60 ${
                  idleInput === String(preset.minutes)
                    ? 'border-[#22D3EE] bg-[#121C36] text-[#22D3EE]'
                    : 'border-slate-400/15 bg-[#060B18] text-[#94A3B8] hover:text-[#F8FAFC]'
                }`}
              >
                {preset.label}
              </button>
            ))}
          </div>

          <label className="block">
            <span className="block text-[11px] font-medium text-[#CBD5E1]">
              Timeout (minutes)
            </span>
            <input
              type="number"
              min={0}
              max={240}
              aria-label="Idle timeout minutes"
              value={idleInput}
              onChange={(e) => {
                setIdleLocalError(null);
                setIdleInput(e.target.value);
              }}
              className="font-mono-tech mt-1 w-28 rounded-xl border border-slate-400/20 bg-[#060B18] px-3 py-1.5 text-[13px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
            />
          </label>

          <button
            type="submit"
            disabled={isBusy}
            className="dt-btn-glass inline-flex items-center gap-2 rounded-xl px-4 py-2 text-[13px] font-medium disabled:opacity-60"
          >
            <Clock className="h-4 w-4 text-[#22D3EE]" />
            <span>Save Idle Policy</span>
          </button>

          {idleLocalError && (
            <p className="w-full text-[12px] font-medium text-[#FCA5A5]">{idleLocalError}</p>
          )}
        </form>

        {/* Distinct Lock Vault vs Logout Controls */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
          <p className="max-w-xl text-[12px] text-[#94A3B8]">
            <strong>Lock Vault</strong> seals memory keys immediately for fast re-unlock.{' '}
            <strong>Logout</strong> ends the current session and clears account view state while preserving your encrypted vault, files, and recovery slots.
          </p>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void lockVault()}
              className="dt-btn-glass inline-flex items-center gap-2 rounded-xl px-4 py-2 text-[13px] font-medium disabled:opacity-60"
            >
              <Lock className="h-4 w-4 text-[#8B5CF6]" />
              <span>Lock Vault Now</span>
            </button>

            {!confirmLogout ? (
              <button
                type="button"
                disabled={isBusy}
                onClick={() => setConfirmLogout(true)}
                className="inline-flex items-center gap-2 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 px-4 py-2 text-[13px] font-medium text-[#FCA5A5] hover:bg-[#EF4444]/20 disabled:opacity-60"
              >
                <LogOut className="h-4 w-4" />
                <span>Logout Session</span>
              </button>
            ) : (
              <div className="flex items-center gap-2 rounded-xl border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-1.5">
                <span className="text-[12px] text-[#FCA5A5]">End session?</span>
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => {
                    setConfirmLogout(false);
                    void logoutVault();
                  }}
                  aria-label="Confirm Settings Logout"
                  className="rounded-lg border border-[#EF4444]/50 bg-[#EF4444]/25 px-2.5 py-1 text-[11px] font-semibold text-[#FCA5A5] hover:bg-[#EF4444]/35 disabled:opacity-60"
                >
                  Confirm
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmLogout(false)}
                  className="rounded-lg border border-slate-400/20 bg-[#0C1428] px-2.5 py-1 text-[11px] text-[#CBD5E1]"
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
