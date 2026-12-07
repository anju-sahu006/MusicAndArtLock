import { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  KeyRound,
  Loader2,
  Mic,
  Music,
  PenTool,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { BehavioralEnrollPanel } from '@/components/auth/BehavioralEnrollPanel';
import { useAppStore } from '@/stores/appStore';
import type { BehavioralPreference, RhythmicModality } from '@/types/vault';

interface SecuritySettingsProps {
  onLaunchOnboardingTest: () => void;
}

export function SecuritySettings({ onLaunchOnboardingTest }: SecuritySettingsProps) {
  const {
    vaultExists,
    posture,
    enrolledModalities,
    isBusy,
    actionError,
    lastNotice,
    saveSecurityPreferences,
    clearFeedback,
    triggerGuidance,
  } = useAppStore();

  const [selectedPref, setSelectedPref] = useState<BehavioralPreference>(
    posture.behavioralPreference,
  );
  const [selectedRhythm, setSelectedRhythm] = useState<RhythmicModality>(
    posture.rhythmicModality,
  );
  const [showEnrollStudio, setShowEnrollStudio] = useState(false);

  useEffect(() => {
    setSelectedPref(posture.behavioralPreference);
    setSelectedRhythm(posture.rhythmicModality);
  }, [posture.behavioralPreference, posture.rhythmicModality]);

  const handleSave = async (
    pref: BehavioralPreference,
    rhythm: RhythmicModality,
  ) => {
    clearFeedback();
    setSelectedPref(pref);
    setSelectedRhythm(rhythm);
    await saveSecurityPreferences(pref, rhythm);
  };

  return (
    <section className="space-y-6 px-6 py-4 pb-24">
      <div>
        <h1 className="font-heading text-[24px] font-semibold tracking-[-0.015em] text-[#F8FAFC]">
          Security &amp; Authentication Settings
        </h1>
        <p className="mt-1 text-[14px] text-[#CBD5E1]">
          Manage behavioral lock methods, Pure Zero-Knowledge recovery, and local protection.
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
        <BehavioralEnrollPanel onClose={() => setShowEnrollStudio(false)} />
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Behavioral Mode Selector */}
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

          <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-slate-400/10 pt-4">
            <span className="text-[12px] text-[#94A3B8]">
              Enrolled:{' '}
              <span className="font-mono-tech text-[#22D3EE]">
                {enrolledModalities.length > 0 ? enrolledModalities.join(', ') : 'None yet'}
              </span>
            </span>
            <button
              type="button"
              onClick={() => {
                const nextState = !showEnrollStudio;
                setShowEnrollStudio(nextState);
                if (nextState) triggerGuidance('ENROLL_CALIBRATION_READY');
              }}
              className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-[13px] font-medium"
            >
              <PenTool className="h-4 w-4" />
              <span>
                {showEnrollStudio ? 'Hide Calibration Studio' : 'Enroll / Re-Enroll Pattern'}
              </span>
            </button>
          </div>
        </div>

        {/* Recovery & Key Wrapping Overview */}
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
    </section>
  );
}
