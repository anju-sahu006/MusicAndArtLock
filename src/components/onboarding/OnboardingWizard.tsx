import { useEffect, useState } from 'react';
import { Mic, Music, PenTool, ShieldCheck, Sparkles } from 'lucide-react';
import { RecoveryKeyStep } from '@/components/onboarding/RecoveryKeyStep';
import { useAppStore } from '@/stores/appStore';
import type { BehavioralPreference, RhythmicModality } from '@/types/vault';

interface OnboardingWizardProps {
  onClose?: () => void;
}

export function OnboardingWizard({ onClose }: OnboardingWizardProps) {
  const { isBusy, actionError, createVault, clearFeedback, triggerGuidance, interruptVoice } =
    useAppStore();

  const [step, setStep] = useState<1 | 2 | 3>(1);

  useEffect(() => {
    if (step === 1) triggerGuidance('ONBOARDING_START');
    else if (step === 2) triggerGuidance('ONBOARDING_BEHAVIORAL_CHOICE');
    else triggerGuidance('RECOVERY_KEY_STEP');
  }, [step, triggerGuidance]);

  useEffect(() => {
    return () => interruptVoice();
  }, [interruptVoice]);
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [masterPassword, setMasterPassword] = useState('');
  const [backupPin, setBackupPin] = useState('');
  const [behavioralPref, setBehavioralPref] = useState<BehavioralPreference>('both');
  const [rhythmicMode, setRhythmicMode] = useState<RhythmicModality>('tap_rhythm');
  const [formError, setFormError] = useState<string | null>(null);

  const handleStep1Next = (e: React.FormEvent) => {
    e.preventDefault();
    clearFeedback();
    if (!displayName.trim() || !email.includes('@')) {
      setFormError('Enter your display name and a valid email address.');
      return;
    }
    if (masterPassword.length < 10) {
      setFormError('Master Password must be at least 10 characters.');
      return;
    }
    if (!/^\d{6}$/.test(backupPin)) {
      setFormError('Backup PIN must be exactly 6 digits.');
      return;
    }
    setFormError(null);
    setStep(2);
  };

  const handleRecoveryVerified = async (recoveryKey: string) => {
    const ok = await createVault({
      email,
      displayName,
      masterPassword,
      backupPin,
      recoveryKey,
      behavioralPreference: behavioralPref,
      rhythmicModality: rhythmicMode,
    });

    if (ok) {
      // Clear sensitive inputs from component memory immediately after backend confirms
      setMasterPassword('');
      setBackupPin('');
      onClose?.();
    }
  };

  return (
    <div className="mx-auto max-w-2xl px-6 py-8">
      <div className="dt-card rounded-3xl p-7">
        {/* Header */}
        <div className="flex items-center justify-between gap-4 border-b border-slate-400/10 pb-5">
          <div className="flex items-center gap-3">
            <div className="dt-icon-glow flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#3B82F6] to-[#7C3AED] text-white">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="font-heading text-[22px] font-semibold text-[#F8FAFC]">
                Zero-Knowledge Vault Setup
              </h1>
              <p className="text-[13px] text-[#94A3B8]">
                Step {step} of 3 • Keys are wrapped in Rust and never stored in plaintext
              </p>
            </div>
          </div>
          {onClose && (
            <button
              type="button"
              onClick={() => {
                clearFeedback();
                onClose();
              }}
              className="dt-btn-glass rounded-xl px-3 py-1.5 text-[12px]"
            >
              Return to Dashboard
            </button>
          )}
        </div>

        {/* Step 1: Account + Master Password + Backup PIN */}
        {step === 1 && (
          <form onSubmit={handleStep1Next} className="mt-6 space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <label className="block">
                <span className="text-[13px] font-medium text-[#CBD5E1]">Display Name</span>
                <input
                  type="text"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Maya Lin"
                  className="mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
                />
              </label>

              <label className="block">
                <span className="text-[13px] font-medium text-[#CBD5E1]">
                  Email (For OTP Recovery Only)
                </span>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="maya@studio.local"
                  className="mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <label className="block">
                <span className="text-[13px] font-medium text-[#CBD5E1]">
                  Master Password (min 10 chars)
                </span>
                <input
                  type="password"
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
                />
              </label>

              <label className="block">
                <span className="text-[13px] font-medium text-[#CBD5E1]">
                  6-Digit Backup PIN
                </span>
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={6}
                  value={backupPin}
                  onChange={(e) => setBackupPin(e.target.value.replace(/\D/g, ''))}
                  placeholder="6 digits"
                  className="font-mono-tech mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] tracking-widest text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
                />
              </label>
            </div>

            {formError && (
              <p role="alert" className="text-[13px] font-medium text-[#EF4444]">
                {formError}
              </p>
            )}

            <div className="flex justify-end pt-2">
              <button
                type="submit"
                className="dt-btn-primary rounded-xl px-5 py-2.5 text-[14px] font-medium"
              >
                Continue to Behavioral Lock Choice
              </button>
            </div>
          </form>
        )}

        {/* Step 2: Select Hand-Drawn, Rhythm / Melody, or Both */}
        {step === 2 && (
          <div className="mt-6 space-y-5">
            <div>
              <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
                Choose Your Behavioral Lock Method
              </h2>
              <p className="mt-1 text-[13px] text-[#CBD5E1]">
                Select how you prefer to unlock DrawTune Lock. You can switch anytime in Settings.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              {[
                {
                  id: 'draw' as const,
                  title: 'Hand-Drawn Password',
                  desc: 'Unique stroke & velocity signature',
                  icon: PenTool,
                },
                {
                  id: 'rhythm' as const,
                  title: 'Rhythm / Melody',
                  desc: 'Personal beat cadence or pitch',
                  icon: Music,
                },
                {
                  id: 'both' as const,
                  title: 'Both (Recommended)',
                  desc: 'Dual behavioral security factor',
                  icon: Sparkles,
                },
              ].map((option) => {
                const Icon = option.icon;
                const active = behavioralPref === option.id;
                return (
                  <button
                    key={option.id}
                    type="button"
                    onClick={() => setBehavioralPref(option.id)}
                    className={`rounded-2xl border p-4 text-left transition-all ${
                      active
                        ? 'border-[#22D3EE] bg-[#121C36] shadow-[0_0_20px_rgba(34,211,238,0.16)]'
                        : 'border-slate-400/15 bg-[#060B18]/75 hover:border-[#3B82F6]/45'
                    }`}
                  >
                    <Icon
                      className={`h-5 w-5 ${active ? 'text-[#22D3EE]' : 'text-[#8B5CF6]'}`}
                    />
                    <p className="font-heading mt-3 text-[15px] font-semibold text-[#F8FAFC]">
                      {option.title}
                    </p>
                    <p className="mt-1 text-[12px] text-[#94A3B8]">{option.desc}</p>
                  </button>
                );
              })}
            </div>

            {behavioralPref !== 'draw' && (
              <div className="rounded-2xl border border-slate-400/15 bg-[#060B18]/70 p-4">
                <p className="text-[13px] font-medium text-[#F8FAFC]">Rhythmic Input Mode</p>
                <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <button
                    type="button"
                    onClick={() => setRhythmicMode('tap_rhythm')}
                    className={`flex items-center gap-3 rounded-xl border p-3 text-left ${
                      rhythmicMode === 'tap_rhythm'
                        ? 'border-[#3B82F6] bg-[#121C36]'
                        : 'border-slate-400/15 bg-[#0C1428]'
                    }`}
                  >
                    <Music className="h-4 w-4 text-[#22D3EE]" />
                    <div>
                      <p className="text-[13px] font-medium text-[#F8FAFC]">
                        Silent Tap Rhythm (Default)
                      </p>
                      <p className="text-[11px] text-[#94A3B8]">
                        Works on any PC without a microphone
                      </p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setRhythmicMode('melody_mic')}
                    className={`flex items-center gap-3 rounded-xl border p-3 text-left ${
                      rhythmicMode === 'melody_mic'
                        ? 'border-[#8B5CF6] bg-[#121C36]'
                        : 'border-slate-400/15 bg-[#0C1428]'
                    }`}
                  >
                    <Mic className="h-4 w-4 text-[#8B5CF6]" />
                    <div>
                      <p className="text-[13px] font-medium text-[#F8FAFC]">
                        Microphone Melody (Optional)
                      </p>
                      <p className="text-[11px] text-[#94A3B8]">
                        Hum or play notes locally offline
                      </p>
                    </div>
                  </button>
                </div>
              </div>
            )}

            <div className="flex items-center justify-between pt-2">
              <button
                type="button"
                onClick={() => setStep(1)}
                className="dt-btn-glass rounded-xl px-4 py-2.5 text-[13px] font-medium"
              >
                Back
              </button>
              <button
                type="button"
                onClick={() => setStep(3)}
                className="dt-btn-primary rounded-xl px-5 py-2.5 text-[14px] font-medium"
              >
                Continue to Mandatory Recovery Key
              </button>
            </div>
          </div>
        )}

        {/* Step 3: Mandatory Recovery Key Backup + Verification */}
        {step === 3 && (
          <div className="mt-6">
            <RecoveryKeyStep
              isSubmitting={isBusy}
              backendError={actionError}
              onBack={() => {
                clearFeedback();
                setStep(2);
              }}
              onVerified={handleRecoveryVerified}
            />
          </div>
        )}
      </div>
    </div>
  );
}
