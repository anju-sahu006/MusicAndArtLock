import { useEffect, useState } from 'react';
import {
  AlertCircle,
  KeyRound,
  Loader2,
  Lock,
  Mic,
  Music,
  PenTool,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { DrawCanvas } from '@/components/auth/DrawCanvas';
import { ForgotPasswordScreen } from '@/components/auth/ForgotPasswordScreen';
import { MelodyMicCapture } from '@/components/auth/MelodyMicCapture';
import { RhythmTapPad } from '@/components/auth/RhythmTapPad';
import { isTauriRuntime } from '@/services/tauriIpc';
import { useAppStore } from '@/stores/appStore';
import type { UnlockCredentialMethod } from '@/types/vault';

type LockTab = 'draw' | 'rhythm' | UnlockCredentialMethod;

export function LockScreen() {
  const {
    posture,
    displayName,
    sessionEndedReason,
    failedAttempts,
    isBusy,
    actionError,
    stepUpPrompt,
    unlockWithCredential,
    unlockWithBehavioral,
    clearFeedback,
  } = useAppStore();

  const defaultTab: LockTab =
    posture.behavioralPreference === 'rhythm'
      ? 'rhythm'
      : posture.behavioralPreference === 'draw'
        ? 'draw'
        : 'draw';

  const [tab, setTab] = useState<LockTab>(defaultTab);
  const [rhythmSubMode, setRhythmSubMode] = useState<'tap' | 'mic'>(
    posture.rhythmicModality === 'melody_mic' ? 'mic' : 'tap',
  );
  const [secret, setSecret] = useState('');
  const [showForgotPassword, setShowForgotPassword] = useState(false);
  const [resetSuccessBanner, setResetSuccessBanner] = useState(false);

  const { triggerGuidance, interruptVoice } = useAppStore();

  useEffect(() => {
    if (showForgotPassword) return;
    if (tab === 'draw') triggerGuidance('AUTH_DRAW_READY');
    else if (tab === 'rhythm') {
      triggerGuidance(rhythmSubMode === 'mic' ? 'AUTH_MIC_READY' : 'AUTH_RHYTHM_READY');
    } else if (tab === 'password') triggerGuidance('AUTH_PASSWORD_READY');
    else if (tab === 'pin') triggerGuidance('AUTH_PIN_READY');
    else triggerGuidance('AUTH_RECOVERY_READY');
  }, [tab, rhythmSubMode, showForgotPassword, triggerGuidance]);

  useEffect(() => {
    return () => interruptVoice();
  }, [interruptVoice]);

  if (showForgotPassword) {
    return (
      <ForgotPasswordScreen
        onBackToLock={() => setShowForgotPassword(false)}
        onPasswordResetSuccess={() => {
          setShowForgotPassword(false);
          setTab('password');
          setResetSuccessBanner(true);
        }}
      />
    );
  }

  const handleCredentialSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!secret.trim() || tab === 'draw' || tab === 'rhythm') return;
    const candidate = secret;
    setSecret('');
    await unlockWithCredential(tab, candidate);
  };

  const switchTab = (next: LockTab) => {
    setTab(next);
    setSecret('');
    clearFeedback();
  };

  return (
    <div className="dt-navy-backdrop flex min-h-screen items-center justify-center p-6">
      <div className="dt-card w-full max-w-xl rounded-3xl p-7">
        <div className="text-center">
          <div className="dt-icon-glow mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-br from-[#3B82F6] via-[#6366F1] to-[#7C3AED] text-white">
            <Lock className="h-6 w-6" />
          </div>

          <h1 className="font-heading mt-4 text-[26px] font-bold text-[#F8FAFC]">
            {sessionEndedReason === 'logged_out'
              ? 'DrawTune Lock — Signed Out'
              : 'DrawTune Lock Sealed'}
          </h1>
          <p className="mt-1.5 text-[14px] text-[#CBD5E1]">
            {sessionEndedReason === 'logged_out'
              ? 'Signed out cleanly. Your encrypted vault, files, and recovery keys are preserved locally. Authenticate to start a new session.'
              : displayName
                ? `Welcome back, ${displayName}. Unlock with your behavioral pattern or fallback credential.`
                : 'Vault keys are cleared from memory. Verify locally to unlock.'}
          </p>
        </div>

        {/* Auth Method Switcher */}
        <div className="mt-5 grid grid-cols-5 gap-1.5 rounded-xl border border-slate-400/15 bg-[#060B18]/80 p-1">
          {[
            { id: 'draw' as const, label: 'Draw', icon: PenTool },
            { id: 'rhythm' as const, label: 'Rhythm', icon: Music },
            { id: 'password' as const, label: 'Password', icon: KeyRound },
            { id: 'pin' as const, label: 'PIN', icon: KeyRound },
            { id: 'recovery_key' as const, label: 'Recovery', icon: ShieldCheck },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => switchTab(item.id)}
                className={`flex items-center justify-center gap-1.5 rounded-lg py-2 text-[12px] font-medium transition-colors ${
                  tab === item.id
                    ? 'bg-[#121C36] text-[#22D3EE] shadow-[0_0_12px_rgba(34,211,238,0.16)]'
                    : 'text-[#94A3B8] hover:text-[#F8FAFC]'
                }`}
              >
                <Icon className="hidden h-3.5 w-3.5 sm:inline" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {/* Step-Up Prompt */}
        {stepUpPrompt && (
          <div
            role="status"
            className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-3 text-[12px] text-[#FDE68A]"
          >
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#F59E0B]" />
            <span>{stepUpPrompt}</span>
          </div>
        )}

        {/* Backend Error */}
        {resetSuccessBanner && !actionError && (
          <div
            role="status"
            className="mt-4 rounded-xl border border-[#10B981]/35 bg-[#10B981]/10 p-3 text-[12px] text-[#A7F3D0]"
          >
            Master Password updated. Unlock your vault using your new password.
          </div>
        )}
        {actionError && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 p-3 text-[12px] text-[#FCA5A5]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
            <span>{actionError}</span>
          </div>
        )}

        {/* Hand-Drawn Unlock */}
        {tab === 'draw' && (
          <div className="mt-5">
            <DrawCanvas
              disabled={isBusy}
              onCapture={unlockWithBehavioral}
              onCancel={clearFeedback}
              onFallback={() => switchTab('password')}
            />
          </div>
        )}

        {/* Rhythm / Melody Unlock */}
        {tab === 'rhythm' && (
          <div className="mt-5 space-y-3">
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setRhythmSubMode('tap')}
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium ${
                  rhythmSubMode === 'tap'
                    ? 'bg-[#121C36] text-[#22D3EE] ring-1 ring-[#3B82F6]/40'
                    : 'text-[#94A3B8]'
                }`}
              >
                <Music className="h-3.5 w-3.5" />
                <span>Silent Tap</span>
              </button>
              <button
                type="button"
                onClick={() => setRhythmSubMode('mic')}
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium ${
                  rhythmSubMode === 'mic'
                    ? 'bg-[#121C36] text-[#8B5CF6] ring-1 ring-[#8B5CF6]/40'
                    : 'text-[#94A3B8]'
                }`}
              >
                <Mic className="h-3.5 w-3.5" />
                <span>Mic Melody</span>
              </button>
            </div>

            {rhythmSubMode === 'tap' ? (
              <RhythmTapPad
                disabled={isBusy}
                onCapture={unlockWithBehavioral}
                onCancel={clearFeedback}
                onFallback={() => switchTab('password')}
              />
            ) : (
              <MelodyMicCapture
                disabled={isBusy}
                onCapture={unlockWithBehavioral}
                onSwitchToTap={() => setRhythmSubMode('tap')}
                onFallback={() => switchTab('password')}
              />
            )}
          </div>
        )}

        {/* Fallback Credential Unlock (Password / PIN / Recovery Key) */}
        {tab !== 'draw' && tab !== 'rhythm' && (
          <form onSubmit={(e) => void handleCredentialSubmit(e)} className="mt-5 space-y-4">
            <label className="block">
              <span className="text-[12px] font-medium text-[#CBD5E1]">
                {tab === 'password'
                  ? 'Master Password'
                  : tab === 'pin'
                    ? '6-Digit Backup PIN'
                    : '24-Character Offline Recovery Key'}
              </span>
              <input
                type={tab === 'recovery_key' ? 'text' : 'password'}
                inputMode={tab === 'pin' ? 'numeric' : 'text'}
                maxLength={tab === 'pin' ? 6 : undefined}
                value={secret}
                onChange={(e) => {
                  interruptVoice();
                  setSecret(
                    tab === 'pin'
                      ? e.target.value.replace(/\D/g, '')
                      : tab === 'recovery_key'
                        ? e.target.value.toUpperCase()
                        : e.target.value,
                  );
                }}
                placeholder={
                  tab === 'password'
                    ? 'Enter Master Password'
                    : tab === 'pin'
                      ? '6 digits'
                      : 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX'
                }
                className={`mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none ${
                  tab !== 'password' ? 'font-mono-tech tracking-wider' : ''
                }`}
              />
            </label>

            <button
              type="submit"
              disabled={isBusy || !secret.trim()}
              className="dt-btn-primary inline-flex w-full items-center justify-center gap-2 rounded-xl px-5 py-3 text-[14px] font-medium disabled:opacity-60"
            >
              {isBusy ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Unwrapping Vault Key...</span>
                </>
              ) : (
                <>
                  <KeyRound className="h-4 w-4" />
                  <span>Unlock Vault</span>
                </>
              )}
            </button>
          </form>
        )}

        {/* Footer Cryptographic Status */}
        <div className="mt-5 flex items-center justify-between rounded-xl border border-slate-400/15 bg-[#060B18]/80 px-3.5 py-2.5 text-[12px] text-[#94A3B8]">
          <span className="flex items-center gap-1.5 font-medium text-[#22D3EE]">
            <ShieldCheck className="h-4 w-4" />
            {posture.cipherSuite}
          </span>
          <div className="flex items-center gap-3">
            {failedAttempts > 0 && (
              <span className="font-mono-tech text-[#F59E0B]">
                Failed: {failedAttempts}/5
              </span>
            )}
            <button
              type="button"
              onClick={() => {
                clearFeedback();
                setShowForgotPassword(true);
              }}
              className="text-[12px] font-medium text-[#CBD5E1] underline-offset-2 hover:text-[#22D3EE] hover:underline"
            >
              Forgot Password?
            </button>
          </div>
        </div>

        {!isTauriRuntime() && (
          <p className="mt-3 text-center text-[11px] text-[#94A3B8]">
            Running in browser preview: unlocking requires the compiled Tauri Rust backend.
          </p>
        )}
      </div>
    </div>
  );
}
