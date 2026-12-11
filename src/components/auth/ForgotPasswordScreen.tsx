import { useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  KeyRound,
  Loader2,
  Mail,
  ShieldAlert,
} from 'lucide-react';
import {
  requestPasswordResetOtp,
  resetMasterPasswordWithRecovery,
  verifyPasswordResetOtp,
} from '@/services/tauriIpc';
import { useAppStore } from '@/stores/appStore';

interface ForgotPasswordScreenProps {
  onBackToLock: () => void;
  onPasswordResetSuccess: () => void;
}

export function ForgotPasswordScreen({
  onBackToLock,
  onPasswordResetSuccess,
}: ForgotPasswordScreenProps) {
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [email, setEmail] = useState('');
  const [challengeToken, setChallengeToken] = useState('');
  const [otp, setOtp] = useState('');
  const [verificationProof, setVerificationProof] = useState('');
  const [recoveryMethod, setRecoveryMethod] = useState<'recovery_key' | 'pin'>('recovery_key');
  const [recoverySecret, setRecoverySecret] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [cooldown, setCooldown] = useState(0);
  const [isBusy, setIsBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const { triggerGuidance, interruptVoice } = useAppStore();

  useEffect(() => {
    if (step === 1 || step === 2) triggerGuidance('RECOVERY_OTP_READY');
    else triggerGuidance('RECOVERY_KEY_STEP');
  }, [step, triggerGuidance]);

  useEffect(() => {
    return () => {
      interruptVoice();
    };
  }, [interruptVoice]);

  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = window.setInterval(() => {
      setCooldown((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  const handleRequestOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isBusy) return;
    const trimmedEmail = email.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(trimmedEmail)) {
      setError('Enter your registered email address.');
      return;
    }
    setError(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      const resp = await requestPasswordResetOtp(trimmedEmail);
      if (resp.cooldownSeconds) {
        setCooldown(resp.cooldownSeconds);
      }
      if (resp.accepted && resp.challengeToken) {
        setChallengeToken(resp.challengeToken);
        setOtp('');
        setStatusMessage(resp.message);
        setStep(2);
      } else {
        setError(resp.message || 'Email verification provider did not confirm delivery.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to send OTP code.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleVerifyOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isBusy) return;
    if (!/^\d{6}$/.test(otp.trim())) {
      setError('Enter the 6-digit verification code.');
      return;
    }
    setError(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      const resp = await verifyPasswordResetOtp(email.trim(), otp.trim(), challengeToken);
      if (resp.verified && resp.verificationProof) {
        setVerificationProof(resp.verificationProof);
        setOtp('');
        setStatusMessage(
          'Email ownership verified. Enter your local Recovery Key or Backup PIN to unwrap your vault.',
        );
        setStep(3);
      } else {
        setError(resp.message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'OTP verification failed.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isBusy) return;
    if (!recoverySecret.trim()) {
      setError('Enter your Offline Recovery Key or 6-digit Backup PIN.');
      return;
    }
    if (recoveryMethod === 'pin' && !/^\d{6}$/.test(recoverySecret.trim())) {
      setError('Backup PIN must be exactly 6 digits.');
      return;
    }
    if (newPassword.length < 10) {
      setError('New Master Password must be at least 10 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('New Master Password and confirmation do not match.');
      return;
    }
    setError(null);
    setIsBusy(true);
    try {
      await resetMasterPasswordWithRecovery({
        email: email.trim(),
        verificationProof,
        recoveryMethod,
        recoverySecret: recoverySecret.trim(),
        newMasterPassword: newPassword,
      });
      // Immediately clear sensitive recovery fields from React memory
      setRecoverySecret('');
      setNewPassword('');
      setConfirmPassword('');
      setVerificationProof('');
      setChallengeToken('');
      onPasswordResetSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reset Master Password.');
    } finally {
      setIsBusy(false);
    }
  };

  return (
    <div className="dt-navy-backdrop flex min-h-screen items-center justify-center p-6">
      <div className="dt-card w-full max-w-lg rounded-3xl p-7">
        <div className="flex items-center justify-between gap-3 border-b border-slate-400/10 pb-4">
          <div className="flex items-center gap-3">
            <div className="dt-icon-glow flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#3B82F6] to-[#7C3AED] text-white">
              <Mail className="h-5 w-5" />
            </div>
            <div>
              <h1 className="font-heading text-[20px] font-semibold text-[#F8FAFC]">
                Account &amp; Password Recovery
              </h1>
              <p className="text-[12px] text-[#94A3B8]">
                Step {step} of 3 • Pure Zero-Knowledge Verification
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onBackToLock}
            className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-[12px]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back</span>
          </button>
        </div>

        {/* Critical Zero-Knowledge Notice */}
        <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#F59E0B]/30 bg-[#F59E0B]/10 p-3 text-[12px] leading-relaxed text-[#CBD5E1]">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#F59E0B]" />
          <span>
            <strong className="text-[#F8FAFC]">Zero-Knowledge Protection:</strong> Email OTP
            verifies account ownership only—it never unlocks or decrypts your vault. Unwrapping
            your Vault Master Key still requires your{' '}
            <strong className="text-[#F8FAFC]">24-char Recovery Key</strong> or{' '}
            <strong className="text-[#F8FAFC]">Backup PIN</strong>. Without either local secret,
            existing encrypted files cannot be recovered and your existing vault will never be
            silently overwritten.
          </span>
        </div>

        {statusMessage && !error && (
          <div
            role="status"
            className="mt-4 flex items-start gap-2 rounded-xl border border-[#10B981]/35 bg-[#10B981]/10 p-3 text-[12px] text-[#A7F3D0]"
          >
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#10B981]" />
            <span>{statusMessage}</span>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 p-3 text-[12px] text-[#FCA5A5]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
            <span>{error}</span>
          </div>
        )}

        {/* Step 1: Enter Registered Email */}
        {step === 1 && (
          <form onSubmit={(e) => void handleRequestOtp(e)} className="mt-5 space-y-4">
            <label className="block">
              <span className="text-[12px] font-medium text-[#CBD5E1]">
                Registered Email Address
              </span>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="maya@studio.local"
                className="mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
              />
            </label>

            <button
              type="submit"
              disabled={isBusy}
              className="dt-btn-primary inline-flex w-full items-center justify-center gap-2 rounded-xl px-5 py-2.5 text-[14px] font-medium disabled:opacity-60"
            >
              {isBusy && <Loader2 className="h-4 w-4 animate-spin" />}
              <span>
                {isBusy ? 'Sending Verification Code...' : 'Send 6-Digit Verification Code'}
              </span>
            </button>
          </form>
        )}

        {/* Step 2: Enter 6-Digit Email OTP */}
        {step === 2 && (
          <form onSubmit={(e) => void handleVerifyOtp(e)} className="mt-5 space-y-4">
            <div className="flex items-center justify-between text-[12px] text-[#94A3B8]">
              <span>Check inbox &amp; spam folder for the 6-digit code.</span>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => {
                  setStep(1);
                  setOtp('');
                  setChallengeToken('');
                  setStatusMessage(null);
                  setError(null);
                }}
                className="font-medium text-[#22D3EE] hover:underline disabled:opacity-50"
              >
                Change Email
              </button>
            </div>

            <label className="block">
              <span className="text-[12px] font-medium text-[#CBD5E1]">
                6-Digit Email OTP Code
              </span>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                value={otp}
                onChange={(e) => setOtp(e.target.value.replace(/\D/g, ''))}
                placeholder="123456"
                className="font-mono-tech mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-center text-[18px] tracking-[0.35em] text-[#22D3EE] focus:border-[#3B82F6] focus:outline-none"
              />
            </label>

            <div className="flex items-center justify-between gap-3">
              <button
                type="button"
                disabled={isBusy || cooldown > 0}
                onClick={(e) => void handleRequestOtp(e)}
                className="dt-btn-glass rounded-xl px-4 py-2.5 text-[12px] font-medium disabled:opacity-50"
              >
                {cooldown > 0 ? `Resend in ${cooldown}s` : 'Resend Code'}
              </button>
              <button
                type="submit"
                disabled={isBusy || otp.length !== 6}
                className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-5 py-2.5 text-[14px] font-medium disabled:opacity-60"
              >
                {isBusy && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>{isBusy ? 'Verifying Code...' : 'Verify Email Code'}</span>
              </button>
            </div>
          </form>
        )}

        {/* Step 3: Local Recovery Key / PIN Unwrap + New Master Password */}
        {step === 3 && (
          <form onSubmit={(e) => void handleResetPassword(e)} className="mt-5 space-y-4">
            <div className="grid grid-cols-2 gap-2 rounded-xl border border-slate-400/15 bg-[#060B18]/80 p-1">
              <button
                type="button"
                onClick={() => {
                  setRecoveryMethod('recovery_key');
                  setRecoverySecret('');
                }}
                className={`rounded-lg py-2 text-[12px] font-medium ${
                  recoveryMethod === 'recovery_key'
                    ? 'bg-[#121C36] text-[#22D3EE]'
                    : 'text-[#94A3B8]'
                }`}
              >
                24-Char Recovery Key
              </button>
              <button
                type="button"
                onClick={() => {
                  setRecoveryMethod('pin');
                  setRecoverySecret('');
                }}
                className={`rounded-lg py-2 text-[12px] font-medium ${
                  recoveryMethod === 'pin'
                    ? 'bg-[#121C36] text-[#22D3EE]'
                    : 'text-[#94A3B8]'
                }`}
              >
                6-Digit Backup PIN
              </button>
            </div>

            <label className="block">
              <span className="text-[12px] font-medium text-[#CBD5E1]">
                {recoveryMethod === 'recovery_key'
                  ? '24-Character Offline Recovery Key'
                  : '6-Digit Backup PIN'}
              </span>
              <input
                type={recoveryMethod === 'recovery_key' ? 'text' : 'password'}
                maxLength={recoveryMethod === 'pin' ? 6 : undefined}
                value={recoverySecret}
                onChange={(e) =>
                  setRecoverySecret(
                    recoveryMethod === 'pin'
                      ? e.target.value.replace(/\D/g, '')
                      : e.target.value.toUpperCase(),
                  )
                }
                placeholder={
                  recoveryMethod === 'recovery_key'
                    ? 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX'
                    : '6 digits'
                }
                className="font-mono-tech mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] tracking-wider text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
              />
            </label>

            <label className="block">
              <span className="text-[12px] font-medium text-[#CBD5E1]">
                New Master Password (min 10 chars)
              </span>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="••••••••••••"
                className="mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
              />
            </label>

            <label className="block">
              <span className="text-[12px] font-medium text-[#CBD5E1]">
                Confirm New Master Password
              </span>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter new Master Password"
                className="mt-1.5 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[14px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none"
              />
            </label>

            <button
              type="submit"
              disabled={isBusy}
              className="dt-btn-primary inline-flex w-full items-center justify-center gap-2 rounded-xl px-5 py-2.5 text-[14px] font-medium disabled:opacity-60"
            >
              {isBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
              <span>
                {isBusy
                  ? 'Updating Master Password...'
                  : 'Reset Master Password (Keep Vault Intact)'}
              </span>
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
