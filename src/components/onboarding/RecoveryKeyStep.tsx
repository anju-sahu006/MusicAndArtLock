import { useEffect, useState } from 'react';
import { Check, Copy, Eye, EyeOff, KeyRound, Loader2, ShieldAlert } from 'lucide-react';
import { generateRecoveryKeyBundle } from '@/services/tauriIpc';
import { verifySelectedBlocks } from '@/utils/recoveryKey';

interface RecoveryKeyStepProps {
  isSubmitting?: boolean;
  backendError?: string | null;
  onVerified: (fullRecoveryKey: string) => void | Promise<void>;
  onBack?: () => void;
}

export function RecoveryKeyStep({
  isSubmitting = false,
  backendError = null,
  onVerified,
  onBack,
}: RecoveryKeyStepProps) {
  const [blocks, setBlocks] = useState<string[]>([]);
  const [verifyIndices, setVerifyIndices] = useState<[number, number]>([0, 1]);
  const [loadingKey, setLoadingKey] = useState(true);
  const [revealed, setRevealed] = useState(true);
  const [copied, setCopied] = useState(false);
  const [savedChecked, setSavedChecked] = useState(false);
  const [answerA, setAnswerA] = useState('');
  const [answerB, setAnswerB] = useState('');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    void generateRecoveryKeyBundle().then((bundle) => {
      if (!mounted) return;
      setBlocks(bundle.blocks);
      setVerifyIndices(bundle.verifyIndices);
      setLoadingKey(false);
    });
    return () => {
      mounted = false;
    };
  }, []);

  const formattedKey = blocks.join('-');

  const handleCopy = async () => {
    if (blocks.length === 0) return;
    try {
      await navigator.clipboard.writeText(formattedKey);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError('Clipboard access unavailable — please write down your 6 key blocks manually.');
    }
  };

  const handleVerifySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!savedChecked) {
      setError('Please confirm that you have stored your Recovery Key offline.');
      return;
    }
    const valid = verifySelectedBlocks(blocks, verifyIndices, [answerA, answerB]);
    if (!valid) {
      setError(
        `Verification mismatch. Check Block #${verifyIndices[0] + 1} and Block #${verifyIndices[1] + 1} carefully.`,
      );
      return;
    }
    setError(null);
    await onVerified(formattedKey);
  };

  if (loadingKey) {
    return (
      <div className="flex items-center justify-center gap-3 py-10 text-[14px] text-[#CBD5E1]">
        <Loader2 className="h-5 w-5 animate-spin text-[#22D3EE]" />
        <span>Generating CSPRNG Offline Recovery Key...</span>
      </div>
    );
  }

  return (
    <form onSubmit={(e) => void handleVerifySubmit(e)} className="space-y-5">
      <div className="flex items-start gap-3 rounded-xl border border-[#F59E0B]/30 bg-[#F59E0B]/10 p-3.5">
        <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-[#F59E0B]" />
        <p className="text-[13px] leading-relaxed text-[#CBD5E1]">
          <strong className="text-[#F8FAFC]">Pure Zero-Knowledge Rule:</strong> DrawTune Lock
          never stores this key on any server or in plaintext. If you forget your password and
          lose this key, your encrypted files cannot be recovered.
        </p>
      </div>

      {/* 24-Char Recovery Key Grid */}
      <div className="rounded-2xl border border-[rgba(99,102,241,0.3)] bg-[#060B18]/85 p-4">
        <div className="mb-3 flex items-center justify-between">
          <span className="font-heading flex items-center gap-2 text-[14px] font-semibold text-[#F8FAFC]">
            <KeyRound className="h-4 w-4 text-[#22D3EE]" />
            24-Character Offline Recovery Key
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setRevealed((v) => !v)}
              className="dt-btn-glass inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[12px]"
            >
              {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              <span>{revealed ? 'Mask' : 'Reveal'}</span>
            </button>
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="dt-btn-glass inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[12px]"
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-[#10B981]" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
          {blocks.map((block, index) => (
            <div
              key={`${index}-${block}`}
              className="flex items-center justify-between rounded-xl border border-slate-400/15 bg-[#0C1428] px-3 py-2"
            >
              <span className="text-[11px] font-medium text-[#94A3B8]">#{index + 1}</span>
              <span className="font-mono-tech text-[14px] font-semibold tracking-wider text-[#22D3EE]">
                {revealed ? block : '••••'}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Mandatory Backup Verification Check */}
      <div className="space-y-3 rounded-2xl border border-slate-400/15 bg-[#0C1428]/70 p-4">
        <p className="font-heading text-[14px] font-semibold text-[#F8FAFC]">
          Verify Backup Before Continuing
        </p>
        <p className="text-[12px] text-[#94A3B8]">
          Enter the exact 4-character segments from your saved Recovery Key to confirm backup:
        </p>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="block">
            <span className="text-[12px] font-medium text-[#CBD5E1]">
              Block #{verifyIndices[0] + 1}
            </span>
            <input
              type="text"
              maxLength={4}
              value={answerA}
              onChange={(e) => setAnswerA(e.target.value.toUpperCase())}
              placeholder="e.g. A7KP"
              className="font-mono-tech mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3 py-2 text-[14px] tracking-widest text-[#F8FAFC] uppercase focus:border-[#3B82F6] focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="text-[12px] font-medium text-[#CBD5E1]">
              Block #{verifyIndices[1] + 1}
            </span>
            <input
              type="text"
              maxLength={4}
              value={answerB}
              onChange={(e) => setAnswerB(e.target.value.toUpperCase())}
              placeholder="e.g. M9QW"
              className="font-mono-tech mt-1 w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3 py-2 text-[14px] tracking-widest text-[#F8FAFC] uppercase focus:border-[#3B82F6] focus:outline-none"
            />
          </label>
        </div>

        <label className="flex cursor-pointer items-center gap-2.5 pt-1">
          <input
            type="checkbox"
            checked={savedChecked}
            onChange={(e) => setSavedChecked(e.target.checked)}
            className="h-4 w-4 rounded border-slate-500 accent-[#3B82F6]"
          />
          <span className="text-[13px] text-[#CBD5E1]">
            I have saved my 24-character Recovery Key in a secure offline location.
          </span>
        </label>
      </div>

      {(error || backendError) && (
        <p role="alert" className="text-[13px] font-medium text-[#EF4444]">
          {error ?? backendError}
        </p>
      )}

      <div className="flex items-center justify-between gap-3 pt-1">
        {onBack ? (
          <button
            type="button"
            disabled={isSubmitting}
            onClick={onBack}
            className="dt-btn-glass rounded-xl px-4 py-2.5 text-[13px] font-medium disabled:opacity-60"
          >
            Back
          </button>
        ) : (
          <div />
        )}
        <button
          type="submit"
          disabled={isSubmitting}
          className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-5 py-2.5 text-[14px] font-medium disabled:opacity-60"
        >
          {isSubmitting && <Loader2 className="h-4 w-4 animate-spin" />}
          <span>
            {isSubmitting ? 'Sealing Zero-Knowledge Vault...' : 'Verify & Seal Zero-Knowledge Vault'}
          </span>
        </button>
      </div>
    </form>
  );
}
