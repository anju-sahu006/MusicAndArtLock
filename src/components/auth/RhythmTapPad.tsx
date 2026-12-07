import { useEffect, useRef, useState } from 'react';
import { AlertCircle, KeyRound, Music, RotateCcw, X } from 'lucide-react';
import { useAppStore } from '@/stores/appStore';
import {
  extractRhythmFeatures,
  type BehavioralSamplePayload,
  type TapEvent,
} from '@/utils/behavioralFeatures';

interface RhythmTapPadProps {
  title?: string;
  subtitle?: string;
  submitLabel?: string;
  timeoutSeconds?: number;
  disabled?: boolean;
  onCapture: (sample: BehavioralSamplePayload) => void | Promise<unknown>;
  onCancel?: () => void;
  onFallback?: () => void;
}

export function RhythmTapPad({
  title = 'Silent Tap Rhythm',
  subtitle = 'Tap the pad or press Spacebar 4–16 times in your natural cadence.',
  submitLabel = 'Verify Rhythm',
  timeoutSeconds = 20,
  disabled = false,
  onCapture,
  onCancel,
  onFallback,
}: RhythmTapPadProps) {
  const [taps, setTaps] = useState<TapEvent[]>([]);
  const [isPressed, setIsPressed] = useState(false);
  const [secondsLeft, setSecondsLeft] = useState(timeoutSeconds);
  const [error, setError] = useState<string | null>(null);
  const activeDownRef = useRef<number | null>(null);

  const resetTaps = () => {
    setTaps([]);
    setIsPressed(false);
    activeDownRef.current = null;
    setSecondsLeft(timeoutSeconds);
    setError(null);
  };

  useEffect(() => {
    if (taps.length === 0 || disabled) return;
    const timer = window.setInterval(() => {
      setSecondsLeft((prev) => {
        if (prev <= 1) {
          window.clearInterval(timer);
          setTaps([]);
          activeDownRef.current = null;
          setIsPressed(false);
          setError('Tap capture timed out. Tap Retry or use Password fallback.');
          return timeoutSeconds;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [taps.length, disabled, timeoutSeconds]);

  const handleTapStart = () => {
    if (disabled || taps.length >= 16 || activeDownRef.current !== null) return;
    useAppStore.getState().interruptVoice();
    setError(null);
    setIsPressed(true);
    activeDownRef.current = performance.now();
  };

  const handleTapEnd = () => {
    if (activeDownRef.current === null) return;
    const downMs = activeDownRef.current;
    const upMs = Math.max(downMs + 15, performance.now());
    activeDownRef.current = null;
    setIsPressed(false);
    setTaps((prev) => (prev.length >= 16 ? prev : [...prev, { downMs, upMs }]));
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.repeat) return;
    if (e.code === 'Space' || e.code === 'Enter') {
      e.preventDefault();
      handleTapStart();
    }
  };

  const handleKeyUp = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.code === 'Space' || e.code === 'Enter') {
      e.preventDefault();
      handleTapEnd();
    }
  };

  const handleSubmit = async () => {
    try {
      const sample = extractRhythmFeatures(taps);
      setError(null);
      await onCapture(sample);
      resetTaps();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to extract rhythm features.');
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div>
          <p className="font-heading flex items-center gap-2 text-[15px] font-semibold text-[#F8FAFC]">
            <Music className="h-4 w-4 text-[#22D3EE]" />
            <span>{title}</span>
          </p>
          <p className="text-[12px] text-[#94A3B8]">{subtitle}</p>
        </div>
        <span className="font-mono-tech rounded-full border border-slate-400/20 bg-[#060B18] px-2.5 py-1 text-[11px] text-[#CBD5E1]">
          {taps.length > 0 ? `${taps.length}/16 • ${secondsLeft}s` : '0 / 16 beats'}
        </span>
      </div>

      {/* Interactive Acoustic Tap Surface */}
      <button
        type="button"
        disabled={disabled}
        aria-label="Silent Tap Rhythm Pad"
        onPointerDown={handleTapStart}
        onPointerUp={handleTapEnd}
        onPointerLeave={handleTapEnd}
        onKeyDown={handleKeyDown}
        onKeyUp={handleKeyUp}
        className={`relative flex h-[170px] w-full flex-col items-center justify-center rounded-2xl border transition-all duration-150 focus:outline-none ${
          isPressed
            ? 'scale-[0.99] border-[#22D3EE] bg-[#121C36] shadow-[0_0_28px_rgba(34,211,238,0.28)]'
            : 'border-[rgba(99,102,241,0.34)] bg-[#060B18] hover:border-[#3B82F6]/60'
        }`}
      >
        <div
          className={`flex h-14 w-14 items-center justify-center rounded-full border transition-transform ${
            isPressed
              ? 'scale-110 border-[#22D3EE] bg-[#22D3EE]/20 shadow-[0_0_22px_rgba(34,211,238,0.45)]'
              : 'border-[#3B82F6]/40 bg-[#121C36]'
          }`}
        >
          <Music className="h-6 w-6 text-[#22D3EE]" />
        </div>
        <p className="font-heading mt-3 text-[14px] font-semibold text-[#F8FAFC]">
          Click, Tap, or Press Spacebar
        </p>

        {/* Beat Visual Bars */}
        <div className="mt-3 flex flex-wrap items-center justify-center gap-1.5 px-4">
          {taps.map((t, i) => (
            <span
              key={`${t.downMs}-${i}`}
              className="h-2.5 w-2.5 rounded-full bg-gradient-to-tr from-[#22D3EE] to-[#8B5CF6] shadow-[0_0_8px_rgba(34,211,238,0.6)]"
            />
          ))}
        </div>
      </button>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 p-2.5 text-[12px] text-[#FCA5A5]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
          <span>{error}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={disabled}
            onClick={resetTaps}
            className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Retry / Reset</span>
          </button>
          {onCancel && (
            <button
              type="button"
              disabled={disabled}
              onClick={() => {
                resetTaps();
                onCancel();
              }}
              className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium"
            >
              <X className="h-3.5 w-3.5" />
              <span>Cancel</span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          {onFallback && (
            <button
              type="button"
              onClick={onFallback}
              className="inline-flex items-center gap-1.5 rounded-xl px-2.5 py-2 text-[12px] font-medium text-[#94A3B8] hover:text-[#22D3EE]"
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span>Use Password / Recovery</span>
            </button>
          )}
          <button
            type="button"
            disabled={disabled || taps.length < 4}
            onClick={() => void handleSubmit()}
            className="dt-btn-primary rounded-xl px-4 py-2 text-[13px] font-medium disabled:opacity-50"
          >
            {submitLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
