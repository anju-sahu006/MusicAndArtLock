import { useEffect, useRef, useState } from 'react';
import { AlertCircle, KeyRound, Mic, MicOff, RotateCcw, Square } from 'lucide-react';
import { useAppStore } from '@/stores/appStore';
import {
  detectPitchHz,
  extractMelodyFeatures,
  type BehavioralSamplePayload,
  type MelodyNoteEvent,
} from '@/utils/behavioralFeatures';

interface MelodyMicCaptureProps {
  submitLabel?: string;
  timeoutSeconds?: number;
  disabled?: boolean;
  onCapture: (sample: BehavioralSamplePayload) => void | Promise<unknown>;
  onSwitchToTap?: () => void;
  onFallback?: () => void;
}

export function MelodyMicCapture({
  submitLabel = 'Verify Melody',
  timeoutSeconds = 15,
  disabled = false,
  onCapture,
  onSwitchToTap,
  onFallback,
}: MelodyMicCaptureProps) {
  const [isListening, setIsListening] = useState(false);
  const [notes, setNotes] = useState<MelodyNoteEvent[]>([]);
  const [secondsLeft, setSecondsLeft] = useState(timeoutSeconds);
  const [error, setError] = useState<string | null>(null);

  const streamRef = useRef<MediaStream | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const countdownRef = useRef<number | null>(null);
  const notesRef = useRef<MelodyNoteEvent[]>([]);

  const stopMicrophone = () => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (countdownRef.current !== null) {
      window.clearInterval(countdownRef.current);
      countdownRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    if (audioCtxRef.current) {
      void audioCtxRef.current.close();
      audioCtxRef.current = null;
    }
    setIsListening(false);
  };

  useEffect(() => {
    return () => {
      stopMicrophone();
    };
  }, []);

  const resetCapture = () => {
    stopMicrophone();
    notesRef.current = [];
    setNotes([]);
    setSecondsLeft(timeoutSeconds);
    setError(null);
  };

  const startListeningWithExplicitPermission = async () => {
    if (disabled) return;
    useAppStore.getState().interruptVoice();
    setError(null);
    notesRef.current = [];
    setNotes([]);
    setSecondsLeft(timeoutSeconds);

    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      setError('Microphone capture is unavailable on this device. Switch to Silent Tap Rhythm.');
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: false,
        },
      });
      streamRef.current = stream;

      const AudioCtx = window.AudioContext;
      const ctx = new AudioCtx();
      audioCtxRef.current = ctx;

      const source = ctx.createMediaStreamSource(stream);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 2048;
      source.connect(analyser);

      const pcmFrame = new Float32Array(analyser.fftSize);
      setIsListening(true);

      pollTimerRef.current = window.setInterval(() => {
        analyser.getFloatTimeDomainData(pcmFrame);
        const pitch = detectPitchHz(pcmFrame, ctx.sampleRate);
        // Zero transient PCM audio frame immediately after local pitch extraction
        pcmFrame.fill(0);

        if (!pitch) return;
        const now = performance.now();
        const prev = notesRef.current[notesRef.current.length - 1];
        if (!prev || prev.midiNote !== pitch.midiNote || now - prev.onsetMs > 180) {
          const nextEvent: MelodyNoteEvent = {
            onsetMs: now,
            midiNote: pitch.midiNote,
            confidence: pitch.confidence,
          };
          notesRef.current = [...notesRef.current.slice(-15), nextEvent];
          setNotes(notesRef.current);
        }
      }, 90);

      countdownRef.current = window.setInterval(() => {
        setSecondsLeft((prev) => {
          if (prev <= 1) {
            stopMicrophone();
            return timeoutSeconds;
          }
          return prev - 1;
        });
      }, 1000);
    } catch {
      stopMicrophone();
      setError(
        'Microphone permission denied or unavailable. Use Silent Tap Rhythm or Password fallback.',
      );
    }
  };

  const handleSubmit = async () => {
    stopMicrophone();
    try {
      const sample = extractMelodyFeatures(notesRef.current);
      setError(null);
      await onCapture(sample);
      resetCapture();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to extract melody intervals.');
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div>
          <p className="font-heading flex items-center gap-2 text-[15px] font-semibold text-[#F8FAFC]">
            <Mic className="h-4 w-4 text-[#8B5CF6]" />
            <span>Microphone Melody (Optional)</span>
          </p>
          <p className="text-[12px] text-[#94A3B8]">
            Raw audio is never recorded or stored—only pitch intervals stay in memory.
          </p>
        </div>
        <span className="font-mono-tech rounded-full border border-slate-400/20 bg-[#060B18] px-2.5 py-1 text-[11px] text-[#CBD5E1]">
          {isListening ? `Listening • ${secondsLeft}s` : `${notes.length} notes`}
        </span>
      </div>

      <div className="rounded-2xl border border-[rgba(139,92,246,0.34)] bg-[#060B18] p-5 text-center">
        {!isListening ? (
          <button
            type="button"
            disabled={disabled}
            onClick={() => void startListeningWithExplicitPermission()}
            className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-[13px] font-medium"
          >
            <Mic className="h-4 w-4" />
            <span>Allow Microphone &amp; Start Listening</span>
          </button>
        ) : (
          <button
            type="button"
            onClick={stopMicrophone}
            className="dt-btn-glass inline-flex items-center gap-2 rounded-xl border-[#EF4444]/45 px-4 py-2.5 text-[13px] font-medium text-[#FCA5A5]"
          >
            <Square className="h-3.5 w-3.5 fill-current" />
            <span>Stop Microphone</span>
          </button>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-center gap-1.5">
          {notes.map((n, i) => (
            <span
              key={`${n.onsetMs}-${i}`}
              className="font-mono-tech rounded-lg border border-[#8B5CF6]/40 bg-[#121C36] px-2 py-0.5 text-[11px] text-[#22D3EE]"
            >
              M{n.midiNote}
            </span>
          ))}
          {notes.length === 0 && (
            <span className="text-[12px] text-[#94A3B8]">
              Hum or play 3+ notes after granting explicit microphone access
            </span>
          )}
        </div>
      </div>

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
            onClick={resetCapture}
            className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Retry / Clear</span>
          </button>
          {onSwitchToTap && (
            <button
              type="button"
              onClick={() => {
                resetCapture();
                onSwitchToTap();
              }}
              className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium"
            >
              <MicOff className="h-3.5 w-3.5" />
              <span>Use Silent Tap</span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          {onFallback && (
            <button
              type="button"
              onClick={() => {
                resetCapture();
                onFallback();
              }}
              className="inline-flex items-center gap-1.5 rounded-xl px-2.5 py-2 text-[12px] font-medium text-[#94A3B8] hover:text-[#22D3EE]"
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span>Use Password / Recovery</span>
            </button>
          )}
          <button
            type="button"
            disabled={disabled || notes.length < 3}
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
