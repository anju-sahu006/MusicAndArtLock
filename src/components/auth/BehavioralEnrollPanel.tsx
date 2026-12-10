import { useEffect, useState } from 'react';
import { CheckCircle2, Info, Mic, Music, PenTool } from 'lucide-react';
import { DrawCanvas } from '@/components/auth/DrawCanvas';
import { MelodyMicCapture } from '@/components/auth/MelodyMicCapture';
import { RhythmTapPad } from '@/components/auth/RhythmTapPad';
import { useAppStore } from '@/stores/appStore';
import type { BehavioralModality, BehavioralSamplePayload } from '@/utils/behavioralFeatures';

interface BehavioralEnrollPanelProps {
  initialModality?: BehavioralModality;
  onClose?: () => void;
}

export function BehavioralEnrollPanel({
  initialModality = 'DRAW_KINEMATIC',
  onClose,
}: BehavioralEnrollPanelProps) {
  const { isBusy, actionError, lastNotice, enrollBehavioralSamples, clearFeedback } =
    useAppStore();

  const [modality, setModality] = useState<BehavioralModality>(initialModality);
  const [samples, setSamples] = useState<BehavioralSamplePayload[]>([]);

  useEffect(() => {
    setModality(initialModality);
    setSamples([]);
  }, [initialModality]);

  const handleSampleCaptured = async (sample: BehavioralSamplePayload) => {
    const next = [...samples, sample];
    setSamples(next);
    if (next.length >= 3) {
      const ok = await enrollBehavioralSamples(next);
      if (ok) {
        setSamples([]);
        onClose?.();
      }
    }
  };

  const switchModality = (next: BehavioralModality) => {
    clearFeedback();
    setSamples([]);
    setModality(next);
  };

  return (
    <div className="dt-card space-y-5 rounded-2xl p-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-400/10 pb-4">
        <div>
          <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
            Behavioral Calibration Studio
          </h2>
          <p className="mt-0.5 text-[12px] text-[#94A3B8]">
            Provide 3 natural repetitions ({samples.length} / 3 captured) to build a cancelable BioHash template.
          </p>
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
            Close Studio
          </button>
        )}
      </div>

      {/* Honest Beta / Evaluation Notice */}
      <div className="flex items-start gap-2.5 rounded-xl border border-[#3B82F6]/30 bg-[#3B82F6]/10 p-3 text-[12px] text-[#CBD5E1]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#22D3EE]" />
        <span>
          Master Password, Backup PIN, and Offline Recovery Key always remain active fallbacks.
          Real-user FAR/FRR evaluation is still required before relying on behavioral signals alone.
        </span>
      </div>

      {/* Modality Switcher */}
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
        {[
          { id: 'DRAW_KINEMATIC' as const, label: 'Hand-Drawn', icon: PenTool },
          { id: 'RHYTHM_TAP' as const, label: 'Silent Tap Rhythm', icon: Music },
          { id: 'MELODY_PITCH' as const, label: 'Mic Melody', icon: Mic },
        ].map((item) => {
          const Icon = item.icon;
          const active = modality === item.id;
          return (
            <button
              key={item.id}
              type="button"
              disabled={isBusy}
              onClick={() => switchModality(item.id)}
              className={`flex items-center justify-center gap-2 rounded-xl border px-3 py-2.5 text-[13px] font-medium transition-colors ${
                active
                  ? 'border-[#22D3EE] bg-[#121C36] text-[#F8FAFC]'
                  : 'border-slate-400/15 bg-[#060B18] text-[#94A3B8] hover:text-[#CBD5E1]'
              }`}
            >
              <Icon className={`h-4 w-4 ${active ? 'text-[#22D3EE]' : 'text-[#8B5CF6]'}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </div>

      {/* Progress Dots */}
      <div className="flex items-center justify-between rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-4 py-2.5">
        <span className="text-[12px] font-medium text-[#CBD5E1]">
          Calibration Progress
        </span>
        <div className="flex items-center gap-2">
          {[0, 1, 2].map((idx) => (
            <span
              key={idx}
              className={`inline-flex h-6 w-6 items-center justify-center rounded-full text-[11px] font-semibold ${
                idx < samples.length
                  ? 'bg-[#10B981]/20 text-[#10B981] ring-1 ring-[#10B981]/50'
                  : 'bg-[#121C36] text-[#94A3B8] ring-1 ring-slate-600/40'
              }`}
            >
              {idx < samples.length ? <CheckCircle2 className="h-3.5 w-3.5" /> : idx + 1}
            </span>
          ))}
        </div>
      </div>

      {modality === 'DRAW_KINEMATIC' && (
        <DrawCanvas
          title={`Sample ${Math.min(3, samples.length + 1)} of 3 — Hand-Drawn Pattern`}
          submitLabel={samples.length === 2 ? 'Seal Drawing Template' : 'Capture Sample'}
          disabled={isBusy}
          onCapture={handleSampleCaptured}
          onCancel={() => setSamples([])}
        />
      )}

      {modality === 'RHYTHM_TAP' && (
        <RhythmTapPad
          title={`Sample ${Math.min(3, samples.length + 1)} of 3 — Silent Tap Rhythm`}
          submitLabel={samples.length === 2 ? 'Seal Rhythm Template' : 'Capture Rhythm'}
          disabled={isBusy}
          onCapture={handleSampleCaptured}
          onCancel={() => setSamples([])}
        />
      )}

      {modality === 'MELODY_PITCH' && (
        <MelodyMicCapture
          submitLabel={samples.length === 2 ? 'Seal Melody Template' : 'Capture Melody'}
          disabled={isBusy}
          onCapture={handleSampleCaptured}
          onSwitchToTap={() => switchModality('RHYTHM_TAP')}
        />
      )}

      {actionError && (
        <p role="alert" className="text-[12px] font-medium text-[#FCA5A5]">
          {actionError}
        </p>
      )}
      {!actionError && lastNotice && (
        <p role="status" className="text-[12px] font-medium text-[#A7F3D0]">
          {lastNotice}
        </p>
      )}
    </div>
  );
}
