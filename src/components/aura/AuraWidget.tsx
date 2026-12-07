import { useEffect } from 'react';
import { motion, useReducedMotion } from 'framer-motion';
import { MessageSquare, RotateCcw, Volume2, VolumeX, X } from 'lucide-react';
import { getVoiceEngine } from '@/services/voiceEngine';
import { useAppStore } from '@/stores/appStore';

export function AuraWidget() {
  const {
    auraState,
    auraMessage,
    voiceEnabled,
    isSpeaking,
    captionVisible,
    toggleVoice,
    replayGuidance,
    dismissCaption,
  } = useAppStore();

  const shouldReduceMotion = useReducedMotion();

  useEffect(() => {
    return () => {
      getVoiceEngine().stop();
    };
  }, []);

  if (!captionVisible) {
    return (
      <button
        type="button"
        onClick={replayGuidance}
        aria-label="Show Aura Caption"
        className="fixed right-5 bottom-5 z-30 inline-flex items-center gap-2 rounded-full border border-[rgba(139,92,246,0.35)] bg-[#0C1428]/90 px-3.5 py-2 text-[12px] font-medium text-[#CBD5E1] shadow-[0_8px_24px_rgba(6,11,24,0.75)] backdrop-blur-xl hover:border-[#22D3EE]/50 hover:text-[#F8FAFC]"
      >
        <MessageSquare className="h-3.5 w-3.5 text-[#8B5CF6]" />
        <span>Aura</span>
      </button>
    );
  }

  const stateLabel = isSpeaking
    ? 'Speaking'
    : auraState === 'verifying'
      ? 'Verifying'
      : auraState === 'success'
        ? 'Verified'
        : auraState === 'retry'
          ? 'Guidance'
          : auraState === 'listening'
            ? 'Observing'
            : 'Standby';

  return (
    <aside
      aria-label="Aura AI Assistant"
      className="fixed right-5 bottom-5 z-30 flex max-w-[350px] items-center gap-3.5 rounded-2xl border border-[rgba(139,92,246,0.3)] bg-[#0C1428]/90 p-3.5 shadow-[0_8px_32px_rgba(6,11,24,0.75),0_0_24px_rgba(139,92,246,0.16)] backdrop-blur-xl"
    >
      {/* Procedural Orbital Core */}
      <div className="relative flex h-11 w-11 shrink-0 items-center justify-center">
        <motion.div
          animate={
            shouldReduceMotion
              ? undefined
              : {
                  scale: isSpeaking || auraState === 'verifying' ? [1, 1.14, 1] : [1, 1.05, 1],
                  opacity: [0.65, 0.95, 0.65],
                }
          }
          transition={{ duration: isSpeaking ? 1.4 : 4, repeat: Infinity, ease: 'easeInOut' }}
          className="absolute inset-0 rounded-full bg-gradient-to-tr from-[#3B82F6]/35 via-[#8B5CF6]/40 to-[#22D3EE]/35 blur-[6px]"
        />
        <div className="relative flex h-9 w-9 items-center justify-center rounded-full border border-[#22D3EE]/45 bg-[#060B18] shadow-[0_0_16px_rgba(59,130,246,0.35)]">
          <div className="h-3.5 w-3.5 rounded-full bg-gradient-to-br from-[#22D3EE] via-[#3B82F6] to-[#8B5CF6]" />
        </div>
      </div>

      {/* Caption & Accessible Controls */}
      <div className="min-w-0 flex-1">
        <div className="flex items-center justify-between gap-2">
          <span className="font-heading text-[13px] font-semibold text-[#F8FAFC]">
            Aura <span className="font-normal text-[#8B5CF6]">• {stateLabel}</span>
          </span>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={replayGuidance}
              aria-label="Replay guidance"
              title="Replay guidance"
              className="rounded-lg p-1 text-[#94A3B8] transition-colors hover:bg-[#121C36] hover:text-[#22D3EE]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={toggleVoice}
              aria-label={voiceEnabled ? 'Mute voice guidance' : 'Enable voice guidance'}
              title={voiceEnabled ? 'Mute voice guidance' : 'Enable voice guidance'}
              className="rounded-lg p-1 text-[#94A3B8] transition-colors hover:bg-[#121C36] hover:text-[#22D3EE]"
            >
              {voiceEnabled ? (
                <Volume2 className="h-3.5 w-3.5 text-[#22D3EE]" />
              ) : (
                <VolumeX className="h-3.5 w-3.5" />
              )}
            </button>
            <button
              type="button"
              onClick={dismissCaption}
              aria-label="Dismiss Aura caption"
              title="Dismiss caption"
              className="rounded-lg p-1 text-[#94A3B8] transition-colors hover:bg-[#121C36] hover:text-[#F8FAFC]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
        <p
          aria-live="polite"
          className="mt-0.5 text-[12px] leading-snug text-[#CBD5E1]"
        >
          {auraMessage}
        </p>
      </div>
    </aside>
  );
}
