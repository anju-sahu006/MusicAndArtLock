import { useEffect, useState } from 'react';
import { Bot, ShieldCheck, Volume2, VolumeX } from 'lucide-react';
import { getVoiceEngine, type VoiceOption } from '@/services/voiceEngine';
import { useAppStore } from '@/stores/appStore';

export function AuraVoiceSettings() {
  const { voicePrefs, updateVoicePreferences, triggerGuidance } = useAppStore();
  const [voices, setVoices] = useState<VoiceOption[]>([]);
  const engine = getVoiceEngine();
  const available = engine.isAvailable();

  useEffect(() => {
    setVoices(engine.getLocalVoices());
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      const handler = () => setVoices(engine.getLocalVoices());
      window.speechSynthesis.addEventListener?.('voiceschanged', handler);
      return () => {
        window.speechSynthesis.removeEventListener?.('voiceschanged', handler);
      };
    }
    return undefined;
  }, [engine]);

  return (
    <section aria-label="Aura Voice & Local AI" className="space-y-6 px-6 py-4 pb-24">
      <div>
        <h1 className="font-heading text-[24px] font-semibold tracking-[-0.015em] text-[#F8FAFC]">
          Aura Voice &amp; Local AI
        </h1>
        <p className="mt-1 text-[14px] text-[#CBD5E1]">
          Optional offline spoken guidance using your operating system&apos;s local speech
          engine. Every workflow remains fully usable with voice disabled.
        </p>
      </div>

      <div className="dt-card max-w-2xl space-y-6 rounded-2xl p-6">
        {/* Enable / Disable Voice Switch */}
        <div className="flex items-center justify-between gap-4 border-b border-slate-400/10 pb-5">
          <div className="flex items-center gap-3">
            <div className="dt-icon-glow flex h-10 w-10 items-center justify-center rounded-xl border border-[#8B5CF6]/35 bg-[#121C36] text-[#22D3EE]">
              {voicePrefs.enabled ? (
                <Volume2 className="h-5 w-5" />
              ) : (
                <VolumeX className="h-5 w-5 text-[#94A3B8]" />
              )}
            </div>
            <div>
              <p className="font-heading text-[16px] font-semibold text-[#F8FAFC]">
                Offline Voice Guidance
              </p>
              <p className="text-[12px] text-[#94A3B8]">
                {available
                  ? `Engine: ${engine.engineName}`
                  : 'OS speech engine unavailable — live captions remain active.'}
              </p>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={voicePrefs.enabled}
            aria-label="Enable Offline Voice Guidance"
            onClick={() => updateVoicePreferences({ enabled: !voicePrefs.enabled })}
            className={`relative inline-flex h-7 w-12 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
              voicePrefs.enabled
                ? 'border-[#22D3EE]/60 bg-gradient-to-r from-[#3B82F6] to-[#7C3AED]'
                : 'border-slate-500/40 bg-[#060B18]'
            }`}
          >
            <span
              className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
                voicePrefs.enabled ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
        </div>

        {/* Speech Rate */}
        <label className="block space-y-2">
          <div className="flex items-center justify-between text-[13px]">
            <span className="font-medium text-[#CBD5E1]">Speech Rate</span>
            <span className="font-mono-tech text-[#22D3EE]">
              {voicePrefs.rate.toFixed(1)}x
            </span>
          </div>
          <input
            type="range"
            min={0.6}
            max={1.6}
            step={0.1}
            aria-label="Speech Rate"
            value={voicePrefs.rate}
            onChange={(e) => updateVoicePreferences({ rate: Number(e.target.value) })}
            className="w-full accent-[#3B82F6]"
          />
        </label>

        {/* Volume */}
        <label className="block space-y-2">
          <div className="flex items-center justify-between text-[13px]">
            <span className="font-medium text-[#CBD5E1]">Voice Volume</span>
            <span className="font-mono-tech text-[#22D3EE]">
              {Math.round(voicePrefs.volume * 100)}%
            </span>
          </div>
          <input
            type="range"
            min={0}
            max={1}
            step={0.05}
            aria-label="Voice Volume"
            value={voicePrefs.volume}
            onChange={(e) => updateVoicePreferences({ volume: Number(e.target.value) })}
            className="w-full accent-[#8B5CF6]"
          />
        </label>

        {/* Voice Selection */}
        <label className="block space-y-2">
          <span className="text-[13px] font-medium text-[#CBD5E1]">
            Local OS Voice Selection
          </span>
          <select
            aria-label="Local OS Voice"
            value={voicePrefs.voiceURI ?? ''}
            disabled={!available || voices.length === 0}
            onChange={(e) =>
              updateVoicePreferences({
                voiceURI: e.target.value ? e.target.value : null,
              })
            }
            className="w-full rounded-xl border border-slate-400/20 bg-[#060B18] px-3.5 py-2.5 text-[13px] text-[#F8FAFC] focus:border-[#3B82F6] focus:outline-none disabled:opacity-60"
          >
            <option value="">
              {voices.length === 0
                ? 'No local OS voices reported (Captions active)'
                : 'System Default (Local OS Voice)'}
            </option>
            {voices.map((v) => (
              <option key={v.voiceURI} value={v.voiceURI}>
                {v.name} ({v.lang})
              </option>
            ))}
          </select>
        </label>

        {/* Test Voice & Privacy Summary */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-400/10 pt-4">
          <span className="flex items-center gap-2 text-[12px] text-[#94A3B8]">
            <ShieldCheck className="h-4 w-4 text-[#10B981]" />
            Passwords, OTPs, recovery keys &amp; filenames are never spoken.
          </span>

          <button
            type="button"
            onClick={() => triggerGuidance('TEST_VOICE', { forceSpeak: true })}
            className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-[13px] font-medium"
          >
            <Bot className="h-4 w-4" />
            <span>Test Voice</span>
          </button>
        </div>
      </div>
    </section>
  );
}
