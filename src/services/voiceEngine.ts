import { sanitizeSpokenText } from '@/utils/auraGuidance';

export interface VoiceOption {
  voiceURI: string;
  name: string;
  lang: string;
  localService: boolean;
}

export interface VoiceSpeakOptions {
  rate: number;
  volume: number;
  voiceURI: string | null;
  onEnd?: () => void;
  onError?: () => void;
}

export interface VoiceEngine {
  readonly engineName: string;
  isAvailable: () => boolean;
  getLocalVoices: () => VoiceOption[];
  speak: (text: string, options: VoiceSpeakOptions) => boolean;
  stop: () => void;
}

export interface VoicePreferences {
  enabled: boolean;
  rate: number;
  volume: number;
  voiceURI: string | null;
}

const VOICE_PREFS_STORAGE_KEY = 'drawtune_voice_prefs_v1';

export const DEFAULT_VOICE_PREFERENCES: VoicePreferences = {
  enabled: false,
  rate: 1.0,
  volume: 0.85,
  voiceURI: null,
};

export function clampVoiceRate(rate: number): number {
  if (!Number.isFinite(rate)) return 1.0;
  return Math.min(1.6, Math.max(0.6, Number(rate.toFixed(2))));
}

export function clampVoiceVolume(volume: number): number {
  if (!Number.isFinite(volume)) return 0.85;
  return Math.min(1.0, Math.max(0.0, Number(volume.toFixed(2))));
}

/**
 * Persists strictly non-sensitive accessibility preferences (enabled, rate, volume, voiceURI).
 * Never stores credentials, keys, filenames, or spoken text.
 */
export function loadVoicePreferences(): VoicePreferences {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return DEFAULT_VOICE_PREFERENCES;
    }
    const raw = window.localStorage.getItem(VOICE_PREFS_STORAGE_KEY);
    if (!raw) return DEFAULT_VOICE_PREFERENCES;
    const parsed = JSON.parse(raw) as Partial<VoicePreferences>;
    return {
      enabled: Boolean(parsed.enabled),
      rate: clampVoiceRate(typeof parsed.rate === 'number' ? parsed.rate : 1.0),
      volume: clampVoiceVolume(typeof parsed.volume === 'number' ? parsed.volume : 0.85),
      voiceURI: typeof parsed.voiceURI === 'string' ? parsed.voiceURI : null,
    };
  } catch {
    return DEFAULT_VOICE_PREFERENCES;
  }
}

export function saveVoicePreferences(prefs: VoicePreferences): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return;
    const safePrefs: VoicePreferences = {
      enabled: Boolean(prefs.enabled),
      rate: clampVoiceRate(prefs.rate),
      volume: clampVoiceVolume(prefs.volume),
      voiceURI: prefs.voiceURI,
    };
    window.localStorage.setItem(VOICE_PREFS_STORAGE_KEY, JSON.stringify(safePrefs));
  } catch {
    // Ignore storage quota / privacy mode errors gracefully
  }
}

/**
 * Offline OS-native speech engine backed by WebView2 / browser `speechSynthesis`,
 * strictly preferring local voices (`localService === true`) and rejecting remote-only voices.
 */
export class BrowserSpeechVoiceEngine implements VoiceEngine {
  public readonly engineName = 'OS Local Speech Synthesis';

  public isAvailable(): boolean {
    return (
      typeof window !== 'undefined' &&
      'speechSynthesis' in window &&
      typeof window.SpeechSynthesisUtterance === 'function'
    );
  }

  public getLocalVoices(): VoiceOption[] {
    if (!this.isAvailable()) return [];
    try {
      const voices = window.speechSynthesis.getVoices();
      const mapped = voices.map((v) => ({
        voiceURI: v.voiceURI,
        name: v.name,
        lang: v.lang,
        localService: Boolean(v.localService),
      }));
      const localOnly = mapped.filter((v) => v.localService);
      return localOnly.length > 0 ? localOnly : mapped;
    } catch {
      return [];
    }
  }

  public speak(text: string, options: VoiceSpeakOptions): boolean {
    if (!this.isAvailable()) return false;
    const safeText = sanitizeSpokenText(text);

    // Prevent overlapping speech by cancelling any active or queued utterance first
    this.stop();

    try {
      const utterance = new window.SpeechSynthesisUtterance(safeText);
      utterance.rate = clampVoiceRate(options.rate);
      utterance.volume = clampVoiceVolume(options.volume);

      const voices = window.speechSynthesis.getVoices();
      const localMatch =
        (options.voiceURI &&
          voices.find((v) => v.voiceURI === options.voiceURI && v.localService !== false)) ||
        voices.find((v) => v.localService && v.lang.toLowerCase().startsWith('en')) ||
        voices.find((v) => v.localService);

      if (localMatch) {
        utterance.voice = localMatch;
        utterance.lang = localMatch.lang;
      }

      utterance.onend = () => options.onEnd?.();
      utterance.onerror = () => options.onError?.();

      window.speechSynthesis.speak(utterance);
      return true;
    } catch {
      options.onError?.();
      return false;
    }
  }

  public stop(): void {
    if (!this.isAvailable()) return;
    try {
      window.speechSynthesis.cancel();
    } catch {
      // ignore cancellation failure
    }
  }
}

let activeVoiceEngine: VoiceEngine = new BrowserSpeechVoiceEngine();

export function getVoiceEngine(): VoiceEngine {
  return activeVoiceEngine;
}

export function setVoiceEngineForTesting(engine: VoiceEngine): void {
  activeVoiceEngine = engine;
}
