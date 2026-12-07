import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuraVoiceSettings } from '@/components/aura/AuraVoiceSettings';
import { AuraWidget } from '@/components/aura/AuraWidget';
import { DrawCanvas } from '@/components/auth/DrawCanvas';
import { RhythmTapPad } from '@/components/auth/RhythmTapPad';
import {
  BrowserSpeechVoiceEngine,
  DEFAULT_VOICE_PREFERENCES,
  setVoiceEngineForTesting,
  type VoiceEngine,
  type VoiceSpeakOptions,
} from '@/services/voiceEngine';
import { useAppStore } from '@/stores/appStore';
import { containsSensitiveInfo, sanitizeSpokenText } from '@/utils/auraGuidance';

function makeMockVoiceEngine(available = true): VoiceEngine & {
  speakCalls: Array<{ text: string; options: VoiceSpeakOptions }>;
  stopCount: number;
} {
  const mock = {
    engineName: 'Mock Local OS Speech',
    speakCalls: [] as Array<{ text: string; options: VoiceSpeakOptions }>,
    stopCount: 0,
    isAvailable: () => available,
    getLocalVoices: () =>
      available
        ? [
            {
              voiceURI: 'local-en-us',
              name: 'Microsoft Aria Desktop',
              lang: 'en-US',
              localService: true,
            },
          ]
        : [],
    speak: (text: string, options: VoiceSpeakOptions) => {
      if (!available) return false;
      mock.stop();
      mock.speakCalls.push({ text: sanitizeSpokenText(text), options });
      return true;
    },
    stop: () => {
      mock.stopCount += 1;
    },
  };
  return mock;
}

describe('Phase 3C — Aura Offline Voice Guidance & Accessibility', () => {
  beforeEach(() => {
    localStorage.clear();
    useAppStore.setState({
      voicePrefs: { ...DEFAULT_VOICE_PREFERENCES },
      voiceEnabled: false,
      isSpeaking: false,
      captionVisible: true,
      activeGuidanceEvent: null,
      auraState: 'idle',
      auraMessage: 'Standby',
      activeSection: 'dashboard',
    });
  });

  afterEach(() => {
    setVoiceEngineForTesting(new BrowserSpeechVoiceEngine());
  });

  it('keeps voice silent when disabled while keeping captions synchronized', () => {
    const engine = makeMockVoiceEngine(true);
    setVoiceEngineForTesting(engine);

    render(<AuraWidget />);
    act(() => {
      useAppStore.getState().triggerGuidance('AUTH_DRAW_READY');
    });

    expect(engine.speakCalls).toHaveLength(0);
    expect(
      screen.getByText(/Draw your signature pattern naturally inside the pad/i),
    ).toBeInTheDocument();
  });

  it('applies speech rate, volume, and voice selection and avoids overlapping speech', () => {
    const engine = makeMockVoiceEngine(true);
    setVoiceEngineForTesting(engine);

    render(
      <>
        <AuraVoiceSettings />
        <AuraWidget />
      </>,
    );

    // Enable voice switch
    fireEvent.click(
      screen.getByRole('switch', { name: /Enable Offline Voice Guidance/i }),
    );
    fireEvent.change(screen.getByLabelText(/Speech Rate/i), {
      target: { value: '1.3' },
    });
    fireEvent.change(screen.getByLabelText(/Voice Volume/i), {
      target: { value: '0.6' },
    });
    fireEvent.change(screen.getByLabelText(/Local OS Voice/i), {
      target: { value: 'local-en-us' },
    });

    fireEvent.click(screen.getByRole('button', { name: /Test Voice/i }));
    expect(engine.speakCalls).toHaveLength(1);
    expect(engine.speakCalls[0].options.rate).toBe(1.3);
    expect(engine.speakCalls[0].options.volume).toBe(0.6);
    expect(engine.speakCalls[0].options.voiceURI).toBe('local-en-us');

    // Triggering a second message cancels before speaking (no overlap)
    const stopsBefore = engine.stopCount;
    act(() => {
      useAppStore.getState().triggerGuidance('VAULT_UNLOCKED');
    });
    expect(engine.stopCount).toBeGreaterThan(stopsBefore);
    expect(engine.speakCalls).toHaveLength(2);
    expect(engine.speakCalls[1].text).toMatch(/Vault unlocked locally/i);

    // Non-sensitive prefs persisted locally
    const saved = JSON.parse(localStorage.getItem('drawtune_voice_prefs_v1')!);
    expect(saved.enabled).toBe(true);
    expect(saved.rate).toBe(1.3);
    expect(saved.volume).toBe(0.6);
  });

  it('interrupts speech immediately on drawing, rhythm tap, navigation, and vault lock', async () => {
    const engine = makeMockVoiceEngine(true);
    setVoiceEngineForTesting(engine);

    useAppStore.getState().updateVoicePreferences({ enabled: true });
    render(
      <>
        <DrawCanvas onCapture={vi.fn()} />
        <RhythmTapPad onCapture={vi.fn()} />
        <AuraWidget />
      </>,
    );

    act(() => {
      useAppStore.getState().triggerGuidance('AUTH_DRAW_READY');
    });
    expect(useAppStore.getState().isSpeaking).toBe(true);

    // Barge-in on canvas pointer down
    const canvas = screen.getByLabelText('Hand-Drawn Behavioral Canvas');
    fireEvent.pointerDown(canvas, { clientX: 20, clientY: 20, pointerId: 1 });
    expect(useAppStore.getState().isSpeaking).toBe(false);

    // Barge-in on rhythm pad Spacebar
    act(() => {
      useAppStore.getState().triggerGuidance('AUTH_RHYTHM_READY');
    });
    expect(useAppStore.getState().isSpeaking).toBe(true);
    fireEvent.keyDown(screen.getByLabelText('Silent Tap Rhythm Pad'), { code: 'Space' });
    expect(useAppStore.getState().isSpeaking).toBe(false);

    // Navigating away cancels prior speech before announcing new section; goBack/lockVault stop speech cleanly
    const stopsBeforeNav = engine.stopCount;
    act(() => {
      useAppStore.getState().triggerGuidance('VAULT_UNLOCKED');
      useAppStore.getState().setActiveSection('settings');
    });
    expect(engine.stopCount).toBeGreaterThan(stopsBeforeNav);
    expect(engine.speakCalls[engine.speakCalls.length - 1].text).toMatch(
      /Security and authentication settings/i,
    );

    act(() => {
      useAppStore.getState().goBack();
    });
    expect(useAppStore.getState().isSpeaking).toBe(false);

    act(() => {
      useAppStore.getState().triggerGuidance('VAULT_UNLOCKED');
    });
    await act(async () => {
      await useAppStore.getState().lockVault();
    });
    expect(useAppStore.getState().isSpeaking).toBe(false);

    // Replay & Dismiss controls
    fireEvent.click(screen.getByRole('button', { name: /Replay guidance/i }));
    expect(engine.speakCalls.length).toBeGreaterThanOrEqual(4);
    fireEvent.click(screen.getByRole('button', { name: /Dismiss Aura caption/i }));
    expect(screen.getByRole('button', { name: /Show Aura Caption/i })).toBeInTheDocument();
  });

  it('blocks sensitive recovery keys, OTPs, emails, and filenames from being spoken', () => {
    expect(containsSensitiveInfo('A2BC-D3EF-G4HJ-K5LM-N6PQ-R7ST')).toBe(true);
    expect(containsSensitiveInfo('Your code is 482910')).toBe(true);
    expect(containsSensitiveInfo('maya@studio.local')).toBe(true);
    expect(containsSensitiveInfo('Opening Secret_NDA.pdf')).toBe(true);

    expect(sanitizeSpokenText('A2BC-D3EF-G4HJ-K5LM-N6PQ-R7ST')).not.toContain('A2BC');
    expect(sanitizeSpokenText('Opening Secret_NDA.pdf')).not.toContain('Secret_NDA');
    expect(sanitizeSpokenText('Your OTP is 482910')).not.toContain('482910');
  });

  it('falls back gracefully to captions when OS speech synthesis is unavailable', () => {
    const unavailableEngine = makeMockVoiceEngine(false);
    setVoiceEngineForTesting(unavailableEngine);

    render(
      <>
        <AuraVoiceSettings />
        <AuraWidget />
      </>,
    );

    expect(
      screen.getByText(/OS speech engine unavailable — live captions remain active/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Test Voice/i }));
    expect(
      screen.getByText(/Aura offline voice guidance is active and ready/i),
    ).toBeInTheDocument();
    expect(useAppStore.getState().isSpeaking).toBe(false);
  });
});
