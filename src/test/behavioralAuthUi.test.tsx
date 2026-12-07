import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { DrawCanvas } from '@/components/auth/DrawCanvas';
import { LockScreen } from '@/components/auth/LockScreen';
import { MelodyMicCapture } from '@/components/auth/MelodyMicCapture';
import { RhythmTapPad } from '@/components/auth/RhythmTapPad';
import { useAppStore } from '@/stores/appStore';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);

describe('Phase 3A Behavioral Capture UI & Fallback Flows', () => {
  beforeEach(() => {
    mockedInvoke.mockReset();
    useAppStore.setState({
      isVaultUnlocked: false,
      actionError: null,
      stepUpPrompt: null,
      lastNotice: null,
      failedAttempts: 0,
      posture: {
        score: 100,
        backendConfirmed: true,
        cipherSuite: 'XChaCha20-Poly1305',
        kdf: 'Argon2id (64 MiB)',
        recoveryVerified: true,
        hardwareSlotBound: true,
        backupPinConfigured: true,
        behavioralPreference: 'both',
        rhythmicModality: 'tap_rhythm',
        runtimeMode: 'tauri-native',
      },
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it('captures pointer strokes on DrawCanvas, supports Retry/Clear and Fallback', () => {
    const onCapture = vi.fn();
    const onFallback = vi.fn();
    render(<DrawCanvas onCapture={onCapture} onFallback={onFallback} />);

    const canvas = screen.getByLabelText('Hand-Drawn Behavioral Canvas');
    const submitBtn = screen.getByRole('button', { name: /Verify Drawing/i });
    expect(submitBtn).toBeDisabled();

    fireEvent.pointerDown(canvas, { clientX: 10, clientY: 20, pointerId: 1 });
    for (let i = 1; i <= 14; i += 1) {
      fireEvent.pointerMove(canvas, { clientX: 10 + i * 10, clientY: 20 + i * 3, pointerId: 1 });
    }
    fireEvent.pointerUp(canvas, { pointerId: 1 });

    expect(submitBtn).toBeEnabled();
    fireEvent.click(screen.getByRole('button', { name: /Retry \/ Clear/i }));
    expect(submitBtn).toBeDisabled();

    fireEvent.click(screen.getByRole('button', { name: /Use Password \/ Recovery/i }));
    expect(onFallback).toHaveBeenCalledTimes(1);
  });

  it('captures Silent Tap Rhythm beats via Spacebar and enables submission after 4 taps', () => {
    const onCapture = vi.fn();
    render(<RhythmTapPad onCapture={onCapture} />);

    const pad = screen.getByLabelText('Silent Tap Rhythm Pad');
    const submitBtn = screen.getByRole('button', { name: /Verify Rhythm/i });
    expect(submitBtn).toBeDisabled();

    for (let i = 0; i < 4; i += 1) {
      fireEvent.keyDown(pad, { code: 'Space' });
      fireEvent.keyUp(pad, { code: 'Space' });
    }

    expect(submitBtn).toBeEnabled();
    expect(screen.getByText(/4\/16/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Retry \/ Reset/i }));
    expect(submitBtn).toBeDisabled();
  });

  it('requires explicit permission click before accessing mic and falls back gracefully on denial', async () => {
    const getUserMediaMock = vi.fn().mockRejectedValue(new Error('Permission denied'));
    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: { getUserMedia: getUserMediaMock },
    });

    const onSwitchToTap = vi.fn();
    render(<MelodyMicCapture onCapture={vi.fn()} onSwitchToTap={onSwitchToTap} />);

    // Must NOT call getUserMedia automatically on render
    expect(getUserMediaMock).not.toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole('button', { name: /Allow Microphone & Start Listening/i }),
    );

    await waitFor(() => {
      expect(getUserMediaMock).toHaveBeenCalledTimes(1);
      expect(screen.getByRole('alert')).toHaveTextContent(
        /Microphone permission denied or unavailable/i,
      );
    });

    fireEvent.click(screen.getByRole('button', { name: /Use Silent Tap/i }));
    expect(onSwitchToTap).toHaveBeenCalledTimes(1);
  });

  it('handles STEP_UP_REQUIRED and behavioral VERIFIED responses via Rust IPC on LockScreen', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};

    let attempt = 0;
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'unlock_vault_with_behavioral') {
        attempt += 1;
        if (attempt === 1) {
          return {
            outcome: 'STEP_UP_REQUIRED',
            confidenceScore: 0.74,
            message: 'Borderline match. Retry naturally or use Master Password / Backup PIN.',
            vaultState: null,
          };
        }
        return {
          outcome: 'VERIFIED',
          confidenceScore: 0.91,
          message: 'Behavioral pattern verified locally.',
          vaultState: {
            vaultExists: true,
            isUnlocked: true,
            displayName: 'Maya Lin',
            emailMasked: 'ma***@studio.local',
            itemCount: 0,
            totalEncryptedBytes: 0,
            failedAttempts: 0,
            lockedUntil: null,
            posture: useAppStore.getState().posture,
          },
        };
      }
      if (cmd === 'list_vault_items' || cmd === 'list_audit_logs' || cmd === 'get_enrolled_behavioral_modalities') {
        return [];
      }
      return null;
    });

    render(<LockScreen />);

    // Switch to Rhythm tab & tap 4 beats with valid duration/variance via store action
    fireEvent.click(screen.getByRole('button', { name: /^Rhythm$/i }));
    await act(async () => {
      const ok = await useAppStore.getState().unlockWithBehavioral({
        modality: 'RHYTHM_TAP',
        featureVector: new Array(24).fill(0.2),
        durationMs: 1200,
        eventCount: 4,
        timingStdMs: 25,
      });
      expect(ok).toBe(false);
    });

    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent(/Borderline match/i);
      expect(useAppStore.getState().isVaultUnlocked).toBe(false);
    });

    await act(async () => {
      const ok = await useAppStore.getState().unlockWithBehavioral({
        modality: 'RHYTHM_TAP',
        featureVector: new Array(24).fill(0.2),
        durationMs: 1200,
        eventCount: 4,
        timingStdMs: 25,
      });
      expect(ok).toBe(true);
    });

    expect(useAppStore.getState().isVaultUnlocked).toBe(true);
  });
});
