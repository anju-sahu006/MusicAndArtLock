import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { App } from '@/App';
import { SecuritySettings } from '@/components/settings/SecuritySettings';
import {
  BrowserSpeechVoiceEngine,
  DEFAULT_VOICE_PREFERENCES,
  setVoiceEngineForTesting,
  type VoiceEngine,
  type VoiceSpeakOptions,
} from '@/services/voiceEngine';
import { useAppStore } from '@/stores/appStore';
import { sanitizeSpokenText } from '@/utils/auraGuidance';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);

function makeBackendState(overrides: Record<string, unknown> = {}) {
  return {
    vaultExists: true,
    isUnlocked: true,
    displayName: 'Maya Lin',
    emailMasked: 'ma***@studio.local',
    itemCount: 2,
    totalEncryptedBytes: 4096,
    failedAttempts: 0,
    lockedUntil: null,
    idleTimeoutMinutes: 15,
    posture: {
      score: 100,
      backendConfirmed: true,
      cipherSuite: 'XChaCha20-Poly1305' as const,
      kdf: 'Argon2id (64 MiB)' as const,
      recoveryVerified: true,
      hardwareSlotBound: true,
      backupPinConfigured: true,
      behavioralPreference: 'both' as const,
      rhythmicModality: 'tap_rhythm' as const,
      runtimeMode: 'tauri-native' as const,
    },
    ...overrides,
  };
}

function makeMockVoiceEngine(): VoiceEngine & {
  speakCalls: Array<{ text: string; options: VoiceSpeakOptions }>;
  stopCount: number;
} {
  const mock = {
    engineName: 'Mock Local OS Speech',
    speakCalls: [] as Array<{ text: string; options: VoiceSpeakOptions }>,
    stopCount: 0,
    isAvailable: () => true,
    getLocalVoices: () => [
      {
        voiceURI: 'local-en-us',
        name: 'Microsoft Aria Desktop',
        lang: 'en-US',
        localService: true,
      },
    ],
    speak: (text: string, options: VoiceSpeakOptions) => {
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

describe('Phase 3C — Account, Settings, Recovery Verification & Session Integration', () => {
  beforeEach(() => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    localStorage.clear();
    sessionStorage.clear();
    mockedInvoke.mockReset();
    window.location.hash = '#/settings';

    useAppStore.setState({
      activeSection: 'settings',
      navHistory: ['dashboard', 'settings'],
      navIndex: 1,
      invalidRoute: null,
      vaultExists: true,
      isVaultUnlocked: true,
      lockConfirmationFailed: false,
      sessionEndedReason: null,
      idleTimeoutMinutes: 15,
      showOnboarding: false,
      displayName: 'Maya Lin',
      emailMasked: 'ma***@studio.local',
      totalEncryptedBytes: 4096,
      failedAttempts: 0,
      lockedUntil: null,
      stealthBlur: false,
      isBusy: false,
      actionError: null,
      lastNotice: null,
      stepUpPrompt: null,
      voiceEnabled: false,
      voicePrefs: DEFAULT_VOICE_PREFERENCES,
      isSpeaking: false,
      enrolledModalities: ['DRAW_KINEMATIC', 'RHYTHM_TAP'],
      items: [
        {
          id: 'itm-1',
          name: 'SecretPlan.pdf',
          mediaType: 'document',
          sizeBytes: 2048,
          lockedAt: '1700000000',
          encryptedBlobId: 'ab12...cd34.dtv',
        },
      ],
      auditLogs: [],
      posture: makeBackendState().posture,
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    setVoiceEngineForTesting(new BrowserSpeechVoiceEngine());
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    window.location.hash = '';
  });

  it('displays account profile, validates & rotates Master Password with exact IPC, and clears inputs + Aura privacy', async () => {
    const engine = makeMockVoiceEngine();
    setVoiceEngineForTesting(engine);
    useAppStore.getState().updateVoicePreferences({ enabled: true });

    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') return makeBackendState();
      if (cmd === 'list_audit_logs') return [];
      if (cmd === 'change_master_password') return null;
      return null;
    });

    render(<SecuritySettings onLaunchOnboardingTest={vi.fn()} />);

    // Account profile shows display name & masked email only
    expect(screen.getByText('Maya Lin')).toBeInTheDocument();
    expect(screen.getByText('ma***@studio.local')).toBeInTheDocument();

    const curInput = screen.getByLabelText(/Current Master Password/i) as HTMLInputElement;
    const newInput = screen.getByLabelText(/New Master Password \(min 10 characters\)/i) as HTMLInputElement;
    const confInput = screen.getByLabelText(/Confirm New Master Password/i) as HTMLInputElement;

    // Short password rejected client-side without invoking backend
    fireEvent.change(curInput, { target: { value: 'OldStrongPass#2026' } });
    fireEvent.change(newInput, { target: { value: 'short' } });
    fireEvent.change(confInput, { target: { value: 'short' } });
    fireEvent.click(screen.getByRole('button', { name: /Update Master Password/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/at least 10 characters/i);
    });
    expect(mockedInvoke).not.toHaveBeenCalledWith('change_master_password', expect.anything());
    // Inputs cleared on failed validation too
    expect(curInput.value).toBe('');
    expect(newInput.value).toBe('');
    expect(confInput.value).toBe('');

    // Mismatched confirmation rejected without IPC
    fireEvent.change(curInput, { target: { value: 'OldStrongPass#2026' } });
    fireEvent.change(newInput, { target: { value: 'NewStrongPass#2026' } });
    fireEvent.change(confInput, { target: { value: 'DifferentPass#2026' } });
    fireEvent.click(screen.getByRole('button', { name: /Update Master Password/i }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/do not match/i);
    });
    expect(mockedInvoke).not.toHaveBeenCalledWith('change_master_password', expect.anything());

    // Valid rotation sends exact Tauri payload & clears all inputs
    fireEvent.change(curInput, { target: { value: 'OldStrongPass#2026' } });
    fireEvent.change(newInput, { target: { value: 'NewStrongPass#2026' } });
    fireEvent.change(confInput, { target: { value: 'NewStrongPass#2026' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Update Master Password/i }));
    });

    await waitFor(() => {
      expect(mockedInvoke).toHaveBeenCalledWith('change_master_password', {
        payload: {
          currentPassword: 'OldStrongPass#2026',
          newPassword: 'NewStrongPass#2026',
        },
      });
      expect(screen.getByRole('status')).toHaveTextContent(/Master Password updated/i);
    });

    expect(curInput.value).toBe('');
    expect(newInput.value).toBe('');
    expect(confInput.value).toBe('');
    expect(localStorage.getItem('drawtune_vault_password')).toBeNull();
    expect(sessionStorage.length).toBe(0);
    // Secrets never spoken by Aura
    for (const spoken of engine.speakCalls) {
      expect(spoken.text).not.toContain('OldStrongPass');
      expect(spoken.text).not.toContain('NewStrongPass');
    }
    expect(engine.stopCount).toBeGreaterThan(0);
  });

  it('validates & rotates Backup PIN with exact IPC payload and clears PIN inputs', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') return makeBackendState();
      if (cmd === 'list_audit_logs') return [];
      if (cmd === 'change_backup_pin') return null;
      return null;
    });

    render(<SecuritySettings onLaunchOnboardingTest={vi.fn()} />);

    const curPin = screen.getByLabelText(/Current 6-Digit Backup PIN/i) as HTMLInputElement;
    const newPin = screen.getByLabelText(/New 6-Digit Backup PIN/i) as HTMLInputElement;
    const confPin = screen.getByLabelText(/Confirm New 6-Digit PIN/i) as HTMLInputElement;

    // Non-6-digit rejected client-side
    fireEvent.change(curPin, { target: { value: '123456' } });
    fireEvent.change(newPin, { target: { value: '987' } });
    fireEvent.change(confPin, { target: { value: '987' } });
    fireEvent.click(screen.getByRole('button', { name: /Update Backup PIN/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/exactly 6 digits/i);
    });
    expect(mockedInvoke).not.toHaveBeenCalledWith('change_backup_pin', expect.anything());

    // Valid PIN rotation
    fireEvent.change(curPin, { target: { value: '123456' } });
    fireEvent.change(newPin, { target: { value: '654321' } });
    fireEvent.change(confPin, { target: { value: '654321' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Update Backup PIN/i }));
    });

    await waitFor(() => {
      expect(mockedInvoke).toHaveBeenCalledWith('change_backup_pin', {
        payload: {
          currentPin: '123456',
          newPin: '654321',
        },
      });
      expect(screen.getByRole('status')).toHaveTextContent(/Backup PIN updated/i);
    });
    expect(curPin.value).toBe('');
    expect(newPin.value).toBe('');
    expect(confPin.value).toBe('');
  });

  it('verifies Recovery Key read-only via IPC, prevents duplicate submits, and clears input immediately', async () => {
    const engine = makeMockVoiceEngine();
    setVoiceEngineForTesting(engine);
    useAppStore.getState().updateVoicePreferences({ enabled: true });

    let resolveVerify: (() => void) | null = null;
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'verify_recovery_key') {
        return new Promise<null>((resolve) => {
          resolveVerify = () => resolve(null);
        });
      }
      if (cmd === 'get_vault_state') return makeBackendState();
      if (cmd === 'list_audit_logs') return [];
      return null;
    });

    render(<SecuritySettings onLaunchOnboardingTest={vi.fn()} />);

    const keyInput = screen.getByLabelText(/Offline Recovery Key/i) as HTMLInputElement;
    expect(keyInput.type).toBe('password');

    fireEvent.change(keyInput, {
      target: { value: 'A2BC-D3EF-G4HJ-K5LM-N6PQ-R7ST' },
    });

    const verifyBtn = screen.getByRole('button', { name: /Verify Recovery Key/i });
    fireEvent.click(verifyBtn);
    // Input cleared immediately & duplicate store call blocked while busy
    expect(keyInput.value).toBe('');
    const duplicateOk = await useAppStore
      .getState()
      .verifyRecoveryKey('A2BC-D3EF-G4HJ-K5LM-N6PQ-R7ST');
    expect(duplicateOk).toBe(false);
    expect(
      mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'verify_recovery_key'),
    ).toHaveLength(1);

    await act(async () => {
      resolveVerify?.();
    });

    await waitFor(() => {
      expect(
        screen.getByText(/Recovery Key verified cleanly\. Your recovery slot remains intact\./i),
      ).toBeInTheDocument();
    });
    expect(mockedInvoke).not.toHaveBeenCalledWith('generate_recovery_key', expect.anything());
    for (const spoken of engine.speakCalls) {
      expect(spoken.text).not.toContain('A2BC');
    }
  });

  it('lists behavioral modalities, supports recalibrate & removal, and surfaces backend policy rejection', async () => {
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'remove_behavioral_modality') {
        const { modality } = args as { modality: string };
        if (modality === 'DRAW_KINEMATIC') {
          return {
            enrolledModalities: ['RHYTHM_TAP'],
            vaultState: makeBackendState({
              posture: {
                ...makeBackendState().posture,
                behavioralPreference: 'rhythm',
              },
            }),
          };
        }
        throw new Error(
          'Cannot remove the last enrolled behavioral template while behavioral lock policy is active.',
        );
      }
      if (cmd === 'list_audit_logs') return [];
      return null;
    });

    render(<SecuritySettings onLaunchOnboardingTest={vi.fn()} />);

    expect(screen.getByText(/\(DRAW_KINEMATIC\)/i)).toBeInTheDocument();
    expect(screen.getByText(/\(RHYTHM_TAP\)/i)).toBeInTheDocument();
    expect(screen.getByText(/\(MELODY_PITCH\)/i)).toBeInTheDocument();

    // Recalibrate Melody Pitch opens studio pre-selected to MELODY_PITCH
    fireEvent.click(screen.getByRole('button', { name: /Enroll Melody Pitch/i }));
    expect(screen.getByText(/Behavioral Calibration Studio/i)).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /Allow Microphone & Start Listening/i }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Close Studio/i }));

    // Remove Hand-Drawn Canvas with confirmation
    fireEvent.click(screen.getByRole('button', { name: /Remove Hand-Drawn Canvas/i }));
    await act(async () => {
      fireEvent.click(
        screen.getByRole('button', { name: /Confirm remove Hand-Drawn Canvas/i }),
      );
    });

    await waitFor(() => {
      expect(mockedInvoke).toHaveBeenCalledWith('remove_behavioral_modality', {
        modality: 'DRAW_KINEMATIC',
      });
      expect(useAppStore.getState().enrolledModalities).toEqual(['RHYTHM_TAP']);
    });

    // Attempting to remove last enrolled modality displays backend rejection cleanly
    fireEvent.click(screen.getByRole('button', { name: /Remove Silent Tap Rhythm/i }));
    await act(async () => {
      fireEvent.click(
        screen.getByRole('button', { name: /Confirm remove Silent Tap Rhythm/i }),
      );
    });

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        /Cannot remove the last enrolled behavioral template/i,
      );
    });
    expect(useAppStore.getState().enrolledModalities).toEqual(['RHYTHM_TAP']);
  });

  it('validates & persists idle timeout settings and locks automatically after inactivity', async () => {
    vi.useFakeTimers();

    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'get_vault_state') return makeBackendState({ idleTimeoutMinutes: 1 });
      if (cmd === 'list_vault_items') return [];
      if (cmd === 'list_audit_logs') return [];
      if (cmd === 'get_enrolled_behavioral_modalities') return ['DRAW_KINEMATIC'];
      if (cmd === 'update_session_settings') {
        const { payload } = args as { payload: { idleTimeoutMinutes: number } };
        return makeBackendState({ idleTimeoutMinutes: payload.idleTimeoutMinutes });
      }
      if (cmd === 'lock_vault_session') return null;
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    // Navigate to Security Settings and validate invalid timeout rejected
    fireEvent.click(screen.getByRole('button', { name: /Security Settings/i }));
    const timeoutInput = screen.getByLabelText(/Idle timeout minutes/i) as HTMLInputElement;

    fireEvent.change(timeoutInput, { target: { value: '241' } });
    fireEvent.submit(timeoutInput.closest('form')!);
    expect(screen.getByRole('alert')).toHaveTextContent(/between 1 and 240 minutes/i);
    expect(mockedInvoke).not.toHaveBeenCalledWith('update_session_settings', expect.anything());

    // Persist 1-minute idle timeout
    fireEvent.change(timeoutInput, { target: { value: '1' } });
    await act(async () => {
      fireEvent.submit(timeoutInput.closest('form')!);
    });
    expect(mockedInvoke).toHaveBeenCalledWith('update_session_settings', {
      payload: { idleTimeoutMinutes: 1 },
    });

    // Activity at 45s resets the 60s timer (vault remains unlocked at 70s)
    await act(async () => {
      vi.advanceTimersByTime(45_000);
      fireEvent.keyDown(window, { key: 'a' });
      vi.advanceTimersByTime(25_000);
    });
    expect(useAppStore.getState().isVaultUnlocked).toBe(true);

    // After full 60s of inactivity from last activity -> locks fail-closed
    await act(async () => {
      vi.advanceTimersByTime(36_000);
      await Promise.resolve();
    });

    expect(mockedInvoke).toHaveBeenCalledWith('lock_vault_session');
    expect(useAppStore.getState().isVaultUnlocked).toBe(false);
    expect(useAppStore.getState().items).toEqual([]);
    expect(screen.getByText('DrawTune Lock Sealed')).toBeInTheDocument();
  });

  it('immediately clears session state when backend reports session expired due to inactivity', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') return makeBackendState();
      if (cmd === 'list_vault_items') return useAppStore.getState().items;
      if (cmd === 'list_audit_logs') return [];
      if (cmd === 'get_enrolled_behavioral_modalities') return ['DRAW_KINEMATIC'];
      if (cmd === 'verify_recovery_key') {
        throw new Error('Session expired due to inactivity. Unlock the vault to continue.');
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    const ok = await act(async () =>
      useAppStore.getState().verifyRecoveryKey('A2BC-D3EF-G4HJ-K5LM-N6PQ-R7ST'),
    );
    expect(ok).toBe(false);
    expect(useAppStore.getState().isVaultUnlocked).toBe(false);
    expect(useAppStore.getState().items).toEqual([]);
    expect(screen.getByText('DrawTune Lock Sealed')).toBeInTheDocument();
  });

  it('keeps Lock Vault distinct from Logout, preserves vault data, and fails closed on logout error', async () => {
    const engine = makeMockVoiceEngine();
    setVoiceEngineForTesting(engine);
    useAppStore.getState().updateVoicePreferences({ enabled: true });

    let shouldFailLogout = false;
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') return makeBackendState();
      if (cmd === 'list_vault_items') return useAppStore.getState().items;
      if (cmd === 'list_audit_logs') return [];
      if (cmd === 'get_enrolled_behavioral_modalities') return ['DRAW_KINEMATIC'];
      if (cmd === 'logout_session') {
        if (shouldFailLogout) {
          throw new Error('Session mutex poisoned');
        }
        return null;
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    // Enable stealth blur and start active speech before logout
    fireEvent.click(screen.getByRole('button', { name: /Stealth Blur/i }));
    expect(useAppStore.getState().stealthBlur).toBe(true);
    act(() => {
      useAppStore.getState().triggerGuidance('VAULT_UNLOCKED');
    });
    expect(useAppStore.getState().isSpeaking).toBe(true);
    const stopsBeforeLogout = engine.stopCount;

    // Click Sidebar Logout + Confirm Logout
    const sidebar = screen.getByLabelText('Primary Vault Navigation');
    fireEvent.click(within(sidebar).getByRole('button', { name: /^Logout session$/i }));
    fireEvent.click(within(sidebar).getByRole('button', { name: /^Confirm Logout$/i }));

    // Prior speech stops immediately when logout begins
    expect(engine.stopCount).toBeGreaterThan(stopsBeforeLogout);

    await waitFor(() => {
      expect(mockedInvoke).toHaveBeenCalledWith('logout_session');
      expect(screen.getByText(/DrawTune Lock — Signed Out/i)).toBeInTheDocument();
    });

    // Verify no destructive delete commands were invoked
    expect(mockedInvoke).not.toHaveBeenCalledWith('delete_vault_item', expect.anything());
    expect(mockedInvoke).not.toHaveBeenCalledWith(
      'remove_behavioral_modality',
      expect.anything(),
    );

    const afterLogout = useAppStore.getState();
    expect(afterLogout.isVaultUnlocked).toBe(false);
    expect(afterLogout.vaultExists).toBe(true);
    expect(afterLogout.sessionEndedReason).toBe('logged_out');
    expect(afterLogout.displayName).toBeNull();
    expect(afterLogout.emailMasked).toBeNull();
    expect(afterLogout.items).toEqual([]);
    expect(afterLogout.auditLogs).toEqual([]);
    expect(afterLogout.stealthBlur).toBe(false);
    for (const spoken of engine.speakCalls) {
      expect(spoken.text).not.toContain('SecretPlan.pdf');
      expect(spoken.text).not.toContain('Maya Lin');
    }

    // Verify fail-closed behavior if logout_session IPC fails
    shouldFailLogout = true;
    useAppStore.setState({
      isVaultUnlocked: true,
      sessionEndedReason: null,
      lockConfirmationFailed: false,
      displayName: 'Maya Lin',
      activeSection: 'settings',
    });

    await act(async () => {
      await useAppStore.getState().logoutVault();
    });

    expect(useAppStore.getState().lockConfirmationFailed).toBe(true);
    expect(screen.getByText('Vault Lock Not Confirmed')).toBeInTheDocument();
    expect(screen.queryByText(/DrawTune Lock — Signed Out/i)).not.toBeInTheDocument();
  });
});
