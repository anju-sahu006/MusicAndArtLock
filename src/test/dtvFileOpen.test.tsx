import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { App } from '@/App';
import { useAppStore } from '@/stores/appStore';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);
const mockedListen = vi.mocked(listen);

function makeBackendState(overrides: Record<string, unknown> = {}) {
  return {
    vaultExists: true,
    isUnlocked: false,
    displayName: 'Maya Lin',
    emailMasked: 'ma***@studio.local',
    itemCount: 1,
    totalEncryptedBytes: 2048,
    failedAttempts: 0,
    lockedUntil: null,
    idleTimeoutMinutes: 15,
    hasPendingDtvOpen: false,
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

describe('Phase 4 — Secure .dtv File Opening & Lifecycle', () => {
  const createUrlMock = vi.fn(() => 'blob:dtv-memory-preview');
  const revokeUrlMock = vi.fn();

  beforeEach(() => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockedInvoke.mockReset();
    mockedListen.mockReset();
    mockedListen.mockResolvedValue(() => {});
    createUrlMock.mockClear();
    revokeUrlMock.mockClear();
    URL.createObjectURL = createUrlMock;
    URL.revokeObjectURL = revokeUrlMock;

    useAppStore.setState({
      activeSection: 'dashboard',
      navHistory: ['dashboard'],
      navIndex: 0,
      invalidRoute: null,
      vaultExists: true,
      isVaultUnlocked: false,
      lockConfirmationFailed: false,
      sessionEndedReason: null,
      pendingDtvOpen: false,
      externalPreviewOpen: false,
      externalPreviewNonce: 0,
      showOnboarding: false,
      items: [],
      auditLogs: [],
      actionError: null,
      lastNotice: null,
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    window.location.hash = '';
  });

  it('preserves cold-launch .dtv open request on LockScreen and opens SecureMediaViewer after unlock', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') {
        return makeBackendState({ isUnlocked: false, hasPendingDtvOpen: true });
      }
      if (cmd === 'get_enrolled_behavioral_modalities') return ['DRAW_KINEMATIC'];
      if (cmd === 'unlock_vault_with_credential') {
        return makeBackendState({ isUnlocked: true, hasPendingDtvOpen: true });
      }
      if (cmd === 'list_vault_items' || cmd === 'list_audit_logs') return [];
      if (cmd === 'open_pending_dtv_preview') {
        return {
          itemId: 'itm-dtv-1',
          filename: 'album_cover.png',
          mimeType: 'image/png',
          supported: true,
          bytes: [0x89, 0x50, 0x4e, 0x47],
        };
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    // Must remain on LockScreen and NOT call open_pending_dtv_preview before auth
    await waitFor(() => {
      expect(screen.getByText('DrawTune Lock Sealed')).toBeInTheDocument();
    });
    expect(useAppStore.getState().pendingDtvOpen).toBe(true);
    expect(mockedInvoke).not.toHaveBeenCalledWith('open_pending_dtv_preview');

    // Authenticate with Master Password -> auto-opens SecureMediaViewer in RAM
    fireEvent.click(screen.getByRole('button', { name: /^Password$/i }));
    fireEvent.change(screen.getByPlaceholderText('Enter Master Password'), {
      target: { value: 'StrongVaultPass#2026' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Unlock Vault/i }));
    });

    await waitFor(() => {
      expect(mockedInvoke).toHaveBeenCalledWith('open_pending_dtv_preview');
      expect(screen.getByAltText('album_cover.png')).toBeInTheDocument();
    });
    expect(screen.getByText(/Protected \.dtv File/i)).toBeInTheDocument();
  });

  it('handles warm-launch dtv-open-requested event when already unlocked and refreshes viewer', async () => {
    let eventCallback: ((e: unknown) => void) | null = null;
    mockedListen.mockImplementation(async (_evt, cb) => {
      eventCallback = cb as (e: unknown) => void;
      return () => {};
    });

    let callSeq = 0;
    createUrlMock.mockImplementation(() => `blob:dtv-url-${++callSeq}`);

    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') {
        return makeBackendState({ isUnlocked: true, hasPendingDtvOpen: false });
      }
      if (cmd === 'get_enrolled_behavioral_modalities') return ['DRAW_KINEMATIC'];
      if (cmd === 'list_vault_items' || cmd === 'list_audit_logs') return [];
      if (cmd === 'open_pending_dtv_preview') {
        if (callSeq === 0) {
          return {
            itemId: 'dtv:1111',
            filename: 'first_sheet.pdf',
            mimeType: 'application/pdf',
            supported: true,
            bytes: [0x25, 0x50, 0x44, 0x46],
          };
        }
        return {
          itemId: 'dtv:2222',
          filename: 'second_photo.png',
          mimeType: 'image/png',
          supported: true,
          bytes: [0x89, 0x50, 0x4e, 0x47],
        };
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
      expect(eventCallback).not.toBeNull();
    });

    // Warm launch #1
    await act(async () => {
      eventCallback?.({ payload: true });
    });

    await waitFor(() => {
      expect(screen.getByTitle('Protected PDF: first_sheet.pdf')).toBeInTheDocument();
    });

    // Warm launch #2 while viewer is open -> revokes URL #1 and loads #2
    await act(async () => {
      eventCallback?.({ payload: true });
    });

    await waitFor(() => {
      expect(screen.getByAltText('second_photo.png')).toBeInTheDocument();
    });
    expect(revokeUrlMock).toHaveBeenCalledWith('blob:dtv-url-1');
  });

  it('fails closed on corrupted .dtv and clears pending/viewer state on failed auth, lock, and logout', async () => {
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'get_vault_state') {
        return makeBackendState({ isUnlocked: false, hasPendingDtvOpen: true });
      }
      if (cmd === 'get_enrolled_behavioral_modalities') return ['DRAW_KINEMATIC'];
      if (cmd === 'unlock_vault_with_credential') {
        const payload = (args as { payload: { secret: string } }).payload;
        if (payload.secret !== 'StrongVaultPass#2026') {
          throw new Error('Invalid Master Password. Attempt 1 of 5 before cooldown.');
        }
        return makeBackendState({ isUnlocked: true, hasPendingDtvOpen: true });
      }
      if (cmd === 'list_vault_items' || cmd === 'list_audit_logs') return [];
      if (cmd === 'open_pending_dtv_preview') {
        throw new Error(
          'Unable to open .dtv file: container is invalid, tampered, exceeds the 25 MiB safety limit, or does not belong to this vault.',
        );
      }
      if (cmd === 'lock_vault_session' || cmd === 'logout_session') return null;
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('DrawTune Lock Sealed')).toBeInTheDocument();
    });
    expect(useAppStore.getState().pendingDtvOpen).toBe(true);

    // Failed authentication must clear pending .dtv request
    fireEvent.click(screen.getByRole('button', { name: /^Password$/i }));
    fireEvent.change(screen.getByPlaceholderText('Enter Master Password'), {
      target: { value: 'WrongPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Unlock Vault/i }));
    });
    expect(useAppStore.getState().pendingDtvOpen).toBe(false);

    // Valid unlock opens tampered .dtv -> SecureMediaViewer shows fail-closed error
    fireEvent.change(screen.getByPlaceholderText('Enter Master Password'), {
      target: { value: 'StrongVaultPass#2026' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Unlock Vault/i }));
    });

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/invalid, tampered/i);
    });

    // Lock clears viewer & pending state cleanly
    await act(async () => {
      await useAppStore.getState().lockVault();
    });
    expect(useAppStore.getState().externalPreviewOpen).toBe(false);
    expect(useAppStore.getState().pendingDtvOpen).toBe(false);
    expect(screen.queryByRole('dialog', { name: /Secure In-App Media Viewer/i })).not.toBeInTheDocument();

    // Logout also clears pending & viewer state cleanly
    useAppStore.setState({
      isVaultUnlocked: true,
      pendingDtvOpen: true,
      externalPreviewOpen: true,
    });
    await act(async () => {
      await useAppStore.getState().logoutVault();
    });
    expect(useAppStore.getState().externalPreviewOpen).toBe(false);
    expect(useAppStore.getState().pendingDtvOpen).toBe(false);
  });
});
