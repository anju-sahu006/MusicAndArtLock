import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { App } from '@/App';
import { SecureMediaViewer } from '@/components/vault/SecureMediaViewer';
import { MAX_SAFE_VAULT_FILE_BYTES } from '@/services/tauriIpc';
import { useAppStore } from '@/stores/appStore';
import type { VaultItemSummary } from '@/types/vault';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);

const SAMPLE_ITEMS: VaultItemSummary[] = [
  {
    id: 'itm-img',
    name: 'portrait.png',
    mediaType: 'photo',
    sizeBytes: 128,
    lockedAt: '1700000100',
    encryptedBlobId: 'aa11...bb22.dtv',
  },
  {
    id: 'itm-pdf',
    name: 'contract.pdf',
    mediaType: 'document',
    sizeBytes: 256,
    lockedAt: '1700000105',
    encryptedBlobId: 'cc33...dd44.dtv',
  },
  {
    id: 'itm-bin',
    name: 'archive.zip',
    mediaType: 'document',
    sizeBytes: 512,
    lockedAt: '1700000110',
    encryptedBlobId: 'ee55...ff66.dtv',
  },
];

describe('Phase 3B Part 2 — SCR-09 Secure In-App Media Viewer', () => {
  const createUrlMock = vi.fn(() => 'blob:mock-memory-url');
  const revokeUrlMock = vi.fn();

  beforeEach(() => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockedInvoke.mockReset();
    createUrlMock.mockClear();
    revokeUrlMock.mockClear();

    URL.createObjectURL = createUrlMock;
    URL.revokeObjectURL = revokeUrlMock;

    useAppStore.setState({
      isVaultUnlocked: true,
      lockConfirmationFailed: false,
      stealthBlur: false,
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    useAppStore.setState({ lockConfirmationFailed: false });
  });

  it('renders image & PDF previews, supports zoom, next/prev navigation, unsupported state, and revokes blob URLs', async () => {
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'open_protected_media_preview') {
        const { itemId } = args as { itemId: string };
        if (itemId === 'itm-img') {
          return {
            itemId,
            filename: 'portrait.png',
            mimeType: 'image/png',
            supported: true,
            bytes: [0x89, 0x50, 0x4e, 0x47],
          };
        }
        if (itemId === 'itm-pdf') {
          return {
            itemId,
            filename: 'contract.pdf',
            mimeType: 'application/pdf',
            supported: true,
            bytes: [0x25, 0x50, 0x44, 0x46],
          };
        }
        return {
          itemId,
          filename: 'archive.zip',
          mimeType: 'application/octet-stream',
          supported: false,
          bytes: [],
        };
      }
      return null;
    });

    const onClose = vi.fn();
    render(
      <SecureMediaViewer
        items={SAMPLE_ITEMS}
        initialItemId="itm-img"
        onClose={onClose}
      />,
    );

    await waitFor(() => {
      expect(screen.getByAltText('portrait.png')).toBeInTheDocument();
    });

    // Zoom controls
    expect(screen.getByText('100%')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Zoom in/i }));
    expect(screen.getByText('125%')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Reset zoom/i }));
    expect(screen.getByText('100%')).toBeInTheDocument();

    // Navigate Next -> PDF iframe
    fireEvent.click(screen.getByRole('button', { name: /Next item/i }));
    await waitFor(() => {
      expect(screen.getByTitle('Protected PDF: contract.pdf')).toBeInTheDocument();
    });
    expect(revokeUrlMock).toHaveBeenCalled();

    // Navigate Next -> Unsupported format
    fireEvent.click(screen.getByRole('button', { name: /Next item/i }));
    await waitFor(() => {
      expect(screen.getByText('Unsupported Preview Format')).toBeInTheDocument();
    });

    // Close button
    fireEvent.click(screen.getByRole('button', { name: /Close Secure Viewer/i }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('revokes viewer access immediately when the vault locks', async () => {
    mockedInvoke.mockResolvedValue({
      itemId: 'itm-img',
      filename: 'portrait.png',
      mimeType: 'image/png',
      supported: true,
      bytes: [0x89, 0x50, 0x4e, 0x47],
    });

    const onClose = vi.fn();
    render(
      <SecureMediaViewer
        items={SAMPLE_ITEMS}
        initialItemId="itm-img"
        onClose={onClose}
      />,
    );

    await waitFor(() => {
      expect(screen.getByAltText('portrait.png')).toBeInTheDocument();
    });

    await act(async () => {
      useAppStore.setState({ isVaultUnlocked: false });
    });

    await waitFor(() => {
      expect(onClose).toHaveBeenCalled();
      expect(revokeUrlMock).toHaveBeenCalled();
    });
  });

  it('displays clear error alert when backend rejects unauthorized preview', async () => {
    mockedInvoke.mockRejectedValue(new Error('Vault is locked. Viewer access denied.'));

    render(
      <SecureMediaViewer
        items={SAMPLE_ITEMS}
        initialItemId="itm-img"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        /Vault is locked\. Viewer access denied\./i,
      );
    });
  });

  it('clears sensitive items, notices, audit logs, and nav history when lockVault runs', async () => {
    mockedInvoke.mockResolvedValue(null);
    useAppStore.setState({
      isVaultUnlocked: true,
      activeSection: 'files',
      navHistory: ['dashboard', 'files'],
      navIndex: 1,
      lastNotice: 'Encrypted 1 item',
      stepUpPrompt: 'Retry',
      items: SAMPLE_ITEMS,
      auditLogs: [
        {
          id: 'aud-1',
          eventType: 'Vault Unlocked',
          authMethod: 'Master Password',
          confidenceScore: null,
          status: 'verified',
          timestamp: '1700000000',
        },
      ],
    });

    await act(async () => {
      await useAppStore.getState().lockVault();
    });

    const st = useAppStore.getState();
    expect(st.isVaultUnlocked).toBe(false);
    expect(st.lockConfirmationFailed).toBe(false);
    expect(st.items).toEqual([]);
    expect(st.auditLogs).toEqual([]);
    expect(st.lastNotice).toBeNull();
    expect(st.stepUpPrompt).toBeNull();
    expect(st.activeSection).toBe('dashboard');
    expect(st.navHistory).toEqual(['dashboard']);
  });

  it('supports Previous navigation, Escape close, clears stale metadata on failed item switch, and rejects oversized previews', async () => {
    const switchingItems: VaultItemSummary[] = [
      ...SAMPLE_ITEMS,
      {
        id: 'itm-huge',
        name: 'oversized_video_archive.bin',
        mediaType: 'document',
        sizeBytes: MAX_SAFE_VAULT_FILE_BYTES + 1,
        lockedAt: '1700000120',
        encryptedBlobId: 'gg77...hh88.dtv',
      },
    ];

    let urlSeq = 0;
    createUrlMock.mockImplementation(() => `blob:mock-url-${++urlSeq}`);

    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'open_protected_media_preview') {
        const { itemId } = args as { itemId: string };
        if (itemId === 'itm-img') {
          return {
            itemId,
            filename: 'decrypted_secret_alpha.png',
            mimeType: 'image/png',
            supported: true,
            bytes: [0x89, 0x50, 0x4e, 0x47],
          };
        }
        if (itemId === 'itm-pdf') {
          throw new Error('Integrity verification failed.');
        }
      }
      return null;
    });

    const onClose = vi.fn();
    render(
      <SecureMediaViewer
        items={switchingItems}
        initialItemId="itm-img"
        onClose={onClose}
      />,
    );

    await waitFor(() => {
      expect(screen.getByAltText('decrypted_secret_alpha.png')).toBeInTheDocument();
    });

    // Switch to next item whose backend call fails: old URL must be revoked & old decrypted filename cleared
    fireEvent.click(screen.getByRole('button', { name: /Next item/i }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/Integrity verification failed/i);
    });
    expect(revokeUrlMock).toHaveBeenCalledWith('blob:mock-url-1');
    expect(screen.queryByText('decrypted_secret_alpha.png')).not.toBeInTheDocument();
    expect(screen.getByText('contract.pdf')).toBeInTheDocument();

    // Switch forward to oversized item -> rejected before invoke
    const callsBeforeHuge = mockedInvoke.mock.calls.length;
    fireEvent.click(screen.getByRole('button', { name: /Next item/i })); // itm-bin
    fireEvent.click(screen.getByRole('button', { name: /Next item/i })); // itm-huge
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/25 MiB in-memory JSON IPC safety limit/i);
    });
    expect(mockedInvoke.mock.calls.length).toBe(callsBeforeHuge + 1); // only itm-bin called backend

    // Navigate Prev back through items to itm-img
    fireEvent.click(screen.getByRole('button', { name: /Previous item/i })); // itm-bin
    fireEvent.click(screen.getByRole('button', { name: /Previous item/i })); // itm-pdf
    fireEvent.click(screen.getByRole('button', { name: /Previous item/i })); // itm-img
    await waitFor(() => {
      expect(screen.getByAltText('decrypted_secret_alpha.png')).toBeInTheDocument();
    });

    // Escape closes and revokes active URL
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(revokeUrlMock).toHaveBeenCalledWith('blob:mock-url-2');
  });

  it('fails closed without claiming lock success when backend lock_vault_session fails', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') {
        return {
          vaultExists: true,
          isUnlocked: true,
          displayName: 'Maya Lin',
          emailMasked: 'ma***@studio.local',
          itemCount: 1,
          totalEncryptedBytes: 128,
          failedAttempts: 0,
          lockedUntil: null,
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
        };
      }
      if (cmd === 'list_vault_items') return SAMPLE_ITEMS;
      if (cmd === 'list_audit_logs') return [];
      if (cmd === 'get_enrolled_behavioral_modalities') return [];
      if (cmd === 'lock_vault_session') {
        throw new Error('Session mutex poisoned');
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
    });

    await act(async () => {
      await useAppStore.getState().lockVault();
    });

    const st = useAppStore.getState();
    expect(st.lockConfirmationFailed).toBe(true);
    expect(st.items).toEqual([]);
    expect(st.auditLogs).toEqual([]);
    expect(st.lastNotice).toBeNull();
    expect(st.activeSection).toBe('dashboard');
    expect(st.navHistory).toEqual(['dashboard']);

    // Fail-closed UI banner shown, never false "DrawTune Lock Sealed"
    await waitFor(() => {
      expect(screen.getByText('Vault Lock Not Confirmed')).toBeInTheDocument();
    });
    expect(screen.queryByText('DrawTune Lock Sealed')).not.toBeInTheDocument();

    // Protected store mutations remain blocked while lockConfirmationFailed is true
    const callsBeforeBlockedOp = mockedInvoke.mock.calls.length;
    const importOk = await useAppStore.getState().importFiles([
      { name: 'test.txt', mediaType: 'document', bytes: [1, 2, 3] },
    ]);
    expect(importOk).toBe(false);
    expect(mockedInvoke.mock.calls.length).toBe(callsBeforeBlockedOp);
  });
});
