import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { App } from '@/App';
import { MAX_SAFE_VAULT_FILE_BYTES } from '@/services/tauriIpc';
import { useAppStore } from '@/stores/appStore';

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
    itemCount: 1,
    totalEncryptedBytes: 2048,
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
    ...overrides,
  };
}

describe('Phase 2 Tauri Frontend <-> Rust IPC Integration', () => {
  beforeEach(() => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    localStorage.clear();
    sessionStorage.clear();
    mockedInvoke.mockReset();

    useAppStore.setState({
      activeSection: 'dashboard',
      vaultExists: false,
      isVaultUnlocked: false,
      showOnboarding: false,
      items: [],
      auditLogs: [],
      totalEncryptedBytes: 0,
      actionError: null,
      lastNotice: null,
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it('hydrates locked vault state, rejects invalid password, and unlocks with valid credential', async () => {
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'get_vault_state') {
        return makeBackendState({ isUnlocked: false, itemCount: 1 });
      }
      if (cmd === 'unlock_vault_with_credential') {
        const payload = (args as { payload: { method: string; secret: string } }).payload;
        if (payload.secret !== 'StrongVaultPass#2026') {
          throw new Error('Invalid Master Password. Attempt 1 of 5 before cooldown.');
        }
        return makeBackendState({ isUnlocked: true, itemCount: 1 });
      }
      if (cmd === 'list_vault_items') {
        return [
          {
            id: 'itm-1',
            name: 'NDA_2026.pdf',
            mediaType: 'document',
            sizeBytes: 2048,
            lockedAt: '1700000000',
            encryptedBlobId: 'ab12...ef90.dtv',
          },
        ];
      }
      if (cmd === 'list_audit_logs') {
        return [
          {
            id: 'aud-1',
            eventType: 'Vault Unlocked',
            authMethod: 'Master Password',
            confidenceScore: null,
            status: 'verified',
            timestamp: '1700000001',
          },
        ];
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    // Should land on Lock Screen when Tauri vault is sealed
    await waitFor(() => {
      expect(screen.getByText('DrawTune Lock Sealed')).toBeInTheDocument();
    });

    // Switch to Password fallback tab
    fireEvent.click(screen.getByRole('button', { name: /^Password$/i }));

    // Attempt invalid password
    fireEvent.change(screen.getByPlaceholderText('Enter Master Password'), {
      target: { value: 'WrongPassword!' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Unlock Vault/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/Attempt 1 of 5/i);
    });

    // Unlock with valid password
    fireEvent.change(screen.getByPlaceholderText('Enter Master Password'), {
      target: { value: 'StrongVaultPass#2026' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Unlock Vault/i }));

    await waitFor(() => {
      expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
      expect(screen.getByText('100')).toBeInTheDocument();
      expect(screen.getByText('NDA_2026.pdf')).toBeInTheDocument();
    });

    // Ensure no credentials or keys leaked into browser storage
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('imports files via Rust IPC and updates protected items & storage metrics', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') {
        return makeBackendState({ itemCount: 1, totalEncryptedBytes: 4096 });
      }
      if (cmd === 'list_vault_items') {
        return [];
      }
      if (cmd === 'list_audit_logs') {
        return [];
      }
      if (cmd === 'import_files_to_vault') {
        return [
          {
            id: 'itm-new',
            name: 'secret_note.txt',
            mediaType: 'document',
            sizeBytes: 4096,
            lockedAt: '1700000010',
            encryptedBlobId: 'cd34...99aa.dtv',
          },
        ];
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
    });

    const sampleFile = new File(['hello secret'], 'secret_note.txt', {
      type: 'text/plain',
    });
    const fileInput = document.querySelector('input[type="file"]:not([webkitdirectory])') as HTMLInputElement;
    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [sampleFile] } });
    });

    await waitFor(() => {
      expect(screen.getByText('secret_note.txt')).toBeInTheDocument();
      expect(screen.getByText('4.0 KB')).toBeInTheDocument();
      expect(screen.getByRole('status')).toHaveTextContent(/Encrypted 1 item/i);
    });
  });

  it('persists security preferences through Rust update_security_preferences command', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') {
        return makeBackendState();
      }
      if (cmd === 'list_vault_items' || cmd === 'list_audit_logs') {
        return [];
      }
      if (cmd === 'update_security_preferences') {
        return makeBackendState({
          posture: {
            ...makeBackendState().posture,
            behavioralPreference: 'rhythm',
            rhythmicModality: 'melody_mic',
          },
        });
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Security Settings/i }));
    await waitFor(() => {
      expect(screen.getByText(/Security & Authentication Settings/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Rhythm \/ Melody Only/i }));

    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent(
        /Security preferences saved to encrypted SQLCipher/i,
      );
    });
  });

  it('creates a new vault via onboarding + Rust recovery key and supports decrypt/delete in Vault Explorer', async () => {
    let vaultCreated = false;
    let vaultItems = [
      {
        id: 'itm-doc',
        name: 'Contract.pdf',
        mediaType: 'document',
        sizeBytes: 1024,
        lockedAt: '1700000020',
        encryptedBlobId: 'aa11...bb22.dtv',
      },
    ];

    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') {
        return vaultCreated
          ? makeBackendState({ itemCount: vaultItems.length, totalEncryptedBytes: vaultItems.length * 1024 })
          : makeBackendState({
              vaultExists: false,
              isUnlocked: false,
              itemCount: 0,
              totalEncryptedBytes: 0,
              posture: {
                ...makeBackendState().posture,
                score: null,
                recoveryVerified: false,
                hardwareSlotBound: false,
                backupPinConfigured: false,
              },
            });
      }
      if (cmd === 'generate_recovery_key') {
        return {
          blocks: ['A2BC', 'D3EF', 'G4HJ', 'K5LM', 'N6PQ', 'R7ST'],
          verifyIndices: [0, 3],
        };
      }
      if (cmd === 'initialize_zero_knowledge_account') {
        vaultCreated = true;
        return makeBackendState();
      }
      if (cmd === 'list_vault_items') {
        return vaultItems;
      }
      if (cmd === 'list_audit_logs') {
        return [];
      }
      if (cmd === 'delete_vault_item') {
        vaultItems = [];
        return null;
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('Zero-Knowledge Vault Setup')).toBeInTheDocument();
    });

    fireEvent.change(screen.getByPlaceholderText('Maya Lin'), {
      target: { value: 'Maya Lin' },
    });
    fireEvent.change(screen.getByPlaceholderText('maya@studio.local'), {
      target: { value: 'maya@studio.local' },
    });
    fireEvent.change(screen.getByPlaceholderText('••••••••••••'), {
      target: { value: 'StrongVaultPass#2026' },
    });
    fireEvent.change(screen.getByPlaceholderText('6 digits'), {
      target: { value: '482910' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: /Continue to Behavioral Lock Choice/i }),
    );
    fireEvent.click(
      screen.getByRole('button', { name: /Continue to Mandatory Recovery Key/i }),
    );

    await waitFor(() => {
      expect(screen.getByText('A2BC')).toBeInTheDocument();
    });

    fireEvent.change(screen.getByPlaceholderText('e.g. A7KP'), {
      target: { value: 'A2BC' },
    });
    fireEvent.change(screen.getByPlaceholderText('e.g. M9QW'), {
      target: { value: 'K5LM' },
    });
    fireEvent.click(
      screen.getByRole('checkbox', {
        name: /I have saved my 24-character Recovery Key/i,
      }),
    );
    fireEvent.click(
      screen.getByRole('button', { name: /Verify & Seal Zero-Knowledge Vault/i }),
    );

    await waitFor(() => {
      expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
    });

    // Navigate to All Files and delete the item
    fireEvent.click(screen.getByRole('button', { name: /All Files/i }));
    await waitFor(() => {
      expect(screen.getByText('Contract.pdf')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Delete Contract\.pdf/i }));
    fireEvent.click(screen.getByRole('button', { name: /Confirm Delete/i }));
    await waitFor(() => {
      expect(screen.queryByText('Contract.pdf')).not.toBeInTheDocument();
    });

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('rejects oversized files before reading bytes or invoking backend import', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') return makeBackendState();
      if (cmd === 'list_vault_items' || cmd === 'list_audit_logs') return [];
      if (cmd === 'get_enrolled_behavioral_modalities') return [];
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
    });

    const oversizedMockFile = {
      name: 'huge_backup.zip',
      type: 'application/zip',
      size: MAX_SAFE_VAULT_FILE_BYTES + 1,
      arrayBuffer: vi.fn(),
    } as unknown as File;

    const fileInput = document.querySelector(
      'input[type="file"]:not([webkitdirectory])',
    ) as HTMLInputElement;
    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [oversizedMockFile] } });
    });

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        /exceeds the 25 MiB in-memory safety limit/i,
      );
    });
    expect(oversizedMockFile.arrayBuffer).not.toHaveBeenCalled();
    expect(mockedInvoke).not.toHaveBeenCalledWith(
      'import_files_to_vault',
      expect.anything(),
    );
  });
});
