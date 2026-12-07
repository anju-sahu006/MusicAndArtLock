import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { App } from '@/App';
import { useAppStore } from '@/stores/appStore';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);

describe('Finalization Audit — Dynamic Navigation, Route Guards & Interactive Controls', () => {
  beforeEach(() => {
    window.location.hash = '#/dashboard';
    mockedInvoke.mockReset();
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    useAppStore.setState({
      activeSection: 'dashboard',
      navHistory: ['dashboard'],
      navIndex: 0,
      invalidRoute: null,
      vaultExists: false,
      isVaultUnlocked: true,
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
    window.location.hash = '';
  });

  it('navigates across every sidebar item, syncs hash, and supports Back/Forward history', async () => {
    await act(async () => {
      render(<App />);
    });

    fireEvent.click(screen.getByRole('button', { name: /All Files/i }));
    expect(screen.getByText('All Protected Files')).toBeInTheDocument();
    expect(window.location.hash).toBe('#/files');

    fireEvent.click(screen.getByRole('button', { name: /Photos/i }));
    expect(screen.getByText('Encrypted Photos')).toBeInTheDocument();
    expect(window.location.hash).toBe('#/photos');

    fireEvent.click(screen.getByRole('button', { name: /Folders/i }));
    expect(screen.getByText('Locked Folders')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Security Settings/i }));
    expect(screen.getByText(/Security & Authentication Settings/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Aura Voice & AI/i }));
    expect(screen.getByLabelText('Aura Voice & Local AI')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Activity Log/i }));
    expect(screen.getByLabelText('Security Activity & Audit Log')).toBeInTheDocument();

    // Back & Forward buttons
    fireEvent.click(screen.getByRole('button', { name: /Go back/i }));
    expect(screen.getByLabelText('Aura Voice & Local AI')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Go forward/i }));
    expect(screen.getByLabelText('Security Activity & Audit Log')).toBeInTheDocument();
  });

  it('navigates from Dashboard KPI cards and handles invalid routes gracefully', async () => {
    await act(async () => {
      render(<App />);
    });

    fireEvent.click(screen.getByRole('button', { name: /Security Posture Score/i }));
    expect(screen.getByText(/Security & Authentication Settings/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Go back/i }));
    expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();

    // Unknown hash route shows graceful fallback with Return to Dashboard
    await act(async () => {
      window.location.hash = '#/nonexistent-route';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });

    expect(screen.getByText('Unknown Route')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Return to Dashboard/i }));
    expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
  });

  it('prevents bypassing LockScreen via hash routes when vault is locked', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_state') {
        return {
          vaultExists: true,
          isUnlocked: false,
          displayName: 'Maya Lin',
          emailMasked: 'ma***@studio.local',
          itemCount: 1,
          totalEncryptedBytes: 512,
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
            behavioralPreference: 'draw',
            rhythmicModality: 'tap_rhythm',
            runtimeMode: 'tauri-native',
          },
        };
      }
      if (cmd === 'get_enrolled_behavioral_modalities') return ['DRAW_KINEMATIC'];
      return null;
    });

    window.location.hash = '#/files';
    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('DrawTune Lock Sealed')).toBeInTheDocument();
    });
    expect(screen.queryByText('All Protected Files')).not.toBeInTheDocument();
  });

  it('requires delete confirmation modal in VaultExplorer and supports search filtering', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    let itemsList = [
      {
        id: 'itm-1',
        name: 'Passport.png',
        mediaType: 'photo',
        sizeBytes: 1024,
        lockedAt: '1700000100',
        encryptedBlobId: 'aa11...bb22.dtv',
      },
      {
        id: 'itm-2',
        name: 'TaxReturn.pdf',
        mediaType: 'document',
        sizeBytes: 2048,
        lockedAt: '1700000200',
        encryptedBlobId: 'cc33...dd44.dtv',
      },
    ];

    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'get_vault_state') {
        return {
          vaultExists: true,
          isUnlocked: true,
          displayName: 'Maya Lin',
          emailMasked: 'ma***@studio.local',
          itemCount: itemsList.length,
          totalEncryptedBytes: 3072,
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
      if (cmd === 'list_vault_items') return itemsList;
      if (cmd === 'list_audit_logs' || cmd === 'get_enrolled_behavioral_modalities') return [];
      if (cmd === 'delete_vault_item') {
        const { itemId } = args as { itemId: string };
        itemsList = itemsList.filter((i) => i.id !== itemId);
        return null;
      }
      return null;
    });

    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /All Files/i }));
    await waitFor(() => {
      expect(screen.getByText('Passport.png')).toBeInTheDocument();
      expect(screen.getByText('TaxReturn.pdf')).toBeInTheDocument();
    });

    // Search filter
    fireEvent.change(screen.getByLabelText('Filter encrypted items'), {
      target: { value: 'Tax' },
    });
    expect(screen.queryByText('Passport.png')).not.toBeInTheDocument();
    expect(screen.getByText('TaxReturn.pdf')).toBeInTheDocument();

    // Cancel delete keeps item; Confirm Delete removes it
    fireEvent.click(screen.getByRole('button', { name: /Delete TaxReturn\.pdf/i }));
    expect(screen.getByRole('dialog', { name: /Confirm Permanent Vault Deletion/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Cancel$/i }));
    expect(screen.getByText('TaxReturn.pdf')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Delete TaxReturn\.pdf/i }));
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Confirm Delete/i }));
    });
    await waitFor(() => {
      expect(screen.queryByText('TaxReturn.pdf')).not.toBeInTheDocument();
    });
  });
});
