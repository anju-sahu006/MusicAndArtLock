import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { SecureMediaViewer } from '@/components/vault/SecureMediaViewer';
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
      stealthBlur: false,
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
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
});
