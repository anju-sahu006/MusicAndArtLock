import { useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Download,
  Eye,
  FileLock2,
  FolderLock,
  Image as ImageIcon,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { SecureMediaViewer } from '@/components/vault/SecureMediaViewer';
import {
  exportVaultItemBytes,
  MAX_SAFE_VAULT_FILE_BYTES,
} from '@/services/tauriIpc';
import { useAppStore } from '@/stores/appStore';

interface VaultExplorerProps {
  filter: 'all' | 'photo' | 'folder';
  title: string;
}

export function VaultExplorer({ filter, title }: VaultExplorerProps) {
  const {
    items,
    stealthBlur,
    isBusy,
    isVaultUnlocked,
    lockConfirmationFailed,
    removeItem,
    navigateTo,
    setAura,
    handleExpiredBackendSession,
  } = useAppStore();
  const [localError, setLocalError] = useState<string | null>(null);
  const [exportingId, setExportingId] = useState<string | null>(null);
  const [previewItemId, setPreviewItemId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [confirmDelete, setConfirmDelete] = useState<{ id: string; name: string } | null>(
    null,
  );

  const categoryItems =
    filter === 'all' ? items : items.filter((item) => item.mediaType === filter);

  const visibleItems = searchQuery.trim()
    ? categoryItems.filter((item) =>
        item.name.toLowerCase().includes(searchQuery.trim().toLowerCase()),
      )
    : categoryItems;

  const handleExport = async (itemId: string, filename: string, sizeBytes: number) => {
    if (!isVaultUnlocked || lockConfirmationFailed) {
      setLocalError(
        'Protected operations are disabled until backend lock state is confirmed.',
      );
      return;
    }
    if (sizeBytes > MAX_SAFE_VAULT_FILE_BYTES) {
      const msg =
        'Item exceeds the 25 MiB in-memory JSON IPC safety limit for export. Existing encrypted vault data remains untouched.';
      setLocalError(msg);
      setAura('retry', msg);
      return;
    }
    setLocalError(null);
    setExportingId(itemId);
    try {
      const bytes = await exportVaultItemBytes(itemId);
      const safeBytes = new Uint8Array(bytes.byteLength);
      safeBytes.set(bytes);
      const blob = new Blob([safeBytes]);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename;
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setAura('success', 'Protected item decrypted cleanly.');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to decrypt item.';
      if (/session expired due to inactivity/i.test(msg)) {
        handleExpiredBackendSession(msg);
        return;
      }
      setLocalError(msg);
      setAura('retry', msg);
    } finally {
      setExportingId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!confirmDelete) return;
    const targetId = confirmDelete.id;
    setConfirmDelete(null);
    await removeItem(targetId);
  };

  return (
    <section className="space-y-5 px-6 py-4 pb-24">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-heading text-[24px] font-semibold tracking-[-0.015em] text-[#F8FAFC]">
            {title}
          </h1>
          <p className="mt-1 text-[14px] text-[#CBD5E1]">
            Encrypted blobs stored locally with zero unencrypted filenames on disk.
          </p>
        </div>

        <label className="relative block w-full sm:w-64">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[#94A3B8]" />
          <input
            type="search"
            aria-label="Filter encrypted items"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter items..."
            className="w-full rounded-xl border border-slate-400/20 bg-[#0C1428] py-2 pr-3 pl-9 text-[13px] text-[#F8FAFC] placeholder:text-[#94A3B8] focus:border-[#3B82F6] focus:outline-none"
          />
        </label>
      </div>

      {localError && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 px-4 py-3 text-[13px] text-[#FCA5A5]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
          <span>{localError}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {visibleItems.map((item) => (
          <article key={item.id} className="dt-card flex flex-col justify-between rounded-2xl p-5">
            <div>
              <div className="flex items-start justify-between gap-3">
                <div className="dt-icon-glow flex h-10 w-10 items-center justify-center rounded-xl border border-[#3B82F6]/30 bg-[#121C36] text-[#22D3EE]">
                  {item.mediaType === 'photo' ? (
                    <ImageIcon className="h-5 w-5" />
                  ) : item.mediaType === 'folder' ? (
                    <FolderLock className="h-5 w-5 text-[#8B5CF6]" />
                  ) : (
                    <FileLock2 className="h-5 w-5" />
                  )}
                </div>
                <span className="font-mono-tech flex items-center gap-1 rounded-full border border-[#10B981]/30 bg-[#10B981]/10 px-2.5 py-0.5 text-[11px] text-[#10B981]">
                  <ShieldCheck className="h-3 w-3" />
                  Encrypted
                </span>
              </div>

              <p
                className={`font-heading mt-4 truncate text-[16px] font-semibold text-[#F8FAFC] ${
                  stealthBlur ? 'blur-[6px] select-none' : ''
                }`}
              >
                {item.name}
              </p>
              <p className="font-mono-tech mt-1 text-[12px] text-[#94A3B8]">
                Blob: {item.encryptedBlobId}
              </p>
              <p className="mt-2 text-[12px] text-[#CBD5E1]">Locked {item.lockedAt}</p>
            </div>

            <div className="mt-4 flex items-center gap-2 border-t border-slate-400/10 pt-3">
              <button
                type="button"
                disabled={isBusy}
                onClick={() => setPreviewItemId(item.id)}
                className="dt-btn-primary inline-flex flex-1 items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium disabled:opacity-60"
              >
                <Eye className="h-3.5 w-3.5" />
                <span>Preview</span>
              </button>
              <button
                type="button"
                disabled={isBusy || exportingId === item.id}
                onClick={() => void handleExport(item.id, item.name, item.sizeBytes)}
                aria-label={`Decrypt ${item.name}`}
                className="dt-btn-glass inline-flex items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium disabled:opacity-60"
              >
                <Download className="h-3.5 w-3.5 text-[#22D3EE]" />
                <span>{exportingId === item.id ? '...' : 'Export'}</span>
              </button>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => setConfirmDelete({ id: item.id, name: item.name })}
                aria-label={`Delete ${item.name}`}
                className="dt-btn-glass inline-flex items-center justify-center rounded-xl px-3 py-2 text-[12px] text-[#FCA5A5] hover:border-[#EF4444]/40 disabled:opacity-60"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          </article>
        ))}

        {visibleItems.length === 0 && (
          <div className="dt-card col-span-full flex flex-col items-start justify-between gap-3 rounded-2xl p-6 sm:flex-row sm:items-center">
            <p className="text-[14px] text-[#94A3B8]">
              {searchQuery.trim()
                ? 'No encrypted items match your filter.'
                : 'No encrypted items in this category yet.'}
            </p>
            <button
              type="button"
              onClick={() => navigateTo('dashboard')}
              className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-[12px] font-medium"
            >
              <span>Go to Quick Lock Dropzone</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
      </div>

      {/* Delete Confirmation Modal */}
      {confirmDelete && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Confirm Permanent Vault Deletion"
          className="fixed inset-0 z-40 flex items-center justify-center bg-[#060B18]/80 p-4 backdrop-blur-md"
        >
          <div className="dt-card w-full max-w-md rounded-2xl p-6">
            <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
              Delete Encrypted Item?
            </h2>
            <p className="mt-2 text-[13px] text-[#CBD5E1]">
              This permanently removes the encrypted `.dtv` blob for{' '}
              <span className="font-semibold text-[#F8FAFC]">{confirmDelete.name}</span> from
              your local vault.
            </p>
            <div className="mt-5 flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setConfirmDelete(null)}
                className="dt-btn-glass rounded-xl px-4 py-2 text-[13px] font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmDelete()}
                className="rounded-xl border border-[#EF4444]/50 bg-[#EF4444]/20 px-4 py-2 text-[13px] font-medium text-[#FCA5A5] hover:bg-[#EF4444]/30"
              >
                Confirm Delete
              </button>
            </div>
          </div>
        </div>
      )}

      {previewItemId && (
        <SecureMediaViewer
          items={visibleItems}
          initialItemId={previewItemId}
          onClose={() => setPreviewItemId(null)}
        />
      )}
    </section>
  );
}
