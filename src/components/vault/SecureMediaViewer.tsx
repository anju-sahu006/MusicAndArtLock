import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  FileWarning,
  Loader2,
  RotateCcw,
  ShieldCheck,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  MAX_SAFE_VAULT_FILE_BYTES,
  openPendingDtvPreview,
  openProtectedMediaPreview,
} from '@/services/tauriIpc';
import { useAppStore } from '@/stores/appStore';
import type { VaultItemSummary } from '@/types/vault';

interface SecureMediaViewerProps {
  items: VaultItemSummary[];
  initialItemId: string;
  externalDtvMode?: boolean;
  requestNonce?: number;
  onClose: () => void;
}

export function SecureMediaViewer({
  items,
  initialItemId,
  externalDtvMode = false,
  requestNonce = 0,
  onClose,
}: SecureMediaViewerProps) {
  const {
    isVaultUnlocked,
    lockConfirmationFailed,
    stealthBlur,
    triggerGuidance,
    interruptVoice,
  } = useAppStore();

  const initialIndex = Math.max(
    0,
    items.findIndex((i) => i.id === initialItemId),
  );
  const [currentIndex, setCurrentIndex] = useState(initialIndex);
  const [zoom, setZoom] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [unsupportedName, setUnsupportedName] = useState<string | null>(null);
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [mimeType, setMimeType] = useState<string>('');
  const [filename, setFilename] = useState<string>('');
  const activeObjectUrlRef = useRef<string | null>(null);

  const activeItem = items[currentIndex];

  const clearViewerMediaState = useCallback(() => {
    if (activeObjectUrlRef.current) {
      URL.revokeObjectURL(activeObjectUrlRef.current);
      activeObjectUrlRef.current = null;
    }
    setObjectUrl(null);
    setFilename('');
    setMimeType('');
    setUnsupportedName(null);
    setError(null);
    setZoom(1);
  }, []);

  const resetAndClose = useCallback(() => {
    clearViewerMediaState();
    setLoading(false);
    onClose();
  }, [clearViewerMediaState, onClose]);

  // Immediately revoke viewer access & ephemeral Blob URL if vault locks or lock verification fails
  useEffect(() => {
    if (!isVaultUnlocked || lockConfirmationFailed) {
      clearViewerMediaState();
      setLoading(false);
      onClose();
    }
  }, [isVaultUnlocked, lockConfirmationFailed, clearViewerMediaState, onClose]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') resetAndClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [resetAndClose]);

  useEffect(() => {
    if (!activeItem || !isVaultUnlocked || lockConfirmationFailed) return;

    let cancelled = false;
    let createdUrl: string | null = null;

    // Clear previous item's URL and decrypted metadata synchronously before loading next item
    clearViewerMediaState();
    setLoading(true);

    if (!externalDtvMode && activeItem.sizeBytes > MAX_SAFE_VAULT_FILE_BYTES) {
      setError(
        'This protected file exceeds the 25 MiB in-memory JSON IPC safety limit for inline preview. Existing encrypted vault data remains untouched.',
      );
      setLoading(false);
      return () => {
        cancelled = true;
        interruptVoice();
      };
    }

    const previewPromise = externalDtvMode
      ? openPendingDtvPreview()
      : openProtectedMediaPreview(activeItem.id);

    void previewPromise
      .then((preview) => {
        const currentStore = useAppStore.getState();
        if (
          cancelled ||
          !currentStore.isVaultUnlocked ||
          currentStore.lockConfirmationFailed
        ) {
          return;
        }
        setFilename(preview.filename);
        setMimeType(preview.mimeType);

        if (!preview.supported) {
          setUnsupportedName(preview.filename);
          setObjectUrl(null);
          setLoading(false);
          triggerGuidance('MEDIA_VIEWER_UNSUPPORTED');
          return;
        }

        const byteArray = new Uint8Array(preview.bytes);
        const blob = new Blob([byteArray], { type: preview.mimeType });
        createdUrl = URL.createObjectURL(blob);
        activeObjectUrlRef.current = createdUrl;
        setObjectUrl(createdUrl);
        setLoading(false);
        triggerGuidance('MEDIA_VIEWER_OPENED');
      })
      .catch((err) => {
        if (cancelled) return;
        clearViewerMediaState();
        const msg =
          err instanceof Error
            ? err.message
            : 'Unable to open protected media preview.';
        if (/session expired due to inactivity/i.test(msg)) {
          useAppStore.getState().handleExpiredBackendSession(msg);
          onClose();
          return;
        }
        setError(msg);
        setLoading(false);
      });

    return () => {
      cancelled = true;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
        if (activeObjectUrlRef.current === createdUrl) {
          activeObjectUrlRef.current = null;
        }
      } else if (activeObjectUrlRef.current) {
        URL.revokeObjectURL(activeObjectUrlRef.current);
        activeObjectUrlRef.current = null;
      }
      interruptVoice();
    };
  }, [
    activeItem?.id,
    activeItem?.sizeBytes,
    externalDtvMode,
    requestNonce,
    isVaultUnlocked,
    lockConfirmationFailed,
    clearViewerMediaState,
    triggerGuidance,
    interruptVoice,
  ]);

  if (!activeItem || !isVaultUnlocked || lockConfirmationFailed) return null;

  const hasPrev = currentIndex > 0;
  const hasNext = currentIndex < items.length - 1;
  const isImage = mimeType.startsWith('image/');
  const isPdf = mimeType === 'application/pdf';

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Secure In-App Media Viewer"
      className="fixed inset-0 z-50 flex flex-col bg-[#060B18]/95 backdrop-blur-xl"
    >
      {/* Top Toolbar */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[rgba(99,102,241,0.22)] bg-[#0C1428]/95 px-5 py-3">
        <div className="flex min-w-0 items-center gap-3">
          <div className="dt-icon-glow flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#22D3EE]/35 bg-[#121C36] text-[#22D3EE]">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <h2
              className={`font-heading truncate text-[16px] font-semibold text-[#F8FAFC] ${
                stealthBlur ? 'blur-[6px] select-none' : ''
              }`}
            >
              {filename || activeItem.name}
            </h2>
            <p className="text-[11px] text-[#94A3B8]">
              {externalDtvMode
                ? 'In-Memory RAM Stream • Protected .dtv File'
                : `In-Memory RAM Stream • Item ${currentIndex + 1} of ${items.length}`}
            </p>
          </div>
        </div>

        {/* Navigation, Zoom & Close Controls */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!hasPrev}
            onClick={() => setCurrentIndex((i) => Math.max(0, i - 1))}
            aria-label="Previous item"
            className="dt-btn-glass inline-flex items-center gap-1 rounded-xl px-3 py-1.5 text-[12px] disabled:opacity-40"
          >
            <ChevronLeft className="h-4 w-4" />
            <span>Prev</span>
          </button>
          <button
            type="button"
            disabled={!hasNext}
            onClick={() => setCurrentIndex((i) => Math.min(items.length - 1, i + 1))}
            aria-label="Next item"
            className="dt-btn-glass inline-flex items-center gap-1 rounded-xl px-3 py-1.5 text-[12px] disabled:opacity-40"
          >
            <span>Next</span>
            <ChevronRight className="h-4 w-4" />
          </button>

          {isImage && (
            <div className="flex items-center gap-1 rounded-xl border border-slate-400/15 bg-[#060B18] px-2 py-1">
              <button
                type="button"
                aria-label="Zoom out"
                onClick={() => setZoom((z) => Math.max(0.5, Number((z - 0.25).toFixed(2))))}
                className="rounded-lg p-1 text-[#CBD5E1] hover:bg-[#121C36]"
              >
                <ZoomOut className="h-4 w-4" />
              </button>
              <span className="font-mono-tech min-w-[46px] text-center text-[11px] text-[#22D3EE]">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                aria-label="Zoom in"
                onClick={() => setZoom((z) => Math.min(2.5, Number((z + 0.25).toFixed(2))))}
                className="rounded-lg p-1 text-[#CBD5E1] hover:bg-[#121C36]"
              >
                <ZoomIn className="h-4 w-4" />
              </button>
              <button
                type="button"
                aria-label="Reset zoom"
                onClick={() => setZoom(1)}
                className="rounded-lg p-1 text-[#94A3B8] hover:bg-[#121C36] hover:text-[#F8FAFC]"
              >
                <RotateCcw className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={resetAndClose}
            aria-label="Close Secure Viewer"
            className="dt-btn-primary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-[12px] font-medium"
          >
            <X className="h-4 w-4" />
            <span>Close</span>
          </button>
        </div>
      </header>

      {/* Main Content Area */}
      <div className="flex flex-1 items-center justify-center overflow-auto p-6">
        {loading && (
          <div className="flex flex-col items-center gap-3 text-center">
            <Loader2 className="h-8 w-8 animate-spin text-[#22D3EE]" />
            <p className="text-[14px] text-[#CBD5E1]">
              Decrypting protected stream strictly in memory...
            </p>
          </div>
        )}

        {!loading && error && (
          <div
            role="alert"
            className="dt-card max-w-md rounded-2xl border-[#EF4444]/40 p-6 text-center"
          >
            <AlertCircle className="mx-auto h-8 w-8 text-[#EF4444]" />
            <p className="font-heading mt-3 text-[16px] font-semibold text-[#F8FAFC]">
              Preview Unavailable
            </p>
            <p className="mt-1.5 text-[13px] text-[#FCA5A5]">{error}</p>
          </div>
        )}

        {!loading && !error && unsupportedName && (
          <div className="dt-card max-w-md rounded-2xl p-6 text-center">
            <FileWarning className="mx-auto h-8 w-8 text-[#F59E0B]" />
            <p className="font-heading mt-3 text-[16px] font-semibold text-[#F8FAFC]">
              Unsupported Preview Format
            </p>
            <p className="mt-1.5 text-[13px] text-[#CBD5E1]">
              <span className="font-mono-tech text-[#22D3EE]">{unsupportedName}</span> cannot
              be previewed inline. Only verified image formats (PNG, JPEG, WEBP, GIF, BMP)
              and PDF documents are rendered in the secure viewer.
            </p>
          </div>
        )}

        {!loading && !error && !unsupportedName && objectUrl && isImage && (
          <div
            className={`overflow-auto rounded-2xl border border-slate-400/15 bg-[#0C1428]/70 p-4 ${
              stealthBlur ? 'blur-[18px]' : ''
            }`}
          >
            <img
              src={objectUrl}
              alt={filename}
              style={{ transform: `scale(${zoom})`, transformOrigin: 'center center' }}
              className="max-h-[75vh] max-w-full rounded-lg object-contain transition-transform duration-150"
            />
          </div>
        )}

        {!loading && !error && !unsupportedName && objectUrl && isPdf && (
          <iframe
            title={`Protected PDF: ${filename}`}
            src={objectUrl}
            className={`h-[78vh] w-full max-w-5xl rounded-2xl border border-slate-400/20 bg-white ${
              stealthBlur ? 'blur-[18px]' : ''
            }`}
          />
        )}
      </div>

      {/* Honest WebView Memory Footnote */}
      <footer className="border-t border-slate-400/10 bg-[#0C1428]/80 px-5 py-2 text-center text-[11px] text-[#94A3B8]">
        No temporary files are written to disk. Ephemeral Blob URLs are revoked on close or vault
        lock; WebView decoded media buffers remain in renderer memory until garbage collection.
      </footer>
    </div>
  );
}
