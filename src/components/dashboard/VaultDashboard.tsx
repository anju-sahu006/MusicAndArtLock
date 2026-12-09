import { useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowUpRight,
  CheckCircle2,
  FileLock2,
  FolderLock,
  HardDrive,
  Image as ImageIcon,
  Loader2,
  Plus,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import {
  MAX_SAFE_VAULT_FILE_BYTES,
  type ImportFilePayload,
} from '@/services/tauriIpc';
import { useAppStore } from '@/stores/appStore';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

async function readFileAsBytes(file: File): Promise<Uint8Array> {
  if (typeof file.arrayBuffer === 'function') {
    const buffer = await file.arrayBuffer();
    return new Uint8Array(buffer);
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(new Uint8Array(reader.result));
      } else {
        reject(new Error('Failed to read selected file bytes.'));
      }
    };
    reader.onerror = () => reject(new Error('Failed to read selected file bytes.'));
    reader.readAsArrayBuffer(file);
  });
}

export function VaultDashboard() {
  const {
    items,
    auditLogs,
    totalEncryptedBytes,
    posture,
    stealthBlur,
    isBusy,
    actionError,
    lastNotice,
    importFiles,
    clearFeedback,
    setActionError,
    navigateTo,
  } = useAppStore();

  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const handleFilesSelected = async (
    fileList: FileList | null,
    forceFolderType = false,
  ) => {
    if (!fileList || fileList.length === 0) return;
    clearFeedback();

    try {
      const payloads: ImportFilePayload[] = [];
      for (const file of Array.from(fileList)) {
        if (file.size > MAX_SAFE_VAULT_FILE_BYTES) {
          throw new Error(
            `"${file.name}" (${formatBytes(file.size)}) exceeds the 25 MiB in-memory safety limit and was skipped before reading into RAM.`,
          );
        }
        const bytes = await readFileAsBytes(file);
        if (bytes.byteLength > MAX_SAFE_VAULT_FILE_BYTES) {
          throw new Error(
            `"${file.name}" exceeds the 25 MiB in-memory safety limit.`,
          );
        }
        const isImage = file.type.startsWith('image/');
        const mediaType = forceFolderType
          ? 'folder'
          : isImage
            ? 'photo'
            : 'document';
        const displayName =
          forceFolderType && 'webkitRelativePath' in file && file.webkitRelativePath
            ? file.webkitRelativePath
            : file.name;

        payloads.push({
          name: displayName,
          mediaType,
          bytes: Array.from(bytes),
        });
      }

      await importFiles(payloads);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to read selected files.';
      setActionError(msg);
    }
  };

  return (
    <section aria-label="Vault Command Dashboard" className="space-y-6 px-6 py-4 pb-24">
      {/* Page Heading */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-heading text-[24px] font-semibold tracking-[-0.015em] text-[#F8FAFC]">
            Vault Command Dashboard
          </h1>
          <p className="mt-1 text-[14px] text-[#CBD5E1]">
            Monitor your encrypted files, local security posture, and recent vault activity.
          </p>
        </div>
      </div>

      {/* Backend Operation Feedback */}
      {actionError && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-2xl border border-[#EF4444]/35 bg-[#EF4444]/10 px-4 py-3 text-[13px] text-[#FCA5A5]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
          <span>{actionError}</span>
        </div>
      )}
      {!actionError && lastNotice && (
        <div
          role="status"
          className="flex items-start gap-3 rounded-2xl border border-[#10B981]/35 bg-[#10B981]/10 px-4 py-3 text-[13px] text-[#A7F3D0]"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#10B981]" />
          <span>{lastNotice}</span>
        </div>
      )}

      {/* Top Row: 3 Interactive KPI Overview Cards (Preserved Positions) */}
      <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
        {/* Card 1: Protected Items -> All Files */}
        <button
          type="button"
          onClick={() => navigateTo('files')}
          className="dt-card group rounded-2xl p-5 text-left"
        >
          <div className="flex items-start justify-between">
            <div>
              <p className="flex items-center gap-1.5 text-[13px] font-medium text-[#94A3B8]">
                <span>Protected Items</span>
                <ArrowUpRight className="h-3.5 w-3.5 opacity-0 transition-opacity group-hover:opacity-100 text-[#22D3EE]" />
              </p>
              <p className="font-heading mt-2 text-[28px] font-bold tracking-tight text-[#F8FAFC] tabular-nums">
                {items.length}
              </p>
            </div>
            <div className="dt-icon-glow flex h-11 w-11 items-center justify-center rounded-xl border border-[#3B82F6]/30 bg-[#3B82F6]/15 text-[#22D3EE]">
              <FileLock2 className="h-5 w-5" />
            </div>
          </div>
          <p className="mt-3 text-[12px] text-[#CBD5E1]">
            {posture.backendConfirmed
              ? 'Files, photos & nested folders sealed at rest'
              : 'Connect Tauri Rust core to index encrypted items'}
          </p>
        </button>

        {/* Card 2: Storage Encrypted -> All Files */}
        <button
          type="button"
          onClick={() => navigateTo('files')}
          className="dt-card group rounded-2xl p-5 text-left"
        >
          <div className="flex items-start justify-between">
            <div>
              <p className="flex items-center gap-1.5 text-[13px] font-medium text-[#94A3B8]">
                <span>Storage Encrypted</span>
                <ArrowUpRight className="h-3.5 w-3.5 opacity-0 transition-opacity group-hover:opacity-100 text-[#8B5CF6]" />
              </p>
              <p className="font-heading mt-2 text-[28px] font-bold tracking-tight text-[#F8FAFC] tabular-nums">
                {formatBytes(totalEncryptedBytes)}
              </p>
            </div>
            <div className="dt-icon-glow flex h-11 w-11 items-center justify-center rounded-xl border border-[#8B5CF6]/35 bg-[#8B5CF6]/15 text-[#8B5CF6]">
              <HardDrive className="h-5 w-5" />
            </div>
          </div>
          <p className="mt-3 text-[12px] text-[#CBD5E1]">
            Chunked <span className="font-mono-tech text-[#22D3EE]">{posture.cipherSuite}</span>
          </p>
        </button>

        {/* Card 3: Security Posture Score -> Security Settings */}
        <button
          type="button"
          onClick={() => navigateTo('settings')}
          className="dt-card group rounded-2xl p-5 text-left"
        >
          <div className="flex items-start justify-between">
            <div>
              <p className="flex items-center gap-1.5 text-[13px] font-medium text-[#94A3B8]">
                <span>Security Posture Score</span>
                <ArrowUpRight className="h-3.5 w-3.5 opacity-0 transition-opacity group-hover:opacity-100 text-[#10B981]" />
              </p>
              <p className="font-heading mt-2 text-[28px] font-bold tracking-tight text-[#F8FAFC] tabular-nums">
                {posture.backendConfirmed && posture.score !== null ? posture.score : '—'}
                <span className="text-[16px] font-medium text-[#94A3B8]"> / 100</span>
              </p>
            </div>
            <div className="dt-icon-glow flex h-11 w-11 items-center justify-center rounded-xl border border-[#10B981]/35 bg-[#10B981]/15 text-[#10B981]">
              <ShieldCheck className="h-5 w-5" />
            </div>
          </div>
          <p className="mt-3 flex items-center gap-1.5 text-[12px] text-[#CBD5E1]">
            <CheckCircle2
              className={`h-3.5 w-3.5 ${
                posture.backendConfirmed && posture.recoveryVerified
                  ? 'text-[#10B981]'
                  : 'text-[#F59E0B]'
              }`}
            />
            <span>
              {!posture.backendConfirmed
                ? 'Unconfirmed (Native Backend Offline)'
                : posture.recoveryVerified
                  ? 'Zero-Knowledge Recovery Verified'
                  : 'Recovery Verification Pending'}
            </span>
          </p>
        </button>
      </div>

      {/* Main Lower Grid: Quick Lock Dropzone + Recent Activity */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Quick Lock Dropzone (7 cols) */}
        <div className="dt-card flex flex-col justify-between rounded-2xl p-6 lg:col-span-7">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
                Quick Lock Dropzone
              </h2>
              <p className="mt-1 text-[13px] text-[#CBD5E1]">
                Drag and drop files, photos, or folders here to encrypt them locally.
              </p>
            </div>
            <span className="font-mono-tech rounded-full border border-[#3B82F6]/30 bg-[#3B82F6]/10 px-3 py-1 text-[11px] font-medium text-[#22D3EE]">
              64 KiB Chunks
            </span>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragging(false);
              void handleFilesSelected(e.dataTransfer.files);
            }}
            className={`mt-5 flex min-h-[195px] flex-col items-center justify-center rounded-2xl border border-dashed p-6 text-center transition-all duration-200 ${
              isDragging
                ? 'border-[#22D3EE] bg-[#121C36] shadow-[0_0_24px_rgba(34,211,238,0.18)]'
                : 'border-[rgba(99,102,241,0.34)] bg-[#060B18]/65 hover:border-[#3B82F6]/60'
            }`}
          >
            <div className="dt-icon-glow flex h-12 w-12 items-center justify-center rounded-2xl border border-[#3B82F6]/35 bg-[#121C36] text-[#22D3EE]">
              {isBusy ? (
                <Loader2 className="h-6 w-6 animate-spin" />
              ) : (
                <UploadCloud className="h-6 w-6" />
              )}
            </div>
            <p className="font-heading mt-4 text-[16px] font-semibold text-[#F8FAFC]">
              {isBusy ? 'Encrypting with XChaCha20-Poly1305...' : 'Drop files or photos to lock'}
            </p>
            <p className="mt-1 max-w-sm text-[13px] text-[#94A3B8]">
              Originals are authenticated and hidden from OS thumbnails &amp; search indexing.
            </p>

            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                void handleFilesSelected(e.target.files);
                e.target.value = '';
              }}
            />
            <input
              ref={folderInputRef}
              type="file"
              multiple
              webkitdirectory=""
              className="hidden"
              onChange={(e) => {
                void handleFilesSelected(e.target.files, true);
                e.target.value = '';
              }}
            />

            <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                disabled={isBusy}
                onClick={() => fileInputRef.current?.click()}
                className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-[13px] font-medium disabled:opacity-60"
              >
                <Plus className="h-4 w-4" />
                <span>Lock Selected Files</span>
              </button>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => folderInputRef.current?.click()}
                className="dt-btn-glass inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-[13px] font-medium disabled:opacity-60"
              >
                <FolderLock className="h-4 w-4 text-[#8B5CF6]" />
                <span>Lock Folder</span>
              </button>
            </div>
          </div>

          {/* Protected Item Preview Strip */}
          <div className="mt-5 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            {items.slice(0, 3).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => navigateTo('files')}
                className="flex items-center gap-2.5 rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-3 py-2.5 text-left transition-colors hover:border-[#3B82F6]/40"
              >
                {item.mediaType === 'photo' ? (
                  <ImageIcon className="h-4 w-4 shrink-0 text-[#22D3EE]" />
                ) : item.mediaType === 'folder' ? (
                  <FolderLock className="h-4 w-4 shrink-0 text-[#8B5CF6]" />
                ) : (
                  <FileLock2 className="h-4 w-4 shrink-0 text-[#3B82F6]" />
                )}
                <span
                  className={`truncate text-[12px] font-medium text-[#CBD5E1] ${
                    stealthBlur ? 'blur-[5px] select-none' : ''
                  }`}
                >
                  {item.name}
                </span>
              </button>
            ))}
            {items.length === 0 && (
              <div className="col-span-full rounded-xl border border-slate-400/10 bg-[#060B18]/50 px-3.5 py-2.5 text-[12px] text-[#94A3B8]">
                No encrypted items in vault yet.
              </div>
            )}
          </div>
        </div>

        {/* Recent Activity Card (5 cols) */}
        <div className="dt-card flex flex-col rounded-2xl p-6 lg:col-span-5">
          <div className="flex items-center justify-between">
            <h2 className="font-heading text-[18px] font-semibold text-[#F8FAFC]">
              Recent Activity
            </h2>
            <button
              type="button"
              onClick={() => navigateTo('audit')}
              className="inline-flex items-center gap-1 text-[12px] font-medium text-[#22D3EE] hover:underline"
            >
              <span>View Audit</span>
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <ul className="mt-4 flex-1 space-y-3">
            {auditLogs.slice(0, 5).map((entry) => (
              <li
                key={entry.id}
                className="flex items-start justify-between gap-3 rounded-xl border border-slate-400/10 bg-[#060B18]/65 px-3.5 py-3"
              >
                <div className="min-w-0">
                  <p className="truncate text-[13px] font-medium text-[#F8FAFC]">
                    {entry.eventType}
                  </p>
                  <p className="mt-0.5 truncate text-[12px] text-[#94A3B8]">
                    {entry.authMethod}
                    {entry.confidenceScore !== null && (
                      <span className="font-mono-tech ml-2 text-[#22D3EE]">
                        {Math.round(entry.confidenceScore * 100)}%
                      </span>
                    )}
                  </p>
                </div>
                <span className="font-mono-tech shrink-0 text-[11px] text-[#94A3B8]">
                  {entry.timestamp}
                </span>
              </li>
            ))}
            {auditLogs.length === 0 && (
              <li className="rounded-xl border border-slate-400/10 bg-[#060B18]/50 px-3.5 py-4 text-center text-[12px] text-[#94A3B8]">
                No backend-confirmed audit events recorded yet.
              </li>
            )}
          </ul>
        </div>
      </div>
    </section>
  );
}
