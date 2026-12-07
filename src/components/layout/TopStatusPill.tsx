import { ArrowLeft, ArrowRight, Eye, EyeOff, Lock, Shield, ShieldAlert } from 'lucide-react';
import { useAppStore } from '@/stores/appStore';

export function TopStatusPill() {
  const {
    posture,
    stealthBlur,
    isBusy,
    navHistory,
    navIndex,
    goBack,
    goForward,
    toggleStealthBlur,
    lockVault,
  } = useAppStore();

  const backendVerified = posture.backendConfirmed;
  const canGoBack = navIndex > 0;
  const canGoForward = navIndex < navHistory.length - 1;

  return (
    <header className="flex flex-wrap items-center justify-between gap-3 px-6 pt-5 pb-2">
      <div className="flex flex-wrap items-center gap-2.5">
        {/* Back / Forward Navigation Controls */}
        <div
          className="inline-flex items-center gap-1 rounded-full border border-[rgba(99,102,241,0.22)] bg-[#0C1428]/90 p-1 backdrop-blur-md"
          role="group"
          aria-label="History Navigation"
        >
          <button
            type="button"
            disabled={!canGoBack}
            onClick={goBack}
            aria-label="Go back"
            title="Back (Alt+Left)"
            className="rounded-full p-1.5 text-[#CBD5E1] transition-colors hover:bg-[#121C36] hover:text-[#22D3EE] disabled:opacity-35"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            disabled={!canGoForward}
            onClick={goForward}
            aria-label="Go forward"
            title="Forward (Alt+Right)"
            className="rounded-full p-1.5 text-[#CBD5E1] transition-colors hover:bg-[#121C36] hover:text-[#22D3EE] disabled:opacity-35"
          >
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* Status Pill */}
        <div className="inline-flex items-center gap-3 rounded-full border border-[rgba(99,102,241,0.28)] bg-[#0C1428]/90 px-4 py-1.5 shadow-[0_0_20px_rgba(59,130,246,0.1)] backdrop-blur-md">
          <span className="flex h-2.5 w-2.5 items-center justify-center">
            <span
              className={`h-2 w-2 rounded-full ${
                backendVerified
                  ? 'bg-[#10B981] shadow-[0_0_10px_#10B981]'
                  : 'bg-[#F59E0B] shadow-[0_0_10px_#F59E0B]'
              }`}
            />
          </span>
          <span className="text-[12px] font-medium text-[#F8FAFC]">
            {backendVerified ? 'Vault Unlocked' : 'UI Preview Mode'}
          </span>
          <span className="text-slate-600">•</span>
          <span className="font-mono-tech flex items-center gap-1.5 text-[11px] font-medium text-[#22D3EE]">
            {backendVerified ? (
              <Shield className="h-3.5 w-3.5" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 text-[#F59E0B]" />
            )}
            {backendVerified ? posture.cipherSuite : 'Backend Disconnected'}
          </span>
          <span className="hidden rounded-full border border-[#8B5CF6]/30 bg-[#8B5CF6]/10 px-2 py-0.5 text-[10px] font-medium text-[#CBD5E1] sm:inline-block">
            {posture.runtimeMode === 'tauri-native' ? 'Native Rust Core' : 'Browser Preview'}
          </span>
        </div>
      </div>

      {/* Quick Safeguard Actions */}
      <div className="flex items-center gap-2.5">
        <button
          type="button"
          onClick={toggleStealthBlur}
          className={`dt-btn-glass inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-[13px] font-medium ${
            stealthBlur ? 'border-[#22D3EE]/50 text-[#22D3EE]' : ''
          }`}
          title="Toggle Stealth Privacy Blur (Ctrl+H)"
        >
          {stealthBlur ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          <span>{stealthBlur ? 'Stealth On' : 'Stealth Blur'}</span>
        </button>

        <button
          type="button"
          disabled={isBusy}
          onClick={() => void lockVault()}
          className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-[13px] font-medium disabled:opacity-60"
        >
          <Lock className="h-4 w-4" />
          <span>Quick Lock</span>
        </button>
      </div>
    </header>
  );
}
