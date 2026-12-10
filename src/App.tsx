import { useEffect } from 'react';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { AlertTriangle, ArrowLeft, Lock, RefreshCw, ShieldAlert } from 'lucide-react';
import { AuditLogView } from '@/components/audit/AuditLogView';
import { AuraVoiceSettings } from '@/components/aura/AuraVoiceSettings';
import { AuraWidget } from '@/components/aura/AuraWidget';
import { LockScreen } from '@/components/auth/LockScreen';
import { VaultDashboard } from '@/components/dashboard/VaultDashboard';
import { Sidebar } from '@/components/layout/Sidebar';
import { TopStatusPill } from '@/components/layout/TopStatusPill';
import { OnboardingWizard } from '@/components/onboarding/OnboardingWizard';
import { SecuritySettings } from '@/components/settings/SecuritySettings';
import { SecureMediaViewer } from '@/components/vault/SecureMediaViewer';
import { VaultExplorer } from '@/components/vault/VaultExplorer';
import { isTauriRuntime } from '@/services/tauriIpc';
import { getVoiceEngine } from '@/services/voiceEngine';
import { useAppStore } from '@/stores/appStore';

export function App() {
  const {
    activeSection,
    invalidRoute,
    isVaultUnlocked,
    lockConfirmationFailed,
    idleTimeoutMinutes,
    externalPreviewOpen,
    externalPreviewNonce,
    actionError,
    isBusy,
    showOnboarding,
    hydrateFromBackend,
    setShowOnboarding,
    syncRouteFromHash,
    clearInvalidRoute,
    goBack,
    goForward,
    toggleStealthBlur,
    lockVault,
    notifyPendingDtvRequest,
    closeExternalPreview,
  } = useAppStore();

  useEffect(() => {
    void hydrateFromBackend();
  }, [hydrateFromBackend]);

  // Listen for warm-launch `.dtv` file open events from Tauri single-instance plugin
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let active = true;
    let unlisten: UnlistenFn | undefined;
    try {
      void listen('dtv-open-requested', () => {
        if (active) {
          notifyPendingDtvRequest();
        }
      })
        .then((fn) => {
          if (active) {
            unlisten = fn;
          } else {
            fn();
          }
        })
        .catch(() => {
          // Ignore in partial test mocks without Tauri event internals
        });
    } catch {
      // Ignore in partial test mocks
    }
    return () => {
      active = false;
      unlisten?.();
    };
  }, [notifyPendingDtvRequest]);

  useEffect(() => {
    const handleHashOrPop = () => {
      syncRouteFromHash(window.location.hash);
    };
    handleHashOrPop();
    window.addEventListener('hashchange', handleHashOrPop);
    window.addEventListener('popstate', handleHashOrPop);
    return () => {
      window.removeEventListener('hashchange', handleHashOrPop);
      window.removeEventListener('popstate', handleHashOrPop);
    };
  }, [syncRouteFromHash]);

  useEffect(() => {
    const stopOnUnload = () => getVoiceEngine().stop();
    window.addEventListener('beforeunload', stopOnUnload);
    return () => {
      window.removeEventListener('beforeunload', stopOnUnload);
      getVoiceEngine().stop();
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.key.toLowerCase() === 'h') {
        e.preventDefault();
        toggleStealthBlur();
      } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        void lockVault();
      } else if (e.altKey && e.key === 'ArrowLeft') {
        e.preventDefault();
        goBack();
      } else if (e.altKey && e.key === 'ArrowRight') {
        e.preventDefault();
        goForward();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [toggleStealthBlur, lockVault, goBack, goForward]);

  // Single authoritative idle auto-lock watcher when vault is unlocked
  useEffect(() => {
    if (
      !isVaultUnlocked ||
      lockConfirmationFailed ||
      showOnboarding ||
      idleTimeoutMinutes <= 0
    ) {
      return;
    }

    const timeoutMs = idleTimeoutMinutes * 60_000;
    let timerId: number | undefined;

    const resetTimer = () => {
      if (timerId !== undefined) {
        window.clearTimeout(timerId);
      }
      timerId = window.setTimeout(() => {
        void lockVault({ reason: 'idle' });
      }, timeoutMs);
    };

    const events: Array<keyof WindowEventMap> = [
      'pointerdown',
      'keydown',
      'mousemove',
      'touchstart',
      'focus',
    ];
    for (const evt of events) {
      window.addEventListener(evt, resetTimer, { passive: true });
    }
    resetTimer();

    return () => {
      if (timerId !== undefined) {
        window.clearTimeout(timerId);
      }
      for (const evt of events) {
        window.removeEventListener(evt, resetTimer);
      }
    };
  }, [
    isVaultUnlocked,
    lockConfirmationFailed,
    showOnboarding,
    idleTimeoutMinutes,
    lockVault,
  ]);

  if (showOnboarding) {
    return (
      <div className="dt-navy-backdrop min-h-screen">
        <OnboardingWizard onClose={() => setShowOnboarding(false)} />
        <AuraWidget />
      </div>
    );
  }

  if (lockConfirmationFailed) {
    return (
      <div className="dt-navy-backdrop flex min-h-screen items-center justify-center px-6 text-[#F8FAFC]">
        <section
          role="alert"
          aria-label="Lock Confirmation Required"
          className="dt-card w-full max-w-lg rounded-2xl border-[#EF4444]/40 p-7"
        >
          <div className="flex items-center gap-3">
            <div className="dt-icon-glow flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#EF4444]/40 bg-[#EF4444]/15 text-[#EF4444]">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <div>
              <h1 className="font-heading text-[20px] font-semibold text-[#F8FAFC]">
                Vault Lock Not Confirmed
              </h1>
              <p className="text-[12px] text-[#FCA5A5]">
                Fail-closed safeguard active — protected operations disabled
              </p>
            </div>
          </div>

          <p className="mt-4 text-[13px] leading-relaxed text-[#CBD5E1]">
            {actionError ||
              'The security backend did not confirm session lock. Decrypted items, viewer state, and speech have been cleared from the interface, and vault operations remain blocked until lock is verified.'}
          </p>

          <div className="mt-6 flex flex-wrap gap-3">
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void lockVault()}
              className="dt-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-[13px] font-medium disabled:opacity-60"
            >
              <Lock className="h-4 w-4" />
              <span>Retry Backend Lock</span>
            </button>
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void hydrateFromBackend()}
              className="dt-btn-glass inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-[13px] font-medium disabled:opacity-60"
            >
              <RefreshCw className="h-4 w-4 text-[#22D3EE]" />
              <span>Verify Backend Session</span>
            </button>
          </div>
        </section>
        <AuraWidget />
      </div>
    );
  }

  if (!isVaultUnlocked) {
    return (
      <>
        <LockScreen />
        <AuraWidget />
      </>
    );
  }

  return (
    <div className="dt-navy-backdrop flex min-h-screen text-[#F8FAFC]">
      <Sidebar />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopStatusPill />

        <main className="flex-1 overflow-y-auto">
          {invalidRoute ? (
            <section
              aria-label="Route Not Found"
              className="flex flex-col items-center justify-center px-6 py-16 text-center"
            >
              <div className="dt-card max-w-md rounded-2xl p-7">
                <AlertTriangle className="mx-auto h-9 w-9 text-[#F59E0B]" />
                <h1 className="font-heading mt-4 text-[20px] font-semibold text-[#F8FAFC]">
                  Unknown Route
                </h1>
                <p className="mt-1.5 text-[13px] text-[#CBD5E1]">
                  The requested section{' '}
                  <span className="font-mono-tech text-[#22D3EE]">#{invalidRoute}</span> does
                  not exist.
                </p>
                <button
                  type="button"
                  onClick={clearInvalidRoute}
                  className="dt-btn-primary mt-5 inline-flex items-center gap-2 rounded-xl px-4 py-2 text-[13px] font-medium"
                >
                  <ArrowLeft className="h-4 w-4" />
                  <span>Return to Dashboard</span>
                </button>
              </div>
            </section>
          ) : (
            <>
              {activeSection === 'dashboard' && <VaultDashboard />}
              {activeSection === 'files' && (
                <VaultExplorer filter="all" title="All Protected Files" />
              )}
              {activeSection === 'photos' && (
                <VaultExplorer filter="photo" title="Encrypted Photos" />
              )}
              {activeSection === 'folders' && (
                <VaultExplorer filter="folder" title="Locked Folders" />
              )}
              {activeSection === 'settings' && (
                <SecuritySettings
                  onLaunchOnboardingTest={() => setShowOnboarding(true)}
                />
              )}
              {activeSection === 'aura' && <AuraVoiceSettings />}
              {activeSection === 'audit' && <AuditLogView />}
            </>
          )}
        </main>
      </div>

      {externalPreviewOpen && (
        <SecureMediaViewer
          items={[
            {
              id: '__pending_dtv__',
              name: 'Protected .dtv File',
              mediaType: 'document',
              sizeBytes: 0,
              lockedAt: '',
              encryptedBlobId: 'dtv',
            },
          ]}
          initialItemId="__pending_dtv__"
          externalDtvMode
          requestNonce={externalPreviewNonce}
          onClose={closeExternalPreview}
        />
      )}

      <AuraWidget />
    </div>
  );
}
export default App;
