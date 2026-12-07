import { useEffect } from 'react';
import { AlertTriangle, ArrowLeft } from 'lucide-react';
import { AuditLogView } from '@/components/audit/AuditLogView';
import { AuraVoiceSettings } from '@/components/aura/AuraVoiceSettings';
import { AuraWidget } from '@/components/aura/AuraWidget';
import { LockScreen } from '@/components/auth/LockScreen';
import { VaultDashboard } from '@/components/dashboard/VaultDashboard';
import { Sidebar } from '@/components/layout/Sidebar';
import { TopStatusPill } from '@/components/layout/TopStatusPill';
import { OnboardingWizard } from '@/components/onboarding/OnboardingWizard';
import { SecuritySettings } from '@/components/settings/SecuritySettings';
import { VaultExplorer } from '@/components/vault/VaultExplorer';
import { getVoiceEngine } from '@/services/voiceEngine';
import { useAppStore } from '@/stores/appStore';

export function App() {
  const {
    activeSection,
    invalidRoute,
    isVaultUnlocked,
    showOnboarding,
    hydrateFromBackend,
    setShowOnboarding,
    syncRouteFromHash,
    clearInvalidRoute,
    goBack,
    goForward,
    toggleStealthBlur,
    lockVault,
  } = useAppStore();

  useEffect(() => {
    void hydrateFromBackend();
  }, [hydrateFromBackend]);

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

  if (showOnboarding) {
    return (
      <div className="dt-navy-backdrop min-h-screen">
        <OnboardingWizard onClose={() => setShowOnboarding(false)} />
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

      <AuraWidget />
    </div>
  );
}
export default App;
