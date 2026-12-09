import { create } from 'zustand';
import {
  BackendUnavailableError,
  deleteVaultItem,
  enrollBehavioralModality,
  fetchAuditLogs,
  fetchEnrolledBehavioralModalities,
  fetchVaultItems,
  fetchVaultState,
  importFilesToVault,
  initializeZeroKnowledgeAccount,
  isTauriRuntime,
  MAX_SAFE_VAULT_FILE_BYTES,
  sealVaultSession,
  unlockVaultWithBehavioral,
  unlockVaultWithCredential,
  updateSecurityPreferences,
  type ImportFilePayload,
  type InitAccountPayload,
} from '@/services/tauriIpc';
import {
  VALID_NAV_SECTIONS,
  type AuditEntry,
  type AuraVisualState,
  type BehavioralPreference,
  type NavSection,
  type RhythmicModality,
  type SecurityPosture,
  type UnlockCredentialMethod,
  type VaultItemSummary,
  type VaultStateResponse,
} from '@/types/vault';
import {
  getVoiceEngine,
  loadVoicePreferences,
  saveVoicePreferences,
  type VoicePreferences,
} from '@/services/voiceEngine';
import {
  getSafeGuidanceMessage,
  sanitizeSpokenText,
  type AuraGuidanceEvent,
} from '@/utils/auraGuidance';
import type { BehavioralSamplePayload } from '@/utils/behavioralFeatures';

interface AppState {
  activeSection: NavSection;
  navHistory: NavSection[];
  navIndex: number;
  invalidRoute: string | null;
  sidebarCollapsed: boolean;
  vaultExists: boolean;
  isVaultUnlocked: boolean;
  lockConfirmationFailed: boolean;
  showOnboarding: boolean;
  displayName: string | null;
  emailMasked: string | null;
  totalEncryptedBytes: number;
  failedAttempts: number;
  lockedUntil: string | null;
  stealthBlur: boolean;
  isHydrating: boolean;
  isBusy: boolean;
  actionError: string | null;
  lastNotice: string | null;
  auraState: AuraVisualState;
  auraMessage: string;
  voiceEnabled: boolean;
  voicePrefs: VoicePreferences;
  isSpeaking: boolean;
  captionVisible: boolean;
  activeGuidanceEvent: AuraGuidanceEvent | null;
  posture: SecurityPosture;
  enrolledModalities: string[];
  stepUpPrompt: string | null;
  items: VaultItemSummary[];
  auditLogs: AuditEntry[];

  setActiveSection: (section: NavSection) => void;
  navigateTo: (section: NavSection, options?: { pushHistory?: boolean }) => void;
  goBack: () => void;
  goForward: () => void;
  syncRouteFromHash: (rawHash: string) => void;
  clearInvalidRoute: () => void;
  setShowOnboarding: (show: boolean) => void;
  toggleSidebar: () => void;
  toggleStealthBlur: () => void;
  toggleVoice: () => void;
  updateVoicePreferences: (partial: Partial<VoicePreferences>) => void;
  triggerGuidance: (
    event: AuraGuidanceEvent,
    options?: { forceSpeak?: boolean; state?: AuraVisualState },
  ) => void;
  replayGuidance: () => void;
  dismissCaption: () => void;
  interruptVoice: () => void;
  clearFeedback: () => void;
  setActionError: (message: string) => void;
  setAura: (state: AuraVisualState, message: string) => void;

  hydrateFromBackend: () => Promise<void>;
  createVault: (payload: InitAccountPayload) => Promise<boolean>;
  unlockWithCredential: (method: UnlockCredentialMethod, secret: string) => Promise<boolean>;
  unlockWithBehavioral: (sample: BehavioralSamplePayload) => Promise<boolean>;
  enrollBehavioralSamples: (samples: BehavioralSamplePayload[]) => Promise<boolean>;
  lockVault: () => Promise<void>;
  importFiles: (files: ImportFilePayload[]) => Promise<boolean>;
  removeItem: (itemId: string) => Promise<boolean>;
  saveSecurityPreferences: (
    behavioralPreference: BehavioralPreference,
    rhythmicModality: RhythmicModality,
  ) => Promise<boolean>;
}

const DEFAULT_UNCONFIRMED_POSTURE: SecurityPosture = {
  score: null,
  backendConfirmed: false,
  cipherSuite: 'XChaCha20-Poly1305',
  kdf: 'Argon2id (64 MiB)',
  recoveryVerified: false,
  hardwareSlotBound: false,
  backupPinConfigured: false,
  behavioralPreference: 'both',
  rhythmicModality: 'tap_rhythm',
  runtimeMode: 'web-preview',
};

function applyVaultStateToStore(stateResp: VaultStateResponse): Partial<AppState> {
  return {
    vaultExists: stateResp.vaultExists,
    isVaultUnlocked: stateResp.isUnlocked,
    displayName: stateResp.displayName,
    emailMasked: stateResp.emailMasked,
    totalEncryptedBytes: stateResp.totalEncryptedBytes,
    failedAttempts: stateResp.failedAttempts,
    lockedUntil: stateResp.lockedUntil,
    posture: stateResp.posture,
  };
}

function extractErrorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === 'string') return err;
  return 'Unexpected security backend error.';
}

export const useAppStore = create<AppState>((set, get) => {
  const initialVoicePrefs = loadVoicePreferences();

  const speakSafeCaption = (caption: string, forceSpeak = false) => {
    const engine = getVoiceEngine();
    const prefs = get().voicePrefs;
    // Always stop previous/queued speech first to prevent overlaps
    engine.stop();

    if ((!prefs.enabled && !forceSpeak) || !engine.isAvailable()) {
      set({ isSpeaking: false });
      return;
    }

    const started = engine.speak(caption, {
      rate: prefs.rate,
      volume: prefs.volume,
      voiceURI: prefs.voiceURI,
      onEnd: () => set({ isSpeaking: false }),
      onError: () => set({ isSpeaking: false }),
    });
    set({ isSpeaking: started });
  };

  return {
  activeSection: 'dashboard',
  navHistory: ['dashboard'],
  navIndex: 0,
  invalidRoute: null,
  sidebarCollapsed: false,
  vaultExists: false,
  isVaultUnlocked: !isTauriRuntime(),
  lockConfirmationFailed: false,
  showOnboarding: false,
  displayName: null,
  emailMasked: null,
  totalEncryptedBytes: 0,
  failedAttempts: 0,
  lockedUntil: null,
  stealthBlur: false,
  isHydrating: false,
  isBusy: false,
  actionError: null,
  lastNotice: null,
  auraState: 'idle',
  auraMessage: isTauriRuntime()
    ? 'Connecting to local Rust cryptographic core...'
    : 'Browser preview active. Cryptographic vault actions require the desktop Tauri runtime.',
  voiceEnabled: initialVoicePrefs.enabled,
  voicePrefs: initialVoicePrefs,
  isSpeaking: false,
  captionVisible: true,
  activeGuidanceEvent: null,
  posture: DEFAULT_UNCONFIRMED_POSTURE,
  enrolledModalities: [],
  stepUpPrompt: null,
  items: [],
  auditLogs: [],

  setActiveSection: (section) => {
    get().navigateTo(section);
  },
  navigateTo: (section, options) => {
    getVoiceEngine().stop();
    const pushHistory = options?.pushHistory !== false;
    const { navHistory, navIndex, activeSection } = get();
    let nextHistory = navHistory;
    let nextIndex = navIndex;

    if (pushHistory && section !== activeSection) {
      nextHistory = [...navHistory.slice(0, navIndex + 1), section];
      nextIndex = nextHistory.length - 1;
    }

    if (typeof window !== 'undefined') {
      const targetHash = `#/${section}`;
      if (window.location.hash !== targetHash) {
        window.history.pushState({ section }, '', targetHash);
      }
    }

    const navEventMap: Record<NavSection, AuraGuidanceEvent> = {
      dashboard: 'NAV_DASHBOARD',
      files: 'NAV_FILES',
      photos: 'NAV_PHOTOS',
      folders: 'NAV_FOLDERS',
      settings: 'NAV_SETTINGS',
      aura: 'NAV_AURA',
      audit: 'NAV_AUDIT',
    };

    set({
      activeSection: section,
      navHistory: nextHistory,
      navIndex: nextIndex,
      invalidRoute: null,
      actionError: null,
      lastNotice: null,
      isSpeaking: false,
    });
    if (get().voicePrefs.enabled) {
      get().triggerGuidance(navEventMap[section]);
    }
  },
  goBack: () => {
    const { navHistory, navIndex } = get();
    if (navIndex <= 0) return;
    const targetIndex = navIndex - 1;
    const target = navHistory[targetIndex];
    getVoiceEngine().stop();
    if (typeof window !== 'undefined') {
      window.location.hash = `#/${target}`;
    }
    set({
      activeSection: target,
      navIndex: targetIndex,
      invalidRoute: null,
      actionError: null,
      isSpeaking: false,
    });
  },
  goForward: () => {
    const { navHistory, navIndex } = get();
    if (navIndex >= navHistory.length - 1) return;
    const targetIndex = navIndex + 1;
    const target = navHistory[targetIndex];
    getVoiceEngine().stop();
    if (typeof window !== 'undefined') {
      window.location.hash = `#/${target}`;
    }
    set({
      activeSection: target,
      navIndex: targetIndex,
      invalidRoute: null,
      actionError: null,
      isSpeaking: false,
    });
  },
  syncRouteFromHash: (rawHash) => {
    if (!get().isVaultUnlocked || get().showOnboarding) {
      // Unauthorized/locked sessions cannot navigate into protected vault routes via URL hash
      return;
    }
    const cleaned = rawHash.replace(/^#\/?/, '').trim().toLowerCase();
    if (!cleaned) {
      set({ invalidRoute: null });
      return;
    }
    if ((VALID_NAV_SECTIONS as readonly string[]).includes(cleaned)) {
      const target = cleaned as NavSection;
      if (target !== get().activeSection || get().invalidRoute !== null) {
        get().navigateTo(target, { pushHistory: true });
      }
      return;
    }
    getVoiceEngine().stop();
    set({ invalidRoute: cleaned, isSpeaking: false });
  },
  clearInvalidRoute: () => {
    get().navigateTo('dashboard');
  },
  setShowOnboarding: (showOnboarding) => {
    getVoiceEngine().stop();
    set({ showOnboarding, actionError: null, isSpeaking: false });
  },
  toggleSidebar: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),
  toggleStealthBlur: () => set((s) => ({ stealthBlur: !s.stealthBlur })),
  toggleVoice: () => {
    const nextEnabled = !get().voicePrefs.enabled;
    get().updateVoicePreferences({ enabled: nextEnabled });
  },
  updateVoicePreferences: (partial) => {
    const current = get().voicePrefs;
    const updated: VoicePreferences = {
      enabled: partial.enabled ?? current.enabled,
      rate: partial.rate ?? current.rate,
      volume: partial.volume ?? current.volume,
      voiceURI: partial.voiceURI !== undefined ? partial.voiceURI : current.voiceURI,
    };
    saveVoicePreferences(updated);
    if (!updated.enabled) {
      getVoiceEngine().stop();
    }
    set({
      voicePrefs: updated,
      voiceEnabled: updated.enabled,
      isSpeaking: updated.enabled ? get().isSpeaking : false,
    });
  },
  triggerGuidance: (event, options) => {
    const caption = getSafeGuidanceMessage(event);
    set({
      auraState: options?.state ?? 'idle',
      auraMessage: caption,
      captionVisible: true,
      activeGuidanceEvent: event,
    });
    speakSafeCaption(caption, Boolean(options?.forceSpeak));
  },
  replayGuidance: () => {
    const { activeGuidanceEvent, auraMessage } = get();
    const caption = activeGuidanceEvent
      ? getSafeGuidanceMessage(activeGuidanceEvent)
      : sanitizeSpokenText(auraMessage);
    set({ captionVisible: true, auraMessage: caption });
    speakSafeCaption(caption, get().voicePrefs.enabled);
  },
  dismissCaption: () => {
    getVoiceEngine().stop();
    set({ captionVisible: false, isSpeaking: false });
  },
  interruptVoice: () => {
    getVoiceEngine().stop();
    set({ isSpeaking: false });
  },
  clearFeedback: () => set({ actionError: null, lastNotice: null, stepUpPrompt: null }),
  setActionError: (message) =>
    set({
      actionError: message,
      lastNotice: null,
      auraState: 'retry',
      auraMessage: message,
      captionVisible: true,
    }),
  setAura: (auraState, auraMessage) =>
    set({ auraState, auraMessage, captionVisible: true }),

  hydrateFromBackend: async () => {
    set({ isHydrating: true, actionError: null });
    try {
      const vaultState = await fetchVaultState();
      if (!isTauriRuntime()) {
        set({
          ...applyVaultStateToStore(vaultState),
          isVaultUnlocked: true,
          showOnboarding: false,
          items: [],
          auditLogs: [],
          enrolledModalities: [],
          isHydrating: false,
          auraState: 'idle',
          auraMessage:
            'Browser preview active. Security score and file locking stay unconfirmed without the Rust backend.',
        });
        return;
      }

      if (!vaultState.vaultExists) {
        set({
          ...applyVaultStateToStore(vaultState),
          lockConfirmationFailed: false,
          showOnboarding: true,
          items: [],
          auditLogs: [],
          enrolledModalities: [],
          isHydrating: false,
          auraState: 'idle',
          auraMessage: 'Create your Zero-Knowledge Vault to get started.',
        });
        return;
      }

      const enrolledModalities = await fetchEnrolledBehavioralModalities();

      if (!vaultState.isUnlocked) {
        set({
          ...applyVaultStateToStore(vaultState),
          lockConfirmationFailed: false,
          showOnboarding: false,
          items: [],
          auditLogs: [],
          enrolledModalities,
          isHydrating: false,
          auraState: 'idle',
          auraMessage:
            'Vault sealed. Unlock with your behavioral pattern, Master Password, Backup PIN, or Recovery Key.',
        });
        return;
      }

      const [items, auditLogs] = await Promise.all([
        fetchVaultItems(),
        fetchAuditLogs(),
      ]);

      set({
        ...applyVaultStateToStore(vaultState),
        showOnboarding: false,
        items,
        auditLogs,
        enrolledModalities,
        isHydrating: false,
        auraState: 'success',
        auraMessage: 'Native Rust security core verified and active.',
      });
    } catch (err) {
      set({
        isHydrating: false,
        actionError: extractErrorMessage(err),
        auraState: 'retry',
        auraMessage: 'Unable to verify local vault state.',
      });
    }
  },

  createVault: async (payload) => {
    set({ isBusy: true, actionError: null, lastNotice: null, auraState: 'verifying' });
    try {
      const vaultState = await initializeZeroKnowledgeAccount(payload);
      const [items, auditLogs, enrolledModalities] = await Promise.all([
        fetchVaultItems(),
        fetchAuditLogs(),
        fetchEnrolledBehavioralModalities(),
      ]);
      set({
        ...applyVaultStateToStore(vaultState),
        lockConfirmationFailed: false,
        showOnboarding: false,
        items,
        auditLogs,
        enrolledModalities,
        isBusy: false,
        lastNotice: 'Zero-Knowledge Vault created and sealed via SQLCipher.',
      });
      get().triggerGuidance('VAULT_CREATED', { state: 'success' });
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      set({
        isBusy: false,
        actionError: msg,
        auraState: 'retry',
        auraMessage:
          err instanceof BackendUnavailableError
            ? 'Vault creation requires the Tauri desktop app.'
            : msg,
      });
      return false;
    }
  },

  unlockWithCredential: async (method, secret) => {
    set({
      isBusy: true,
      actionError: null,
      lastNotice: null,
      stepUpPrompt: null,
      auraState: 'verifying',
      auraMessage: 'Verifying key slot locally...',
    });
    try {
      const vaultState = await unlockVaultWithCredential(method, secret);
      const [items, auditLogs, enrolledModalities] = await Promise.all([
        fetchVaultItems(),
        fetchAuditLogs(),
        fetchEnrolledBehavioralModalities(),
      ]);
      set({
        ...applyVaultStateToStore(vaultState),
        lockConfirmationFailed: false,
        items,
        auditLogs,
        enrolledModalities,
        isBusy: false,
        invalidRoute: null,
        lastNotice: 'Vault unlocked by native Rust security core.',
      });
      get().triggerGuidance('VAULT_UNLOCKED', { state: 'success' });
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      if (isTauriRuntime()) {
        try {
          const latest = await fetchVaultState();
          set(applyVaultStateToStore(latest));
        } catch {
          // ignore secondary refresh error
        }
      }
      set({
        isBusy: false,
        actionError: msg,
        auraState: 'retry',
        auraMessage: msg,
      });
      return false;
    }
  },

  unlockWithBehavioral: async (sample) => {
    set({
      isBusy: true,
      actionError: null,
      lastNotice: null,
      stepUpPrompt: null,
      auraState: 'verifying',
      auraMessage: 'Evaluating cancelable behavioral template locally...',
    });
    try {
      const resp = await unlockVaultWithBehavioral(sample);
      if (resp.outcome === 'VERIFIED' && resp.vaultState) {
        const [items, auditLogs, enrolledModalities] = await Promise.all([
          fetchVaultItems(),
          fetchAuditLogs(),
          fetchEnrolledBehavioralModalities(),
        ]);
        set({
          ...applyVaultStateToStore(resp.vaultState),
          lockConfirmationFailed: false,
          items,
          auditLogs,
          enrolledModalities,
          isBusy: false,
          stepUpPrompt: null,
          lastNotice: `Behavioral unlock verified (${Math.round(resp.confidenceScore * 100)}% confidence).`,
          auraState: 'success',
          auraMessage: resp.message,
        });
        return true;
      }

      if (resp.outcome === 'STEP_UP_REQUIRED') {
        set({
          isBusy: false,
          stepUpPrompt: resp.message,
          auraState: 'retry',
          auraMessage: resp.message,
        });
        return false;
      }

      if (isTauriRuntime()) {
        try {
          const latest = await fetchVaultState();
          set(applyVaultStateToStore(latest));
        } catch {
          // ignore secondary refresh error
        }
      }
      set({
        isBusy: false,
        actionError: resp.message,
        auraState: 'retry',
        auraMessage: resp.message,
      });
      return false;
    } catch (err) {
      const msg = extractErrorMessage(err);
      set({
        isBusy: false,
        actionError: msg,
        auraState: 'retry',
        auraMessage: msg,
      });
      return false;
    }
  },

  enrollBehavioralSamples: async (samples) => {
    if (!get().isVaultUnlocked || get().lockConfirmationFailed) {
      const msg = 'Protected operations are disabled until backend session state is verified.';
      set({ actionError: msg, auraState: 'retry', auraMessage: msg });
      return false;
    }
    set({
      isBusy: true,
      actionError: null,
      lastNotice: null,
      auraState: 'verifying',
      auraMessage: 'Sealing cancelable BioHash template inside encrypted SQLCipher...',
    });
    try {
      const res = await enrollBehavioralModality(samples);
      const [enrolledModalities, auditLogs] = await Promise.all([
        fetchEnrolledBehavioralModalities(),
        fetchAuditLogs(),
      ]);
      set({
        enrolledModalities,
        auditLogs,
        isBusy: false,
        lastNotice: `Enrolled ${res.modality} (${Math.round(res.consistencyScore * 100)}% consistency).`,
        auraState: 'success',
        auraMessage: `Enrolled ${res.modality} locally with encrypted cancelable projection.`,
      });
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      set({
        isBusy: false,
        actionError: msg,
        auraState: 'retry',
        auraMessage: msg,
      });
      return false;
    }
  },

  lockVault: async () => {
    // Immediately cancel speech and clear frontend decrypted metadata, notices,
    // and navigation history as soon as locking is requested.
    getVoiceEngine().stop();
    set({
      isBusy: true,
      actionError: null,
      lastNotice: null,
      stepUpPrompt: null,
      activeSection: 'dashboard',
      navHistory: ['dashboard'],
      navIndex: 0,
      invalidRoute: null,
      items: [],
      auditLogs: [],
      isSpeaking: false,
      lockConfirmationFailed: false,
    });
    try {
      await sealVaultSession();
      set({
        isVaultUnlocked: false,
        lockConfirmationFailed: false,
        activeSection: 'dashboard',
        navHistory: ['dashboard'],
        navIndex: 0,
        invalidRoute: null,
        items: [],
        auditLogs: [],
        lastNotice: null,
        stepUpPrompt: null,
        isBusy: false,
        auraState: 'idle',
        auraMessage: getSafeGuidanceMessage('VAULT_LOCKED'),
        captionVisible: true,
        activeGuidanceEvent: 'VAULT_LOCKED',
      });
    } catch (err) {
      const detail = extractErrorMessage(err);
      const failureMessage =
        err instanceof BackendUnavailableError
          ? `Vault lock could not be confirmed: ${detail} Protected operations are blocked.`
          : `Vault lock could not be confirmed by the security backend (${detail}). Protected operations are blocked until lock succeeds.`;
      set({
        lockConfirmationFailed: true,
        isBusy: false,
        actionError: failureMessage,
        lastNotice: null,
        auraState: 'retry',
        auraMessage: failureMessage,
        captionVisible: true,
      });
    }
  },

  importFiles: async (files) => {
    if (!get().isVaultUnlocked || get().lockConfirmationFailed) {
      const msg = 'Protected operations are disabled until backend session state is verified.';
      set({ actionError: msg, auraState: 'retry', auraMessage: msg });
      return false;
    }
    for (const file of files) {
      if (file.bytes.length > MAX_SAFE_VAULT_FILE_BYTES) {
        const msg = `"${file.name}" exceeds the 25 MiB in-memory JSON IPC safety limit for encryption.`;
        set({ actionError: msg, lastNotice: null, auraState: 'retry', auraMessage: msg });
        return false;
      }
    }
    set({
      isBusy: true,
      actionError: null,
      lastNotice: null,
      auraState: 'verifying',
      auraMessage: `Encrypting ${files.length} file(s) with XChaCha20-Poly1305...`,
    });
    try {
      const updatedItems = await importFilesToVault(files);
      const [vaultState, auditLogs] = await Promise.all([
        fetchVaultState(),
        fetchAuditLogs(),
      ]);
      set({
        ...applyVaultStateToStore(vaultState),
        items: updatedItems,
        auditLogs,
        isBusy: false,
        lastNotice: `Encrypted ${files.length} item(s) into the local vault.`,
      });
      get().triggerGuidance('FILE_IMPORT_SUCCESS', { state: 'success' });
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      set({
        isBusy: false,
        actionError: msg,
        auraState: 'retry',
        auraMessage: msg,
      });
      return false;
    }
  },

  removeItem: async (itemId) => {
    if (!get().isVaultUnlocked || get().lockConfirmationFailed) {
      const msg = 'Protected operations are disabled until backend session state is verified.';
      set({ actionError: msg, auraState: 'retry', auraMessage: msg });
      return false;
    }
    set({ isBusy: true, actionError: null, lastNotice: null });
    try {
      await deleteVaultItem(itemId);
      const [vaultState, updatedItems, auditLogs] = await Promise.all([
        fetchVaultState(),
        fetchVaultItems(),
        fetchAuditLogs(),
      ]);
      set({
        ...applyVaultStateToStore(vaultState),
        items: updatedItems,
        auditLogs,
        isBusy: false,
        lastNotice: 'Encrypted item removed from vault.',
        auraState: 'idle',
        auraMessage: 'Encrypted blob removed cleanly.',
      });
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      set({
        isBusy: false,
        actionError: msg,
        auraState: 'retry',
        auraMessage: msg,
      });
      return false;
    }
  },

  saveSecurityPreferences: async (behavioralPreference, rhythmicModality) => {
    if (!get().isVaultUnlocked || get().lockConfirmationFailed) {
      const msg = 'Protected operations are disabled until backend session state is verified.';
      set({ actionError: msg, auraState: 'retry', auraMessage: msg });
      return false;
    }
    set({ isBusy: true, actionError: null, lastNotice: null });
    try {
      const vaultState = await updateSecurityPreferences(
        behavioralPreference,
        rhythmicModality,
      );
      const auditLogs = await fetchAuditLogs();
      set({
        ...applyVaultStateToStore(vaultState),
        auditLogs,
        isBusy: false,
        lastNotice: 'Security preferences saved to encrypted SQLCipher.',
        auraState: 'success',
        auraMessage: 'Security preferences saved locally.',
      });
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      set({
        isBusy: false,
        actionError: msg,
        auraState: 'retry',
        auraMessage: msg,
      });
      return false;
    }
  },
  };
});
