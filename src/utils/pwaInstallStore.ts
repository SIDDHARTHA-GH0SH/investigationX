export interface BeforeInstallPromptEvent extends Event {
  readonly platforms: string[];
  readonly userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
  prompt: () => Promise<void>;
}

declare global {
  interface Window {
    __IX_DEFERRED_INSTALL_PROMPT__?: BeforeInstallPromptEvent | null;
    __IX_APP_INSTALLED__?: boolean;
  }
}

export interface PwaInstallStoreSnapshot {
  hasDeferredPrompt: boolean;
  isStandalone: boolean;
  installedConfirmed: boolean;
  isOpeningPrompt: boolean;
  lastOutcome: 'none' | 'cancelled' | 'accepted';
  showInstalledSuccess: boolean;
  dialogOpen: boolean;
}

export type TriggerInstallResult = 'prompted' | 'unavailable' | 'already-installed' | 'busy';

type StoreListener = () => void;

const listeners = new Set<StoreListener>();

let initialized = false;
let deferredPrompt: BeforeInstallPromptEvent | null = null;
let successTimer: ReturnType<typeof setTimeout> | null = null;
let notifiedSuccessOnce = false;

let snapshot: PwaInstallStoreSnapshot = {
  hasDeferredPrompt: false,
  isStandalone: false,
  installedConfirmed: false,
  isOpeningPrompt: false,
  lastOutcome: 'none',
  showInstalledSuccess: false,
  dialogOpen: false,
};

function readStandaloneDisplayMode(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    const standaloneMql = window.matchMedia?.('(display-mode: standalone)')?.matches ?? false;
    const minimalUiMql = window.matchMedia?.('(display-mode: minimal-ui)')?.matches ?? false;
    const iosStandalone =
      (window.navigator as Navigator & { standalone?: boolean }).standalone === true;
    return standaloneMql || minimalUiMql || iosStandalone;
  } catch {
    return false;
  }
}

function updateSnapshot(patch: Partial<PwaInstallStoreSnapshot>): void {
  const next: PwaInstallStoreSnapshot = { ...snapshot, ...patch };
  const changed =
    next.hasDeferredPrompt !== snapshot.hasDeferredPrompt ||
    next.isStandalone !== snapshot.isStandalone ||
    next.installedConfirmed !== snapshot.installedConfirmed ||
    next.isOpeningPrompt !== snapshot.isOpeningPrompt ||
    next.lastOutcome !== snapshot.lastOutcome ||
    next.showInstalledSuccess !== snapshot.showInstalledSuccess ||
    next.dialogOpen !== snapshot.dialogOpen;

  if (!changed) return;
  snapshot = next;
  listeners.forEach((listener) => listener());
}

function markConfirmedInstallation(): void {
  deferredPrompt = null;
  if (typeof window !== 'undefined') {
    window.__IX_DEFERRED_INSTALL_PROMPT__ = null;
    window.__IX_APP_INSTALLED__ = true;
  }

  const shouldShowToast = !notifiedSuccessOnce;
  notifiedSuccessOnce = true;

  updateSnapshot({
    hasDeferredPrompt: false,
    installedConfirmed: true,
    isOpeningPrompt: false,
    lastOutcome: 'accepted',
    dialogOpen: false,
    showInstalledSuccess: shouldShowToast ? true : snapshot.showInstalledSuccess,
  });

  if (shouldShowToast) {
    if (successTimer) {
      clearTimeout(successTimer);
    }
    successTimer = setTimeout(() => {
      updateSnapshot({ showInstalledSuccess: false });
    }, 8000);
  }
}

function capturePromptEvent(event: BeforeInstallPromptEvent | null | undefined): void {
  if (!event || typeof event.prompt !== 'function') return;
  deferredPrompt = event;
  if (typeof window !== 'undefined') {
    window.__IX_DEFERRED_INSTALL_PROMPT__ = event;
  }
  updateSnapshot({
    hasDeferredPrompt: true,
    // Reset cancelled flag once the browser offers a fresh prompt
    lastOutcome: snapshot.lastOutcome === 'cancelled' ? 'none' : snapshot.lastOutcome,
  });
}

/**
 * Initializes global browser PWA event listeners once at application boot.
 * Preserves the captured beforeinstallprompt event across all React renders
 * and internal tool route switches.
 */
export function initPwaInstallStore(): void {
  if (typeof window === 'undefined') return;

  // Always sync standalone state & any pre-React captured event
  const isStandalone = readStandaloneDisplayMode();
  if (window.__IX_APP_INSTALLED__) {
    markConfirmedInstallation();
  } else if (window.__IX_DEFERRED_INSTALL_PROMPT__) {
    capturePromptEvent(window.__IX_DEFERRED_INSTALL_PROMPT__);
  }

  if (isStandalone !== snapshot.isStandalone) {
    updateSnapshot({
      isStandalone,
      dialogOpen: isStandalone ? false : snapshot.dialogOpen,
    });
  }

  if (initialized) return;
  initialized = true;

  const handleBeforeInstallPrompt = (event: Event) => {
    event.preventDefault();
    capturePromptEvent(event as BeforeInstallPromptEvent);
  };

  const handlePromptCaptured = () => {
    if (window.__IX_DEFERRED_INSTALL_PROMPT__) {
      capturePromptEvent(window.__IX_DEFERRED_INSTALL_PROMPT__);
    }
  };

  const handleAppInstalled = () => {
    markConfirmedInstallation();
  };

  const syncStandalone = () => {
    const standaloneNow = readStandaloneDisplayMode();
    updateSnapshot({
      isStandalone: standaloneNow,
      dialogOpen: standaloneNow ? false : snapshot.dialogOpen,
    });
  };

  window.addEventListener('beforeinstallprompt', handleBeforeInstallPrompt);
  window.addEventListener('ix:pwa-prompt-captured', handlePromptCaptured);
  window.addEventListener('appinstalled', handleAppInstalled);
  window.addEventListener('ix:pwa-app-installed', handleAppInstalled);

  const standaloneMql = window.matchMedia?.('(display-mode: standalone)');
  standaloneMql?.addEventListener?.('change', syncStandalone);
}

export function subscribePwaInstallStore(listener: StoreListener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getPwaInstallSnapshot(): PwaInstallStoreSnapshot {
  return snapshot;
}

export function openInstallDialog(): void {
  if (snapshot.isStandalone || snapshot.installedConfirmed) return;
  updateSnapshot({ dialogOpen: true });
}

export function closeInstallDialog(): void {
  updateSnapshot({ dialogOpen: false });
}

export function dismissInstalledSuccess(): void {
  if (successTimer) {
    clearTimeout(successTimer);
    successTimer = null;
  }
  updateSnapshot({ showInstalledSuccess: false });
}

/**
 * Triggers the genuine browser PWA installation dialog synchronously from a
 * direct user click handler so browser user-activation is never lost.
 */
export function triggerNativeInstallNow(): TriggerInstallResult {
  if (snapshot.isStandalone || snapshot.installedConfirmed) {
    return 'already-installed';
  }
  if (snapshot.isOpeningPrompt) {
    return 'busy';
  }

  const promptEvent =
    deferredPrompt ??
    (typeof window !== 'undefined' ? window.__IX_DEFERRED_INSTALL_PROMPT__ ?? null : null);

  if (!promptEvent || typeof promptEvent.prompt !== 'function') {
    updateSnapshot({ hasDeferredPrompt: false });
    return 'unavailable';
  }

  // Clear saved prompt immediately before invoking so a single-use event is never reused
  deferredPrompt = null;
  if (typeof window !== 'undefined') {
    window.__IX_DEFERRED_INSTALL_PROMPT__ = null;
  }

  updateSnapshot({
    hasDeferredPrompt: false,
    isOpeningPrompt: true,
    lastOutcome: 'none',
  });

  try {
    // CRITICAL: invoke prompt() synchronously inside the click call stack
    const promptCall = promptEvent.prompt();

    Promise.resolve(promptCall)
      .then(() => promptEvent.userChoice)
      .then((choice) => {
        if (choice?.outcome === 'accepted') {
          markConfirmedInstallation();
        } else {
          // User dismissed or cancelled: never simulate or claim success
          updateSnapshot({
            isOpeningPrompt: false,
            lastOutcome: 'cancelled',
          });
        }
      })
      .catch(() => {
        updateSnapshot({
          isOpeningPrompt: false,
          lastOutcome: 'cancelled',
        });
      });

    return 'prompted';
  } catch {
    updateSnapshot({
      isOpeningPrompt: false,
      hasDeferredPrompt: false,
    });
    return 'unavailable';
  }
}
