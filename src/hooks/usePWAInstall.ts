import { useCallback, useEffect, useMemo, useSyncExternalStore } from 'react';
import {
  detectPwaEnvironment,
  getPublishedWebsiteUrl,
  resolvePwaInstallState,
  type PwaEnvironment,
  type PwaInstallState,
} from '../utils/pwaHelpers';
import {
  closeInstallDialog,
  dismissInstalledSuccess,
  getPwaInstallSnapshot,
  initPwaInstallStore,
  openInstallDialog,
  subscribePwaInstallStore,
  triggerNativeInstallNow,
  type BeforeInstallPromptEvent,
  type TriggerInstallResult,
} from '../utils/pwaInstallStore';

export type { BeforeInstallPromptEvent, TriggerInstallResult };

export interface PWAInstallController {
  installState: PwaInstallState;
  environment: PwaEnvironment;
  isInstalled: boolean;
  canPromptNatively: boolean;
  isOpeningPrompt: boolean;
  dialogOpen: boolean;
  showInstalledSuccess: boolean;
  publishedUrl: string;
  openDialog: () => void;
  closeDialog: () => void;
  installNow: () => TriggerInstallResult;
  dismissInstalledSuccess: () => void;
}

function readIsEmbeddedPreview(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return window.self !== window.top;
  } catch {
    // Cross-origin iframe throws SecurityError when accessing window.top
    return true;
  }
}

/**
 * Shared React hook backed by the centralized PWA installation store.
 * Both the top navigation bar "Install App" button and the hero
 * "Install Investigation X" button share identical state and behavior.
 */
export function usePWAInstall(): PWAInstallController {
  const storeState = useSyncExternalStore(
    subscribePwaInstallStore,
    getPwaInstallSnapshot,
    getPwaInstallSnapshot
  );

  useEffect(() => {
    initPwaInstallStore();
  }, []);

  const environment = useMemo<PwaEnvironment>(() => {
    if (typeof window === 'undefined' || typeof navigator === 'undefined') {
      return detectPwaEnvironment({ userAgent: '' }, false, false, true);
    }
    return detectPwaEnvironment(
      {
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        maxTouchPoints: navigator.maxTouchPoints,
        standalone: (navigator as Navigator & { standalone?: boolean }).standalone,
      },
      storeState.isStandalone,
      readIsEmbeddedPreview(),
      Boolean(window.isSecureContext)
    );
  }, [storeState.isStandalone]);

  const installState = resolvePwaInstallState({
    isStandalone: storeState.isStandalone,
    installedConfirmed: storeState.installedConfirmed,
    isOpeningPrompt: storeState.isOpeningPrompt,
    hasDeferredPrompt: storeState.hasDeferredPrompt,
    lastOutcome: storeState.lastOutcome,
  });

  const publishedUrl = useMemo(() => {
    if (typeof window === 'undefined') return '/';
    return getPublishedWebsiteUrl(window.location.origin);
  }, []);

  const openDialog = useCallback(() => {
    openInstallDialog();
  }, []);

  const closeDialog = useCallback(() => {
    closeInstallDialog();
  }, []);

  const installNow = useCallback(() => {
    return triggerNativeInstallNow();
  }, []);

  const handleDismissSuccess = useCallback(() => {
    dismissInstalledSuccess();
  }, []);

  return {
    installState,
    environment,
    isInstalled: installState === 'standalone' || installState === 'confirmed',
    canPromptNatively: installState === 'ready',
    isOpeningPrompt: installState === 'opening',
    dialogOpen: storeState.dialogOpen,
    showInstalledSuccess: storeState.showInstalledSuccess,
    publishedUrl,
    openDialog,
    closeDialog,
    installNow,
    dismissInstalledSuccess: handleDismissSuccess,
  };
}
