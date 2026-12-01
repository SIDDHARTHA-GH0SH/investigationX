export type PwaPlatform = 'windows' | 'macos' | 'linux' | 'android' | 'ios' | 'other';

export type SelectablePwaPlatform = 'windows' | 'macos' | 'linux' | 'android' | 'ios';

export type PwaBrowser = 'chrome' | 'edge' | 'safari' | 'firefox' | 'opera' | 'samsung' | 'other';

export type PwaInstallState =
  | 'ready'
  | 'opening'
  | 'cancelled'
  | 'confirmed'
  | 'standalone'
  | 'unavailable';

export interface PwaPlatformOption {
  id: SelectablePwaPlatform;
  label: string;
  tagline: string;
  category: 'desktop' | 'mobile';
}

export interface PwaEnvironment {
  platform: PwaPlatform;
  recommendedPlatform: SelectablePwaPlatform | null;
  browser: PwaBrowser;
  isMobile: boolean;
  isStandalone: boolean;
  isEmbeddedPreview: boolean;
  isSecureContext: boolean;
  detectedLabel: string;
}

export interface NavigatorSnapshot {
  userAgent: string;
  platform?: string;
  maxTouchPoints?: number;
  standalone?: boolean;
}

export const PWA_PLATFORM_OPTIONS: readonly PwaPlatformOption[] = [
  {
    id: 'windows',
    label: 'Windows',
    tagline: 'Windows 10 & 11 desktop app',
    category: 'desktop',
  },
  {
    id: 'macos',
    label: 'macOS',
    tagline: 'Mac desktop & Dock app',
    category: 'desktop',
  },
  {
    id: 'linux',
    label: 'Linux',
    tagline: 'Linux desktop launcher app',
    category: 'desktop',
  },
  {
    id: 'android',
    label: 'Android',
    tagline: 'Home screen & App Drawer',
    category: 'mobile',
  },
  {
    id: 'ios',
    label: 'iPhone & iPad',
    tagline: 'Safari Home Screen app',
    category: 'mobile',
  },
] as const;

export const PLATFORM_DISPLAY_NAMES: Record<SelectablePwaPlatform, string> = {
  windows: 'Windows',
  macos: 'macOS',
  linux: 'Linux',
  android: 'Android',
  ios: 'iPhone & iPad',
};

/**
 * Pure detector for user OS, browser, standalone display mode, secure context,
 * and embedded preview iframe context.
 */
export function detectPwaEnvironment(
  nav: NavigatorSnapshot,
  matchesStandaloneMedia: boolean,
  isEmbeddedPreview = false,
  isSecureContext = true
): PwaEnvironment {
  const ua = (nav.userAgent || '').trim();
  const uaLower = ua.toLowerCase();
  const platformStr = (nav.platform || '').toLowerCase();
  const maxTouchPoints = nav.maxTouchPoints ?? 0;

  const isStandalone = Boolean(matchesStandaloneMedia || nav.standalone === true);

  // Detect iOS / iPadOS (iPadOS 13+ reports Macintosh UA with maxTouchPoints > 1)
  const isIPhoneOrIPod = /iphone|ipod/.test(uaLower);
  const isIPad =
    /ipad/.test(uaLower) ||
    (platformStr === 'macintel' && maxTouchPoints > 1) ||
    (/macintosh/.test(uaLower) && maxTouchPoints > 1);

  let platform: PwaPlatform = 'other';
  if (isIPhoneOrIPod || isIPad) {
    platform = 'ios';
  } else if (/android/.test(uaLower)) {
    platform = 'android';
  } else if (/windows|win32|win64/.test(uaLower) || /win/.test(platformStr)) {
    platform = 'windows';
  } else if (/macintosh|mac os x/.test(uaLower) || /mac/.test(platformStr)) {
    platform = 'macos';
  } else if (/linux|x11/.test(uaLower) || /linux/.test(platformStr)) {
    platform = 'linux';
  }

  let browser: PwaBrowser = 'other';
  if (/edg\/|edga\/|edgios\//.test(uaLower)) {
    browser = 'edge';
  } else if (/samsungbrowser\//.test(uaLower)) {
    browser = 'samsung';
  } else if (/opr\/|opera/.test(uaLower)) {
    browser = 'opera';
  } else if (/firefox\/|fxios\//.test(uaLower)) {
    browser = 'firefox';
  } else if (/crios\/|chrome\//.test(uaLower)) {
    browser = 'chrome';
  } else if (/safari\//.test(uaLower) && !/chrome|crios|android/.test(uaLower)) {
    browser = 'safari';
  }

  const recommendedPlatform: SelectablePwaPlatform | null =
    platform === 'other' ? null : platform;

  const isMobile = platform === 'ios' || platform === 'android';

  const platformNameMap: Record<PwaPlatform, string> = {
    ios: isIPad ? 'iPad' : 'iPhone',
    android: 'Android',
    windows: 'Windows',
    macos: 'macOS',
    linux: 'Linux',
    other: 'your device',
  };

  const browserNameMap: Record<PwaBrowser, string> = {
    chrome: 'Google Chrome',
    edge: 'Microsoft Edge',
    safari: 'Safari',
    firefox: 'Firefox',
    opera: 'Opera',
    samsung: 'Samsung Internet',
    other: 'your browser',
  };

  return {
    platform,
    recommendedPlatform,
    browser,
    isMobile,
    isStandalone,
    isEmbeddedPreview: Boolean(isEmbeddedPreview),
    isSecureContext: Boolean(isSecureContext),
    detectedLabel: `${browserNameMap[browser]} on ${platformNameMap[platform]}`,
  };
}

/**
 * Ensures installation only runs for the operating system matching the active device.
 * If OS detection could not determine the platform ('other'), allows selection cleanly.
 */
export function isPlatformCompatibleWithDevice(
  selected: SelectablePwaPlatform,
  devicePlatform: PwaPlatform
): boolean {
  if (devicePlatform === 'other') {
    return true;
  }
  return selected === devicePlatform;
}

/**
 * Resolves the 6 authoritative PWA installation states without ever faking confirmation.
 */
export function resolvePwaInstallState(input: {
  isStandalone: boolean;
  installedConfirmed: boolean;
  isOpeningPrompt: boolean;
  hasDeferredPrompt: boolean;
  lastOutcome: 'none' | 'cancelled' | 'accepted';
}): PwaInstallState {
  if (input.isStandalone) {
    return 'standalone';
  }
  if (input.installedConfirmed) {
    return 'confirmed';
  }
  if (input.isOpeningPrompt) {
    return 'opening';
  }
  if (input.hasDeferredPrompt) {
    return 'ready';
  }
  if (input.lastOutcome === 'cancelled') {
    return 'cancelled';
  }
  return 'unavailable';
}

/**
 * Resolves the actual published website URL for opening Investigation X
 * outside an embedded preview iframe in a top-level browser tab.
 */
export function getPublishedWebsiteUrl(currentOrigin?: string): string {
  if (currentOrigin && /^https?:\/\//i.test(currentOrigin)) {
    return `${currentOrigin.replace(/\/+$/, '')}/`;
  }
  return '/';
}

/**
 * Minimal browser-specific fallback text shown ONLY when native programmatic
 * installation is genuinely unavailable on the active browser/device.
 */
export function getMinimalFallbackHint(env: PwaEnvironment): string {
  if (env.platform === 'ios') {
    if (env.browser !== 'safari') {
      return 'Open Investigation X in Safari, tap Share, then select Add to Home Screen.';
    }
    return 'Tap the Share button in Safari, then select Add to Home Screen.';
  }
  if (env.browser === 'edge') {
    return 'Open the Edge menu (⋯) → Apps → Install this site as an app.';
  }
  if (env.platform === 'android') {
    return 'Open the browser menu (⋮) → Install app or Add to Home screen.';
  }
  if (env.platform === 'macos' && env.browser === 'safari') {
    return 'In Safari, choose File → Add to Dock to install Investigation X.';
  }
  if (env.browser === 'firefox') {
    return 'Firefox desktop does not support native PWA install dialogs. Open Investigation X in Google Chrome or Microsoft Edge to install.';
  }
  return 'Open Chrome Menu (⋮) → Cast, save and share → Install page as app.';
}
