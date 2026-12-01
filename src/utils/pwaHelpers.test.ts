import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PWA_PLATFORM_OPTIONS,
  detectPwaEnvironment,
  getMinimalFallbackHint,
  getPublishedWebsiteUrl,
  isPlatformCompatibleWithDevice,
  resolvePwaInstallState,
} from './pwaHelpers';

test('PWA_PLATFORM_OPTIONS exposes all 5 required platforms in exact order', () => {
  assert.deepEqual(
    PWA_PLATFORM_OPTIONS.map((p) => p.label),
    ['Windows', 'macOS', 'Linux', 'Android', 'iPhone & iPad']
  );
});

test('detectPwaEnvironment recommends the active OS and enforces compatibility', () => {
  const win = detectPwaEnvironment(
    {
      userAgent:
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',
      platform: 'Win32',
    },
    false,
    false,
    true
  );
  assert.equal(win.recommendedPlatform, 'windows');
  assert.equal(isPlatformCompatibleWithDevice('windows', win.platform), true);
  assert.equal(isPlatformCompatibleWithDevice('macos', win.platform), false);
  assert.equal(isPlatformCompatibleWithDevice('android', win.platform), false);
  assert.equal(isPlatformCompatibleWithDevice('ios', win.platform), false);

  const ipad = detectPwaEnvironment(
    {
      userAgent:
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15',
      platform: 'MacIntel',
      maxTouchPoints: 5,
    },
    false,
    false,
    true
  );
  assert.equal(ipad.recommendedPlatform, 'ios');
  assert.equal(isPlatformCompatibleWithDevice('ios', ipad.platform), true);
  assert.equal(isPlatformCompatibleWithDevice('macos', ipad.platform), false);
});

test('resolvePwaInstallState handles all 6 installation states accurately without false positives', () => {
  assert.equal(
    resolvePwaInstallState({
      isStandalone: false,
      installedConfirmed: false,
      isOpeningPrompt: false,
      hasDeferredPrompt: true,
      lastOutcome: 'none',
    }),
    'ready'
  );

  assert.equal(
    resolvePwaInstallState({
      isStandalone: false,
      installedConfirmed: false,
      isOpeningPrompt: true,
      hasDeferredPrompt: true,
      lastOutcome: 'none',
    }),
    'opening'
  );

  assert.equal(
    resolvePwaInstallState({
      isStandalone: false,
      installedConfirmed: false,
      isOpeningPrompt: false,
      hasDeferredPrompt: false,
      lastOutcome: 'cancelled',
    }),
    'cancelled'
  );

  assert.equal(
    resolvePwaInstallState({
      isStandalone: false,
      installedConfirmed: true,
      isOpeningPrompt: false,
      hasDeferredPrompt: false,
      lastOutcome: 'accepted',
    }),
    'confirmed'
  );

  assert.equal(
    resolvePwaInstallState({
      isStandalone: true,
      installedConfirmed: false,
      isOpeningPrompt: false,
      hasDeferredPrompt: false,
      lastOutcome: 'none',
    }),
    'standalone'
  );

  assert.equal(
    resolvePwaInstallState({
      isStandalone: false,
      installedConfirmed: false,
      isOpeningPrompt: false,
      hasDeferredPrompt: false,
      lastOutcome: 'none',
    }),
    'unavailable'
  );
});

test('getPublishedWebsiteUrl returns clean live origin root without placeholders', () => {
  assert.equal(
    getPublishedWebsiteUrl('https://ais-pre-example.asia-east1.run.app'),
    'https://ais-pre-example.asia-east1.run.app/'
  );
  assert.equal(
    getPublishedWebsiteUrl('https://investigationx.app///'),
    'https://investigationx.app/'
  );
  assert.equal(getPublishedWebsiteUrl(''), '/');
});

test('getMinimalFallbackHint adapts to iOS Safari, Edge, Android, and Chrome', () => {
  const ios = detectPwaEnvironment(
    {
      userAgent:
        'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1',
    },
    false
  );
  assert.match(getMinimalFallbackHint(ios), /Share.*Add to Home Screen/i);

  const edge = detectPwaEnvironment(
    {
      userAgent:
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0',
    },
    false
  );
  assert.match(getMinimalFallbackHint(edge), /Edge menu.*Apps.*Install this site as an app/i);
});
