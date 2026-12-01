// Investigation X — Lightweight Zero-Cache PWA Service Worker
// Enables native browser PWA installability without storing any sensitive
// cybersecurity data, passwords, uploaded files, investigation results, or API responses.

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const { request } = event;

  // Never intercept non-GET requests (uploads, submissions, mutations)
  if (request.method !== 'GET') {
    return;
  }

  const url = new URL(request.url);

  // Never intercept cross-origin APIs (XposedOrNot, VirusTotal, OSINT, DNS)
  if (url.origin !== self.location.origin) {
    return;
  }

  // Never intercept same-origin sensitive API or OAuth callback routes
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/auth/')) {
    return;
  }

  // Pure network passthrough — zero Cache Storage writes
  event.respondWith(fetch(request));
});
