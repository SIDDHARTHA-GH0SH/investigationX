import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const VT_BASE_URL = 'https://www.virustotal.com/api/v3';
const VT_PER_MINUTE_LIMIT = 4;
const VT_DAILY_LIMIT = 500;

// In-memory sliding-window quota tracker for VirusTotal free-tier rate limits
const minuteTimestamps: number[] = [];
let dailyCounter = 0;
let dailyResetDay = new Date().toISOString().slice(0, 10);

function getVtApiKey(): string {
  return (process.env.VIRUSTOTAL_API_KEY || '').trim();
}

function pruneQuota(now = Date.now()) {
  const today = new Date(now).toISOString().slice(0, 10);
  if (today !== dailyResetDay) {
    dailyResetDay = today;
    dailyCounter = 0;
  }
  const cutoff = now - 60_000;
  while (minuteTimestamps.length > 0 && minuteTimestamps[0] < cutoff) {
    minuteTimestamps.shift();
  }
}

function getQuotaSnapshot() {
  const now = Date.now();
  pruneQuota(now);
  const usedInMinute = minuteTimestamps.length;
  const remainingInMinute = Math.max(0, VT_PER_MINUTE_LIMIT - usedInMinute);
  const resetInSec =
    usedInMinute >= VT_PER_MINUTE_LIMIT && minuteTimestamps.length > 0
      ? Math.max(1, Math.ceil((minuteTimestamps[0] + 60_000 - now) / 1000))
      : 0;
  return {
    perMinuteLimit: VT_PER_MINUTE_LIMIT,
    remainingInMinute,
    resetInSec,
    dailyUsed: dailyCounter,
    dailyLimit: VT_DAILY_LIMIT,
  };
}

function consumeQuotaOrReject(res: Response): boolean {
  const now = Date.now();
  pruneQuota(now);
  if (dailyCounter >= VT_DAILY_LIMIT) {
    res.status(429).json({
      error: 'rate_limited',
      message: 'VirusTotal free-tier daily quota reached (500 requests/day). Local forensic analysis remains active.',
      retryAfterSec: 60,
      quota: getQuotaSnapshot(),
    });
    return false;
  }
  if (minuteTimestamps.length >= VT_PER_MINUTE_LIMIT) {
    const waitSec = Math.max(1, Math.ceil((minuteTimestamps[0] + 60_000 - now) / 1000));
    res.status(429).json({
      error: 'rate_limited',
      message: `VirusTotal free-tier rate limit reached (4 req/min)—retrying in ${Math.min(15, waitSec)}s.`,
      retryAfterSec: Math.min(15, waitSec),
      quota: getQuotaSnapshot(),
    });
    return false;
  }
  minuteTimestamps.push(now);
  dailyCounter += 1;
  return true;
}

function requireConfiguredKey(res: Response): string | null {
  const apiKey = getVtApiKey();
  if (!apiKey) {
    res.status(503).json({
      error: 'vt_not_configured',
      message:
        'VirusTotal API key is not configured on the server. Add VIRUSTOTAL_API_KEY in Settings -> Secrets to enable live 70+ vendor lookups.',
      quota: getQuotaSnapshot(),
    });
    return null;
  }
  return apiKey;
}

const URL_ID_RE = /^[A-Za-z0-9_-]{4,2048}$/;
const SHA256_RE = /^[a-fA-F0-9]{64}$/;
const ANALYSIS_ID_RE = /^[A-Za-z0-9_=-]{6,256}$/;
const DOMAIN_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_RE = /^(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}$|^::1$/;

async function forwardVtJson(
  upstreamPath: string,
  init: RequestInit,
  apiKey: string,
  res: Response
) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 20_000);

  try {
    const headers = new Headers(init.headers);
    headers.set('x-apikey', apiKey);
    headers.set('Accept', 'application/json');

    const upstream = await fetch(`${VT_BASE_URL}${upstreamPath}`, {
      ...init,
      headers,
      signal: controller.signal,
    });

    const quota = getQuotaSnapshot();

    if (upstream.status === 429) {
      res.status(429).json({
        error: 'rate_limited',
        message: 'VirusTotal free-tier rate limit reached (4 req/min)—retrying in 15s.',
        retryAfterSec: 15,
        quota,
      });
      return;
    }

    const contentType = upstream.headers.get('content-type') || '';
    const body = contentType.includes('application/json')
      ? await upstream.json()
      : { message: await upstream.text() };

    if (!upstream.ok) {
      res.status(upstream.status).json({
        error: upstream.status === 404 ? 'not_found' : 'upstream_error',
        status: upstream.status,
        details: body,
        quota,
      });
      return;
    }

    res.status(200).json({ ...body, _quota: quota });
  } catch (err) {
    const isAbort = err instanceof Error && err.name === 'AbortError';
    res.status(502).json({
      error: isAbort ? 'timeout' : 'network_error',
      message: isAbort
        ? 'VirusTotal request timed out. Local static heuristics remain available.'
        : 'Unable to reach VirusTotal API right now. Local static heuristics remain available.',
      quota: getQuotaSnapshot(),
    });
  } finally {
    clearTimeout(timeout);
  }
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  // Defense-in-depth: never allow browser, SW, or proxy caching on sensitive API or auth endpoints
  app.use(['/api', '/auth'], (_req: Request, res: Response, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    next();
  });

  // Ensure PWA manifest and zero-cache service worker always send spec-compliant headers
  app.use((req: Request, res: Response, next) => {
    if (req.path === '/sw.js') {
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.setHeader('Service-Worker-Allowed', '/');
    } else if (req.path === '/site.webmanifest') {
      res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
    }
    next();
  });

  // 1. Server-side VirusTotal Engine Status & Quota (never exposes secrets)
  app.get('/api/vt/status', (_req: Request, res: Response) => {
    res.json({
      configured: Boolean(getVtApiKey()),
      quota: getQuotaSnapshot(),
    });
  });

  // 2. GET /api/vt/urls/:urlId — Quota-smart instant URL report lookup
  app.get('/api/vt/urls/:urlId', async (req: Request, res: Response) => {
    const urlId = String(req.params.urlId || '');
    if (!URL_ID_RE.test(urlId)) {
      res.status(400).json({ error: 'invalid_url_id', message: 'Invalid VirusTotal URL identifier.' });
      return;
    }
    const apiKey = requireConfiguredKey(res);
    if (!apiKey) return;
    if (!consumeQuotaOrReject(res)) return;
    await forwardVtJson(`/urls/${encodeURIComponent(urlId)}`, { method: 'GET' }, apiKey, res);
  });

  // 3. POST /api/vt/urls — Submit unknown URL to VirusTotal v3
  app.post('/api/vt/urls', async (req: Request, res: Response) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!rawUrl || rawUrl.length > 2048) {
      res.status(400).json({ error: 'invalid_url', message: 'Provide a valid HTTP/HTTPS URL.' });
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      res.status(400).json({ error: 'invalid_url', message: 'Malformed URL format.' });
      return;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      res.status(400).json({ error: 'invalid_scheme', message: 'Only http:// and https:// URLs are supported.' });
      return;
    }

    const apiKey = requireConfiguredKey(res);
    if (!apiKey) return;
    if (!consumeQuotaOrReject(res)) return;
    const formBody = new URLSearchParams({ url: parsed.href }).toString();
    await forwardVtJson(
      '/urls',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: formBody,
      },
      apiKey,
      res
    );
  });

  // 4. GET /api/vt/domains/:domain — VirusTotal domain intelligence
  app.get('/api/vt/domains/:domain', async (req: Request, res: Response) => {
    const domain = String(req.params.domain || '').trim().toLowerCase();
    if (!DOMAIN_RE.test(domain)) {
      res.status(400).json({ error: 'invalid_domain', message: 'Invalid domain format.' });
      return;
    }
    const apiKey = requireConfiguredKey(res);
    if (!apiKey) return;
    if (!consumeQuotaOrReject(res)) return;
    await forwardVtJson(`/domains/${encodeURIComponent(domain)}`, { method: 'GET' }, apiKey, res);
  });

  // 5. GET /api/vt/ip_addresses/:ip — VirusTotal IP intelligence
  app.get('/api/vt/ip_addresses/:ip', async (req: Request, res: Response) => {
    const ip = String(req.params.ip || '').trim();
    if (!IPV4_RE.test(ip) && !IPV6_RE.test(ip)) {
      res.status(400).json({ error: 'invalid_ip', message: 'Invalid IPv4 or IPv6 address.' });
      return;
    }
    const apiKey = requireConfiguredKey(res);
    if (!apiKey) return;
    if (!consumeQuotaOrReject(res)) return;
    await forwardVtJson(`/ip_addresses/${encodeURIComponent(ip)}`, { method: 'GET' }, apiKey, res);
  });

  // 6. GET /api/vt/files/:sha256 — Zero-upload file hash reputation lookup
  app.get('/api/vt/files/:sha256', async (req: Request, res: Response) => {
    const sha256 = String(req.params.sha256 || '').trim().toLowerCase();
    if (!SHA256_RE.test(sha256)) {
      res.status(400).json({ error: 'invalid_sha256', message: 'Expected a 64-character SHA-256 hex digest.' });
      return;
    }
    const apiKey = requireConfiguredKey(res);
    if (!apiKey) return;
    if (!consumeQuotaOrReject(res)) return;
    await forwardVtJson(`/files/${encodeURIComponent(sha256)}`, { method: 'GET' }, apiKey, res);
  });

  // 7. POST /api/vt/files — Direct volatile-memory upload to VirusTotal sandbox (up to 32MB)
  app.post(
    '/api/vt/files',
    express.raw({ type: 'application/octet-stream', limit: '32mb' }),
    async (req: Request, res: Response) => {
      const apiKey = requireConfiguredKey(res);
      if (!apiKey) return;

      const buf = Buffer.isBuffer(req.body) ? req.body : null;
      if (!buf || buf.byteLength === 0) {
        res.status(400).json({ error: 'empty_file', message: 'No file bytes received for sandbox submission.' });
        return;
      }
      if (buf.byteLength > 32 * 1024 * 1024) {
        res.status(413).json({ error: 'file_too_large', message: 'VirusTotal direct upload limit is 32 MB.' });
        return;
      }
      if (!consumeQuotaOrReject(res)) return;

      const rawName = String(req.headers['x-file-name'] || 'sample.bin');
      const safeName = path.basename(rawName).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120) || 'sample.bin';

      const form = new FormData();
      const uint8 = new Uint8Array(buf.byteLength);
      uint8.set(buf);
      form.append('file', new Blob([uint8], { type: 'application/octet-stream' }), safeName);

      await forwardVtJson('/files', { method: 'POST', body: form }, apiKey, res);
    }
  );

  // 8. GET /api/vt/analyses/:analysisId — Poll sandbox/URL analysis completion
  app.get('/api/vt/analyses/:analysisId', async (req: Request, res: Response) => {
    const apiKey = requireConfiguredKey(res);
    if (!apiKey) return;

    const analysisId = String(req.params.analysisId || '').trim();
    if (!ANALYSIS_ID_RE.test(analysisId)) {
      res.status(400).json({ error: 'invalid_analysis_id', message: 'Invalid analysis identifier.' });
      return;
    }
    if (!consumeQuotaOrReject(res)) return;
    await forwardVtJson(`/analyses/${encodeURIComponent(analysisId)}`, { method: 'GET' }, apiKey, res);
  });

  // 9. GET /auth/fixo/callback — Iframe-safe popup callback for EaseUS Fixo MCP OAuth 2.1 PKCE
  app.get(['/auth/fixo/callback', '/auth/fixo/callback/'], (req: Request, res: Response) => {
    const code = typeof req.query.code === 'string' ? req.query.code.slice(0, 512) : '';
    const state = typeof req.query.state === 'string' ? req.query.state.slice(0, 256) : '';
    const error = typeof req.query.error === 'string' ? req.query.error.slice(0, 128) : '';

    const payloadJson = JSON.stringify({
      type: 'FIXO_OAUTH_CALLBACK',
      code,
      state,
      error,
    }).replace(/</g, '\\u003c');

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>!nvestigationX — EaseUS Fixo OAuth</title></head>
<body style="background:#060913;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px;">
  <p>Completing EaseUS Fixo OAuth 2.1 PKCE authentication...</p>
  <script>
    (function () {
      var payload = ${payloadJson};
      if (window.opener && window.opener !== window) {
        window.opener.postMessage(payload, window.location.origin);
        window.close();
      } else {
        window.location.href = '/';
      }
    })();
  </script>
</body>
</html>`);
  });

  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(__dirname, 'dist');

  if (!isProd || !fs.existsSync(distDir)) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(
      express.static(distDir, {
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('.webmanifest')) {
            res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
          }
        },
      })
    );
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`!nvestigationX server running on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
