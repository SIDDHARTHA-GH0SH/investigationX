import {
  classifyVtStatsVerdict,
  computeVtUrlId,
  normalizeUrlForVt,
  parseVtAnalysisStatus,
  parseVtFilePayload,
  parseVtUrlOrNetworkPayload,
  type VtFileReport,
  type VtQuotaInfo,
  type VtUrlOrNetworkReport,
} from '../utils/virusTotalParser';

export interface VtEngineStatus {
  configured: boolean;
  quota: VtQuotaInfo;
}

export type VtLookupResult<T> =
  | { status: 'ok'; report: T; quota?: VtQuotaInfo }
  | { status: 'not_found'; message: string; quota?: VtQuotaInfo }
  | { status: 'not_configured'; message: string; quota?: VtQuotaInfo }
  | { status: 'rate_limited'; retryAfterSec: number; message: string; quota?: VtQuotaInfo }
  | { status: 'error'; message: string; quota?: VtQuotaInfo };

const DEFAULT_QUOTA: VtQuotaInfo = {
  perMinuteLimit: 4,
  remainingInMinute: 4,
  resetInSec: 0,
  dailyUsed: 0,
  dailyLimit: 500,
};

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException('Aborted', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function parseJsonSafe(res: Response): Promise<Record<string, unknown>> {
  try {
    return (await res.json()) as Record<string, unknown>;
  } catch {
    return {};
  }
}

function extractQuota(payload: Record<string, unknown>): VtQuotaInfo | undefined {
  const q = (payload._quota || payload.quota) as VtQuotaInfo | undefined;
  if (q && typeof q.perMinuteLimit === 'number') {
    return q;
  }
  return undefined;
}

function mapNonOkResponse<T>(
  status: number,
  payload: Record<string, unknown>
): VtLookupResult<T> {
  const quota = extractQuota(payload);
  const msg = typeof payload.message === 'string' ? payload.message : '';

  if (status === 503 || payload.error === 'vt_not_configured') {
    return {
      status: 'not_configured',
      message:
        msg ||
        'VirusTotal API key is not configured on the server. Add VIRUSTOTAL_API_KEY in Settings -> Secrets to enable live 70+ vendor lookups.',
      quota,
    };
  }
  if (status === 429 || payload.error === 'rate_limited') {
    const retryAfterSec =
      typeof payload.retryAfterSec === 'number' && payload.retryAfterSec > 0
        ? payload.retryAfterSec
        : 15;
    return {
      status: 'rate_limited',
      retryAfterSec,
      message:
        msg || `VirusTotal free-tier rate limit reached (4 req/min)—retrying in ${retryAfterSec}s.`,
      quota,
    };
  }
  if (status === 404 || payload.error === 'not_found') {
    return {
      status: 'not_found',
      message: msg || 'No existing VirusTotal record found for this artifact.',
      quota,
    };
  }
  return {
    status: 'error',
    message: msg || `VirusTotal proxy returned HTTP ${status}. Local forensic engines remain active.`,
    quota,
  };
}

export async function fetchVtStatus(signal?: AbortSignal): Promise<VtEngineStatus> {
  try {
    const res = await fetch('/api/vt/status', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    });
    if (!res.ok) {
      return { configured: false, quota: DEFAULT_QUOTA };
    }
    const payload = await parseJsonSafe(res);
    return {
      configured: Boolean(payload.configured),
      quota: extractQuota(payload) || DEFAULT_QUOTA,
    };
  } catch {
    return { configured: false, quota: DEFAULT_QUOTA };
  }
}

async function pollVtAnalysis(
  analysisId: string,
  onStage?: (stage: string) => void,
  signal?: AbortSignal
): Promise<
  | {
      status: 'completed';
      stats: ReturnType<typeof parseVtAnalysisStatus>['stats'];
      vendors: ReturnType<typeof parseVtAnalysisStatus>['vendors'];
      quota?: VtQuotaInfo;
    }
  | { status: 'rate_limited'; retryAfterSec: number; message: string; quota?: VtQuotaInfo }
  | { status: 'error'; message: string; quota?: VtQuotaInfo }
> {
  // Respect free-tier 4 req/min by polling conservatively every 4.5s (max 4 polls)
  const MAX_POLLS = 4;
  for (let attempt = 1; attempt <= MAX_POLLS; attempt++) {
    onStage?.(`Polling VirusTotal sandbox analysis (${attempt}/${MAX_POLLS})...`);
    await sleepAbortable(4500, signal);

    const res = await fetch(`/api/vt/analyses/${encodeURIComponent(analysisId)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    });
    const payload = await parseJsonSafe(res);
    const quota = extractQuota(payload);

    if (!res.ok) {
      if (res.status === 429) {
        return {
          status: 'rate_limited',
          retryAfterSec: Number(payload.retryAfterSec) || 15,
          message:
            typeof payload.message === 'string'
              ? payload.message
              : 'VirusTotal free-tier rate limit reached (4 req/min)—retrying in 15s.',
          quota,
        };
      }
      return {
        status: 'error',
        message: 'VirusTotal analysis polling interrupted. Local heuristics remain active.',
        quota,
      };
    }

    const parsed = parseVtAnalysisStatus(payload);
    if (parsed.status === 'completed') {
      return {
        status: 'completed',
        stats: parsed.stats,
        vendors: parsed.vendors,
        quota,
      };
    }
  }

  return {
    status: 'error',
    message:
      'VirusTotal analysis is still queued on the sandbox. Re-run the scan in a few seconds to fetch the completed 70+ vendor verdict.',
  };
}

/**
 * Quota-smart URL scan flow:
 * 1) GET /api/vt/urls/:urlId (instant cached report — 1 request)
 * 2) If 404, POST /api/vt/urls to submit fresh URL -> poll /api/vt/analyses/:id -> fetch full report
 */
export async function scanUrlWithVt(
  rawUrl: string,
  onStage?: (stage: string) => void,
  signal?: AbortSignal
): Promise<VtLookupResult<VtUrlOrNetworkReport>> {
  let normalizedUrl: string;
  let urlId: string;
  try {
    normalizedUrl = normalizeUrlForVt(rawUrl);
    urlId = computeVtUrlId(normalizedUrl);
  } catch (err) {
    return {
      status: 'error',
      message: err instanceof Error ? err.message : 'Invalid URL format.',
    };
  }

  try {
    onStage?.('Querying VirusTotal v3 instant URL reputation cache...');
    const lookupRes = await fetch(`/api/vt/urls/${encodeURIComponent(urlId)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    });
    const lookupPayload = await parseJsonSafe(lookupRes);

    if (lookupRes.ok) {
      return {
        status: 'ok',
        report: parseVtUrlOrNetworkPayload(lookupPayload, normalizedUrl, 'url'),
        quota: extractQuota(lookupPayload),
      };
    }

    if (lookupRes.status !== 404) {
      return mapNonOkResponse(lookupRes.status, lookupPayload);
    }

    // 404 -> Submit URL to VirusTotal v3
    onStage?.('URL not cached — submitting to VirusTotal v3 live scanner...');
    const submitRes = await fetch('/api/vt/urls', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ url: normalizedUrl }),
      signal,
    });
    const submitPayload = await parseJsonSafe(submitRes);

    if (!submitRes.ok) {
      return mapNonOkResponse(submitRes.status, submitPayload);
    }

    const analysisId = String(
      ((submitPayload.data || {}) as Record<string, unknown>).id || ''
    );
    if (!analysisId) {
      return {
        status: 'error',
        message: 'VirusTotal accepted the URL but did not return an analysis ID.',
        quota: extractQuota(submitPayload),
      };
    }

    const pollResult = await pollVtAnalysis(analysisId, onStage, signal);
    if (pollResult.status !== 'completed') {
      return pollResult;
    }

    // Re-fetch full URL report if quota allows; otherwise construct directly from completed analysis
    if (!pollResult.quota || pollResult.quota.remainingInMinute > 0) {
      const refreshedRes = await fetch(`/api/vt/urls/${encodeURIComponent(urlId)}`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal,
      });
      if (refreshedRes.ok) {
        const refreshedPayload = await parseJsonSafe(refreshedRes);
        return {
          status: 'ok',
          report: parseVtUrlOrNetworkPayload(refreshedPayload, normalizedUrl, 'url'),
          quota: extractQuota(refreshedPayload),
        };
      }
    }

    return {
      status: 'ok',
      report: {
        kind: 'url',
        target: normalizedUrl,
        vtId: urlId,
        stats: pollResult.stats,
        verdict: classifyVtStatsVerdict(pollResult.stats),
        categories: [],
        tags: [],
        reputation: 0,
        lastAnalysisDate: new Date().toISOString(),
        vendors: pollResult.vendors,
        vtGuiLink: `https://www.virustotal.com/gui/url/${encodeURIComponent(urlId)}`,
      },
      quota: pollResult.quota,
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    return {
      status: 'error',
      message: 'Could not reach the VirusTotal server proxy. Local URL forensics remain active.',
    };
  }
}

export async function scanDomainWithVt(
  domain: string,
  signal?: AbortSignal
): Promise<VtLookupResult<VtUrlOrNetworkReport>> {
  const clean = domain.trim().toLowerCase();
  try {
    const res = await fetch(`/api/vt/domains/${encodeURIComponent(clean)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    });
    const payload = await parseJsonSafe(res);
    if (!res.ok) return mapNonOkResponse(res.status, payload);
    return {
      status: 'ok',
      report: parseVtUrlOrNetworkPayload(payload, clean, 'domain'),
      quota: extractQuota(payload),
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    return {
      status: 'error',
      message: 'Could not reach the VirusTotal domain proxy. Local DNS forensics remain active.',
    };
  }
}

export async function scanIpWithVt(
  ip: string,
  signal?: AbortSignal
): Promise<VtLookupResult<VtUrlOrNetworkReport>> {
  const clean = ip.trim();
  try {
    const res = await fetch(`/api/vt/ip_addresses/${encodeURIComponent(clean)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    });
    const payload = await parseJsonSafe(res);
    if (!res.ok) return mapNonOkResponse(res.status, payload);
    return {
      status: 'ok',
      report: parseVtUrlOrNetworkPayload(payload, clean, 'ip'),
      quota: extractQuota(payload),
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    return {
      status: 'error',
      message: 'Could not reach the VirusTotal IP proxy. Local IP analysis remains active.',
    };
  }
}

export async function lookupFileHashWithVt(
  sha256: string,
  fallbackFilename: string,
  signal?: AbortSignal
): Promise<VtLookupResult<VtFileReport>> {
  const cleanHash = sha256.trim().toLowerCase();
  try {
    const res = await fetch(`/api/vt/files/${encodeURIComponent(cleanHash)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    });
    const payload = await parseJsonSafe(res);
    if (!res.ok) return mapNonOkResponse(res.status, payload);
    return {
      status: 'ok',
      report: parseVtFilePayload(payload, fallbackFilename, cleanHash),
      quota: extractQuota(payload),
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    return {
      status: 'error',
      message: 'Could not reach the VirusTotal hash proxy. Local binary forensics remain active.',
    };
  }
}

export async function uploadFileToVtSandbox(
  filename: string,
  bytes: Uint8Array,
  sha256: string,
  onStage?: (stage: string) => void,
  signal?: AbortSignal
): Promise<VtLookupResult<VtFileReport>> {
  if (bytes.byteLength > 32 * 1024 * 1024) {
    return {
      status: 'error',
      message: 'VirusTotal direct sandbox upload supports files up to 32 MB.',
    };
  }

  try {
    onStage?.('Uploading file bytes to VirusTotal v3 Sandbox (volatile proxy)...');
    const safeBuffer = new Uint8Array(bytes.byteLength);
    safeBuffer.set(bytes);
    const uploadRes = await fetch('/api/vt/files', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        Accept: 'application/json',
        'x-file-name': filename.replace(/[^\x20-\x7E]/g, '_').slice(0, 120),
      },
      body: safeBuffer,
      signal,
    });
    const uploadPayload = await parseJsonSafe(uploadRes);
    if (!uploadRes.ok) {
      return mapNonOkResponse(uploadRes.status, uploadPayload);
    }

    const analysisId = String(
      ((uploadPayload.data || {}) as Record<string, unknown>).id || ''
    );
    if (!analysisId) {
      return {
        status: 'error',
        message: 'VirusTotal uploaded the file but did not return an analysis ID.',
        quota: extractQuota(uploadPayload),
      };
    }

    const pollResult = await pollVtAnalysis(analysisId, onStage, signal);
    if (pollResult.status !== 'completed') {
      return pollResult;
    }

    if (!pollResult.quota || pollResult.quota.remainingInMinute > 0) {
      const reportLookup = await lookupFileHashWithVt(sha256, filename, signal);
      if (reportLookup.status === 'ok') {
        return reportLookup;
      }
    }

    return {
      status: 'ok',
      report: {
        sha256,
        filename,
        sizeBytes: bytes.byteLength,
        stats: pollResult.stats,
        verdict: classifyVtStatsVerdict(pollResult.stats),
        threatCategories: [],
        tags: [],
        reputation: 0,
        yaraMatches: [],
        sigmaMatches: [],
        lastAnalysisDate: new Date().toISOString(),
        vendors: pollResult.vendors,
        vtGuiLink: `https://www.virustotal.com/gui/file/${encodeURIComponent(sha256)}`,
      },
      quota: pollResult.quota,
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    return {
      status: 'error',
      message: 'Sandbox upload failed. Local 6-layer binary forensics remain available.',
    };
  }
}
