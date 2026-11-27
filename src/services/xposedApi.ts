import type {
  BreachItem,
  RawBreachAnalyticsResponse,
  RawCheckEmailResponse,
  RawGlobalBreachesResponse,
  ScanReport,
} from '../types/breach';
import {
  createSafeReport,
  normalizeAnalyticsResponse,
  normalizeGlobalBreachesResponse,
  normalizeQuickCheckResponse,
} from '../utils/breachParser';

const API_BASE = 'https://api.xposedornot.com/v1';
const MIN_REQUEST_INTERVAL_MS = 600;

let lastRequestTimestamp = 0;
let cachedGlobalBreaches: BreachItem[] | null = null;

export class RateLimitError extends Error {
  readonly retryAfterSeconds: number;
  constructor(message = 'Scanning too fast—please wait 2 seconds and retry.', retryAfterSeconds = 2) {
    super(message);
    this.name = 'RateLimitError';
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export class NetworkScanError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NetworkScanError';
  }
}

async function enforceClientDebounce(signal?: AbortSignal): Promise<void> {
  const elapsed = Date.now() - lastRequestTimestamp;
  if (lastRequestTimestamp > 0 && elapsed < MIN_REQUEST_INTERVAL_MS) {
    const waitMs = MIN_REQUEST_INTERVAL_MS - elapsed;
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', onAbort);
        resolve();
      }, waitMs);
      const onAbort = () => {
        clearTimeout(timer);
        reject(new DOMException('Aborted', 'AbortError'));
      };
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }
  lastRequestTimestamp = Date.now();
}

async function fetchQuickCheckFallback(
  email: string,
  encodedEmail: string,
  signal?: AbortSignal
): Promise<ScanReport> {
  const response = await fetch(`${API_BASE}/check-email/${encodedEmail}`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (response.status === 404) {
    return createSafeReport(email, 'quick-check');
  }
  if (response.status === 429) {
    throw new RateLimitError();
  }
  if (!response.ok) {
    throw new NetworkScanError(`XposedOrNot quick-check returned HTTP ${response.status}.`);
  }

  const payload = (await response.json()) as RawCheckEmailResponse;
  return normalizeQuickCheckResponse(email, payload);
}

/**
 * Queries the live XposedOrNot v1 public API directly in volatile browser memory.
 * Never persists, caches, or logs entered emails to localStorage/sessionStorage.
 */
export async function scanEmailExposure(
  email: string,
  signal?: AbortSignal
): Promise<ScanReport> {
  const normalized = email.trim();
  const encodedEmail = encodeURIComponent(normalized);

  await enforceClientDebounce(signal);

  try {
    const response = await fetch(`${API_BASE}/breach-analytics?email=${encodedEmail}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    });

    if (response.status === 404) {
      return createSafeReport(normalized, 'analytics');
    }

    if (response.status === 429) {
      throw new RateLimitError();
    }

    if (response.ok) {
      const payload = (await response.json()) as RawBreachAnalyticsResponse;
      return normalizeAnalyticsResponse(normalized, payload);
    }

    // For 5xx or unexpected analytics failures, gracefully fall back to check-email
    return await fetchQuickCheckFallback(normalized, encodedEmail, signal);
  } catch (err) {
    if (err instanceof RateLimitError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }

    // Attempt fallback endpoint if primary analytics fetch failed due to transient network error
    try {
      return await fetchQuickCheckFallback(normalized, encodedEmail, signal);
    } catch (fallbackErr) {
      if (fallbackErr instanceof RateLimitError) {
        throw fallbackErr;
      }
      if (fallbackErr instanceof DOMException && fallbackErr.name === 'AbortError') {
        throw fallbackErr;
      }
      throw new NetworkScanError(
        'Unable to reach the XposedOrNot API right now. Please check your connection and try again.'
      );
    }
  }
}

/**
 * Loads the live XposedOrNot global breach catalog (/v1/breaches) and caches it
 * strictly in volatile JS memory for the active browser session.
 */
export async function fetchGlobalBreaches(
  forceRefresh = false,
  signal?: AbortSignal
): Promise<BreachItem[]> {
  if (!forceRefresh && cachedGlobalBreaches) {
    return cachedGlobalBreaches;
  }

  await enforceClientDebounce(signal);

  const response = await fetch(`${API_BASE}/breaches`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (response.status === 429) {
    throw new RateLimitError();
  }
  if (!response.ok) {
    throw new NetworkScanError(`XposedOrNot breach catalog returned HTTP ${response.status}.`);
  }

  const payload = (await response.json()) as RawGlobalBreachesResponse;
  const normalized = normalizeGlobalBreachesResponse(payload);
  cachedGlobalBreaches = normalized;
  return normalized;
}
