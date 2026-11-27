import { computeKeccak512Hex } from '../utils/hashUtils';

export interface PasswordBreachCheckResult {
  status: 'exposed' | 'safe' | 'rate-limited' | 'error';
  keccakPrefix: string;
  count: number;
  charBreakdown?: string;
  message: string;
}

interface RawXonPasswordAnonResponse {
  SearchPassAnon?: {
    anon?: string;
    char?: string;
    count?: string | number;
    wordlist?: number;
  };
  Error?: string;
}

/**
 * Performs a zero-knowledge k-anonymity password breach check against XposedOrNot:
 * 1. Hashes the password locally in volatile RAM using Keccak-512 (domain 0x01).
 * 2. Sends ONLY the first 10 hex characters to passwords.xposedornot.com.
 * 3. Neither the plaintext password nor the full hash ever leaves the browser.
 */
export async function checkPasswordKAnonymity(
  password: string,
  signal?: AbortSignal
): Promise<PasswordBreachCheckResult> {
  const fullHash = computeKeccak512Hex(password, 0x01);
  const keccakPrefix = fullHash.slice(0, 10);

  try {
    const res = await fetch(
      `https://passwords.xposedornot.com/api/v1/pass/anon/${keccakPrefix}`,
      {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal,
      }
    );

    if (res.status === 404) {
      return {
        status: 'safe',
        keccakPrefix,
        count: 0,
        message: 'Not found in XposedOrNot leaked password corpus.',
      };
    }

    if (res.status === 429) {
      return {
        status: 'rate-limited',
        keccakPrefix,
        count: 0,
        message: 'Rate limit reached on XposedOrNot Password API. Wait 2 seconds and retry.',
      };
    }

    if (!res.ok) {
      return {
        status: 'error',
        keccakPrefix,
        count: 0,
        message: `Password API returned HTTP ${res.status}. Local strength analysis remains active.`,
      };
    }

    const data = (await res.json()) as RawXonPasswordAnonResponse;
    if (data.Error && data.Error.toLowerCase().includes('not found')) {
      return {
        status: 'safe',
        keccakPrefix,
        count: 0,
        message: 'Not found in XposedOrNot leaked password corpus.',
      };
    }

    const rawCount = data.SearchPassAnon?.count;
    const count =
      typeof rawCount === 'number'
        ? rawCount
        : typeof rawCount === 'string'
        ? Number.parseInt(rawCount.replace(/[^\d]/g, ''), 10) || 1
        : 1;

    return {
      status: 'exposed',
      keccakPrefix,
      count,
      charBreakdown: data.SearchPassAnon?.char,
      message: `Found in ${count.toLocaleString('en-US')} exposed credential records.`,
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    return {
      status: 'error',
      keccakPrefix,
      count: 0,
      message: 'Unable to reach XposedOrNot Password API right now. Local analysis is still active.',
    };
  }
}
