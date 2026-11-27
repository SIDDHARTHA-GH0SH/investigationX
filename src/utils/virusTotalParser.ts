/**
 * Pure VirusTotal API v3 identifier helpers & response parsers.
 * Handles URLs, Domains, IP Addresses, Files, and Analysis polling payloads cleanly.
 */

export interface VtQuotaInfo {
  perMinuteLimit: number;
  remainingInMinute: number;
  resetInSec: number;
  dailyUsed: number;
  dailyLimit: number;
}

export interface VtAnalysisStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout: number;
  total: number;
}

export interface VtVendorResult {
  engineName: string;
  category: 'malicious' | 'suspicious' | 'harmless' | 'undetected' | 'timeout' | 'other';
  result: string;
  method?: string;
}

export interface VtYaraMatch {
  ruleName: string;
  source?: string;
  description?: string;
}

export interface VtSigmaMatch {
  ruleTitle: string;
  ruleLevel?: string;
  ruleSource?: string;
}

export interface VtUrlOrNetworkReport {
  kind: 'url' | 'domain' | 'ip';
  target: string;
  vtId: string;
  stats: VtAnalysisStats;
  verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS';
  categories: string[];
  tags: string[];
  reputation: number;
  finalUrl?: string;
  httpResponseCode?: number;
  pageTitle?: string;
  asOwner?: string;
  country?: string;
  lastAnalysisDate?: string;
  vendors: VtVendorResult[];
  vtGuiLink: string;
}

export interface VtFileReport {
  sha256: string;
  sha1?: string;
  md5?: string;
  filename: string;
  typeDescription?: string;
  sizeBytes?: number;
  stats: VtAnalysisStats;
  verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS';
  popularThreatLabel?: string;
  threatCategories: string[];
  tags: string[];
  reputation: number;
  yaraMatches: VtYaraMatch[];
  sigmaMatches: VtSigmaMatch[];
  lastAnalysisDate?: string;
  vendors: VtVendorResult[];
  vtGuiLink: string;
}

/**
 * Normalizes a URL (ensuring https:// if omitted) and computes the VirusTotal v3
 * URL-safe Base64 identifier without trailing '=' padding.
 */
export function normalizeUrlForVt(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Enter a valid URL or domain.');
  }
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const parsed = new URL(withScheme);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS URLs are supported.');
  }
  return parsed.href;
}

export function computeVtUrlId(rawUrl: string): string {
  const normalized = normalizeUrlForVt(rawUrl);
  // UTF-8 safe base64 encoding compatible with both browser and Node.js
  const bytes = new TextEncoder().encode(normalized);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 =
    typeof globalThis.btoa === 'function'
      ? globalThis.btoa(binary)
      : Buffer.from(bytes).toString('base64');

  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function classifyVtStatsVerdict(
  stats: VtAnalysisStats
): 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS' {
  if (stats.malicious >= 3) return 'MALICIOUS';
  if (stats.malicious >= 1 || stats.suspicious >= 1) return 'SUSPICIOUS';
  return 'CLEAN';
}

export function normalizeStats(raw: Record<string, unknown> | undefined): VtAnalysisStats {
  const malicious = Number(raw?.malicious ?? 0) || 0;
  const suspicious = Number(raw?.suspicious ?? 0) || 0;
  const harmless = Number(raw?.harmless ?? 0) || 0;
  const undetected = Number(raw?.undetected ?? 0) || 0;
  const timeout = Number(raw?.timeout ?? 0) || 0;
  const total = malicious + suspicious + harmless + undetected + timeout;
  return { malicious, suspicious, harmless, undetected, timeout, total };
}

const CATEGORY_RANK: Record<VtVendorResult['category'], number> = {
  malicious: 0,
  suspicious: 1,
  harmless: 2,
  undetected: 3,
  timeout: 4,
  other: 5,
};

export function normalizeVendorResults(
  raw: Record<string, Record<string, unknown>> | undefined
): VtVendorResult[] {
  if (!raw || typeof raw !== 'object') return [];

  const list: VtVendorResult[] = [];
  for (const [key, entry] of Object.entries(raw)) {
    if (!entry || typeof entry !== 'object') continue;
    const rawCat = String(entry.category || 'undetected').toLowerCase();
    const category: VtVendorResult['category'] =
      rawCat === 'malicious' ||
      rawCat === 'suspicious' ||
      rawCat === 'harmless' ||
      rawCat === 'undetected' ||
      rawCat === 'timeout'
        ? rawCat
        : 'other';

    const engineName = String(entry.engine_name || key);
    const resultText = entry.result
      ? String(entry.result)
      : category === 'harmless'
      ? 'Clean'
      : category === 'undetected'
      ? 'Undetected'
      : category;

    list.push({
      engineName,
      category,
      result: resultText,
      method: entry.method ? String(entry.method) : undefined,
    });
  }

  return list.sort((a, b) => {
    const rankDiff = CATEGORY_RANK[a.category] - CATEGORY_RANK[b.category];
    if (rankDiff !== 0) return rankDiff;
    return a.engineName.localeCompare(b.engineName);
  });
}

function extractUniqueStrings(val: unknown): string[] {
  if (Array.isArray(val)) {
    return Array.from(
      new Set(val.map((item) => String(item || '').trim()).filter(Boolean))
    );
  }
  if (val && typeof val === 'object') {
    return Array.from(
      new Set(
        Object.values(val as Record<string, unknown>)
          .map((item) => String(item || '').trim())
          .filter(Boolean)
      )
    );
  }
  return [];
}

function formatUnixTimestamp(ts: unknown): string | undefined {
  const num = Number(ts);
  if (!Number.isFinite(num) || num <= 0) return undefined;
  return new Date(num * 1000).toISOString();
}

export function parseVtUrlOrNetworkPayload(
  payload: Record<string, unknown>,
  target: string,
  kind: 'url' | 'domain' | 'ip'
): VtUrlOrNetworkReport {
  const data = (payload.data || {}) as Record<string, unknown>;
  const attrs = (data.attributes || {}) as Record<string, unknown>;
  const vtId = String(data.id || target);

  const stats = normalizeStats(attrs.last_analysis_stats as Record<string, unknown> | undefined);
  const vendors = normalizeVendorResults(
    attrs.last_analysis_results as Record<string, Record<string, unknown>> | undefined
  );

  const categories = extractUniqueStrings(attrs.categories);
  const tags = extractUniqueStrings(attrs.tags);
  const reputation = Number(attrs.reputation ?? 0) || 0;

  const vtGuiLink =
    kind === 'url'
      ? `https://www.virustotal.com/gui/url/${encodeURIComponent(vtId)}`
      : kind === 'domain'
      ? `https://www.virustotal.com/gui/domain/${encodeURIComponent(target)}`
      : `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(target)}`;

  return {
    kind,
    target,
    vtId,
    stats,
    verdict: classifyVtStatsVerdict(stats),
    categories,
    tags,
    reputation,
    finalUrl: typeof attrs.last_final_url === 'string' ? attrs.last_final_url : undefined,
    httpResponseCode:
      typeof attrs.last_http_response_code === 'number'
        ? attrs.last_http_response_code
        : undefined,
    pageTitle: typeof attrs.title === 'string' ? attrs.title : undefined,
    asOwner: typeof attrs.as_owner === 'string' ? attrs.as_owner : undefined,
    country: typeof attrs.country === 'string' ? attrs.country : undefined,
    lastAnalysisDate: formatUnixTimestamp(attrs.last_analysis_date),
    vendors,
    vtGuiLink,
  };
}

export function parseVtFilePayload(
  payload: Record<string, unknown>,
  fallbackFilename: string,
  fallbackSha256: string
): VtFileReport {
  const data = (payload.data || {}) as Record<string, unknown>;
  const attrs = (data.attributes || {}) as Record<string, unknown>;

  const sha256 = String(attrs.sha256 || data.id || fallbackSha256).toLowerCase();
  const stats = normalizeStats(attrs.last_analysis_stats as Record<string, unknown> | undefined);
  const vendors = normalizeVendorResults(
    attrs.last_analysis_results as Record<string, Record<string, unknown>> | undefined
  );

  const ptc = (attrs.popular_threat_classification || {}) as Record<string, unknown>;
  const popularThreatLabel =
    typeof ptc.suggested_threat_label === 'string' && ptc.suggested_threat_label.trim()
      ? ptc.suggested_threat_label.trim()
      : undefined;

  const rawCategories = Array.isArray(ptc.popular_threat_category)
    ? (ptc.popular_threat_category as Array<{ value?: string }>)
        .map((c) => String(c?.value || '').trim())
        .filter(Boolean)
    : [];

  const yaraMatches: VtYaraMatch[] = Array.isArray(attrs.crowdsourced_yara_results)
    ? (attrs.crowdsourced_yara_results as Array<Record<string, unknown>>)
        .slice(0, 12)
        .map((y) => ({
          ruleName: String(y.rule_name || 'YARA Match'),
          source: y.source ? String(y.source) : undefined,
          description: y.description ? String(y.description) : undefined,
        }))
    : [];

  const sigmaMatches: VtSigmaMatch[] = Array.isArray(attrs.sigma_analysis_results)
    ? (attrs.sigma_analysis_results as Array<Record<string, unknown>>)
        .slice(0, 12)
        .map((s) => ({
          ruleTitle: String(s.rule_title || 'Sigma Rule'),
          ruleLevel: s.rule_level ? String(s.rule_level) : undefined,
          ruleSource: s.rule_source ? String(s.rule_source) : undefined,
        }))
    : [];

  return {
    sha256,
    sha1: typeof attrs.sha1 === 'string' ? attrs.sha1 : undefined,
    md5: typeof attrs.md5 === 'string' ? attrs.md5 : undefined,
    filename:
      typeof attrs.meaningful_name === 'string' && attrs.meaningful_name.trim()
        ? attrs.meaningful_name.trim()
        : fallbackFilename,
    typeDescription:
      typeof attrs.type_description === 'string' ? attrs.type_description : undefined,
    sizeBytes: typeof attrs.size === 'number' ? attrs.size : undefined,
    stats,
    verdict: classifyVtStatsVerdict(stats),
    popularThreatLabel,
    threatCategories: Array.from(new Set(rawCategories)),
    tags: extractUniqueStrings(attrs.tags),
    reputation: Number(attrs.reputation ?? 0) || 0,
    yaraMatches,
    sigmaMatches,
    lastAnalysisDate: formatUnixTimestamp(attrs.last_analysis_date),
    vendors,
    vtGuiLink: `https://www.virustotal.com/gui/file/${encodeURIComponent(sha256)}`,
  };
}

export function parseVtAnalysisStatus(payload: Record<string, unknown>): {
  status: string;
  stats: VtAnalysisStats;
  vendors: VtVendorResult[];
} {
  const data = (payload.data || {}) as Record<string, unknown>;
  const attrs = (data.attributes || {}) as Record<string, unknown>;
  return {
    status: String(attrs.status || 'queued').toLowerCase(),
    stats: normalizeStats(attrs.stats as Record<string, unknown> | undefined),
    vendors: normalizeVendorResults(
      attrs.results as Record<string, Record<string, unknown>> | undefined
    ),
  };
}
