import type {
  BreachFilterOptions,
  BreachItem,
  ExposedDataStat,
  PasswordRiskType,
  PasswordStrengthSummary,
  PasteItem,
  RawBreachAnalyticsResponse,
  RawBreachDetail,
  RawCheckEmailResponse,
  RiskLevel,
  ScanReport,
  TimelinePoint,
} from '../types/breach';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const SENSITIVE_KEYWORDS = [
  'password',
  'auth token',
  'credit card',
  'bank',
  'social security',
  'government',
  'security question',
  'financial',
  'payment',
  'pin',
  'private message',
];

export function validateEmail(rawEmail: string): { valid: boolean; normalized: string; error?: string } {
  const normalized = rawEmail.trim();
  if (!normalized) {
    return { valid: false, normalized, error: 'Enter an email address to run a breach scan.' };
  }
  if (normalized.length > 254) {
    return { valid: false, normalized, error: 'Email address exceeds the maximum valid length.' };
  }
  if (!EMAIL_REGEX.test(normalized)) {
    return { valid: false, normalized, error: 'Enter a valid email format, such as name@domain.com.' };
  }
  return { valid: true, normalized };
}

export function isPasswordDataClass(label: string): boolean {
  const lower = label.toLowerCase();
  return lower.includes('password') || lower.includes('passcode') || lower.includes('hash');
}

export function isSensitiveDataClass(label: string): boolean {
  const lower = label.toLowerCase();
  return SENSITIVE_KEYWORDS.some((keyword) => lower.includes(keyword));
}

export function cleanMetricLabel(rawName: string): string {
  return rawName
    .replace(/^data_/i, '')
    .replace(/^[\p{Emoji_Presentation}\p{Extended_Pictographic}\uFE0F\s]+/gu, '')
    .trim();
}

export function parsePasswordRisk(raw?: string): PasswordRiskType {
  const normalized = (raw || '').toLowerCase().replace(/[\s_-]+/g, '');
  if (normalized === 'plaintext') return 'plaintext';
  if (normalized === 'easytocrack') return 'easytocrack';
  if (normalized === 'hardtocrack' || normalized === 'stronghash') return 'hardtocrack';
  return 'unknown';
}

export function parseRiskLevel(label?: string, score?: number): RiskLevel {
  const normalized = (label || '').trim().toLowerCase();
  if (normalized === 'critical') return 'Critical';
  if (normalized === 'high') return 'High';
  if (normalized === 'medium' || normalized === 'moderate') return 'Moderate';
  if (normalized === 'low') return 'Low';
  if (typeof score === 'number') {
    if (score >= 80) return 'Critical';
    if (score >= 60) return 'High';
    if (score >= 30) return 'Moderate';
    if (score > 0) return 'Low';
  }
  return 'Safe';
}

export function parseYearFromDate(rawDate?: string): number | null {
  if (!rawDate) return null;
  const match = String(rawDate).match(/(19|20)\d{2}/);
  if (!match) return null;
  const parsed = Number.parseInt(match[0], 10);
  return Number.isFinite(parsed) ? parsed : null;
}

export function formatCompactNumber(value: number): string {
  if (!Number.isFinite(value) || value < 0) return '0';
  if (value >= 1_000_000_000) {
    return `${(value / 1_000_000_000).toFixed(1).replace(/\.0$/, '')}B`;
  }
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(1).replace(/\.0$/, '')}M`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(1).replace(/\.0$/, '')}K`;
  }
  return Math.round(value).toLocaleString('en-US');
}

export function createSafeReport(
  email: string,
  sourceMode: 'analytics' | 'quick-check' = 'analytics'
): ScanReport {
  return {
    email,
    status: 'safe',
    sourceMode,
    scannedAt: new Date().toISOString(),
    riskScore: 0,
    riskLabel: 'Safe',
    totalBreaches: 0,
    totalExposedRecords: 0,
    pastesCount: 0,
    pastesSummaryDomain: '',
    pastesSummaryTimestamp: '',
    pastes: [],
    passwordStrength: {
      plainText: 0,
      easyToCrack: 0,
      strongHash: 0,
      unknown: 0,
      totalExposed: 0,
    },
    exposedDataStats: [],
    timeline: [],
    breaches: [],
  };
}

function normalizeBreachDetail(raw: RawBreachDetail, index: number): BreachItem {
  const name = (raw.breach || 'Unknown Platform').trim();
  const domain = (raw.domain || '').trim();
  const industry = (raw.industry || 'General').trim() || 'General';
  const rawRecords = typeof raw.xposed_records === 'number'
    ? raw.xposed_records
    : Number.parseInt(String(raw.xposed_records || '0').replace(/,/g, ''), 10);
  const recordsCount = Number.isFinite(rawRecords) && rawRecords > 0 ? rawRecords : 0;

  const exposedData = (raw.xposed_data || '')
    .split(';')
    .map((item) => item.trim())
    .filter(Boolean);

  const passwordRisk = parsePasswordRisk(raw.password_risk);
  const hasPasswordExposure =
    exposedData.some((item) => isPasswordDataClass(item)) ||
    passwordRisk === 'plaintext' ||
    passwordRisk === 'easytocrack' ||
    passwordRisk === 'hardtocrack';

  const year = parseYearFromDate(raw.xposed_date);
  const dateLabel = raw.xposed_date?.trim() || (year ? String(year) : 'Unknown');
  const verified = String(raw.verified || '').toLowerCase() === 'yes';

  return {
    id: `${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${year ?? 'na'}-${index}`,
    name,
    domain,
    industry,
    logo: (raw.logo || '').trim(),
    year,
    dateLabel,
    recordsCount,
    exposedData,
    hasPasswordExposure,
    passwordRisk,
    verified,
    details: (raw.details || 'No additional incident narrative was published for this breach.').trim(),
    references: (raw.references || '').trim(),
    addedAt: raw.added || null,
  };
}

export function normalizeAnalyticsResponse(
  email: string,
  raw: RawBreachAnalyticsResponse
): ScanReport {
  if (!raw || raw.Error) {
    return createSafeReport(email, 'analytics');
  }

  const rawDetails = Array.isArray(raw.ExposedBreaches?.breaches_details)
    ? raw.ExposedBreaches!.breaches_details!
    : [];

  const summarySites = (raw.BreachesSummary?.site || '')
    .split(';')
    .map((site) => site.trim())
    .filter(Boolean);

  const pastesCount = typeof raw.PastesSummary?.cnt === 'number' ? raw.PastesSummary.cnt : 0;
  const rawPastes = Array.isArray(raw.ExposedPastes?.pastes_details)
    ? raw.ExposedPastes!.pastes_details!
    : [];

  if (rawDetails.length === 0 && summarySites.length === 0 && pastesCount === 0 && rawPastes.length === 0) {
    return createSafeReport(email, 'analytics');
  }

  const breaches: BreachItem[] =
    rawDetails.length > 0
      ? rawDetails.map((detail, index) => normalizeBreachDetail(detail, index))
      : summarySites.map((site, index) => ({
          id: `${site.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${index}`,
          name: site,
          domain: '',
          industry: 'General',
          logo: '',
          year: null,
          dateLabel: 'Unknown',
          recordsCount: 0,
          exposedData: ['Email addresses'],
          hasPasswordExposure: false,
          passwordRisk: 'unknown',
          verified: false,
          details: 'This platform appeared in the XposedOrNot breach summary for this address.',
          references: '',
          addedAt: null,
        }));

  const metrics = raw.BreachMetrics;
  const rawRisk = metrics?.risk?.[0];
  const rawScore = typeof rawRisk?.risk_score === 'number'
    ? Math.max(0, Math.min(100, Math.round(rawRisk.risk_score)))
    : Math.min(100, Math.max(15, breaches.length * 12));
  const riskLabel = parseRiskLevel(rawRisk?.risk_label, rawScore);

  const rawPwd = metrics?.passwords_strength?.[0];
  const plainText = rawPwd?.PlainText ?? breaches.filter((b) => b.passwordRisk === 'plaintext').length;
  const easyToCrack = rawPwd?.EasyToCrack ?? breaches.filter((b) => b.passwordRisk === 'easytocrack').length;
  const strongHash = rawPwd?.StrongHash ?? breaches.filter((b) => b.passwordRisk === 'hardtocrack').length;
  const unknown = rawPwd?.Unknown ?? breaches.filter((b) => b.passwordRisk === 'unknown').length;

  const passwordStrength: PasswordStrengthSummary = {
    plainText,
    easyToCrack,
    strongHash,
    unknown,
    totalExposed: plainText + easyToCrack + strongHash,
  };

  // Parse exposed data breakdown from BreachMetrics.xposed_data, or derive from breaches
  const dataMap = new Map<string, ExposedDataStat>();
  const xposedTree = metrics?.xposed_data?.[0]?.children;
  if (Array.isArray(xposedTree) && xposedTree.length > 0) {
    for (const categoryNode of xposedTree) {
      const categoryLabel = cleanMetricLabel(categoryNode.name || 'Other');
      for (const leaf of categoryNode.children || []) {
        const label = cleanMetricLabel(leaf.name || '');
        const count = typeof leaf.value === 'number' ? leaf.value : 0;
        if (!label || count <= 0) continue;
        const key = label.toLowerCase();
        const existing = dataMap.get(key);
        if (existing) {
          existing.count += count;
        } else {
          dataMap.set(key, {
            label,
            category: categoryLabel,
            count,
            isSensitive: isSensitiveDataClass(label),
            isPassword: isPasswordDataClass(label),
          });
        }
      }
    }
  } else {
    for (const breach of breaches) {
      for (const tag of breach.exposedData) {
        const key = tag.toLowerCase();
        const existing = dataMap.get(key);
        if (existing) {
          existing.count += 1;
        } else {
          dataMap.set(key, {
            label: tag,
            category: 'Exposed Attributes',
            count: 1,
            isSensitive: isSensitiveDataClass(tag),
            isPassword: isPasswordDataClass(tag),
          });
        }
      }
    }
  }

  const exposedDataStats = Array.from(dataMap.values()).sort((a, b) => {
    if (b.count !== a.count) return b.count - a.count;
    return a.label.localeCompare(b.label);
  });

  // Parse timeline from BreachMetrics.yearwise_details, or derive from breaches
  const timelineMap = new Map<number, number>();
  const rawYearwise = metrics?.yearwise_details?.[0];
  if (rawYearwise && typeof rawYearwise === 'object') {
    for (const [key, value] of Object.entries(rawYearwise)) {
      const year = parseYearFromDate(key);
      if (year && typeof value === 'number') {
        timelineMap.set(year, value);
      }
    }
  } else {
    for (const breach of breaches) {
      if (breach.year) {
        timelineMap.set(breach.year, (timelineMap.get(breach.year) || 0) + 1);
      }
    }
  }

  const sortedYears = Array.from(timelineMap.entries()).sort((a, b) => a[0] - b[0]);
  // Trim leading empty years before first breach while keeping full continuous range after
  const firstNonZeroIdx = sortedYears.findIndex(([, count]) => count > 0);
  const trimmedYears = firstNonZeroIdx >= 0 ? sortedYears.slice(firstNonZeroIdx) : sortedYears;
  const timeline: TimelinePoint[] = trimmedYears.map(([year, count]) => ({ year, count }));

  const totalExposedRecords = breaches.reduce((sum, item) => sum + item.recordsCount, 0);

  const pastes: PasteItem[] = rawPastes.map((paste, index) => {
    const rec = typeof paste.xposed_records === 'number'
      ? paste.xposed_records
      : Number.parseInt(String(paste.xposed_records || '0'), 10);
    return {
      id: paste.pasteId || paste.file || `paste-${index}`,
      source: paste.domain || paste.file || 'Public Paste Dump',
      date: paste.xposed_date || 'Unknown Date',
      recordsCount: Number.isFinite(rec) ? rec : 0,
    };
  });

  return {
    email,
    status: 'breached',
    sourceMode: 'analytics',
    scannedAt: new Date().toISOString(),
    riskScore: rawScore,
    riskLabel,
    totalBreaches: breaches.length,
    totalExposedRecords,
    pastesCount: Math.max(pastesCount, pastes.length),
    pastesSummaryDomain: raw.PastesSummary?.domain || '',
    pastesSummaryTimestamp: raw.PastesSummary?.tmpstmp || '',
    pastes,
    passwordStrength,
    exposedDataStats,
    timeline,
    breaches,
  };
}

export function normalizeQuickCheckResponse(
  email: string,
  raw: RawCheckEmailResponse
): ScanReport {
  if (!raw || raw.Error || !Array.isArray(raw.breaches) || raw.breaches.length === 0) {
    return createSafeReport(email, 'quick-check');
  }

  const flattenedSites: string[] = [];
  for (const entry of raw.breaches) {
    if (Array.isArray(entry)) {
      for (const site of entry) {
        if (typeof site === 'string' && site.trim()) {
          flattenedSites.push(site.trim());
        }
      }
    } else if (typeof entry === 'string' && entry.trim()) {
      flattenedSites.push(entry.trim());
    }
  }

  const uniqueSites = Array.from(new Set(flattenedSites));
  if (uniqueSites.length === 0) {
    return createSafeReport(email, 'quick-check');
  }

  const breaches: BreachItem[] = uniqueSites.map((site, index) => ({
    id: `${site.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${index}`,
    name: site,
    domain: '',
    industry: 'General',
    logo: '',
    year: null,
    dateLabel: 'Unknown',
    recordsCount: 0,
    exposedData: ['Email addresses'],
    hasPasswordExposure: false,
    passwordRisk: 'unknown',
    verified: false,
    details:
      'Detected via the XposedOrNot quick-check endpoint. Detailed breach telemetry is temporarily unavailable; update passwords for this service as a precaution.',
    references: '',
    addedAt: null,
  }));

  const score = Math.min(95, Math.max(20, uniqueSites.length * 10));

  return {
    email,
    status: 'breached',
    sourceMode: 'quick-check',
    scannedAt: new Date().toISOString(),
    riskScore: score,
    riskLabel: parseRiskLevel(undefined, score),
    totalBreaches: breaches.length,
    totalExposedRecords: 0,
    pastesCount: 0,
    pastesSummaryDomain: '',
    pastesSummaryTimestamp: '',
    pastes: [],
    passwordStrength: {
      plainText: 0,
      easyToCrack: 0,
      strongHash: 0,
      unknown: breaches.length,
      totalExposed: 0,
    },
    exposedDataStats: [
      {
        label: 'Email addresses',
        category: 'Communication and Social Interactions',
        count: breaches.length,
        isSensitive: false,
        isPassword: false,
      },
    ],
    timeline: [],
    breaches,
  };
}

export function filterAndSortBreaches(
  breaches: BreachItem[],
  options: BreachFilterOptions
): BreachItem[] {
  const {
    filter,
    sort,
    searchQuery,
    selectedDataClass,
    referenceYear = new Date().getFullYear(),
  } = options;

  const recentThreshold = referenceYear - 2;
  const query = searchQuery.trim().toLowerCase();
  const dataClassLower = selectedDataClass?.trim().toLowerCase() || null;

  const filtered = breaches.filter((breach) => {
    if (filter === 'password' && !breach.hasPasswordExposure) {
      return false;
    }
    if (filter === 'recent') {
      if (breach.year === null || breach.year < recentThreshold) {
        return false;
      }
    }
    if (dataClassLower) {
      const hasClass = breach.exposedData.some((tag) => tag.toLowerCase() === dataClassLower);
      if (!hasClass) return false;
    }
    if (query) {
      const haystack = [
        breach.name,
        breach.domain,
        breach.industry,
        breach.dateLabel,
        ...breach.exposedData,
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(query)) return false;
    }
    return true;
  });

  return [...filtered].sort((a, b) => {
    if (sort === 'largest') {
      if (b.recordsCount !== a.recordsCount) return b.recordsCount - a.recordsCount;
      return (b.year ?? 0) - (a.year ?? 0);
    }
    // Newest first
    const yearDiff = (b.year ?? 0) - (a.year ?? 0);
    if (yearDiff !== 0) return yearDiff;
    if (b.addedAt && a.addedAt && b.addedAt !== a.addedAt) {
      return b.addedAt.localeCompare(a.addedAt);
    }
    return b.recordsCount - a.recordsCount;
  });
}

export function getRemediationSteps(breach: BreachItem): string[] {
  const steps: string[] = [];

  if (breach.passwordRisk === 'plaintext' || breach.passwordRisk === 'easytocrack') {
    steps.push(
      `Change your ${breach.name} password immediately—credentials were exposed in ${
        breach.passwordRisk === 'plaintext' ? 'plaintext' : 'weak, easily crackable hashes'
      }.`
    );
    steps.push('Rotate any other accounts where you reused this same password using a password manager.');
  } else if (breach.hasPasswordExposure) {
    steps.push(`Update your ${breach.name} password to a unique, high-entropy 16+ character passphrase.`);
  }

  steps.push(`Enable app-based Two-Factor Authentication (2FA) or passkeys on ${breach.name} if still active.`);

  const lowerData = breach.exposedData.map((d) => d.toLowerCase());
  if (lowerData.some((d) => d.includes('phone') || d.includes('sms'))) {
    steps.push('Watch for SMS phishing (smishing) and add a carrier SIM-swap PIN to your mobile account.');
  }
  if (
    lowerData.some(
      (d) =>
        d.includes('credit') ||
        d.includes('bank') ||
        d.includes('financial') ||
        d.includes('social security') ||
        d.includes('government')
    )
  ) {
    steps.push('Review recent bank statements and consider placing a credit freeze with major credit bureaus.');
  }
  if (steps.length < 3) {
    steps.push('Stay alert for targeted phishing emails referencing your account history with this service.');
  }

  return steps.slice(0, 4);
}

export function normalizeGlobalBreachesResponse(
  raw: import('../types/breach').RawGlobalBreachesResponse
): BreachItem[] {
  const list = Array.isArray(raw?.exposedBreaches) ? raw.exposedBreaches : [];
  return list.map((item, index) => {
    const name = (item.breachID || 'Unknown Platform').trim();
    const domain = (item.domain || '').trim();
    const industry = (item.industry || 'General').trim() || 'General';
    const year = parseYearFromDate(item.breachedDate);
    const dateLabel = year ? String(year) : 'Unknown';
    const recordsCount =
      typeof item.exposedRecords === 'number' && Number.isFinite(item.exposedRecords) && item.exposedRecords > 0
        ? item.exposedRecords
        : 0;
    const exposedData = Array.isArray(item.exposedData)
      ? item.exposedData.map((d) => String(d).trim()).filter(Boolean)
      : [];
    const passwordRisk = parsePasswordRisk(item.passwordRisk);
    const hasPasswordExposure =
      exposedData.some((tag) => isPasswordDataClass(tag)) ||
      passwordRisk === 'plaintext' ||
      passwordRisk === 'easytocrack' ||
      passwordRisk === 'hardtocrack';

    return {
      id: `dir-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${year ?? 'na'}-${index}`,
      name,
      domain,
      industry,
      logo: (item.logo || '').trim(),
      year,
      dateLabel,
      recordsCount,
      exposedData,
      hasPasswordExposure,
      passwordRisk,
      verified: Boolean(item.verified),
      details: (
        item.exposureDescription ||
        'No additional incident narrative was published for this breach.'
      ).trim(),
      references: (item.referenceURL || '').trim(),
      addedAt: item.addedDate || item.breachedDate || null,
    };
  });
}

export function filterAndSortDirectoryBreaches(
  breaches: BreachItem[],
  options: import('../types/breach').DirectoryFilterOptions
): BreachItem[] {
  const query = options.searchQuery.trim().toLowerCase();

  const filtered = breaches.filter((breach) => {
    if (options.industry !== 'all' && breach.industry !== options.industry) {
      return false;
    }
    if (options.passwordRisk !== 'all' && breach.passwordRisk !== options.passwordRisk) {
      return false;
    }
    if (options.verified === 'verified' && !breach.verified) {
      return false;
    }
    if (options.verified === 'unverified' && breach.verified) {
      return false;
    }
    if (query) {
      const haystack = [
        breach.name,
        breach.domain,
        breach.industry,
        breach.dateLabel,
        ...breach.exposedData,
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(query)) return false;
    }
    return true;
  });

  return [...filtered].sort((a, b) => {
    if (options.sort === 'largest') {
      if (b.recordsCount !== a.recordsCount) return b.recordsCount - a.recordsCount;
      return (b.year ?? 0) - (a.year ?? 0);
    }
    const yearDiff = (b.year ?? 0) - (a.year ?? 0);
    if (yearDiff !== 0) return yearDiff;
    if (b.addedAt && a.addedAt && b.addedAt !== a.addedAt) {
      return b.addedAt.localeCompare(a.addedAt);
    }
    return b.recordsCount - a.recordsCount;
  });
}
