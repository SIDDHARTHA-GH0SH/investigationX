/**
 * Pure client-side Scam Text, SMS & Phishing Message Analysis Engine.
 * Extracts embedded links/shortlinks/domains, detects social-engineering red flags,
 * brand-vs-domain impersonation, financial/OTP/seed-phrase lures, and Unicode homoglyphs.
 * Outputs character-offset spans for safe React JSX highlighting (zero raw HTML injection).
 */

export type ScamVerdictLevel = 'LOW RISK' | 'SUSPICIOUS MESSAGE' | 'HIGH-RISK SCAM';

export interface ExtractedMessageLink {
  rawText: string;
  normalizedUrl: string;
  hostname: string;
  isShortener: boolean;
  isRawIp: boolean;
  isHttpOnly: boolean;
}

export interface ScamFinding {
  id: string;
  category:
    | 'Urgency & Fear'
    | 'Financial / OTP / Seed Theft'
    | 'Brand Impersonation'
    | 'Unicode Obfuscation'
    | 'Suspicious Link';
  severity: 'critical' | 'warn';
  title: string;
  detail: string;
  matchedPhrases: string[];
  scoreImpact: number;
}

export interface HighlightSegment {
  text: string;
  highlighted: boolean;
  severity?: 'critical' | 'warn';
  reason?: string;
}

export interface ScamMessageReport {
  riskScore: number; // 0..100
  verdict: ScamVerdictLevel;
  headline: string;
  summary: string;
  extractedLinks: ExtractedMessageLink[];
  findings: ScamFinding[];
  segments: HighlightSegment[];
  safetyAdvice: string[];
}

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'cutt.ly',
  'rb.gy',
  'rebrand.ly',
  'shorturl.at',
  'tiny.cc',
  's.id',
  'v.gd',
]);

const URGENCY_PATTERNS: Array<{ label: string; regex: RegExp; weight: number }> = [
  { label: 'Account suspension threat', regex: /\b(?:account|card|wallet|profile)\s+(?:will\s+be\s+)?(?:suspended|blocked|frozen|deactivated|terminated|locked)\b/gi, weight: 22 },
  { label: 'Expired KYC / verification urgency', regex: /\b(?:kyc\s+(?:expired|pending|suspended|update)|verify\s+(?:your\s+)?(?:account|identity|kyc)\s+(?:immediately|now|today))\b/gi, weight: 24 },
  { label: 'Strict time pressure', regex: /\b(?:within\s+(?:\d+\s+)?(?:hours?|hrs?|minutes?|mins?)|in\s+24\s*hours?|act\s+now|urgent\s+action\s+required|final\s+warning|last\s+chance)\b/gi, weight: 16 },
  { label: 'Legal / police / arrest intimidation', regex: /\b(?:legal\s+action|arrest\s+warrant|court\s+summons|police\s+case|tax\s+penalty|lawsuit\s+filed)\b/gi, weight: 24 },
  { label: 'Unauthorized login fear lure', regex: /\b(?:unauthorized\s+(?:login|sign-?in|transaction|debit)|suspicious\s+activity\s+detected|unusual\s+sign-?in)\b/gi, weight: 18 },
];

const FINANCIAL_THEFT_PATTERNS: Array<{ label: string; regex: RegExp; weight: number }> = [
  { label: 'OTP / verification code harvesting', regex: /\b(?:share|send|enter|confirm|verify)\s+(?:your\s+)?(?:otp|one[- ]time\s+password|pin|cvv|passcode|verification\s+code)\b/gi, weight: 32 },
  { label: 'Crypto seed phrase / private key theft', regex: /\b(?:12[- ]word|24[- ]word|seed\s+phrase|recovery\s+phrase|secret\s+phrase|private\s+key|connect\s+wallet\s+to\s+claim)\b/gi, weight: 38 },
  { label: 'UPI / banking refund or collect lure', regex: /\b(?:upi\s+pin|accept\s+(?:the\s+)?collect\s+request|claim\s+(?:your\s+)?(?:refund|cashback|reward)|tax\s+refund\s+pending)\b/gi, weight: 28 },
  { label: 'Lottery / prize / inheritance scam', regex: /\b(?:lottery\s+winner|you\s+have\s+won|claim\s+your\s+prize|million\s+dollars?|guaranteed\s+returns?|double\s+your\s+(?:bitcoin|crypto|money))\b/gi, weight: 26 },
  { label: 'Parcel customs / unpaid delivery fee', regex: /\b(?:parcel\s+(?:held|detained|on\s+hold)|customs\s+fee|redelivery\s+fee|unpaid\s+postage|address\s+incomplete\s+for\s+delivery)\b/gi, weight: 22 },
  { label: 'Remote task / prepaid job scam', regex: /\b(?:part[- ]time\s+(?:job|work)\s+from\s+home|daily\s+salary\s+\$?\d+|like\s+youtube\s+videos?\s+and\s+earn|telegram\s+mentor)\b/gi, weight: 22 },
];

const IMPERSONATED_BRANDS: Array<{
  brand: string;
  regex: RegExp;
  officialDomains: string[];
}> = [
  { brand: 'SBI', regex: /\b(?:sbi|state\s+bank\s+of\s+india|yono\s+sbi)\b/i, officialDomains: ['sbi.co.in', 'onlinesbi.sbi'] },
  { brand: 'HDFC Bank', regex: /\bhdfc(?:\s+bank)?\b/i, officialDomains: ['hdfcbank.com', 'hdfc.com'] },
  { brand: 'ICICI Bank', regex: /\bicici(?:\s+bank)?\b/i, officialDomains: ['icicibank.com'] },
  { brand: 'PayPal', regex: /\bpaypal\b/i, officialDomains: ['paypal.com'] },
  { brand: 'Amazon', regex: /\bamazon\b/i, officialDomains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amzn.to'] },
  { brand: 'Google', regex: /\bgoogle(?:\s+pay|\s+account)?\b/i, officialDomains: ['google.com', 'accounts.google.com', 'pay.google.com'] },
  { brand: 'Apple', regex: /\b(?:apple\s+id|icloud|apple\s+pay)\b/i, officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'Microsoft', regex: /\b(?:microsoft|office\s*365|outlook)\b/i, officialDomains: ['microsoft.com', 'office.com', 'live.com', 'outlook.com'] },
  { brand: 'DHL', regex: /\bdhl\b/i, officialDomains: ['dhl.com'] },
  { brand: 'FedEx', regex: /\bfedex\b/i, officialDomains: ['fedex.com'] },
  { brand: 'USPS', regex: /\busps\b/i, officialDomains: ['usps.com'] },
  { brand: 'Netflix', regex: /\bnetflix\b/i, officialDomains: ['netflix.com'] },
  { brand: 'Coinbase', regex: /\bcoinbase\b/i, officialDomains: ['coinbase.com'] },
  { brand: 'Binance', regex: /\bbinance\b/i, officialDomains: ['binance.com'] },
  { brand: 'MetaMask', regex: /\bmetamask\b/i, officialDomains: ['metamask.io'] },
  { brand: 'IRS / Tax Authority', regex: /\b(?:irs|hmrc|income\s+tax\s+department)\b/i, officialDomains: ['irs.gov', 'gov.uk', 'incometax.gov.in'] },
];

const IPV4_HOST_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

// Matches explicit http(s) URLs OR bare domain/path strings like bit.ly/abc or sbi-kyc-update.xyz/verify
const LINK_EXTRACTOR_RE =
  /\b(?:https?:\/\/[^\s"'<>()[\]]+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|in|uk|xyz|top|click|site|online|info|ly|me|cc|tk|ml|ga|cf|gq|zip|mov|app|dev|ai|gov|edu|sbi|at|gd|gy|id)(?:\/[^\s"'<>()[\]]*)?)/gi;

export function extractLinksFromMessage(text: string): ExtractedMessageLink[] {
  const seen = new Set<string>();
  const links: ExtractedMessageLink[] = [];

  for (const match of text.matchAll(LINK_EXTRACTOR_RE)) {
    const rawMatched = match[0].replace(/[.,!?;:]+$/, '');
    if (!rawMatched || rawMatched.includes('@')) continue;
    if (match.index !== undefined && match.index > 0 && text[match.index - 1] === '@') {
      continue;
    }

    // Ignore decimal numbers or filenames like report.pdf unless explicit http(s)
    if (!/^https?:\/\//i.test(rawMatched) && /\.(?:pdf|doc|docx|txt|png|jpg|mp4|zip)$/i.test(rawMatched)) {
      continue;
    }

    const withScheme = /^https?:\/\//i.test(rawMatched) ? rawMatched : `https://${rawMatched}`;
    let parsed: URL;
    try {
      parsed = new URL(withScheme);
    } catch {
      continue;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;

    const hostname = parsed.hostname.toLowerCase();
    const key = parsed.href.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);

    links.push({
      rawText: rawMatched,
      normalizedUrl: parsed.href,
      hostname,
      isShortener: URL_SHORTENERS.has(hostname),
      isRawIp: IPV4_HOST_RE.test(hostname),
      isHttpOnly: /^http:\/\//i.test(rawMatched),
    });
  }

  return links.slice(0, 10);
}

interface RawSpan {
  start: number;
  end: number;
  severity: 'critical' | 'warn';
  reason: string;
}

function buildHighlightSegments(text: string, spans: RawSpan[]): HighlightSegment[] {
  if (!text) return [];
  if (spans.length === 0) return [{ text, highlighted: false }];

  // Sort by start offset, preferring critical & longer spans on tie
  const sorted = [...spans].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    if (a.severity !== b.severity) return a.severity === 'critical' ? -1 : 1;
    return b.end - a.end;
  });

  // Merge/deduplicate overlapping spans cleanly
  const merged: RawSpan[] = [];
  for (const span of sorted) {
    if (span.start >= span.end) continue;
    const prev = merged[merged.length - 1];
    if (!prev || span.start >= prev.end) {
      merged.push({ ...span });
    } else if (span.end > prev.end) {
      prev.end = span.end;
      if (span.severity === 'critical') prev.severity = 'critical';
    }
  }

  const segments: HighlightSegment[] = [];
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      segments.push({ text: text.slice(cursor, span.start), highlighted: false });
    }
    segments.push({
      text: text.slice(span.start, span.end),
      highlighted: true,
      severity: span.severity,
      reason: span.reason,
    });
    cursor = span.end;
  }
  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor), highlighted: false });
  }
  return segments;
}

export function analyzeScamMessage(
  rawText: string,
  vtMaliciousLinksCount = 0
): ScamMessageReport {
  const text = rawText.trim();
  const extractedLinks = extractLinksFromMessage(text);
  const findings: ScamFinding[] = [];
  const spans: RawSpan[] = [];

  const collectMatches = (
    patterns: Array<{ label: string; regex: RegExp; weight: number }>,
    category: ScamFinding['category'],
    severity: 'critical' | 'warn'
  ) => {
    const matchedLabels: string[] = [];
    const matchedPhrases: string[] = [];
    let scoreSum = 0;

    for (const pat of patterns) {
      const re = new RegExp(pat.regex.source, pat.regex.flags);
      let hit = false;
      for (const m of text.matchAll(re)) {
        if (m.index === undefined) continue;
        hit = true;
        matchedPhrases.push(m[0]);
        spans.push({
          start: m.index,
          end: m.index + m[0].length,
          severity,
          reason: pat.label,
        });
      }
      if (hit) {
        matchedLabels.push(pat.label);
        scoreSum += pat.weight;
      }
    }

    if (matchedLabels.length > 0) {
      findings.push({
        id: `scam-${category.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
        category,
        severity,
        title: `${matchedLabels.length} ${category.toLowerCase()} trigger${matchedLabels.length === 1 ? '' : 's'} detected`,
        detail: matchedLabels.join(' · '),
        matchedPhrases: Array.from(new Set(matchedPhrases)).slice(0, 6),
        scoreImpact: Math.min(48, scoreSum),
      });
    }
  };

  // 1. Urgency & Fear Triggers
  collectMatches(URGENCY_PATTERNS, 'Urgency & Fear', 'warn');

  // 2. Financial / UPI / OTP / Seed-Phrase Theft
  collectMatches(FINANCIAL_THEFT_PATTERNS, 'Financial / OTP / Seed Theft', 'critical');

  // 3. Brand Impersonation vs Extracted Domain Mismatch
  const impersonationMatches: string[] = [];
  for (const entry of IMPERSONATED_BRANDS) {
    const brandHit = text.match(entry.regex);
    if (!brandHit) continue;
    if (extractedLinks.length > 0) {
      const mismatchedLinks = extractedLinks.filter((lnk) => {
        const matchesOfficial = entry.officialDomains.some(
          (d) => lnk.hostname === d || lnk.hostname.endsWith(`.${d}`)
        );
        return !matchesOfficial;
      });
      if (mismatchedLinks.length > 0) {
        impersonationMatches.push(
          `Claims "${entry.brand}" but links to unverified host "${mismatchedLinks[0].hostname}"`
        );
        const linkIdx = text.indexOf(mismatchedLinks[0].rawText);
        if (linkIdx >= 0) {
          spans.push({
            start: linkIdx,
            end: linkIdx + mismatchedLinks[0].rawText.length,
            severity: 'critical',
            reason: `Domain mismatch for ${entry.brand}`,
          });
        }
      }
    }
  }

  if (impersonationMatches.length > 0) {
    findings.push({
      id: 'scam-brand-impersonation',
      category: 'Brand Impersonation',
      severity: 'critical',
      title: 'Sender brand does not match embedded destination domain',
      detail: impersonationMatches.join('; '),
      matchedPhrases: impersonationMatches,
      scoreImpact: 36,
    });
  }

  // 4. Homoglyph / Invisible Unicode Obfuscation
  const hasLatin = /[A-Za-z]/.test(text);
  const hasCyrillicOrGreek = /[\u0400-\u04FF\u0370-\u03FF]/.test(text);
  const zeroWidthMatches = text.match(/[\u200B-\u200D\uFEFF\u2060]/g) || [];
  const obfReasons: string[] = [];
  if (hasLatin && hasCyrillicOrGreek) {
    obfReasons.push('Mixed Latin + Cyrillic/Greek homoglyph lookalike characters');
  }
  if (zeroWidthMatches.length > 0) {
    obfReasons.push(`${zeroWidthMatches.length} invisible zero-width Unicode character(s)`);
  }
  if (obfReasons.length > 0) {
    findings.push({
      id: 'scam-unicode-obfuscation',
      category: 'Unicode Obfuscation',
      severity: 'critical',
      title: 'Invisible Unicode or homoglyph spoofing detected',
      detail: `${obfReasons.join(' · ')}. Attackers inject lookalike scripts or zero-width spaces to bypass spam filters.`,
      matchedPhrases: obfReasons,
      scoreImpact: 26,
    });
  }

  // 5. Shortened / Raw-IP / Unencrypted Links
  const riskyLinkReasons: string[] = [];
  for (const lnk of extractedLinks) {
    if (lnk.isShortener) {
      riskyLinkReasons.push(`Masked shortened link (${lnk.hostname})`);
    }
    if (lnk.isRawIp) {
      riskyLinkReasons.push(`Direct raw IP link (${lnk.hostname})`);
    }
    if (lnk.isHttpOnly) {
      riskyLinkReasons.push(`Unencrypted HTTP link (${lnk.rawText})`);
    }
    if (lnk.isShortener || lnk.isRawIp) {
      const idx = text.indexOf(lnk.rawText);
      if (idx >= 0) {
        spans.push({
          start: idx,
          end: idx + lnk.rawText.length,
          severity: 'warn',
          reason: lnk.isShortener ? 'Shortened destination link' : 'Raw IP link',
        });
      }
    }
  }
  if (riskyLinkReasons.length > 0) {
    findings.push({
      id: 'scam-risky-links',
      category: 'Suspicious Link',
      severity: extractedLinks.some((l) => l.isRawIp) ? 'critical' : 'warn',
      title: `${riskyLinkReasons.length} obfuscated or high-risk embedded link pattern(s)`,
      detail: riskyLinkReasons.join(' · '),
      matchedPhrases: extractedLinks.map((l) => l.rawText),
      scoreImpact: extractedLinks.some((l) => l.isRawIp) ? 28 : 16,
    });
  }

  // 6. Live VirusTotal Malicious Link Elevation
  if (vtMaliciousLinksCount > 0) {
    findings.unshift({
      id: 'scam-vt-malicious',
      category: 'Suspicious Link',
      severity: 'critical',
      title: `VirusTotal flagged ${vtMaliciousLinksCount} embedded link(s) as malicious`,
      detail: 'One or more URLs extracted from this message are actively flagged by VirusTotal security vendors.',
      matchedPhrases: extractedLinks.map((l) => l.hostname),
      scoreImpact: 55,
    });
  }

  const rawScore = findings.reduce((sum, f) => sum + f.scoreImpact, 0);
  const riskScore = Math.max(0, Math.min(100, rawScore));

  let verdict: ScamVerdictLevel = 'LOW RISK';
  let headline = 'LOW RISK — No Strong Scam or Phishing Patterns Detected';
  let summary =
    'Linguistic heuristics found no high-confidence urgency coercion, credential harvesting, or brand domain spoofing in this text.';

  if (riskScore >= 50) {
    verdict = 'HIGH-RISK SCAM';
    headline = 'HIGH-RISK SCAM — Strong Social Engineering / Phishing Indicators';
    summary =
      'Multiple classic phishing, impersonation, or credential-theft markers were detected. Do not click embedded links, call numbers inside the message, or share any OTP/PIN/seed phrase.';
  } else if (riskScore >= 20) {
    verdict = 'SUSPICIOUS MESSAGE';
    headline = 'SUSPICIOUS — Caution Advised Before Clicking or Replying';
    summary =
      'Potentially manipulative language, shortened links, or unverified claims were detected. Verify directly through the official app or website rather than this message.';
  }

  const safetyAdvice: string[] = [];
  if (findings.some((f) => f.category === 'Financial / OTP / Seed Theft')) {
    safetyAdvice.push(
      'Legitimate banks, support teams, and wallet providers NEVER ask for OTPs, UPI PINs, or 12/24-word recovery seed phrases.'
    );
  }
  if (findings.some((f) => f.category === 'Brand Impersonation')) {
    safetyAdvice.push(
      'Ignore the embedded link and open the organization’s official app or manually type its known domain.'
    );
  }
  if (extractedLinks.length > 0) {
    safetyAdvice.push(
      'Inspect every VirusTotal URL verdict below before visiting any destination.'
    );
  }
  if (safetyAdvice.length === 0) {
    safetyAdvice.push(
      'Even when linguistic checks look clean, verify unexpected payment or account requests via a separate trusted channel.'
    );
  }

  return {
    riskScore,
    verdict,
    headline,
    summary,
    extractedLinks,
    findings,
    segments: buildHighlightSegments(text, spans),
    safetyAdvice,
  };
}
