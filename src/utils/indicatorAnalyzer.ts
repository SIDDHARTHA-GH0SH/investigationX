import { classifyVerdict } from './malwareAnalyzer';
import type {
  CloudReputationResult,
  DetectionCheck,
  DnsSecuritySummary,
  ForensicThreatReport,
  IndicatorType,
  MacForensicInfo,
} from './threatTypes';

const SHA256_REGEX = /^[a-fA-F0-9]{64}$/;
const MAC_REGEX = /^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$/;
const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_REGEX = /^(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}$|^::1$/;

const HIGH_RISK_PAYLOAD_EXTENSIONS = [
  '.exe', '.scr', '.msi', '.ps1', '.vbs', '.bat', '.hta', '.iso', '.img', '.apk', '.dmg', '.cmd', '.dll',
];

const HIGH_RISK_TLDS = new Set([
  'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'buzz', 'work', 'country',
]);

const BRAND_KEYWORDS: Array<{ keyword: string; officialDomains: string[] }> = [
  { keyword: 'paypal', officialDomains: ['paypal.com'] },
  { keyword: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com'] },
  { keyword: 'google', officialDomains: ['google.com', 'googleapis.com', 'gstatic.com'] },
  { keyword: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
  { keyword: 'amazon', officialDomains: ['amazon.com', 'aws.amazon.com'] },
  { keyword: 'dhl', officialDomains: ['dhl.com'] },
  { keyword: 'fedex', officialDomains: ['fedex.com'] },
  { keyword: 'coinbase', officialDomains: ['coinbase.com'] },
  { keyword: 'chase', officialDomains: ['chase.com'] },
  { keyword: 'wallet', officialDomains: [] },
  { keyword: 'bank', officialDomains: [] },
];

const OPEN_REDIRECT_PARAMS = ['redirect', 'next', 'url', 'return', 'returnurl', 'goto', 'dest', 'target'];

// Local IEEE OUI vendor lookup table (used alongside api.macvendors.com when browser CORS restricts cross-origin requests)
export const LOCAL_OUI_VENDORS: Record<string, string> = {
  '00:00:0C': 'Cisco Systems, Inc.',
  '00:05:69': 'VMware, Inc.',
  '00:0C:29': 'VMware, Inc.',
  '00:50:56': 'VMware, Inc.',
  '08:00:27': 'Oracle VirtualBox',
  '52:54:00': 'QEMU / KVM Virtual NIC',
  '00:15:5D': 'Microsoft Hyper-V',
  '00:1A:2B': 'Ayecom Technology Co., Ltd.',
  '00:1B:63': 'Apple, Inc.',
  '3C:22:FB': 'Apple, Inc.',
  'A4:83:E7': 'Apple, Inc.',
  'F0:18:98': 'Apple, Inc.',
  'B8:27:EB': 'Raspberry Pi Foundation',
  'DC:A6:32': 'Raspberry Pi Trading Ltd',
  'E4:5F:01': 'Raspberry Pi Trading Ltd',
  '00:1A:11': 'Google, Inc.',
  '3C:5A:B4': 'Google, Inc.',
  'F4:F5:D8': 'Google, Inc.',
  '00:1B:21': 'Intel Corporate',
  '3C:97:0E': 'Intel Corporate',
  '8C:8D:28': 'Intel Corporate',
  '00:14:22': 'Dell Inc.',
  'D4:BE:D9': 'Dell Inc.',
  '00:17:A4': 'Hewlett Packard Enterprise',
  '3C:D9:2B': 'Hewlett Packard',
  '00:12:FB': 'Samsung Electronics Co., Ltd.',
  'C0:BD:D1': 'Samsung Electronics Co., Ltd.',
  '18:E8:29': 'Ubiquiti Inc.',
  '74:83:C2': 'Ubiquiti Inc.',
  '50:C7:BF': 'TP-Link Corporation Limited',
  'C0:25:E9': 'TP-Link Corporation Limited',
  '20:4E:7F': 'NETGEAR',
  '04:D4:C4': 'ASUSTek Computer Inc.',
  '00:E0:4C': 'Realtek Semiconductor Corp.',
  '24:0A:C4': 'Espressif Inc.',
  '30:AE:A4': 'Espressif Inc.',
  '44:65:0D': 'Amazon Technologies Inc.',
  'F0:27:2D': 'Amazon Technologies Inc.',
  '00:0D:3A': 'Microsoft Corporation',
  '28:18:78': 'Microsoft Corporation',
  '00:1D:60': 'ASUSTek Computer Inc.',
  '00:25:90': 'Super Micro Computer, Inc.',
  '00:09:0F': 'Fortinet Inc.',
  '00:1B:17': 'Palo Alto Networks',
  '00:05:85': 'Juniper Networks',
  '00:1C:73': 'Arista Networks',
  '00:1F:C6': 'ASUSTek Computer Inc.',
  '00:26:B9': 'Dell Inc.',
  '00:21:5A': 'Hewlett Packard',
  '00:0C:F1': 'Intel Corporate',
  '00:18:DE': 'Intel Corporate',
  '00:24:D7': 'Intel Corporate',
  'AC:DE:48': 'Private / IEEE Reserved',
  '00:1E:C2': 'Apple, Inc.',
  '28:CF:DA': 'Apple, Inc.',
  'B8:E8:56': 'Apple, Inc.',
  '00:13:77': 'Samsung Electronics Co., Ltd.',
  'D0:22:BE': 'Samsung Electronics Co., Ltd.',
  '00:04:20': 'Logitech / Slim Devices',
  '00:19:C5': 'Sony Interactive Entertainment',
  '00:17:AB': 'Nintendo Co., Ltd.',
  '00:0F:E2': 'Hangzhou H3C / Huawei',
  '64:09:80': 'Xiaomi Communications Co Ltd',
  'D8:50:E6': 'ASUSTek Computer Inc.',
  '54:EE:75': 'Wistron / Lenovo',
};

export function detectIndicatorType(rawInput: string): IndicatorType {
  const value = rawInput.trim();
  if (!value) return 'unknown';

  if (SHA256_REGEX.test(value)) return 'sha256';
  if (MAC_REGEX.test(value)) return 'mac';
  if (IPV4_REGEX.test(value) || IPV6_REGEX.test(value)) return 'ip';

  if (/^https?:\/\//i.test(value)) return 'url';
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/.*)?$/i.test(value) && !value.includes('@')) {
    return 'url';
  }
  return 'unknown';
}

export function normalizeUrlInput(rawUrl: string): URL | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    return new URL(withScheme);
  } catch {
    return null;
  }
}

export function buildUrlForensicReport(
  rawInput: string,
  dnsSummary?: DnsSecuritySummary,
  cloudReputation: CloudReputationResult[] = []
): ForensicThreatReport {
  const parsed = normalizeUrlInput(rawInput);
  if (!parsed) {
    throw new Error('Enter a valid website URL or domain (e.g., https://example.com).');
  }

  const hostname = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.toLowerCase();
  const fullLower = parsed.href.toLowerCase();
  const labels = hostname.split('.').filter(Boolean);
  const tld = labels.length >= 2 ? labels[labels.length - 1] : '';
  const registrable = labels.length >= 2 ? `${labels[labels.length - 2]}.${tld}` : hostname;

  const isRawIp = IPV4_REGEX.test(hostname) || hostname.startsWith('[');
  const checks: DetectionCheck[] = [];

  // 1. Direct Malware / Ransomware Payload Delivery Link Detection
  const payloadFlags: string[] = [];
  for (const ext of HIGH_RISK_PAYLOAD_EXTENSIONS) {
    if (pathname.endsWith(ext)) {
      payloadFlags.push(`Direct executable/script download (${ext})`);
    }
  }
  if (isRawIp && pathname.endsWith('.zip')) {
    payloadFlags.push('Direct .zip archive hosted on a raw IP address');
  }
  if (/\/wp-content\/uploads\/.*\.(?:exe|zip|js|vbs|ps1|hta|scr|php)$/i.test(pathname)) {
    payloadFlags.push('Compromised WordPress /wp-content/uploads/ payload masquerading');
  }

  if (payloadFlags.length > 0) {
    checks.push({
      id: 'url-payload-delivery',
      category: 'URL Payload Delivery',
      status: 'CRITICAL',
      title: 'Direct malware/ransomware payload delivery pattern detected',
      explanation: `Link points directly to a high-risk executable or compromised hosting path: ${payloadFlags.join('; ')}.`,
      remediation: 'Do not click or download files from this link. Block the host/URL in your firewall or web proxy.',
      matches: payloadFlags,
      scoreImpact: 65,
    });
  } else {
    checks.push({
      id: 'url-payload-delivery',
      category: 'URL Payload Delivery',
      status: 'PASS',
      title: 'No direct executable/script payload suffix detected',
      explanation: 'URL path does not directly serve .exe, .scr, .msi, .ps1, .vbs, .hta, .iso, or compromised WordPress upload executables.',
      remediation: 'No direct payload download path observed.',
      scoreImpact: 0,
    });
  }

  // 2. Phishing, Brand Spoofing & Obfuscation Heuristics
  const phishingFlags: string[] = [];
  let phishingScore = 0;

  if (parsed.protocol === 'http:') {
    phishingFlags.push('Unencrypted HTTP transport (no TLS encryption)');
    phishingScore += 14;
  }
  if (isRawIp) {
    phishingFlags.push(`Raw IP hostname (${hostname}) instead of verified domain`);
    phishingScore += 28;
  }
  if (hostname.includes('xn--')) {
    phishingFlags.push('Punycode / IDN homograph domain (xn--) — common lookalike spoofing');
    phishingScore += 35;
  }
  if (parsed.username || rawInput.includes('@')) {
    phishingFlags.push('Credential-masking "@" symbol in URL authority');
    phishingScore += 38;
  }
  if (labels.length >= 4 && !isRawIp) {
    phishingFlags.push(`Excessive subdomain depth (${labels.length} levels)`);
    phishingScore += 18;
  }
  if (HIGH_RISK_TLDS.has(tld)) {
    phishingFlags.push(`High-abuse phishing TLD (.${tld})`);
    phishingScore += 22;
  }

  // Brand impersonation check
  for (const brand of BRAND_KEYWORDS) {
    if (hostname.includes(brand.keyword)) {
      const isOfficial = brand.officialDomains.some(
        (d) => registrable === d || hostname.endsWith(`.${d}`)
      );
      if (!isOfficial) {
        phishingFlags.push(`Potential "${brand.keyword}" brand impersonation on domain "${registrable}"`);
        phishingScore += 32;
        break;
      }
    }
  }

  // Open redirect check
  for (const param of OPEN_REDIRECT_PARAMS) {
    const val = parsed.searchParams.get(param);
    if (val && /^https?:\/\//i.test(val)) {
      phishingFlags.push(`Open-redirect query parameter (?${param}=${val.slice(0, 40)})`);
      phishingScore += 20;
      break;
    }
  }

  // Non-standard port check
  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    phishingFlags.push(`Non-standard service port (:${parsed.port}) — frequently used by C2 or staging panels`);
    phishingScore += 18;
  }

  // XSS / SQLi / Path Traversal URL injection audit
  const decodedQueryAndPath = (() => {
    try {
      return decodeURIComponent(`${parsed.pathname}${parsed.search}`).toLowerCase();
    } catch {
      return `${parsed.pathname}${parsed.search}`.toLowerCase();
    }
  })();
  const injectionFlags: string[] = [];
  if (/<script\b|javascript:|onerror\s*=|onload\s*=|<iframe\b/i.test(decodedQueryAndPath)) {
    injectionFlags.push('Reflected XSS script payload in URL');
  }
  if (/(?:'\s*or\s*1\s*=\s*1|union\s+select\b|drop\s+table\b|waitfor\s+delay\b)/i.test(decodedQueryAndPath)) {
    injectionFlags.push('SQL injection payload pattern in URL');
  }
  if (/\.\.\/|\.\.\\|\/etc\/passwd/i.test(decodedQueryAndPath)) {
    injectionFlags.push('Directory traversal sequence (../) in URL');
  }

  if (phishingFlags.length > 0) {
    checks.push({
      id: 'url-phishing-heuristics',
      category: 'Website Transport & Phishing Audit',
      status: phishingScore >= 35 ? 'CRITICAL' : 'WARN',
      title: `${phishingFlags.length} phishing, transport, or spoofing indicator(s) found`,
      explanation: phishingFlags.join('; ') + '.',
      remediation: 'Never enter credentials or payment info on this link. Navigate directly to the organization’s official HTTPS domain via bookmark.',
      matches: phishingFlags,
      scoreImpact: Math.min(70, phishingScore),
    });
  } else {
    checks.push({
      id: 'url-phishing-heuristics',
      category: 'Website Transport & Phishing Audit',
      status: 'PASS',
      title: 'Clean HTTPS structure with standard port and no spoofing markers',
      explanation: 'No Punycode homographs, raw IP hostnames, @ authority masks, non-standard ports, open-redirect chains, or brand spoofing patterns were detected.',
      remediation: 'Still verify the destination page TLS certificate before signing in.',
      scoreImpact: 0,
    });
  }

  if (injectionFlags.length > 0) {
    checks.push({
      id: 'url-injection-audit',
      category: 'Web Injection (XSS / SQLi / LFI)',
      status: 'CRITICAL',
      title: `${injectionFlags.length} web exploitation vector(s) embedded in URL`,
      explanation: `Query parameters or path contain active exploit syntax: ${injectionFlags.join('; ')}.`,
      remediation: 'Do not open this link while authenticated to the target application; it may trigger reflected XSS or unauthorized queries.',
      matches: injectionFlags,
      scoreImpact: 45,
    });
  } else {
    checks.push({
      id: 'url-injection-audit',
      category: 'Web Injection (XSS / SQLi / LFI)',
      status: 'PASS',
      title: 'No reflected XSS, SQLi, or path-traversal strings in URL',
      explanation: 'URL path and query string contain no <script>, javascript:, UNION SELECT, or ../ traversal payloads.',
      remediation: 'No web-injection payload observed in the link itself.',
      scoreImpact: 0,
    });
  }

  // 3. Live DNS & Email Security Posture (Google DoH)
  if (dnsSummary) {
    if (dnsSummary.lookupStatus === 'nxdomain') {
      checks.push({
        id: 'dns-security',
        category: 'Live DNS & Domain Posture',
        status: 'WARN',
        title: 'Domain does not resolve (NXDOMAIN / sinkholed)',
        explanation: `Google DoH returned no active A records for ${dnsSummary.hostname}. Newly burned phishing domains frequently disappear rapidly.`,
        remediation: 'Treat non-resolving links from unsolicited messages with caution.',
        scoreImpact: 16,
      });
    } else if (dnsSummary.lookupStatus === 'resolved') {
      const fastFluxRisk =
        dnsSummary.aRecords.length >= 8 ||
        (typeof dnsSummary.minTtl === 'number' && dnsSummary.minTtl > 0 && dnsSummary.minTtl <= 45);
      const postureBits = [
        `${dnsSummary.aRecords.length} A record(s)`,
        dnsSummary.aaaaRecords && dnsSummary.aaaaRecords.length > 0
          ? `${dnsSummary.aaaaRecords.length} AAAA`
          : null,
        dnsSummary.mxRecords && dnsSummary.mxRecords.length > 0
          ? `${dnsSummary.mxRecords.length} MX`
          : null,
        typeof dnsSummary.minTtl === 'number' ? `TTL ${dnsSummary.minTtl}s` : null,
        dnsSummary.hasSpf ? 'SPF present' : 'No SPF',
        dnsSummary.hasDmarc ? 'DMARC present' : 'No DMARC',
      ].filter(Boolean);
      checks.push({
        id: 'dns-security',
        category: 'Live DNS & Domain Posture',
        status: fastFluxRisk ? 'WARN' : 'PASS',
        title: fastFluxRisk
          ? `Rapid DNS rotation / low TTL detected (${dnsSummary.aRecords.length} A, TTL ${dnsSummary.minTtl ?? '?'}s)`
          : `Live DNS resolved (${dnsSummary.aRecords.slice(0, 2).join(', ')})`,
        explanation: `Google DoH telemetry for ${dnsSummary.hostname}: ${postureBits.join(' · ')}.`,
        remediation: !dnsSummary.hasSpf && !dnsSummary.hasDmarc
          ? 'Missing SPF/DMARC records make this domain easier to impersonate in phishing campaigns.'
          : 'DNS resolution, routing records, and email authentication posture verified.',
        matches: dnsSummary.aRecords.slice(0, 6),
        scoreImpact: fastFluxRisk ? 12 : 0,
      });
    }
  }

  // 4. Optional Cloud Reputation (VirusTotal)
  const malCloud = cloudReputation.filter((c) => c.status === 'malicious');
  if (malCloud.length > 0) {
    checks.push({
      id: 'url-cloud-rep',
      category: 'Cloud Reputation',
      status: 'CRITICAL',
      title: `Flagged malicious by ${malCloud.map((c) => c.source).join(', ')}`,
      explanation: malCloud.map((c) => `${c.source}: ${c.summary}`).join(' · '),
      remediation: 'Block this URL immediately and alert anyone who clicked it to rotate credentials.',
      scoreImpact: 70,
    });
  } else if (cloudReputation.length > 0) {
    checks.push({
      id: 'url-cloud-rep',
      category: 'Cloud Reputation',
      status: 'PASS',
      title: 'Cloud threat intelligence lookup complete',
      explanation: cloudReputation.map((c) => `${c.source}: ${c.summary}`).join(' · '),
      remediation: 'No cloud blacklist hits returned.',
      scoreImpact: 0,
    });
  }

  const threatScore = Math.max(
    0,
    Math.min(100, checks.reduce((s, c) => s + c.scoreImpact, 0))
  );
  const verdictMeta = classifyVerdict(threatScore);

  return {
    id: `url-${Date.now()}`,
    targetType: 'url',
    targetLabel: fullLower.length > 100 ? `${parsed.href.slice(0, 97)}...` : parsed.href,
    scannedAt: new Date().toISOString(),
    threatScore,
    verdict: verdictMeta.verdict,
    verdictHeadline: verdictMeta.headline,
    verdictSummary: verdictMeta.summary,
    checks,
    dnsSummary,
    cloudReputation,
  };
}

export function parseMacAddressBits(rawMac: string): {
  normalizedMac: string;
  ouiPrefix: string;
  isLocallyAdministered: boolean;
  isMulticast: boolean;
  localVendor: string | null;
} {
  const hex = rawMac.replace(/[^0-9A-Fa-f]/g, '').toUpperCase();
  if (hex.length !== 12) {
    throw new Error('Invalid IEEE 802 48-bit MAC address. Expected 12 hexadecimal digits (e.g., 00:1A:2B:3C:4D:5E).');
  }
  const pairs: string[] = [];
  for (let i = 0; i < 12; i += 2) {
    pairs.push(hex.slice(i, i + 2));
  }
  const normalizedMac = pairs.join(':');
  const ouiPrefix = pairs.slice(0, 3).join(':');
  const firstOctet = Number.parseInt(pairs[0], 16);

  // IEEE 802 first-octet bits: bit 0 (0x01) = Multicast/Unicast, bit 1 (0x02) = LAA/UAA
  const isMulticast = (firstOctet & 0x01) !== 0;
  const isLocallyAdministered = (firstOctet & 0x02) !== 0;
  const localVendor = LOCAL_OUI_VENDORS[ouiPrefix] ?? null;

  return {
    normalizedMac,
    ouiPrefix,
    isLocallyAdministered,
    isMulticast,
    localVendor,
  };
}

export function buildMacForensicReport(
  rawMac: string,
  liveVendor?: string | null
): ForensicThreatReport {
  const parsed = parseMacAddressBits(rawMac);

  const vendor =
    liveVendor ||
    parsed.localVendor ||
    (parsed.isLocallyAdministered
      ? 'Locally Administered / Randomized Address (No OUI Owner)'
      : 'Unlisted OUI Manufacturer');

  const vendorSource: MacForensicInfo['vendorSource'] = liveVendor
    ? 'macvendors.com'
    : parsed.localVendor
    ? 'Local IEEE OUI Database'
    : 'Unlisted / Randomized';

  const macInfo: MacForensicInfo = {
    normalizedMac: parsed.normalizedMac,
    ouiPrefix: parsed.ouiPrefix,
    addressType: parsed.isLocallyAdministered
      ? 'LAA (Randomized / Locally Administered)'
      : 'UAA (Burned-in Hardware)',
    transmissionMode: parsed.isMulticast ? 'Multicast' : 'Unicast',
    vendor,
    vendorSource,
  };

  const checks: DetectionCheck[] = [
    {
      id: 'mac-bit-audit',
      category: 'IEEE 802 Bit Analysis',
      status: parsed.isLocallyAdministered ? 'WARN' : 'PASS',
      title: parsed.isLocallyAdministered
        ? 'Locally Administered (LAA) — Randomized or Spoofed MAC'
        : 'Universally Administered (UAA) — Burned-in Hardware MAC',
      explanation: parsed.isLocallyAdministered
        ? `First-octet bit 1 (0x02) is set on ${parsed.normalizedMac}. This indicates OS privacy randomization, virtual NIC assignment, or intentional MAC spoofing.`
        : `First-octet bit 1 (0x02) is clear, matching a standard manufacturer-assigned hardware OUI (${parsed.ouiPrefix}).`,
      remediation: parsed.isLocallyAdministered
        ? 'Confirm whether this device uses Wi-Fi MAC randomization or represents an unauthorized spoofed host on your LAN.'
        : 'Hardware OUI bit structure is standard.',
      scoreImpact: parsed.isLocallyAdministered ? 20 : 0,
    },
    {
      id: 'mac-vendor-oui',
      category: 'Hardware Vendor OUI',
      status: 'PASS',
      title: `Vendor: ${vendor}`,
      explanation: `OUI prefix ${parsed.ouiPrefix} resolved via ${vendorSource}. Transmission mode: ${macInfo.transmissionMode}.`,
      remediation: 'Cross-check this hardware manufacturer against your network asset inventory.',
      scoreImpact: 0,
    },
  ];

  const threatScore = checks.reduce((s, c) => s + c.scoreImpact, 0);
  const verdictMeta = classifyVerdict(threatScore);

  return {
    id: `mac-${Date.now()}`,
    targetType: 'mac',
    targetLabel: parsed.normalizedMac,
    scannedAt: new Date().toISOString(),
    threatScore,
    verdict: verdictMeta.verdict,
    verdictHeadline: verdictMeta.headline,
    verdictSummary: verdictMeta.summary,
    checks,
    macInfo,
    cloudReputation: [],
  };
}

export function buildIpForensicReport(ip: string): ForensicThreatReport {
  const trimmed = ip.trim();
  const isV4 = IPV4_REGEX.test(trimmed);
  const isV6 = IPV6_REGEX.test(trimmed);
  if (!isV4 && !isV6) {
    throw new Error('Enter a valid IPv4 or IPv6 address.');
  }

  let scope = 'Public Internet Routable';
  let isPrivate = false;
  if (isV4) {
    const octets = trimmed.split('.').map(Number);
    if (octets[0] === 10 || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) || (octets[0] === 192 && octets[1] === 168)) {
      scope = 'Private RFC 1918 LAN Address';
      isPrivate = true;
    } else if (octets[0] === 127) {
      scope = 'Local Loopback (127.0.0.0/8)';
      isPrivate = true;
    } else if (octets[0] === 169 && octets[1] === 254) {
      scope = 'Link-Local APIPA (169.254.0.0/16)';
      isPrivate = true;
    } else if (octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127) {
      scope = 'Carrier-Grade NAT (RFC 6598)';
      isPrivate = true;
    }
  } else if (trimmed === '::1' || trimmed.toLowerCase().startsWith('fe80:') || trimmed.toLowerCase().startsWith('fc') || trimmed.toLowerCase().startsWith('fd')) {
    scope = 'Private / Link-Local IPv6';
    isPrivate = true;
  }

  const checks: DetectionCheck[] = [
    {
      id: 'ip-classification',
      category: 'IP Address Telemetry',
      status: 'PASS',
      title: `${isV4 ? 'IPv4' : 'IPv6'} · ${scope}`,
      explanation: isPrivate
        ? `${trimmed} is a non-routable internal/private address and cannot be reached directly from the public internet.`
        : `${trimmed} is a public routable IP address. Direct HTTP links to raw public IPs without TLS certificates are frequently used by malware C2 servers.`,
      remediation: isPrivate
        ? 'Audit internal DHCP/ARP leases if this host exhibits suspicious outbound traffic.'
        : 'Verify ASN ownership and check firewall logs before allowlisting direct IP traffic.',
      scoreImpact: 0,
    },
  ];

  const verdictMeta = classifyVerdict(0);
  return {
    id: `ip-${Date.now()}`,
    targetType: 'ip',
    targetLabel: trimmed,
    scannedAt: new Date().toISOString(),
    threatScore: 0,
    verdict: verdictMeta.verdict,
    verdictHeadline: verdictMeta.headline,
    verdictSummary: verdictMeta.summary,
    checks,
    cloudReputation: [],
  };
}

export function buildHashForensicReport(
  sha256: string,
  cloudReputation: CloudReputationResult[]
): ForensicThreatReport {
  const cleanHash = sha256.trim().toLowerCase();
  const malicious = cloudReputation.filter((c) => c.status === 'malicious');
  const knownClean = cloudReputation.filter((c) => c.status === 'clean');

  const checks: DetectionCheck[] = [
    {
      id: 'hash-format',
      category: 'SHA-256 Digest Integrity',
      status: 'PASS',
      title: 'Valid 256-bit SHA-256 cryptographic digest',
      explanation: `Normalized digest: ${cleanHash}`,
      remediation: 'Upload the original binary file in the dropzone for full local static ransomware/trojan inspection.',
      scoreImpact: 0,
    },
    {
      id: 'hash-cloud',
      category: 'Cloud Reputation',
      status: malicious.length > 0 ? 'CRITICAL' : 'PASS',
      title:
        malicious.length > 0
          ? `Malicious hash match (${malicious.map((m) => m.source).join(', ')})`
          : knownClean.length > 0
          ? `Verified known-good software (${knownClean[0].source})`
          : 'Hash lookup completed',
      explanation:
        cloudReputation.length > 0
          ? cloudReputation.map((c) => `${c.source}: ${c.summary}`).join(' · ')
          : 'No cloud threat intelligence hits returned.',
      remediation:
        malicious.length > 0
          ? 'Quarantine any host files matching this SHA-256 hash immediately.'
          : 'Drop the raw file above to run local static binary heuristics as well.',
      scoreImpact: malicious.length > 0 ? 75 : 0,
    },
  ];

  const score = Math.min(100, checks.reduce((s, c) => s + c.scoreImpact, 0));
  const verdictMeta = classifyVerdict(score);

  return {
    id: `hash-${cleanHash.slice(0, 12)}-${Date.now()}`,
    targetType: 'sha256',
    targetLabel: cleanHash,
    scannedAt: new Date().toISOString(),
    threatScore: score,
    verdict: verdictMeta.verdict,
    verdictHeadline: verdictMeta.headline,
    verdictSummary: verdictMeta.summary,
    checks,
    sha256: cleanHash,
    cloudReputation,
  };
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function generatePrintableHtmlReport(report: ForensicThreatReport): string {
  const verdictColor =
    report.verdict === 'CRITICAL THREAT'
      ? '#dc2626'
      : report.verdict === 'SUSPICIOUS'
      ? '#d97706'
      : '#059669';

  const checkRows = report.checks
    .map(
      (chk) => `
      <tr>
        <td style="padding:10px;border-bottom:1px solid #e2e8f0;font-weight:600;">${escapeHtml(chk.category)}</td>
        <td style="padding:10px;border-bottom:1px solid #e2e8f0;font-weight:700;color:${
          chk.status === 'CRITICAL' ? '#dc2626' : chk.status === 'WARN' ? '#d97706' : '#059669'
        };">${escapeHtml(chk.status)}</td>
        <td style="padding:10px;border-bottom:1px solid #e2e8f0;">
          <div style="font-weight:600;margin-bottom:4px;">${escapeHtml(chk.title)}</div>
          <div style="font-size:13px;color:#475569;">${escapeHtml(chk.explanation)}</div>
          <div style="font-size:12px;color:#0f172a;margin-top:4px;"><strong>Guidance:</strong> ${escapeHtml(chk.remediation)}</div>
        </td>
      </tr>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>!nvestigationX Security Report — ${escapeHtml(report.targetLabel)}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; max-width: 960px; margin: 32px auto; padding: 0 24px; line-height: 1.5; }
    .verdict { border: 2px solid ${verdictColor}; border-radius: 12px; padding: 20px; margin: 20px 0; background: #f8fafc; }
    table { width: 100%; border-collapse: collapse; margin-top: 16px; }
    th { text-align: left; padding: 10px; background: #f1f5f9; border-bottom: 2px solid #cbd5e1; font-size: 13px; }
    code { font-family: monospace; font-size: 12px; background: #f1f5f9; padding: 2px 6px; border-radius: 4px; word-break: break-all; }
  </style>
</head>
<body>
  <h1>!nvestigationX Cyber-Forensic Security Report</h1>
  <p style="color:#475569;">Generated: ${escapeHtml(report.scannedAt)} · Target (${escapeHtml(report.targetType.toUpperCase())}): <code>${escapeHtml(report.targetLabel)}</code></p>
  <div class="verdict">
    <div style="font-size:13px;font-weight:700;color:${verdictColor};">THREAT SCORE: ${report.threatScore} / 100 · ${escapeHtml(report.verdict)}</div>
    <h2 style="margin:6px 0 8px;">${escapeHtml(report.verdictHeadline)}</h2>
    <p style="margin:0;color:#334155;">${escapeHtml(report.verdictSummary)}</p>
  </div>
  ${
    report.sha256
      ? `<p><strong>SHA-256:</strong> <code>${escapeHtml(report.sha256)}</code>${
          report.md5 ? `<br /><strong>MD5:</strong> <code>${escapeHtml(report.md5)}</code>` : ''
        }</p>`
      : ''
  }
  <h3>Categorized Detection Matrix</h3>
  <table>
    <thead><tr><th>Engine Check</th><th>Status</th><th>Finding &amp; Remediation</th></tr></thead>
    <tbody>${checkRows}</tbody>
  </table>
  <p style="margin-top:32px;font-size:12px;color:#64748b;">Generated 100% locally via !nvestigationX — All-in-One Cyber Forensic, Threat Intelligence &amp; Digital Investigation Suite.</p>
</body>
</html>`;
}
