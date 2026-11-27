import type { HexDumpRow } from './stegoEngine';

export type IndicatorType = 'url' | 'ip' | 'mac' | 'sha256' | 'unknown';

export type CheckStatus = 'PASS' | 'WARN' | 'CRITICAL';

export type VerdictLevel = 'SECURE' | 'SUSPICIOUS' | 'CRITICAL THREAT';

export interface OptionalApiKeys {
  virusTotalKey: string;
  abuseChAuthKey: string;
}

export interface DetectionCheck {
  id: string;
  category: string;
  status: CheckStatus;
  title: string;
  explanation: string;
  remediation: string;
  matches?: string[];
  scoreImpact: number;
}

export interface ArchiveEntryInfo {
  filename: string;
  compressedSize: number;
  uncompressedSize: number;
  isEncrypted: boolean;
  isDoubleExtension: boolean;
  isExecutableOrScript: boolean;
}

export interface DnsSecuritySummary {
  hostname: string;
  aRecords: string[];
  aaaaRecords?: string[];
  mxRecords?: string[];
  txtRecords: string[];
  minTtl?: number | null;
  hasSpf: boolean;
  hasDmarc: boolean;
  lookupStatus: 'resolved' | 'nxdomain' | 'error';
}

export interface MacForensicInfo {
  normalizedMac: string;
  ouiPrefix: string;
  addressType: 'UAA (Burned-in Hardware)' | 'LAA (Randomized / Locally Administered)';
  transmissionMode: 'Unicast' | 'Multicast';
  vendor: string;
  vendorSource: 'macvendors.com' | 'Local IEEE OUI Database' | 'Unlisted / Randomized';
}

export interface CloudReputationResult {
  source: string;
  status: 'clean' | 'malicious' | 'unknown' | 'skipped';
  summary: string;
}

export interface ForensicThreatReport {
  id: string;
  targetType: 'file' | 'url' | 'ip' | 'mac' | 'sha256';
  targetLabel: string;
  scannedAt: string;
  threatScore: number;
  verdict: VerdictLevel;
  verdictHeadline: string;
  verdictSummary: string;
  checks: DetectionCheck[];
  // File-specific telemetry
  fileSize?: number;
  fileMime?: string;
  sha256?: string;
  md5?: string;
  entropy?: number;
  detectedMagic?: string;
  hexRows?: HexDumpRow[];
  suspiciousStrings?: string[];
  archiveEntries?: ArchiveEntryInfo[];
  // Network / Indicator telemetry
  dnsSummary?: DnsSecuritySummary;
  macInfo?: MacForensicInfo;
  cloudReputation: CloudReputationResult[];
}
