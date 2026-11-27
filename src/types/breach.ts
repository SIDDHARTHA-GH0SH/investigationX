export type RiskLevel = 'Safe' | 'Low' | 'Moderate' | 'High' | 'Critical';

export type PasswordRiskType = 'plaintext' | 'easytocrack' | 'hardtocrack' | 'unknown';

export type BreachFilterMode = 'all' | 'password' | 'recent';

export type BreachSortMode = 'newest' | 'largest';

export interface RawBreachDetail {
  breach?: string;
  details?: string;
  domain?: string;
  industry?: string;
  logo?: string;
  password_risk?: string;
  references?: string;
  searchable?: string;
  verified?: string;
  xposed_data?: string;
  xposed_date?: string;
  xposed_records?: number | string;
  added?: string;
}

export interface RawExposedDataLeaf {
  colname?: string;
  group?: string;
  name?: string;
  value?: number;
}

export interface RawExposedDataCategory {
  colname?: string;
  name?: string;
  children?: RawExposedDataLeaf[];
}

export interface RawBreachMetrics {
  get_details?: unknown[];
  industry?: Array<Array<[string, number]>>;
  passwords_strength?: Array<{
    EasyToCrack?: number;
    PlainText?: number;
    StrongHash?: number;
    Unknown?: number;
  }>;
  risk?: Array<{
    risk_label?: string;
    risk_score?: number;
  }>;
  xposed_data?: Array<{
    children?: RawExposedDataCategory[];
  }>;
  yearwise_details?: Array<Record<string, number>>;
}

export interface RawPasteDetail {
  pasteId?: string;
  domain?: string;
  xposed_date?: string;
  xposed_records?: number | string;
  file?: string;
}

export interface RawBreachAnalyticsResponse {
  Error?: string;
  BreachMetrics?: RawBreachMetrics | null;
  BreachesSummary?: {
    site?: string;
  } | null;
  ExposedBreaches?: {
    breaches_details?: RawBreachDetail[];
  } | null;
  ExposedPastes?: {
    pastes_details?: RawPasteDetail[];
  } | null;
  PasteMetrics?: unknown;
  PastesSummary?: {
    cnt?: number;
    domain?: string;
    tmpstmp?: string;
  } | null;
}

export interface RawCheckEmailResponse {
  Error?: string;
  email?: string | null;
  status?: string;
  breaches?: Array<string[] | string>;
}

export interface BreachItem {
  id: string;
  name: string;
  domain: string;
  industry: string;
  logo: string;
  year: number | null;
  dateLabel: string;
  recordsCount: number;
  exposedData: string[];
  hasPasswordExposure: boolean;
  passwordRisk: PasswordRiskType;
  verified: boolean;
  details: string;
  references: string;
  addedAt: string | null;
}

export interface ExposedDataStat {
  label: string;
  category: string;
  count: number;
  isSensitive: boolean;
  isPassword: boolean;
}

export interface TimelinePoint {
  year: number;
  count: number;
}

export interface PasswordStrengthSummary {
  plainText: number;
  easyToCrack: number;
  strongHash: number;
  unknown: number;
  totalExposed: number;
}

export interface PasteItem {
  id: string;
  source: string;
  date: string;
  recordsCount: number;
}

export interface ScanReport {
  email: string;
  status: 'safe' | 'breached';
  sourceMode: 'analytics' | 'quick-check';
  scannedAt: string;
  riskScore: number;
  riskLabel: RiskLevel;
  totalBreaches: number;
  totalExposedRecords: number;
  pastesCount: number;
  pastesSummaryDomain: string;
  pastesSummaryTimestamp: string;
  pastes: PasteItem[];
  passwordStrength: PasswordStrengthSummary;
  exposedDataStats: ExposedDataStat[];
  timeline: TimelinePoint[];
  breaches: BreachItem[];
}

export interface BreachFilterOptions {
  filter: BreachFilterMode;
  sort: BreachSortMode;
  searchQuery: string;
  selectedDataClass?: string | null;
  referenceYear?: number;
}

export interface RawGlobalBreach {
  breachID?: string;
  breachedDate?: string;
  addedDate?: string;
  domain?: string;
  industry?: string;
  logo?: string;
  passwordRisk?: string;
  searchable?: boolean;
  sensitive?: boolean;
  verified?: boolean;
  breachType?: string;
  exposedData?: string[];
  exposedRecords?: number;
  exposureDescription?: string;
  referenceURL?: string;
}

export interface RawGlobalBreachesResponse {
  status?: string;
  message?: string;
  exposedBreaches?: RawGlobalBreach[];
}

export type VerifiedFilterMode = 'all' | 'verified' | 'unverified';

export interface DirectoryFilterOptions {
  searchQuery: string;
  industry: string;
  passwordRisk: 'all' | PasswordRiskType;
  verified: VerifiedFilterMode;
  sort: BreachSortMode;
}

