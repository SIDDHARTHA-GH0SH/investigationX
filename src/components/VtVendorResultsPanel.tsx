import { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileCode2,
  Filter,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
} from 'lucide-react';
import type {
  VtFileReport,
  VtUrlOrNetworkReport,
  VtVendorResult,
} from '../utils/virusTotalParser';

type VendorFilter = 'all' | 'malicious' | 'suspicious' | 'clean';

interface VtVendorResultsPanelProps {
  urlReport?: VtUrlOrNetworkReport | null;
  fileReport?: VtFileReport | null;
}

function getVerdictTheme(verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS') {
  if (verdict === 'MALICIOUS') {
    return {
      ringStroke: '#EF4444',
      text: 'text-rose-300',
      badge: 'bg-rose-500/18 text-rose-300 ring-1 ring-rose-500/45',
      border: 'border-rose-500/35',
      label: 'Malicious Consensus',
      icon: ShieldAlert,
    };
  }
  if (verdict === 'SUSPICIOUS') {
    return {
      ringStroke: '#F59E0B',
      text: 'text-amber-300',
      badge: 'bg-amber-500/18 text-amber-300 ring-1 ring-amber-500/45',
      border: 'border-amber-500/35',
      label: 'Suspicious Signals',
      icon: ShieldQuestion,
    };
  }
  return {
    ringStroke: '#10B981',
    text: 'text-emerald-300',
    badge: 'bg-emerald-500/16 text-emerald-300 ring-1 ring-emerald-500/40',
    border: 'border-emerald-500/30',
    label: 'Clean Consensus',
    icon: ShieldCheck,
  };
}

function formatCategoryBadge(cat: VtVendorResult['category']) {
  if (cat === 'malicious') {
    return 'bg-rose-500/18 text-rose-300 ring-1 ring-rose-500/40';
  }
  if (cat === 'suspicious') {
    return 'bg-amber-500/18 text-amber-300 ring-1 ring-amber-500/40';
  }
  if (cat === 'harmless') {
    return 'bg-emerald-500/14 text-emerald-300 ring-1 ring-emerald-500/35';
  }
  return 'bg-white/[0.06] text-slate-400 ring-1 ring-white/[0.1]';
}

export function VtVendorResultsPanel({
  urlReport,
  fileReport,
}: VtVendorResultsPanelProps) {
  const [filter, setFilter] = useState<VendorFilter>('all');
  const [query, setQuery] = useState('');
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  const active = urlReport || fileReport;
  if (!active) return null;

  const theme = getVerdictTheme(active.verdict);
  const VerdictIcon = theme.icon;
  const flaggedCount = active.stats.malicious + active.stats.suspicious;
  const totalVendors = Math.max(1, active.stats.total);
  const circumference = 2 * Math.PI * 46;
  const ratio =
    active.verdict === 'CLEAN'
      ? Math.max(0.08, active.stats.harmless / totalVendors)
      : Math.min(1, Math.max(0.12, flaggedCount / totalVendors));
  const dashOffset = circumference * (1 - ratio);

  const filteredVendors = useMemo(() => {
    const q = query.trim().toLowerCase();
    return active.vendors.filter((v) => {
      if (filter === 'malicious' && v.category !== 'malicious') return false;
      if (filter === 'suspicious' && v.category !== 'suspicious') return false;
      if (filter === 'clean' && v.category !== 'harmless' && v.category !== 'undetected') {
        return false;
      }
      if (q) {
        return (
          v.engineName.toLowerCase().includes(q) ||
          v.result.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [active.vendors, filter, query]);

  const handleCopy = async (val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedHash(val);
      setTimeout(() => setCopiedHash(null), 1800);
    } catch {
      // Ignore clipboard failures in restricted frames
    }
  };

  return (
    <section className={`glass-panel rounded-2xl border p-6 ${theme.border}`}>
      {/* Header Row: Consensus Ring + Threat Classification */}
      <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-col items-start gap-5 sm:flex-row sm:items-center min-w-0">
          {/* 70+ Security Vendor Consensus Ring */}
          <div className="relative flex h-28 w-28 shrink-0 items-center justify-center">
            <svg className="h-28 w-28 -rotate-90" viewBox="0 0 112 112" aria-hidden="true">
              <circle
                cx="56"
                cy="56"
                r="46"
                fill="none"
                stroke="rgba(255,255,255,0.08)"
                strokeWidth="8"
              />
              <circle
                cx="56"
                cy="56"
                r="46"
                fill="none"
                stroke={theme.ringStroke}
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                className="transition-all duration-700"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
              <span className={`font-mono text-2xl font-bold tabular-nums ${theme.text}`}>
                {active.stats.malicious}
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                / {active.stats.total} engines
              </span>
            </div>
          </div>

          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-semibold ${theme.badge}`}
              >
                <VerdictIcon className="h-3.5 w-3.5" aria-hidden="true" />
                <span>VirusTotal v3 · {theme.label}</span>
              </span>
              {fileReport?.popularThreatLabel && (
                <span className="rounded-lg bg-rose-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-rose-200 ring-1 ring-rose-500/35">
                  {fileReport.popularThreatLabel}
                </span>
              )}
              <span className="font-mono text-xs text-slate-400">
                Reputation: <strong className="text-slate-200">{active.reputation}</strong>
              </span>
            </div>

            <h2 className="mt-2 break-all font-display text-lg font-bold text-white sm:text-xl">
              {urlReport ? urlReport.target : fileReport?.filename}
            </h2>

            <p className="mt-1 text-xs text-slate-400">
              <strong className="text-rose-300">{active.stats.malicious}</strong> malicious ·{' '}
              <strong className="text-amber-300">{active.stats.suspicious}</strong> suspicious ·{' '}
              <strong className="text-emerald-300">{active.stats.harmless}</strong> clean ·{' '}
              <strong className="text-slate-300">{active.stats.undetected}</strong> undetected
              {active.lastAnalysisDate
                ? ` · Last analyzed ${new Date(active.lastAnalysisDate).toLocaleDateString()}`
                : ''}
            </p>

            {/* Threat Categories & Tags */}
            {(urlReport?.categories.length ||
              fileReport?.threatCategories.length ||
              active.tags.length) > 0 && (
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {(urlReport?.categories || fileReport?.threatCategories || [])
                  .slice(0, 6)
                  .map((cat) => (
                    <span
                      key={cat}
                      className="rounded-md bg-[#00F0FF]/10 px-2 py-0.5 font-mono text-[11px] text-[#00F0FF] ring-1 ring-[#00F0FF]/25"
                    >
                      {cat}
                    </span>
                  ))}
                {active.tags.slice(0, 6).map((tag) => (
                  <span
                    key={tag}
                    className="rounded-md bg-white/[0.06] px-2 py-0.5 font-mono text-[11px] text-slate-300 ring-1 ring-white/[0.1]"
                  >
                    #{tag}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        <a
          href={active.vtGuiLink}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex min-h-[38px] items-center justify-center gap-1.5 rounded-xl bg-white/[0.06] px-4 py-2 text-xs font-semibold text-slate-200 ring-1 ring-white/[0.14] transition-colors hover:bg-white/[0.12] hover:text-white whitespace-nowrap shrink-0"
        >
          <span>Open on VirusTotal</span>
          <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
        </a>
      </div>

      {/* Rich Telemetry Metadata Strip */}
      {urlReport && (
        <div className="mt-5 grid grid-cols-1 gap-3 border-t border-white/[0.08] pt-5 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl bg-[#050811]/75 p-3 ring-1 ring-white/[0.07] min-w-0">
            <p className="text-[11px] text-slate-400">Final Redirect URL</p>
            <p className="mt-1 truncate font-mono text-xs text-slate-200" title={urlReport.finalUrl || urlReport.target}>
              {urlReport.finalUrl || urlReport.target}
            </p>
          </div>
          <div className="rounded-xl bg-[#050811]/75 p-3 ring-1 ring-white/[0.07]">
            <p className="text-[11px] text-slate-400">HTTP Response Code</p>
            <p className="mt-1 font-mono text-xs font-semibold text-white">
              {urlReport.httpResponseCode ?? 'Not recorded'}
            </p>
          </div>
          <div className="rounded-xl bg-[#050811]/75 p-3 ring-1 ring-white/[0.07] min-w-0">
            <p className="text-[11px] text-slate-400">Page Title / AS Owner</p>
            <p className="mt-1 truncate font-mono text-xs text-slate-200">
              {urlReport.pageTitle || urlReport.asOwner || 'Unavailable'}
            </p>
          </div>
          <div className="rounded-xl bg-[#050811]/75 p-3 ring-1 ring-white/[0.07]">
            <p className="text-[11px] text-slate-400">Indicator Scope</p>
            <p className="mt-1 font-mono text-xs uppercase text-[#00F0FF]">
              {urlReport.kind} {urlReport.country ? `· ${urlReport.country}` : ''}
            </p>
          </div>
        </div>
      )}

      {fileReport && (
        <div className="mt-5 space-y-4 border-t border-white/[0.08] pt-5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-xl bg-[#050811]/75 p-3 ring-1 ring-white/[0.07] min-w-0">
              <p className="text-[11px] text-slate-400">Detected File Type</p>
              <p className="mt-1 truncate font-mono text-xs text-white">
                {fileReport.typeDescription || 'Binary / Unknown'}
              </p>
            </div>
            <div className="rounded-xl bg-[#050811]/75 p-3 ring-1 ring-white/[0.07] min-w-0">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[11px] text-slate-400">SHA-256 Digest</p>
                <button
                  type="button"
                  onClick={() => void handleCopy(fileReport.sha256)}
                  className="inline-flex items-center gap-1 text-[11px] text-[#00F0FF] hover:underline cursor-pointer"
                >
                  {copiedHash === fileReport.sha256 ? (
                    <>
                      <Check className="h-3 w-3" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
              <p className="mt-1 truncate font-mono text-xs text-slate-200" title={fileReport.sha256}>
                {fileReport.sha256}
              </p>
            </div>
            <div className="rounded-xl bg-[#050811]/75 p-3 ring-1 ring-white/[0.07] min-w-0">
              <p className="text-[11px] text-slate-400">MD5 / SHA-1</p>
              <p className="mt-1 truncate font-mono text-xs text-slate-300">
                {fileReport.md5 || fileReport.sha1 || 'Computed locally'}
              </p>
            </div>
          </div>

          {/* Crowdsourced YARA & Sigma Rules */}
          {(fileReport.yaraMatches.length > 0 || fileReport.sigmaMatches.length > 0) && (
            <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
              {fileReport.yaraMatches.length > 0 && (
                <div className="rounded-xl border border-amber-500/25 bg-amber-500/[0.05] p-4">
                  <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
                    <FileCode2 className="h-4 w-4" aria-hidden="true" />
                    <span>Crowdsourced YARA Matches ({fileReport.yaraMatches.length})</span>
                  </div>
                  <ul className="mt-2.5 space-y-1.5 text-xs">
                    {fileReport.yaraMatches.map((y, idx) => (
                      <li key={`${y.ruleName}-${idx}`} className="font-mono text-slate-200">
                        <span className="text-amber-300">{y.ruleName}</span>
                        {y.description ? (
                          <span className="text-slate-400"> — {y.description}</span>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {fileReport.sigmaMatches.length > 0 && (
                <div className="rounded-xl border border-rose-500/25 bg-rose-500/[0.05] p-4">
                  <div className="flex items-center gap-2 text-xs font-semibold text-rose-300">
                    <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                    <span>Sigma Behavioral Rules ({fileReport.sigmaMatches.length})</span>
                  </div>
                  <ul className="mt-2.5 space-y-1.5 text-xs">
                    {fileReport.sigmaMatches.map((s, idx) => (
                      <li key={`${s.ruleTitle}-${idx}`} className="text-slate-200">
                        <span className="font-semibold text-rose-300">{s.ruleTitle}</span>
                        {s.ruleLevel ? (
                          <span className="ml-2 font-mono text-[11px] uppercase text-slate-400">
                            [{s.ruleLevel}]
                          </span>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Filterable Engine-by-Engine Vendor Matrix */}
      {active.vendors.length > 0 && (
        <div className="mt-6 border-t border-white/[0.08] pt-5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-2">
              <Filter className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
              <h3 className="font-display text-sm font-semibold text-white">
                Security Vendor Detection Matrix ({filteredVendors.length} of {active.vendors.length})
              </h3>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {(['all', 'malicious', 'suspicious', 'clean'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setFilter(tab)}
                  className={`rounded-lg px-2.5 py-1 text-xs font-medium capitalize transition-colors cursor-pointer ${
                    filter === tab
                      ? 'bg-[#00F0FF]/18 text-[#00F0FF] ring-1 ring-[#00F0FF]/40'
                      : 'bg-white/[0.04] text-slate-400 hover:bg-white/[0.08] hover:text-white'
                  }`}
                >
                  {tab}
                </button>
              ))}

              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter vendor..."
                  aria-label="Filter security vendors"
                  className="h-8 w-36 rounded-lg border border-white/[0.1] bg-[#050811]/85 pl-8 pr-2.5 text-xs text-white placeholder:text-slate-500 focus:border-[#00F0FF]/50 focus:outline-none sm:w-44"
                />
              </div>
            </div>
          </div>

          <div className="mt-3 max-h-72 overflow-y-auto rounded-xl border border-white/[0.08] bg-[#050811]/75">
            {filteredVendors.length === 0 ? (
              <div className="flex items-center justify-center gap-2 p-6 text-xs text-slate-400">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                <span>No vendors match the current filter.</span>
              </div>
            ) : (
              <div className="grid grid-cols-1 divide-y divide-white/[0.06] sm:grid-cols-2 sm:divide-y-0">
                {filteredVendors.map((vendor) => (
                  <div
                    key={vendor.engineName}
                    className="flex items-center justify-between gap-3 border-b border-white/[0.05] px-4 py-2.5 text-xs"
                  >
                    <span className="truncate font-medium text-slate-200">
                      {vendor.engineName}
                    </span>
                    <span
                      className={`shrink-0 truncate max-w-[170px] rounded-md px-2 py-0.5 font-mono text-[11px] ${formatCategoryBadge(
                        vendor.category
                      )}`}
                      title={vendor.result}
                    >
                      {vendor.result}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
