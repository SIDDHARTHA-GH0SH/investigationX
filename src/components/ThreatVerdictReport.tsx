import { useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  FileJson,
  FileText,
  Globe,
  HardDrive,
  Network,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { CheckStatus, ForensicThreatReport } from '../utils/threatTypes';
import { formatByteSize } from '../utils/stegoEngine';
import { generatePrintableHtmlReport } from '../utils/indicatorAnalyzer';

interface ThreatVerdictReportProps {
  report: ForensicThreatReport;
}

function getVerdictStyles(verdict: ForensicThreatReport['verdict']) {
  if (verdict === 'CRITICAL THREAT') {
    return {
      border: 'border-rose-500/45',
      bg: 'bg-rose-500/[0.08]',
      accentText: 'text-rose-400',
      stroke: '#EF4444',
      Icon: ShieldAlert,
    };
  }
  if (verdict === 'SUSPICIOUS') {
    return {
      border: 'border-amber-500/45',
      bg: 'bg-amber-500/[0.08]',
      accentText: 'text-amber-400',
      stroke: '#F59E0B',
      Icon: AlertTriangle,
    };
  }
  return {
    border: 'border-emerald-500/40',
    bg: 'bg-emerald-500/[0.08]',
    accentText: 'text-emerald-400',
    stroke: '#10B981',
    Icon: ShieldCheck,
  };
}

function getStatusColor(status: CheckStatus) {
  if (status === 'CRITICAL') return 'text-rose-400';
  if (status === 'WARN') return 'text-amber-400';
  return 'text-emerald-400';
}

function triggerDownload(content: string, filename: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ThreatVerdictReport({ report }: ThreatVerdictReportProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'ALL' | CheckStatus>('ALL');

  const styles = getVerdictStyles(report.verdict);
  const VerdictIcon = styles.Icon;

  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (report.threatScore / 100) * circumference;

  const criticalCount = report.checks.filter((c) => c.status === 'CRITICAL').length;
  const warnCount = report.checks.filter((c) => c.status === 'WARN').length;
  const passCount = report.checks.filter((c) => c.status === 'PASS').length;

  const visibleChecks =
    statusFilter === 'ALL'
      ? report.checks
      : report.checks.filter((c) => c.status === statusFilter);

  const handleCopy = async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(label);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  const slug = report.targetLabel
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .slice(0, 40)
    .toLowerCase();

  const handleExportJson = () => {
    triggerDownload(
      JSON.stringify(
        {
          suite: '!nvestigationX — All-in-One Cyber Forensic, Threat Intelligence & Digital Investigation Suite',
          ...report,
        },
        null,
        2
      ),
      `investigationX_forensic_report_${slug || 'scan'}.json`,
      'application/json'
    );
  };

  const handleExportHtml = () => {
    const html = generatePrintableHtmlReport(report);
    triggerDownload(
      html,
      `investigationX_forensic_report_${slug || 'scan'}.html`,
      'text/html;charset=utf-8'
    );
  };

  return (
    <div
      data-testid="threat-verdict-report"
      data-verdict={report.verdict}
      className="animate-fade-up space-y-6"
    >
      {/* 1. Primary Verdict Hero Banner */}
      <section
        className={`glass-panel rounded-2xl border p-6 ${styles.border} ${styles.bg}`}
      >
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-5">
            {/* Circular Threat Score Ring */}
            <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
              <svg className="h-24 w-24 -rotate-90" viewBox="0 0 96 96" aria-hidden="true">
                <circle
                  cx="48"
                  cy="48"
                  r={radius}
                  fill="none"
                  stroke="rgba(148,163,184,0.16)"
                  strokeWidth="7"
                />
                <circle
                  cx="48"
                  cy="48"
                  r={radius}
                  fill="none"
                  stroke={styles.stroke}
                  strokeWidth="7"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                  className="transition-all duration-500 ease-out"
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="font-mono text-2xl font-bold text-white tabular-nums">
                  {report.threatScore}
                </span>
                <span className="font-mono text-[10px] text-slate-400">/ 100</span>
              </div>
            </div>

            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-medium">
                <span className={`inline-flex items-center gap-1.5 font-mono font-semibold ${styles.accentText}`}>
                  <VerdictIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{report.verdict}</span>
                </span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="font-mono uppercase text-slate-400">
                  {report.targetType} Scan
                </span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="font-mono text-slate-400 tabular-nums">
                  {new Date(report.scannedAt).toLocaleTimeString()}
                </span>
              </div>

              <h2 className="mt-1.5 font-display text-xl font-bold text-white sm:text-2xl">
                {report.verdictHeadline}
              </h2>

              <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-300">
                {report.verdictSummary}
              </p>

              <p className="mt-2.5 font-mono text-xs text-slate-400 break-all">
                Target: <span className="text-slate-200">{report.targetLabel}</span>
              </p>
            </div>
          </div>

          {/* Export Actions */}
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-white/[0.06] px-4 py-2 text-xs font-semibold text-slate-200 ring-1 ring-white/[0.14] transition-colors hover:bg-white/[0.12] hover:text-white whitespace-nowrap cursor-pointer"
            >
              <FileJson className="h-3.5 w-3.5 text-[#00F0FF]" aria-hidden="true" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={handleExportHtml}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-[#00F0FF] px-4 py-2 text-xs font-semibold text-[#050811] transition-colors hover:bg-[#3df5ff] whitespace-nowrap cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Download HTML Report</span>
            </button>
          </div>
        </div>
      </section>

      {/* 2. File Cryptographic Fingerprints & Structural Telemetry (for file or sha256 scans) */}
      {(report.sha256 || report.entropy !== undefined) && (
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex items-center gap-2">
            <HardDrive className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
            <h3 className="font-display text-base font-semibold text-white">
              Cryptographic Fingerprints &amp; Structural Telemetry
            </h3>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-5 lg:grid-cols-12">
            <div className="space-y-3 lg:col-span-8">
              {report.sha256 && (
                <div className="flex flex-col gap-1.5 rounded-xl bg-[#050811]/75 p-3.5 ring-1 ring-white/[0.08] sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <p className="text-xs text-slate-400">SHA-256 Digest</p>
                    <p className="mt-0.5 font-mono text-xs text-slate-200 break-all">
                      {report.sha256}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleCopy('sha256', report.sha256!)}
                    className="inline-flex min-h-[34px] items-center gap-1.5 self-start rounded-lg bg-white/[0.06] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-white/[0.12] sm:self-center shrink-0 cursor-pointer"
                  >
                    {copiedField === 'sha256' ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
              )}

              {report.md5 && (
                <div className="flex flex-col gap-1.5 rounded-xl bg-[#050811]/75 p-3.5 ring-1 ring-white/[0.08] sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <p className="text-xs text-slate-400">MD5 Digest (RFC 1321)</p>
                    <p className="mt-0.5 font-mono text-xs text-slate-200 break-all">
                      {report.md5}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleCopy('md5', report.md5!)}
                    className="inline-flex min-h-[34px] items-center gap-1.5 self-start rounded-lg bg-white/[0.06] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-white/[0.12] sm:self-center shrink-0 cursor-pointer"
                  >
                    {copiedField === 'md5' ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>

            {/* File Metadata + Entropy Meter */}
            <div className="flex flex-col justify-between gap-4 rounded-xl bg-[#050811]/75 p-4 ring-1 ring-white/[0.08] lg:col-span-4">
              <div className="grid grid-cols-2 gap-3 text-xs">
                {report.fileSize !== undefined && (
                  <div>
                    <p className="text-slate-400">Payload Size</p>
                    <p className="mt-0.5 font-mono font-semibold text-white tabular-nums">
                      {formatByteSize(report.fileSize)}
                    </p>
                  </div>
                )}
                {report.detectedMagic && (
                  <div className="col-span-2">
                    <p className="text-slate-400">Detected Magic Header</p>
                    <p className="mt-0.5 font-mono font-medium text-[#00F0FF]">
                      {report.detectedMagic}
                    </p>
                  </div>
                )}
              </div>

              {report.entropy !== undefined && (
                <div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-400">Shannon Entropy</span>
                    <span
                      className={`font-mono font-semibold tabular-nums ${
                        report.entropy > 7.85
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {report.entropy.toFixed(2)} / 8.00 bits
                    </span>
                  </div>
                  <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-white/[0.08]">
                    <div
                      className={`h-full rounded-full animate-bar-grow ${
                        report.entropy > 7.85
                          ? 'bg-gradient-to-r from-amber-500 to-rose-500'
                          : 'bg-gradient-to-r from-[#00F0FF] to-emerald-400'
                      }`}
                      style={{ width: `${Math.min(100, (report.entropy / 8) * 100)}%` }}
                    />
                  </div>
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {/* 3. Live DNS Security Posture or MAC OUI Hardware Panel */}
      {report.dnsSummary && (
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex items-center gap-2">
            <Globe className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
            <h3 className="font-display text-base font-semibold text-white">
              Live Google DNS-over-HTTPS Telemetry ({report.dnsSummary.hostname})
            </h3>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 border-t border-white/[0.07] pt-4 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <p className="text-xs text-slate-400">Resolved A / AAAA Records</p>
              <p className="mt-1 font-mono text-sm text-white break-all">
                {report.dnsSummary.aRecords.length > 0
                  ? report.dnsSummary.aRecords.slice(0, 3).join(', ')
                  : 'No A records (NXDOMAIN)'}
              </p>
              {report.dnsSummary.aaaaRecords && report.dnsSummary.aaaaRecords.length > 0 && (
                <p className="mt-0.5 font-mono text-[11px] text-slate-400 truncate">
                  IPv6: {report.dnsSummary.aaaaRecords[0]}
                </p>
              )}
            </div>
            <div>
              <p className="text-xs text-slate-400">Mail Routing (MX) &amp; TTL</p>
              <p className="mt-1 font-mono text-sm text-slate-200 truncate">
                {report.dnsSummary.mxRecords && report.dnsSummary.mxRecords.length > 0
                  ? `${report.dnsSummary.mxRecords.length} MX host(s)`
                  : 'No MX records'}
              </p>
              {typeof report.dnsSummary.minTtl === 'number' && (
                <p className="mt-0.5 font-mono text-[11px] text-slate-400 tabular-nums">
                  Min TTL: {report.dnsSummary.minTtl}s
                </p>
              )}
            </div>
            <div>
              <p className="text-xs text-slate-400">SPF Email Authentication</p>
              <p
                className={`mt-1 font-mono text-sm font-semibold ${
                  report.dnsSummary.hasSpf ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {report.dnsSummary.hasSpf ? 'Present (v=spf1)' : 'Not Configured'}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-400">DMARC Anti-Spoofing Policy</p>
              <p
                className={`mt-1 font-mono text-sm font-semibold ${
                  report.dnsSummary.hasDmarc ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {report.dnsSummary.hasDmarc ? 'Present (v=DMARC1)' : 'Not Configured'}
              </p>
            </div>
          </div>
        </section>
      )}

      {report.macInfo && (
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex items-center gap-2">
            <Network className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
            <h3 className="font-display text-base font-semibold text-white">
              IEEE 802 MAC Address &amp; OUI Hardware Audit
            </h3>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 border-t border-white/[0.07] pt-4 sm:grid-cols-4">
            <div>
              <p className="text-xs text-slate-400">Normalized MAC</p>
              <p className="mt-1 font-mono text-sm font-semibold text-white">
                {report.macInfo.normalizedMac}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-400">OUI Prefix</p>
              <p className="mt-1 font-mono text-sm text-[#00F0FF]">
                {report.macInfo.ouiPrefix}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-400">Address Type (Bit 1)</p>
              <p
                className={`mt-1 text-sm font-medium ${
                  report.macInfo.addressType.startsWith('LAA')
                    ? 'text-amber-400'
                    : 'text-emerald-400'
                }`}
              >
                {report.macInfo.addressType}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-400">Hardware Manufacturer</p>
              <p className="mt-1 text-sm font-semibold text-white">
                {report.macInfo.vendor}
              </p>
              <p className="mt-0.5 text-xs text-slate-400">
                Source: {report.macInfo.vendorSource} · {report.macInfo.transmissionMode}
              </p>
            </div>
          </div>
        </section>
      )}

      {/* 4. Categorized Detection Matrix */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="font-display text-base font-semibold text-white">
              Categorized Forensic Detection Matrix
            </h3>
            <p className="mt-0.5 text-xs text-slate-400">
              {criticalCount} Critical · {warnCount} Warning · {passCount} Passed
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Filter detection checks"
            className="inline-flex items-center gap-1 rounded-xl bg-[#050811]/85 p-1 ring-1 ring-white/[0.08]"
          >
            {(
              [
                { id: 'ALL', label: `All (${report.checks.length})` },
                { id: 'CRITICAL', label: `Critical (${criticalCount})` },
                { id: 'WARN', label: `Warn (${warnCount})` },
                { id: 'PASS', label: `Pass (${passCount})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={statusFilter === tab.id}
                onClick={() => setStatusFilter(tab.id)}
                className={`min-h-[34px] rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  statusFilter === tab.id
                    ? 'bg-white/[0.12] text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-5 divide-y divide-white/[0.07]">
          {visibleChecks.length === 0 ? (
            <p className="py-6 text-center text-sm text-slate-400">
              No checks match the selected status filter.
            </p>
          ) : (
            visibleChecks.map((check) => (
              <div key={check.id} className="py-4 first:pt-2 last:pb-0">
                <div className="flex flex-col gap-2 sm:flex-row sm:items-baseline sm:justify-between">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                    <span className={`font-mono text-xs font-bold ${getStatusColor(check.status)}`}>
                      {check.status === 'PASS' ? (
                        <span className="inline-flex items-center gap-1">
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          PASS
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1">
                          <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                          {check.status}
                        </span>
                      )}
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-xs font-medium text-slate-400">
                      {check.category}
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <h4 className="font-display text-sm font-semibold text-white">
                      {check.title}
                    </h4>
                  </div>

                  {check.scoreImpact > 0 && (
                    <span className="font-mono text-xs text-rose-400 tabular-nums shrink-0">
                      +{check.scoreImpact} risk
                    </span>
                  )}
                </div>

                <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                  {check.explanation}
                </p>

                {check.matches && check.matches.length > 0 && (
                  <p className="mt-2 font-mono text-xs text-slate-400">
                    Matched artifacts:{' '}
                    <span className="text-slate-200">{check.matches.join(' · ')}</span>
                  </p>
                )}

                <p className="mt-2 text-xs text-slate-400">
                  <strong className="font-medium text-slate-200">Remediation:</strong>{' '}
                  {check.remediation}
                </p>
              </div>
            ))
          )}
        </div>
      </section>

      {/* 5. Archive Inspection Table (when ZIP/OOXML entries parsed) */}
      {report.archiveEntries && report.archiveEntries.length > 0 && (
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
            <h3 className="font-display text-base font-semibold text-white">
              Nested Archive Entries ({report.archiveEntries.length})
            </h3>
          </div>

          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-white/[0.08] text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Entry Path</th>
                  <th className="py-2.5 px-3 font-medium text-right">Uncompressed</th>
                  <th className="py-2.5 pl-3 font-medium">Risk Assessment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {report.archiveEntries.slice(0, 30).map((entry, idx) => {
                  const flags = [
                    entry.isDoubleExtension ? 'Double-Extension Trojan' : null,
                    entry.isExecutableOrScript ? 'Executable / Script' : null,
                    entry.isEncrypted ? 'Password Encrypted' : null,
                  ].filter(Boolean);
                  return (
                    <tr key={`${entry.filename}-${idx}`} className="hover:bg-white/[0.02]">
                      <td className="py-2.5 pr-4 font-mono text-slate-200 break-all">
                        {entry.filename}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono text-slate-400 tabular-nums whitespace-nowrap">
                        {formatByteSize(entry.uncompressedSize)}
                      </td>
                      <td
                        className={`py-2.5 pl-3 font-medium ${
                          flags.length > 0 ? 'text-rose-400' : 'text-emerald-400'
                        }`}
                      >
                        {flags.length > 0 ? flags.join(' · ') : 'Normal'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 6. Suspicious Extracted Strings & Hex-Dump Header Preview */}
      {((report.suspiciousStrings && report.suspiciousStrings.length > 0) ||
        (report.hexRows && report.hexRows.length > 0)) && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          {report.suspiciousStrings && report.suspiciousStrings.length > 0 && (
            <section className="glass-panel rounded-2xl p-6">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-amber-400" aria-hidden="true" />
                <h3 className="font-display text-base font-semibold text-white">
                  Extracted IOC &amp; Command Strings ({report.suspiciousStrings.length})
                </h3>
              </div>
              <ul className="mt-4 space-y-2 font-mono text-xs text-amber-200/90">
                {report.suspiciousStrings.map((str, idx) => (
                  <li
                    key={idx}
                    className="rounded-lg bg-[#050811]/80 px-3 py-2 ring-1 ring-white/[0.06] break-all"
                  >
                    {str}
                  </li>
                ))}
              </ul>
            </section>
          )}

          {report.hexRows && report.hexRows.length > 0 && (
            <section
              className={`glass-panel rounded-2xl p-6 ${
                !report.suspiciousStrings || report.suspiciousStrings.length === 0
                  ? 'lg:col-span-2'
                  : ''
              }`}
            >
              <div className="flex items-center gap-2">
                <FileCode2 className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                <h3 className="font-display text-base font-semibold text-white">
                  Binary Header Hex-Dump (First 64 Bytes)
                </h3>
              </div>
              <div className="mt-4 overflow-x-auto rounded-xl bg-[#050811]/90 p-4 font-mono text-xs leading-6 text-slate-300 ring-1 ring-white/[0.08]">
                {report.hexRows.map((row) => (
                  <div key={row.offset} className="flex gap-4 whitespace-pre">
                    <span className="text-slate-500">{row.offset}</span>
                    <span className="text-[#00F0FF]">{row.hex.padEnd(47, ' ')}</span>
                    <span className="text-slate-300">{row.ascii}</span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
