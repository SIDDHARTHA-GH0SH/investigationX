import { useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Link2,
  MessageSquareWarning,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import {
  analyzeScamMessage,
  type ExtractedMessageLink,
  type ScamMessageReport,
} from '../utils/scamMessageAnalyzer';
import { buildUrlForensicReport } from '../utils/indicatorAnalyzer';
import type { ForensicThreatReport } from '../utils/threatTypes';
import {
  scanUrlWithVt,
  type VtLookupResult,
} from '../services/virusTotalClient';
import type { VtQuotaInfo, VtUrlOrNetworkReport } from '../utils/virusTotalParser';

interface LinkCheckItem {
  link: ExtractedMessageLink;
  localReport: ForensicThreatReport;
  vtResult: VtLookupResult<VtUrlOrNetworkReport> | null;
  isChecking: boolean;
}

interface ScamTextInspectorTabProps {
  vtConfigured: boolean;
  onQuotaUpdate: (quota?: VtQuotaInfo) => void;
  onRateLimit: (retryAfterSec: number, message: string) => void;
  onInspectUrlInScanner: (url: string) => void;
}

const SAMPLE_PRESETS = [
  {
    id: 'bank-kyc',
    label: 'Bank KYC & OTP Scam',
    tone: 'rose' as const,
    text: 'URGENT: Dear SBI YONO customer, your account will be suspended within 2 hours because your KYC expired. Confirm your OTP and PAN immediately at http://sbi-kyc-update-alert.xyz/verify or bit.ly/sbi-kyc-99 to avoid account block.',
  },
  {
    id: 'crypto-seed',
    label: 'Crypto Seed Phishing',
    tone: 'amber' as const,
    text: 'MetaMask Security Notice: Unauthorized login detected on your wallet. Enter your 12-word recovery phrase within 30 minutes at https://metamask-vault-sync.top/claim to secure your funds and claim your reward.',
  },
  {
    id: 'clean-note',
    label: 'Legitimate Message',
    tone: 'emerald' as const,
    text: 'Hi team, just a reminder that our Q4 security architecture review starts at 3:00 PM today. Please bring your updated checklist from the shared internal docs.',
  },
];

export function ScamTextInspectorTab({
  vtConfigured,
  onQuotaUpdate,
  onRateLimit,
  onInspectUrlInScanner,
}: ScamTextInspectorTabProps) {
  const [messageText, setMessageText] = useState('');
  const [report, setReport] = useState<ScamMessageReport | null>(null);
  const [linkChecks, setLinkChecks] = useState<LinkCheckItem[]>([]);
  const [isScanningLinks, setIsScanningLinks] = useState(false);
  const [vtNotice, setVtNotice] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  const runAnalysis = async (rawInput: string) => {
    const trimmed = rawInput.trim();
    if (!trimmed) return;

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setMessageText(rawInput);
    setVtNotice(null);

    const initialReport = analyzeScamMessage(trimmed, 0);
    setReport(initialReport);

    // Prepare instant local URL audit for every extracted link
    const initialChecks: LinkCheckItem[] = initialReport.extractedLinks.map((link) => ({
      link,
      localReport: buildUrlForensicReport(link.normalizedUrl, undefined, []),
      vtResult: null,
      isChecking: vtConfigured,
    }));
    setLinkChecks(initialChecks);

    if (initialReport.extractedLinks.length === 0) {
      setIsScanningLinks(false);
      return;
    }

    if (!vtConfigured) {
      setVtNotice(
        'Add VIRUSTOTAL_API_KEY in Settings -> Secrets to enable live 70+ vendor URL checks alongside local scam forensics.'
      );
      setIsScanningLinks(false);
      return;
    }

    setIsScanningLinks(true);
    let vtMaliciousCount = 0;

    // Verify up to 3 extracted links via VirusTotal v3 sequentially to respect 4 req/min quota
    const maxVtChecks = Math.min(3, initialReport.extractedLinks.length);
    for (let i = 0; i < initialReport.extractedLinks.length; i++) {
      if (controller.signal.aborted) return;

      const link = initialReport.extractedLinks[i];
      if (i >= maxVtChecks) {
        setLinkChecks((prev) =>
          prev.map((item, idx) =>
            idx === i
              ? {
                  ...item,
                  isChecking: false,
                  vtResult: {
                    status: 'error',
                    message: 'Skipped live VirusTotal lookup to conserve free-tier quota (4 req/min).',
                  },
                }
              : item
          )
        );
        continue;
      }

      try {
        const res = await scanUrlWithVt(link.normalizedUrl, undefined, controller.signal);
        if (controller.signal.aborted) return;

        onQuotaUpdate(res.quota);

        if (res.status === 'ok' && res.report.verdict === 'MALICIOUS') {
          vtMaliciousCount += 1;
        } else if (res.status === 'rate_limited') {
          onRateLimit(res.retryAfterSec, res.message);
          setVtNotice(res.message);
        } else if (res.status === 'not_configured') {
          setVtNotice(res.message);
        }

        setLinkChecks((prev) =>
          prev.map((item, idx) =>
            idx === i ? { ...item, vtResult: res, isChecking: false } : item
          )
        );

        // If server key is unconfigured or rate-limited, stop hammering remaining links
        if (res.status === 'not_configured' || res.status === 'rate_limited') {
          setLinkChecks((prev) =>
            prev.map((item, idx) =>
              idx > i ? { ...item, vtResult: res, isChecking: false } : item
            )
          );
          break;
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setLinkChecks((prev) =>
          prev.map((item, idx) =>
            idx === i
              ? {
                  ...item,
                  isChecking: false,
                  vtResult: { status: 'error', message: 'VirusTotal lookup unavailable.' },
                }
              : item
          )
        );
      }
    }

    if (!controller.signal.aborted) {
      if (vtMaliciousCount > 0) {
        setReport(analyzeScamMessage(trimmed, vtMaliciousCount));
      }
      setIsScanningLinks(false);
    }
  };

  const verdictStyle =
    report?.verdict === 'HIGH-RISK SCAM'
      ? {
          ring: '#EF4444',
          border: 'border-rose-500/35',
          badge: 'bg-rose-500/18 text-rose-300 ring-1 ring-rose-500/45',
          scoreText: 'text-rose-300',
        }
      : report?.verdict === 'SUSPICIOUS MESSAGE'
      ? {
          ring: '#F59E0B',
          border: 'border-amber-500/35',
          badge: 'bg-amber-500/18 text-amber-300 ring-1 ring-amber-500/45',
          scoreText: 'text-amber-300',
        }
      : {
          ring: '#10B981',
          border: 'border-emerald-500/30',
          badge: 'bg-emerald-500/16 text-emerald-300 ring-1 ring-emerald-500/40',
          scoreText: 'text-emerald-300',
        };

  const circumference = 2 * Math.PI * 44;
  const dashOffset = report
    ? circumference * (1 - Math.max(0.06, report.riskScore / 100))
    : circumference;

  return (
    <div className="space-y-6">
      {/* Input Panel */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-white">
              Scam Text, SMS &amp; Phishing Message Inspector
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Paste suspicious SMS alerts, WhatsApp forwards, job offers, crypto claims, or emails. Embedded URLs are extracted and cross-checked with VirusTotal v3 automatically.
            </p>
          </div>
          <span className="font-mono text-[11px] text-emerald-400 whitespace-nowrap">
            Analyzed in RAM · Never stored
          </span>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runAnalysis(messageText);
          }}
          className="mt-4 space-y-3"
        >
          <label htmlFor="scam-message-input" className="sr-only">
            Paste suspicious SMS, WhatsApp, or email message text
          </label>
          <textarea
            id="scam-message-input"
            rows={4}
            value={messageText}
            onChange={(e) => setMessageText(e.target.value)}
            placeholder="Paste a suspicious SMS, WhatsApp forward, bank alert, delivery fee notice, or phishing email here..."
            className="w-full rounded-xl border border-white/[0.12] bg-[#050811]/85 p-4 text-sm text-white placeholder:text-slate-500 focus:border-[#00F0FF]/55 focus:outline-none"
          />

          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-slate-400">Try sample:</span>
              {SAMPLE_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => void runAnalysis(preset.text)}
                  className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-lg px-3 py-1 text-xs font-medium ring-1 transition-colors cursor-pointer ${
                    preset.tone === 'rose'
                      ? 'bg-rose-500/12 text-rose-300 ring-rose-500/30 hover:bg-rose-500/20'
                      : preset.tone === 'amber'
                      ? 'bg-amber-500/12 text-amber-300 ring-amber-500/30 hover:bg-amber-500/20'
                      : 'bg-emerald-500/12 text-emerald-300 ring-emerald-500/30 hover:bg-emerald-500/20'
                  }`}
                >
                  <Sparkles className="h-3 w-3" aria-hidden="true" />
                  <span>{preset.label}</span>
                </button>
              ))}
            </div>

            <button
              type="submit"
              disabled={!messageText.trim() || isScanningLinks}
              className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-xl bg-[#00F0FF] px-6 py-2 text-xs font-semibold text-[#050811] transition-colors hover:bg-[#3df5ff] disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              <Search className="h-4 w-4" aria-hidden="true" />
              <span>
                {isScanningLinks ? 'Verifying Embedded Links...' : 'Analyze Message'}
              </span>
            </button>
          </div>
        </form>
      </section>

      {/* Results Dashboard */}
      {report && (
        <div className="animate-fade-up space-y-6">
          {/* Risk Score Ring & Verdict Banner */}
          <section className={`glass-panel rounded-2xl border p-6 ${verdictStyle.border}`}>
            <div className="flex flex-col gap-5 sm:flex-row sm:items-center">
              <div className="relative flex h-28 w-28 shrink-0 items-center justify-center">
                <svg className="h-28 w-28 -rotate-90" viewBox="0 0 112 112" aria-hidden="true">
                  <circle
                    cx="56"
                    cy="56"
                    r="44"
                    fill="none"
                    stroke="rgba(255,255,255,0.08)"
                    strokeWidth="8"
                  />
                  <circle
                    cx="56"
                    cy="56"
                    r="44"
                    fill="none"
                    stroke={verdictStyle.ring}
                    strokeWidth="8"
                    strokeLinecap="round"
                    strokeDasharray={circumference}
                    strokeDashoffset={dashOffset}
                    className="transition-all duration-700"
                  />
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <span
                    className={`font-mono text-2xl font-bold tabular-nums ${verdictStyle.scoreText}`}
                  >
                    {report.riskScore}
                  </span>
                  <span className="font-mono text-[10px] uppercase text-slate-400">
                    / 100 risk
                  </span>
                </div>
              </div>

              <div className="min-w-0 flex-1">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-semibold ${verdictStyle.badge}`}
                >
                  {report.verdict === 'HIGH-RISK SCAM' ? (
                    <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : report.verdict === 'SUSPICIOUS MESSAGE' ? (
                    <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>{report.verdict}</span>
                </span>
                <h3 className="mt-2 font-display text-lg font-bold text-white">
                  {report.headline}
                </h3>
                <p className="mt-1 text-sm text-slate-300">{report.summary}</p>
              </div>
            </div>
          </section>

          {/* Highlighted Message Preview (Safe JSX <mark> spans — zero raw HTML injection) */}
          <section className="glass-panel rounded-2xl p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <MessageSquareWarning className="h-4 w-4 text-amber-400" aria-hidden="true" />
                <h3 className="font-display text-sm font-semibold text-white">
                  Highlighted Suspicious Phrases
                </h3>
              </div>
              <div className="flex items-center gap-3 text-[11px] text-slate-400">
                <span className="inline-flex items-center gap-1">
                  <span className="h-2.5 w-2.5 rounded-sm bg-rose-500/40 ring-1 ring-rose-400" />
                  Critical Lure / Spoof
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2.5 w-2.5 rounded-sm bg-amber-500/35 ring-1 ring-amber-400" />
                  Urgency / Shortlink
                </span>
              </div>
            </div>

            <div className="mt-3 rounded-xl border border-white/[0.08] bg-[#050811]/85 p-4 text-sm leading-relaxed text-slate-200 whitespace-pre-wrap break-words">
              {report.segments.map((seg, idx) =>
                seg.highlighted ? (
                  <mark
                    key={idx}
                    title={seg.reason}
                    className={`rounded px-1 py-0.5 font-medium ${
                      seg.severity === 'critical'
                        ? 'bg-rose-500/28 text-rose-200 ring-1 ring-rose-500/45'
                        : 'bg-amber-500/24 text-amber-200 ring-1 ring-amber-500/40'
                    }`}
                  >
                    {seg.text}
                  </mark>
                ) : (
                  <span key={idx}>{seg.text}</span>
                )
              )}
            </div>
          </section>

          {/* Extracted Links & Live VirusTotal Verification */}
          {linkChecks.length > 0 && (
            <section className="glass-panel rounded-2xl p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Link2 className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                  <h3 className="font-display text-sm font-semibold text-white">
                    Extracted Embedded Links ({linkChecks.length})
                  </h3>
                </div>
                {vtNotice && (
                  <span className="text-xs text-amber-300">{vtNotice}</span>
                )}
              </div>

              <div className="mt-3 space-y-3">
                {linkChecks.map((item) => {
                  const vtOk = item.vtResult?.status === 'ok' ? item.vtResult.report : null;
                  return (
                    <div
                      key={item.link.normalizedUrl}
                      className="flex flex-col gap-3 rounded-xl border border-white/[0.08] bg-[#050811]/75 p-4 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="break-all font-mono text-xs font-semibold text-white">
                          {item.link.normalizedUrl}
                        </p>
                        <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
                          {item.isChecking ? (
                            <span className="font-mono text-[#00F0FF]">
                              Checking VirusTotal v3...
                            </span>
                          ) : vtOk ? (
                            <span
                              className={`rounded-md px-2 py-0.5 font-mono font-semibold ${
                                vtOk.verdict === 'MALICIOUS'
                                  ? 'bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40'
                                  : vtOk.verdict === 'SUSPICIOUS'
                                  ? 'bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40'
                                  : 'bg-emerald-500/18 text-emerald-300 ring-1 ring-emerald-500/35'
                              }`}
                            >
                              VT: {vtOk.stats.malicious}/{vtOk.stats.total} flagged ({vtOk.verdict})
                            </span>
                          ) : (
                            <span className="rounded-md bg-white/[0.06] px-2 py-0.5 font-mono text-slate-300 ring-1 ring-white/[0.1]">
                              VT: Local fallback active
                            </span>
                          )}

                          <span
                            className={`rounded-md px-2 py-0.5 font-mono ${
                              item.localReport.threatScore >= 50
                                ? 'bg-rose-500/16 text-rose-300'
                                : item.localReport.threatScore >= 20
                                ? 'bg-amber-500/16 text-amber-300'
                                : 'bg-emerald-500/14 text-emerald-300'
                            }`}
                          >
                            Local Audit: {item.localReport.threatScore}/100 ({item.localReport.verdict})
                          </span>

                          {item.link.isShortener && (
                            <span className="rounded-md bg-amber-500/15 px-2 py-0.5 text-amber-300">
                              URL Shortener
                            </span>
                          )}
                          {item.link.isHttpOnly && (
                            <span className="rounded-md bg-rose-500/15 px-2 py-0.5 text-rose-300">
                              Unencrypted HTTP
                            </span>
                          )}
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => onInspectUrlInScanner(item.link.normalizedUrl)}
                        className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg bg-white/[0.06] px-3 py-1.5 text-xs font-medium text-[#00F0FF] ring-1 ring-[#00F0FF]/30 transition-colors hover:bg-[#00F0FF]/15 whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <span>Full Link Audit</span>
                        <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {/* Findings Breakdown + Safety Checklist */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <section className="glass-panel rounded-2xl p-6">
              <h3 className="font-display text-sm font-semibold text-white">
                Social-Engineering Diagnostics ({report.findings.length})
              </h3>
              {report.findings.length === 0 ? (
                <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] p-4 text-xs text-emerald-200">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>
                    No urgency coercion, OTP/seed-phrase theft lures, brand-domain mismatches, or homoglyph obfuscation detected.
                  </span>
                </div>
              ) : (
                <div className="mt-3 space-y-3">
                  {report.findings.map((finding) => (
                    <div
                      key={finding.id}
                      className={`rounded-xl border p-4 ${
                        finding.severity === 'critical'
                          ? 'border-rose-500/30 bg-rose-500/[0.06]'
                          : 'border-amber-500/30 bg-amber-500/[0.06]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`text-xs font-semibold ${
                            finding.severity === 'critical' ? 'text-rose-300' : 'text-amber-300'
                          }`}
                        >
                          {finding.category}
                        </span>
                        <span className="font-mono text-[11px] text-slate-400">
                          +{finding.scoreImpact} risk
                        </span>
                      </div>
                      <p className="mt-1 text-xs font-medium text-white">{finding.title}</p>
                      <p className="mt-1 text-xs text-slate-300">{finding.detail}</p>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="glass-panel rounded-2xl p-6">
              <h3 className="font-display text-sm font-semibold text-white">
                Recommended Safety Actions
              </h3>
              <ul className="mt-3 space-y-2.5">
                {report.safetyAdvice.map((tip, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2.5 rounded-xl border border-white/[0.08] bg-[#050811]/70 p-3.5 text-xs leading-relaxed text-slate-200"
                  >
                    <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                    <span>{tip}</span>
                  </li>
                ))}
              </ul>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
