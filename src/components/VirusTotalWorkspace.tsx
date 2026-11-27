import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import {
  Activity,
  AlertCircle,
  CloudUpload,
  FileSearch,
  FileWarning,
  Globe,
  Info,
  MessageSquareWarning,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import type {
  CloudReputationResult,
  ForensicThreatReport,
  IndicatorType,
} from '../utils/threatTypes';
import { analyzeFileForensics } from '../utils/malwareAnalyzer';
import {
  buildHashForensicReport,
  buildIpForensicReport,
  buildMacForensicReport,
  buildUrlForensicReport,
  detectIndicatorType,
  normalizeUrlInput,
  parseMacAddressBits,
} from '../utils/indicatorAnalyzer';
import { computeSha256Hex } from '../utils/hashUtils';
import {
  fetchGoogleDohSummary,
  fetchMacVendorLive,
} from '../services/threatIntelApi';
import {
  lookupFileHashWithVt,
  scanDomainWithVt,
  scanIpWithVt,
  scanUrlWithVt,
  uploadFileToVtSandbox,
  type VtEngineStatus,
  type VtLookupResult,
} from '../services/virusTotalClient';
import type {
  VtFileReport,
  VtQuotaInfo,
  VtUrlOrNetworkReport,
} from '../utils/virusTotalParser';
import { ThreatVerdictReport } from './ThreatVerdictReport';
import { VtVendorResultsPanel } from './VtVendorResultsPanel';
import { ScamTextInspectorTab } from './ScamTextInspectorTab';

export type VtSubTab = 'url' | 'file' | 'scam';

interface VirusTotalWorkspaceProps {
  vtStatus: VtEngineStatus;
  onQuotaUpdate: (quota?: VtQuotaInfo) => void;
  onRateLimit: (retryAfterSec: number, message: string) => void;
  onOpenQuotaPopover: () => void;
  simulatorRequestId?: number;
  externalHashRequest?: { sha256: string; id: number } | null;
}

const MAX_LOCAL_FILE_BYTES = 50 * 1024 * 1024; // 50 MB local static analysis limit
const MAX_VT_UPLOAD_BYTES = 32 * 1024 * 1024; // 32 MB VirusTotal direct upload limit
const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

function buildSyntheticZipSample(): Uint8Array {
  const innerName = new TextEncoder().encode('Q4_Payroll_Invoice.pdf.exe');
  const buf = new ArrayBuffer(30 + innerName.byteLength + 16);
  const bytes = new Uint8Array(buf);
  const view = new DataView(buf);
  bytes.set([0x50, 0x4b, 0x03, 0x04], 0);
  view.setUint16(6, 0x0001, true);
  view.setUint32(18, 16, true);
  view.setUint32(22, 64, true);
  view.setUint16(26, innerName.byteLength, true);
  bytes.set(innerName, 30);
  return bytes;
}

const INDICATOR_LABELS: Record<IndicatorType, string> = {
  url: 'URL / Domain',
  ip: 'IP Address',
  mac: 'MAC Address',
  sha256: 'SHA-256 Hash',
  unknown: 'URL, Domain, IP, MAC, or SHA-256',
};

function toCloudReputationBadge(
  vtRes: VtLookupResult<VtUrlOrNetworkReport | VtFileReport>
): CloudReputationResult[] {
  if (vtRes.status === 'ok') {
    const { malicious, suspicious, total } = vtRes.report.stats;
    return [
      {
        source: 'VirusTotal API v3',
        status: malicious > 0 || suspicious > 0 ? 'malicious' : 'clean',
        summary: `${malicious} malicious, ${suspicious} suspicious out of ${total} security vendors.`,
      },
    ];
  }
  if (vtRes.status === 'not_found') {
    return [
      {
        source: 'VirusTotal API v3',
        status: 'unknown',
        summary: 'Not previously indexed in VirusTotal — sandbox submission available.',
      },
    ];
  }
  return [
    {
      source: 'VirusTotal API v3',
      status: 'skipped',
      summary: vtRes.message,
    },
  ];
}

export function VirusTotalWorkspace({
  vtStatus,
  onQuotaUpdate,
  onRateLimit,
  onOpenQuotaPopover,
  simulatorRequestId = 0,
  externalHashRequest = null,
}: VirusTotalWorkspaceProps) {
  const [subTab, setSubTab] = useState<VtSubTab>('url');

  // Sub-Tab A (URL/Domain/IP/MAC/Hash) state
  const [indicatorInput, setIndicatorInput] = useState('');
  const [indicatorError, setIndicatorError] = useState<string | null>(null);
  const [isScanningUrl, setIsScanningUrl] = useState(false);
  const [urlScanStage, setUrlScanStage] = useState('');
  const [urlVtReport, setUrlVtReport] = useState<VtUrlOrNetworkReport | null>(null);
  const [urlVtNotice, setUrlVtNotice] = useState<string | null>(null);
  const [urlLocalReport, setUrlLocalReport] = useState<ForensicThreatReport | null>(null);

  // Sub-Tab B (Document/Archive/File) state
  const [fileError, setFileError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isScanningFile, setIsScanningFile] = useState(false);
  const [isUploadingSandbox, setIsUploadingSandbox] = useState(false);
  const [fileScanStage, setFileScanStage] = useState('');
  const [fileVtReport, setFileVtReport] = useState<VtFileReport | null>(null);
  const [fileVtNotice, setFileVtNotice] = useState<string | null>(null);
  const [fileUnknownOnVt, setFileUnknownOnVt] = useState(false);
  const [fileLocalReport, setFileLocalReport] = useState<ForensicThreatReport | null>(null);

  // Volatile RAM reference to the currently inspected local file so user can opt-in to Sandbox upload
  const pendingFileRef = useRef<{
    filename: string;
    mimeType: string;
    bytes: Uint8Array;
    sha256: string;
  } | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const lastSimulatorIdRef = useRef(0);
  const lastExternalHashIdRef = useRef(0);

  const detectedType = detectIndicatorType(indicatorInput);

  const handleVtMeta = <T,>(res: VtLookupResult<T>, setNotice: (msg: string | null) => void) => {
    onQuotaUpdate(res.quota);
    if (res.status === 'rate_limited') {
      onRateLimit(res.retryAfterSec, res.message);
      setNotice(res.message);
    } else if (res.status === 'not_configured' || res.status === 'error') {
      setNotice(res.message);
    } else if (res.status === 'not_found') {
      setNotice(res.message);
    } else {
      setNotice(null);
    }
  };

  // Sub-Tab A: Live VirusTotal v3 + Local Heuristics & Google DoH
  const runIndicatorScan = async (rawValue: string) => {
    const trimmed = rawValue.trim();
    if (!trimmed) {
      setIndicatorError('Enter a website URL, domain, IP address, MAC address, or SHA-256 hash.');
      return;
    }

    const type = detectIndicatorType(trimmed);
    if (type === 'unknown') {
      setIndicatorError(
        'Unrecognized target. Enter a URL (https://...), domain (example.com), IP (8.8.8.8), MAC (00:1B:63:84:45:E6), or SHA-256 hash.'
      );
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setSubTab('url');
    setIndicatorInput(trimmed);
    setIndicatorError(null);
    setIsScanningUrl(true);
    setUrlVtReport(null);
    setUrlVtNotice(null);
    setUrlLocalReport(null);

    try {
      if (type === 'url') {
        const parsed = normalizeUrlInput(trimmed);
        if (!parsed) {
          setIndicatorError('Please enter a valid HTTP or HTTPS URL or domain.');
          return;
        }
        const isBareDomain = !/^https?:\/\//i.test(trimmed) && !trimmed.includes('/');
        setUrlScanStage(
          `Auditing ${parsed.hostname} across VirusTotal v3 (70+ engines) & Google DoH...`
        );

        const unconfiguredRes: VtLookupResult<VtUrlOrNetworkReport> = {
          status: 'not_configured',
          message:
            'VirusTotal API key is not configured on the server. Add VIRUSTOTAL_API_KEY in Settings -> Secrets to enable live 70+ vendor lookups.',
          quota: vtStatus.quota,
        };

        const [dnsResult, vtRes] = await Promise.all([
          fetchGoogleDohSummary(parsed.hostname, controller.signal),
          !vtStatus.configured
            ? Promise.resolve(unconfiguredRes)
            : isBareDomain
            ? scanDomainWithVt(parsed.hostname, controller.signal)
            : scanUrlWithVt(parsed.href, setUrlScanStage, controller.signal),
        ]);

        if (controller.signal.aborted) return;
        handleVtMeta(vtRes, setUrlVtNotice);
        if (vtRes.status === 'ok') {
          setUrlVtReport(vtRes.report);
        }
        const local = buildUrlForensicReport(trimmed, dnsResult, toCloudReputationBadge(vtRes));
        setUrlLocalReport(local);
      } else if (type === 'ip') {
        setUrlScanStage(`Querying VirusTotal v3 IP reputation & routing scope for ${trimmed}...`);
        const vtRes: VtLookupResult<VtUrlOrNetworkReport> = !vtStatus.configured
          ? {
              status: 'not_configured',
              message:
                'VirusTotal API key is not configured on the server. Add VIRUSTOTAL_API_KEY in Settings -> Secrets to enable live 70+ vendor IP lookups.',
              quota: vtStatus.quota,
            }
          : await scanIpWithVt(trimmed, controller.signal);
        if (controller.signal.aborted) return;
        handleVtMeta(vtRes, setUrlVtNotice);
        if (vtRes.status === 'ok') {
          setUrlVtReport(vtRes.report);
        }
        setUrlLocalReport(buildIpForensicReport(trimmed));
      } else if (type === 'sha256') {
        setUrlScanStage('Checking SHA-256 hash reputation on VirusTotal v3...');
        const vtRes: VtLookupResult<VtFileReport> = !vtStatus.configured
          ? {
              status: 'not_configured',
              message:
                'VirusTotal API key is not configured on the server. Add VIRUSTOTAL_API_KEY in Settings -> Secrets to enable live 70+ vendor file hash lookups.',
              quota: vtStatus.quota,
            }
          : await lookupFileHashWithVt(trimmed, `${trimmed.slice(0, 12)}.bin`, controller.signal);
        if (controller.signal.aborted) return;
        handleVtMeta(vtRes, setUrlVtNotice);
        if (vtRes.status === 'ok') {
          setSubTab('file');
          setFileVtReport(vtRes.report);
          setFileUnknownOnVt(false);
          setFileVtNotice(null);
          setFileLocalReport(buildHashForensicReport(trimmed, toCloudReputationBadge(vtRes)));
        } else {
          setUrlLocalReport(buildHashForensicReport(trimmed, toCloudReputationBadge(vtRes)));
        }
      } else if (type === 'mac') {
        setUrlScanStage('Inspecting IEEE 802 UAA/LAA bits & resolving hardware OUI vendor...');
        const localBits = parseMacAddressBits(trimmed);
        const liveVendor =
          localBits.localVendor || localBits.isLocallyAdministered
            ? null
            : await fetchMacVendorLive(trimmed, controller.signal);
        if (controller.signal.aborted) return;
        setUrlLocalReport(buildMacForensicReport(trimmed, liveVendor));
      }
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setIndicatorError(
          err instanceof Error ? err.message : 'Unable to scan this target right now.'
        );
      }
    } finally {
      if (!controller.signal.aborted) {
        setIsScanningUrl(false);
        setUrlScanStage('');
      }
    }
  };

  // Sub-Tab B: Zero-upload SHA-256 Hash Lookup + 6-Layer Local Static Forensics
  const runFileScan = async (filename: string, mimeType: string, bytes: Uint8Array) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setSubTab('file');
    setFileError(null);
    setIsScanningFile(true);
    setFileVtReport(null);
    setFileVtNotice(null);
    setFileUnknownOnVt(false);
    setFileLocalReport(null);
    setFileScanStage('Computing local SHA-256 hash & inspecting binary headers (zero upload)...');

    try {
      const sha256 = await computeSha256Hex(bytes);
      pendingFileRef.current = { filename, mimeType, bytes, sha256 };

      setFileScanStage('Running 6-layer local ransomware forensics & VirusTotal hash lookup...');
      const unconfiguredFileRes: VtLookupResult<VtFileReport> = {
        status: 'not_configured',
        message:
          'VirusTotal API key is not configured on the server. Add VIRUSTOTAL_API_KEY in Settings -> Secrets to enable live 70+ vendor hash reputation and sandbox uploads.',
        quota: vtStatus.quota,
      };
      const [vtRes, localBase] = await Promise.all([
        !vtStatus.configured
          ? Promise.resolve(unconfiguredFileRes)
          : lookupFileHashWithVt(sha256, filename, controller.signal),
        analyzeFileForensics(filename, mimeType, bytes, []),
      ]);

      if (controller.signal.aborted) return;

      handleVtMeta(vtRes, setFileVtNotice);
      if (vtRes.status === 'ok') {
        setFileVtReport(vtRes.report);
        setFileUnknownOnVt(false);
      } else if (vtRes.status === 'not_found') {
        setFileUnknownOnVt(true);
      }

      // Merge cloud badge into local report cleanly
      const enrichedLocal = await analyzeFileForensics(
        filename,
        mimeType,
        bytes,
        toCloudReputationBadge(vtRes)
      );
      if (!controller.signal.aborted) {
        setFileLocalReport(enrichedLocal || localBase);
      }
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setFileError(
          err instanceof Error ? err.message : 'Unable to analyze this file locally.'
        );
      }
    } finally {
      if (!controller.signal.aborted) {
        setIsScanningFile(false);
        setFileScanStage('');
      }
    }
  };

  const handleUploadToVtSandbox = async () => {
    const pending = pendingFileRef.current;
    if (!pending) return;

    if (pending.bytes.byteLength > MAX_VT_UPLOAD_BYTES) {
      setFileError('VirusTotal direct sandbox upload is limited to 32 MB.');
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setIsUploadingSandbox(true);
    setFileError(null);
    setFileScanStage('Submitting file to VirusTotal v3 Sandbox...');

    try {
      const vtRes = await uploadFileToVtSandbox(
        pending.filename,
        pending.bytes,
        pending.sha256,
        setFileScanStage,
        controller.signal
      );
      if (controller.signal.aborted) return;
      handleVtMeta(vtRes, setFileVtNotice);
      if (vtRes.status === 'ok') {
        setFileVtReport(vtRes.report);
        setFileUnknownOnVt(false);
        const enriched = await analyzeFileForensics(
          pending.filename,
          pending.mimeType,
          pending.bytes,
          toCloudReputationBadge(vtRes)
        );
        if (!controller.signal.aborted) setFileLocalReport(enriched);
      }
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setFileError('Sandbox upload interrupted. Local static forensics remain intact.');
      }
    } finally {
      if (!controller.signal.aborted) {
        setIsUploadingSandbox(false);
        setFileScanStage('');
      }
    }
  };

  const handleFileSelected = async (file: File | null) => {
    if (!file) return;
    if (file.size > MAX_LOCAL_FILE_BYTES) {
      setFileError(
        `File exceeds the 50 MB client-side memory limit (${(file.size / 1024 / 1024).toFixed(1)} MB).`
      );
      return;
    }
    try {
      const buffer = await file.arrayBuffer();
      await runFileScan(file.name, file.type, new Uint8Array(buffer));
    } catch {
      setFileError('Unable to read the selected file into browser memory.');
    }
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0] || null;
    void handleFileSelected(file);
  };

  const runSafeTestSample = (kind: 'eicar-hash' | 'ransomware' | 'zip-trojan' | 'clean') => {
    if (kind === 'eicar-hash') {
      void runIndicatorScan(EICAR_SHA256);
    } else if (kind === 'ransomware') {
      const payload =
        'MZ\x90\x00\x03\x00\x00\x00PE_SIMULATED_DROPPER\n' +
        'vssadmin.exe delete shadows /all /quiet\n' +
        'bcdedit /set {default} recoveryenabled no\n' +
        'powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA\n' +
        'README_TO_DECRYPT: Your files have been encrypted. Visit http://lockbit7z2jwcskxpbokpemdxmltipntwlkmidcll2qirbu7ykg46eyd.onion\n';
      void runFileScan(
        'Urgent_Wire_Invoice.pdf',
        'application/pdf',
        new TextEncoder().encode(payload)
      );
    } else if (kind === 'zip-trojan') {
      void runFileScan(
        'HR_Bonus_Statements_2026.zip',
        'application/zip',
        buildSyntheticZipSample()
      );
    } else {
      const cleanDoc =
        'Quarterly Security Architecture Review\n' +
        'All production endpoints enforce MFA, immutable offline backups, and signed software packages.\n';
      void runFileScan(
        'security_review_notes.txt',
        'text/plain',
        new TextEncoder().encode(cleanDoc)
      );
    }
  };

  useEffect(() => {
    if (simulatorRequestId > 0 && simulatorRequestId !== lastSimulatorIdRef.current) {
      lastSimulatorIdRef.current = simulatorRequestId;
      runSafeTestSample('ransomware');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [simulatorRequestId]);

  useEffect(() => {
    if (
      externalHashRequest &&
      externalHashRequest.id > 0 &&
      externalHashRequest.id !== lastExternalHashIdRef.current
    ) {
      lastExternalHashIdRef.current = externalHashRequest.id;
      void runIndicatorScan(externalHashRequest.sha256);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalHashRequest]);

  const handleUrlSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    void runIndicatorScan(indicatorInput);
  };

  return (
    <div className="animate-fade-up space-y-6">
      {/* Primary Module Header + Sub-Tab Switcher */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs font-medium">
              <span className="text-[#00F0FF]">
                VirusTotal API v3 (70+ Engines) · Local Static Binary &amp; Phishing Forensics
              </span>
            </div>
            <h1 className="mt-1 font-display text-2xl font-bold text-white sm:text-3xl">
              VirusTotal Threat, File &amp; Scam Inspector
            </h1>
            <p className="mt-1.5 max-w-3xl text-sm text-slate-400">
              Audit suspicious links, domains, and IPs across 70+ security vendors, inspect documents &amp; archives via zero-upload SHA-256 hashing and local ransomware forensics, or detect social-engineering scam messages.
            </p>
          </div>

          {/* Live Proxy Status Pill Button */}
          <button
            type="button"
            onClick={onOpenQuotaPopover}
            className={`inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold ring-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              vtStatus.configured
                ? 'bg-emerald-500/12 text-emerald-300 ring-emerald-500/35 hover:bg-emerald-500/20'
                : 'bg-amber-500/12 text-amber-300 ring-amber-500/35 hover:bg-amber-500/20'
            }`}
          >
            <Activity className="h-3.5 w-3.5" aria-hidden="true" />
            <span>
              {vtStatus.configured
                ? `VT Live · ${vtStatus.quota.remainingInMinute}/${vtStatus.quota.perMinuteLimit} req/min`
                : 'VT Proxy: Local Fallback Active'}
            </span>
          </button>
        </div>

        {/* 3 Segmented Sub-Tabs */}
        <div
          role="tablist"
          aria-label="VirusTotal and Scam Inspector sub-modules"
          className="mt-5 grid grid-cols-1 gap-2 border-t border-white/[0.08] pt-5 sm:grid-cols-3"
        >
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'url'}
            onClick={() => setSubTab('url')}
            className={`flex min-h-[48px] items-center gap-3 rounded-xl px-4 py-2.5 text-left transition-all cursor-pointer ${
              subTab === 'url'
                ? 'bg-[#00F0FF]/14 text-[#00F0FF] ring-1 ring-[#00F0FF]/45 shadow-[0_0_16px_rgba(0,240,255,0.12)]'
                : 'bg-white/[0.03] text-slate-300 ring-1 ring-white/[0.08] hover:bg-white/[0.06] hover:text-white'
            }`}
          >
            <Globe className="h-4.5 w-4.5 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold">Link, Domain &amp; IP Scanner</p>
              <p className="truncate text-[11px] opacity-75">VirusTotal v3 + DoH DNS + 7-pt Audit</p>
            </div>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'file'}
            onClick={() => setSubTab('file')}
            className={`flex min-h-[48px] items-center gap-3 rounded-xl px-4 py-2.5 text-left transition-all cursor-pointer ${
              subTab === 'file'
                ? 'bg-amber-500/16 text-amber-300 ring-1 ring-amber-500/45 shadow-[0_0_16px_rgba(245,158,11,0.12)]'
                : 'bg-white/[0.03] text-slate-300 ring-1 ring-white/[0.08] hover:bg-white/[0.06] hover:text-white'
            }`}
          >
            <FileSearch className="h-4.5 w-4.5 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold">Document, Archive &amp; File</p>
              <p className="truncate text-[11px] opacity-75">Hash-First VT + Sandbox + Static Binary</p>
            </div>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'scam'}
            onClick={() => setSubTab('scam')}
            className={`flex min-h-[48px] items-center gap-3 rounded-xl px-4 py-2.5 text-left transition-all cursor-pointer ${
              subTab === 'scam'
                ? 'bg-rose-500/16 text-rose-300 ring-1 ring-rose-500/45 shadow-[0_0_16px_rgba(239,68,68,0.12)]'
                : 'bg-white/[0.03] text-slate-300 ring-1 ring-white/[0.08] hover:bg-white/[0.06] hover:text-white'
            }`}
          >
            <MessageSquareWarning className="h-4.5 w-4.5 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold">Scam Text &amp; SMS Inspector</p>
              <p className="truncate text-[11px] opacity-75">Social Engineering + Auto Link Check</p>
            </div>
          </button>
        </div>
      </section>

      {/* ==================== SUB-TAB A: LINK / URL / DOMAIN / IP ==================== */}
      {subTab === 'url' && (
        <div className="space-y-6">
          <section className="glass-panel rounded-2xl p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-semibold text-white">
                  Website Link, URL, Domain &amp; IP Reputation Scanner
                </h2>
                <p className="mt-1 text-xs text-slate-400">
                  Checks cached VirusTotal v3 verdicts first to conserve quota, submits new URLs automatically if unindexed, and runs live Google DoH DNS &amp; phishing heuristics simultaneously.
                </p>
              </div>
              <span className="font-mono text-xs text-[#00F0FF]">
                {INDICATOR_LABELS[detectedType]}
              </span>
            </div>

            <form onSubmit={handleUrlSubmit} noValidate className="mt-4 flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Globe
                  className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <label htmlFor="vt-url-input" className="sr-only">
                  Enter URL, domain, IP address, MAC address, or SHA-256 hash
                </label>
                <input
                  id="vt-url-input"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  value={indicatorInput}
                  disabled={isScanningUrl}
                  onChange={(e) => {
                    setIndicatorInput(e.target.value);
                    if (indicatorError) setIndicatorError(null);
                  }}
                  placeholder="https://example.com, 8.8.8.8, 00:1B:63:84:45:E6, or SHA-256 hash..."
                  aria-invalid={Boolean(indicatorError)}
                  className="h-12 w-full rounded-xl border border-white/[0.12] bg-[#050811]/85 pl-10 pr-4 font-mono text-xs text-white placeholder:text-slate-500 focus:border-[#00F0FF]/55 focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={isScanningUrl}
                className="inline-flex h-12 items-center justify-center gap-2 rounded-xl bg-[#00F0FF] px-6 text-xs font-semibold text-[#050811] transition-colors hover:bg-[#3df5ff] disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
                <span>{isScanningUrl ? 'Scanning...' : 'Scan Target'}</span>
              </button>
            </form>

            {indicatorError && (
              <p role="alert" className="mt-3 flex items-center gap-1.5 text-xs text-rose-400">
                <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{indicatorError}</span>
              </p>
            )}

            <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-white/[0.07] pt-4">
              <span className="text-xs text-slate-400">Quick tests:</span>
              <button
                type="button"
                disabled={isScanningUrl}
                onClick={() =>
                  void runIndicatorScan(
                    'http://login.secure.paypal-verify.xyz:8080/wp-content/uploads/update.exe?redirect=https://evil.top'
                  )
                }
                className="inline-flex min-h-[34px] items-center rounded-lg bg-rose-500/12 px-3 py-1 text-xs font-medium text-rose-300 ring-1 ring-rose-500/30 transition-colors hover:bg-rose-500/20 disabled:opacity-50 cursor-pointer"
              >
                Phishing / Malware Link
              </button>
              <button
                type="button"
                disabled={isScanningUrl}
                onClick={() => void runIndicatorScan('https://xposedornot.com')}
                className="inline-flex min-h-[34px] items-center rounded-lg bg-emerald-500/12 px-3 py-1 text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30 transition-colors hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer"
              >
                Safe HTTPS Site
              </button>
              <button
                type="button"
                disabled={isScanningUrl}
                onClick={() => void runIndicatorScan('8.8.8.8')}
                className="inline-flex min-h-[34px] items-center rounded-lg bg-white/[0.05] px-3 py-1 text-xs font-medium text-slate-200 ring-1 ring-white/[0.1] transition-colors hover:bg-white/[0.1] disabled:opacity-50 cursor-pointer"
              >
                IP Lookup (8.8.8.8)
              </button>
              <button
                type="button"
                disabled={isScanningUrl}
                onClick={() => void runIndicatorScan('00:1B:63:84:45:E6')}
                className="inline-flex min-h-[34px] items-center rounded-lg bg-white/[0.05] px-3 py-1 text-xs font-medium text-slate-200 ring-1 ring-white/[0.1] transition-colors hover:bg-white/[0.1] disabled:opacity-50 cursor-pointer"
              >
                Hardware MAC (Apple OUI)
              </button>
            </div>
          </section>

          {isScanningUrl && (
            <section
              aria-live="polite"
              className="glass-panel flex items-center gap-4 rounded-2xl border-[#00F0FF]/35 p-5"
            >
              <div className="h-5 w-5 animate-spin rounded-full border-2 border-[#00F0FF] border-t-transparent shrink-0" />
              <div>
                <p className="text-sm font-semibold text-white">Running Multi-Engine Threat Audit</p>
                <p className="text-xs text-slate-400">{urlScanStage}</p>
              </div>
            </section>
          )}

          {urlVtNotice && !urlVtReport && !isScanningUrl && (
            <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/[0.07] px-4 py-3 text-xs text-amber-200">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="font-semibold text-amber-200">VirusTotal Cloud Telemetry Fallback</p>
                <p className="mt-0.5 text-amber-200/85">{urlVtNotice}</p>
              </div>
            </div>
          )}

          {urlVtReport && <VtVendorResultsPanel urlReport={urlVtReport} />}
          {urlLocalReport && <ThreatVerdictReport report={urlLocalReport} />}
        </div>
      )}

      {/* ==================== SUB-TAB B: DOCUMENT / ARCHIVE / FILE ==================== */}
      {subTab === 'file' && (
        <div className="space-y-6">
          <section className="glass-panel rounded-2xl p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-semibold text-white">
                  Document, Archive &amp; Binary Forensic Scanner
                </h2>
                <p className="mt-1 text-xs text-slate-400">
                  Zero-upload privacy first: computes SHA-256 locally in browser RAM, checks VirusTotal v3 hash reputation, and runs 6-layer local static ransomware forensics. Unknown files can optionally be submitted to VirusTotal Sandbox (up to 32 MB).
                </p>
              </div>
              <span className="font-mono text-xs text-slate-400">
                50 MB Local · 32 MB VT Sandbox
              </span>
            </div>

            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              className={`mt-4 flex flex-col items-center justify-center rounded-xl border border-dashed px-5 py-8 text-center transition-colors ${
                isDragging
                  ? 'border-[#00F0FF] bg-[#00F0FF]/[0.08]'
                  : 'border-white/[0.18] bg-[#050811]/65 hover:border-[#00F0FF]/50'
              }`}
            >
              <Upload className="h-7 w-7 text-[#00F0FF]" aria-hidden="true" />
              <p className="mt-3 text-sm font-medium text-white">
                Drop any PDF, Office doc, ZIP archive, script, or executable here
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Analyzed locally via Web Crypto SHA-256 — file bytes are never uploaded unless you click Sandbox Submit
              </p>

              <input
                ref={fileInputRef}
                type="file"
                aria-label="Select document or binary file for VirusTotal and local forensic scan"
                onChange={(e) => {
                  const file = e.target.files?.[0] || null;
                  void handleFileSelected(file);
                  e.target.value = '';
                }}
                className="sr-only"
              />
              <button
                type="button"
                disabled={isScanningFile || isUploadingSandbox}
                onClick={() => fileInputRef.current?.click()}
                className="mt-4 inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-[#00F0FF] px-5 py-2 text-xs font-semibold text-[#050811] transition-colors hover:bg-[#3df5ff] disabled:opacity-50 cursor-pointer"
              >
                <FileSearch className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Browse Local File</span>
              </button>
            </div>

            {fileError && (
              <p role="alert" className="mt-3 flex items-center gap-1.5 text-xs text-rose-400">
                <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{fileError}</span>
              </p>
            )}

            {/* Safe Test Lab */}
            <div className="mt-5 border-t border-white/[0.07] pt-4">
              <p className="text-xs font-medium text-slate-400">
                Safe Test Lab — inspect harmless synthetic artifacts &amp; standard EICAR test hash:
              </p>
              <div className="mt-2.5 flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={isScanningFile || isUploadingSandbox}
                  onClick={() => runSafeTestSample('ransomware')}
                  className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg bg-rose-500/12 px-3 py-1.5 text-xs font-medium text-rose-300 ring-1 ring-rose-500/30 transition-colors hover:bg-rose-500/20 disabled:opacity-50 cursor-pointer"
                >
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Simulate Ransomware Dropper</span>
                </button>
                <button
                  type="button"
                  disabled={isScanningFile || isUploadingSandbox}
                  onClick={() => runSafeTestSample('zip-trojan')}
                  className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg bg-amber-500/12 px-3 py-1.5 text-xs font-medium text-amber-300 ring-1 ring-amber-500/30 transition-colors hover:bg-amber-500/20 disabled:opacity-50 cursor-pointer"
                >
                  <FileWarning className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Double-Ext Encrypted ZIP</span>
                </button>
                <button
                  type="button"
                  disabled={isScanningFile || isUploadingSandbox}
                  onClick={() => runSafeTestSample('eicar-hash')}
                  className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg bg-[#00F0FF]/12 px-3 py-1.5 text-xs font-medium text-[#00F0FF] ring-1 ring-[#00F0FF]/30 transition-colors hover:bg-[#00F0FF]/20 disabled:opacity-50 cursor-pointer"
                >
                  <Search className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>EICAR Standard Test Hash</span>
                </button>
                <button
                  type="button"
                  disabled={isScanningFile || isUploadingSandbox}
                  onClick={() => runSafeTestSample('clean')}
                  className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg bg-emerald-500/12 px-3 py-1.5 text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30 transition-colors hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer"
                >
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Clean Verified File</span>
                </button>
              </div>
            </div>
          </section>

          {(isScanningFile || isUploadingSandbox) && (
            <section
              aria-live="polite"
              className="glass-panel flex items-center gap-4 rounded-2xl border-[#00F0FF]/35 p-5"
            >
              <div className="h-5 w-5 animate-spin rounded-full border-2 border-[#00F0FF] border-t-transparent shrink-0" />
              <div>
                <p className="text-sm font-semibold text-white">
                  {isUploadingSandbox
                    ? 'Submitting File to VirusTotal Sandbox'
                    : 'Running File & Hash Forensics'}
                </p>
                <p className="text-xs text-slate-400">{fileScanStage}</p>
              </div>
            </section>
          )}

          {/* Unknown file on VT -> Opt-in Sandbox Upload CTA */}
          {fileUnknownOnVt && pendingFileRef.current && !isScanningFile && !isUploadingSandbox && (
            <section className="glass-panel flex flex-col gap-4 rounded-2xl border-amber-500/35 p-5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <CloudUpload className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" aria-hidden="true" />
                <div>
                  <p className="text-sm font-semibold text-white">
                    File hash not yet indexed in VirusTotal
                  </p>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Local 6-layer binary forensics completed below. You can optionally upload{' '}
                    <span className="font-mono text-slate-200">
                      {pendingFileRef.current.filename}
                    </span>{' '}
                    to VirusTotal&apos;s 70+ engine cloud sandbox (note: uploaded samples become accessible to VT security researchers).
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleUploadToVtSandbox()}
                className="inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl bg-amber-400 px-4 py-2 text-xs font-semibold text-[#050811] transition-colors hover:bg-amber-300 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <CloudUpload className="h-4 w-4" aria-hidden="true" />
                <span>Submit Unknown File to VirusTotal Sandbox</span>
              </button>
            </section>
          )}

          {fileVtNotice && !fileVtReport && !fileUnknownOnVt && !isScanningFile && (
            <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/[0.07] px-4 py-3 text-xs text-amber-200">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="font-semibold text-amber-200">VirusTotal Cloud Telemetry Fallback</p>
                <p className="mt-0.5 text-amber-200/85">{fileVtNotice}</p>
              </div>
            </div>
          )}

          {fileVtReport && <VtVendorResultsPanel fileReport={fileVtReport} />}
          {fileLocalReport && <ThreatVerdictReport report={fileLocalReport} />}
        </div>
      )}

      {/* ==================== SUB-TAB C: SCAM TEXT & SMS INSPECTOR ==================== */}
      {subTab === 'scam' && (
        <ScamTextInspectorTab
          vtConfigured={vtStatus.configured}
          onQuotaUpdate={onQuotaUpdate}
          onRateLimit={onRateLimit}
          onInspectUrlInScanner={(url) => void runIndicatorScan(url)}
        />
      )}
    </div>
  );
}
