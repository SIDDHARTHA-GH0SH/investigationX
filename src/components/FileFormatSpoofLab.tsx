import { useEffect, useRef, useState, type DragEvent } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  Download,
  Eye,
  FileArchive,
  FileCode2,
  FileImage,
  FileSearch,
  FileText,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  analyzeFileSpoof,
  generateDemoSpoofSample,
  type DemoSpoofSampleKind,
  type FileSpoofAnalysisReport,
} from '../utils/fileFormatEngine';
import { HexHeaderInspector } from './HexHeaderInspector';

interface FileFormatSpoofLabProps {
  onSendHashToVirusTotal?: (sha256: string) => void;
}

const MAX_INSPECT_BYTES = 100 * 1024 * 1024; // 100 MB client-side RAM safety cap

function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function FileFormatSpoofLab({
  onSendHashToVirusTotal,
}: FileFormatSpoofLabProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<FileSpoofAnalysisReport | null>(null);
  const [rawBytes, setRawBytes] = useState<Uint8Array | null>(null);
  const [previewBlobUrl, setPreviewBlobUrl] = useState<string | null>(null);
  const [quarantineConfirmed, setQuarantineConfirmed] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [showSvgSource, setShowSvgSource] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Create and cleanly revoke object URLs whenever rawBytes/report changes or unmounts
  useEffect(() => {
    if (!rawBytes || !report) {
      setPreviewBlobUrl(null);
      return;
    }

    const kind = report.detected.previewKind;
    if (
      kind === 'image' ||
      kind === 'svg' ||
      kind === 'audio' ||
      kind === 'video' ||
      kind === 'pdf'
    ) {
      const copy = new Uint8Array(rawBytes.byteLength);
      copy.set(rawBytes);
      const blob = new Blob([copy], { type: report.detected.trueMime });
      const url = URL.createObjectURL(blob);
      setPreviewBlobUrl(url);
      return () => {
        URL.revokeObjectURL(url);
      };
    }

    setPreviewBlobUrl(null);
    return undefined;
  }, [rawBytes, report]);

  const inspectBuffer = async (filename: string, claimedMime: string, bytes: Uint8Array) => {
    setErrorMsg(null);
    setIsAnalyzing(true);
    setQuarantineConfirmed(false);
    setShowSvgSource(false);

    try {
      const analysis = await analyzeFileSpoof(filename, claimedMime, bytes);
      setRawBytes(bytes);
      setReport(analysis);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to analyze this binary buffer.'
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleFileSelected = async (file: File | null) => {
    if (!file) return;
    if (file.size > MAX_INSPECT_BYTES) {
      setErrorMsg(
        `File size (${formatByteSize(file.size)}) exceeds the 100 MB in-browser analysis cap.`
      );
      return;
    }

    try {
      const buffer = await new Promise<ArrayBuffer>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          if (reader.result instanceof ArrayBuffer) resolve(reader.result);
          else reject(new Error('Failed to read file bytes.'));
        };
        reader.onerror = () => reject(new Error('Unable to read the selected file.'));
        reader.readAsArrayBuffer(file);
      });
      await inspectBuffer(file.name, file.type, new Uint8Array(buffer));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Could not read file into browser memory.');
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0] || null;
    void handleFileSelected(file);
  };

  const runDemoSample = (kind: DemoSpoofSampleKind) => {
    const sample = generateDemoSpoofSample(kind);
    void inspectBuffer(sample.filename, sample.claimedMime, sample.bytes);
  };

  const handleDownloadRestored = () => {
    if (!rawBytes || !report) return;
    if (report.verdict === 'critical_masquerade' && !quarantineConfirmed) return;

    const copy = new Uint8Array(rawBytes.byteLength);
    copy.set(rawBytes);
    const blob = new Blob([copy], { type: report.detected.trueMime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `investigationX_restored_${report.restoredFilename}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    // Delay revocation slightly so browser initiates download reliably
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  };

  const handleCopySha = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(report.sha256);
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1800);
    } catch {
      // Ignore clipboard failure in sandboxed iframes
    }
  };

  const verdictStyle =
    report?.verdict === 'critical_masquerade'
      ? {
          border: 'border-rose-500/40',
          statusText: 'text-rose-300',
          badgeBg: 'bg-rose-500/18 text-rose-200 ring-1 ring-rose-500/45',
          icon: ShieldAlert,
        }
      : report?.verdict === 'spoofed'
      ? {
          border: 'border-amber-500/40',
          statusText: 'text-amber-300',
          badgeBg: 'bg-amber-500/18 text-amber-200 ring-1 ring-amber-500/45',
          icon: AlertTriangle,
        }
      : {
          border: 'border-emerald-500/35',
          statusText: 'text-emerald-300',
          badgeBg: 'bg-emerald-500/16 text-emerald-200 ring-1 ring-emerald-500/40',
          icon: ShieldCheck,
        };

  return (
    <div className="animate-fade-up space-y-6">
      {/* Header & Zero-Cloud Privacy Guarantee */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="min-w-0 max-w-3xl">
            <p className="text-xs font-medium text-[#00F0FF]">
              45+ Binary Magic-Byte &amp; Structural Signatures · Zero-Upload Local Forensics
            </p>
            <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-white text-balance sm:text-3xl">
              True File Format Identifier &amp; Extension Spoof Restorer
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-400">
              Catch disguised files immediately—whether an image was renamed to <code className="font-mono text-slate-300">.txt</code>, a Windows <code className="font-mono text-slate-300">.exe</code> was masqueraded as a <code className="font-mono text-slate-300">.pdf</code>, or a ZIP/APK container was hidden as a <code className="font-mono text-slate-300">.png</code>—then restore and safely preview the authentic file in one click.
            </p>
          </div>

          <div className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.08] px-3.5 py-2 font-mono text-xs text-emerald-300 shrink-0">
            <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>100% Local Browser Memory — Zero File Uploads to Cloud</span>
          </div>
        </div>

        {/* Universal Drag-and-Drop Inspector */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`mt-6 flex flex-col items-center justify-center rounded-xl border border-dashed px-6 py-9 text-center transition-colors ${
            isDragging
              ? 'border-[#00F0FF] bg-[#00F0FF]/[0.08]'
              : 'border-white/[0.18] bg-[#050811]/70 hover:border-[#00F0FF]/50'
          }`}
        >
          <Upload className="h-7 w-7 text-[#00F0FF]" aria-hidden="true" />
          <p className="mt-3 text-sm font-semibold text-white">
            Drop any file here—even extensionless or renamed files—to verify its true binary identity
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Inspects magic headers, OOXML/ZIP/APK internal manifests, RIFF/ftyp boxes, UTF-8 text distributions, and EOF markers locally
          </p>

          <input
            ref={fileInputRef}
            type="file"
            aria-label="Select any file to identify its true binary format and detect extension spoofing"
            onChange={(e) => {
              const file = e.target.files?.[0] || null;
              void handleFileSelected(file);
              e.target.value = '';
            }}
            className="sr-only"
          />

          <button
            type="button"
            disabled={isAnalyzing}
            onClick={() => fileInputRef.current?.click()}
            className="mt-4 inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-[#00F0FF] px-6 py-2 text-xs font-semibold text-[#050811] transition-colors hover:bg-[#3df5ff] disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <FileSearch className="h-4 w-4" aria-hidden="true" />
            <span>{isAnalyzing ? 'Inspecting Binary Header...' : 'Select File to Inspect'}</span>
          </button>
        </div>

        {errorMsg && (
          <p role="alert" className="mt-3 flex items-center gap-1.5 text-xs text-rose-400">
            <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{errorMsg}</span>
          </p>
        )}

        {/* Built-In One-Click Safe Spoof Test Samples */}
        <div className="mt-5 border-t border-white/[0.08] pt-4">
          <p className="text-xs font-medium text-slate-400">
            One-click safe spoof test samples (synthesized in local RAM):
          </p>
          <div className="mt-2.5 flex flex-wrap gap-2">
            <button
              type="button"
              disabled={isAnalyzing}
              onClick={() => runDemoSample('spoofed-png')}
              className="inline-flex min-h-[38px] items-center gap-2 rounded-lg bg-amber-500/12 px-3.5 py-1.5 text-xs font-medium text-amber-200 ring-1 ring-amber-500/35 transition-colors hover:bg-amber-500/20 disabled:opacity-50 cursor-pointer"
            >
              <FileText className="h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
              <span>Test Spoofed PNG (secret_notes.png &rarr; Plain Text)</span>
            </button>

            <button
              type="button"
              disabled={isAnalyzing}
              onClick={() => runDemoSample('spoofed-txt')}
              className="inline-flex min-h-[38px] items-center gap-2 rounded-lg bg-[#00F0FF]/12 px-3.5 py-1.5 text-xs font-medium text-[#00F0FF] ring-1 ring-[#00F0FF]/35 transition-colors hover:bg-[#00F0FF]/20 disabled:opacity-50 cursor-pointer"
            >
              <FileImage className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Test Spoofed TXT (system_log.txt &rarr; PNG Image)</span>
            </button>

            <button
              type="button"
              disabled={isAnalyzing}
              onClick={() => runDemoSample('exe-masquerade')}
              className="inline-flex min-h-[38px] items-center gap-2 rounded-lg bg-rose-500/12 px-3.5 py-1.5 text-xs font-medium text-rose-200 ring-1 ring-rose-500/35 transition-colors hover:bg-rose-500/20 disabled:opacity-50 cursor-pointer"
            >
              <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-300" aria-hidden="true" />
              <span>Test Dangerous Masquerade (invoice_2026.pdf &rarr; Windows EXE)</span>
            </button>
          </div>
        </div>
      </section>

      {/* ==================== FORENSIC RESULTS ==================== */}
      {report && (
        <div className="animate-fade-up space-y-6">
          {/* Side-by-Side Spoof Comparison Card */}
          <section className={`glass-panel rounded-2xl border p-6 ${verdictStyle.border}`}>
            {/* Top Status Banner */}
            <div className="flex flex-col gap-3 border-b border-white/[0.08] pb-5 lg:flex-row lg:items-center lg:justify-between">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1 text-xs font-semibold ${verdictStyle.badgeBg}`}
                  >
                    <verdictStyle.icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{report.verdictTitle}</span>
                  </span>
                  <span className="font-mono text-xs text-slate-400 tabular-nums">
                    {formatByteSize(report.sizeBytes)} · {report.detected.category}
                  </span>
                </div>
                <p className="mt-2 text-sm text-slate-300">{report.verdictDetail}</p>
              </div>
            </div>

            {/* 3-Column Comparison Grid: Claimed | Verdict Transition | True Binary Identity */}
            <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-[1fr_auto_1fr] lg:items-stretch">
              {/* Left Panel: Claimed by Filename */}
              <div className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-[#050811]/75 p-5 min-w-0">
                <div>
                  <p className="text-xs font-medium text-slate-400">
                    Claimed by Filename (Untrusted Surface)
                  </p>
                  <p className="mt-2 break-all font-mono text-base font-bold text-white">
                    {report.originalFilename}
                  </p>
                </div>

                <dl className="mt-4 space-y-2.5 border-t border-white/[0.07] pt-4 text-xs">
                  <div className="flex items-center justify-between gap-4">
                    <dt className="text-slate-400">Claimed Extension</dt>
                    <dd className="font-mono font-semibold text-slate-200">
                      {report.claimedExtension}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-4">
                    <dt className="text-slate-400">Browser / OS MIME</dt>
                    <dd className="truncate font-mono text-slate-300" title={report.claimedMime}>
                      {report.claimedMime}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-4">
                    <dt className="text-slate-400">File Size</dt>
                    <dd className="font-mono tabular-nums text-slate-200">
                      {formatByteSize(report.sizeBytes)} ({report.sizeBytes.toLocaleString()} bytes)
                    </dd>
                  </div>
                </dl>
              </div>

              {/* Center Transition Indicator */}
              <div className="flex flex-row items-center justify-center gap-3 py-1 lg:flex-col lg:px-2">
                <span className="font-mono text-sm font-semibold text-slate-400">
                  {report.claimedExtension}
                </span>
                <span
                  className={`flex h-10 w-10 items-center justify-center rounded-full ring-1 ${
                    report.verdict === 'critical_masquerade'
                      ? 'bg-rose-500/18 text-rose-300 ring-rose-500/45'
                      : report.verdict === 'spoofed'
                      ? 'bg-amber-500/18 text-amber-300 ring-amber-500/45'
                      : 'bg-emerald-500/16 text-emerald-300 ring-emerald-500/40'
                  }`}
                >
                  <ArrowRight className="h-4.5 w-4.5 lg:rotate-0" aria-hidden="true" />
                </span>
                <span className={`font-mono text-sm font-bold ${verdictStyle.statusText}`}>
                  {report.detected.trueExtension}
                </span>
              </div>

              {/* Right Panel: True Binary Identity */}
              <div
                className={`flex flex-col justify-between rounded-xl border bg-[#050811]/75 p-5 min-w-0 ${
                  report.verdict === 'critical_masquerade'
                    ? 'border-rose-500/35'
                    : report.verdict === 'spoofed'
                    ? 'border-[#00F0FF]/35'
                    : 'border-emerald-500/30'
                }`}
              >
                <div>
                  <p className="text-xs font-medium text-[#00F0FF]">
                    True Binary Identity (Verified Magic Signature)
                  </p>
                  <p className="mt-2 font-display text-base font-bold text-white">
                    {report.detected.name}
                  </p>
                  <p className="mt-1 text-xs text-slate-400">{report.detected.description}</p>
                </div>

                <dl className="mt-4 space-y-2.5 border-t border-white/[0.07] pt-4 text-xs">
                  <div className="flex items-center justify-between gap-4">
                    <dt className="text-slate-400">True Extension</dt>
                    <dd className={`font-mono font-bold ${verdictStyle.statusText}`}>
                      {report.detected.trueExtension}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-4">
                    <dt className="text-slate-400">True MIME Type</dt>
                    <dd
                      className="truncate font-mono text-slate-200"
                      title={report.detected.trueMime}
                    >
                      {report.detected.trueMime}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-4">
                    <dt className="text-slate-400">Magic-Byte Signature</dt>
                    <dd className="truncate font-mono font-semibold text-[#00F0FF]">
                      {report.detected.signatureHex}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt className="shrink-0 text-slate-400">SHA-256</dt>
                    <dd className="flex items-center gap-1.5 min-w-0">
                      <span
                        className="truncate font-mono text-[11px] text-slate-300"
                        title={report.sha256}
                      >
                        {report.sha256}
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleCopySha()}
                        aria-label="Copy SHA-256 hash"
                        className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded bg-white/[0.06] text-slate-300 transition-colors hover:bg-white/[0.12] hover:text-white cursor-pointer"
                      >
                        {copiedSha ? (
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </dd>
                  </div>
                </dl>
              </div>
            </div>

            {/* EOF Trailer Anomaly Alert if present */}
            {report.detected.eofAnomaly && (
              <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/[0.08] px-4 py-3 text-xs text-amber-200">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                <div>
                  <strong className="font-semibold">Trailing EOF Payload Detected: </strong>
                  <span>{report.detected.eofAnomaly}</span>
                </div>
              </div>
            )}

            {/* One-Click Convert & Download / Quarantine Action Bar */}
            <div className="mt-5 flex flex-col gap-4 border-t border-white/[0.08] pt-5 lg:flex-row lg:items-center lg:justify-between">
              {report.verdict === 'critical_masquerade' ? (
                <div className="flex flex-1 flex-col gap-3">
                  <label className="flex items-start gap-2.5 text-xs text-rose-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={quarantineConfirmed}
                      onChange={(e) => setQuarantineConfirmed(e.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded border-rose-500/50 bg-[#050811] accent-rose-500 cursor-pointer"
                    />
                    <span>
                      <strong>Quarantine Confirmation:</strong> I acknowledge{' '}
                      <code className="font-mono text-white">{report.restoredFilename}</code> is an
                      executable/script ({report.detected.name}) and should only be analyzed inside
                      an isolated sandbox VM.
                    </span>
                  </label>

                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      disabled={!quarantineConfirmed}
                      onClick={handleDownloadRestored}
                      className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-rose-500/20 px-5 py-2 text-xs font-semibold text-rose-200 ring-1 ring-rose-500/50 transition-colors hover:bg-rose-500/30 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap cursor-pointer"
                    >
                      <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                      <span>
                        Quarantine Warning — Download Anyway ({report.detected.trueExtension})
                      </span>
                    </button>

                    {onSendHashToVirusTotal && (
                      <button
                        type="button"
                        onClick={() => onSendHashToVirusTotal(report.sha256)}
                        className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-white/[0.06] px-4 py-2 text-xs font-semibold text-[#00F0FF] ring-1 ring-[#00F0FF]/35 transition-colors hover:bg-[#00F0FF]/15 whitespace-nowrap cursor-pointer"
                      >
                        <FileSearch className="h-4 w-4" aria-hidden="true" />
                        <span>Check SHA-256 on VirusTotal</span>
                      </button>
                    )}
                  </div>
                </div>
              ) : (
                <>
                  <div className="text-xs text-slate-400">
                    Reconstructed Blob:{' '}
                    <code className="font-mono font-semibold text-white">
                      {report.restoredFilename}
                    </code>{' '}
                    · <code className="font-mono text-slate-300">{report.detected.trueMime}</code>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={handleDownloadRestored}
                      className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-[#00F0FF] px-5 py-2 text-xs font-semibold text-[#050811] transition-colors hover:bg-[#3df5ff] whitespace-nowrap cursor-pointer"
                    >
                      <Download className="h-4 w-4" aria-hidden="true" />
                      <span>
                        Convert &amp; Download True File ({report.detected.trueExtension})
                      </span>
                    </button>

                    {onSendHashToVirusTotal && (
                      <button
                        type="button"
                        onClick={() => onSendHashToVirusTotal(report.sha256)}
                        className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-white/[0.06] px-4 py-2 text-xs font-semibold text-slate-200 ring-1 ring-white/[0.14] transition-colors hover:bg-white/[0.12] hover:text-white whitespace-nowrap cursor-pointer"
                      >
                        <FileSearch className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                        <span>Check Hash on VirusTotal</span>
                      </button>
                    )}
                  </div>
                </>
              )}
            </div>
          </section>

          {/* Instant Sandboxed Live Preview Panel */}
          <section className="glass-panel rounded-2xl p-6">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-4">
              <div className="flex items-center gap-2">
                <Eye className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                <h3 className="font-display text-sm font-semibold text-white">
                  Sandboxed Live Recovery Preview
                </h3>
              </div>
              <div className="flex items-center gap-3 text-xs text-slate-400">
                <span>
                  Restored as <code className="font-mono text-slate-200">{report.restoredFilename}</code>
                </span>
                {report.detected.previewKind === 'svg' && (
                  <button
                    type="button"
                    onClick={() => setShowSvgSource((s) => !s)}
                    className="rounded-lg bg-white/[0.06] px-2.5 py-1 text-xs font-medium text-slate-200 ring-1 ring-white/[0.12] hover:bg-white/[0.12] cursor-pointer"
                  >
                    {showSvgSource ? 'Show Rendered SVG' : 'View XML Source'}
                  </button>
                )}
              </div>
            </div>

            <div className="mt-4">
              {report.detected.previewKind === 'image' && previewBlobUrl && (
                <div className="flex flex-col items-center justify-center rounded-xl border border-white/[0.08] bg-[#050811]/85 p-6">
                  <img
                    src={previewBlobUrl}
                    alt={`Recovered ${report.detected.name} preview for ${report.restoredFilename}`}
                    className="max-h-80 max-w-full rounded-lg border border-white/[0.12] object-contain"
                  />
                  <p className="mt-3 text-xs text-emerald-300">
                    Recovered image decoded cleanly in browser memory via reconstructed{' '}
                    <code className="font-mono">{report.detected.trueMime}</code> Blob.
                  </p>
                </div>
              )}

              {report.detected.previewKind === 'svg' && previewBlobUrl && (
                <div className="rounded-xl border border-white/[0.08] bg-[#050811]/85 p-5">
                  {showSvgSource ? (
                    <pre className="max-h-72 overflow-auto font-mono text-xs leading-relaxed text-slate-200 whitespace-pre-wrap break-words">
                      <code>{report.previewTextSnippet}</code>
                    </pre>
                  ) : (
                    <div className="flex flex-col items-center justify-center">
                      <img
                        src={previewBlobUrl}
                        alt={`Sandboxed SVG preview for ${report.restoredFilename}`}
                        className="max-h-72 max-w-full rounded-lg bg-white/5 p-3 object-contain"
                      />
                      <p className="mt-2.5 text-xs text-slate-400">
                        Rendered inside a script-disabled <code className="font-mono">&lt;img&gt;</code> sandbox.
                      </p>
                    </div>
                  )}
                </div>
              )}

              {report.detected.previewKind === 'text' && (
                <div className="rounded-xl border border-white/[0.08] bg-[#050811]/85 p-4">
                  <pre className="max-h-80 overflow-auto font-mono text-xs leading-relaxed text-emerald-200/95 whitespace-pre-wrap break-words">
                    <code>{report.previewTextSnippet || '(Empty text content)'}</code>
                  </pre>
                </div>
              )}

              {report.detected.previewKind === 'audio' && previewBlobUrl && (
                <div className="rounded-xl border border-white/[0.08] bg-[#050811]/85 p-6">
                  <audio controls src={previewBlobUrl} className="w-full" />
                  <p className="mt-2 text-xs text-slate-400">
                    Playing reconstructed local audio Blob ({report.detected.trueMime}).
                  </p>
                </div>
              )}

              {report.detected.previewKind === 'video' && previewBlobUrl && (
                <div className="flex flex-col items-center rounded-xl border border-white/[0.08] bg-[#050811]/85 p-4">
                  <video
                    controls
                    src={previewBlobUrl}
                    className="max-h-96 w-full max-w-2xl rounded-lg bg-black"
                  />
                </div>
              )}

              {report.detected.previewKind === 'pdf' && previewBlobUrl && (
                <div className="space-y-2">
                  <iframe
                    title={`Sandboxed PDF preview for ${report.restoredFilename}`}
                    src={previewBlobUrl}
                    sandbox=""
                    className="h-96 w-full rounded-xl border border-white/[0.1] bg-white"
                  />
                  <p className="text-xs text-slate-400">
                    Displayed in a restricted sandbox frame. Use &quot;Convert &amp; Download True File (.pdf)&quot; above to open in your preferred viewer.
                  </p>
                </div>
              )}

              {report.detected.previewKind === 'archive' && (
                <div className="rounded-xl border border-white/[0.08] bg-[#050811]/85 p-5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-white">
                    <FileArchive className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                    <span>
                      Internal Container Entries Detected ({report.detected.archiveEntries?.length || 0})
                    </span>
                  </div>
                  {report.detected.archiveEntries && report.detected.archiveEntries.length > 0 ? (
                    <ul className="mt-3 grid grid-cols-1 gap-1.5 font-mono text-xs text-slate-300 sm:grid-cols-2">
                      {report.detected.archiveEntries.map((entry, idx) => (
                        <li
                          key={`${entry}-${idx}`}
                          className="truncate rounded-md bg-white/[0.04] px-2.5 py-1.5"
                          title={entry}
                        >
                          {entry}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-2 text-xs text-slate-400">
                      ZIP container header verified; archive directory is compressed or encrypted.
                    </p>
                  )}
                </div>
              )}

              {report.detected.previewKind === 'blocked_executable' && (
                <div className="space-y-3 rounded-xl border border-rose-500/30 bg-rose-500/[0.07] p-5">
                  <div className="flex items-start gap-3">
                    <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />
                    <div className="text-xs leading-relaxed text-rose-200">
                      <p className="font-semibold text-rose-100">
                        Execution Preview Blocked — High-Risk Binary / Script Format ({report.detected.trueExtension})
                      </p>
                      <p className="mt-1 text-rose-200/85">
                        !nvestigationX refuses to render or execute disguised binaries ({report.detected.name}) inside the browser. Inspect the 64-byte Hex &amp; ASCII header below or check the SHA-256 digest against VirusTotal.
                      </p>
                    </div>
                  </div>

                  {report.previewTextSnippet && (
                    <div className="border-t border-rose-500/20 pt-3">
                      <p className="mb-2 flex items-center gap-1.5 text-xs font-medium text-slate-300">
                        <FileCode2 className="h-3.5 w-3.5 text-amber-300" aria-hidden="true" />
                        <span>Safe Read-Only Plain-Text Script Source (Non-Executing):</span>
                      </p>
                      <pre className="max-h-60 overflow-auto rounded-lg bg-[#050811]/90 p-3 font-mono text-xs text-amber-200 whitespace-pre-wrap break-words">
                        <code>{report.previewTextSnippet}</code>
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {report.detected.previewKind === 'none' && (
                <div className="rounded-xl border border-white/[0.08] bg-[#050811]/80 p-5 text-xs text-slate-400">
                  Binary container format ({report.detected.name}) does not support direct browser rendering. Inspect the raw 64-byte header below or download the restored{' '}
                  <code className="font-mono text-slate-200">{report.restoredFilename}</code> file.
                </div>
              )}
            </div>
          </section>

          {/* Interactive 64-Byte Hex & ASCII Header Inspector */}
          <HexHeaderInspector
            bytes={report.hexHeader}
            signatureHex={report.detected.signatureHex}
          />
        </div>
      )}
    </div>
  );
}
