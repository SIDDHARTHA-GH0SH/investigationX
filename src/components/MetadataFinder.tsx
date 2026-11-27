import { useEffect, useMemo, useRef, useState, type DragEvent } from 'react';
import {
  AlertTriangle,
  Archive,
  Camera,
  Check,
  Clock,
  Compass,
  Copy,
  Download,
  Eraser,
  ExternalLink,
  FileCode2,
  FileImage,
  FileText,
  Fingerprint,
  Lock,
  MapPin,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
  UserCheck,
} from 'lucide-react';
import {
  analyzeFileMetadata,
  buildSampleAuthorPdf,
  buildSampleExifApp1Segment,
  buildSampleGpsJpeg,
  injectExifIntoJpeg,
  type MetadataField,
  type MetadataReport,
} from '../utils/metadataEngine';

interface MetadataFinderProps {
  onSendHashToVirusTotal?: (sha256: string) => void;
}

const MAX_FILE_BYTES = 150 * 1024 * 1024; // 150 MB client-side RAM safety cap

/** Renders a realistic coastal bridge landscape onto an offscreen canvas and injects real binary EXIF/GPS */
async function createBrowserSampleGpsJpeg(): Promise<{
  name: string;
  type: string;
  lastModified: number;
  bytes: Uint8Array;
}> {
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 640;
    canvas.height = 400;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      // Twilight coastal sky gradient
      const sky = ctx.createLinearGradient(0, 0, 0, 260);
      sky.addColorStop(0, '#0c1a33');
      sky.addColorStop(0.55, '#254166');
      sky.addColorStop(1, '#d97b52');
      ctx.fillStyle = sky;
      ctx.fillRect(0, 0, 640, 260);

      // Bay water
      const sea = ctx.createLinearGradient(0, 260, 0, 400);
      sea.addColorStop(0, '#162d47');
      sea.addColorStop(1, '#08121f');
      ctx.fillStyle = sea;
      ctx.fillRect(0, 260, 640, 140);

      // Coastal silhouette hills
      ctx.fillStyle = '#0f1c2e';
      ctx.beginPath();
      ctx.moveTo(0, 260);
      ctx.lineTo(140, 200);
      ctx.lineTo(290, 240);
      ctx.lineTo(440, 215);
      ctx.lineTo(640, 250);
      ctx.lineTo(640, 265);
      ctx.lineTo(0, 265);
      ctx.closePath();
      ctx.fill();

      // Stylized Golden Gate suspension towers & cables
      ctx.strokeStyle = '#c84b31';
      ctx.fillStyle = '#c84b31';
      ctx.fillRect(190, 118, 12, 144);
      ctx.fillRect(214, 118, 12, 144);
      ctx.fillRect(190, 148, 36, 8);
      ctx.fillRect(190, 188, 36, 8);

      ctx.fillRect(438, 134, 10, 128);
      ctx.fillRect(458, 134, 10, 128);
      ctx.fillRect(438, 162, 30, 7);

      // Deck & suspension cables
      ctx.fillRect(0, 234, 640, 6);
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.moveTo(0, 230);
      ctx.quadraticCurveTo(100, 224, 208, 122);
      ctx.quadraticCurveTo(330, 236, 453, 138);
      ctx.quadraticCurveTo(548, 226, 640, 232);
      ctx.stroke();

      // Subtle horizon shimmer
      ctx.fillStyle = 'rgba(249, 178, 106, 0.28)';
      ctx.fillRect(260, 264, 120, 3);
      ctx.fillRect(290, 274, 65, 2);

      const blob = await new Promise<Blob | null>((resolve) =>
        canvas.toBlob((b) => resolve(b), 'image/jpeg', 0.9)
      );
      if (blob) {
        const baseBytes = new Uint8Array(await blob.arrayBuffer());
        const app1 = buildSampleExifApp1Segment();
        const withExif = injectExifIntoJpeg(baseBytes, app1);
        return {
          name: 'IMG_4821_Coastal_Recon.jpg',
          type: 'image/jpeg',
          lastModified: Date.UTC(2026, 2, 18, 23, 42, 11),
          bytes: withExif,
        };
      }
    }
  } catch {
    // Fallback to pure binary sample builder
  }
  return buildSampleGpsJpeg();
}

function CoordinatePlotSvg({
  latitude,
  longitude,
}: {
  latitude: number;
  longitude: number;
}) {
  // Map lon [-180, 180] -> x [24, 336], lat [90, -90] -> y [20, 160]
  const x = 24 + ((longitude + 180) / 360) * 312;
  const y = 20 + ((90 - latitude) / 180) * 140;

  return (
    <svg
      viewBox="0 0 360 180"
      className="h-44 w-full rounded-xl border border-white/[0.08] bg-[#040710]"
      role="img"
      aria-label={`Coordinate plot showing latitude ${latitude.toFixed(4)} and longitude ${longitude.toFixed(4)}`}
    >
      {/* Graticule grid */}
      {[40, 80, 120, 160, 200, 240, 280, 320].map((gx) => (
        <line
          key={`vx-${gx}`}
          x1={gx}
          y1={14}
          x2={gx}
          y2={166}
          stroke="rgba(148,163,184,0.12)"
          strokeWidth="1"
        />
      ))}
      {[35, 65, 90, 115, 145].map((gy) => (
        <line
          key={`hy-${gy}`}
          x1={18}
          y1={gy}
          x2={342}
          y2={gy}
          stroke={gy === 90 ? 'rgba(0,240,255,0.22)' : 'rgba(148,163,184,0.12)'}
          strokeWidth="1"
          strokeDasharray={gy === 90 ? '4 4' : undefined}
        />
      ))}

      {/* Prime meridian */}
      <line
        x1={180}
        y1={14}
        x2={180}
        y2={166}
        stroke="rgba(0,240,255,0.22)"
        strokeWidth="1"
        strokeDasharray="4 4"
      />

      {/* Axis labels */}
      <text x={24} y={174} fill="#64748b" fontSize="9" fontFamily="monospace">
        180°W
      </text>
      <text x={172} y={174} fill="#64748b" fontSize="9" fontFamily="monospace">
        0°
      </text>
      <text x={312} y={174} fill="#64748b" fontSize="9" fontFamily="monospace">
        180°E
      </text>
      <text x={22} y={24} fill="#64748b" fontSize="9" fontFamily="monospace">
        90°N
      </text>
      <text x={22} y={160} fill="#64748b" fontSize="9" fontFamily="monospace">
        90°S
      </text>

      {/* Crosshair lines to plotted GPS point */}
      <line
        x1={x}
        y1={14}
        x2={x}
        y2={166}
        stroke="rgba(244,63,94,0.45)"
        strokeWidth="1"
        strokeDasharray="3 3"
      />
      <line
        x1={18}
        y1={y}
        x2={342}
        y2={y}
        stroke="rgba(244,63,94,0.45)"
        strokeWidth="1"
        strokeDasharray="3 3"
      />

      {/* Target concentric rings */}
      <circle cx={x} cy={y} r={14} fill="rgba(244,63,94,0.12)" stroke="rgba(244,63,94,0.45)" strokeWidth="1" />
      <circle cx={x} cy={y} r={6} fill="rgba(244,63,94,0.28)" stroke="#fb7185" strokeWidth="1.5" />
      <circle cx={x} cy={y} r={2.5} fill="#fda4af" />
    </svg>
  );
}

function CopyableRow({
  field,
  copiedKey,
  onCopy,
}: {
  field: MetadataField;
  copiedKey: string | null;
  onCopy: (key: string, value: string) => void;
}) {
  const rowKey = `${field.label}:${field.value}`;
  const isCopied = copiedKey === rowKey;

  return (
    <tr className="border-b border-white/[0.06] last:border-b-0 transition-colors hover:bg-white/[0.02]">
      <th
        scope="row"
        className="w-[42%] py-2.5 pr-3 text-left align-top text-xs font-medium text-slate-400"
      >
        <div className="flex flex-wrap items-center gap-1.5">
          <span>{field.label}</span>
          {field.sensitive ? (
            <span className="font-mono text-[10px] font-semibold text-amber-300">
              · Sensitive
            </span>
          ) : null}
        </div>
      </th>
      <td className="py-2.5 pr-2 align-top text-xs text-slate-100">
        <span
          className={
            field.mono
              ? 'break-all font-mono tabular-nums text-slate-200'
              : 'break-words'
          }
        >
          {field.value}
        </span>
      </td>
      <td className="w-8 py-2.5 text-right align-top">
        <button
          type="button"
          onClick={() => onCopy(rowKey, field.value)}
          aria-label={`Copy ${field.label}`}
          className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-white/[0.08] hover:text-white cursor-pointer"
        >
          {isCopied ? (
            <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
          ) : (
            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
          )}
        </button>
      </td>
    </tr>
  );
}

export function MetadataFinder({ onSendHashToVirusTotal }: MetadataFinderProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isScrubbing, setIsScrubbing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<MetadataReport | null>(null);
  const [rawBytes, setRawBytes] = useState<Uint8Array | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);
  const [stringFilter, setStringFilter] = useState('');
  const [scrubbedArtifact, setScrubbedArtifact] = useState<{
    name: string;
    type: string;
    bytes: Uint8Array;
    savedBytes: number;
  } | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Manage local Blob preview URL for image files
  useEffect(() => {
    if (!rawBytes || !report || !report.file.canScrubImage || !report.file.scrubMime) {
      setImagePreviewUrl(null);
      return;
    }
    const copy = new Uint8Array(rawBytes.byteLength);
    copy.set(rawBytes);
    const blob = new Blob([copy], { type: report.file.scrubMime });
    const url = URL.createObjectURL(blob);
    setImagePreviewUrl(url);
    return () => {
      URL.revokeObjectURL(url);
    };
  }, [rawBytes, report]);

  const inspectBuffer = async (input: {
    name: string;
    type: string;
    lastModified: number;
    bytes: Uint8Array;
  }) => {
    setErrorMsg(null);
    setIsAnalyzing(true);
    setScrubbedArtifact(null);
    setStringFilter('');

    try {
      const result = await analyzeFileMetadata(input);
      setRawBytes(input.bytes);
      setReport(result);
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Unable to parse metadata from this file buffer.'
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleFileSelected = async (file: File | null) => {
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setErrorMsg('File exceeds the 150 MB client-side memory safety limit.');
      return;
    }

    try {
      const buffer = await new Promise<ArrayBuffer>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          if (reader.result instanceof ArrayBuffer) resolve(reader.result);
          else reject(new Error('Could not read file into ArrayBuffer.'));
        };
        reader.onerror = () => reject(new Error('Failed to read the selected file.'));
        reader.readAsArrayBuffer(file);
      });
      await inspectBuffer({
        name: file.name,
        type: file.type,
        lastModified: file.lastModified,
        bytes: new Uint8Array(buffer),
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to load file.');
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0] || null;
    void handleFileSelected(file);
  };

  const handleRunSamplePhoto = async () => {
    setErrorMsg(null);
    setIsAnalyzing(true);
    const sample = await createBrowserSampleGpsJpeg();
    await inspectBuffer(sample);
  };

  const handleRunSamplePdf = async () => {
    const sample = buildSampleAuthorPdf();
    await inspectBuffer(sample);
  };

  const handleCopyField = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      // Ignore clipboard failures in restricted frames
    }
  };

  const handleCopyAllJson = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(
        JSON.stringify(
          {
            generatedBy:
              '!nvestigationX — All-in-One Cyber Forensic, Threat Intelligence & Digital Investigation Suite',
            ...report,
          },
          null,
          2
        )
      );
      setCopiedJson(true);
      setTimeout(() => setCopiedJson(false), 2000);
    } catch {
      // Ignore clipboard permission errors
    }
  };

  const handleDownloadJsonReport = () => {
    if (!report) return;
    const jsonStr = JSON.stringify(
      {
        generatedBy:
          '!nvestigationX — All-in-One Cyber Forensic, Threat Intelligence & Digital Investigation Suite',
        ...report,
      },
      null,
      2
    );
    const blob = new Blob([jsonStr], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const baseName = report.file.name.replace(/\.[^.]+$/, '');
    a.href = url;
    a.download = `investigationX_metadata_report_${baseName}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  };

  const handleScrubAndDownload = async () => {
    if (!report || !rawBytes || !report.file.canScrubImage || !report.file.scrubMime) return;
    setIsScrubbing(true);
    setErrorMsg(null);

    try {
      const targetMime = report.file.scrubMime;
      const copy = new Uint8Array(rawBytes.byteLength);
      copy.set(rawBytes);
      const srcBlob = new Blob([copy], { type: targetMime });
      const srcUrl = URL.createObjectURL(srcBlob);

      try {
        const img = await new Promise<HTMLImageElement>((resolve, reject) => {
          const el = new Image();
          el.onload = () => resolve(el);
          el.onerror = () => reject(new Error('Browser could not decode image pixels for scrubbing.'));
          el.src = srcUrl;
        });

        const canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth || img.width || 1;
        canvas.height = img.naturalHeight || img.height || 1;
        const ctx = canvas.getContext('2d');
        if (!ctx) throw new Error('Unable to initialize offscreen 2D canvas context.');
        ctx.drawImage(img, 0, 0);

        const cleanBlob = await new Promise<Blob | null>((resolve) =>
          canvas.toBlob(
            (b) => resolve(b),
            targetMime,
            targetMime === 'image/png' ? undefined : 0.94
          )
        );
        if (!cleanBlob) throw new Error('Canvas export returned empty image data.');

        const cleanBytes = new Uint8Array(await cleanBlob.arrayBuffer());
        const ext = targetMime === 'image/png' ? 'png' : targetMime === 'image/webp' ? 'webp' : 'jpg';
        const baseName = report.file.name.replace(/\.[^.]+$/, '');
        const cleanName = `investigationX_clean_${baseName}.${ext}`;

        // Trigger clean file download
        const dlUrl = URL.createObjectURL(cleanBlob);
        const a = document.createElement('a');
        a.href = dlUrl;
        a.download = cleanName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(dlUrl), 1500);

        setScrubbedArtifact({
          name: cleanName,
          type: targetMime,
          bytes: cleanBytes,
          savedBytes: Math.max(0, rawBytes.byteLength - cleanBytes.byteLength),
        });
      } finally {
        URL.revokeObjectURL(srcUrl);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to strip metadata from image.');
    } finally {
      setIsScrubbing(false);
    }
  };

  const handleInspectScrubbedCopy = () => {
    if (!scrubbedArtifact) return;
    void inspectBuffer({
      name: scrubbedArtifact.name,
      type: scrubbedArtifact.type,
      lastModified: Date.now(),
      bytes: scrubbedArtifact.bytes,
    });
  };

  const filteredRawStrings = useMemo(() => {
    if (!report) return [];
    const q = stringFilter.trim().toLowerCase();
    if (!q) return report.rawStrings;
    return report.rawStrings.filter((s) => s.toLowerCase().includes(q));
  }, [report, stringFilter]);

  const privacyStyles = useMemo(() => {
    if (!report) return null;
    if (report.privacy.level === 'high') {
      return {
        container: 'border-rose-500/40 bg-rose-500/[0.08]',
        iconWrap: 'bg-rose-500/18 text-rose-300 ring-1 ring-rose-500/40',
        label: 'text-rose-300',
        Icon: ShieldAlert,
        levelText: 'High Privacy Risk',
      };
    }
    if (report.privacy.level === 'medium') {
      return {
        container: 'border-amber-400/40 bg-amber-500/[0.08]',
        iconWrap: 'bg-amber-500/18 text-amber-300 ring-1 ring-amber-500/40',
        label: 'text-amber-300',
        Icon: AlertTriangle,
        levelText: 'Sensitive Metadata Found',
      };
    }
    return {
      container: 'border-emerald-400/35 bg-emerald-500/[0.07]',
      iconWrap: 'bg-emerald-500/16 text-emerald-300 ring-1 ring-emerald-500/35',
      label: 'text-emerald-300',
      Icon: ShieldCheck,
      levelText: 'Clean / Stripped',
    };
  }, [report]);

  return (
    <div className="animate-fade-up space-y-6">
      {/* Header Banner */}
      <section className="glass-panel rounded-2xl p-6 sm:p-7">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-3xl">
            <p className="text-xs font-medium text-rose-300">
              Binary &amp; Privacy Forensics · Zero-Upload Local Inspection
            </p>
            <h1 className="mt-1.5 font-display text-2xl font-bold tracking-tight text-white text-balance sm:text-3xl">
              Universal Metadata &amp; GPS Finder
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-400">
              Extract hidden EXIF GPS coordinates, camera hardware serials, PNG AI prompts, PDF author history, Office OpenXML properties, and audio/video container tags directly in volatile browser memory—then scrub sensitive EXIF data before sharing.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-slate-400">
            <span className="inline-flex items-center gap-1.5 text-emerald-300">
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>100% Client-Side RAM</span>
            </span>
            <span aria-hidden="true">·</span>
            <span>Images, PDF, Office, Audio, Video &amp; ZIP</span>
          </div>
        </div>
      </section>

      {/* Universal Drag-and-Drop Zone + Instant Sample Triggers */}
      <section className="glass-panel rounded-2xl p-5 sm:p-6">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`flex flex-col items-center justify-center rounded-xl border border-dashed px-6 py-9 text-center transition-colors ${
            isDragging
              ? 'border-[#00F0FF] bg-[#00F0FF]/[0.07]'
              : 'border-white/[0.15] bg-[#050811]/70 hover:border-white/[0.25]'
          }`}
        >
          <span className="flex h-12 w-12 items-center justify-center rounded-xl bg-rose-500/14 text-rose-300 ring-1 ring-rose-500/30">
            <Upload className="h-5 w-5" aria-hidden="true" />
          </span>

          <h2 className="mt-4 font-display text-base font-semibold text-white">
            Drop any file to extract hidden metadata &amp; GPS telemetry
          </h2>
          <p className="mt-1 max-w-xl text-xs leading-relaxed text-slate-400">
            Supports JPG, PNG, WebP, TIFF, HEIC, PDF, DOCX, XLSX, PPTX, ZIP, MP3, WAV, MP4, MOV, and generic binaries. Files never leave your browser.
          </p>

          <input
            ref={fileInputRef}
            type="file"
            aria-label="Choose a file to inspect metadata"
            onChange={(e) => {
              const file = e.target.files?.[0] || null;
              void handleFileSelected(file);
              e.target.value = '';
            }}
            className="sr-only"
          />

          <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={isAnalyzing}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-[#00F0FF] px-5 py-2.5 text-xs font-semibold text-[#040710] transition-all hover:bg-[#33f3ff] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] disabled:opacity-60 cursor-pointer whitespace-nowrap"
            >
              <Upload className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{isAnalyzing ? 'Parsing binary headers…' : 'Select Any File'}</span>
            </button>

            <button
              type="button"
              onClick={() => void handleRunSamplePhoto()}
              disabled={isAnalyzing}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-rose-400/35 bg-rose-500/10 px-4 py-2.5 text-xs font-medium text-rose-200 transition-colors hover:border-rose-400/60 hover:bg-rose-500/18 hover:text-white cursor-pointer whitespace-nowrap"
            >
              <FileImage className="h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
              <span>Test Sample Photo with GPS &amp; Camera EXIF</span>
            </button>

            <button
              type="button"
              onClick={() => void handleRunSamplePdf()}
              disabled={isAnalyzing}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-amber-400/35 bg-amber-500/10 px-4 py-2.5 text-xs font-medium text-amber-200 transition-colors hover:border-amber-400/60 hover:bg-amber-500/18 hover:text-white cursor-pointer whitespace-nowrap"
            >
              <FileText className="h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
              <span>Test Sample PDF with Author Metadata</span>
            </button>
          </div>
        </div>

        {errorMsg ? (
          <div
            role="alert"
            className="mt-4 flex items-center gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
            <span>{errorMsg}</span>
          </div>
        ) : null}
      </section>

      {/* Forensic Results View */}
      {report && privacyStyles ? (
        <div className="space-y-6">
          {/* 1. Privacy Exposure Alert Banner + Action Toolbar */}
          <section
            aria-label="Privacy exposure assessment"
            className={`rounded-2xl border p-5 sm:p-6 ${privacyStyles.container}`}
          >
            <div className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
              <div className="flex items-start gap-4">
                <span
                  className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ${privacyStyles.iconWrap}`}
                >
                  <privacyStyles.Icon className="h-5 w-5" aria-hidden="true" />
                </span>

                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
                    <span className={`font-semibold ${privacyStyles.label}`}>
                      {privacyStyles.levelText}
                    </span>
                    <span className="text-slate-500" aria-hidden="true">
                      ·
                    </span>
                    <span className="font-mono text-slate-300">{report.file.name}</span>
                    <span className="text-slate-500" aria-hidden="true">
                      ·
                    </span>
                    <span className="font-mono tabular-nums text-slate-400">
                      {report.totalFieldsExtracted} metadata fields extracted
                    </span>
                  </div>

                  <h2 className="mt-1 font-display text-lg font-bold text-white">
                    {report.privacy.headline}
                  </h2>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300">
                    {report.privacy.summary}
                  </p>

                  {report.privacy.findings.length > 0 ? (
                    <ul className="mt-3 space-y-1.5 border-t border-white/[0.08] pt-3">
                      {report.privacy.findings.map((finding, idx) => (
                        <li
                          key={`${finding.category}-${idx}`}
                          className="flex flex-col gap-0.5 text-xs sm:flex-row sm:items-baseline sm:gap-2"
                        >
                          <span
                            className={`font-semibold whitespace-nowrap ${
                              finding.severity === 'high' ? 'text-rose-300' : 'text-amber-300'
                            }`}
                          >
                            {finding.title}:
                          </span>
                          <span className="text-slate-300">{finding.detail}</span>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              </div>

              {/* Action Buttons: Scrub Image + Copy/Download JSON */}
              <div className="flex flex-wrap items-center gap-2 shrink-0 lg:flex-col lg:items-end">
                {report.file.canScrubImage ? (
                  <button
                    type="button"
                    onClick={() => void handleScrubAndDownload()}
                    disabled={isScrubbing}
                    className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-emerald-400 px-4 py-2 text-xs font-semibold text-[#04110b] transition-colors hover:bg-emerald-300 disabled:opacity-60 cursor-pointer whitespace-nowrap"
                  >
                    <Eraser className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>
                      {isScrubbing
                        ? 'Scrubbing image pixels…'
                        : 'Scrub EXIF/GPS & Download Clean Image'}
                    </span>
                  </button>
                ) : null}

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleCopyAllJson()}
                    className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#050811]/85 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-white/[0.24] hover:text-white cursor-pointer whitespace-nowrap"
                  >
                    {copiedJson ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    <span>{copiedJson ? 'JSON Copied' : 'Copy All JSON'}</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleDownloadJsonReport}
                    className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#050811]/85 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-white/[0.24] hover:text-white cursor-pointer whitespace-nowrap"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Download Metadata Report (.json)</span>
                  </button>
                </div>
              </div>
            </div>

            {scrubbedArtifact ? (
              <div className="mt-4 flex flex-col gap-3 rounded-xl border border-emerald-400/35 bg-emerald-500/10 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-center gap-2 text-xs text-emerald-200">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
                  <span>
                    Clean copy <strong className="font-mono text-white">{scrubbedArtifact.name}</strong> generated via offscreen canvas with all EXIF, GPS, and XMP segments stripped.
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleInspectScrubbedCopy}
                  className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border border-emerald-400/45 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/25 hover:text-white cursor-pointer whitespace-nowrap"
                >
                  <span>Verify Clean Copy Here</span>
                </button>
              </div>
            ) : null}
          </section>

          {/* 2. Prominent GPS & Location Card (when coordinates exist) */}
          {report.gps ? (
            <section
              aria-label="GPS and Location Telemetry"
              className="glass-panel rounded-2xl border border-rose-500/30 p-5 sm:p-6"
            >
              <div className="flex flex-col gap-3 border-b border-white/[0.08] pb-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-center gap-2.5">
                  <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-rose-500/16 text-rose-300 ring-1 ring-rose-500/35">
                    <MapPin className="h-4.5 w-4.5" aria-hidden="true" />
                  </span>
                  <div>
                    <h3 className="font-display text-base font-bold text-white">
                      GPS &amp; Geolocation Coordinates
                    </h3>
                    <p className="font-mono text-[11px] text-slate-400">
                      Source: {report.gps.source}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href={`https://www.openstreetmap.org/?mlat=${report.gps.latitude}&mlon=${report.gps.longitude}#map=15/${report.gps.latitude}/${report.gps.longitude}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl bg-rose-500/18 px-3.5 py-2 text-xs font-semibold text-rose-200 ring-1 ring-rose-400/40 transition-colors hover:bg-rose-500/28 hover:text-white whitespace-nowrap"
                  >
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>View on OpenStreetMap</span>
                  </a>
                  <a
                    href={`https://www.google.com/maps?q=${report.gps.latitude},${report.gps.longitude}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#050811]/85 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-[#00F0FF]/45 hover:text-white whitespace-nowrap"
                  >
                    <Compass className="h-3.5 w-3.5 text-[#00F0FF]" aria-hidden="true" />
                    <span>View on Google Maps</span>
                  </a>
                </div>
              </div>

              <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-12">
                <div className="lg:col-span-6">
                  <table className="w-full border-collapse">
                    <tbody>
                      <CopyableRow
                        field={{
                          label: 'Decimal Coordinates',
                          value: `${report.gps.latitude.toFixed(6)}, ${report.gps.longitude.toFixed(6)}`,
                          mono: true,
                          sensitive: true,
                        }}
                        copiedKey={copiedKey}
                        onCopy={handleCopyField}
                      />
                      <CopyableRow
                        field={{
                          label: 'Latitude (DMS)',
                          value: `${report.gps.latitudeDms} (${report.gps.latitude >= 0 ? '+' : ''}${report.gps.latitude.toFixed(6)}°)`,
                          mono: true,
                        }}
                        copiedKey={copiedKey}
                        onCopy={handleCopyField}
                      />
                      <CopyableRow
                        field={{
                          label: 'Longitude (DMS)',
                          value: `${report.gps.longitudeDms} (${report.gps.longitude >= 0 ? '+' : ''}${report.gps.longitude.toFixed(6)}°)`,
                          mono: true,
                        }}
                        copiedKey={copiedKey}
                        onCopy={handleCopyField}
                      />
                      {report.gps.altitudeMeters !== undefined ? (
                        <CopyableRow
                          field={{
                            label: 'Altitude (MSL)',
                            value: `${report.gps.altitudeMeters} m`,
                            mono: true,
                          }}
                          copiedKey={copiedKey}
                          onCopy={handleCopyField}
                        />
                      ) : null}
                      {report.gps.timestampUtc ? (
                        <CopyableRow
                          field={{
                            label: 'GPS Satellite Timestamp',
                            value: report.gps.timestampUtc,
                            mono: true,
                          }}
                          copiedKey={copiedKey}
                          onCopy={handleCopyField}
                        />
                      ) : null}
                      {report.gps.directionDegrees !== undefined ? (
                        <CopyableRow
                          field={{
                            label: 'Compass Bearing',
                            value: `${report.gps.directionDegrees}°`,
                            mono: true,
                          }}
                          copiedKey={copiedKey}
                          onCopy={handleCopyField}
                        />
                      ) : null}
                    </tbody>
                  </table>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-6">
                  <div>
                    <CoordinatePlotSvg
                      latitude={report.gps.latitude}
                      longitude={report.gps.longitude}
                    />
                    <p className="mt-1.5 font-mono text-[11px] tabular-nums text-slate-400">
                      Plotted Fix: {report.gps.latitude.toFixed(5)}°, {report.gps.longitude.toFixed(5)}°
                    </p>
                  </div>

                  {imagePreviewUrl ? (
                    <div className="flex flex-col">
                      <div className="h-44 overflow-hidden rounded-xl border border-white/[0.08] bg-[#040710]">
                        <img
                          src={imagePreviewUrl}
                          alt={`Local preview of ${report.file.name}`}
                          referrerPolicy="no-referrer"
                          className="h-full w-full object-cover"
                        />
                      </div>
                      <p className="mt-1.5 font-mono text-[11px] text-slate-400 truncate">
                        Local Preview · {report.file.name}
                      </p>
                    </div>
                  ) : null}
                </div>
              </div>
            </section>
          ) : null}

          {/* 3. Categorized Metadata Bento Grid */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            {/* Device & Camera */}
            <section className="glass-panel rounded-2xl p-5 sm:p-6">
              <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] pb-3.5">
                <div className="flex items-center gap-2.5">
                  <Camera className="h-4.5 w-4.5 text-[#00F0FF]" aria-hidden="true" />
                  <h3 className="font-display text-sm font-bold text-white">
                    Device &amp; Camera Telemetry
                  </h3>
                </div>
                <span className="font-mono text-xs tabular-nums text-slate-400">
                  {report.sections.deviceAndCamera.length}{' '}
                  {report.sections.deviceAndCamera.length === 1 ? 'field' : 'fields'}
                </span>
              </div>

              {report.sections.deviceAndCamera.length === 0 ? (
                <p className="py-6 text-xs text-slate-500">
                  No camera make, lens, exposure, or hardware identifiers found in this file.
                </p>
              ) : (
                <table className="mt-2 w-full border-collapse">
                  <tbody>
                    {report.sections.deviceAndCamera.map((field) => (
                      <CopyableRow
                        key={`${field.label}-${field.value}`}
                        field={field}
                        copiedKey={copiedKey}
                        onCopy={handleCopyField}
                      />
                    ))}
                  </tbody>
                </table>
              )}

              {!report.gps && imagePreviewUrl ? (
                <div className="mt-4 border-t border-white/[0.07] pt-4">
                  <div className="h-40 overflow-hidden rounded-xl border border-white/[0.08] bg-[#040710]">
                    <img
                      src={imagePreviewUrl}
                      alt={`Local preview of ${report.file.name}`}
                      referrerPolicy="no-referrer"
                      className="h-full w-full object-contain"
                    />
                  </div>
                </div>
              ) : null}
            </section>

            {/* Author & Software */}
            <section className="glass-panel rounded-2xl p-5 sm:p-6">
              <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] pb-3.5">
                <div className="flex items-center gap-2.5">
                  <UserCheck className="h-4.5 w-4.5 text-amber-300" aria-hidden="true" />
                  <h3 className="font-display text-sm font-bold text-white">
                    Author, Software &amp; Document Properties
                  </h3>
                </div>
                <span className="font-mono text-xs tabular-nums text-slate-400">
                  {report.sections.authorAndSoftware.length}{' '}
                  {report.sections.authorAndSoftware.length === 1 ? 'field' : 'fields'}
                </span>
              </div>

              {report.sections.authorAndSoftware.length === 0 ? (
                <p className="py-6 text-xs text-slate-500">
                  No author names, creator tools, AI prompts, or audio/video artist tags found.
                </p>
              ) : (
                <table className="mt-2 w-full border-collapse">
                  <tbody>
                    {report.sections.authorAndSoftware.map((field) => (
                      <CopyableRow
                        key={`${field.label}-${field.value}`}
                        field={field}
                        copiedKey={copiedKey}
                        onCopy={handleCopyField}
                      />
                    ))}
                  </tbody>
                </table>
              )}
            </section>

            {/* Timestamps */}
            <section className="glass-panel rounded-2xl p-5 sm:p-6">
              <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] pb-3.5">
                <div className="flex items-center gap-2.5">
                  <Clock className="h-4.5 w-4.5 text-indigo-300" aria-hidden="true" />
                  <h3 className="font-display text-sm font-bold text-white">
                    Timestamps &amp; Capture History
                  </h3>
                </div>
                <span className="font-mono text-xs tabular-nums text-slate-400">
                  {report.sections.timestamps.length}{' '}
                  {report.sections.timestamps.length === 1 ? 'field' : 'fields'}
                </span>
              </div>

              <table className="mt-2 w-full border-collapse">
                <tbody>
                  {report.sections.timestamps.map((field) => (
                    <CopyableRow
                      key={`${field.label}-${field.value}`}
                      field={field}
                      copiedKey={copiedKey}
                      onCopy={handleCopyField}
                    />
                  ))}
                </tbody>
              </table>
            </section>

            {/* File Hashes & Container Telemetry */}
            <section className="glass-panel rounded-2xl p-5 sm:p-6">
              <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] pb-3.5">
                <div className="flex items-center gap-2.5">
                  <Fingerprint className="h-4.5 w-4.5 text-emerald-300" aria-hidden="true" />
                  <h3 className="font-display text-sm font-bold text-white">
                    File Hashes &amp; Container Telemetry
                  </h3>
                </div>
                {onSendHashToVirusTotal ? (
                  <button
                    type="button"
                    onClick={() => onSendHashToVirusTotal(report.file.sha256)}
                    className="text-xs font-medium text-[#00F0FF] transition-colors hover:underline cursor-pointer whitespace-nowrap"
                  >
                    Lookup SHA-256 on VirusTotal
                  </button>
                ) : null}
              </div>

              <table className="mt-2 w-full border-collapse">
                <tbody>
                  <CopyableRow
                    field={{ label: 'Exact Filename', value: report.file.name, mono: true }}
                    copiedKey={copiedKey}
                    onCopy={handleCopyField}
                  />
                  <CopyableRow
                    field={{
                      label: 'Detected Format / Extension',
                      value: `${report.file.detectedFormat} (.${report.file.extension})`,
                    }}
                    copiedKey={copiedKey}
                    onCopy={handleCopyField}
                  />
                  <CopyableRow
                    field={{ label: 'Claimed MIME Type', value: report.file.claimedMime, mono: true }}
                    copiedKey={copiedKey}
                    onCopy={handleCopyField}
                  />
                  <CopyableRow
                    field={{ label: 'Exact Byte Size', value: report.file.sizeFormatted, mono: true }}
                    copiedKey={copiedKey}
                    onCopy={handleCopyField}
                  />
                  <CopyableRow
                    field={{ label: 'SHA-256 Digest', value: report.file.sha256, mono: true }}
                    copiedKey={copiedKey}
                    onCopy={handleCopyField}
                  />
                  <CopyableRow
                    field={{ label: 'SHA-1 Digest', value: report.file.sha1, mono: true }}
                    copiedKey={copiedKey}
                    onCopy={handleCopyField}
                  />
                  {report.sections.technicalAndContainer.map((field) => (
                    <CopyableRow
                      key={`${field.label}-${field.value}`}
                      field={field}
                      copiedKey={copiedKey}
                      onCopy={handleCopyField}
                    />
                  ))}
                </tbody>
              </table>
            </section>
          </div>

          {/* 4. ZIP / OOXML Embedded Archive Entries (when applicable) */}
          {report.zipEntries.length > 0 ? (
            <section className="glass-panel rounded-2xl p-5 sm:p-6">
              <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] pb-3.5">
                <div className="flex items-center gap-2.5">
                  <Archive className="h-4.5 w-4.5 text-blue-300" aria-hidden="true" />
                  <h3 className="font-display text-sm font-bold text-white">
                    Embedded Archive Entries
                  </h3>
                </div>
                <span className="font-mono text-xs tabular-nums text-slate-400">
                  {report.zipEntries.length} items
                </span>
              </div>

              <div className="mt-3 overflow-x-auto">
                <table className="w-full min-w-[560px] border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-white/[0.08] text-slate-400">
                      <th className="py-2 pr-3 font-medium">Entry Path</th>
                      <th className="py-2 pr-3 font-medium">Method</th>
                      <th className="py-2 pr-3 text-right font-medium">Uncompressed</th>
                      <th className="py-2 text-right font-medium">Embedded Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.zipEntries.slice(0, 40).map((entry, idx) => (
                      <tr
                        key={`${entry.name}-${idx}`}
                        className="border-b border-white/[0.05] last:border-b-0"
                      >
                        <td className="py-2 pr-3 font-mono text-slate-200">{entry.name}</td>
                        <td className="py-2 pr-3 text-slate-400">{entry.compressionMethod}</td>
                        <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-300">
                          {entry.uncompressedSize.toLocaleString('en-US')} B
                        </td>
                        <td className="py-2 text-right font-mono tabular-nums text-slate-400">
                          {entry.modifiedAt}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}

          {/* 5. Extracted Raw Printable Strings */}
          <section className="glass-panel rounded-2xl p-5 sm:p-6">
            <div className="flex flex-col gap-3 border-b border-white/[0.08] pb-3.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-2.5">
                <FileCode2 className="h-4.5 w-4.5 text-violet-300" aria-hidden="true" />
                <div>
                  <h3 className="font-display text-sm font-bold text-white">
                    Extracted Raw Strings Sample
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Top readable ASCII strings carved from the binary header &amp; metadata blocks
                  </p>
                </div>
              </div>

              <div className="relative w-full sm:w-64">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={stringFilter}
                  onChange={(e) => setStringFilter(e.target.value)}
                  placeholder="Filter raw strings..."
                  aria-label="Filter extracted raw strings"
                  className="h-9 w-full rounded-lg border border-white/[0.1] bg-[#050811]/90 pl-8 pr-3 text-xs text-white placeholder:text-slate-500 focus:border-[#00F0FF]/50 focus:outline-none"
                />
              </div>
            </div>

            {filteredRawStrings.length === 0 ? (
              <p className="py-5 text-xs text-slate-500">
                No printable metadata strings match your filter.
              </p>
            ) : (
              <div className="mt-3 max-h-56 overflow-y-auto rounded-xl border border-white/[0.07] bg-[#040710] p-3 font-mono text-xs text-slate-300">
                <ul className="space-y-1">
                  {filteredRawStrings.map((str, idx) => (
                    <li
                      key={`${idx}-${str.slice(0, 16)}`}
                      className="flex items-start justify-between gap-2 border-b border-white/[0.04] pb-1 last:border-b-0 last:pb-0"
                    >
                      <span className="break-all text-slate-300">{str}</span>
                      <button
                        type="button"
                        onClick={() => void handleCopyField(`raw-${idx}`, str)}
                        aria-label={`Copy raw string ${idx + 1}`}
                        className="shrink-0 text-slate-500 transition-colors hover:text-white cursor-pointer"
                      >
                        {copiedKey === `raw-${idx}` ? (
                          <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        </div>
      ) : null}
    </div>
  );
}
