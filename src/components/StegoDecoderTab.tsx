import { useCallback, useEffect, useRef, useState, type DragEvent } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  EyeOff,
  FileSearch,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Upload,
} from 'lucide-react';
import {
  calculateShannonEntropy,
  classifyCarrierFile,
  detectTrailerAnomalies,
  extractPacketFromRGBA,
  extractZeroWidthPacketFromText,
  formatByteSize,
  formatHexPreview,
  scanBytesForMagicPacket,
  type BitPlaneChannel,
  type HexDumpRow,
  type TrailerAnomaly,
} from '../utils/stegoEngine';
import {
  extractForensicPayload,
  type ExtractedSecret,
  type ParsedForensicPacket,
} from '../utils/stegoProtocol';
import {
  loadImageToImageData,
  renderBitPlaneToCanvas,
  triggerBlobDownload,
} from '../utils/stegoBrowser';
import { DecryptionError } from '../utils/stegoCrypto';

interface StegoDecoderTabProps {
  incomingFile: File | null;
  onIncomingFileConsumed: () => void;
}

interface ForensicReport {
  filename: string;
  fileSize: number;
  mimeType: string;
  entropy: number;
  hexRows: HexDumpRow[];
  trailerAnomaly: TrailerAnomaly | null;
  detectedVector: 'Image LSB Pixel Layer' | 'EOF Binary Tail' | 'Zero-Width Unicode' | null;
  magicOffset: number | null;
  zeroWidthCount: number;
  packet: ParsedForensicPacket | null;
  imageInfo?: {
    width: number;
    height: number;
    rgba: Uint8ClampedArray;
    previewUrl: string;
  };
}

function isPreviewableText(mimeType: string, filename: string): boolean {
  const lowerMime = mimeType.toLowerCase();
  const lowerName = filename.toLowerCase();
  return (
    lowerMime.startsWith('text/') ||
    lowerMime.includes('json') ||
    lowerMime.includes('xml') ||
    lowerMime.includes('javascript') ||
    /\.(txt|md|json|log|csv|xml|js|ts|py|html|css|yml|yaml)$/.test(lowerName)
  );
}

export function StegoDecoderTab({
  incomingFile,
  onIncomingFileConsumed,
}: StegoDecoderTabProps) {
  const [inputMode, setInputMode] = useState<'file' | 'text'>('file');
  const [pastedText, setPastedText] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);

  const [report, setReport] = useState<ForensicReport | null>(null);
  const [bitPlaneChannel, setBitPlaneChannel] = useState<BitPlaneChannel>('rgb');

  const [decryptPassword, setDecryptPassword] = useState('');
  const [showDecryptPassword, setShowDecryptPassword] = useState(false);
  const [isDecrypting, setIsDecrypting] = useState(false);
  const [decryptError, setDecryptError] = useState<string | null>(null);

  const [extracted, setExtracted] = useState<ExtractedSecret | null>(null);
  const [extractedBlobUrl, setExtractedBlobUrl] = useState<string | null>(null);
  const [extractedTextPreview, setExtractedTextPreview] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const bitPlaneCanvasRef = useRef<HTMLCanvasElement | null>(null);

  // Clean up preview URLs
  useEffect(() => {
    const imgUrl = report?.imageInfo?.previewUrl;
    return () => {
      if (imgUrl) URL.revokeObjectURL(imgUrl);
    };
  }, [report?.imageInfo?.previewUrl]);

  useEffect(() => {
    return () => {
      if (extractedBlobUrl) URL.revokeObjectURL(extractedBlobUrl);
    };
  }, [extractedBlobUrl]);

  // Draw LSB Bit-Plane Noise Map whenever image report or channel changes
  useEffect(() => {
    if (report?.imageInfo && bitPlaneCanvasRef.current) {
      renderBitPlaneToCanvas(
        bitPlaneCanvasRef.current,
        report.imageInfo.rgba,
        report.imageInfo.width,
        report.imageInfo.height,
        bitPlaneChannel
      );
    }
  }, [report?.imageInfo, bitPlaneChannel]);

  const populateExtractedPreview = useCallback((secret: ExtractedSecret) => {
    setExtracted(secret);
    const safeBytes = new Uint8Array(new ArrayBuffer(secret.data.byteLength));
    safeBytes.set(secret.data);
    const blob = new Blob([safeBytes], { type: secret.mimeType || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    setExtractedBlobUrl(url);

    if (isPreviewableText(secret.mimeType, secret.filename)) {
      const text = new TextDecoder().decode(secret.data);
      setExtractedTextPreview(text.slice(0, 12000));
    } else {
      setExtractedTextPreview(null);
    }
  }, []);

  const inspectFile = useCallback(
    async (file: File) => {
      setIsAnalyzing(true);
      setDecryptError(null);
      setDecryptPassword('');
      setExtracted(null);
      setExtractedTextPreview(null);
      setExtractedBlobUrl(null);

      try {
        const buffer = await file.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        const entropy = calculateShannonEntropy(bytes);
        const hexRows = formatHexPreview(bytes, 64);
        const trailerAnomaly = detectTrailerAnomalies(bytes, file.name);
        const category = classifyCarrierFile(file.name, file.type);

        let detectedVector: ForensicReport['detectedVector'] = null;
        let magicOffset: number | null = null;
        let zeroWidthCount = 0;
        let packet: ParsedForensicPacket | null = null;
        let imageInfo: ForensicReport['imageInfo'];

        // Vector 1: Image LSB pixel scan + Bit-plane data
        if (category === 'image') {
          try {
            const decoded = await loadImageToImageData(file);
            imageInfo = {
              width: decoded.width,
              height: decoded.height,
              rgba: decoded.imageData.data,
              previewUrl: decoded.previewUrl,
            };
            const lsbPacket = extractPacketFromRGBA(decoded.imageData.data);
            if (lsbPacket) {
              packet = lsbPacket;
              detectedVector = 'Image LSB Pixel Layer';
            }
          } catch {
            // Non-decodable or corrupted image still gets binary/EOF scan below
          }
        }

        // Vector 2: Binary XONSTEG1 signature / EOF tail scan
        if (!packet) {
          const hit = scanBytesForMagicPacket(bytes);
          if (hit) {
            packet = hit.packet;
            magicOffset = hit.offset;
            detectedVector = 'EOF Binary Tail';
          }
        }

        // Vector 3: Zero-width Unicode scan for text files (or UTF-8 readable files)
        if (!packet && (category === 'text' || bytes.byteLength < 2_500_000)) {
          const decodedText = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
          const zw = extractZeroWidthPacketFromText(decodedText);
          zeroWidthCount = zw.zeroWidthCount;
          if (zw.packet) {
            packet = zw.packet;
            detectedVector = 'Zero-Width Unicode';
          }
        }

        setReport({
          filename: file.name,
          fileSize: file.size,
          mimeType: file.type || 'application/octet-stream',
          entropy,
          hexRows,
          trailerAnomaly,
          detectedVector,
          magicOffset,
          zeroWidthCount,
          packet,
          imageInfo,
        });

        // Auto-extract if payload is unencrypted (flag 0x00)
        if (packet && !packet.isEncrypted) {
          const secret = await extractForensicPayload(packet);
          populateExtractedPreview(secret);
        }
      } finally {
        setIsAnalyzing(false);
      }
    },
    [populateExtractedPreview]
  );

  // Automatically inspect file handed off from Encoder tab
  useEffect(() => {
    if (incomingFile) {
      setInputMode('file');
      void inspectFile(incomingFile);
      onIncomingFileConsumed();
    }
  }, [incomingFile, inspectFile, onIncomingFileConsumed]);

  const inspectPastedText = async () => {
    if (!pastedText) return;
    setIsAnalyzing(true);
    setDecryptError(null);
    setDecryptPassword('');
    setExtracted(null);
    setExtractedTextPreview(null);
    setExtractedBlobUrl(null);

    try {
      const bytes = new TextEncoder().encode(pastedText);
      const entropy = calculateShannonEntropy(bytes);
      const hexRows = formatHexPreview(bytes, 64);
      const zw = extractZeroWidthPacketFromText(pastedText);

      setReport({
        filename: 'pasted_clipboard.txt',
        fileSize: bytes.byteLength,
        mimeType: 'text/plain',
        entropy,
        hexRows,
        trailerAnomaly: null,
        detectedVector: zw.packet ? 'Zero-Width Unicode' : null,
        magicOffset: null,
        zeroWidthCount: zw.zeroWidthCount,
        packet: zw.packet,
      });

      if (zw.packet && !zw.packet.isEncrypted) {
        const secret = await extractForensicPayload(zw.packet);
        populateExtractedPreview(secret);
      }
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleDecrypt = async () => {
    if (!report?.packet) return;
    setDecryptError(null);

    if (!decryptPassword) {
      setDecryptError('Enter the decryption passphrase to unlock this AES-256-GCM payload.');
      return;
    }

    setIsDecrypting(true);
    try {
      const secret = await extractForensicPayload(report.packet, decryptPassword);
      populateExtractedPreview(secret);
    } catch (err) {
      if (err instanceof DecryptionError) {
        setDecryptError(err.message);
      } else {
        setDecryptError(err instanceof Error ? err.message : 'Decryption failed.');
      }
    } finally {
      setIsDecrypting(false);
    }
  };

  const handleFileDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    const dropped = event.dataTransfer.files?.[0];
    if (dropped) {
      void inspectFile(dropped);
    }
  };

  const handleDownloadExtracted = () => {
    if (!extracted) return;
    const safeBytes = new Uint8Array(new ArrayBuffer(extracted.data.byteLength));
    safeBytes.set(extracted.data);
    const blob = new Blob([safeBytes], {
      type: extracted.mimeType || 'application/octet-stream',
    });
    triggerBlobDownload(blob, extracted.filename);
  };

  const entropySeverity =
    !report
      ? null
      : report.entropy >= 7.5
      ? { label: 'High (Compressed / Encrypted)', tone: 'text-amber-400' }
      : report.entropy >= 5.0
      ? { label: 'Moderate', tone: 'text-[#00F0FF]' }
      : { label: 'Low (Structured / Plaintext)', tone: 'text-emerald-400' };

  return (
    <div className="space-y-6">
      {/* Upload / Paste Input Zone */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-white">
              Forensic Carrier Inspection
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Scans for XONSTEG1 pixel LSB payloads, EOF trailer anomalies (PNG IEND, JPEG FF D9, PDF %%EOF), entropy spikes, and zero-width Unicode streams.
            </p>
          </div>

          <div
            role="group"
            aria-label="Decoder input mode"
            className="inline-flex items-center gap-1 rounded-xl bg-white/[0.04] p-1 ring-1 ring-white/[0.09]"
          >
            <button
              type="button"
              aria-pressed={inputMode === 'file'}
              onClick={() => setInputMode('file')}
              className={`min-h-[34px] rounded-lg px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                inputMode === 'file'
                  ? 'bg-[#00F0FF] text-[#050811] font-semibold'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              Inspect File
            </button>
            <button
              type="button"
              aria-pressed={inputMode === 'text'}
              onClick={() => setInputMode('text')}
              className={`min-h-[34px] rounded-lg px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                inputMode === 'text'
                  ? 'bg-[#00F0FF] text-[#050811] font-semibold'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              Inspect Pasted Text
            </button>
          </div>
        </div>

        {inputMode === 'file' ? (
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleFileDrop}
            className={`mt-4 rounded-xl border border-dashed p-6 text-center transition-colors ${
              isDragging
                ? 'border-[#00F0FF] bg-[#00F0FF]/10'
                : 'border-white/[0.16] bg-[#050811]/60 hover:border-[#00F0FF]/50'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              aria-label="Upload suspicious file for forensic steganalysis"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void inspectFile(f);
              }}
              className="sr-only"
            />
            <Upload className="mx-auto h-7 w-7 text-[#00F0FF]" aria-hidden="true" />
            <p className="mt-3 text-sm font-medium text-white">
              Drop any suspicious file (.png, .jpg, .mp3, .wav, .mp4, .pdf, .txt)
            </p>
            <p className="mt-1 text-xs text-slate-400">
              100% client-side ArrayBuffer &amp; Canvas pixel inspection—nothing leaves your device
            </p>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={isAnalyzing}
              className="mt-4 min-h-[38px] rounded-xl bg-[#00F0FF] px-4 py-2 text-xs font-semibold text-[#050811] hover:bg-[#3df5ff] disabled:opacity-50 cursor-pointer"
            >
              {isAnalyzing ? 'Analyzing Bytes...' : 'Select Suspicious File'}
            </button>
          </div>
        ) : (
          <div className="mt-4 space-y-3">
            <label htmlFor="zw-paste-area" className="sr-only">
              Paste suspicious text to scan for invisible zero-width Unicode characters
            </label>
            <textarea
              id="zw-paste-area"
              rows={4}
              value={pastedText}
              onChange={(e) => setPastedText(e.target.value)}
              placeholder="Paste text suspected of containing hidden zero-width Unicode characters..."
              className="w-full rounded-xl border border-white/[0.1] bg-[#050811]/80 p-3.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-[#00F0FF]/55 focus:outline-none"
            />
            <button
              type="button"
              onClick={() => void inspectPastedText()}
              disabled={!pastedText || isAnalyzing}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-[#00F0FF] px-4 py-2 text-xs font-semibold text-[#050811] hover:bg-[#3df5ff] disabled:opacity-45 cursor-pointer"
            >
              <FileSearch className="h-4 w-4" aria-hidden="true" />
              <span>Scan Text for Zero-Width Payloads</span>
            </button>
          </div>
        )}
      </section>

      {/* Automated Forensic Analysis Report */}
      {report && (
        <div className="animate-fade-up space-y-6">
          {/* Detection Verdict Banner */}
          <section
            aria-label="Steganalysis verdict"
            className={`glass-panel rounded-2xl p-6 ${
              report.packet
                ? 'border-rose-500/40'
                : report.trailerAnomaly || report.zeroWidthCount > 0
                ? 'border-amber-500/40'
                : 'border-emerald-500/35'
            }`}
          >
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-4">
                <div
                  className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-xl ring-1 ${
                    report.packet
                      ? 'bg-rose-500/15 text-rose-400 ring-rose-500/40'
                      : report.trailerAnomaly || report.zeroWidthCount > 0
                      ? 'bg-amber-500/15 text-amber-400 ring-amber-500/40'
                      : 'bg-emerald-500/15 text-emerald-400 ring-emerald-500/40'
                  }`}
                >
                  {report.packet ? (
                    <ShieldAlert className="h-6 w-6" aria-hidden="true" />
                  ) : report.trailerAnomaly || report.zeroWidthCount > 0 ? (
                    <AlertTriangle className="h-6 w-6" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="h-6 w-6" aria-hidden="true" />
                  )}
                </div>

                <div>
                  <p
                    className={`text-xs font-semibold ${
                      report.packet
                        ? 'text-rose-400'
                        : report.trailerAnomaly || report.zeroWidthCount > 0
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {report.packet
                      ? `Hidden XONSTEG1 Payload Detected · ${report.detectedVector}`
                      : report.trailerAnomaly
                      ? 'Trailer / EOF Byte Anomaly Detected'
                      : report.zeroWidthCount > 0
                      ? `${report.zeroWidthCount} Zero-Width Unicode Characters Detected`
                      : 'Clean Carrier · No XONSTEG1 Signature Found'}
                  </p>
                  <h3 className="mt-1 font-mono text-base font-bold text-white break-all">
                    {report.filename}
                  </h3>
                  <p className="mt-1 text-xs text-slate-400">
                    {report.trailerAnomaly
                      ? report.trailerAnomaly.summary
                      : report.packet
                      ? `Embedded artifact "${report.packet.filename}" (${formatByteSize(report.packet.payloadLength)}) identified in carrier.`
                      : 'No XONSTEG1 headers, unexpected binary trailers, or covert zero-width packets were discovered.'}
                  </p>
                </div>
              </div>
            </div>

            {/* Forensic Telemetry Strip */}
            <div className="mt-5 grid grid-cols-2 gap-4 border-t border-white/[0.08] pt-5 sm:grid-cols-4">
              <div>
                <p className="text-xs text-slate-400">Shannon Entropy</p>
                <p className={`mt-1 font-mono text-xl font-bold tabular-nums ${entropySeverity?.tone || 'text-white'}`}>
                  {report.entropy.toFixed(2)} <span className="text-xs font-normal text-slate-400">/ 8.00</span>
                </p>
                <p className="mt-0.5 text-[11px] text-slate-400">{entropySeverity?.label}</p>
              </div>

              <div>
                <p className="text-xs text-slate-400">Carrier Size</p>
                <p className="mt-1 font-mono text-xl font-bold text-white tabular-nums">
                  {formatByteSize(report.fileSize)}
                </p>
                <p className="mt-0.5 font-mono text-[11px] text-slate-400 truncate">
                  {report.mimeType}
                </p>
              </div>

              <div>
                <p className="text-xs text-slate-400">Trailer / EOF Scan</p>
                <p
                  className={`mt-1 font-mono text-sm font-semibold ${
                    report.trailerAnomaly ? 'text-amber-400' : 'text-emerald-400'
                  }`}
                >
                  {report.trailerAnomaly
                    ? `+${formatByteSize(report.trailerAnomaly.trailingBytes)} past ${report.trailerAnomaly.format}`
                    : 'No EOF tail anomaly'}
                </p>
                <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                  {report.magicOffset !== null
                    ? `Magic at 0x${report.magicOffset.toString(16).toUpperCase()}`
                    : 'Standard structure'}
                </p>
              </div>

              <div>
                <p className="text-xs text-slate-400">Zero-Width Characters</p>
                <p
                  className={`mt-1 font-mono text-xl font-bold tabular-nums ${
                    report.zeroWidthCount > 0 ? 'text-violet-300' : 'text-white'
                  }`}
                >
                  {report.zeroWidthCount.toLocaleString('en-US')}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {report.zeroWidthCount > 0 ? 'Invisible markers present' : 'None detected'}
                </p>
              </div>
            </div>
          </section>

          {/* Payload Extraction & Decryption Panel */}
          {report.packet && (
            <section
              aria-label="Payload extraction and decryption"
              className="glass-panel-violet rounded-2xl p-6"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  {report.packet.isEncrypted ? (
                    <Lock className="h-5 w-5 text-violet-400" aria-hidden="true" />
                  ) : (
                    <Unlock className="h-5 w-5 text-emerald-400" aria-hidden="true" />
                  )}
                  <div>
                    <h3 className="font-display text-base font-semibold text-white">
                      Embedded Forensic Payload
                    </h3>
                    <p className="font-mono text-xs text-slate-400">
                      {report.packet.filename} · {report.packet.mimeType} ·{' '}
                      {formatByteSize(report.packet.payloadLength)} ·{' '}
                      {report.packet.isEncrypted ? 'Flag 0x01 (AES-256-GCM)' : 'Flag 0x00 (Unencrypted)'}
                    </p>
                  </div>
                </div>

                {extracted && (
                  <button
                    type="button"
                    onClick={handleDownloadExtracted}
                    className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-[#04130d] transition-colors hover:bg-emerald-400 cursor-pointer"
                  >
                    <Download className="h-4 w-4" aria-hidden="true" />
                    <span>Download Extracted File</span>
                  </button>
                )}
              </div>

              {/* Decryption Prompt when Encrypted & Not Yet Unlocked */}
              {report.packet.isEncrypted && !extracted && (
                <div className="mt-5 rounded-xl bg-[#050811]/75 p-5 ring-1 ring-violet-500/30">
                  <p className="text-xs font-medium text-violet-200">
                    This hidden payload is protected with AES-256-GCM. Enter the decryption password to extract it locally.
                  </p>

                  <div className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-center">
                    <div className="relative flex-1 max-w-md">
                      <label htmlFor="stego-dec-password" className="sr-only">
                        Decryption password
                      </label>
                      <KeyRound
                        className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                        aria-hidden="true"
                      />
                      <input
                        id="stego-dec-password"
                        type={showDecryptPassword ? 'text' : 'password'}
                        value={decryptPassword}
                        onChange={(e) => {
                          setDecryptPassword(e.target.value);
                          if (decryptError) setDecryptError(null);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') void handleDecrypt();
                        }}
                        placeholder="Enter AES-256-GCM passphrase..."
                        className="h-11 w-full rounded-xl border border-white/[0.12] bg-[#0B1222] pl-10 pr-10 text-xs text-white placeholder:text-slate-500 focus:border-violet-400 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowDecryptPassword((prev) => !prev)}
                        aria-label={showDecryptPassword ? 'Hide decryption password' : 'Show decryption password'}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
                      >
                        {showDecryptPassword ? (
                          <EyeOff className="h-4 w-4" aria-hidden="true" />
                        ) : (
                          <Eye className="h-4 w-4" aria-hidden="true" />
                        )}
                      </button>
                    </div>

                    <button
                      type="button"
                      onClick={() => void handleDecrypt()}
                      disabled={isDecrypting}
                      className="min-h-[44px] rounded-xl bg-violet-500 px-5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-violet-400 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                    >
                      {isDecrypting ? 'Decrypting...' : 'Decrypt & Extract'}
                    </button>
                  </div>

                  {decryptError && (
                    <p
                      role="alert"
                      className="mt-3 flex items-center gap-2 text-xs text-rose-400"
                    >
                      <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{decryptError}</span>
                    </p>
                  )}
                </div>
              )}

              {/* Extracted Payload Instant Preview */}
              {extracted && (
                <div className="mt-5 space-y-3">
                  <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
                    <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                    <span>
                      Payload verified &amp; reconstructed ({formatByteSize(extracted.data.byteLength)})
                    </span>
                  </div>

                  {extractedTextPreview !== null && (
                    <pre
                      data-testid="extracted-text-preview"
                      className="max-h-72 overflow-auto rounded-xl bg-[#050811] p-4 font-mono text-xs leading-relaxed text-emerald-200 ring-1 ring-white/[0.1] whitespace-pre-wrap break-words"
                    >
                      {extractedTextPreview}
                    </pre>
                  )}

                  {extractedBlobUrl && extracted.mimeType.startsWith('image/') && (
                    <div className="overflow-hidden rounded-xl bg-[#050811] p-3 ring-1 ring-white/[0.1]">
                      <img
                        src={extractedBlobUrl}
                        alt={`Extracted hidden image ${extracted.filename}`}
                        className="max-h-80 rounded-lg object-contain"
                      />
                    </div>
                  )}

                  {extractedBlobUrl && extracted.mimeType.startsWith('audio/') && (
                    <audio controls src={extractedBlobUrl} className="w-full" />
                  )}

                  {extractedBlobUrl && extracted.mimeType === 'application/pdf' && (
                    <iframe
                      title={`Extracted PDF preview ${extracted.filename}`}
                      src={extractedBlobUrl}
                      className="h-80 w-full rounded-xl border border-white/[0.1] bg-white"
                    />
                  )}
                </div>
              )}
            </section>
          )}

          {/* LSB Bit-Plane Noise Map Visualizer (for Images) */}
          {report.imageInfo && (
            <section className="glass-panel rounded-2xl p-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="font-display text-base font-semibold text-white">
                    LSB Bit-Plane Noise Map
                  </h3>
                  <p className="mt-1 text-xs text-slate-400">
                    Amplifies the least significant pixel bit (0 → black, 1 → bright) to expose artificial LSB noise patterns.
                  </p>
                </div>

                <div
                  role="group"
                  aria-label="LSB bit-plane channel selector"
                  className="inline-flex items-center gap-1 rounded-xl bg-white/[0.04] p-1 ring-1 ring-white/[0.09]"
                >
                  {(
                    [
                      { id: 'rgb', label: 'RGB' },
                      { id: 'r', label: 'Red' },
                      { id: 'g', label: 'Green' },
                      { id: 'b', label: 'Blue' },
                    ] as const
                  ).map((ch) => (
                    <button
                      key={ch.id}
                      type="button"
                      aria-pressed={bitPlaneChannel === ch.id}
                      onClick={() => setBitPlaneChannel(ch.id)}
                      className={`min-h-[32px] rounded-lg px-3 py-1 text-xs font-medium transition-colors cursor-pointer ${
                        bitPlaneChannel === ch.id
                          ? 'bg-violet-500 text-white font-semibold'
                          : 'text-slate-300 hover:text-white'
                      }`}
                    >
                      {ch.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <p className="font-mono text-xs text-slate-400">
                    Original Carrier ({report.imageInfo.width}×{report.imageInfo.height}px)
                  </p>
                  <div className="flex h-64 items-center justify-center overflow-hidden rounded-xl bg-[#050811] p-2 ring-1 ring-white/[0.08]">
                    <img
                      src={report.imageInfo.previewUrl}
                      alt="Original carrier preview"
                      className="max-h-full max-w-full rounded object-contain"
                    />
                  </div>
                </div>

                <div className="space-y-2">
                  <p className="font-mono text-xs text-violet-300">
                    Amplified LSB Plane ({bitPlaneChannel.toUpperCase()} Channel)
                  </p>
                  <div className="flex h-64 items-center justify-center overflow-hidden rounded-xl bg-[#050811] p-2 ring-1 ring-violet-500/25">
                    <canvas
                      ref={bitPlaneCanvasRef}
                      data-testid="lsb-bitplane-canvas"
                      aria-label="LSB bit-plane forensic visualization"
                      className="max-h-full max-w-full rounded object-contain"
                    />
                  </div>
                </div>
              </div>
            </section>
          )}

          {/* File Hex-Header Telemetry Preview */}
          <section className="glass-panel rounded-2xl p-6">
            <h3 className="font-display text-base font-semibold text-white">
              File Hex-Header Preview (First 64 Bytes)
            </h3>
            <div className="mt-4 overflow-x-auto rounded-xl bg-[#050811] p-4 ring-1 ring-white/[0.08]">
              <table className="w-full text-left font-mono text-xs">
                <thead>
                  <tr className="border-b border-white/[0.08] text-slate-500">
                    <th className="pb-2 pr-4 font-medium">Offset</th>
                    <th className="pb-2 pr-4 font-medium">Hex Bytes</th>
                    <th className="pb-2 font-medium">ASCII</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.04]">
                  {report.hexRows.map((row) => (
                    <tr key={row.offset}>
                      <td className="py-1.5 pr-4 text-slate-500 tabular-nums">{row.offset}</td>
                      <td className="py-1.5 pr-4 text-[#00F0FF] whitespace-nowrap">{row.hex}</td>
                      <td className="py-1.5 text-slate-300 whitespace-pre">{row.ascii}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
