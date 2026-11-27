import { useEffect, useMemo, useRef, useState, type DragEvent } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Download,
  Eye,
  EyeOff,
  FileAudio,
  FileImage,
  FileText,
  FileUp,
  Lock,
  ScanSearch,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  calculateImageLsbCapacity,
  classifyCarrierFile,
  embedBytesInEOFTail,
  embedBytesInRGBA,
  embedBytesInZeroWidthText,
  formatByteSize,
  type CarrierCategory,
} from '../utils/stegoEngine';
import {
  estimateForensicPacketSize,
  packForensicPayload,
  STEGO_MAGIC_STRING,
} from '../utils/stegoProtocol';
import {
  createSamplePngCarrier,
  createSampleTextCarrier,
  encodeRgbaToLosslessPngBlob,
  loadImageToImageData,
  triggerBlobDownload,
} from '../utils/stegoBrowser';

interface StegoEncoderTabProps {
  onSendToDecoder: (file: File) => void;
}

interface CarrierState {
  file: File;
  category: CarrierCategory;
  imageWidth?: number;
  imageHeight?: number;
  imageCapacityBytes?: number;
  imageData?: ImageData;
  previewUrl?: string;
}

interface EncodedArtifact {
  file: File;
  filename: string;
  size: number;
  vectorLabel: string;
  packetBytes: number;
  isEncrypted: boolean;
}

export function StegoEncoderTab({ onSendToDecoder }: StegoEncoderTabProps) {
  const [carrier, setCarrier] = useState<CarrierState | null>(null);
  const [isDraggingCarrier, setIsDraggingCarrier] = useState(false);

  const [payloadMode, setPayloadMode] = useState<'text' | 'file'>('text');
  const [secretNote, setSecretNote] = useState('');
  const [secretNoteFilename, setSecretNoteFilename] = useState('secret_note.txt');
  const [secretFile, setSecretFile] = useState<File | null>(null);

  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [isEncoding, setIsEncoding] = useState(false);
  const [progressPct, setProgressPct] = useState(0);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [artifact, setArtifact] = useState<EncodedArtifact | null>(null);

  const carrierInputRef = useRef<HTMLInputElement | null>(null);
  const secretFileInputRef = useRef<HTMLInputElement | null>(null);

  // Clean up object URL on unmount or carrier change
  useEffect(() => {
    const url = carrier?.previewUrl;
    return () => {
      if (url) URL.revokeObjectURL(url);
    };
  }, [carrier?.previewUrl]);

  const handleSelectCarrierFile = async (file: File) => {
    setErrorMessage(null);
    setArtifact(null);

    const category = classifyCarrierFile(file.name, file.type);
    if (category === 'image') {
      try {
        const decoded = await loadImageToImageData(file);
        const cap = calculateImageLsbCapacity(decoded.width, decoded.height);
        setCarrier({
          file,
          category: 'image',
          imageWidth: decoded.width,
          imageHeight: decoded.height,
          imageCapacityBytes: cap,
          imageData: decoded.imageData,
          previewUrl: decoded.previewUrl,
        });
      } catch (err) {
        setErrorMessage(
          err instanceof Error ? err.message : 'Unable to decode selected carrier image.'
        );
      }
      return;
    }

    setCarrier({ file, category });
  };

  const handleCarrierDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDraggingCarrier(false);
    const dropped = event.dataTransfer.files?.[0];
    if (dropped) {
      void handleSelectCarrierFile(dropped);
    }
  };

  const handleLoadSamplePng = async () => {
    try {
      const sampleFile = await createSamplePngCarrier();
      await handleSelectCarrierFile(sampleFile);
    } catch {
      setErrorMessage('Could not generate sample PNG carrier.');
    }
  };

  const handleLoadSampleText = () => {
    const sampleFile = createSampleTextCarrier();
    void handleSelectCarrierFile(sampleFile);
  };

  const estimatedPacketBytes = useMemo(() => {
    const isEncrypted = password.length > 0;
    if (payloadMode === 'text') {
      const rawBytes = new TextEncoder().encode(secretNote).byteLength;
      if (rawBytes === 0) return 0;
      const fn = secretNoteFilename.trim() || 'secret_note.txt';
      return estimateForensicPacketSize(fn, 'text/plain', rawBytes, isEncrypted);
    }
    if (!secretFile) return 0;
    return estimateForensicPacketSize(
      secretFile.name,
      secretFile.type || 'application/octet-stream',
      secretFile.size,
      isEncrypted
    );
  }, [payloadMode, secretNote, secretNoteFilename, secretFile, password]);

  const imageCapacityPct = useMemo(() => {
    if (!carrier || carrier.category !== 'image' || !carrier.imageCapacityBytes) {
      return 0;
    }
    return Math.min(100, Math.round((estimatedPacketBytes / carrier.imageCapacityBytes) * 100));
  }, [carrier, estimatedPacketBytes]);

  const isOversizedForImage =
    carrier?.category === 'image' &&
    typeof carrier.imageCapacityBytes === 'number' &&
    estimatedPacketBytes > carrier.imageCapacityBytes;

  const hasPayload =
    payloadMode === 'text' ? secretNote.trim().length > 0 : secretFile !== null;

  const handleEncode = async () => {
    setErrorMessage(null);
    setArtifact(null);

    if (!carrier) {
      setErrorMessage('Select or drop a carrier file first.');
      return;
    }
    if (!hasPayload) {
      setErrorMessage(
        payloadMode === 'text'
          ? 'Enter a secret message to embed.'
          : 'Select a secret file attachment to embed.'
      );
      return;
    }
    if (isOversizedForImage) {
      setErrorMessage(
        `Secret payload (${formatByteSize(estimatedPacketBytes)}) exceeds this image's LSB capacity (${formatByteSize(carrier.imageCapacityBytes || 0)}). Use a higher-resolution image or smaller payload.`
      );
      return;
    }

    setIsEncoding(true);
    setProgressPct(18);

    try {
      let secretData: Uint8Array;
      let secretName: string;
      let secretMime: string;

      if (payloadMode === 'text') {
        secretData = new TextEncoder().encode(secretNote);
        secretName = secretNoteFilename.trim() || 'secret_note.txt';
        secretMime = 'text/plain';
      } else {
        const buf = await secretFile!.arrayBuffer();
        secretData = new Uint8Array(buf);
        secretName = secretFile!.name;
        secretMime = secretFile!.type || 'application/octet-stream';
      }

      setProgressPct(44);
      const packet = await packForensicPayload({
        filename: secretName,
        mimeType: secretMime,
        data: secretData,
        password: password || undefined,
      });

      setProgressPct(72);

      let outputBlob: Blob;
      let outputFilename: string;
      let vectorLabel: string;

      if (carrier.category === 'image' && carrier.imageData && carrier.imageWidth && carrier.imageHeight) {
        const stegoRgba = embedBytesInRGBA(carrier.imageData.data, packet);
        outputBlob = await encodeRgbaToLosslessPngBlob(
          stegoRgba,
          carrier.imageWidth,
          carrier.imageHeight
        );
        const baseName = carrier.file.name.replace(/\.[^.]+$/, '');
        outputFilename = `stego_${baseName}.png`;
        vectorLabel = 'Image LSB Pixel Steganography (Lossless PNG)';
      } else if (carrier.category === 'text') {
        const carrierText = await carrier.file.text();
        const stegoText = embedBytesInZeroWidthText(carrierText, packet);
        outputBlob = new Blob([stegoText], { type: 'text/plain;charset=utf-8' });
        outputFilename = `stego_${carrier.file.name}`;
        vectorLabel = 'Zero-Width Unicode Steganography';
      } else {
        const carrierBuf = await carrier.file.arrayBuffer();
        const combined = embedBytesInEOFTail(new Uint8Array(carrierBuf), packet);
        const safeCopy = new Uint8Array(new ArrayBuffer(combined.byteLength));
        safeCopy.set(combined);
        outputBlob = new Blob([safeCopy], {
          type: carrier.file.type || 'application/octet-stream',
        });
        outputFilename = `stego_${carrier.file.name}`;
        vectorLabel = 'EOF Binary Tail Append';
      }

      setProgressPct(100);
      const outFile = new File([outputBlob], outputFilename, { type: outputBlob.type });
      setArtifact({
        file: outFile,
        filename: outputFilename,
        size: outFile.size,
        vectorLabel,
        packetBytes: packet.byteLength,
        isEncrypted: password.length > 0,
      });
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Encoding failed unexpectedly.');
    } finally {
      setTimeout(() => {
        setIsEncoding(false);
      }, 220);
    }
  };

  const carrierMethodSummary = useMemo(() => {
    if (!carrier) return null;
    if (carrier.category === 'image') {
      return {
        label: 'LSB Pixel Steganography → Lossless PNG',
        icon: FileImage,
        detail: `${carrier.imageWidth}×${carrier.imageHeight}px · Capacity: ${formatByteSize(carrier.imageCapacityBytes || 0)}`,
      };
    }
    if (carrier.category === 'text') {
      return {
        label: 'Zero-Width Unicode Steganography',
        icon: FileText,
        detail: `Interleaves invisible \\u200B/\\u200C/\\u200D/\\uFEFF markers · ${formatByteSize(carrier.file.size)}`,
      };
    }
    return {
      label: 'EOF Binary Tail Append (Playback Preserved)',
      icon: FileAudio,
      detail: `Appends structured ${STEGO_MAGIC_STRING} block after carrier EOF · ${formatByteSize(carrier.file.size)}`,
    };
  }, [carrier]);

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
      {/* Left Column: 3-Step Encoder Workflow */}
      <div className="space-y-5 lg:col-span-8">
        {/* Step 1: Carrier File Upload */}
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                01. Upload Carrier File
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                Images (.png, .jpg, .webp), Audio/Video (.wav, .mp3, .mp4, .webm, .mkv), or Text (.txt, .md, .log).
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleLoadSamplePng()}
                className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg bg-violet-500/15 px-3 py-1.5 text-xs font-medium text-violet-200 ring-1 ring-violet-500/35 transition-colors hover:bg-violet-500/25 cursor-pointer"
              >
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sample PNG Carrier</span>
              </button>
              <button
                type="button"
                onClick={handleLoadSampleText}
                className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg bg-white/[0.05] px-3 py-1.5 text-xs font-medium text-slate-200 ring-1 ring-white/[0.12] transition-colors hover:bg-white/[0.1] cursor-pointer"
              >
                <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sample TXT Carrier</span>
              </button>
            </div>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDraggingCarrier(true);
            }}
            onDragLeave={() => setIsDraggingCarrier(false)}
            onDrop={handleCarrierDrop}
            className={`mt-4 rounded-xl border border-dashed p-6 text-center transition-colors ${
              isDraggingCarrier
                ? 'border-violet-400 bg-violet-500/12'
                : 'border-white/[0.16] bg-[#050811]/60 hover:border-violet-400/50'
            }`}
          >
            <input
              ref={carrierInputRef}
              type="file"
              accept=".png,.jpg,.jpeg,.webp,.wav,.mp3,.mp4,.webm,.mkv,.txt,.md,.log"
              aria-label="Upload carrier file"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void handleSelectCarrierFile(f);
              }}
              className="sr-only"
            />

            {!carrier ? (
              <div className="flex flex-col items-center">
                <Upload className="h-7 w-7 text-violet-400" aria-hidden="true" />
                <p className="mt-3 text-sm font-medium text-white">
                  Drop a carrier file here or browse locally
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  Images always export as lossless .png to preserve pixel LSB bits
                </p>
                <button
                  type="button"
                  onClick={() => carrierInputRef.current?.click()}
                  className="mt-4 min-h-[38px] rounded-xl bg-white/[0.08] px-4 py-2 text-xs font-semibold text-white ring-1 ring-white/[0.14] hover:bg-white/[0.14] cursor-pointer"
                >
                  Choose Carrier File
                </button>
              </div>
            ) : (
              <div className="flex flex-col items-start gap-4 text-left sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-center gap-4 min-w-0">
                  {carrier.previewUrl ? (
                    <img
                      src={carrier.previewUrl}
                      alt={`Carrier preview ${carrier.file.name}`}
                      className="h-16 w-24 shrink-0 rounded-lg object-cover ring-1 ring-white/15"
                    />
                  ) : (
                    <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-violet-500/15 text-violet-300 ring-1 ring-violet-500/30">
                      {carrierMethodSummary && (
                        <carrierMethodSummary.icon className="h-6 w-6" aria-hidden="true" />
                      )}
                    </div>
                  )}

                  <div className="min-w-0">
                    <p className="font-mono text-sm font-semibold text-white truncate">
                      {carrier.file.name}
                    </p>
                    {carrierMethodSummary && (
                      <>
                        <p className="mt-0.5 text-xs font-medium text-violet-300">
                          {carrierMethodSummary.label}
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-slate-400 tabular-nums">
                          {carrierMethodSummary.detail}
                        </p>
                      </>
                    )}
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => carrierInputRef.current?.click()}
                  className="min-h-[36px] rounded-lg bg-white/[0.07] px-3 py-1.5 text-xs font-medium text-slate-200 ring-1 ring-white/[0.12] hover:bg-white/[0.12] shrink-0 cursor-pointer"
                >
                  Replace Carrier
                </button>
              </div>
            )}
          </div>
        </section>

        {/* Step 2: Secret Payload Input */}
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                02. Select Secret Payload
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                Wrapped automatically with the {STEGO_MAGIC_STRING} forensic header (filename, MIME type, byte length).
              </p>
            </div>

            <div
              role="group"
              aria-label="Secret payload type"
              className="inline-flex items-center gap-1 rounded-xl bg-white/[0.04] p-1 ring-1 ring-white/[0.09]"
            >
              <button
                type="button"
                aria-pressed={payloadMode === 'text'}
                onClick={() => setPayloadMode('text')}
                className={`min-h-[34px] rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  payloadMode === 'text'
                    ? 'bg-violet-500 text-white font-semibold'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                Secret Text Note
              </button>
              <button
                type="button"
                aria-pressed={payloadMode === 'file'}
                onClick={() => setPayloadMode('file')}
                className={`min-h-[34px] rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  payloadMode === 'file'
                    ? 'bg-violet-500 text-white font-semibold'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                Secret File Attachment
              </button>
            </div>
          </div>

          {payloadMode === 'text' ? (
            <div className="mt-4 space-y-3">
              <div>
                <label
                  htmlFor="secret-note-filename"
                  className="mb-1.5 block text-xs font-medium text-slate-300"
                >
                  Embedded filename metadata
                </label>
                <input
                  id="secret-note-filename"
                  type="text"
                  value={secretNoteFilename}
                  onChange={(e) => setSecretNoteFilename(e.target.value)}
                  placeholder="secret_note.txt"
                  className="h-10 w-full rounded-xl border border-white/[0.1] bg-[#050811]/80 px-3.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-violet-400/60 focus:outline-none sm:max-w-xs"
                />
              </div>
              <div>
                <label
                  htmlFor="secret-note-editor"
                  className="mb-1.5 block text-xs font-medium text-slate-300"
                >
                  Secret message content
                </label>
                <textarea
                  id="secret-note-editor"
                  rows={4}
                  value={secretNote}
                  onChange={(e) => setSecretNote(e.target.value)}
                  placeholder="Type confidential notes, keys, or forensic evidence to hide inside the carrier..."
                  className="w-full rounded-xl border border-white/[0.1] bg-[#050811]/80 p-3.5 font-mono text-xs leading-relaxed text-white placeholder:text-slate-500 focus:border-violet-400/60 focus:outline-none"
                />
              </div>
            </div>
          ) : (
            <div className="mt-4">
              <input
                ref={secretFileInputRef}
                type="file"
                aria-label="Upload secret file attachment"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) setSecretFile(f);
                }}
                className="sr-only"
              />
              <div className="flex flex-col items-start justify-between gap-4 rounded-xl border border-dashed border-white/[0.16] bg-[#050811]/60 p-5 sm:flex-row sm:items-center">
                <div className="flex items-center gap-3.5 min-w-0">
                  <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-violet-500/15 text-violet-300 ring-1 ring-violet-500/30">
                    <FileUp className="h-5 w-5" aria-hidden="true" />
                  </div>
                  <div className="min-w-0">
                    <p className="font-mono text-xs font-semibold text-white truncate">
                      {secretFile ? secretFile.name : 'No secret file attached'}
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-400 tabular-nums">
                      {secretFile
                        ? `${formatByteSize(secretFile.size)} · ${secretFile.type || 'application/octet-stream'}`
                        : 'Accepts .pdf, .zip, .txt, .json, .jpg, .png, .mp3, .docx, or any binary file'}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => secretFileInputRef.current?.click()}
                  className="min-h-[38px] rounded-xl bg-white/[0.08] px-4 py-2 text-xs font-semibold text-white ring-1 ring-white/[0.14] hover:bg-white/[0.14] shrink-0 cursor-pointer"
                >
                  {secretFile ? 'Change Attachment' : 'Select Secret File'}
                </button>
              </div>
            </div>
          )}
        </section>

        {/* Step 3: Optional AES-256-GCM Encryption */}
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                03. Optional AES-256-GCM Encryption
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                Derives a 256-bit key via PBKDF2-SHA256 (120k iterations + random 16B salt &amp; 12B IV) using native Web Crypto API.
              </p>
            </div>
            <span className="font-mono text-xs text-slate-300">
              Flag:{' '}
              <strong className={password.length > 0 ? 'text-emerald-400' : 'text-slate-400'}>
                {password.length > 0 ? '0x01 (Encrypted)' : '0x00 (Raw)'}
              </strong>
            </span>
          </div>

          <div className="mt-4 relative max-w-md">
            <label htmlFor="stego-enc-password" className="sr-only">
              Optional AES-256-GCM encryption password
            </label>
            <Lock
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              id="stego-enc-password"
              type={showPassword ? 'text' : 'password'}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Leave blank for unencrypted, or enter passphrase..."
              className="h-11 w-full rounded-xl border border-white/[0.1] bg-[#050811]/80 pl-10 pr-11 text-xs text-white placeholder:text-slate-500 focus:border-violet-400/60 focus:outline-none"
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              aria-label={showPassword ? 'Hide password' : 'Show password'}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
            >
              {showPassword ? (
                <EyeOff className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Eye className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </section>
      </div>

      {/* Right Column: Live Capacity Meter, Execution & Output Download */}
      <aside className="space-y-5 lg:col-span-4">
        <div className="glass-panel-violet rounded-2xl p-6">
          <h2 className="font-display text-base font-semibold text-white">
            Packet &amp; Capacity Telemetry
          </h2>

          <dl className="mt-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-400">Magic Header</dt>
              <dd className="font-mono font-semibold text-violet-300">{STEGO_MAGIC_STRING}</dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-400">Estimated Packet Size</dt>
              <dd className="font-mono font-semibold text-white tabular-nums">
                {formatByteSize(estimatedPacketBytes)}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-400">Carrier Mode</dt>
              <dd className="font-mono text-slate-200">
                {!carrier
                  ? 'Awaiting file'
                  : carrier.category === 'image'
                  ? 'RGB LSB (3 bits/px)'
                  : carrier.category === 'text'
                  ? 'Zero-Width Unicode'
                  : 'EOF Binary Tail'}
              </dd>
            </div>
          </dl>

          {/* Image LSB Capacity Bar */}
          {carrier?.category === 'image' && typeof carrier.imageCapacityBytes === 'number' && (
            <div className="mt-5 border-t border-white/[0.08] pt-4">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300">Image LSB Capacity</span>
                <span
                  className={`font-mono font-semibold tabular-nums ${
                    isOversizedForImage ? 'text-rose-400' : 'text-[#00F0FF]'
                  }`}
                >
                  {formatByteSize(estimatedPacketBytes)} / {formatByteSize(carrier.imageCapacityBytes)}
                </span>
              </div>
              <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-white/[0.08]">
                <div
                  style={{ width: `${Math.min(100, imageCapacityPct)}%` }}
                  className={`h-full rounded-full transition-all duration-200 ${
                    isOversizedForImage
                      ? 'bg-rose-500'
                      : imageCapacityPct > 80
                      ? 'bg-amber-400'
                      : 'bg-gradient-to-r from-violet-500 to-[#00F0FF]'
                  }`}
                />
              </div>
              {isOversizedForImage && (
                <p role="alert" className="mt-2 flex items-start gap-1.5 text-xs text-rose-400">
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    Payload exceeds pixel bit capacity. Choose a larger image or compress the secret file.
                  </span>
                </p>
              )}
            </div>
          )}

          {errorMessage && (
            <div
              role="alert"
              className="mt-4 flex items-start gap-2 rounded-xl bg-rose-500/12 p-3 text-xs text-rose-300 ring-1 ring-rose-500/35"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
          )}

          {/* Animated Bit-Injection Progress */}
          {isEncoding && (
            <div className="mt-4 space-y-1.5" aria-live="polite">
              <div className="flex items-center justify-between text-xs">
                <span className="text-violet-300">Injecting payload bits...</span>
                <span className="font-mono text-white tabular-nums">{progressPct}%</span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
                <div
                  style={{ width: `${progressPct}%` }}
                  className="h-full rounded-full bg-gradient-to-r from-violet-500 to-[#00F0FF] transition-all duration-200"
                />
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => void handleEncode()}
            disabled={isEncoding || !carrier || !hasPayload || isOversizedForImage}
            className="mt-5 inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl bg-violet-500 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-violet-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-violet-400 disabled:opacity-45 cursor-pointer"
          >
            <span>{isEncoding ? 'Encoding Carrier...' : 'Embed Payload & Generate Stego File'}</span>
          </button>
        </div>

        {/* Completed Artifact Download & Handoff Card */}
        {artifact && (
          <div className="animate-fade-up glass-panel rounded-2xl border-emerald-500/35 p-6">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Stego Artifact Ready</span>
            </div>
            <p className="mt-2 font-mono text-sm font-semibold text-white break-all">
              {artifact.filename}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              {artifact.vectorLabel} ·{' '}
              <span className="font-mono text-slate-200 tabular-nums">
                {formatByteSize(artifact.size)}
              </span>
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-400 tabular-nums">
              Embedded packet: {formatByteSize(artifact.packetBytes)} ·{' '}
              {artifact.isEncrypted ? 'AES-256-GCM encrypted' : 'Unencrypted raw'}
            </p>

            <div className="mt-4 flex flex-col gap-2.5">
              <button
                type="button"
                onClick={() => triggerBlobDownload(artifact.file, artifact.filename)}
                className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-xs font-semibold text-[#04130d] transition-colors hover:bg-emerald-400 cursor-pointer"
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                <span>Download Stego File</span>
              </button>

              <button
                type="button"
                onClick={() => onSendToDecoder(artifact.file)}
                className="inline-flex min-h-[40px] w-full items-center justify-center gap-2 rounded-xl bg-white/[0.06] px-4 py-2 text-xs font-medium text-slate-200 ring-1 ring-white/[0.12] transition-colors hover:bg-white/[0.12] hover:text-white cursor-pointer"
              >
                <ScanSearch className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                <span>Inspect in Forensic Decoder</span>
              </button>
            </div>
          </div>
        )}
      </aside>
    </div>
  );
}
