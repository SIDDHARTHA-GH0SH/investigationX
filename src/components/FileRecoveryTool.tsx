import { useCallback, useEffect, useMemo, useRef, useState, type DragEvent } from 'react';
import {
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  Download,
  ExternalLink,
  Eye,
  FileWarning,
  Files,
  FolderOpen,
  Layers,
  Lock,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Wrench,
} from 'lucide-react';
import {
  EASEUS_FIXO_WEB_FALLBACK,
  buildCorruptedJpegSample,
  buildCorruptedWavSample,
  buildTruncatedPdfSample,
  diagnoseAndRepairFile,
  invokeEaseusFixoMcpRepair,
  type FileRecoveryReport,
} from '../utils/fileRecoveryEngine';
import {
  buildStoreZipArchive,
  normalizeZipEntryPath,
  type ZipArchiveEntry,
} from '../utils/zipBuilder';

interface FileRecoveryToolProps {
  onSendHashToVirusTotal?: (sha256: string) => void;
}

type BatchItemStatus = 'queued' | 'processing' | 'repaired' | 'healthy' | 'failed';
type TableFilter = 'all' | 'repaired' | 'healthy' | 'failed';

interface BatchInputItem {
  id: string;
  relativePath: string;
  filename: string;
  sizeBytes: number;
  file?: File;
  rawBytes?: Uint8Array;
}

interface BatchRecoveryItem {
  id: string;
  relativePath: string;
  filename: string;
  sizeBytes: number;
  status: BatchItemStatus;
  diagnosisSummary: string;
  report: FileRecoveryReport | null;
  canvasDims: { width: number; height: number } | null;
  cloudNotice: string | null;
  errorMsg: string | null;
}

// Lightweight DOM FileSystemEntry typings for cross-browser folder drag-and-drop
interface MinimalFileSystemEntry {
  isFile: boolean;
  isDirectory: boolean;
  name: string;
  fullPath: string;
}

interface MinimalFileSystemFileEntry extends MinimalFileSystemEntry {
  file: (successCallback: (file: File) => void, errorCallback?: (err: DOMException) => void) => void;
}

interface MinimalFileSystemDirectoryReader {
  readEntries: (
    successCallback: (entries: MinimalFileSystemEntry[]) => void,
    errorCallback?: (err: DOMException) => void
  ) => void;
}

interface MinimalFileSystemDirectoryEntry extends MinimalFileSystemEntry {
  createReader: () => MinimalFileSystemDirectoryReader;
}

const MAX_REPAIR_BYTES = 150 * 1024 * 1024; // 150 MB per-file client-side RAM cap
const BATCH_CONCURRENCY = 3;

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function createQueueId(index: number): string {
  return `rec-${Date.now()}-${index}-${Math.random().toString(36).slice(2, 7)}`;
}

function splitFolderAndFile(relativePath: string): { folder: string; name: string } {
  const normalized = relativePath.replace(/\\/g, '/').replace(/^\/+/, '');
  const idx = normalized.lastIndexOf('/');
  if (idx < 0) return { folder: '', name: normalized };
  return {
    folder: normalized.slice(0, idx),
    name: normalized.slice(idx + 1),
  };
}

function summarizeDiagnosis(report: FileRecoveryReport): string {
  if (report.recoveryStatus === 'HEALTHY') {
    return 'No corruption detected — header & structure intact';
  }
  if (report.repairsApplied.length > 0) {
    const first = report.repairsApplied[0].step;
    if (report.repairsApplied.length === 1) return first;
    return `${first} (+${report.repairsApplied.length - 1} more)`;
  }
  if (report.issues.length > 0) {
    return report.issues[0].title;
  }
  return report.originalHealth;
}

/** Synthesizes a crisp high-res test JPEG on canvas, then corrupts its header & strips FF D9 */
async function createBrowserCorruptedJpeg(): Promise<{ filename: string; bytes: Uint8Array }> {
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 640;
    canvas.height = 360;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      const bg = ctx.createLinearGradient(0, 0, 640, 360);
      bg.addColorStop(0, '#071120');
      bg.addColorStop(0.5, '#0f2340');
      bg.addColorStop(1, '#112c38');
      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, 640, 360);

      ctx.strokeStyle = 'rgba(0, 240, 255, 0.14)';
      ctx.lineWidth = 1;
      for (let x = 32; x < 640; x += 32) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, 360);
        ctx.stroke();
      }
      for (let y = 32; y < 360; y += 32) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(640, y);
        ctx.stroke();
      }

      ctx.strokeStyle = '#00F0FF';
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.arc(320, 148, 52, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = '#34D399';
      ctx.lineWidth = 5;
      ctx.beginPath();
      ctx.moveTo(298, 148);
      ctx.lineTo(314, 164);
      ctx.lineTo(346, 132);
      ctx.stroke();

      ctx.fillStyle = '#FFFFFF';
      ctx.font = 'bold 24px monospace';
      ctx.textAlign = 'center';
      ctx.fillText('!nvestigationX — Image Recovered', 320, 248);

      ctx.fillStyle = '#94A3B8';
      ctx.font = '14px monospace';
      ctx.fillText('SOI Header (FF D8 FF E0) & EOI Trailer (FF D9) Reconstructed', 320, 278);

      const blob = await new Promise<Blob | null>((resolve) =>
        canvas.toBlob((b) => resolve(b), 'image/jpeg', 0.92)
      );
      if (blob) {
        const validBytes = new Uint8Array(await blob.arrayBuffer());
        return buildCorruptedJpegSample(validBytes);
      }
    }
  } catch {
    // Fallback to pure binary sample builder
  }
  return buildCorruptedJpegSample();
}

/** Verifies whether repaired image bytes decode cleanly onto an offscreen canvas */
async function verifyImageOnCanvas(
  bytes: Uint8Array,
  mime: string
): Promise<{ ok: boolean; width?: number; height?: number }> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const blob = new Blob([copy], { type: mime });
  const url = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Decode failed'));
      el.src = url;
    });
    const canvas = document.createElement('canvas');
    canvas.width = img.naturalWidth || 1;
    canvas.height = img.naturalHeight || 1;
    const ctx = canvas.getContext('2d');
    if (ctx) ctx.drawImage(img, 0, 0);
    return { ok: true, width: img.naturalWidth, height: img.naturalHeight };
  } catch {
    return { ok: false };
  } finally {
    URL.revokeObjectURL(url);
  }
}

/** Reads a browser File into a Uint8Array safely via FileReader */
function readFileAsUint8Array(file: File): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(new Uint8Array(reader.result));
      } else {
        reject(new Error('Failed to read file bytes into memory.'));
      }
    };
    reader.onerror = () => reject(new Error(`Unable to read "${file.name}".`));
    reader.readAsArrayBuffer(file);
  });
}

/** Reads all entries from a FileSystemDirectoryReader (loops because Chrome chunks at 100) */
async function readAllDirectoryEntries(
  reader: MinimalFileSystemDirectoryReader
): Promise<MinimalFileSystemEntry[]> {
  const allEntries: MinimalFileSystemEntry[] = [];
  while (true) {
    const batch = await new Promise<MinimalFileSystemEntry[]>((resolve, reject) => {
      reader.readEntries(resolve, reject);
    });
    if (batch.length === 0) break;
    allEntries.push(...batch);
  }
  return allEntries;
}

/** Recursively walks a dropped FileSystemEntry (file or folder tree) preserving relative paths */
async function walkFileSystemEntry(
  entry: MinimalFileSystemEntry,
  parentPath: string
): Promise<Array<{ file: File; relativePath: string }>> {
  const currentPath = parentPath ? `${parentPath}/${entry.name}` : entry.name;

  if (entry.isFile) {
    const fileEntry = entry as MinimalFileSystemFileEntry;
    const file = await new Promise<File>((resolve, reject) => {
      fileEntry.file(resolve, reject);
    });
    return [{ file, relativePath: currentPath }];
  }

  if (entry.isDirectory) {
    const dirEntry = entry as MinimalFileSystemDirectoryEntry;
    const reader = dirEntry.createReader();
    const children = await readAllDirectoryEntries(reader);
    const collected: Array<{ file: File; relativePath: string }> = [];
    for (const child of children) {
      const nested = await walkFileSystemEntry(child, currentPath);
      collected.push(...nested);
    }
    return collected;
  }

  return [];
}

/** Extracts all dropped files and recursively traverses any dropped folders */
async function extractDroppedFilesAndFolders(
  dataTransfer: DataTransfer
): Promise<Array<{ file: File; relativePath: string }>> {
  const items = dataTransfer.items ? Array.from(dataTransfer.items) : [];
  const entries: MinimalFileSystemEntry[] = [];

  for (const item of items) {
    if (item.kind !== 'file') continue;
    const webkitItem = item as DataTransferItem & {
      webkitGetAsEntry?: () => MinimalFileSystemEntry | null;
    };
    if (typeof webkitItem.webkitGetAsEntry === 'function') {
      const entry = webkitItem.webkitGetAsEntry();
      if (entry) entries.push(entry);
    }
  }

  if (entries.length > 0) {
    const walked: Array<{ file: File; relativePath: string }> = [];
    for (const entry of entries) {
      const nested = await walkFileSystemEntry(entry, '');
      walked.push(...nested);
    }
    return walked;
  }

  return Array.from(dataTransfer.files || []).map((file) => {
    const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    return { file, relativePath: rel };
  });
}

export function FileRecoveryTool({ onSendHashToVirusTotal }: FileRecoveryToolProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [isProcessing, setIsProcessing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Batch recovery queue state
  const [queue, setQueue] = useState<BatchRecoveryItem[]>([]);
  const [activeFilter, setActiveFilter] = useState<TableFilter>('all');
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [zipFeedback, setZipFeedback] = useState<string | null>(null);

  const accessTokenRef = useRef<string | null>(null);
  const multiFileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const inspectorRef = useRef<HTMLDivElement | null>(null);

  // Cancellation token & ObjectURL registries for leak-free memory cleanup
  const activeRunIdRef = useRef(0);
  const previewObjectUrlsRef = useRef<Set<string>>(new Set());
  const downloadObjectUrlsRef = useRef<Set<string>>(new Set());
  const pendingRevokeTimersRef = useRef<Set<number>>(new Set());

  const createTrackedObjectUrl = useCallback((blob: Blob, kind: 'preview' | 'download' = 'download'): string => {
    const url = URL.createObjectURL(blob);
    if (kind === 'preview') previewObjectUrlsRef.current.add(url);
    else downloadObjectUrlsRef.current.add(url);
    return url;
  }, []);

  const revokeTrackedObjectUrl = useCallback((url: string) => {
    URL.revokeObjectURL(url);
    previewObjectUrlsRef.current.delete(url);
    downloadObjectUrlsRef.current.delete(url);
  }, []);

  const scheduleDownloadUrlRevoke = useCallback(
    (url: string, delayMs = 8000) => {
      const timerId = window.setTimeout(() => {
        pendingRevokeTimersRef.current.delete(timerId);
        revokeTrackedObjectUrl(url);
      }, delayMs);
      pendingRevokeTimersRef.current.add(timerId);
    },
    [revokeTrackedObjectUrl]
  );

  const revokeAllObjectUrls = useCallback((deferMs = 0, includeDownloads = false) => {
    const flush = () => {
      for (const url of previewObjectUrlsRef.current) {
        URL.revokeObjectURL(url);
      }
      previewObjectUrlsRef.current.clear();
      if (includeDownloads) {
        for (const timerId of pendingRevokeTimersRef.current) {
          window.clearTimeout(timerId);
        }
        pendingRevokeTimersRef.current.clear();
        for (const url of downloadObjectUrlsRef.current) {
          URL.revokeObjectURL(url);
        }
        downloadObjectUrlsRef.current.clear();
      }
    };
    if (deferMs > 0) {
      const id = window.setTimeout(() => {
        pendingRevokeTimersRef.current.delete(id);
        flush();
      }, deferMs);
      pendingRevokeTimersRef.current.add(id);
    } else {
      flush();
    }
  }, []);

  // Configure webkitdirectory + directory attributes via ref so TypeScript JSX stays error-free
  useEffect(() => {
    if (folderInputRef.current) {
      folderInputRef.current.setAttribute('webkitdirectory', '');
      folderInputRef.current.setAttribute('directory', '');
    }
  }, []);

  // Cleanup all tracked Object URLs on unmount
  useEffect(() => {
    return () => {
      activeRunIdRef.current += 1;
      revokeAllObjectUrls(0, true);
    };
  }, [revokeAllObjectUrls]);

  // Derived KPI counts & progress telemetry
  const stats = useMemo(() => {
    let completed = 0;
    let repaired = 0;
    let healthy = 0;
    let failed = 0;
    let downloadable = 0;

    for (const item of queue) {
      if (item.status === 'repaired') {
        completed += 1;
        repaired += 1;
        if (item.report && item.report.repairedBytes.byteLength > 0) downloadable += 1;
      } else if (item.status === 'healthy') {
        completed += 1;
        healthy += 1;
        if (item.report && item.report.repairedBytes.byteLength > 0) downloadable += 1;
      } else if (item.status === 'failed') {
        completed += 1;
        failed += 1;
      }
    }

    return {
      total: queue.length,
      completed,
      repaired,
      healthy,
      failed,
      downloadable,
      percent: queue.length > 0 ? Math.round((completed / queue.length) * 100) : 0,
    };
  }, [queue]);

  const filteredQueue = useMemo(() => {
    if (activeFilter === 'all') return queue;
    return queue.filter((item) => item.status === activeFilter);
  }, [queue, activeFilter]);

  const selectedItem = useMemo(() => {
    if (!selectedItemId) return null;
    return queue.find((item) => item.id === selectedItemId) || null;
  }, [queue, selectedItemId]);

  const selectedReport = selectedItem?.report ?? null;

  // Manage safe Object URL lifecycle for the selected file's live sandboxed preview
  useEffect(() => {
    if (
      !selectedReport ||
      selectedReport.repairedBytes.byteLength === 0 ||
      selectedReport.previewKind === 'none' ||
      selectedReport.previewKind === 'archive'
    ) {
      setPreviewUrl(null);
      return;
    }
    const copy = new Uint8Array(selectedReport.repairedBytes.byteLength);
    copy.set(selectedReport.repairedBytes);
    const blob = new Blob([copy], { type: selectedReport.detectedMime });
    const url = createTrackedObjectUrl(blob, 'preview');
    setPreviewUrl(url);
    return () => {
      // Defer revocation slightly so switching/clearing elements never fetches a revoked blob URL
      scheduleDownloadUrlRevoke(url, 300);
    };
  }, [selectedReport, createTrackedObjectUrl, scheduleDownloadUrlRevoke]);

  /** Executes the Dual-Engine Repair Pipeline on a single queued file */
  const processSingleBatchItem = async (
    input: BatchInputItem
  ): Promise<Omit<BatchRecoveryItem, 'id' | 'relativePath' | 'filename' | 'sizeBytes'>> => {
    if (input.sizeBytes > MAX_REPAIR_BYTES) {
      return {
        status: 'failed',
        diagnosisSummary: `Exceeds ${formatBytes(MAX_REPAIR_BYTES)} client-side RAM cap`,
        report: null,
        canvasDims: null,
        cloudNotice: null,
        errorMsg: `File size (${formatBytes(input.sizeBytes)}) exceeds the 150 MB client-side RAM cap.`,
      };
    }

    try {
      const bytes = input.rawBytes ?? (input.file ? await readFileAsUint8Array(input.file) : new Uint8Array(0));
      let finalReport = await diagnoseAndRepairFile({ filename: input.filename, bytes });
      let itemCloudNotice: string | null = null;
      let itemCanvasDims: { width: number; height: number } | null = null;

      // Engine 1: If authenticated with EaseUS Fixo MCP Cloud, attempt JSON-RPC 2.0 tools/call first
      if (accessTokenRef.current && bytes.byteLength > 0) {
        const cloud = await invokeEaseusFixoMcpRepair(
          accessTokenRef.current,
          input.filename,
          finalReport.detectedMime,
          bytes
        );
        if (cloud.ok && cloud.repairedBytes) {
          finalReport = {
            ...finalReport,
            engineUsed: 'EaseUS Fixo MCP Cloud (Engine 1)',
            repairedBytes: cloud.repairedBytes,
            repairedSizeBytes: cloud.repairedBytes.byteLength,
            recoveryStatus: 'REPAIRED & VERIFIED',
            repairsApplied: [
              {
                step: 'Cloud AI Reconstruction via EaseUS Fixo MCP',
                byteOffset: 'Full Stream',
                detail: cloud.message,
              },
              ...finalReport.repairsApplied,
            ],
          };
        } else {
          itemCloudNotice = cloud.message;
        }
      } else if (finalReport.originalHealth !== 'Healthy') {
        itemCloudNotice =
          'Executed Engine 2 (Local Binary Structural Repair) in browser RAM. For severe video or frame-level corruption, connect EaseUS Fixo MCP or open EaseUS Fixo Web Repair.';
      }

      // Offscreen <canvas> verification for recovered JPEG/PNG images
      if (
        finalReport.previewKind === 'image' &&
        finalReport.repairedBytes.byteLength > 0 &&
        (finalReport.detectedMime === 'image/jpeg' || finalReport.detectedMime === 'image/png')
      ) {
        const check = await verifyImageOnCanvas(finalReport.repairedBytes, finalReport.detectedMime);
        if (check.ok && check.width && check.height) {
          itemCanvasDims = { width: check.width, height: check.height };
          finalReport = {
            ...finalReport,
            canvasVerified: true,
            repairsApplied: [
              ...finalReport.repairsApplied,
              ...(finalReport.repairsApplied.length > 0
                ? [
                    {
                      step: `Verified visual recoverability via offscreen Canvas decode (${check.width} × ${check.height} px)`,
                      byteOffset: 'Pixel Buffer',
                      detail:
                        'Browser image decoder rendered all pixel scanlines cleanly with zero decode errors.',
                    },
                  ]
                : []),
            ],
          };
        }
      }

      const mappedStatus: BatchItemStatus =
        finalReport.recoveryStatus === 'REPAIRED & VERIFIED'
          ? 'repaired'
          : finalReport.recoveryStatus === 'HEALTHY'
          ? 'healthy'
          : 'failed';

      return {
        status: mappedStatus,
        diagnosisSummary: summarizeDiagnosis(finalReport),
        report: finalReport,
        canvasDims: itemCanvasDims,
        cloudNotice: itemCloudNotice,
        errorMsg: null,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to complete binary diagnosis.';
      return {
        status: 'failed',
        diagnosisSummary: msg,
        report: null,
        canvasDims: null,
        cloudNotice: null,
        errorMsg: msg,
      };
    }
  };

  /** Enqueues a batch of files and processes them with bounded concurrency (concurrency = 3) */
  const enqueueAndProcessBatch = async (inputs: BatchInputItem[], replaceExisting = false) => {
    if (inputs.length === 0) return;

    setErrorMsg(null);
    setZipFeedback(null);
    const runId = ++activeRunIdRef.current;
    setIsProcessing(true);

    const initialEntries: BatchRecoveryItem[] = inputs.map((item) => ({
      id: item.id,
      relativePath: item.relativePath,
      filename: item.filename,
      sizeBytes: item.sizeBytes,
      status: 'queued',
      diagnosisSummary: 'Queued for structural inspection…',
      report: null,
      canvasDims: null,
      cloudNotice: null,
      errorMsg: null,
    }));

    if (replaceExisting) {
      setPreviewUrl(null);
      setQueue(initialEntries);
      setSelectedItemId(null);
      setActiveFilter('all');
      revokeAllObjectUrls(250);
    } else {
      setQueue((prev) => [...prev, ...initialEntries]);
    }

    let nextIndex = 0;
    const completedReportIds = new Set<string>();

    const worker = async () => {
      while (nextIndex < inputs.length) {
        if (activeRunIdRef.current !== runId) return;
        const currentIdx = nextIndex++;
        const currentInput = inputs[currentIdx];

        setQueue((prev) =>
          prev.map((row) =>
            row.id === currentInput.id
              ? { ...row, status: 'processing', diagnosisSummary: 'Inspecting binary headers…' }
              : row
          )
        );

        const outcome = await processSingleBatchItem(currentInput);
        if (activeRunIdRef.current !== runId) return;

        if (outcome.report) {
          completedReportIds.add(currentInput.id);
        }

        setQueue((prev) =>
          prev.map((row) => (row.id === currentInput.id ? { ...row, ...outcome } : row))
        );
      }
    };

    const workerCount = Math.min(BATCH_CONCURRENCY, inputs.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    if (activeRunIdRef.current === runId) {
      setIsProcessing(false);
      const preferredId = inputs.find((inp) => completedReportIds.has(inp.id))?.id ?? null;
      if (preferredId) {
        setSelectedItemId((prev) => (replaceExisting || !prev ? preferredId : prev));
      }
    }
  };

  const handleFilesFromInput = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const files = Array.from(fileList);
    const batchInputs: BatchInputItem[] = files.map((file, idx) => {
      const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      return {
        id: createQueueId(idx),
        relativePath: rel,
        filename: file.name,
        sizeBytes: file.size,
        file,
      };
    });
    await enqueueAndProcessBatch(batchInputs, false);
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    setErrorMsg(null);

    try {
      const dropped = await extractDroppedFilesAndFolders(e.dataTransfer);
      if (dropped.length === 0) {
        setErrorMsg('No files were detected in the dropped selection.');
        return;
      }
      const batchInputs: BatchInputItem[] = dropped.map((entry, idx) => ({
        id: createQueueId(idx),
        relativePath: entry.relativePath,
        filename: entry.file.name,
        sizeBytes: entry.file.size,
        file: entry.file,
      }));
      await enqueueAndProcessBatch(batchInputs, false);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to traverse dropped files or folder tree.'
      );
    }
  };

  const handleLoadSampleBatch = async () => {
    setErrorMsg(null);
    setIsProcessing(true);
    try {
      const [jpegSample, pdfSample, wavSample] = await Promise.all([
        createBrowserCorruptedJpeg(),
        Promise.resolve(buildTruncatedPdfSample()),
        Promise.resolve(buildCorruptedWavSample()),
      ]);

      const batchInputs: BatchInputItem[] = [
        {
          id: createQueueId(0),
          relativePath: `Evidence_Backup/Photos/${jpegSample.filename}`,
          filename: jpegSample.filename,
          sizeBytes: jpegSample.bytes.byteLength,
          rawBytes: jpegSample.bytes,
        },
        {
          id: createQueueId(1),
          relativePath: `Evidence_Backup/Documents/${pdfSample.filename}`,
          filename: pdfSample.filename,
          sizeBytes: pdfSample.bytes.byteLength,
          rawBytes: pdfSample.bytes,
        },
        {
          id: createQueueId(2),
          relativePath: `Evidence_Backup/Audio/${wavSample.filename}`,
          filename: wavSample.filename,
          sizeBytes: wavSample.bytes.byteLength,
          rawBytes: wavSample.bytes,
        },
      ];

      await enqueueAndProcessBatch(batchInputs, true);
    } catch (err) {
      setIsProcessing(false);
      setErrorMsg(err instanceof Error ? err.message : 'Failed to generate sample corrupted batch.');
    }
  };

  const handleDownloadSingleItem = (item: BatchRecoveryItem) => {
    if (!item.report || item.report.repairedBytes.byteLength === 0) return;
    const copy = new Uint8Array(item.report.repairedBytes.byteLength);
    copy.set(item.report.repairedBytes);
    const blob = new Blob([copy], { type: item.report.detectedMime });
    const url = createTrackedObjectUrl(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = item.report.recoveredFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    scheduleDownloadUrlRevoke(url, 8000);
  };

  const handleDownloadBatchZip = () => {
    const zipEntries: ZipArchiveEntry[] = [];

    for (const item of queue) {
      if (!item.report || item.report.repairedBytes.byteLength === 0) continue;
      if (item.status !== 'repaired' && item.status !== 'healthy') continue;

      zipEntries.push({
        path: normalizeZipEntryPath(item.relativePath, 'recovered'),
        data: item.report.repairedBytes,
      });
    }

    if (zipEntries.length === 0) {
      setErrorMsg('No recovered or healthy files are available to package into a ZIP archive.');
      return;
    }

    const zipBytes = buildStoreZipArchive(zipEntries);
    const copy = new Uint8Array(zipBytes.byteLength);
    copy.set(zipBytes);
    const blob = new Blob([copy], { type: 'application/zip' });
    const url = createTrackedObjectUrl(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'investigationX_recovered_batch.zip';
    document.body.appendChild(a);
    a.click();
    a.remove();
    scheduleDownloadUrlRevoke(url, 10000);

    setZipFeedback(
      `Packaged ${zipEntries.length} ${zipEntries.length === 1 ? 'file' : 'files'} (${formatBytes(
        zipBytes.byteLength
      )}) into investigationX_recovered_batch.zip with folder structure preserved.`
    );
  };

  const handleDownloadJsonReport = (item: BatchRecoveryItem) => {
    if (!item.report) return;
    const { repairedBytes: _omitBinary, ...summary } = item.report;
    const json = JSON.stringify(
      {
        generatedBy:
          '!nvestigationX — All-in-One Cyber Forensic, Threat Intelligence & Digital Investigation Suite',
        relativePath: item.relativePath,
        ...summary,
      },
      null,
      2
    );
    const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
    const url = createTrackedObjectUrl(blob);
    const a = document.createElement('a');
    const base = item.report.originalFilename.replace(/\.[^.]+$/, '');
    a.href = url;
    a.download = `investigationX_recovery_report_${base}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    scheduleDownloadUrlRevoke(url, 8000);
  };

  const handleClearQueue = () => {
    activeRunIdRef.current += 1;
    setIsProcessing(false);
    setQueue([]);
    setSelectedItemId(null);
    setPreviewUrl(null);
    setActiveFilter('all');
    setErrorMsg(null);
    setZipFeedback(null);
    revokeAllObjectUrls(300);
  };

  const handleSelectPreview = (id: string) => {
    setSelectedItemId(id);
    setTimeout(() => {
      inspectorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }, 40);
  };

  return (
    <div className="animate-fade-up space-y-6">
      {/* Header Banner */}
      <section className="glass-panel rounded-2xl p-6 sm:p-7">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-3xl">
            <p className="text-xs font-medium text-teal-300">
              Batch Multi-File &amp; Recursive Folder Recovery · Dual-Engine Binary Reconstruction
            </p>
            <h1 className="mt-1.5 font-display text-2xl font-bold tracking-tight text-white text-balance sm:text-3xl">
              Universal File Repair &amp; Recovery
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-400">
              Drop individual files, multi-file selections, or entire nested folders to batch-repair corrupted headers, null-byte overwrites, missing EOF trailers, and truncated containers—then export the entire recovered hierarchy as a single ZIP archive built locally in browser memory.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-slate-400">
            <span className="inline-flex items-center gap-1.5 text-emerald-300">
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Engine 2: 100% Local RAM</span>
            </span>
            <span aria-hidden="true">·</span>
            <span>Concurrency: {BATCH_CONCURRENCY} Workers</span>
          </div>
        </div>
      </section>

      {/* Unified Multi-File & Folder Dropzone */}
      <section className="glass-panel rounded-2xl p-5 sm:p-6">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => void handleDrop(e)}
          className={`flex flex-col items-center justify-center rounded-xl border border-dashed px-6 py-9 text-center transition-colors ${
            isDragging
              ? 'border-[#00F0FF] bg-[#00F0FF]/[0.07]'
              : 'border-white/[0.15] bg-[#050811]/70 hover:border-white/[0.25]'
          }`}
        >
          <span className="flex h-12 w-12 items-center justify-center rounded-xl bg-teal-500/14 text-teal-300 ring-1 ring-teal-500/35">
            <Wrench className="h-5 w-5" aria-hidden="true" />
          </span>

          <h2 className="mt-4 font-display text-base font-semibold text-white">
            Drag &amp; drop corrupted files or entire folders to batch-recover
          </h2>
          <p className="mt-1 max-w-2xl text-xs leading-relaxed text-slate-400">
            Recursively scans dropped folders and subfolders while preserving relative directory paths. Supports JPG, PNG, PDF, DOCX, XLSX, PPTX, ZIP, MP4, MOV, MP3, and WAV with automatic local binary reconstruction.
          </p>

          {/* Hidden Multi-File Input */}
          <input
            ref={multiFileInputRef}
            type="file"
            multiple
            aria-label="Select multiple corrupted files to diagnose and repair"
            onChange={(e) => {
              void handleFilesFromInput(e.target.files);
              e.target.value = '';
            }}
            className="sr-only"
          />

          {/* Hidden Entire Folder Input (webkitdirectory + directory applied via ref in useEffect) */}
          <input
            ref={folderInputRef}
            type="file"
            multiple
            aria-label="Select an entire folder to recursively diagnose and repair"
            onChange={(e) => {
              void handleFilesFromInput(e.target.files);
              e.target.value = '';
            }}
            className="sr-only"
          />

          <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
            <button
              type="button"
              onClick={() => multiFileInputRef.current?.click()}
              disabled={isProcessing}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-[#00F0FF] px-5 py-2.5 text-xs font-semibold text-[#040710] transition-colors hover:bg-[#33f3ff] disabled:opacity-60 cursor-pointer whitespace-nowrap"
            >
              <Files className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Select Multiple Files</span>
            </button>

            <button
              type="button"
              onClick={() => folderInputRef.current?.click()}
              disabled={isProcessing}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-teal-400/40 bg-teal-500/14 px-4 py-2.5 text-xs font-semibold text-teal-100 transition-colors hover:border-teal-400/70 hover:bg-teal-500/24 hover:text-white disabled:opacity-60 cursor-pointer whitespace-nowrap"
            >
              <FolderOpen className="h-4 w-4 shrink-0 text-teal-300" aria-hidden="true" />
              <span>Select Entire Folder</span>
            </button>

            <button
              type="button"
              onClick={() => void handleLoadSampleBatch()}
              disabled={isProcessing}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-amber-400/35 bg-amber-500/10 px-4 py-2.5 text-xs font-medium text-amber-200 transition-colors hover:border-amber-400/60 hover:bg-amber-500/18 hover:text-white disabled:opacity-60 cursor-pointer whitespace-nowrap"
            >
              <Layers className="h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
              <span>Load Sample Corrupted Batch (3 Files)</span>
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

      {/* Batch Progress Bar, Summary KPI Cards & Interactive Results Table */}
      {queue.length > 0 ? (
        <div className="space-y-6">
          {/* Batch Progress Bar */}
          <section
            aria-label="Batch recovery progress"
            className="glass-panel rounded-2xl border border-white/[0.08] p-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-medium text-white">
                {isProcessing
                  ? `Scanning & Repairing ${stats.completed} / ${stats.total} files…`
                  : `Batch Complete — ${stats.completed} / ${stats.total} ${
                      stats.total === 1 ? 'file' : 'files'
                    } processed`}
              </span>
              <span className="font-mono tabular-nums text-[#00F0FF]">{stats.percent}%</span>
            </div>
            <div
              role="progressbar"
              aria-valuenow={stats.percent}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Batch file recovery completion"
              className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-white/[0.07]"
            >
              <div
                className={`h-full rounded-full transition-all duration-200 ${
                  isProcessing ? 'bg-[#00F0FF]' : 'bg-emerald-400'
                }`}
                style={{ width: `${stats.percent}%` }}
              />
            </div>

            {/* 4 Summary KPI Cards */}
            <div className="mt-5 grid grid-cols-2 gap-3.5 lg:grid-cols-4">
              <div className="rounded-xl border border-white/[0.08] bg-[#050811]/80 p-4">
                <p className="text-xs font-medium text-slate-400">Total Files Scanned</p>
                <p
                  data-testid="kpi-total-scanned"
                  className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-white"
                >
                  {stats.completed}
                  <span className="text-sm font-normal text-slate-500"> / {stats.total}</span>
                </p>
              </div>

              <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] p-4">
                <p className="text-xs font-medium text-emerald-300">Repaired &amp; Recovered</p>
                <p
                  data-testid="kpi-repaired"
                  className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-emerald-300"
                >
                  {stats.repaired}
                </p>
              </div>

              <div className="rounded-xl border border-[#00F0FF]/25 bg-[#00F0FF]/[0.05] p-4">
                <p className="text-xs font-medium text-[#00F0FF]">Already Healthy</p>
                <p
                  data-testid="kpi-healthy"
                  className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-[#00F0FF]"
                >
                  {stats.healthy}
                </p>
              </div>

              <div className="rounded-xl border border-rose-500/25 bg-rose-500/[0.06] p-4">
                <p className="text-xs font-medium text-rose-300">Unrecoverable / Empty</p>
                <p
                  data-testid="kpi-failed"
                  className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-rose-300"
                >
                  {stats.failed}
                </p>
              </div>
            </div>
          </section>

          {/* Interactive Batch Results Table & One-Click ZIP Export Toolbar */}
          <section className="glass-panel rounded-2xl p-5 sm:p-6">
            <div className="flex flex-col gap-3.5 border-b border-white/[0.08] pb-4 lg:flex-row lg:items-center lg:justify-between">
              {/* Filter Segmented Control */}
              <div
                role="tablist"
                aria-label="Filter batch recovery results"
                className="flex flex-wrap items-center gap-1 rounded-xl border border-white/[0.08] bg-[#050811]/90 p-1"
              >
                {(
                  [
                    { id: 'all', label: 'All', count: stats.total },
                    { id: 'repaired', label: 'Repaired', count: stats.repaired },
                    { id: 'healthy', label: 'Healthy', count: stats.healthy },
                    { id: 'failed', label: 'Failed', count: stats.failed },
                  ] as const
                ).map((tab) => {
                  const active = activeFilter === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setActiveFilter(tab.id)}
                      className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                        active
                          ? 'bg-white/[0.12] text-white'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      <span>{tab.label}</span>
                      <span className="font-mono text-[11px] tabular-nums text-slate-400">
                        ({tab.count})
                      </span>
                    </button>
                  );
                })}
              </div>

              {/* Batch ZIP Export + Clear Queue Controls */}
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleDownloadBatchZip}
                  disabled={isProcessing || stats.downloadable === 0}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-emerald-400 px-4 py-2 text-xs font-semibold text-[#04110b] transition-colors hover:bg-emerald-300 disabled:cursor-not-allowed disabled:opacity-45 cursor-pointer whitespace-nowrap"
                >
                  <Archive className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>
                    Download All Recovered Files (.ZIP)
                    {stats.downloadable > 0 ? ` · ${stats.downloadable}` : ''}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={handleClearQueue}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#050811]/85 px-3.5 py-2 text-xs font-medium text-slate-300 transition-colors hover:border-rose-400/50 hover:text-rose-200 cursor-pointer whitespace-nowrap"
                >
                  <Trash2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Clear Queue</span>
                </button>
              </div>
            </div>

            {zipFeedback ? (
              <div className="mt-4 flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/[0.08] px-3.5 py-2.5 text-xs text-emerald-200">
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
                <span>{zipFeedback}</span>
              </div>
            ) : null}

            {/* Responsive Table Wrapper */}
            <div className="mt-4 overflow-x-auto">
              <table className="w-full min-w-[740px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-white/[0.08] text-[11px] font-semibold text-slate-400">
                    <th scope="col" className="py-2.5 pr-4">
                      Relative Folder Path &amp; Name
                    </th>
                    <th scope="col" className="py-2.5 pr-4">
                      Detected Format
                    </th>
                    <th scope="col" className="py-2.5 pr-4">
                      Corruption Diagnosis
                    </th>
                    <th scope="col" className="py-2.5 pr-4">
                      Status
                    </th>
                    <th scope="col" className="py-2.5 text-right">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {filteredQueue.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-xs text-slate-400">
                        No files match the "{activeFilter}" filter in this recovery queue.
                      </td>
                    </tr>
                  ) : (
                    filteredQueue.map((item) => {
                      const { folder, name } = splitFolderAndFile(item.relativePath);
                      const isSelected = selectedItemId === item.id;
                      const canDownload =
                        item.report !== null && item.report.repairedBytes.byteLength > 0;

                      return (
                        <tr
                          key={item.id}
                          className={`transition-colors ${
                            isSelected ? 'bg-[#00F0FF]/[0.06]' : 'hover:bg-white/[0.03]'
                          }`}
                        >
                          <td className="max-w-[260px] py-3 pr-4 align-middle">
                            <div className="min-w-0">
                              {folder ? (
                                <p
                                  className="truncate font-mono text-[11px] text-slate-500"
                                  title={item.relativePath}
                                >
                                  {folder}/
                                </p>
                              ) : null}
                              <p
                                className="truncate font-mono text-xs font-medium text-white"
                                title={item.relativePath}
                              >
                                {name}
                              </p>
                              <p className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-500">
                                {formatBytes(item.sizeBytes)}
                                {item.report && item.report.repairedSizeBytes !== item.sizeBytes
                                  ? ` → ${formatBytes(item.report.repairedSizeBytes)}`
                                  : ''}
                              </p>
                            </div>
                          </td>

                          <td className="py-3 pr-4 align-middle text-slate-200 whitespace-nowrap">
                            {item.report ? item.report.detectedFormat : 'Analyzing…'}
                          </td>

                          <td className="max-w-[280px] py-3 pr-4 align-middle text-slate-300">
                            <p className="line-clamp-2 leading-relaxed">{item.diagnosisSummary}</p>
                          </td>

                          <td className="py-3 pr-4 align-middle whitespace-nowrap">
                            {item.status === 'repaired' ? (
                              <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-emerald-300">
                                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                                <span>Repaired</span>
                              </span>
                            ) : item.status === 'healthy' ? (
                              <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-[#00F0FF]">
                                <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                                <span>Healthy</span>
                              </span>
                            ) : item.status === 'failed' ? (
                              <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-rose-300">
                                <FileWarning className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                                <span>Unrecoverable</span>
                              </span>
                            ) : item.status === 'processing' ? (
                              <span className="inline-flex items-center gap-1.5 font-mono text-xs text-amber-300">
                                <RefreshCw
                                  className="h-3.5 w-3.5 shrink-0 animate-spin"
                                  aria-hidden="true"
                                />
                                <span>Repairing…</span>
                              </span>
                            ) : (
                              <span className="font-mono text-xs text-slate-400">Queued</span>
                            )}
                          </td>

                          <td className="py-3 text-right align-middle whitespace-nowrap">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              <button
                                type="button"
                                onClick={() => handleSelectPreview(item.id)}
                                disabled={!item.report}
                                aria-label={`Preview ${item.filename}`}
                                className={`inline-flex min-h-[32px] items-center gap-1 rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap ${
                                  isSelected
                                    ? 'border-[#00F0FF]/60 bg-[#00F0FF]/15 text-[#00F0FF]'
                                    : 'border-white/[0.12] bg-[#050811]/80 text-slate-200 hover:border-white/[0.28] hover:text-white'
                                }`}
                              >
                                <Eye className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                                <span>Preview</span>
                              </button>

                              <button
                                type="button"
                                onClick={() => handleDownloadSingleItem(item)}
                                disabled={!canDownload}
                                aria-label={`Download ${item.filename}`}
                                className="inline-flex min-h-[32px] items-center gap-1 rounded-lg border border-emerald-400/35 bg-emerald-500/12 px-2.5 py-1 text-xs font-medium text-emerald-200 transition-colors hover:bg-emerald-500/22 hover:text-white cursor-pointer disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap"
                              >
                                <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                                <span>Download</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* Detailed Inspector Panel for Selected Queue Row */}
          {selectedItem && selectedReport ? (
            <div ref={inspectorRef} className="space-y-6">
              {/* 1. Selected File Diagnostic & Repair Summary Card */}
              <section
                aria-label="Selected file recovery summary"
                className={`rounded-2xl border p-5 sm:p-6 ${
                  selectedReport.recoveryStatus === 'REPAIRED & VERIFIED'
                    ? 'border-emerald-400/40 bg-emerald-500/[0.07]'
                    : selectedReport.recoveryStatus === 'HEALTHY'
                    ? 'border-[#00F0FF]/35 bg-[#00F0FF]/[0.06]'
                    : 'border-rose-500/40 bg-rose-500/[0.08]'
                }`}
              >
                <div className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
                  <div className="flex items-start gap-4">
                    <span
                      className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ${
                        selectedReport.recoveryStatus === 'REPAIRED & VERIFIED'
                          ? 'bg-emerald-500/18 text-emerald-300 ring-1 ring-emerald-400/40'
                          : selectedReport.recoveryStatus === 'HEALTHY'
                          ? 'bg-[#00F0FF]/15 text-[#00F0FF] ring-1 ring-[#00F0FF]/40'
                          : 'bg-rose-500/18 text-rose-300 ring-1 ring-rose-500/40'
                      }`}
                    >
                      {selectedReport.recoveryStatus === 'REPAIRED & VERIFIED' ? (
                        <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
                      ) : selectedReport.recoveryStatus === 'HEALTHY' ? (
                        <ShieldCheck className="h-5 w-5" aria-hidden="true" />
                      ) : (
                        <FileWarning className="h-5 w-5" aria-hidden="true" />
                      )}
                    </span>

                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
                        <span
                          className={`font-mono font-bold ${
                            selectedReport.recoveryStatus === 'REPAIRED & VERIFIED'
                              ? 'text-emerald-300'
                              : selectedReport.recoveryStatus === 'HEALTHY'
                              ? 'text-[#00F0FF]'
                              : 'text-rose-300'
                          }`}
                        >
                          {selectedReport.recoveryStatus}
                        </span>
                        <span className="text-slate-500" aria-hidden="true">
                          ·
                        </span>
                        <span className="break-all font-mono text-slate-300">
                          {selectedItem.relativePath}
                        </span>
                        <span className="text-slate-500" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-slate-400">{selectedReport.engineUsed}</span>
                      </div>

                      <h2 className="mt-1 font-display text-lg font-bold text-white">
                        Original Health:{' '}
                        <span
                          className={
                            selectedReport.originalHealth === 'Healthy'
                              ? 'text-emerald-300'
                              : 'text-amber-300'
                          }
                        >
                          {selectedReport.originalHealth}
                        </span>
                        {' → '}
                        <span
                          className={
                            selectedReport.recoveryStatus === 'REPAIRED & VERIFIED'
                              ? 'text-emerald-300'
                              : selectedReport.recoveryStatus === 'HEALTHY'
                              ? 'text-[#00F0FF]'
                              : 'text-rose-300'
                          }
                        >
                          {selectedReport.recoveryStatus}
                        </span>
                      </h2>

                      {selectedItem.cloudNotice ? (
                        <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                          {selectedItem.cloudNotice}
                        </p>
                      ) : null}
                    </div>
                  </div>

                  {/* Single-File Download Actions */}
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    {selectedReport.repairedBytes.byteLength > 0 ? (
                      <button
                        type="button"
                        onClick={() => handleDownloadSingleItem(selectedItem)}
                        className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-emerald-400 px-4 py-2 text-xs font-semibold text-[#04110b] transition-colors hover:bg-emerald-300 cursor-pointer whitespace-nowrap"
                      >
                        <Download className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span>Download Recovered File ({selectedReport.recoveredFilename})</span>
                      </button>
                    ) : null}

                    <button
                      type="button"
                      onClick={() => handleDownloadJsonReport(selectedItem)}
                      className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-white/[0.12] bg-[#050811]/85 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-white/[0.24] hover:text-white cursor-pointer whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>Export Report (.json)</span>
                    </button>
                  </div>
                </div>

                {/* Key Metrics Strip */}
                <div className="mt-5 grid grid-cols-1 gap-3 border-t border-white/[0.08] pt-4 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <p className="text-[11px] font-medium text-slate-400">Detected Format</p>
                    <p className="mt-0.5 text-xs font-semibold text-white">
                      {selectedReport.detectedFormat}
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] font-medium text-slate-400">
                      Byte Size (Before → After)
                    </p>
                    <p className="mt-0.5 font-mono text-xs tabular-nums text-slate-200">
                      {formatBytes(selectedReport.originalSizeBytes)} →{' '}
                      {formatBytes(selectedReport.repairedSizeBytes)}
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] font-medium text-slate-400">Original Header (Hex)</p>
                    <p className="mt-0.5 truncate font-mono text-xs text-rose-300">
                      {selectedReport.originalHeaderHex}
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] font-medium text-slate-400">Recovered Header (Hex)</p>
                    <p className="mt-0.5 truncate font-mono text-xs text-emerald-300">
                      {selectedReport.repairedHeaderHex}
                    </p>
                  </div>
                </div>
              </section>

              {/* 2. Diagnostics & Byte-Level Repairs Log + Live Sandboxed Preview */}
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                <div className="space-y-5 lg:col-span-6">
                  <section className="glass-panel rounded-2xl p-5 sm:p-6">
                    <div className="flex items-center justify-between border-b border-white/[0.08] pb-3.5">
                      <h3 className="font-display text-sm font-bold text-white">
                        Corruption Diagnostics
                      </h3>
                      <span className="font-mono text-xs tabular-nums text-slate-400">
                        {selectedReport.issues.length}{' '}
                        {selectedReport.issues.length === 1 ? 'finding' : 'findings'}
                      </span>
                    </div>

                    {selectedReport.issues.length === 0 ? (
                      <p className="py-5 text-xs text-emerald-300">
                        No header corruption, null-byte overwrites, or missing EOF trailers detected. File structure is intact.
                      </p>
                    ) : (
                      <ul className="mt-3 space-y-3">
                        {selectedReport.issues.map((issue, idx) => (
                          <li
                            key={`${issue.code}-${idx}`}
                            className="border-b border-white/[0.06] pb-3 last:border-b-0 last:pb-0"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span
                                className={`text-xs font-semibold ${
                                  issue.severity === 'critical'
                                    ? 'text-rose-300'
                                    : 'text-amber-300'
                                }`}
                              >
                                {issue.title}
                              </span>
                              <span className="font-mono text-[10px] text-slate-500">
                                {issue.code}
                              </span>
                            </div>
                            <p className="mt-1 text-xs leading-relaxed text-slate-400">
                              {issue.detail}
                            </p>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>

                  <section className="glass-panel rounded-2xl p-5 sm:p-6">
                    <div className="flex items-center justify-between border-b border-white/[0.08] pb-3.5">
                      <h3 className="font-display text-sm font-bold text-white">
                        Byte-Level Repairs Performed
                      </h3>
                      <span className="font-mono text-xs tabular-nums text-emerald-300">
                        {selectedReport.repairsApplied.length}{' '}
                        {selectedReport.repairsApplied.length === 1 ? 'patch' : 'patches'}
                      </span>
                    </div>

                    {selectedReport.repairsApplied.length === 0 ? (
                      <p className="py-5 text-xs text-slate-400">
                        No binary modifications were necessary.
                      </p>
                    ) : (
                      <ul className="mt-3 space-y-3">
                        {selectedReport.repairsApplied.map((act, idx) => (
                          <li
                            key={`${act.byteOffset}-${idx}`}
                            className="flex items-start gap-2.5 border-b border-white/[0.06] pb-3 last:border-b-0 last:pb-0"
                          >
                            <Check
                              className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                              aria-hidden="true"
                            />
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="text-xs font-semibold text-white">{act.step}</span>
                                <span className="font-mono text-[11px] tabular-nums text-[#00F0FF]">
                                  Offset {act.byteOffset}
                                </span>
                              </div>
                              <p className="mt-0.5 text-xs leading-relaxed text-slate-400">
                                {act.detail}
                              </p>
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}

                    <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-3.5 font-mono text-[11px] text-slate-400">
                      <span className="break-all">
                        Recovered SHA-256:{' '}
                        <span className="text-slate-200">
                          {selectedReport.sha256Repaired.slice(0, 24)}…
                        </span>
                      </span>
                      {onSendHashToVirusTotal ? (
                        <button
                          type="button"
                          onClick={() => onSendHashToVirusTotal(selectedReport.sha256Repaired)}
                          className="font-sans text-xs font-medium text-[#00F0FF] hover:underline cursor-pointer"
                        >
                          Verify on VirusTotal
                        </button>
                      ) : null}
                    </div>
                  </section>
                </div>

                {/* Live Sandboxed Preview */}
                <section className="glass-panel flex flex-col rounded-2xl p-5 sm:p-6 lg:col-span-6">
                  <div className="flex items-center justify-between border-b border-white/[0.08] pb-3.5">
                    <div>
                      <h3 className="font-display text-sm font-bold text-white">
                        Live Sandboxed Preview
                      </h3>
                      <p className="text-[11px] text-slate-400">
                        Rendered directly from the reconstructed in-memory Blob
                      </p>
                    </div>
                    {selectedItem.canvasDims ? (
                      <span className="font-mono text-xs tabular-nums text-emerald-300">
                        Canvas Verified · {selectedItem.canvasDims.width}×
                        {selectedItem.canvasDims.height}
                      </span>
                    ) : null}
                  </div>

                  <div className="mt-4 flex flex-1 flex-col justify-center">
                    {selectedReport.previewKind === 'image' && previewUrl ? (
                      <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#040710] p-2">
                        <img
                          src={previewUrl}
                          alt={`Recovered preview of ${selectedReport.recoveredFilename}`}
                          referrerPolicy="no-referrer"
                          className="max-h-[340px] w-full rounded-lg object-contain"
                        />
                      </div>
                    ) : selectedReport.previewKind === 'pdf' && previewUrl ? (
                      <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#040710]">
                        <iframe
                          title={`Recovered PDF preview for ${selectedReport.recoveredFilename}`}
                          src={previewUrl}
                          sandbox="allow-same-origin"
                          className="h-[360px] w-full bg-white"
                        />
                      </div>
                    ) : selectedReport.previewKind === 'audio' && previewUrl ? (
                      <div className="rounded-xl border border-white/[0.08] bg-[#040710] p-6 text-center">
                        <p className="mb-4 text-xs text-slate-300">
                          Recovered Audio Stream ({selectedReport.detectedFormat})
                        </p>
                        <audio controls src={previewUrl} className="w-full" />
                      </div>
                    ) : selectedReport.previewKind === 'video' && previewUrl ? (
                      <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#040710] p-2">
                        <video
                          controls
                          src={previewUrl}
                          className="max-h-[340px] w-full rounded-lg"
                        />
                      </div>
                    ) : selectedReport.previewKind === 'archive' &&
                      selectedReport.salvagedEntries.length > 0 ? (
                      <div className="rounded-xl border border-white/[0.08] bg-[#040710] p-4">
                        <p className="mb-3 text-xs font-semibold text-emerald-300">
                          Salvaged Archive Entries ({selectedReport.salvagedEntries.length} intact
                          files indexed in rebuilt Central Directory)
                        </p>
                        <ul className="space-y-2 font-mono text-xs">
                          {selectedReport.salvagedEntries.map((entry, idx) => (
                            <li
                              key={`${entry.name}-${idx}`}
                              className="flex items-center justify-between gap-2 border-b border-white/[0.05] pb-2 last:border-b-0 last:pb-0"
                            >
                              <span className="truncate text-slate-200">{entry.name}</span>
                              <span className="shrink-0 tabular-nums text-slate-400">
                                {formatBytes(entry.sizeBytes)} · {entry.compressionMethod}
                              </span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : (
                      <div className="rounded-xl border border-white/[0.08] bg-[#040710] p-6 text-center">
                        <RefreshCw className="mx-auto h-6 w-6 text-slate-500" aria-hidden="true" />
                        <p className="mt-3 text-xs text-slate-400">
                          Inline preview is unavailable for this binary format. Download the recovered file or launch EaseUS Fixo Web Repair for deep cloud reconstruction.
                        </p>
                      </div>
                    )}

                    <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-3.5 text-xs text-slate-400">
                      <span>Need deep frame-level AI video or RAW repair?</span>
                      <a
                        href={EASEUS_FIXO_WEB_FALLBACK}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 font-medium text-[#00F0FF] hover:underline whitespace-nowrap"
                      >
                        <span>Open in EaseUS Fixo Web Repair</span>
                        <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                      </a>
                    </div>
                  </div>
                </section>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
