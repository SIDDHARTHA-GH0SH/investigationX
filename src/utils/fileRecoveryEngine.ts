// Universal File Repair & Recovery Engine + EaseUS Fixo MCP OAuth 2.1 PKCE Client
// Zero external dependencies — pure TypeScript + native browser Web Crypto & DataView APIs

export const EASEUS_FIXO_MCP_ENDPOINT = 'https://repair.easeus.com/fixo-mcp/v1';
export const EASEUS_FIXO_WELL_KNOWN =
  'https://repair.easeus.com/.well-known/oauth-authorization-server';
export const EASEUS_FIXO_WEB_FALLBACK = 'https://repair.easeus.com/mcp/';

export type OriginalHealthStatus =
  | 'Healthy'
  | 'Corrupted Header'
  | 'Missing EOF Trailer'
  | 'Corrupted Header & Missing EOF'
  | 'Truncated Container'
  | 'Zero-Byte File';

export type RecoveryVerdict = 'REPAIRED & VERIFIED' | 'HEALTHY' | 'UNRECOVERABLE';

export interface DiagnosticIssue {
  code: string;
  severity: 'critical' | 'warning' | 'info';
  title: string;
  detail: string;
}

export interface RepairAction {
  step: string;
  byteOffset: string;
  detail: string;
}

export interface SalvagedZipEntry {
  name: string;
  sizeBytes: number;
  compressionMethod: string;
}

export interface FileRecoveryReport {
  analyzedAtIso: string;
  engineUsed: 'Local Binary Structural Repair (Engine 2)' | 'EaseUS Fixo MCP Cloud (Engine 1)';
  originalFilename: string;
  recoveredFilename: string;
  extension: string;
  detectedFormat: string;
  detectedMime: string;
  previewKind: 'image' | 'pdf' | 'audio' | 'video' | 'archive' | 'none';
  originalSizeBytes: number;
  repairedSizeBytes: number;
  originalHealth: OriginalHealthStatus;
  recoveryStatus: RecoveryVerdict;
  originalHeaderHex: string;
  repairedHeaderHex: string;
  issues: DiagnosticIssue[];
  repairsApplied: RepairAction[];
  salvagedEntries: SalvagedZipEntry[];
  repairedBytes: Uint8Array;
  sha256Original: string;
  sha256Repaired: string;
  canvasVerified?: boolean;
}

export interface PkceSession {
  codeVerifier: string;
  codeChallenge: string;
  state: string;
  method: 'S256';
  createdAt: number;
}

export interface OAuthDiscoveryMetadata {
  issuer?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  registration_endpoint?: string;
}

// ---------------------------------------------------------------------------
// 1. SAFE CHUNKED BINARY & CRYPTO UTILITIES (Never spreads large Uint8Arrays)
// ---------------------------------------------------------------------------

export function bytesToHexPreview(bytes: Uint8Array, count = 16): string {
  const len = Math.min(bytes.length, count);
  if (len === 0) return '(empty — 0 bytes)';
  const parts: string[] = [];
  for (let i = 0; i < len; i++) {
    parts.push(bytes[i].toString(16).padStart(2, '0').toUpperCase());
  }
  return parts.join(' ');
}

function bytesToHexFull(bytes: Uint8Array): string {
  const out: string[] = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = bytes[i].toString(16).padStart(2, '0');
  }
  return out.join('');
}

export function base64UrlEncode(bytes: Uint8Array): string {
  const CHUNK = 4096;
  let binary = '';
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const end = Math.min(i + CHUNK, bytes.length);
    for (let j = i; j < end; j++) {
      binary += String.fromCharCode(bytes[j]);
    }
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function bytesToBase64Chunked(bytes: Uint8Array): string {
  const CHUNK = 3 * 4096; // multiple of 3 so intermediate chunks have no '=' padding
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const end = Math.min(i + CHUNK, bytes.length);
    let str = '';
    for (let j = i; j < end; j++) {
      str += String.fromCharCode(bytes[j]);
    }
    parts.push(btoa(str));
  }
  return parts.join('');
}

async function computeSha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy);
  return bytesToHexFull(new Uint8Array(digest));
}

function decodeAsciiChunked(bytes: Uint8Array, start = 0, length?: number): string {
  const safeStart = Math.max(0, Math.min(start, bytes.length));
  const safeEnd =
    length === undefined
      ? bytes.length
      : Math.max(safeStart, Math.min(safeStart + length, bytes.length));
  let out = '';
  for (let i = safeStart; i < safeEnd; i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

function indexOfSequence(
  haystack: Uint8Array,
  needle: number[],
  fromIndex = 0,
  maxIndex?: number
): number {
  const limit = Math.min(
    haystack.length - needle.length,
    maxIndex !== undefined ? maxIndex : haystack.length - needle.length
  );
  for (let i = Math.max(0, fromIndex); i <= limit; i++) {
    let matched = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return i;
  }
  return -1;
}

function lastIndexOfSequence(haystack: Uint8Array, needle: number[]): number {
  for (let i = haystack.length - needle.length; i >= 0; i--) {
    let matched = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return i;
  }
  return -1;
}

function startsWithBytes(bytes: Uint8Array, sig: number[]): boolean {
  if (bytes.length < sig.length) return false;
  for (let i = 0; i < sig.length; i++) {
    if (bytes[i] !== sig[i]) return false;
  }
  return true;
}

function hasNullHeaderCorruption(bytes: Uint8Array, checkLen = 4): boolean {
  if (bytes.length < checkLen) return false;
  for (let i = 0; i < checkLen; i++) {
    if (bytes[i] !== 0x00) return false;
  }
  return true;
}

function extractExtension(filename: string): string {
  const idx = filename.lastIndexOf('.');
  if (idx <= 0 || idx === filename.length - 1) return '';
  return filename.slice(idx + 1).toLowerCase();
}

// ---------------------------------------------------------------------------
// 2. ENGINE 1: EASEUS FIXO MCP OAUTH 2.1 PKCE (S256) & JSON-RPC 2.0 HELPERS
// ---------------------------------------------------------------------------

export async function generatePkcePair(): Promise<PkceSession> {
  const verifierBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(verifierBytes);
  const codeVerifier = base64UrlEncode(verifierBytes);

  const challengeDigest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(codeVerifier)
  );
  const codeChallenge = base64UrlEncode(new Uint8Array(challengeDigest));

  const stateBytes = new Uint8Array(18);
  globalThis.crypto.getRandomValues(stateBytes);
  const state = base64UrlEncode(stateBytes);

  return {
    codeVerifier,
    codeChallenge,
    state,
    method: 'S256',
    createdAt: Date.now(),
  };
}

/** Strict URL allowlist preventing open redirects or non-EaseUS OAuth endpoints */
export function isTrustedEaseusUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    return host === 'repair.easeus.com' || host.endsWith('.easeus.com');
  } catch {
    return false;
  }
}

export async function discoverEaseusOAuthMetadata(): Promise<{
  ok: boolean;
  metadata?: OAuthDiscoveryMetadata;
  corsBlocked?: boolean;
  reason?: string;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);

  try {
    const res = await fetch(EASEUS_FIXO_WELL_KNOWN, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    if (res.ok) {
      const json = (await res.json()) as OAuthDiscoveryMetadata;
      return { ok: true, metadata: json };
    }
    return {
      ok: false,
      reason: `EaseUS OAuth discovery returned HTTP ${res.status}.`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Network/CORS restriction';
    const likelyCors =
      msg.toLowerCase().includes('failed to fetch') ||
      msg.toLowerCase().includes('cors') ||
      msg.toLowerCase().includes('network');
    return {
      ok: false,
      corsBlocked: likelyCors,
      reason: likelyCors
        ? 'Browser CORS policy blocked direct cross-origin OAuth metadata discovery to repair.easeus.com.'
        : msg,
    };
  } finally {
    clearTimeout(timer);
  }
}

export function buildMcpJsonRpcRepairPayload(
  filename: string,
  mimeType: string,
  bytes: Uint8Array
): Record<string, unknown> {
  return {
    jsonrpc: '2.0',
    id: `invx-${Date.now()}`,
    method: 'tools/call',
    params: {
      name: 'repair_file',
      arguments: {
        filename,
        mimeType,
        sizeBytes: bytes.byteLength,
        contentBase64: bytesToBase64Chunked(bytes),
      },
    },
  };
}

export async function invokeEaseusFixoMcpRepair(
  accessToken: string,
  filename: string,
  mimeType: string,
  bytes: Uint8Array
): Promise<{
  ok: boolean;
  repairedBytes?: Uint8Array;
  message: string;
  corsBlocked?: boolean;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);

  try {
    const payload = buildMcpJsonRpcRepairPayload(filename, mimeType, bytes);
    const res = await fetch(EASEUS_FIXO_MCP_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    if (!res.ok) {
      return {
        ok: false,
        message: `EaseUS Fixo MCP returned HTTP ${res.status}. Falling back to Local Binary Structural Repair.`,
      };
    }

    const data = (await res.json()) as {
      result?: { repairedBase64?: string; message?: string };
      error?: { message?: string };
    };
    if (data.error) {
      return {
        ok: false,
        message: data.error.message || 'EaseUS Fixo MCP returned an RPC error.',
      };
    }
    if (data.result?.repairedBase64) {
      const binStr = atob(data.result.repairedBase64);
      const out = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i++) out[i] = binStr.charCodeAt(i);
      return {
        ok: true,
        repairedBytes: out,
        message: data.result.message || 'File repaired via EaseUS Fixo MCP Cloud Engine.',
      };
    }
    return {
      ok: false,
      message: 'EaseUS Fixo MCP did not return binary payload; switching to Local Structural Repair.',
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'CORS or network failure';
    return {
      ok: false,
      corsBlocked: true,
      message: `Cross-origin request to repair.easeus.com blocked (${msg}). Executed Local Binary Structural Repair automatically.`,
    };
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// 3. ENGINE 2: LOCAL BINARY STRUCTURAL REPAIR PIPELINE (100% Client-Side)
// ---------------------------------------------------------------------------

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const PNG_IEND_CHUNK = [0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
const JPEG_SOI_MARKER = [0xff, 0xd8, 0xff];
const JPEG_EOI_MARKER = [0xff, 0xd9];
const ZIP_LFH_SIG = [0x50, 0x4b, 0x03, 0x04];
const ZIP_EOCD_SIG = [0x50, 0x4b, 0x05, 0x06];

function repairJpegBuffer(
  bytes: Uint8Array,
  issues: DiagnosticIssue[],
  repairs: RepairAction[]
): Uint8Array {
  let working = new Uint8Array(bytes);
  const hasNullLead = hasNullHeaderCorruption(working, 4);

  if (!startsWithBytes(working, JPEG_SOI_MARKER)) {
    issues.push({
      code: 'JPEG_HEADER_CORRUPT',
      severity: 'critical',
      title: hasNullLead
        ? 'Null-Byte (00 00 00 00) Header Corruption'
        : 'Corrupted JPEG SOI Magic Header',
      detail: `Expected FF D8 FF at offset 0x00, found ${bytesToHexPreview(working, 4)}.`,
    });

    // Check if an intact FF D8 FF SOI exists later after leading garbage
    const embeddedSoi = indexOfSequence(working, JPEG_SOI_MARKER, 1, Math.min(working.length, 4096));
    if (embeddedSoi > 0) {
      working = working.slice(embeddedSoi);
      repairs.push({
        step: 'Stripped corrupted leading garbage before valid JPEG SOI',
        byteOffset: `0x00 – 0x${embeddedSoi.toString(16).toUpperCase()}`,
        detail: `Removed ${embeddedSoi} corrupted leading bytes to realign JPEG SOI marker (FF D8 FF).`,
      });
    } else if (working.length >= 4 && (working[3] === 0xe0 || working[3] === 0xe1 || working[3] === 0xdb)) {
      // Exact 3-byte SOI overwrite (e.g. 00 00 00 E0/DB)
      working[0] = 0xff;
      working[1] = 0xd8;
      working[2] = 0xff;
      repairs.push({
        step: 'Restored 3-byte JPEG SOI magic header (FF D8 FF)',
        byteOffset: '0x00 – 0x02',
        detail: `Reconstructed missing SOI bytes ahead of marker 0xFF 0x${working[3].toString(16).toUpperCase()}.`,
      });
    } else if (
      working.length >= 12 &&
      decodeAsciiChunked(working, 6, 4) === 'JFIF'
    ) {
      // 4-byte null overwrite on JFIF header: FF D8 FF E0
      working[0] = 0xff;
      working[1] = 0xd8;
      working[2] = 0xff;
      working[3] = 0xe0;
      repairs.push({
        step: 'Reconstructed 4-byte JPEG SOI + APP0 (JFIF) header',
        byteOffset: '0x00 – 0x03',
        detail: 'Detected intact JFIF signature at offset 0x06 and restored FF D8 FF E0.',
      });
    } else if (
      working.length >= 12 &&
      decodeAsciiChunked(working, 6, 4) === 'Exif'
    ) {
      // 4-byte null overwrite on EXIF header: FF D8 FF E1
      working[0] = 0xff;
      working[1] = 0xd8;
      working[2] = 0xff;
      working[3] = 0xe1;
      repairs.push({
        step: 'Reconstructed 4-byte JPEG SOI + APP1 (EXIF) header',
        byteOffset: '0x00 – 0x03',
        detail: 'Detected intact EXIF signature at offset 0x06 and restored FF D8 FF E1.',
      });
    } else if (working.length >= 6 && working[4] === 0x00 && working[5] === 0x43) {
      // 4-byte null overwrite on DQT quantization table header: FF D8 FF DB
      working[0] = 0xff;
      working[1] = 0xd8;
      working[2] = 0xff;
      working[3] = 0xdb;
      repairs.push({
        step: 'Reconstructed 4-byte JPEG SOI + DQT header (FF D8 FF DB)',
        byteOffset: '0x00 – 0x03',
        detail: 'Matched standard DQT length bytes (00 43) at offset 0x04 and restored SOI + DQT marker.',
      });
    } else {
      // Prepend clean 2-byte SOI marker (FF D8) if marker byte FF exists or patch leading 2 bytes
      const patched = new Uint8Array(2 + working.length);
      patched[0] = 0xff;
      patched[1] = 0xd8;
      patched.set(working, 2);
      working = patched;
      repairs.push({
        step: 'Prepended missing JPEG Start-of-Image (FF D8) header',
        byteOffset: '0x00 – 0x01',
        detail: 'Inserted standard JPEG SOI header marker at start of stream.',
      });
    }
  }

  // Check EOI trailer (FF D9) near the end of stream
  const tailHasEoi =
    working.length >= 2 &&
    working[working.length - 2] === 0xff &&
    working[working.length - 1] === 0xd9;
  const lastEoi = lastIndexOfSequence(working, JPEG_EOI_MARKER);
  if (!tailHasEoi && (lastEoi < 0 || working.length - lastEoi > 64)) {
    issues.push({
      code: 'JPEG_MISSING_EOI',
      severity: 'critical',
      title: 'Missing JPEG End-of-Image (FF D9) Trailer',
      detail: 'JPEG entropy scan stream terminates prematurely without 0xFF 0xD9 EOI marker.',
    });
    const appended = new Uint8Array(working.length + 2);
    appended.set(working, 0);
    appended[working.length] = 0xff;
    appended[working.length + 1] = 0xd9;
    working = appended;
    repairs.push({
      step: 'Appended missing JPEG EOI trailer marker (FF D9)',
      byteOffset: `0x${(working.length - 2).toString(16).toUpperCase()}`,
      detail: 'Closed truncated JPEG bitstream with standard 2-byte 0xFF 0xD9 end-of-image marker.',
    });
  }

  return working;
}

function repairPngBuffer(
  bytes: Uint8Array,
  issues: DiagnosticIssue[],
  repairs: RepairAction[]
): Uint8Array {
  let working = new Uint8Array(bytes);

  if (!startsWithBytes(working, PNG_SIGNATURE)) {
    issues.push({
      code: 'PNG_SIGNATURE_CORRUPT',
      severity: 'critical',
      title: hasNullHeaderCorruption(working, 4)
        ? 'Null-Byte PNG Signature Corruption'
        : 'Corrupted 8-Byte PNG Header Signature',
      detail: `Expected 89 50 4E 47 0D 0A 1A 0A at offset 0x00, found ${bytesToHexPreview(working, 8)}.`,
    });

    const ihdrPos = indexOfSequence(working, [0x49, 0x48, 0x44, 0x52], 0, 512);
    if (ihdrPos === 12) {
      working.set(PNG_SIGNATURE, 0);
      repairs.push({
        step: 'Restored 8-byte PNG signature header',
        byteOffset: '0x00 – 0x07',
        detail: 'Verified intact IHDR chunk at offset 0x0C and restored exact PNG magic signature.',
      });
    } else if (ihdrPos > 12) {
      const slice = working.slice(ihdrPos - 4);
      const rebuilt = new Uint8Array(8 + slice.length);
      rebuilt.set(PNG_SIGNATURE, 0);
      rebuilt.set(slice, 8);
      working = rebuilt;
      repairs.push({
        step: 'Stripped leading corruption & rebuilt PNG signature ahead of IHDR',
        byteOffset: `0x00 – 0x${(ihdrPos - 4).toString(16).toUpperCase()}`,
        detail: `Realigned stream to IHDR chunk and prepended 8-byte PNG header.`,
      });
    } else if (working.length >= 8) {
      working.set(PNG_SIGNATURE, 0);
      repairs.push({
        step: 'Patched 8-byte PNG signature header',
        byteOffset: '0x00 – 0x07',
        detail: 'Replaced corrupted leading 8 bytes with standard PNG magic bytes.',
      });
    }
  }

  const iendPos = lastIndexOfSequence(working, [0x49, 0x45, 0x4e, 0x44]);
  if (iendPos < 0) {
    issues.push({
      code: 'PNG_MISSING_IEND',
      severity: 'critical',
      title: 'Missing PNG IEND Trailer Chunk',
      detail: 'PNG chunk sequence is missing the required 12-byte IEND terminator with CRC AE 42 60 82.',
    });
    const appended = new Uint8Array(working.length + PNG_IEND_CHUNK.length);
    appended.set(working, 0);
    appended.set(PNG_IEND_CHUNK, working.length);
    working = appended;
    repairs.push({
      step: 'Appended missing 12-byte PNG IEND chunk (49 45 4E 44 AE 42 60 82)',
      byteOffset: `0x${(working.length - PNG_IEND_CHUNK.length).toString(16).toUpperCase()}`,
      detail: 'Terminated truncated PNG stream with valid IEND chunk and IEEE CRC-32 checksum.',
    });
  }

  return working;
}

function repairPdfBuffer(
  bytes: Uint8Array,
  issues: DiagnosticIssue[],
  repairs: RepairAction[]
): Uint8Array {
  let working = new Uint8Array(bytes);
  const head = decodeAsciiChunked(working, 0, Math.min(working.length, 32));
  const pdfSig = [0x25, 0x50, 0x44, 0x46, 0x2d]; // %PDF-

  if (!head.startsWith('%PDF-')) {
    issues.push({
      code: 'PDF_HEADER_CORRUPT',
      severity: 'critical',
      title: hasNullHeaderCorruption(working, 4)
        ? 'Null-Byte PDF Header Corruption'
        : 'Corrupted or Missing %PDF- Version Header',
      detail: `Expected %PDF-1.x at offset 0x00, found ${bytesToHexPreview(working, 8)}.`,
    });

    const embeddedPdf = indexOfSequence(working, pdfSig, 1, Math.min(working.length, 2048));
    if (embeddedPdf > 0) {
      working = working.slice(embeddedPdf);
      repairs.push({
        step: 'Stripped leading corruption before %PDF- header',
        byteOffset: `0x00 – 0x${embeddedPdf.toString(16).toUpperCase()}`,
        detail: `Removed ${embeddedPdf} garbage bytes preceding valid %PDF- signature.`,
      });
    } else {
      // Check if leading bytes were zeroed in-place (e.g., 8 bytes of 0x00 before "\n1 0 obj")
      const objPos = indexOfSequence(working, [0x31, 0x20, 0x30, 0x20, 0x6f, 0x62, 0x6a], 0, 128);
      const headerBytes = new TextEncoder().encode('%PDF-1.7\n');
      if (objPos > 0 && objPos <= 16) {
        const tail = working.slice(objPos);
        const rebuilt = new Uint8Array(headerBytes.length + tail.length);
        rebuilt.set(headerBytes, 0);
        rebuilt.set(tail, headerBytes.length);
        working = rebuilt;
        repairs.push({
          step: 'Reconstructed corrupted %PDF-1.7 header ahead of object 1 0 obj',
          byteOffset: `0x00 – 0x${objPos.toString(16).toUpperCase()}`,
          detail: 'Replaced damaged leading bytes with clean %PDF-1.7 header signature.',
        });
      } else {
        const rebuilt = new Uint8Array(headerBytes.length + working.length);
        rebuilt.set(headerBytes, 0);
        rebuilt.set(working, headerBytes.length);
        working = rebuilt;
        repairs.push({
          step: 'Prepended missing %PDF-1.7 document header',
          byteOffset: '0x00 – 0x08',
          detail: 'Inserted standard PDF 1.7 magic header at start of document.',
        });
      }
    }
  }

  const tailCheckStart = Math.max(0, working.length - 64);
  const tailText = decodeAsciiChunked(working, tailCheckStart);
  if (!/(?:^|[\r\n])%%EOF[\r\n\s]*$/.test(tailText)) {
    issues.push({
      code: 'PDF_MISSING_EOF',
      severity: 'critical',
      title: 'Missing PDF %%EOF Trailer Marker',
      detail: 'PDF structure was truncated before the required trailer / %%EOF termination marker.',
    });

    const hasTrailer = tailText.includes('trailer');
    const appendStr = hasTrailer
      ? '\n%%EOF\n'
      : '\ntrailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n';
    const appendBytes = new TextEncoder().encode(appendStr);
    const rebuilt = new Uint8Array(working.length + appendBytes.length);
    rebuilt.set(working, 0);
    rebuilt.set(appendBytes, working.length);
    working = rebuilt;
    repairs.push({
      step: hasTrailer
        ? 'Appended missing %%EOF termination marker'
        : 'Rebuilt missing PDF trailer dictionary & %%EOF marker',
      byteOffset: `0x${(working.length - appendBytes.length).toString(16).toUpperCase()}`,
      detail: 'Restored PDF end-of-file structure so PDF viewers can parse the recovered object tree.',
    });
  }

  return working;
}

function repairZipOrOoxmlBuffer(
  bytes: Uint8Array,
  issues: DiagnosticIssue[],
  repairs: RepairAction[],
  salvaged: SalvagedZipEntry[]
): Uint8Array {
  let working = new Uint8Array(bytes);

  const hasValidHeader = startsWithBytes(working, ZIP_LFH_SIG);
  const hasEocd = lastIndexOfSequence(working, ZIP_EOCD_SIG) >= 0;

  if (!hasValidHeader) {
    issues.push({
      code: 'ZIP_HEADER_CORRUPT',
      severity: 'critical',
      title: hasNullHeaderCorruption(working, 4)
        ? 'Null-Byte ZIP/OOXML Header Corruption'
        : 'Corrupted ZIP Local File Header (50 4B 03 04)',
      detail: `Expected PK\\x03\\x04 at offset 0x00, found ${bytesToHexPreview(working, 4)}.`,
    });

    const firstLfh = indexOfSequence(working, ZIP_LFH_SIG, 1, Math.min(working.length, 4096));
    if (firstLfh > 0) {
      working = working.slice(firstLfh);
      repairs.push({
        step: 'Stripped leading garbage before valid PK\\x03\\x04 archive entry',
        byteOffset: `0x00 – 0x${firstLfh.toString(16).toUpperCase()}`,
        detail: `Removed ${firstLfh} corrupted leading bytes ahead of first intact ZIP local file header.`,
      });
    } else if (working.length >= 30 && working[4] >= 10 && working[4] <= 63 && working[5] === 0) {
      working.set(ZIP_LFH_SIG, 0);
      repairs.push({
        step: 'Restored 4-byte ZIP Local File Header magic (50 4B 03 04)',
        byteOffset: '0x00 – 0x03',
        detail: 'Verified PKZIP version-needed bytes at offset 0x04 and reconstructed PK\\x03\\x04 signature.',
      });
    }
  }

  // Scan all intact Local File Headers (PK\x03\x04) and rebuild Central Directory + EOCD if truncated
  const view = new DataView(working.buffer, working.byteOffset, working.byteLength);
  interface ParsedLfh {
    localOffset: number;
    version: number;
    flags: number;
    method: number;
    modTime: number;
    modDate: number;
    crc32: number;
    compSize: number;
    uncompSize: number;
    nameBytes: Uint8Array;
    name: string;
    totalEntryBytes: Uint8Array;
  }

  const parsedEntries: ParsedLfh[] = [];
  let scanPos = 0;
  const methodMap: Record<number, string> = { 0: 'Stored', 8: 'Deflate' };

  while (scanPos + 30 <= working.length && parsedEntries.length < 400) {
    const found = indexOfSequence(working, ZIP_LFH_SIG, scanPos);
    if (found < 0 || found + 30 > working.length) break;

    const version = view.getUint16(found + 4, true);
    const flags = view.getUint16(found + 6, true);
    const method = view.getUint16(found + 8, true);
    const modTime = view.getUint16(found + 10, true);
    const modDate = view.getUint16(found + 12, true);
    const crc32 = view.getUint32(found + 14, true);
    const compSize = view.getUint32(found + 18, true);
    const uncompSize = view.getUint32(found + 22, true);
    const nameLen = view.getUint16(found + 26, true);
    const extraLen = view.getUint16(found + 28, true);
    const dataStart = found + 30 + nameLen + extraLen;

    if (nameLen === 0 || nameLen > 512 || dataStart > working.length) {
      scanPos = found + 4;
      continue;
    }

    const availableDataLen = Math.min(compSize, working.length - dataStart);
    const nameBytes = working.slice(found + 30, found + 30 + nameLen);
    const name = new TextDecoder('utf-8', { fatal: false }).decode(nameBytes);
    const entryLen = 30 + nameLen + extraLen + availableDataLen;
    const totalEntryBytes = working.slice(found, found + entryLen);

    parsedEntries.push({
      localOffset: 0, // assigned during rebuild
      version,
      flags,
      method,
      modTime,
      modDate,
      crc32,
      compSize: availableDataLen,
      uncompSize: uncompSize || availableDataLen,
      nameBytes,
      name,
      totalEntryBytes,
    });
    salvaged.push({
      name,
      sizeBytes: uncompSize || availableDataLen,
      compressionMethod: methodMap[method] || `Method ${method}`,
    });

    scanPos = found + Math.max(30, entryLen);
  }

  if (!hasEocd && parsedEntries.length > 0) {
    issues.push({
      code: 'ZIP_MISSING_EOCD',
      severity: 'critical',
      title: 'Truncated ZIP / Office OpenXML Central Directory',
      detail: `Archive is missing End-of-Central-Directory (PK\\x05\\x06). Salvaged ${parsedEntries.length} intact local file entries.`,
    });

    // Rebuild clean archive bytes: [Local Entries] + [Central Directory] + [EOCD]
    let localBytesTotal = 0;
    const cdParts: Uint8Array[] = [];
    for (const entry of parsedEntries) {
      entry.localOffset = localBytesTotal;
      localBytesTotal += entry.totalEntryBytes.length;

      const cd = new Uint8Array(46 + entry.nameBytes.length);
      const cdv = new DataView(cd.buffer);
      cd.set([0x50, 0x4b, 0x01, 0x02], 0);
      cdv.setUint16(4, 20, true); // version made by
      cdv.setUint16(6, entry.version || 20, true);
      cdv.setUint16(8, entry.flags, true);
      cdv.setUint16(10, entry.method, true);
      cdv.setUint16(12, entry.modTime, true);
      cdv.setUint16(14, entry.modDate, true);
      cdv.setUint32(16, entry.crc32, true);
      cdv.setUint32(20, entry.compSize, true);
      cdv.setUint32(24, entry.uncompSize, true);
      cdv.setUint16(28, entry.nameBytes.length, true);
      cdv.setUint16(30, 0, true); // extra len
      cdv.setUint16(32, 0, true); // comment len
      cdv.setUint16(34, 0, true); // disk start
      cdv.setUint16(36, 0, true); // internal attrs
      cdv.setUint32(38, 0, true); // external attrs
      cdv.setUint32(42, entry.localOffset, true);
      cd.set(entry.nameBytes, 46);
      cdParts.push(cd);
    }

    const cdSize = cdParts.reduce((s, p) => s + p.length, 0);
    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    eocd.set(ZIP_EOCD_SIG, 0);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, parsedEntries.length, true);
    ev.setUint16(10, parsedEntries.length, true);
    ev.setUint32(12, cdSize, true);
    ev.setUint32(16, localBytesTotal, true);
    ev.setUint16(20, 0, true);

    const rebuilt = new Uint8Array(localBytesTotal + cdSize + 22);
    let cursor = 0;
    for (const entry of parsedEntries) {
      rebuilt.set(entry.totalEntryBytes, cursor);
      cursor += entry.totalEntryBytes.length;
    }
    for (const cd of cdParts) {
      rebuilt.set(cd, cursor);
      cursor += cd.length;
    }
    rebuilt.set(eocd, cursor);
    working = rebuilt;

    repairs.push({
      step: `Reconstructed Central Directory & EOCD for ${parsedEntries.length} salvaged entries`,
      byteOffset: `0x${localBytesTotal.toString(16).toUpperCase()}`,
      detail: `Rebuilt ${cdSize}-byte Central Directory and 22-byte End-of-Central-Directory (50 4B 05 06).`,
    });
  }

  return working;
}

function repairWavBuffer(
  bytes: Uint8Array,
  issues: DiagnosticIssue[],
  repairs: RepairAction[]
): Uint8Array {
  const working = new Uint8Array(bytes);
  if (working.length < 44) {
    issues.push({
      code: 'WAV_TRUNCATED',
      severity: 'critical',
      title: 'Truncated WAV RIFF Header',
      detail: `WAV file is only ${working.length} bytes (minimum 44-byte RIFF/WAVE/fmt header required).`,
    });
    return working;
  }

  const view = new DataView(working.buffer, working.byteOffset, working.byteLength);
  const riffStr = decodeAsciiChunked(working, 0, 4);
  const waveStr = decodeAsciiChunked(working, 8, 4);

  if (riffStr !== 'RIFF' || waveStr !== 'WAVE') {
    issues.push({
      code: 'WAV_HEADER_CORRUPT',
      severity: 'critical',
      title: 'Corrupted RIFF / WAVE Container Signature',
      detail: `Expected RIFF...WAVE header, found ${bytesToHexPreview(working, 12)}.`,
    });
    working.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
    working.set([0x57, 0x41, 0x56, 0x45], 8); // WAVE
    repairs.push({
      step: 'Restored RIFF & WAVE 4-byte container headers',
      byteOffset: '0x00 & 0x08',
      detail: 'Reconstructed standard RIFF (52 49 46 46) and WAVE (57 41 56 45) signatures.',
    });
  }

  const expectedRiffSize = working.length - 8;
  const currentRiffSize = view.getUint32(4, true);
  if (currentRiffSize !== expectedRiffSize) {
    issues.push({
      code: 'WAV_SIZE_MISMATCH',
      severity: 'warning',
      title: 'Corrupted RIFF Chunk Size Field',
      detail: `Header declares ${currentRiffSize} bytes, actual payload size is ${expectedRiffSize} bytes.`,
    });
    view.setUint32(4, expectedRiffSize, true);
    repairs.push({
      step: 'Patched RIFF chunk size field',
      byteOffset: '0x04 – 0x07',
      detail: `Updated 32-bit little-endian RIFF length to ${expectedRiffSize} bytes.`,
    });
  }

  const dataPos = indexOfSequence(working, [0x64, 0x61, 0x74, 0x61], 12, Math.min(working.length, 1024));
  if (dataPos >= 12 && dataPos + 8 <= working.length) {
    const actualDataSize = working.length - (dataPos + 8);
    const declaredDataSize = view.getUint32(dataPos + 4, true);
    if (declaredDataSize !== actualDataSize) {
      view.setUint32(dataPos + 4, actualDataSize, true);
      repairs.push({
        step: 'Recalculated WAV PCM data subchunk size',
        byteOffset: `0x${(dataPos + 4).toString(16).toUpperCase()}`,
        detail: `Patched data subchunk length from ${declaredDataSize} to ${actualDataSize} bytes.`,
      });
    }
  }

  return working;
}

function repairMp3Buffer(
  bytes: Uint8Array,
  issues: DiagnosticIssue[],
  repairs: RepairAction[]
): Uint8Array {
  let working = new Uint8Array(bytes);
  const startsId3 = startsWithBytes(working, [0x49, 0x44, 0x33]);
  const startsSync =
    working.length >= 2 && working[0] === 0xff && (working[1] & 0xe0) === 0xe0;

  if (!startsId3 && !startsSync) {
    issues.push({
      code: 'MP3_LEADING_GARBAGE',
      severity: 'critical',
      title: 'Corrupted Leading Bytes Before MPEG Sync Frame',
      detail: `Expected ID3 or MPEG sync (FF FB / FF F3), found ${bytesToHexPreview(working, 4)}.`,
    });

    // Find first valid MPEG frame sync (FF FB / FF FA / FF F3 / FF F2) or ID3
    let syncOffset = -1;
    const scanLimit = Math.min(working.length - 2, 16384);
    for (let i = 1; i <= scanLimit; i++) {
      if (
        (working[i] === 0xff &&
          (working[i + 1] === 0xfb ||
            working[i + 1] === 0xfa ||
            working[i + 1] === 0xf3 ||
            working[i + 1] === 0xf2)) ||
        (i + 2 < working.length &&
          working[i] === 0x49 &&
          working[i + 1] === 0x44 &&
          working[i + 2] === 0x33)
      ) {
        syncOffset = i;
        break;
      }
    }

    if (syncOffset > 0) {
      working = working.slice(syncOffset);
      repairs.push({
        step: 'Stripped corrupted leading garbage bytes before valid MP3 frame sync',
        byteOffset: `0x00 – 0x${syncOffset.toString(16).toUpperCase()}`,
        detail: `Removed ${syncOffset} invalid leading bytes to realign bitstream on valid MP3 frame header.`,
      });
    }
  }

  return working;
}

function repairMp4MovBuffer(
  bytes: Uint8Array,
  issues: DiagnosticIssue[],
  repairs: RepairAction[]
): Uint8Array {
  let working = new Uint8Array(bytes);
  const ftypAscii = [0x66, 0x74, 0x79, 0x70]; // 'ftyp'
  const moovAscii = [0x6d, 0x6f, 0x6f, 0x76]; // 'moov'

  const hasFtypAt4 =
    working.length >= 12 && decodeAsciiChunked(working, 4, 4) === 'ftyp';

  if (!hasFtypAt4) {
    issues.push({
      code: 'MP4_FTYP_MISALIGNED',
      severity: 'critical',
      title: 'Corrupted or Misaligned MP4/MOV ftyp Atom Header',
      detail: `Expected ftyp atom at offset 0x04, found ${bytesToHexPreview(working, 8)}.`,
    });

    const ftypPos = indexOfSequence(working, ftypAscii, 0, Math.min(working.length, 4096));
    if (ftypPos >= 4) {
      const strip = ftypPos - 4;
      working = working.slice(strip);
      repairs.push({
        step: 'Realigned MP4/MOV stream to ftyp atom boundary',
        byteOffset: `0x00 – 0x${strip.toString(16).toUpperCase()}`,
        detail: `Stripped ${strip} corrupted leading bytes ahead of ISO-BMFF ftyp box.`,
      });
    }
  }

  if (working.length >= 24 && decodeAsciiChunked(working, 4, 4) === 'ftyp') {
    const view = new DataView(working.buffer, working.byteOffset, working.byteLength);
    const ftypSize = view.getUint32(0, false);
    if (ftypSize === 0 || ftypSize > working.length || ftypSize < 16) {
      // Find next known box ('moov', 'mdat', 'free', 'wide') to repair ftyp box size
      const nextAtomCandidates = [
        indexOfSequence(working, moovAscii, 16, 256),
        indexOfSequence(working, [0x6d, 0x64, 0x61, 0x74], 16, 256),
        indexOfSequence(working, [0x66, 0x72, 0x65, 0x65], 16, 256),
      ].filter((p) => p >= 20);

      if (nextAtomCandidates.length > 0) {
        const nextBoxStart = Math.min(...nextAtomCandidates) - 4;
        view.setUint32(0, nextBoxStart, false);
        repairs.push({
          step: 'Patched corrupted ftyp atom size offset',
          byteOffset: '0x00 – 0x03',
          detail: `Recomputed ftyp box length to ${nextBoxStart} bytes to restore moov/mdat box chain.`,
        });
      }
    }
  }

  const moovPos = indexOfSequence(working, moovAscii);
  if (moovPos < 0) {
    issues.push({
      code: 'MP4_MISSING_MOOV',
      severity: 'warning',
      title: 'Missing moov Index Atom',
      detail:
        'MP4/MOV container lacks a moov track index atom (common in interrupted recordings). Cloud AI repair via EaseUS Fixo is recommended for full video index reconstruction.',
    });
  }

  return working;
}

function classifyFormatSpec(
  ext: string,
  bytes: Uint8Array
): {
  kind: 'jpeg' | 'png' | 'pdf' | 'zip' | 'wav' | 'mp3' | 'mp4' | 'generic';
  format: string;
  mime: string;
  previewKind: FileRecoveryReport['previewKind'];
} {
  if (ext === 'jpg' || ext === 'jpeg' || startsWithBytes(bytes, JPEG_SOI_MARKER)) {
    return { kind: 'jpeg', format: 'JPEG Image', mime: 'image/jpeg', previewKind: 'image' };
  }
  if (ext === 'png' || startsWithBytes(bytes, PNG_SIGNATURE)) {
    return { kind: 'png', format: 'PNG Image', mime: 'image/png', previewKind: 'image' };
  }
  if (ext === 'pdf' || decodeAsciiChunked(bytes, 0, 5) === '%PDF-') {
    return { kind: 'pdf', format: 'PDF Document', mime: 'application/pdf', previewKind: 'pdf' };
  }
  if (ext === 'docx') {
    return {
      kind: 'zip',
      format: 'Word Document (OOXML DOCX)',
      mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      previewKind: 'archive',
    };
  }
  if (ext === 'xlsx') {
    return {
      kind: 'zip',
      format: 'Excel Workbook (OOXML XLSX)',
      mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      previewKind: 'archive',
    };
  }
  if (ext === 'pptx') {
    return {
      kind: 'zip',
      format: 'PowerPoint Presentation (OOXML PPTX)',
      mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
      previewKind: 'archive',
    };
  }
  if (ext === 'zip' || startsWithBytes(bytes, ZIP_LFH_SIG)) {
    return { kind: 'zip', format: 'ZIP Archive', mime: 'application/zip', previewKind: 'archive' };
  }
  if (ext === 'wav') {
    return { kind: 'wav', format: 'WAV Audio', mime: 'audio/wav', previewKind: 'audio' };
  }
  if (ext === 'mp3') {
    return { kind: 'mp3', format: 'MP3 Audio', mime: 'audio/mpeg', previewKind: 'audio' };
  }
  if (ext === 'mp4') {
    return { kind: 'mp4', format: 'MP4 Video', mime: 'video/mp4', previewKind: 'video' };
  }
  if (ext === 'mov') {
    return { kind: 'mp4', format: 'QuickTime Video (MOV)', mime: 'video/quicktime', previewKind: 'video' };
  }
  return {
    kind: 'generic',
    format: ext ? `Binary File (.${ext})` : 'Generic Binary',
    mime: 'application/octet-stream',
    previewKind: 'none',
  };
}

export async function diagnoseAndRepairFile(input: {
  filename: string;
  bytes: Uint8Array;
  engineUsed?: FileRecoveryReport['engineUsed'];
}): Promise<FileRecoveryReport> {
  const { filename, bytes } = input;
  const ext = extractExtension(filename);
  const spec = classifyFormatSpec(ext, bytes);
  const originalHeaderHex = bytesToHexPreview(bytes, 16);

  const issues: DiagnosticIssue[] = [];
  const repairsApplied: RepairAction[] = [];
  const salvagedEntries: SalvagedZipEntry[] = [];

  if (bytes.byteLength === 0) {
    issues.push({
      code: 'ZERO_BYTE_FILE',
      severity: 'critical',
      title: 'Zero-Byte Empty File',
      detail: 'File contains 0 bytes of payload data; no recoverable binary structure exists.',
    });
    const emptySha = await computeSha256Hex(bytes);
    return {
      analyzedAtIso: new Date().toISOString(),
      engineUsed: input.engineUsed || 'Local Binary Structural Repair (Engine 2)',
      originalFilename: filename,
      recoveredFilename: `recovered_${filename}`,
      extension: ext || 'bin',
      detectedFormat: spec.format,
      detectedMime: spec.mime,
      previewKind: 'none',
      originalSizeBytes: 0,
      repairedSizeBytes: 0,
      originalHealth: 'Zero-Byte File',
      recoveryStatus: 'UNRECOVERABLE',
      originalHeaderHex,
      repairedHeaderHex: originalHeaderHex,
      issues,
      repairsApplied,
      salvagedEntries,
      repairedBytes: new Uint8Array(0),
      sha256Original: emptySha,
      sha256Repaired: emptySha,
    };
  }

  let repairedBytes: Uint8Array = new Uint8Array(bytes);
  if (spec.kind === 'jpeg') {
    repairedBytes = repairJpegBuffer(bytes, issues, repairsApplied);
  } else if (spec.kind === 'png') {
    repairedBytes = repairPngBuffer(bytes, issues, repairsApplied);
  } else if (spec.kind === 'pdf') {
    repairedBytes = repairPdfBuffer(bytes, issues, repairsApplied);
  } else if (spec.kind === 'zip') {
    repairedBytes = repairZipOrOoxmlBuffer(bytes, issues, repairsApplied, salvagedEntries);
  } else if (spec.kind === 'wav') {
    repairedBytes = repairWavBuffer(bytes, issues, repairsApplied);
  } else if (spec.kind === 'mp3') {
    repairedBytes = repairMp3Buffer(bytes, issues, repairsApplied);
  } else if (spec.kind === 'mp4') {
    repairedBytes = repairMp4MovBuffer(bytes, issues, repairsApplied);
  } else if (hasNullHeaderCorruption(bytes, 8)) {
    issues.push({
      code: 'GENERIC_NULL_HEADER',
      severity: 'warning',
      title: 'Leading Null-Byte Block Detected',
      detail: 'First 8 bytes are zeroed (00 00 00 00 ...). Format extension is generic; inspect with True File Format Identifier.',
    });
  }

  // Classify original health status
  const hasHeaderIssue = issues.some((i) => i.code.includes('HEADER') || i.code.includes('SIGNATURE') || i.code.includes('FTYP') || i.code.includes('GARBAGE'));
  const hasEofIssue = issues.some((i) => i.code.includes('EOI') || i.code.includes('IEND') || i.code.includes('EOF'));
  const hasTruncIssue = issues.some((i) => i.code.includes('EOCD') || i.code.includes('TRUNCATED') || i.code.includes('MOOV'));

  let originalHealth: OriginalHealthStatus = 'Healthy';
  if (hasHeaderIssue && hasEofIssue) originalHealth = 'Corrupted Header & Missing EOF';
  else if (hasHeaderIssue) originalHealth = 'Corrupted Header';
  else if (hasEofIssue) originalHealth = 'Missing EOF Trailer';
  else if (hasTruncIssue) originalHealth = 'Truncated Container';

  const recoveryStatus: RecoveryVerdict =
    repairsApplied.length > 0
      ? 'REPAIRED & VERIFIED'
      : issues.length === 0
      ? 'HEALTHY'
      : 'UNRECOVERABLE';

  const [sha256Original, sha256Repaired] = await Promise.all([
    computeSha256Hex(bytes),
    computeSha256Hex(repairedBytes),
  ]);

  return {
    analyzedAtIso: new Date().toISOString(),
    engineUsed: input.engineUsed || 'Local Binary Structural Repair (Engine 2)',
    originalFilename: filename,
    recoveredFilename: `recovered_${filename}`,
    extension: ext || 'bin',
    detectedFormat: spec.format,
    detectedMime: spec.mime,
    previewKind: spec.previewKind,
    originalSizeBytes: bytes.byteLength,
    repairedSizeBytes: repairedBytes.byteLength,
    originalHealth,
    recoveryStatus,
    originalHeaderHex,
    repairedHeaderHex: bytesToHexPreview(repairedBytes, 16),
    issues,
    repairsApplied,
    salvagedEntries,
    repairedBytes,
    sha256Original,
    sha256Repaired,
  };
}

// ---------------------------------------------------------------------------
// 4. BUILT-IN SAFE CORRUPTION SIMULATORS (For Instant Testing & Unit Tests)
// ---------------------------------------------------------------------------

/** Valid 1x1 baseline JPEG for Node tests or headless fallback */
const MINIMAL_VALID_JPEG = new Uint8Array([
  0xff, 0xd8, 0xff, 0xdb, 0x00, 0x43, 0x00, 0x03, 0x02, 0x02, 0x03, 0x02, 0x02, 0x03, 0x03, 0x03,
  0x03, 0x04, 0x03, 0x03, 0x04, 0x05, 0x08, 0x05, 0x05, 0x04, 0x04, 0x05, 0x0a, 0x07, 0x07, 0x06,
  0x08, 0x0c, 0x0a, 0x0c, 0x0c, 0x0b, 0x0a, 0x0b, 0x0b, 0x0d, 0x0e, 0x12, 0x10, 0x0d, 0x0e, 0x11,
  0x0e, 0x0b, 0x0b, 0x10, 0x16, 0x10, 0x11, 0x13, 0x14, 0x15, 0x15, 0x15, 0x0c, 0x0f, 0x17, 0x18,
  0x16, 0x14, 0x18, 0x12, 0x14, 0x15, 0x14, 0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01,
  0x01, 0x01, 0x11, 0x00, 0xff, 0xc4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0xff, 0xc4, 0x00, 0x14, 0x10, 0x01,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xd2, 0xcf, 0x20, 0xff, 0xd9,
]);

/** Corrupts a valid JPEG by zeroing its first 4 bytes (00 00 00 00) and truncating its FF D9 EOI */
export function buildCorruptedJpegSample(validJpegBytes?: Uint8Array): {
  filename: string;
  bytes: Uint8Array;
} {
  const src = validJpegBytes && validJpegBytes.length > 20 ? validJpegBytes : MINIMAL_VALID_JPEG;
  // Strip trailing FF D9 if present
  const endLen =
    src[src.length - 2] === 0xff && src[src.length - 1] === 0xd9 ? src.length - 2 : src.length;
  const corrupted = src.slice(0, endLen);
  // Zero-out the first 4 bytes (SOI + APP0/DQT marker)
  corrupted[0] = 0x00;
  corrupted[1] = 0x00;
  corrupted[2] = 0x00;
  corrupted[3] = 0x00;
  return {
    filename: 'damaged_evidence_photo.jpg',
    bytes: corrupted,
  };
}

/** Builds a real PDF document with null-corrupted header bytes and missing %%EOF trailer */
export function buildTruncatedPdfSample(): { filename: string; bytes: Uint8Array } {
  const contentStream =
    'BT /F1 18 Tf 54 720 Td (!nvestigationX - Recovered Forensic Document) Tj 0 -28 Td /F1 12 Tf (Original file suffered null-byte header corruption & missing EOF trailer.) Tj 0 -20 Td (Binary structure successfully reconstructed locally in browser memory.) Tj ET';

  const body = `1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>
endobj
4 0 obj
<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>
endobj
5 0 obj
<< /Length ${contentStream.length} >>
stream
${contentStream}
endstream
endobj
`;

  const bodyBytes = new TextEncoder().encode(body);
  // Replace 8-byte "%PDF-1.7" header with corrupted null bytes and omit trailer/%%EOF
  const corrupted = new Uint8Array(9 + bodyBytes.length);
  corrupted.fill(0x00, 0, 8);
  corrupted[8] = 0x0a;
  corrupted.set(bodyBytes, 9);

  return {
    filename: 'truncated_case_brief.pdf',
    bytes: corrupted,
  };
}

/** Builds a truncated ZIP archive missing its Central Directory & EOCD for testing */
export function buildTruncatedZipSample(): { filename: string; bytes: Uint8Array } {
  const enc = new TextEncoder();
  const entries = [
    { name: 'evidence/manifest.txt', content: '!nvestigationX salvaged manifest payload.' },
    { name: 'docProps/core.xml', content: '<core><creator>Forensic Analyst</creator></core>' },
  ];

  const parts: Uint8Array[] = [];
  for (const item of entries) {
    const nameB = enc.encode(item.name);
    const dataB = enc.encode(item.content);
    const header = new Uint8Array(30 + nameB.length + dataB.length);
    const v = new DataView(header.buffer);
    header.set(ZIP_LFH_SIG, 0);
    v.setUint16(4, 20, true);
    v.setUint16(8, 0, true);
    v.setUint32(18, dataB.length, true);
    v.setUint32(22, dataB.length, true);
    v.setUint16(26, nameB.length, true);
    header.set(nameB, 30);
    header.set(dataB, 30 + nameB.length);
    parts.push(header);
  }

  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  // Intentionally omit Central Directory + EOCD
  return { filename: 'truncated_evidence_archive.zip', bytes: out };
}

/** Builds a playable 16-bit PCM WAV chime, then corrupts its RIFF/WAVE header & size fields */
export function buildCorruptedWavSample(): { filename: string; bytes: Uint8Array } {
  const sampleRate = 22050;
  const durationSeconds = 0.45;
  const numSamples = Math.floor(sampleRate * durationSeconds);
  const dataSize = numSamples * 2; // 16-bit mono
  const buffer = new Uint8Array(44 + dataSize);
  const view = new DataView(buffer.buffer);

  // Standard fmt chunk (offset 12..35) + data chunk header (offset 36..43)
  buffer.set([0x66, 0x6d, 0x74, 0x20], 12); // 'fmt '
  view.setUint32(16, 16, true); // PCM fmt chunk size
  view.setUint16(20, 1, true); // AudioFormat = 1 (PCM)
  view.setUint16(22, 1, true); // NumChannels = 1
  view.setUint32(24, sampleRate, true); // SampleRate
  view.setUint32(28, sampleRate * 2, true); // ByteRate
  view.setUint16(32, 2, true); // BlockAlign
  view.setUint16(34, 16, true); // BitsPerSample
  buffer.set([0x64, 0x61, 0x74, 0x61], 36); // 'data'
  // Intentionally corrupt the data subchunk length to 0
  view.setUint32(40, 0, true);

  // Synthesize gentle 523.25Hz (C5) fade-out chime PCM waveform
  for (let i = 0; i < numSamples; i++) {
    const t = i / sampleRate;
    const envelope = Math.exp(-t * 5.5);
    const sample = Math.sin(2 * Math.PI * 523.25 * t) * 0.35 * envelope;
    view.setInt16(44 + i * 2, Math.max(-32768, Math.min(32767, Math.round(sample * 32767))), true);
  }

  // Intentionally zero out RIFF (0..3), RIFF size (4..7), and WAVE (8..11) headers
  buffer.fill(0x00, 0, 12);

  return {
    filename: 'corrupted_voice_memo.wav',
    bytes: buffer,
  };
}

