import {
  FIXED_HEADER_OVERHEAD,
  inspectForensicPacket,
  matchesMagicAt,
  STEGO_MAGIC_BYTES,
  type ParsedForensicPacket,
} from './stegoProtocol';

// 2-bit Zero-Width Unicode alphabet: \u200B (00), \u200C (01), \u200D (10), \uFEFF (11)
export const ZW_CHARS = ['\u200B', '\u200C', '\u200D', '\uFEFF'] as const;

const ZW_TO_BITS: Record<string, number> = {
  '\u200B': 0,
  '\u200C': 1,
  '\u200D': 2,
  '\uFEFF': 3,
};

export type CarrierCategory = 'image' | 'media' | 'text';

export interface TrailerAnomaly {
  format: string;
  markerName: string;
  trailerEndOffset: number;
  trailingBytes: number;
  summary: string;
}

export interface MagicScanHit {
  offset: number;
  packet: ParsedForensicPacket;
}

export type BitPlaneChannel = 'rgb' | 'r' | 'g' | 'b';

export function classifyCarrierFile(filename: string, mimeType: string): CarrierCategory {
  const lowerName = filename.toLowerCase();
  const lowerMime = mimeType.toLowerCase();

  if (
    lowerMime.startsWith('image/') ||
    /\.(png|jpe?g|webp|bmp)$/.test(lowerName)
  ) {
    return 'image';
  }
  if (
    lowerMime.startsWith('text/') ||
    /\.(txt|md|log|csv|json)$/.test(lowerName)
  ) {
    return 'text';
  }
  return 'media';
}

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

// ============================================================================
// 1. IMAGE LSB PIXEL STEGANOGRAPHY (Lossless RGBA pixel buffer engine)
// ============================================================================

/**
 * Computes maximum byte capacity using 1 LSB across R, G, and B channels (3 bits/pixel).
 */
export function calculateImageLsbCapacity(width: number, height: number): number {
  if (width <= 0 || height <= 0) return 0;
  return Math.floor((width * height * 3) / 8);
}

/**
 * Embeds packet bytes bit-by-bit (MSB first) into the least significant bit of R, G, B channels.
 * Forces alpha to 255 on modified pixels so HTML5 Canvas premultiplied-alpha PNG encoding
 * never alters embedded RGB LSBs during export.
 */
export function embedBytesInRGBA(
  sourceRgba: Uint8ClampedArray,
  packetBytes: Uint8Array
): Uint8ClampedArray {
  const pixelCount = Math.floor(sourceRgba.length / 4);
  const maxBytes = Math.floor((pixelCount * 3) / 8);

  if (packetBytes.byteLength > maxBytes) {
    throw new Error(
      `Payload (${formatByteSize(packetBytes.byteLength)}) exceeds image LSB capacity (${formatByteSize(maxBytes)}). Use a larger carrier image or smaller payload.`
    );
  }

  const out = new Uint8ClampedArray(sourceRgba);
  let channelIndex = 0; // counts RGB channels (0,1,2, 3,4,5, ...)

  for (let byteIdx = 0; byteIdx < packetBytes.byteLength; byteIdx++) {
    const byteVal = packetBytes[byteIdx];
    for (let bit = 7; bit >= 0; bit--) {
      const bitVal = (byteVal >> bit) & 1;
      const pixelIdx = Math.floor(channelIndex / 3);
      const colorOffset = channelIndex % 3;
      const rgbaIdx = pixelIdx * 4 + colorOffset;

      out[rgbaIdx] = (out[rgbaIdx] & 0xfe) | bitVal;
      // Ensure opaque pixel so browser PNG export stays 100% bit-exact
      out[pixelIdx * 4 + 3] = 255;
      channelIndex++;
    }
  }

  return out;
}

function readLsbBytesRange(
  rgba: Uint8ClampedArray,
  startByte: number,
  byteLength: number
): Uint8Array {
  const result = new Uint8Array(byteLength);
  let channelIndex = startByte * 8;

  for (let i = 0; i < byteLength; i++) {
    let val = 0;
    for (let bit = 0; bit < 8; bit++) {
      const pixelIdx = Math.floor(channelIndex / 3);
      const colorOffset = channelIndex % 3;
      const rgbaIdx = pixelIdx * 4 + colorOffset;
      const lsb = rgba[rgbaIdx] & 1;
      val = (val << 1) | lsb;
      channelIndex++;
    }
    result[i] = val;
  }

  return result;
}

/**
 * Extracts a structured XONSTEG1 forensic packet from RGB LSBs if present.
 */
export function extractPacketFromRGBA(rgba: Uint8ClampedArray): ParsedForensicPacket | null {
  const maxBytes = Math.floor((Math.floor(rgba.length / 4) * 3) / 8);
  if (maxBytes < FIXED_HEADER_OVERHEAD) return null;

  // Step 1: Check 8-byte magic signature first (fast fail on clean images)
  const magicProbe = readLsbBytesRange(rgba, 0, STEGO_MAGIC_BYTES.byteLength);
  if (!matchesMagicAt(magicProbe, 0)) {
    return null;
  }

  // Step 2: Read header dynamically to determine total packet length
  const flagAndFnLen = readLsbBytesRange(rgba, 8, 3);
  const fnLen = (flagAndFnLen[1] << 8) | flagAndFnLen[2];
  const mimeLenOffset = 11 + fnLen;
  if (mimeLenOffset + 2 > maxBytes) return null;

  const mimeLenBytes = readLsbBytesRange(rgba, mimeLenOffset, 2);
  const mimeLen = (mimeLenBytes[0] << 8) | mimeLenBytes[1];
  const payloadLenOffset = mimeLenOffset + 2 + mimeLen;
  if (payloadLenOffset + 4 > maxBytes) return null;

  const payloadLenBytes = readLsbBytesRange(rgba, payloadLenOffset, 4);
  const payloadLen =
    ((payloadLenBytes[0] << 24) >>> 0) +
    (payloadLenBytes[1] << 16) +
    (payloadLenBytes[2] << 8) +
    payloadLenBytes[3];

  const totalLength = payloadLenOffset + 4 + payloadLen;
  if (totalLength > maxBytes || totalLength < FIXED_HEADER_OVERHEAD) {
    return null;
  }

  const fullPacketBytes = readLsbBytesRange(rgba, 0, totalLength);
  return inspectForensicPacket(fullPacketBytes, 0);
}

/**
 * Generates an amplified LSB Bit-Plane Noise Map RGBA buffer where lowest bits (0 or 1)
 * are mapped to high-contrast 0 or 255 pixel intensity for visual steganalysis.
 */
export function generateLsbBitPlaneRGBA(
  sourceRgba: Uint8ClampedArray,
  channel: BitPlaneChannel = 'rgb'
): Uint8ClampedArray {
  const out = new Uint8ClampedArray(sourceRgba.length);
  for (let i = 0; i < sourceRgba.length; i += 4) {
    const rBit = (sourceRgba[i] & 1) * 255;
    const gBit = (sourceRgba[i + 1] & 1) * 255;
    const bBit = (sourceRgba[i + 2] & 1) * 255;

    if (channel === 'r') {
      out[i] = rBit;
      out[i + 1] = rBit;
      out[i + 2] = rBit;
    } else if (channel === 'g') {
      out[i] = gBit;
      out[i + 1] = gBit;
      out[i + 2] = gBit;
    } else if (channel === 'b') {
      out[i] = bBit;
      out[i + 1] = bBit;
      out[i + 2] = bBit;
    } else {
      out[i] = rBit;
      out[i + 1] = gBit;
      out[i + 2] = bBit;
    }
    out[i + 3] = 255;
  }
  return out;
}

// ============================================================================
// 2. AUDIO / VIDEO / BINARY EOF TAIL APPEND & FORENSIC SIGNATURE SCANNER
// ============================================================================

/**
 * Appends the XONSTEG1 forensic packet cleanly to the EOF tail of any binary carrier.
 */
export function embedBytesInEOFTail(
  carrierBytes: Uint8Array,
  packetBytes: Uint8Array
): Uint8Array {
  const combined = new Uint8Array(carrierBytes.byteLength + packetBytes.byteLength);
  combined.set(carrierBytes, 0);
  combined.set(packetBytes, carrierBytes.byteLength);
  return combined;
}

/**
 * Scans any binary file buffer safely (iterative loop, zero stack overflow)
 * for an embedded XONSTEG1 forensic packet.
 */
export function scanBytesForMagicPacket(fileBytes: Uint8Array): MagicScanHit | null {
  const maxStart = fileBytes.byteLength - FIXED_HEADER_OVERHEAD;
  if (maxStart < 0) return null;

  const firstMagicByte = STEGO_MAGIC_BYTES[0];
  for (let i = 0; i <= maxStart; i++) {
    if (fileBytes[i] !== firstMagicByte) continue;
    if (!matchesMagicAt(fileBytes, i)) continue;
    const parsed = inspectForensicPacket(fileBytes, i);
    if (parsed) {
      return { offset: i, packet: parsed };
    }
  }
  return null;
}

// ============================================================================
// 3. ZERO-WIDTH UNICODE STEGANOGRAPHY (Text / Notepad Carriers)
// ============================================================================

export function encodeBytesToZeroWidth(packetBytes: Uint8Array): string {
  const chunks: string[] = [];
  const CHUNK_SIZE = 4096;

  for (let start = 0; start < packetBytes.byteLength; start += CHUNK_SIZE) {
    const end = Math.min(packetBytes.byteLength, start + CHUNK_SIZE);
    let part = '';
    for (let i = start; i < end; i++) {
      const b = packetBytes[i];
      part +=
        ZW_CHARS[(b >> 6) & 3] +
        ZW_CHARS[(b >> 4) & 3] +
        ZW_CHARS[(b >> 2) & 3] +
        ZW_CHARS[b & 3];
    }
    chunks.push(part);
  }

  return chunks.join('');
}

export function stripZeroWidthChars(text: string): string {
  return text.replace(/[\u200B\u200C\u200D\uFEFF]/g, '');
}

/**
 * Interleaves invisible zero-width Unicode characters into carrier text so it reads
 * identically when opened in Notepad or any standard text editor.
 */
export function embedBytesInZeroWidthText(
  carrierText: string,
  packetBytes: Uint8Array
): string {
  const cleanCarrier = stripZeroWidthChars(carrierText);
  const zwStream = encodeBytesToZeroWidth(packetBytes);

  if (cleanCarrier.length === 0) {
    return zwStream;
  }

  // Distribute hidden zero-width blocks cleanly across word/space boundaries
  const segments = cleanCarrier.split(/(\s+)/);
  const injectionPoints: number[] = [];
  for (let i = 0; i < segments.length; i++) {
    if (segments[i].length > 0 && !/^\s+$/.test(segments[i])) {
      injectionPoints.push(i);
    }
  }

  if (injectionPoints.length === 0) {
    return cleanCarrier + zwStream;
  }

  const slots = Math.min(injectionPoints.length, 64);
  const charsPerSlot = Math.ceil(zwStream.length / slots);
  let zwCursor = 0;

  for (let s = 0; s < slots && zwCursor < zwStream.length; s++) {
    const segIdx = injectionPoints[s];
    const slice = zwStream.slice(zwCursor, zwCursor + charsPerSlot);
    segments[segIdx] = segments[segIdx] + slice;
    zwCursor += charsPerSlot;
  }

  if (zwCursor < zwStream.length) {
    const lastIdx = injectionPoints[injectionPoints.length - 1];
    segments[lastIdx] = segments[lastIdx] + zwStream.slice(zwCursor);
  }

  return segments.join('');
}

export function extractZeroWidthPacketFromText(text: string): {
  zeroWidthCount: number;
  packet: ParsedForensicPacket | null;
} {
  const zwIndices: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const mapped = ZW_TO_BITS[text[i]];
    if (mapped !== undefined) {
      zwIndices.push(mapped);
    }
  }

  const zeroWidthCount = zwIndices.length;
  if (zeroWidthCount < FIXED_HEADER_OVERHEAD * 4) {
    return { zeroWidthCount, packet: null };
  }

  const byteCount = Math.floor(zeroWidthCount / 4);
  const decoded = new Uint8Array(byteCount);
  for (let b = 0; b < byteCount; b++) {
    const base = b * 4;
    decoded[b] =
      (zwIndices[base] << 6) |
      (zwIndices[base + 1] << 4) |
      (zwIndices[base + 2] << 2) |
      zwIndices[base + 3];
  }

  const hit = scanBytesForMagicPacket(decoded);
  return {
    zeroWidthCount,
    packet: hit ? hit.packet : null,
  };
}

// ============================================================================
// 4. FORENSIC TELEMETRY: ENTROPY, HEX HEADER & TRAILER ANOMALIES
// ============================================================================

/**
 * Computes Shannon Entropy in bits/byte (0.00 to 8.00).
 */
export function calculateShannonEntropy(bytes: Uint8Array): number {
  const len = bytes.byteLength;
  if (len === 0) return 0;

  const counts = new Uint32Array(256);
  for (let i = 0; i < len; i++) {
    counts[bytes[i]]++;
  }

  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Math.max(0, Math.min(8, entropy));
}

export interface HexDumpRow {
  offset: string;
  hex: string;
  ascii: string;
}

/**
 * Builds a clean forensic hex + ASCII header dump for the first `maxBytes`.
 */
export function formatHexPreview(bytes: Uint8Array, maxBytes = 64): HexDumpRow[] {
  const limit = Math.min(bytes.byteLength, maxBytes);
  const rows: HexDumpRow[] = [];

  for (let rowStart = 0; rowStart < limit; rowStart += 16) {
    const rowEnd = Math.min(limit, rowStart + 16);
    const hexParts: string[] = [];
    let ascii = '';

    for (let i = rowStart; i < rowEnd; i++) {
      const b = bytes[i];
      hexParts.push(b.toString(16).padStart(2, '0').toUpperCase());
      ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
    }

    rows.push({
      offset: rowStart.toString(16).padStart(8, '0').toUpperCase(),
      hex: hexParts.join(' '),
      ascii,
    });
  }

  return rows;
}

function findSequence(bytes: Uint8Array, pattern: number[], fromEnd = false): number {
  const pLen = pattern.length;
  if (pLen === 0 || bytes.byteLength < pLen) return -1;

  if (fromEnd) {
    for (let i = bytes.byteLength - pLen; i >= 0; i--) {
      let match = true;
      for (let j = 0; j < pLen; j++) {
        if (bytes[i + j] !== pattern[j]) {
          match = false;
          break;
        }
      }
      if (match) return i;
    }
    return -1;
  }

  for (let i = 0; i <= bytes.byteLength - pLen; i++) {
    let match = true;
    for (let j = 0; j < pLen; j++) {
      if (bytes[i + j] !== pattern[j]) {
        match = false;
        break;
      }
    }
    if (match) return i;
  }
  return -1;
}

/**
 * Inspects standard binary trailers (PNG IEND, JPEG FF D9, PDF %%EOF) for appended EOF anomalies.
 */
export function detectTrailerAnomalies(
  bytes: Uint8Array,
  filename = ''
): TrailerAnomaly | null {
  if (bytes.byteLength < 8) return null;

  // PNG Signature: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    // IEND chunk + CRC: 49 45 4E 44 AE 42 60 82
    const iendPos = findSequence(bytes, [0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
    if (iendPos >= 0) {
      const trailerEnd = iendPos + 8;
      const trailing = bytes.byteLength - trailerEnd;
      if (trailing > 0) {
        return {
          format: 'PNG',
          markerName: 'IEND chunk (49 45 4E 44 AE 42 60 82)',
          trailerEndOffset: trailerEnd,
          trailingBytes: trailing,
          summary: `Detected ${formatByteSize(trailing)} appended past PNG IEND trailer at offset 0x${trailerEnd.toString(16).toUpperCase()}.`,
        };
      }
    }
  }

  // JPEG Signature: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    // Search forward past header for first EOI or check if XONSTEG1 sits after FF D9
    const magicHit = scanBytesForMagicPacket(bytes);
    const searchLimit = magicHit ? magicHit.offset : bytes.byteLength;
    const slice = bytes.subarray(0, searchLimit);
    const eoiPos = findSequence(slice, [0xff, 0xd9], true);
    if (eoiPos >= 0) {
      const trailerEnd = eoiPos + 2;
      const trailing = bytes.byteLength - trailerEnd;
      if (trailing > 0) {
        return {
          format: 'JPEG',
          markerName: 'EOI marker (FF D9)',
          trailerEndOffset: trailerEnd,
          trailingBytes: trailing,
          summary: `Detected ${formatByteSize(trailing)} appended past JPEG EOI marker (FF D9) at offset 0x${trailerEnd.toString(16).toUpperCase()}.`,
        };
      }
    }
  }

  // PDF Signature: %PDF-
  if (
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46
  ) {
    const eofPattern = [0x25, 0x25, 0x45, 0x4f, 0x46]; // %%EOF
    const eofPos = findSequence(bytes, eofPattern, true);
    if (eofPos >= 0) {
      let trailerEnd = eofPos + eofPattern.length;
      while (
        trailerEnd < bytes.byteLength &&
        (bytes[trailerEnd] === 0x0a || bytes[trailerEnd] === 0x0d || bytes[trailerEnd] === 0x20)
      ) {
        trailerEnd++;
      }
      const trailing = bytes.byteLength - trailerEnd;
      if (trailing > 0) {
        return {
          format: 'PDF',
          markerName: '%%EOF trailer',
          trailerEndOffset: trailerEnd,
          trailingBytes: trailing,
          summary: `Detected ${formatByteSize(trailing)} appended past PDF %%EOF marker at offset 0x${trailerEnd.toString(16).toUpperCase()}.`,
        };
      }
    }
  }

  // Fallback: check if XONSTEG1 exists at an EOF tail offset in media/other formats
  const magicHit = scanBytesForMagicPacket(bytes);
  if (magicHit && magicHit.offset > 0) {
    const ext = filename.split('.').pop()?.toUpperCase() || 'BINARY';
    const trailing = bytes.byteLength - magicHit.offset;
    return {
      format: ext,
      markerName: 'XONSTEG1 EOF tail header',
      trailerEndOffset: magicHit.offset,
      trailingBytes: trailing,
      summary: `Located XONSTEG1 forensic tail (${formatByteSize(trailing)}) appended at byte offset 0x${magicHit.offset.toString(16).toUpperCase()}.`,
    };
  }

  return null;
}
