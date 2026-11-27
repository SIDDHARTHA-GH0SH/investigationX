/**
 * 100% Client-Side Binary Magic-Byte & Structural File Format Identification Engine.
 * Identifies 45+ true file formats across Images, Documents/Data, Archives, Audio/Video,
 * and High-Risk Executables/Scripts using ArrayBuffer / Uint8Array / DataView.
 * Uses strictly chunked iteration (never spreading large buffers into String.fromCharCode).
 */

import { computeSha256Hex } from './hashUtils';

export type FileFormatCategory =
  | 'Image'
  | 'Document & Data'
  | 'Archive & Disk Image'
  | 'Audio & Video'
  | 'Executable & Script'
  | 'Unknown Binary';

export type SpoofVerdict = 'authentic' | 'spoofed' | 'critical_masquerade';

export type PreviewKind =
  | 'image'
  | 'svg'
  | 'text'
  | 'audio'
  | 'video'
  | 'pdf'
  | 'archive'
  | 'blocked_executable'
  | 'none';

export interface HexHighlightRange {
  start: number;
  length: number;
  label: string;
}

export interface DetectedFileFormat {
  id: string;
  name: string;
  category: FileFormatCategory;
  trueExtension: string; // e.g. ".png"
  validExtensions: string[]; // lowercase with leading dot
  trueMime: string;
  signatureHex: string;
  description: string;
  isHighRisk: boolean;
  previewKind: PreviewKind;
  highlights: HexHighlightRange[];
  archiveEntries?: string[];
  eofAnomaly?: string;
}

export interface HexHeaderByte {
  offset: number;
  hex: string;
  decimal: number;
  ascii: string;
  isHighlighted: boolean;
  highlightLabel?: string;
}

export interface FileSpoofAnalysisReport {
  originalFilename: string;
  claimedExtension: string; // e.g. ".txt" or "(none)"
  claimedMime: string;
  sizeBytes: number;
  sha256: string;
  detected: DetectedFileFormat;
  verdict: SpoofVerdict;
  verdictTitle: string;
  verdictDetail: string;
  restoredFilename: string;
  hexHeader: HexHeaderByte[];
  previewTextSnippet?: string;
}

function matchBytesAt(bytes: Uint8Array, offset: number, pattern: number[]): boolean {
  if (offset < 0 || bytes.byteLength < offset + pattern.length) return false;
  for (let i = 0; i < pattern.length; i++) {
    if (bytes[offset + i] !== pattern[i]) return false;
  }
  return true;
}

function asciiSlice(bytes: Uint8Array, start: number, end: number): string {
  const safeStart = Math.max(0, start);
  const safeEnd = Math.min(bytes.byteLength, end);
  let out = '';
  for (let i = safeStart; i < safeEnd; i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

function bytesToHexSpaced(bytes: Uint8Array, start: number, length: number): string {
  const safeEnd = Math.min(bytes.byteLength, start + length);
  const parts: string[] = [];
  for (let i = start; i < safeEnd; i++) {
    parts.push(bytes[i].toString(16).toUpperCase().padStart(2, '0'));
  }
  return parts.join(' ');
}

function extractClaimedExtension(filename: string): string {
  const base = filename.trim().split(/[\\/]/).pop() || '';
  const lastDot = base.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === base.length - 1) return '(none)';
  return base.slice(lastDot).toLowerCase();
}

export function buildRestoredFilename(originalFilename: string, trueExtension: string): string {
  const rawBase = (originalFilename.trim().split(/[\\/]/).pop() || 'restored_file').replace(
    /[^\w.\- ]+/g,
    '_'
  );
  const normalizedExt = trueExtension.startsWith('.')
    ? trueExtension.toLowerCase()
    : `.${trueExtension.toLowerCase()}`;

  const lastDot = rawBase.lastIndexOf('.');
  const stem = lastDot > 0 ? rawBase.slice(0, lastDot) : rawBase;
  return `${stem || 'restored_file'}${normalizedExt}`;
}

/**
 * Inspects ZIP local file headers via DataView to accurately classify OOXML (.docx/.xlsx/.pptx),
 * Android APK, Java JAR, EPUB, OpenDocument, or generic ZIP archives.
 */
function inspectZipEntries(bytes: Uint8Array): string[] {
  const entries: string[] = [];
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 0;
  const maxScan = Math.min(bytes.byteLength, 512 * 1024);

  while (offset + 30 <= maxScan && entries.length < 64) {
    if (view.getUint32(offset, true) !== 0x04034b50) break;
    const compSize = view.getUint32(offset + 18, true);
    const nameLen = view.getUint16(offset + 26, true);
    const extraLen = view.getUint16(offset + 28, true);
    const nameStart = offset + 30;
    const nameEnd = nameStart + nameLen;
    if (nameEnd > bytes.byteLength) break;

    const name = asciiSlice(bytes, nameStart, nameEnd);
    if (name) entries.push(name);

    const nextOffset = nameEnd + extraLen + compSize;
    if (nextOffset <= offset || compSize === 0xffffffff) {
      // Fallback: search forward for next local header signature if data descriptor used
      let foundNext = -1;
      const searchLimit = Math.min(maxScan - 4, nameEnd + extraLen + 65536);
      for (let i = nameEnd + extraLen; i < searchLimit; i++) {
        if (
          bytes[i] === 0x50 &&
          bytes[i + 1] === 0x4b &&
          bytes[i + 2] === 0x03 &&
          bytes[i + 3] === 0x04
        ) {
          foundNext = i;
          break;
        }
      }
      if (foundNext === -1) break;
      offset = foundNext;
    } else {
      offset = nextOffset;
    }
  }

  // Also scan central directory names if local scan found few entries
  if (entries.length < 3 && bytes.byteLength > 30) {
    const tailStart = Math.max(0, bytes.byteLength - 65536);
    for (let i = tailStart; i <= bytes.byteLength - 46 && entries.length < 64; i++) {
      if (
        bytes[i] === 0x50 &&
        bytes[i + 1] === 0x4b &&
        bytes[i + 2] === 0x01 &&
        bytes[i + 3] === 0x02
      ) {
        const nameLen = view.getUint16(i + 28, true);
        if (i + 46 + nameLen <= bytes.byteLength) {
          const name = asciiSlice(bytes, i + 46, i + 46 + nameLen);
          if (name && !entries.includes(name)) entries.push(name);
        }
      }
    }
  }

  return entries;
}

function detectEofAnomaly(bytes: Uint8Array, formatId: string): string | undefined {
  if (formatId === 'png' && bytes.byteLength > 24) {
    // Search for IEND chunk (49 45 4E 44 + 4-byte CRC)
    for (let i = bytes.byteLength - 12; i >= 8; i--) {
      if (
        bytes[i] === 0x49 &&
        bytes[i + 1] === 0x45 &&
        bytes[i + 2] === 0x4e &&
        bytes[i + 3] === 0x44
      ) {
        const expectedEnd = i + 8;
        const trailing = bytes.byteLength - expectedEnd;
        if (trailing > 8) {
          return `${trailing.toLocaleString()} extra trailing bytes detected after PNG IEND marker (possible appended payload or steganography).`;
        }
        break;
      }
    }
  } else if (formatId === 'jpeg' && bytes.byteLength > 16) {
    for (let i = bytes.byteLength - 2; i >= 2; i--) {
      if (bytes[i] === 0xff && bytes[i + 1] === 0xd9) {
        const trailing = bytes.byteLength - (i + 2);
        if (trailing > 16) {
          return `${trailing.toLocaleString()} extra trailing bytes detected after JPEG EOI (FF D9) marker.`;
        }
        break;
      }
    }
  } else if (formatId === 'pdf' && bytes.byteLength > 32) {
    const tailWindow = asciiSlice(bytes, Math.max(0, bytes.byteLength - 4096), bytes.byteLength);
    const eofIdx = tailWindow.lastIndexOf('%%EOF');
    if (eofIdx >= 0) {
      const trailing = tailWindow.length - (eofIdx + 5);
      if (trailing > 32) {
        return `${trailing.toLocaleString()} extra bytes detected after PDF %%EOF trailer.`;
      }
    }
  }
  return undefined;
}

function classifyTextFormat(bytes: Uint8Array): DetectedFileFormat | null {
  if (bytes.byteLength === 0) {
    return {
      id: 'txt',
      name: 'Empty / Plain Text File',
      category: 'Document & Data',
      trueExtension: '.txt',
      validExtensions: ['.txt', '.log', '.md', '.text'],
      trueMime: 'text/plain',
      signatureHex: '00 (Empty)',
      description: 'Zero-byte empty text file.',
      isHighRisk: false,
      previewKind: 'text',
      highlights: [],
    };
  }

  let hasUtf8Bom = false;
  let hasUtf16Bom = false;
  let bomLen = 0;

  if (matchBytesAt(bytes, 0, [0xef, 0xbb, 0xbf])) {
    hasUtf8Bom = true;
    bomLen = 3;
  } else if (matchBytesAt(bytes, 0, [0xff, 0xfe]) || matchBytesAt(bytes, 0, [0xfe, 0xff])) {
    hasUtf16Bom = true;
    bomLen = 2;
  }

  const sampleLen = Math.min(bytes.byteLength, 8192);
  let printableCount = 0;
  let nullCount = 0;

  for (let i = bomLen; i < sampleLen; i++) {
    const b = bytes[i];
    if (b === 0x00) {
      nullCount++;
    } else if (
      b === 0x09 ||
      b === 0x0a ||
      b === 0x0d ||
      (b >= 0x20 && b <= 0x7e) ||
      b >= 0x80
    ) {
      printableCount++;
    }
  }

  const checked = Math.max(1, sampleLen - bomLen);
  const printableRatio = printableCount / checked;

  if (!hasUtf16Bom && (nullCount > checked * 0.02 || printableRatio < 0.85)) {
    return null;
  }

  let decoded = '';
  try {
    const decoder = new TextDecoder(
      hasUtf16Bom
        ? bytes[0] === 0xfe
          ? 'utf-16be'
          : 'utf-16le'
        : 'utf-8',
      { fatal: false }
    );
    decoded = decoder.decode(bytes.subarray(0, Math.min(bytes.byteLength, 16384)));
  } catch {
    decoded = asciiSlice(bytes, 0, Math.min(bytes.byteLength, 8192));
  }

  const trimmed = decoded.replace(/^\uFEFF/, '').trimStart();
  const lowerHead = trimmed.slice(0, 600).toLowerCase();

  // 1. SVG Image (XML root <svg)
  if (
    /^<svg[\s>]/i.test(trimmed) ||
    (/^<\?xml[\s\S]{0,250}<svg[\s>]/i.test(trimmed))
  ) {
    const svgIdx = trimmed.toLowerCase().indexOf('<svg');
    return {
      id: 'svg',
      name: 'SVG Vector Image',
      category: 'Image',
      trueExtension: '.svg',
      validExtensions: ['.svg'],
      trueMime: 'image/svg+xml',
      signatureHex: bytesToHexSpaced(bytes, 0, Math.min(8, bytes.byteLength)),
      description: 'Scalable Vector Graphics XML image document.',
      isHighRisk: false,
      previewKind: 'svg',
      highlights: [{ start: 0, length: Math.min(Math.max(4, svgIdx + 4), 16), label: 'SVG XML Root' }],
    };
  }

  // 2. High-Risk Scripts (Shebang, PowerShell, Batch, Python)
  if (trimmed.startsWith('#!')) {
    const firstLine = trimmed.split(/\r?\n/, 1)[0].toLowerCase();
    if (firstLine.includes('python')) {
      return {
        id: 'py',
        name: 'Python Executable Script',
        category: 'Executable & Script',
        trueExtension: '.py',
        validExtensions: ['.py'],
        trueMime: 'text/x-python',
        signatureHex: '23 21 (#! Python)',
        description: 'Python interpreter script with executable shebang header.',
        isHighRisk: true,
        previewKind: 'blocked_executable',
        highlights: [{ start: 0, length: Math.min(firstLine.length, 24), label: 'Python Shebang' }],
      };
    }
    return {
      id: 'sh',
      name: 'POSIX / Bash Shell Script',
      category: 'Executable & Script',
      trueExtension: '.sh',
      validExtensions: ['.sh', '.bash', '.zsh'],
      trueMime: 'application/x-sh',
      signatureHex: '23 21 (#! Shell)',
      description: 'Unix/Linux shell script capable of executing system commands.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: Math.min(firstLine.length, 20), label: 'Shell Shebang' }],
    };
  }

  if (
    /@echo\s+off/i.test(lowerHead) ||
    /\b(?:setlocal\s+enabledelayedexpansion|cmd\.exe\s+\/c)\b/i.test(lowerHead)
  ) {
    return {
      id: 'bat',
      name: 'Windows Batch Script',
      category: 'Executable & Script',
      trueExtension: '.bat',
      validExtensions: ['.bat', '.cmd'],
      trueMime: 'application/x-bat',
      signatureHex: bytesToHexSpaced(bytes, 0, Math.min(9, bytes.byteLength)),
      description: 'Windows Command Prompt batch script with executable directives.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: Math.min(9, bytes.byteLength), label: 'Batch Header' }],
    };
  }

  if (
    /\b(?:powershell(?:\.exe)?|invoke-expression|invoke-webrequest|new-object\s+net\.webclient|start-process|set-mppreference)\b/i.test(
      lowerHead
    ) ||
    (/^\s*param\s*\(/i.test(trimmed) && /\$[a-z_][a-z0-9_]*/i.test(trimmed))
  ) {
    return {
      id: 'ps1',
      name: 'PowerShell Script',
      category: 'Executable & Script',
      trueExtension: '.ps1',
      validExtensions: ['.ps1', '.psm1'],
      trueMime: 'text/x-powershell',
      signatureHex: bytesToHexSpaced(bytes, 0, Math.min(10, bytes.byteLength)),
      description: 'Windows PowerShell script with active commandlet instructions.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: Math.min(10, bytes.byteLength), label: 'PowerShell Directive' }],
    };
  }

  if (
    /^(?:import\s+[a-z0-9_.]+|from\s+[a-z0-9_.]+\s+import\s+)/m.test(trimmed) &&
    (/\bdef\s+[a-z_]\w*\s*\(/m.test(trimmed) || /\bif\s+__name__\s*==/m.test(trimmed))
  ) {
    return {
      id: 'py',
      name: 'Python Script',
      category: 'Executable & Script',
      trueExtension: '.py',
      validExtensions: ['.py'],
      trueMime: 'text/x-python',
      signatureHex: bytesToHexSpaced(bytes, 0, Math.min(8, bytes.byteLength)),
      description: 'Python source script containing module imports and function definitions.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: Math.min(8, bytes.byteLength), label: 'Python Import' }],
    };
  }

  // 3. HTML Document
  if (
    /^<!doctype\s+html/i.test(trimmed) ||
    /^<html[\s>]/i.test(trimmed) ||
    (/<(?:head|body|script|div|table)[\s>]/i.test(trimmed.slice(0, 300)) &&
      /<\/(?:html|head|body|div|script)>/i.test(trimmed))
  ) {
    return {
      id: 'html',
      name: 'HTML Web Document',
      category: 'Document & Data',
      trueExtension: '.html',
      validExtensions: ['.html', '.htm'],
      trueMime: 'text/html',
      signatureHex: bytesToHexSpaced(bytes, 0, Math.min(15, bytes.byteLength)),
      description: 'HyperText Markup Language document.',
      isHighRisk: false,
      previewKind: 'text',
      highlights: [{ start: 0, length: Math.min(15, bytes.byteLength), label: 'HTML Declaration' }],
    };
  }

  // 4. XML Document
  if (/^<\?xml\s+/i.test(trimmed)) {
    return {
      id: 'xml',
      name: 'XML Structured Document',
      category: 'Document & Data',
      trueExtension: '.xml',
      validExtensions: ['.xml', '.plist', '.rss', '.atom', '.xaml'],
      trueMime: 'application/xml',
      signatureHex: '3C 3F 78 6D 6C (<?xml)',
      description: 'Extensible Markup Language structured data file.',
      isHighRisk: false,
      previewKind: 'text',
      highlights: [{ start: bomLen, length: 5, label: 'XML Prolog' }],
    };
  }

  // 5. JSON Data
  if (
    (trimmed.startsWith('{') || trimmed.startsWith('[')) &&
    bytes.byteLength <= 2 * 1024 * 1024
  ) {
    try {
      const fullStr = new TextDecoder('utf-8').decode(bytes).replace(/^\uFEFF/, '');
      JSON.parse(fullStr);
      return {
        id: 'json',
        name: 'JSON Data Document',
        category: 'Document & Data',
        trueExtension: '.json',
        validExtensions: ['.json', '.geojson', '.jsonl'],
        trueMime: 'application/json',
        signatureHex: bytesToHexSpaced(bytes, 0, Math.min(6, bytes.byteLength)),
        description: 'Valid JavaScript Object Notation structured data payload.',
        isHighRisk: false,
        previewKind: 'text',
        highlights: [{ start: bomLen, length: 1, label: 'JSON Root Token' }],
      };
    } catch {
      // Fall through to plain text / CSV check
    }
  }

  // 6. CSV Tabular Data
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0).slice(0, 6);
  if (lines.length >= 2) {
    const commaCounts = lines.map((l) => (l.match(/,/g) || []).length);
    if (
      commaCounts[0] >= 2 &&
      commaCounts.every((c) => c === commaCounts[0])
    ) {
      return {
        id: 'csv',
        name: 'CSV Spreadsheet Data',
        category: 'Document & Data',
        trueExtension: '.csv',
        validExtensions: ['.csv'],
        trueMime: 'text/csv',
        signatureHex: bytesToHexSpaced(bytes, 0, Math.min(8, bytes.byteLength)),
        description: `Comma-separated tabular text (${commaCounts[0] + 1} consistent columns detected).`,
        isHighRisk: false,
        previewKind: 'text',
        highlights: [{ start: bomLen, length: Math.min(8, bytes.byteLength - bomLen), label: 'CSV Header Row' }],
      };
    }
  }

  // 7. Plain UTF-8 / UTF-16 Text
  return {
    id: 'txt',
    name: hasUtf16Bom
      ? 'Plain Text (UTF-16 BOM)'
      : hasUtf8Bom
      ? 'Plain Text (UTF-8 BOM)'
      : 'Plain UTF-8 Text Document',
    category: 'Document & Data',
    trueExtension: '.txt',
    validExtensions: [
      '.txt',
      '.log',
      '.md',
      '.markdown',
      '.ini',
      '.cfg',
      '.conf',
      '.env',
      '.yaml',
      '.yml',
      '.toml',
      '.css',
      '.js',
      '.ts',
      '.tsx',
      '.jsx',
      '.sql',
      '.c',
      '.cpp',
      '.h',
      '.java',
      '.go',
      '.rs',
    ],
    trueMime: 'text/plain',
    signatureHex: hasUtf8Bom
      ? 'EF BB BF (UTF-8 BOM)'
      : hasUtf16Bom
      ? `${bytesToHexSpaced(bytes, 0, 2)} (UTF-16 BOM)`
      : `${bytesToHexSpaced(bytes, 0, Math.min(6, bytes.byteLength))} (Printable UTF-8)`,
    description: `Human-readable plain text (${Math.round(printableRatio * 100)}% printable byte distribution).`,
    isHighRisk: false,
    previewKind: 'text',
    highlights: hasUtf8Bom
      ? [{ start: 0, length: 3, label: 'UTF-8 BOM' }]
      : hasUtf16Bom
      ? [{ start: 0, length: 2, label: 'UTF-16 BOM' }]
      : [{ start: 0, length: Math.min(8, bytes.byteLength), label: 'UTF-8 Text Stream' }],
  };
}

/**
 * Pure synchronous binary magic-byte and structural signature detector covering 45+ formats.
 */
export function detectTrueFileFormat(bytes: Uint8Array): DetectedFileFormat {
  const len = bytes.byteLength;

  // ===================== 1. IMAGES =====================
  if (matchBytesAt(bytes, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return {
      id: 'png',
      name: 'PNG Raster Image',
      category: 'Image',
      trueExtension: '.png',
      validExtensions: ['.png'],
      trueMime: 'image/png',
      signatureHex: '89 50 4E 47 0D 0A 1A 0A',
      description: 'Portable Network Graphics lossless bitmap image.',
      isHighRisk: false,
      previewKind: 'image',
      highlights: [{ start: 0, length: 8, label: 'PNG Magic Header' }],
      eofAnomaly: detectEofAnomaly(bytes, 'png'),
    };
  }

  if (matchBytesAt(bytes, 0, [0xff, 0xd8, 0xff])) {
    return {
      id: 'jpeg',
      name: 'JPEG Image',
      category: 'Image',
      trueExtension: '.jpg',
      validExtensions: ['.jpg', '.jpeg', '.jpe', '.jfif'],
      trueMime: 'image/jpeg',
      signatureHex: bytesToHexSpaced(bytes, 0, Math.min(4, len)),
      description: 'Joint Photographic Experts Group compressed image.',
      isHighRisk: false,
      previewKind: 'image',
      highlights: [{ start: 0, length: 3, label: 'JPEG SOI Marker' }],
      eofAnomaly: detectEofAnomaly(bytes, 'jpeg'),
    };
  }

  if (
    matchBytesAt(bytes, 0, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61]) ||
    matchBytesAt(bytes, 0, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61])
  ) {
    return {
      id: 'gif',
      name: 'GIF Image',
      category: 'Image',
      trueExtension: '.gif',
      validExtensions: ['.gif'],
      trueMime: 'image/gif',
      signatureHex: bytesToHexSpaced(bytes, 0, 6),
      description: 'Graphics Interchange Format image/animation.',
      isHighRisk: false,
      previewKind: 'image',
      highlights: [{ start: 0, length: 6, label: 'GIF87a/89a Header' }],
    };
  }

  // RIFF Containers: WebP, WAV, AVI
  if (matchBytesAt(bytes, 0, [0x52, 0x49, 0x46, 0x46]) && len >= 12) {
    const fourCC = asciiSlice(bytes, 8, 12);
    if (fourCC === 'WEBP') {
      return {
        id: 'webp',
        name: 'WebP Image',
        category: 'Image',
        trueExtension: '.webp',
        validExtensions: ['.webp'],
        trueMime: 'image/webp',
        signatureHex: '52 49 46 46 ... 57 45 42 50',
        description: 'Google WebP modern raster image inside RIFF container.',
        isHighRisk: false,
        previewKind: 'image',
        highlights: [
          { start: 0, length: 4, label: 'RIFF Header' },
          { start: 8, length: 4, label: 'WEBP Subtype' },
        ],
      };
    }
    if (fourCC === 'WAVE') {
      return {
        id: 'wav',
        name: 'WAV Uncompressed Audio',
        category: 'Audio & Video',
        trueExtension: '.wav',
        validExtensions: ['.wav', '.wave'],
        trueMime: 'audio/wav',
        signatureHex: '52 49 46 46 ... 57 41 56 45',
        description: 'Waveform Audio File Format (RIFF WAVE).',
        isHighRisk: false,
        previewKind: 'audio',
        highlights: [
          { start: 0, length: 4, label: 'RIFF Header' },
          { start: 8, length: 4, label: 'WAVE Subtype' },
        ],
      };
    }
    if (fourCC === 'AVI ') {
      return {
        id: 'avi',
        name: 'AVI Video Container',
        category: 'Audio & Video',
        trueExtension: '.avi',
        validExtensions: ['.avi'],
        trueMime: 'video/x-msvideo',
        signatureHex: '52 49 46 46 ... 41 56 49 20',
        description: 'Audio Video Interleave multimedia container.',
        isHighRisk: false,
        previewKind: 'video',
        highlights: [
          { start: 0, length: 4, label: 'RIFF Header' },
          { start: 8, length: 4, label: 'AVI Subtype' },
        ],
      };
    }
  }

  if (matchBytesAt(bytes, 0, [0x42, 0x4d]) && len >= 14) {
    return {
      id: 'bmp',
      name: 'BMP Bitmap Image',
      category: 'Image',
      trueExtension: '.bmp',
      validExtensions: ['.bmp', '.dib'],
      trueMime: 'image/bmp',
      signatureHex: '42 4D (BM)',
      description: 'Windows Device-Independent Bitmap image.',
      isHighRisk: false,
      previewKind: 'image',
      highlights: [{ start: 0, length: 2, label: 'BMP Header' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0x00, 0x00, 0x01, 0x00]) && len >= 6) {
    return {
      id: 'ico',
      name: 'Windows Icon Image',
      category: 'Image',
      trueExtension: '.ico',
      validExtensions: ['.ico'],
      trueMime: 'image/x-icon',
      signatureHex: '00 00 01 00',
      description: 'Windows ICO raster icon container.',
      isHighRisk: false,
      previewKind: 'image',
      highlights: [{ start: 0, length: 4, label: 'ICO Magic' }],
    };
  }

  if (
    matchBytesAt(bytes, 0, [0x49, 0x49, 0x2a, 0x00]) ||
    matchBytesAt(bytes, 0, [0x4d, 0x4d, 0x00, 0x2a])
  ) {
    return {
      id: 'tiff',
      name: 'TIFF Image',
      category: 'Image',
      trueExtension: '.tif',
      validExtensions: ['.tif', '.tiff'],
      trueMime: 'image/tiff',
      signatureHex: bytesToHexSpaced(bytes, 0, 4),
      description: 'Tagged Image File Format raster graphic.',
      isHighRisk: false,
      previewKind: 'image',
      highlights: [{ start: 0, length: 4, label: 'TIFF Byte Order' }],
    };
  }

  // ===================== 2. EXECUTABLES (HIGH RISK) =====================
  if (matchBytesAt(bytes, 0, [0x4d, 0x5a]) && len >= 2) {
    return {
      id: 'pe_exe',
      name: 'Windows PE Executable / DLL',
      category: 'Executable & Script',
      trueExtension: '.exe',
      validExtensions: ['.exe', '.dll', '.sys', '.scr', '.cpl', '.ocx', '.msi'],
      trueMime: 'application/vnd.microsoft.portable-executable',
      signatureHex: '4D 5A (MZ)',
      description: 'Windows Portable Executable binary (MZ DOS stub). High-risk malware masquerade vector.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: 2, label: 'MZ PE Magic' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0x7f, 0x45, 0x4c, 0x46])) {
    return {
      id: 'elf',
      name: 'Linux ELF Executable / Shared Object',
      category: 'Executable & Script',
      trueExtension: '.elf',
      validExtensions: ['.elf', '.so', '.bin', '.out', '(none)'],
      trueMime: 'application/x-elf',
      signatureHex: '7F 45 4C 46 (\\x7FELF)',
      description: 'Executable and Linkable Format native Unix/Linux binary.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: 4, label: 'ELF Magic' }],
    };
  }

  if (
    matchBytesAt(bytes, 0, [0xcf, 0xfa, 0xed, 0xfe]) ||
    matchBytesAt(bytes, 0, [0xfe, 0xed, 0xfa, 0xcf]) ||
    matchBytesAt(bytes, 0, [0xce, 0xfa, 0xed, 0xfe]) ||
    matchBytesAt(bytes, 0, [0xfe, 0xed, 0xfa, 0xce])
  ) {
    return {
      id: 'macho',
      name: 'macOS Mach-O Binary',
      category: 'Executable & Script',
      trueExtension: '.macho',
      validExtensions: ['.macho', '.dylib', '.o', '.bin', '(none)'],
      trueMime: 'application/x-mach-binary',
      signatureHex: bytesToHexSpaced(bytes, 0, 4),
      description: 'Apple macOS / iOS native Mach-O executable binary.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: 4, label: 'Mach-O Magic' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0xca, 0xfe, 0xba, 0xbe]) && len >= 8) {
    // Disambiguate Java Class (major version >= 45 at bytes 6..7) vs Mach-O Universal Fat Binary
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const javaMajor = view.getUint16(6, false);
    if (javaMajor >= 45 && javaMajor <= 90) {
      return {
        id: 'java_class',
        name: 'Java Compiled Bytecode Class',
        category: 'Executable & Script',
        trueExtension: '.class',
        validExtensions: ['.class'],
        trueMime: 'application/java-vm',
        signatureHex: 'CA FE BA BE',
        description: `Compiled JVM bytecode class file (major version ${javaMajor}).`,
        isHighRisk: true,
        previewKind: 'blocked_executable',
        highlights: [{ start: 0, length: 4, label: 'Java Class Magic' }],
      };
    }
    return {
      id: 'macho_fat',
      name: 'macOS Universal Mach-O Binary',
      category: 'Executable & Script',
      trueExtension: '.macho',
      validExtensions: ['.macho', '.dylib', '.bin', '(none)'],
      trueMime: 'application/x-mach-binary',
      signatureHex: 'CA FE BA BE',
      description: 'Apple Universal (Fat) multi-architecture Mach-O binary.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: 4, label: 'Fat Mach-O Magic' }],
    };
  }

  if (
    matchBytesAt(bytes, 0, [0x4c, 0x00, 0x00, 0x00]) &&
    (len < 20 || matchBytesAt(bytes, 4, [0x01, 0x14, 0x02, 0x00]))
  ) {
    return {
      id: 'lnk',
      name: 'Windows Shell Shortcut (.LNK)',
      category: 'Executable & Script',
      trueExtension: '.lnk',
      validExtensions: ['.lnk'],
      trueMime: 'application/x-ms-shortcut',
      signatureHex: '4C 00 00 00 01 14 02 00',
      description: 'Windows Shell Link shortcut — frequently abused to launch hidden PowerShell/CMD payloads.',
      isHighRisk: true,
      previewKind: 'blocked_executable',
      highlights: [{ start: 0, length: Math.min(8, len), label: 'ShellLink Header' }],
    };
  }

  // ===================== 3. DOCUMENTS & DATABASES =====================
  if (matchBytesAt(bytes, 0, [0x25, 0x50, 0x44, 0x46])) {
    return {
      id: 'pdf',
      name: 'PDF Document',
      category: 'Document & Data',
      trueExtension: '.pdf',
      validExtensions: ['.pdf'],
      trueMime: 'application/pdf',
      signatureHex: '25 50 44 46 (%PDF)',
      description: 'Adobe Portable Document Format file.',
      isHighRisk: false,
      previewKind: 'pdf',
      highlights: [{ start: 0, length: Math.min(8, len), label: 'PDF Header' }],
      eofAnomaly: detectEofAnomaly(bytes, 'pdf'),
    };
  }

  if (matchBytesAt(bytes, 0, [0x7b, 0x5c, 0x72, 0x74, 0x66])) {
    return {
      id: 'rtf',
      name: 'Rich Text Format Document',
      category: 'Document & Data',
      trueExtension: '.rtf',
      validExtensions: ['.rtf'],
      trueMime: 'application/rtf',
      signatureHex: '7B 5C 72 74 66 ({\\rtf)',
      description: 'Microsoft Rich Text Format document.',
      isHighRisk: false,
      previewKind: 'text',
      highlights: [{ start: 0, length: 5, label: 'RTF Header' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) {
    return {
      id: 'ole',
      name: 'Legacy MS Office OLE2 Compound Document',
      category: 'Document & Data',
      trueExtension: '.doc',
      validExtensions: ['.doc', '.xls', '.ppt', '.msg', '.msi'],
      trueMime: 'application/msword',
      signatureHex: 'D0 CF 11 E0 A1 B1 1A E1',
      description: 'Microsoft Compound File Binary Format (legacy Word .doc, Excel .xls, PowerPoint .ppt, or Outlook .msg).',
      isHighRisk: false,
      previewKind: 'none',
      highlights: [{ start: 0, length: 8, label: 'OLE2 Magic' }],
    };
  }

  if (
    matchBytesAt(bytes, 0, [
      0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33,
      0x00,
    ])
  ) {
    return {
      id: 'sqlite',
      name: 'SQLite 3 Database',
      category: 'Document & Data',
      trueExtension: '.sqlite',
      validExtensions: ['.sqlite', '.sqlite3', '.db', '.db3', '.s3db'],
      trueMime: 'application/vnd.sqlite3',
      signatureHex: '53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00',
      description: 'SQLite relational database file.',
      isHighRisk: false,
      previewKind: 'none',
      highlights: [{ start: 0, length: 16, label: 'SQLite 3 Magic' }],
    };
  }

  // ===================== 4. ZIP-BASED CONTAINERS (OOXML, APK, JAR, EPUB, ZIP) =====================
  if (
    matchBytesAt(bytes, 0, [0x50, 0x4b, 0x03, 0x04]) ||
    matchBytesAt(bytes, 0, [0x50, 0x4b, 0x05, 0x06]) ||
    matchBytesAt(bytes, 0, [0x50, 0x4b, 0x07, 0x08])
  ) {
    const entries = inspectZipEntries(bytes);
    const lowerEntries = entries.map((e) => e.toLowerCase());

    if (lowerEntries.some((e) => e === 'androidmanifest.xml' || e.endsWith('/androidmanifest.xml'))) {
      return {
        id: 'apk',
        name: 'Android Application Package (APK)',
        category: 'Executable & Script',
        trueExtension: '.apk',
        validExtensions: ['.apk'],
        trueMime: 'application/vnd.android.package-archive',
        signatureHex: '50 4B 03 04 (+ AndroidManifest.xml)',
        description: 'Installable Android executable package containing AndroidManifest.xml inside ZIP container.',
        isHighRisk: true,
        previewKind: 'blocked_executable',
        highlights: [{ start: 0, length: 4, label: 'PK ZIP Header' }],
        archiveEntries: entries.slice(0, 16),
      };
    }

    if (lowerEntries.some((e) => e.startsWith('word/'))) {
      return {
        id: 'docx',
        name: 'Microsoft Word Document (OOXML)',
        category: 'Document & Data',
        trueExtension: '.docx',
        validExtensions: ['.docx', '.docm', '.dotx'],
        trueMime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        signatureHex: '50 4B 03 04 (+ word/)',
        description: 'Office Open XML Word document archive.',
        isHighRisk: false,
        previewKind: 'archive',
        highlights: [{ start: 0, length: 4, label: 'OOXML ZIP Magic' }],
        archiveEntries: entries.slice(0, 16),
      };
    }

    if (lowerEntries.some((e) => e.startsWith('xl/'))) {
      return {
        id: 'xlsx',
        name: 'Microsoft Excel Workbook (OOXML)',
        category: 'Document & Data',
        trueExtension: '.xlsx',
        validExtensions: ['.xlsx', '.xlsm', '.xltx'],
        trueMime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        signatureHex: '50 4B 03 04 (+ xl/)',
        description: 'Office Open XML Excel spreadsheet archive.',
        isHighRisk: false,
        previewKind: 'archive',
        highlights: [{ start: 0, length: 4, label: 'OOXML ZIP Magic' }],
        archiveEntries: entries.slice(0, 16),
      };
    }

    if (lowerEntries.some((e) => e.startsWith('ppt/'))) {
      return {
        id: 'pptx',
        name: 'Microsoft PowerPoint Deck (OOXML)',
        category: 'Document & Data',
        trueExtension: '.pptx',
        validExtensions: ['.pptx', '.pptm', '.potx'],
        trueMime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        signatureHex: '50 4B 03 04 (+ ppt/)',
        description: 'Office Open XML PowerPoint presentation archive.',
        isHighRisk: false,
        previewKind: 'archive',
        highlights: [{ start: 0, length: 4, label: 'OOXML ZIP Magic' }],
        archiveEntries: entries.slice(0, 16),
      };
    }

    if (lowerEntries.some((e) => e === 'meta-inf/manifest.mf')) {
      return {
        id: 'jar',
        name: 'Java Archive Executable (JAR)',
        category: 'Executable & Script',
        trueExtension: '.jar',
        validExtensions: ['.jar', '.war'],
        trueMime: 'application/java-archive',
        signatureHex: '50 4B 03 04 (+ META-INF/MANIFEST.MF)',
        description: 'Executable Java Archive containing compiled JVM classes and manifest.',
        isHighRisk: true,
        previewKind: 'blocked_executable',
        highlights: [{ start: 0, length: 4, label: 'PK JAR Header' }],
        archiveEntries: entries.slice(0, 16),
      };
    }

    if (lowerEntries.includes('mimetype') && asciiSlice(bytes, 0, Math.min(128, len)).includes('epub')) {
      return {
        id: 'epub',
        name: 'EPUB Digital Book',
        category: 'Document & Data',
        trueExtension: '.epub',
        validExtensions: ['.epub'],
        trueMime: 'application/epub+zip',
        signatureHex: '50 4B 03 04 (+ epub)',
        description: 'Open eBook ZIP container.',
        isHighRisk: false,
        previewKind: 'archive',
        highlights: [{ start: 0, length: 4, label: 'PK EPUB Header' }],
        archiveEntries: entries.slice(0, 16),
      };
    }

    return {
      id: 'zip',
      name: 'ZIP Compressed Archive',
      category: 'Archive & Disk Image',
      trueExtension: '.zip',
      validExtensions: ['.zip'],
      trueMime: 'application/zip',
      signatureHex: bytesToHexSpaced(bytes, 0, 4),
      description: 'Standard PKZIP compressed archive container.',
      isHighRisk: false,
      previewKind: 'archive',
      highlights: [{ start: 0, length: 4, label: 'PKZIP Magic' }],
      archiveEntries: entries.slice(0, 16),
    };
  }

  // ===================== 5. OTHER ARCHIVES & DISK IMAGES =====================
  if (matchBytesAt(bytes, 0, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) {
    return {
      id: 'rar',
      name: 'RAR Archive',
      category: 'Archive & Disk Image',
      trueExtension: '.rar',
      validExtensions: ['.rar'],
      trueMime: 'application/vnd.rar',
      signatureHex: '52 61 72 21 1A 07',
      description: 'Roshal Archive (RAR4/RAR5) compressed container.',
      isHighRisk: false,
      previewKind: 'none',
      highlights: [{ start: 0, length: 6, label: 'RAR Magic' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) {
    return {
      id: '7z',
      name: '7-Zip Archive',
      category: 'Archive & Disk Image',
      trueExtension: '.7z',
      validExtensions: ['.7z'],
      trueMime: 'application/x-7z-compressed',
      signatureHex: '37 7A BC AF 27 1C',
      description: '7-Zip LZMA/LZMA2 compressed archive.',
      isHighRisk: false,
      previewKind: 'none',
      highlights: [{ start: 0, length: 6, label: '7-Zip Magic' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0x1f, 0x8b])) {
    return {
      id: 'gzip',
      name: 'GZIP Compressed Stream',
      category: 'Archive & Disk Image',
      trueExtension: '.gz',
      validExtensions: ['.gz', '.gzip', '.tgz'],
      trueMime: 'application/gzip',
      signatureHex: '1F 8B',
      description: 'GNU Zip compressed file or tarball stream.',
      isHighRisk: false,
      previewKind: 'none',
      highlights: [{ start: 0, length: 2, label: 'GZIP Magic' }],
    };
  }

  if (len >= 262 && matchBytesAt(bytes, 257, [0x75, 0x73, 0x74, 0x61, 0x72])) {
    return {
      id: 'tar',
      name: 'POSIX TAR Archive',
      category: 'Archive & Disk Image',
      trueExtension: '.tar',
      validExtensions: ['.tar'],
      trueMime: 'application/x-tar',
      signatureHex: '75 73 74 61 72 (ustar @ +257)',
      description: 'Unix Tape Archive container.',
      isHighRisk: false,
      previewKind: 'none',
      highlights: [],
    };
  }

  if (
    matchBytesAt(bytes, 0x8001, [0x43, 0x44, 0x30, 0x30, 0x31]) ||
    matchBytesAt(bytes, 0x8801, [0x43, 0x44, 0x30, 0x30, 0x31]) ||
    matchBytesAt(bytes, 0x9001, [0x43, 0x44, 0x30, 0x30, 0x31]) ||
    matchBytesAt(bytes, 0, [0x43, 0x44, 0x30, 0x30, 0x31])
  ) {
    return {
      id: 'iso',
      name: 'ISO 9660 Optical Disk Image',
      category: 'Archive & Disk Image',
      trueExtension: '.iso',
      validExtensions: ['.iso'],
      trueMime: 'application/x-iso9660-image',
      signatureHex: '43 44 30 30 31 (CD001)',
      description: 'ISO 9660 filesystem disk image (frequently used in Mark-of-the-Web bypasses).',
      isHighRisk: false,
      previewKind: 'none',
      highlights: matchBytesAt(bytes, 0, [0x43, 0x44, 0x30, 0x30, 0x31])
        ? [{ start: 0, length: 5, label: 'ISO CD001' }]
        : [],
    };
  }

  // ===================== 6. AUDIO & VIDEO =====================
  if (len >= 12 && matchBytesAt(bytes, 4, [0x66, 0x74, 0x79, 0x70])) {
    const brand = asciiSlice(bytes, 8, 12);
    if (brand === 'qt  ') {
      return {
        id: 'mov',
        name: 'QuickTime Video (MOV)',
        category: 'Audio & Video',
        trueExtension: '.mov',
        validExtensions: ['.mov', '.qt'],
        trueMime: 'video/quicktime',
        signatureHex: '66 74 79 70 71 74 20 20 (ftypqt)',
        description: 'Apple QuickTime ISO Base Media video.',
        isHighRisk: false,
        previewKind: 'video',
        highlights: [{ start: 4, length: 8, label: 'QuickTime ftyp' }],
      };
    }
    if (brand === 'M4A ' || brand === 'M4B ') {
      return {
        id: 'm4a',
        name: 'MPEG-4 Audio (M4A)',
        category: 'Audio & Video',
        trueExtension: '.m4a',
        validExtensions: ['.m4a', '.mp4', '.m4b'],
        trueMime: 'audio/mp4',
        signatureHex: `66 74 79 70 (ftyp${brand.trim()})`,
        description: 'AAC / MPEG-4 Audio container.',
        isHighRisk: false,
        previewKind: 'audio',
        highlights: [{ start: 4, length: 8, label: 'M4A ftyp' }],
      };
    }
    return {
      id: 'mp4',
      name: 'MP4 Video Container',
      category: 'Audio & Video',
      trueExtension: '.mp4',
      validExtensions: ['.mp4', '.m4v', '.mov', '.3gp'],
      trueMime: 'video/mp4',
      signatureHex: `66 74 79 70 (ftyp${brand.trim() || 'mp4'})`,
      description: 'ISO Base Media MPEG-4 video container.',
      isHighRisk: false,
      previewKind: 'video',
      highlights: [{ start: 4, length: 8, label: 'MP4 ftyp Box' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0x1a, 0x45, 0xdf, 0xa3])) {
    const ebmlHead = asciiSlice(bytes, 0, Math.min(64, len)).toLowerCase();
    const isWebm = ebmlHead.includes('webm');
    return {
      id: isWebm ? 'webm' : 'mkv',
      name: isWebm ? 'WebM Video' : 'Matroska Video (MKV)',
      category: 'Audio & Video',
      trueExtension: isWebm ? '.webm' : '.mkv',
      validExtensions: isWebm ? ['.webm'] : ['.mkv', '.webm', '.mka'],
      trueMime: isWebm ? 'video/webm' : 'video/x-matroska',
      signatureHex: '1A 45 DF A3 (EBML)',
      description: isWebm
        ? 'Open WebM multimedia container (EBML).'
        : 'Matroska multimedia container (EBML).',
      isHighRisk: false,
      previewKind: 'video',
      highlights: [{ start: 0, length: 4, label: 'EBML Magic' }],
    };
  }

  if (
    matchBytesAt(bytes, 0, [0x49, 0x44, 0x33]) ||
    matchBytesAt(bytes, 0, [0xff, 0xfb]) ||
    matchBytesAt(bytes, 0, [0xff, 0xf3]) ||
    matchBytesAt(bytes, 0, [0xff, 0xf2])
  ) {
    const isId3 = bytes[0] === 0x49;
    return {
      id: 'mp3',
      name: 'MP3 Audio Stream',
      category: 'Audio & Video',
      trueExtension: '.mp3',
      validExtensions: ['.mp3'],
      trueMime: 'audio/mpeg',
      signatureHex: isId3 ? '49 44 33 (ID3)' : bytesToHexSpaced(bytes, 0, 2),
      description: isId3
        ? 'MPEG Audio Layer III with ID3v2 metadata tag.'
        : 'Raw MPEG Audio Layer III frame sync stream.',
      isHighRisk: false,
      previewKind: 'audio',
      highlights: [{ start: 0, length: isId3 ? 3 : 2, label: isId3 ? 'ID3v2 Tag' : 'MP3 Frame Sync' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0x66, 0x4c, 0x61, 0x43])) {
    return {
      id: 'flac',
      name: 'FLAC Lossless Audio',
      category: 'Audio & Video',
      trueExtension: '.flac',
      validExtensions: ['.flac'],
      trueMime: 'audio/flac',
      signatureHex: '66 4C 61 43 (fLaC)',
      description: 'Free Lossless Audio Codec stream.',
      isHighRisk: false,
      previewKind: 'audio',
      highlights: [{ start: 0, length: 4, label: 'fLaC Magic' }],
    };
  }

  if (matchBytesAt(bytes, 0, [0x4f, 0x67, 0x67, 0x53])) {
    return {
      id: 'ogg',
      name: 'OGG Audio / Media',
      category: 'Audio & Video',
      trueExtension: '.ogg',
      validExtensions: ['.ogg', '.oga', '.ogv', '.opus'],
      trueMime: 'audio/ogg',
      signatureHex: '4F 67 67 53 (OggS)',
      description: 'Xiph.Org Ogg multimedia container.',
      isHighRisk: false,
      previewKind: 'audio',
      highlights: [{ start: 0, length: 4, label: 'OggS Magic' }],
    };
  }

  // ===================== 7. TEXT / STRUCTURED / SCRIPT HEURISTICS =====================
  const textDetected = classifyTextFormat(bytes);
  if (textDetected) return textDetected;

  // ===================== 8. UNKNOWN BINARY FALLBACK =====================
  return {
    id: 'unknown_bin',
    name: 'Unrecognized Raw Binary Data',
    category: 'Unknown Binary',
    trueExtension: '.bin',
    validExtensions: ['.bin', '.dat', '.raw'],
    trueMime: 'application/octet-stream',
    signatureHex: bytesToHexSpaced(bytes, 0, Math.min(8, len)) || '00',
    description: 'Raw or custom proprietary binary structure without a standard public file header.',
    isHighRisk: false,
    previewKind: 'none',
    highlights: len > 0 ? [{ start: 0, length: Math.min(4, len), label: 'Leading Bytes' }] : [],
  };
}

function buildHexHeader(bytes: Uint8Array, highlights: HexHighlightRange[]): HexHeaderByte[] {
  const count = Math.min(64, bytes.byteLength);
  const rows: HexHeaderByte[] = [];

  for (let i = 0; i < count; i++) {
    const val = bytes[i];
    const match = highlights.find((h) => i >= h.start && i < h.start + h.length);
    rows.push({
      offset: i,
      hex: val.toString(16).toUpperCase().padStart(2, '0'),
      decimal: val,
      ascii: val >= 0x20 && val <= 0x7e ? String.fromCharCode(val) : '.',
      isHighlighted: Boolean(match),
      highlightLabel: match?.label,
    });
  }

  return rows;
}

/**
 * Full end-to-end forensic spoof analysis combining SHA-256 hashing, 45+ format detection,
 * extension mismatch classification, hex header extraction, and safe preview snippet.
 */
export async function analyzeFileSpoof(
  filename: string,
  claimedMime: string,
  bytes: Uint8Array
): Promise<FileSpoofAnalysisReport> {
  const claimedExtension = extractClaimedExtension(filename);
  const detected = detectTrueFileFormat(bytes);
  const sha256 = await computeSha256Hex(bytes);

  const isExtensionMatch =
    claimedExtension !== '(none)' &&
    detected.validExtensions.includes(claimedExtension.toLowerCase());

  let verdict: SpoofVerdict;
  let verdictTitle: string;
  let verdictDetail: string;

  if (isExtensionMatch) {
    verdict = 'authentic';
    verdictTitle = 'AUTHENTIC MATCH';
    verdictDetail = `Claimed extension (${claimedExtension}) accurately matches the binary signature for ${detected.name}.`;
  } else if (detected.isHighRisk) {
    verdict = 'critical_masquerade';
    verdictTitle = 'CRITICAL THREAT — EXECUTABLE/SCRIPT MASQUERADE';
    verdictDetail = `Danger: This file claims to be "${claimedExtension}" (${claimedMime || 'unknown MIME'}) but its binary header is actually a ${detected.name} (${detected.trueExtension}). Do NOT run this file outside an isolated sandbox.`;
  } else {
    verdict = 'spoofed';
    verdictTitle = 'EXTENSION SPOOFED — MISMATCH DETECTED';
    verdictDetail = `Filename claims "${claimedExtension}", but true binary structure is ${detected.name} (${detected.trueExtension}). You can safely restore and preview the original file below.`;
  }

  let previewTextSnippet: string | undefined;
  if (
    detected.previewKind === 'text' ||
    detected.previewKind === 'svg' ||
    (detected.previewKind === 'blocked_executable' &&
      (detected.id === 'sh' || detected.id === 'py' || detected.id === 'ps1' || detected.id === 'bat'))
  ) {
    try {
      previewTextSnippet = new TextDecoder('utf-8', { fatal: false }).decode(
        bytes.subarray(0, Math.min(bytes.byteLength, 24_000))
      );
    } catch {
      previewTextSnippet = asciiSlice(bytes, 0, Math.min(bytes.byteLength, 8_000));
    }
  }

  return {
    originalFilename: filename,
    claimedExtension,
    claimedMime: claimedMime || 'application/octet-stream (browser unknown)',
    sizeBytes: bytes.byteLength,
    sha256,
    detected,
    verdict,
    verdictTitle,
    verdictDetail,
    restoredFilename: buildRestoredFilename(filename, detected.trueExtension),
    hexHeader: buildHexHeader(bytes, detected.highlights),
    previewTextSnippet,
  };
}

// ===================== PURE-TS VALID SYNTHETIC PNG GENERATOR FOR DEMO =====================
const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[n] = c >>> 0;
  }
  return tbl;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.byteLength; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function adler32(bytes: Uint8Array): number {
  let a = 1;
  let b = 0;
  for (let i = 0; i < bytes.byteLength; i++) {
    a = (a + bytes[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

function buildPngChunk(type: string, data: Uint8Array): Uint8Array {
  const chunk = new Uint8Array(12 + data.byteLength);
  const view = new DataView(chunk.buffer);
  view.setUint32(0, data.byteLength, false);
  for (let i = 0; i < 4; i++) chunk[4 + i] = type.charCodeAt(i);
  chunk.set(data, 8);
  const crcVal = crc32(chunk.subarray(4, 8 + data.byteLength));
  view.setUint32(8 + data.byteLength, crcVal, false);
  return chunk;
}

/**
 * Generates a real, spec-compliant, browser-renderable 96x64 PNG graphic (cyber shield pattern)
 * purely in TypeScript using uncompressed zlib stored blocks so it renders cleanly in <img> previews.
 */
export function buildValidSyntheticPng(): Uint8Array {
  const width = 96;
  const height = 64;
  const rowBytes = 1 + width * 4;
  const rawImage = new Uint8Array(rowBytes * height);

  for (let y = 0; y < height; y++) {
    const rowStart = y * rowBytes;
    rawImage[rowStart] = 0; // filter type 0 (None)
    for (let x = 0; x < width; x++) {
      const px = rowStart + 1 + x * 4;
      const dx = (x - width / 2) / 26;
      const dy = (y - height / 2) / 22;
      const dist = Math.sqrt(dx * dx + dy * dy);
      const isGrid = x % 12 === 0 || y % 12 === 0;
      const isRing = dist > 0.72 && dist < 0.92;
      const isCore = dist <= 0.42;

      if (isRing) {
        rawImage[px] = 0;
        rawImage[px + 1] = 240;
        rawImage[px + 2] = 255;
        rawImage[px + 3] = 255;
      } else if (isCore) {
        rawImage[px] = 16;
        rawImage[px + 1] = 185;
        rawImage[px + 2] = 129;
        rawImage[px + 3] = 255;
      } else if (isGrid) {
        rawImage[px] = 24;
        rawImage[px + 1] = 40;
        rawImage[px + 2] = 68;
        rawImage[px + 3] = 255;
      } else {
        rawImage[px] = 7;
        rawImage[px + 1] = 12;
        rawImage[px + 2] = 24;
        rawImage[px + 3] = 255;
      }
    }
  }

  // Wrap rawImage into a valid zlib stream with uncompressed deflate blocks (max 65535 bytes per block)
  const blockLen = rawImage.byteLength; // 24,640 bytes (< 65535 -> fits in 1 final block!)
  const zlibBuf = new Uint8Array(2 + 5 + blockLen + 4);
  const zView = new DataView(zlibBuf.buffer);
  zlibBuf[0] = 0x78; // CMF
  zlibBuf[1] = 0x01; // FLG (no dict, fastest)
  zlibBuf[2] = 0x01; // BFINAL=1, BTYPE=00 (stored)
  zView.setUint16(3, blockLen, true);
  zView.setUint16(5, ~blockLen & 0xffff, true);
  zlibBuf.set(rawImage, 7);
  zView.setUint32(7 + blockLen, adler32(rawImage), false);

  const ihdr = new Uint8Array(13);
  const ihdrView = new DataView(ihdr.buffer);
  ihdrView.setUint32(0, width, false);
  ihdrView.setUint32(4, height, false);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrChunk = buildPngChunk('IHDR', ihdr);
  const idatChunk = buildPngChunk('IDAT', zlibBuf);
  const iendChunk = buildPngChunk('IEND', new Uint8Array(0));

  const finalPng = new Uint8Array(
    sig.byteLength + ihdrChunk.byteLength + idatChunk.byteLength + iendChunk.byteLength
  );
  let pos = 0;
  finalPng.set(sig, pos);
  pos += sig.byteLength;
  finalPng.set(ihdrChunk, pos);
  pos += ihdrChunk.byteLength;
  finalPng.set(idatChunk, pos);
  pos += idatChunk.byteLength;
  finalPng.set(iendChunk, pos);

  return finalPng;
}

export type DemoSpoofSampleKind = 'spoofed-png' | 'spoofed-txt' | 'exe-masquerade';

export function generateDemoSpoofSample(kind: DemoSpoofSampleKind): {
  filename: string;
  claimedMime: string;
  bytes: Uint8Array;
} {
  if (kind === 'spoofed-png') {
    const textPayload =
      'INCIDENT RESPONSE EVIDENCE LOG — 2026-11-24\n' +
      '--------------------------------------------------\n' +
      'Notice: This file was renamed to "secret_notes.png" to bypass a plain-text egress filter.\n' +
      'True Binary Identity: UTF-8 Plain Text (.txt)\n' +
      'Status: Safely recovered and decoded in local browser RAM.\n';
    return {
      filename: 'secret_notes.png',
      claimedMime: 'image/png',
      bytes: new TextEncoder().encode(textPayload),
    };
  }

  if (kind === 'spoofed-txt') {
    return {
      filename: 'system_log.txt',
      claimedMime: 'text/plain',
      bytes: buildValidSyntheticPng(),
    };
  }

  // Harmless synthetic Windows PE Executable header masquerading as a PDF invoice
  const header = new Uint8Array(128);
  header.set([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff], 0);
  const stubText = new TextEncoder().encode('This program cannot be run in DOS mode.\r\n$PE\x00\x00L\x01SIMULATED_SAFE_PE_HEADER');
  header.set(stubText.subarray(0, Math.min(stubText.byteLength, header.byteLength - 24)), 24);

  return {
    filename: 'invoice_2026.pdf',
    claimedMime: 'application/pdf',
    bytes: header,
  };
}
