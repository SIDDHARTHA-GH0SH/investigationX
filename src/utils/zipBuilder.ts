// Pure TypeScript Store-Mode (compression = 0) ZIP Archive Builder
// Zero external dependencies — standard PKZIP Local File Headers (0x04034b50),
// Central Directory Headers (0x02014b50), EOCD (0x06054b50), and IEEE CRC32.

export interface ZipArchiveEntry {
  /** Relative path inside the ZIP archive (e.g. "recovered/Vacation_Backup/IMG_001.jpg") */
  path: string;
  /** Raw binary payload */
  data: Uint8Array;
  /** Optional modification timestamp */
  lastModified?: Date;
}

export interface ParsedZipEntryInfo {
  path: string;
  crc32: number;
  sizeBytes: number;
  compressionMethod: number;
  data: Uint8Array;
}

const LFH_SIG = 0x04034b50;
const CDH_SIG = 0x02014b50;
const EOCD_SIG = 0x06054b50;
const UTF8_FLAG = 0x0800; // General purpose bit 11: UTF-8 filename encoding

// Lazily initialized standard IEEE 802.3 CRC32 lookup table (polynomial 0xEDB88320)
let crc32Table: Uint32Array | null = null;

function getCrc32Table(): Uint32Array {
  if (crc32Table) return crc32Table;
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  crc32Table = table;
  return table;
}

/** Computes IEEE 802.3 CRC32 over any Uint8Array using a safe chunked loop */
export function computeCrc32(bytes: Uint8Array): number {
  const table = getCrc32Table();
  let crc = 0xffffffff;
  const CHUNK = 32768;
  for (let offset = 0; offset < bytes.length; offset += CHUNK) {
    const end = Math.min(offset + CHUNK, bytes.length);
    for (let i = offset; i < end; i++) {
      crc = table[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** Converts JS Date into MS-DOS 16-bit time & date fields for ZIP headers */
function toDosDateTime(date: Date): { dosTime: number; dosDate: number } {
  const year = Math.max(1980, Math.min(2107, date.getFullYear()));
  const month = date.getMonth() + 1;
  const day = date.getDate();
  const hours = date.getHours();
  const minutes = date.getMinutes();
  const seconds = Math.floor(date.getSeconds() / 2);

  const dosTime = ((hours & 0x1f) << 11) | ((minutes & 0x3f) << 5) | (seconds & 0x1f);
  const dosDate = (((year - 1980) & 0x7f) << 9) | ((month & 0x0f) << 5) | (day & 0x1f);
  return { dosTime, dosDate };
}

/**
 * Sanitizes a relative path for safe ZIP storage (prevents Zip Slip traversal,
 * normalizes slashes, strips control characters) and prefixes with `recovered/`.
 */
export function normalizeZipEntryPath(relativePath: string, prefix = 'recovered'): string {
  const normalizedSlashes = relativePath.replace(/\\/g, '/');
  const safeSegments = normalizedSlashes
    .split('/')
    .map((seg) => seg.replace(/[\x00-\x1f\x7f]/g, '').trim())
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');

  const safePrefix = prefix.replace(/^\/+|\/+$/g, '');
  if (safeSegments.length === 0) {
    return safePrefix ? `${safePrefix}/recovered_file.bin` : 'recovered_file.bin';
  }
  return safePrefix ? `${safePrefix}/${safeSegments.join('/')}` : safeSegments.join('/');
}

/** Deduplicates colliding ZIP paths deterministically (e.g. `a.jpg` -> `a (2).jpg`) */
export function deduplicateZipPaths(entries: ZipArchiveEntry[]): ZipArchiveEntry[] {
  const seen = new Map<string, number>();
  return entries.map((entry) => {
    const clean = normalizeZipEntryPath(entry.path, '');
    const lower = clean.toLowerCase();
    const count = seen.get(lower) ?? 0;
    seen.set(lower, count + 1);

    if (count === 0) {
      return { ...entry, path: clean };
    }

    const slashIdx = clean.lastIndexOf('/');
    const dir = slashIdx >= 0 ? clean.slice(0, slashIdx + 1) : '';
    const file = slashIdx >= 0 ? clean.slice(slashIdx + 1) : clean;
    const dotIdx = file.lastIndexOf('.');
    const uniqueName =
      dotIdx > 0
        ? `${file.slice(0, dotIdx)} (${count + 1})${file.slice(dotIdx)}`
        : `${file} (${count + 1})`;
    return { ...entry, path: `${dir}${uniqueName}` };
  });
}

/**
 * Builds a standards-compliant Store-Mode (`compression = 0`) ZIP archive in pure TypeScript.
 * Uses Local File Headers (`0x04034b50`), Central Directory Headers (`0x02014b50`),
 * End of Central Directory (`0x06054b50`), and IEEE CRC32 checksums.
 */
export function buildStoreZipArchive(rawEntries: ZipArchiveEntry[]): Uint8Array {
  const entries = deduplicateZipPaths(rawEntries);
  const encoder = new TextEncoder();

  interface PreparedEntry {
    nameBytes: Uint8Array;
    data: Uint8Array;
    crc32: number;
    dosTime: number;
    dosDate: number;
    localHeaderOffset: number;
  }

  const prepared: PreparedEntry[] = [];
  let localSectionLength = 0;
  let centralDirLength = 0;

  for (const entry of entries) {
    const nameBytes = encoder.encode(entry.path);
    const data = entry.data;
    const crc32 = computeCrc32(data);
    const { dosTime, dosDate } = toDosDateTime(entry.lastModified ?? new Date());

    prepared.push({
      nameBytes,
      data,
      crc32,
      dosTime,
      dosDate,
      localHeaderOffset: localSectionLength,
    });

    localSectionLength += 30 + nameBytes.length + data.byteLength;
    centralDirLength += 46 + nameBytes.length;
  }

  const totalSize = localSectionLength + centralDirLength + 22;
  const output = new Uint8Array(totalSize);
  const view = new DataView(output.buffer);

  // 1. Write Local File Headers + Uncompressed File Payloads
  let cursor = 0;
  for (const item of prepared) {
    view.setUint32(cursor, LFH_SIG, true); // Local file header signature
    view.setUint16(cursor + 4, 20, true); // Version needed to extract (2.0)
    view.setUint16(cursor + 6, UTF8_FLAG, true); // General purpose bit flag (UTF-8)
    view.setUint16(cursor + 8, 0, true); // Compression method: 0 (Store)
    view.setUint16(cursor + 10, item.dosTime, true); // Last mod file time
    view.setUint16(cursor + 12, item.dosDate, true); // Last mod file date
    view.setUint32(cursor + 14, item.crc32, true); // CRC-32
    view.setUint32(cursor + 18, item.data.byteLength, true); // Compressed size
    view.setUint32(cursor + 22, item.data.byteLength, true); // Uncompressed size
    view.setUint16(cursor + 26, item.nameBytes.length, true); // File name length
    view.setUint16(cursor + 28, 0, true); // Extra field length
    output.set(item.nameBytes, cursor + 30);
    output.set(item.data, cursor + 30 + item.nameBytes.length);
    cursor += 30 + item.nameBytes.length + item.data.byteLength;
  }

  // 2. Write Central Directory File Headers
  const centralDirOffset = cursor;
  for (const item of prepared) {
    view.setUint32(cursor, CDH_SIG, true); // Central directory signature
    view.setUint16(cursor + 4, 20, true); // Version made by
    view.setUint16(cursor + 6, 20, true); // Version needed to extract
    view.setUint16(cursor + 8, UTF8_FLAG, true); // General purpose bit flag (UTF-8)
    view.setUint16(cursor + 10, 0, true); // Compression method: 0 (Store)
    view.setUint16(cursor + 12, item.dosTime, true); // Last mod file time
    view.setUint16(cursor + 14, item.dosDate, true); // Last mod file date
    view.setUint32(cursor + 16, item.crc32, true); // CRC-32
    view.setUint32(cursor + 20, item.data.byteLength, true); // Compressed size
    view.setUint32(cursor + 24, item.data.byteLength, true); // Uncompressed size
    view.setUint16(cursor + 28, item.nameBytes.length, true); // File name length
    view.setUint16(cursor + 30, 0, true); // Extra field length
    view.setUint16(cursor + 32, 0, true); // File comment length
    view.setUint16(cursor + 34, 0, true); // Disk number start
    view.setUint16(cursor + 36, 0, true); // Internal file attributes
    view.setUint32(cursor + 38, 0, true); // External file attributes
    view.setUint32(cursor + 42, item.localHeaderOffset, true); // Relative offset of local header
    output.set(item.nameBytes, cursor + 46);
    cursor += 46 + item.nameBytes.length;
  }

  // 3. Write End of Central Directory Record (22 bytes)
  view.setUint32(cursor, EOCD_SIG, true); // End of central dir signature
  view.setUint16(cursor + 4, 0, true); // Number of this disk
  view.setUint16(cursor + 6, 0, true); // Disk where central directory starts
  view.setUint16(cursor + 8, prepared.length, true); // Entries on this disk
  view.setUint16(cursor + 10, prepared.length, true); // Total entries
  view.setUint32(cursor + 12, centralDirLength, true); // Size of central directory
  view.setUint32(cursor + 16, centralDirOffset, true); // Offset of start of central directory
  view.setUint16(cursor + 20, 0, true); // ZIP file comment length

  return output;
}

/** Parses a Store-Mode ZIP buffer back into its entries for verification & testing */
export function parseStoreZipEntries(zipBytes: Uint8Array): ParsedZipEntryInfo[] {
  if (zipBytes.length < 22) return [];
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  const decoder = new TextDecoder('utf-8');

  // Locate EOCD at the end
  let eocdOffset = -1;
  const searchFloor = Math.max(0, zipBytes.length - 65557);
  for (let i = zipBytes.length - 22; i >= searchFloor; i--) {
    if (view.getUint32(i, true) === EOCD_SIG) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) return [];

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  const results: ParsedZipEntryInfo[] = [];

  let cursor = cdOffset;
  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > eocdOffset) break;
    if (view.getUint32(cursor, true) !== CDH_SIG) break;

    const method = view.getUint16(cursor + 10, true);
    const crc32 = view.getUint32(cursor + 16, true);
    const compSize = view.getUint32(cursor + 20, true);
    const nameLen = view.getUint16(cursor + 28, true);
    const extraLen = view.getUint16(cursor + 30, true);
    const commentLen = view.getUint16(cursor + 32, true);
    const localOffset = view.getUint32(cursor + 42, true);

    const path = decoder.decode(zipBytes.subarray(cursor + 46, cursor + 46 + nameLen));

    // Read payload via local header
    const lfhNameLen = view.getUint16(localOffset + 26, true);
    const lfhExtraLen = view.getUint16(localOffset + 28, true);
    const dataStart = localOffset + 30 + lfhNameLen + lfhExtraLen;
    const data = zipBytes.slice(dataStart, dataStart + compSize);

    results.push({
      path,
      crc32,
      sizeBytes: compSize,
      compressionMethod: method,
      data,
    });

    cursor += 46 + nameLen + extraLen + commentLen;
  }

  return results;
}
