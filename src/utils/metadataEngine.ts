// Universal Client-Side Binary Metadata & GPS Extraction Engine
// Zero external dependencies — pure TypeScript + native browser/WebCrypto APIs

export type PrivacyRiskLevel = 'high' | 'medium' | 'clean';

export interface MetadataField {
  label: string;
  value: string;
  sensitive?: boolean;
  mono?: boolean;
}

export interface GpsTelemetry {
  latitude: number;
  longitude: number;
  latitudeDms: string;
  longitudeDms: string;
  altitudeMeters?: number;
  timestampUtc?: string;
  directionDegrees?: number;
  source: string;
}

export interface ZipEntryMeta {
  name: string;
  compressionMethod: string;
  compressedSize: number;
  uncompressedSize: number;
  modifiedAt: string;
}

export interface PrivacyFinding {
  category: 'gps' | 'author' | 'device' | 'software' | 'ai-prompt' | 'timestamps';
  severity: 'high' | 'medium';
  title: string;
  detail: string;
}

export interface MetadataReport {
  analyzedAtIso: string;
  file: {
    name: string;
    extension: string;
    claimedMime: string;
    detectedFormat: string;
    detectedCategory: 'image' | 'pdf' | 'office' | 'archive' | 'audio' | 'video' | 'generic';
    sizeBytes: number;
    sizeFormatted: string;
    lastModifiedUtc: string;
    lastModifiedLocal: string;
    sha256: string;
    sha1: string;
    canScrubImage: boolean;
    scrubMime?: 'image/jpeg' | 'image/png' | 'image/webp';
  };
  privacy: {
    level: PrivacyRiskLevel;
    headline: string;
    summary: string;
    findings: PrivacyFinding[];
  };
  gps: GpsTelemetry | null;
  sections: {
    deviceAndCamera: MetadataField[];
    authorAndSoftware: MetadataField[];
    timestamps: MetadataField[];
    technicalAndContainer: MetadataField[];
  };
  zipEntries: ZipEntryMeta[];
  rawStrings: string[];
  totalFieldsExtracted: number;
}

const MAX_STRING_SCAN_BYTES = 512 * 1024; // 512 KB cap for raw strings scan
const MAX_RAW_STRINGS = 40;
const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
const latin1Decoder = new TextDecoder('iso-8859-1', { fatal: false });

export function formatExactSize(bytes: number): string {
  const exact = `${bytes.toLocaleString('en-US')} bytes`;
  if (bytes < 1024) return exact;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB (${exact})`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB (${exact})`;
}

export function extractExtension(filename: string): string {
  const clean = filename.trim();
  const idx = clean.lastIndexOf('.');
  if (idx <= 0 || idx === clean.length - 1) return 'none';
  return clean.slice(idx + 1).toLowerCase();
}

/** Safe chunked ASCII decoding — never spreads large Uint8Arrays into String.fromCharCode */
export function decodeAsciiSafe(bytes: Uint8Array, start = 0, length?: number): string {
  const safeStart = Math.max(0, Math.min(start, bytes.length));
  const safeEnd =
    length === undefined
      ? bytes.length
      : Math.max(safeStart, Math.min(safeStart + length, bytes.length));
  const CHUNK = 4096;
  const parts: string[] = [];
  for (let i = safeStart; i < safeEnd; i += CHUNK) {
    const end = Math.min(i + CHUNK, safeEnd);
    let chunkStr = '';
    for (let j = i; j < end; j++) {
      chunkStr += String.fromCharCode(bytes[j]);
    }
    parts.push(chunkStr);
  }
  return parts.join('');
}

export function decodeUtf8Safe(bytes: Uint8Array, start = 0, length?: number): string {
  const safeStart = Math.max(0, Math.min(start, bytes.length));
  const safeEnd =
    length === undefined
      ? bytes.length
      : Math.max(safeStart, Math.min(safeStart + length, bytes.length));
  return utf8Decoder.decode(bytes.subarray(safeStart, safeEnd));
}

function bytesToHex(bytes: Uint8Array): string {
  const hexParts: string[] = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    hexParts[i] = bytes[i].toString(16).padStart(2, '0');
  }
  return hexParts.join('');
}

export async function computeFileHashes(
  bytes: Uint8Array
): Promise<{ sha256: string; sha1: string }> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const [sha256Buf, sha1Buf] = await Promise.all([
    globalThis.crypto.subtle.digest('SHA-256', copy),
    globalThis.crypto.subtle.digest('SHA-1', copy),
  ]);
  return {
    sha256: bytesToHex(new Uint8Array(sha256Buf)),
    sha1: bytesToHex(new Uint8Array(sha1Buf)),
  };
}

function formatDms(decimal: number, positiveDir: string, negativeDir: string): string {
  const dir = decimal >= 0 ? positiveDir : negativeDir;
  const abs = Math.abs(decimal);
  const deg = Math.floor(abs);
  const minFloat = (abs - deg) * 60;
  const min = Math.floor(minFloat);
  const sec = (minFloat - min) * 60;
  return `${deg}° ${min}' ${sec.toFixed(2)}" ${dir}`;
}

function cleanTextValue(val: string): string {
  return val.replace(/\0+/g, '').replace(/[\r\n\t]+/g, ' ').trim();
}

function pushUniqueField(list: MetadataField[], field: MetadataField): void {
  const cleanVal = cleanTextValue(field.value);
  if (!cleanVal) return;
  const existing = list.find(
    (item) => item.label.toLowerCase() === field.label.toLowerCase()
  );
  if (existing) {
    if (existing.value === cleanVal) return;
    if (cleanVal.length > existing.value.length && existing.value.length < 16) {
      existing.value = cleanVal;
    }
    return;
  }
  list.push({ ...field, value: cleanVal });
}

// ---------------------------------------------------------------------------
// 1. TIFF / EXIF / GPS BINARY PARSER (Big-Endian MM & Little-Endian II)
// ---------------------------------------------------------------------------

interface ExifParseOutcome {
  deviceAndCamera: MetadataField[];
  authorAndSoftware: MetadataField[];
  timestamps: MetadataField[];
  technicalAndContainer: MetadataField[];
  gps: GpsTelemetry | null;
}

const FLASH_MAP: Record<number, string> = {
  0x00: 'No Flash',
  0x01: 'Fired',
  0x05: 'Fired, Return not detected',
  0x07: 'Fired, Return detected',
  0x09: 'On, Fired',
  0x10: 'Off, Did not fire',
  0x18: 'Auto, Did not fire',
  0x19: 'Auto, Fired',
  0x1d: 'Auto, Fired, Return not detected',
  0x1f: 'Auto, Fired, Return detected',
  0x20: 'No flash function',
  0x41: 'Fired, Red-eye reduction',
};

const ORIENTATION_MAP: Record<number, string> = {
  1: 'Horizontal (normal)',
  2: 'Mirror horizontal',
  3: 'Rotate 180°',
  4: 'Mirror vertical',
  5: 'Mirror horizontal & rotate 270° CW',
  6: 'Rotate 90° CW',
  7: 'Mirror horizontal & rotate 90° CW',
  8: 'Rotate 270° CW',
};

function readTiffValue(
  view: DataView,
  tiffStart: number,
  entryOffset: number,
  type: number,
  count: number,
  littleEndian: boolean
): unknown {
  const typeSizes: Record<number, number> = {
    1: 1, // BYTE
    2: 1, // ASCII
    3: 2, // SHORT
    4: 4, // LONG
    5: 8, // RATIONAL
    7: 1, // UNDEFINED
    9: 4, // SLONG
    10: 8, // SRATIONAL
  };
  const unitSize = typeSizes[type];
  if (!unitSize || count <= 0 || count > 65536) return null;

  const totalBytes = unitSize * count;
  let valueOffset: number;
  if (totalBytes <= 4) {
    valueOffset = entryOffset + 8;
  } else {
    if (entryOffset + 12 > view.byteLength) return null;
    const rel = view.getUint32(entryOffset + 8, littleEndian);
    valueOffset = tiffStart + rel;
  }

  if (valueOffset < tiffStart || valueOffset + totalBytes > view.byteLength) {
    return null;
  }

  const raw = new Uint8Array(view.buffer, view.byteOffset + valueOffset, totalBytes);

  if (type === 2) {
    return decodeUtf8Safe(raw).replace(/\0+$/, '').trim();
  }
  if (type === 7) {
    // UNDEFINED — check ASCII/UTF-8 prefix used in UserComment / GPSProcessingMethod
    if (totalBytes >= 8) {
      const prefix = decodeAsciiSafe(raw, 0, 8);
      if (prefix.startsWith('ASCII')) {
        return decodeUtf8Safe(raw, 8).replace(/\0+$/, '').trim();
      }
    }
    const text = decodeUtf8Safe(raw).replace(/\0+$/, '').trim();
    if (/^[\x20-\x7E]+$/.test(text)) return text;
    return raw;
  }
  if (type === 1) {
    return count === 1 ? raw[0] : Array.from(raw);
  }
  if (type === 3) {
    if (count === 1) return view.getUint16(valueOffset, littleEndian);
    const arr: number[] = [];
    for (let i = 0; i < count; i++) {
      arr.push(view.getUint16(valueOffset + i * 2, littleEndian));
    }
    return arr;
  }
  if (type === 4) {
    if (count === 1) return view.getUint32(valueOffset, littleEndian);
    const arr: number[] = [];
    for (let i = 0; i < count; i++) {
      arr.push(view.getUint32(valueOffset + i * 4, littleEndian));
    }
    return arr;
  }
  if (type === 9) {
    if (count === 1) return view.getInt32(valueOffset, littleEndian);
    const arr: number[] = [];
    for (let i = 0; i < count; i++) {
      arr.push(view.getInt32(valueOffset + i * 4, littleEndian));
    }
    return arr;
  }
  if (type === 5 || type === 10) {
    const readRational = (pos: number): [number, number] => {
      const num =
        type === 5
          ? view.getUint32(pos, littleEndian)
          : view.getInt32(pos, littleEndian);
      const den =
        type === 5
          ? view.getUint32(pos + 4, littleEndian)
          : view.getInt32(pos + 4, littleEndian);
      return [num, den];
    };
    if (count === 1) return readRational(valueOffset);
    const arr: Array<[number, number]> = [];
    for (let i = 0; i < count; i++) {
      arr.push(readRational(valueOffset + i * 8));
    }
    return arr;
  }
  return null;
}

function rationalToNumber(val: unknown): number | null {
  if (Array.isArray(val) && val.length === 2 && typeof val[0] === 'number' && typeof val[1] === 'number') {
    if (val[1] === 0) return null;
    return val[0] / val[1];
  }
  if (typeof val === 'number') return val;
  return null;
}

function parseIfdEntries(
  view: DataView,
  tiffStart: number,
  ifdRelOffset: number,
  littleEndian: boolean
): Map<number, unknown> {
  const tags = new Map<number, unknown>();
  const ifdPos = tiffStart + ifdRelOffset;
  if (ifdPos < tiffStart || ifdPos + 2 > view.byteLength) return tags;

  const entryCount = view.getUint16(ifdPos, littleEndian);
  const safeCount = Math.min(entryCount, 256);
  for (let i = 0; i < safeCount; i++) {
    const entryOffset = ifdPos + 2 + i * 12;
    if (entryOffset + 12 > view.byteLength) break;
    const tagId = view.getUint16(entryOffset, littleEndian);
    const type = view.getUint16(entryOffset + 2, littleEndian);
    const count = view.getUint32(entryOffset + 4, littleEndian);
    const value = readTiffValue(view, tiffStart, entryOffset, type, count, littleEndian);
    if (value !== null) {
      tags.set(tagId, value);
    }
  }
  return tags;
}

export function parseTiffExifBuffer(bytes: Uint8Array, tiffStart = 0): ExifParseOutcome {
  const outcome: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };

  if (tiffStart + 8 > bytes.length) return outcome;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  const b0 = bytes[tiffStart];
  const b1 = bytes[tiffStart + 1];
  let littleEndian: boolean;
  if (b0 === 0x49 && b1 === 0x49) {
    littleEndian = true; // II
  } else if (b0 === 0x4d && b1 === 0x4d) {
    littleEndian = false; // MM
  } else {
    return outcome;
  }

  const magic42 = view.getUint16(tiffStart + 2, littleEndian);
  if (magic42 !== 42) return outcome;

  pushUniqueField(outcome.technicalAndContainer, {
    label: 'TIFF Byte Order',
    value: littleEndian ? 'Little-Endian (Intel II)' : 'Big-Endian (Motorola MM)',
    mono: true,
  });

  const ifd0Offset = view.getUint32(tiffStart + 4, littleEndian);
  const ifd0 = parseIfdEntries(view, tiffStart, ifd0Offset, littleEndian);

  const make = ifd0.get(0x010f);
  const model = ifd0.get(0x0110);
  const software = ifd0.get(0x0131);
  const dateTime = ifd0.get(0x0132);
  const artist = ifd0.get(0x013b);
  const copyright = ifd0.get(0x8298);
  const orientation = ifd0.get(0x0112);
  const imageDesc = ifd0.get(0x010e);
  const hostComputer = ifd0.get(0x013c);

  if (typeof make === 'string') {
    pushUniqueField(outcome.deviceAndCamera, {
      label: 'Camera Make',
      value: make,
      sensitive: true,
    });
  }
  if (typeof model === 'string') {
    pushUniqueField(outcome.deviceAndCamera, {
      label: 'Camera Model',
      value: model,
      sensitive: true,
    });
  }
  if (typeof hostComputer === 'string') {
    pushUniqueField(outcome.deviceAndCamera, {
      label: 'Host Device / OS',
      value: hostComputer,
      sensitive: true,
    });
  }
  if (typeof orientation === 'number' && ORIENTATION_MAP[orientation]) {
    pushUniqueField(outcome.deviceAndCamera, {
      label: 'Orientation',
      value: ORIENTATION_MAP[orientation],
    });
  }
  if (typeof software === 'string') {
    pushUniqueField(outcome.authorAndSoftware, {
      label: 'Software / Editor',
      value: software,
      sensitive: true,
    });
  }
  if (typeof artist === 'string') {
    pushUniqueField(outcome.authorAndSoftware, {
      label: 'Artist / Photographer',
      value: artist,
      sensitive: true,
    });
  }
  if (typeof copyright === 'string') {
    pushUniqueField(outcome.authorAndSoftware, {
      label: 'Copyright',
      value: copyright,
    });
  }
  if (typeof imageDesc === 'string') {
    pushUniqueField(outcome.authorAndSoftware, {
      label: 'Image Description',
      value: imageDesc,
    });
  }
  if (typeof dateTime === 'string') {
    pushUniqueField(outcome.timestamps, {
      label: 'EXIF Modify Date',
      value: dateTime,
      mono: true,
    });
  }

  // Sub-IFD: ExifIFD (0x8769)
  const exifPtr = ifd0.get(0x8769);
  if (typeof exifPtr === 'number' && exifPtr > 0) {
    const exifIfd = parseIfdEntries(view, tiffStart, exifPtr, littleEndian);

    const dateTimeOriginal = exifIfd.get(0x9003);
    const dateTimeDigitized = exifIfd.get(0x9004);
    const offsetTimeOriginal = exifIfd.get(0x9011);
    const exposure = exifIfd.get(0x829a);
    const fNumber = exifIfd.get(0x829d);
    const iso = exifIfd.get(0x8827);
    const focal = exifIfd.get(0x920a);
    const focal35 = exifIfd.get(0xa405);
    const flash = exifIfd.get(0x9209);
    const lensMake = exifIfd.get(0xa433);
    const lensModel = exifIfd.get(0xa434);
    const bodySerial = exifIfd.get(0xa431);
    const ownerName = exifIfd.get(0xa430);
    const pixelX = exifIfd.get(0xa002);
    const pixelY = exifIfd.get(0xa003);
    const userComment = exifIfd.get(0x9286);

    if (typeof dateTimeOriginal === 'string') {
      const tz = typeof offsetTimeOriginal === 'string' ? ` (${offsetTimeOriginal})` : '';
      pushUniqueField(outcome.timestamps, {
        label: 'DateTime Original (Capture)',
        value: `${dateTimeOriginal}${tz}`,
        mono: true,
        sensitive: true,
      });
    }
    if (typeof dateTimeDigitized === 'string') {
      pushUniqueField(outcome.timestamps, {
        label: 'DateTime Digitized',
        value: dateTimeDigitized,
        mono: true,
      });
    }

    if (Array.isArray(exposure) && exposure.length === 2) {
      const [num, den] = exposure as [number, number];
      if (num > 0 && den > 0) {
        const formatted =
          num < den && den % num === 0
            ? `1/${Math.round(den / num)} s`
            : num < den
            ? `1/${Math.round(den / num)} s (${(num / den).toFixed(4)}s)`
            : `${(num / den).toFixed(2)} s`;
        pushUniqueField(outcome.deviceAndCamera, {
          label: 'Exposure Time',
          value: formatted,
          mono: true,
        });
      }
    }

    const fNumVal = rationalToNumber(fNumber);
    if (fNumVal !== null && fNumVal > 0) {
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'Aperture (F-Number)',
        value: `f/${Number(fNumVal.toFixed(2))}`,
        mono: true,
      });
    }

    if (typeof iso === 'number' || (Array.isArray(iso) && typeof iso[0] === 'number')) {
      const isoNum = Array.isArray(iso) ? iso[0] : iso;
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'ISO Speed',
        value: `ISO ${isoNum}`,
        mono: true,
      });
    }

    const focalVal = rationalToNumber(focal);
    if (focalVal !== null && focalVal > 0) {
      const eq35 = typeof focal35 === 'number' && focal35 > 0 ? ` (${focal35} mm eq.)` : '';
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'Focal Length',
        value: `${Number(focalVal.toFixed(1))} mm${eq35}`,
        mono: true,
      });
    }

    if (typeof flash === 'number') {
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'Flash',
        value: FLASH_MAP[flash] || `Code 0x${flash.toString(16)}`,
      });
    }

    if (typeof lensMake === 'string' || typeof lensModel === 'string') {
      const combined = [lensMake, lensModel].filter((x) => typeof x === 'string').join(' ');
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'Lens Telemetry',
        value: combined,
      });
    }

    if (typeof bodySerial === 'string') {
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'Device Serial Number',
        value: bodySerial,
        mono: true,
        sensitive: true,
      });
    }

    if (typeof ownerName === 'string') {
      pushUniqueField(outcome.authorAndSoftware, {
        label: 'Camera Owner Name',
        value: ownerName,
        sensitive: true,
      });
    }

    if (typeof pixelX === 'number' && typeof pixelY === 'number' && pixelX > 0 && pixelY > 0) {
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'EXIF Image Dimensions',
        value: `${pixelX} × ${pixelY} px`,
        mono: true,
      });
    }

    if (typeof userComment === 'string' && userComment.length > 0) {
      pushUniqueField(outcome.authorAndSoftware, {
        label: 'EXIF User Comment',
        value: userComment,
      });
    }
  }

  // Sub-IFD: GPS IFD (0x8825)
  const gpsPtr = ifd0.get(0x8825);
  if (typeof gpsPtr === 'number' && gpsPtr > 0) {
    const gpsIfd = parseIfdEntries(view, tiffStart, gpsPtr, littleEndian);
    const latRef = gpsIfd.get(0x0001);
    const latVal = gpsIfd.get(0x0002);
    const lonRef = gpsIfd.get(0x0003);
    const lonVal = gpsIfd.get(0x0004);
    const altRef = gpsIfd.get(0x0005);
    const altVal = gpsIfd.get(0x0006);
    const timeStamp = gpsIfd.get(0x0007);
    const imgDir = gpsIfd.get(0x0011);
    const dateStamp = gpsIfd.get(0x001d);

    const parseDmsTriple = (val: unknown): number | null => {
      if (!Array.isArray(val) || val.length < 3) return null;
      const deg = rationalToNumber(val[0]);
      const min = rationalToNumber(val[1]);
      const sec = rationalToNumber(val[2]);
      if (deg === null || min === null || sec === null) return null;
      return deg + min / 60 + sec / 3600;
    };

    const latAbs = parseDmsTriple(latVal);
    const lonAbs = parseDmsTriple(lonVal);
    if (latAbs !== null && lonAbs !== null && latAbs <= 90 && lonAbs <= 180) {
      const latSign = typeof latRef === 'string' && latRef.toUpperCase().startsWith('S') ? -1 : 1;
      const lonSign = typeof lonRef === 'string' && lonRef.toUpperCase().startsWith('W') ? -1 : 1;
      const latitude = Number((latAbs * latSign).toFixed(6));
      const longitude = Number((lonAbs * lonSign).toFixed(6));

      let altitudeMeters: number | undefined;
      const altNum = rationalToNumber(altVal);
      if (altNum !== null) {
        const belowSeaLevel = altRef === 1;
        altitudeMeters = Number((belowSeaLevel ? -altNum : altNum).toFixed(1));
      }

      let timestampUtc: string | undefined;
      const dateStr = typeof dateStamp === 'string' ? dateStamp.replace(/:/g, '-') : '';
      let timeStr = '';
      if (Array.isArray(timeStamp) && timeStamp.length >= 3) {
        const h = rationalToNumber(timeStamp[0]);
        const m = rationalToNumber(timeStamp[1]);
        const s = rationalToNumber(timeStamp[2]);
        if (h !== null && m !== null && s !== null) {
          timeStr = `${String(Math.floor(h)).padStart(2, '0')}:${String(Math.floor(m)).padStart(2, '0')}:${String(Math.floor(s)).padStart(2, '0')} UTC`;
        }
      }
      if (dateStr || timeStr) {
        timestampUtc = [dateStr, timeStr].filter(Boolean).join(' ');
        pushUniqueField(outcome.timestamps, {
          label: 'GPS Satellite Timestamp',
          value: timestampUtc,
          mono: true,
          sensitive: true,
        });
      }

      const dirNum = rationalToNumber(imgDir);
      outcome.gps = {
        latitude,
        longitude,
        latitudeDms: formatDms(latitude, 'N', 'S'),
        longitudeDms: formatDms(longitude, 'E', 'W'),
        altitudeMeters,
        timestampUtc,
        directionDegrees: dirNum !== null ? Number(dirNum.toFixed(1)) : undefined,
        source: 'EXIF GPS IFD (0x8825)',
      };
    }
  }

  return outcome;
}

function parseJpegSegments(bytes: Uint8Array): ExifParseOutcome {
  const combined: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };

  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return combined;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  let offset = 2;
  while (offset + 4 <= bytes.length) {
    if (bytes[offset] !== 0xff) break;
    while (offset < bytes.length && bytes[offset] === 0xff) offset++;
    if (offset >= bytes.length) break;

    const marker = bytes[offset++];
    // Start of Scan (0xDA) or End of Image (0xD9) — stop segment walk
    if (marker === 0xda || marker === 0xd9) break;
    // Standalone markers without length
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;

    if (offset + 2 > bytes.length) break;
    const segLen = view.getUint16(offset, false);
    if (segLen < 2 || offset + segLen > bytes.length) break;

    const payloadStart = offset + 2;
    const payloadLen = segLen - 2;

    // SOF0 / SOF2: Image Dimensions
    if ((marker === 0xc0 || marker === 0xc2) && payloadLen >= 5) {
      const height = view.getUint16(payloadStart + 1, false);
      const width = view.getUint16(payloadStart + 3, false);
      pushUniqueField(combined.deviceAndCamera, {
        label: 'Image Dimensions',
        value: `${width} × ${height} px`,
        mono: true,
      });
    }

    // APP1: EXIF or XMP
    if (marker === 0xe1 && payloadLen > 6) {
      const header6 = decodeAsciiSafe(bytes, payloadStart, 6);
      if (header6 === 'Exif\0\0') {
        const exifResult = parseTiffExifBuffer(bytes, payloadStart + 6);
        exifResult.deviceAndCamera.forEach((f) => pushUniqueField(combined.deviceAndCamera, f));
        exifResult.authorAndSoftware.forEach((f) => pushUniqueField(combined.authorAndSoftware, f));
        exifResult.timestamps.forEach((f) => pushUniqueField(combined.timestamps, f));
        exifResult.technicalAndContainer.forEach((f) =>
          pushUniqueField(combined.technicalAndContainer, f)
        );
        if (exifResult.gps) combined.gps = exifResult.gps;
      } else {
        const xmpProbe = decodeAsciiSafe(bytes, payloadStart, Math.min(29, payloadLen));
        if (xmpProbe.startsWith('http://ns.adobe.com/xap/1.0/')) {
          const xmpXml = decodeUtf8Safe(bytes, payloadStart + 29, payloadLen - 29);
          extractXmpMetadata(xmpXml, combined);
        }
      }
    }

    // COM: JPEG Comment
    if (marker === 0xfe && payloadLen > 0) {
      const comment = decodeUtf8Safe(bytes, payloadStart, payloadLen).trim();
      if (comment) {
        pushUniqueField(combined.authorAndSoftware, {
          label: 'JPEG Comment',
          value: comment,
        });
      }
    }

    offset += segLen;
  }

  return combined;
}

// ---------------------------------------------------------------------------
// 2. XMP XML PARSER (Used by JPEG, PNG, WebP, PDF)
// ---------------------------------------------------------------------------

function extractXmlTagValue(xml: string, tagName: string): string | null {
  const escaped = tagName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // Match element content <tag>value</tag> or <tag><rdf:Alt><rdf:li>value</rdf:li></rdf:Alt></tag>
  const elemRegex = new RegExp(`<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escaped}>`, 'i');
  const elemMatch = xml.match(elemRegex);
  if (elemMatch && elemMatch[1]) {
    const liMatch = elemMatch[1].match(/<rdf:li(?:\s[^>]*)?>([\s\S]*?)<\/rdf:li>/i);
    const raw = (liMatch ? liMatch[1] : elemMatch[1]).replace(/<[^>]+>/g, ' ').trim();
    if (raw) return decodeXmlEntities(raw);
  }
  // Match attribute form tagName="value"
  const attrRegex = new RegExp(`${escaped}="([^"]+)"`, 'i');
  const attrMatch = xml.match(attrRegex);
  if (attrMatch && attrMatch[1]) return decodeXmlEntities(attrMatch[1].trim());
  return null;
}

function decodeXmlEntities(str: string): string {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'");
}

function extractXmpMetadata(xml: string, target: ExifParseOutcome): void {
  const title = extractXmlTagValue(xml, 'dc:title');
  const creator = extractXmlTagValue(xml, 'dc:creator');
  const description = extractXmlTagValue(xml, 'dc:description');
  const creatorTool = extractXmlTagValue(xml, 'xmp:CreatorTool');
  const producer = extractXmlTagValue(xml, 'pdf:Producer');
  const createDate = extractXmlTagValue(xml, 'xmp:CreateDate');
  const modifyDate = extractXmlTagValue(xml, 'xmp:ModifyDate');
  const tiffMake = extractXmlTagValue(xml, 'tiff:Make');
  const tiffModel = extractXmlTagValue(xml, 'tiff:Model');

  if (title) pushUniqueField(target.authorAndSoftware, { label: 'XMP Title', value: title });
  if (creator) {
    pushUniqueField(target.authorAndSoftware, {
      label: 'Author / Creator (XMP)',
      value: creator,
      sensitive: true,
    });
  }
  if (description) {
    pushUniqueField(target.authorAndSoftware, { label: 'XMP Description', value: description });
  }
  if (creatorTool) {
    pushUniqueField(target.authorAndSoftware, {
      label: 'Creator Tool (XMP)',
      value: creatorTool,
      sensitive: true,
    });
  }
  if (producer) {
    pushUniqueField(target.authorAndSoftware, {
      label: 'Producer (XMP)',
      value: producer,
      sensitive: true,
    });
  }
  if (createDate) {
    pushUniqueField(target.timestamps, { label: 'XMP Create Date', value: createDate, mono: true });
  }
  if (modifyDate) {
    pushUniqueField(target.timestamps, { label: 'XMP Modify Date', value: modifyDate, mono: true });
  }
  if (tiffMake) {
    pushUniqueField(target.deviceAndCamera, { label: 'Camera Make', value: tiffMake, sensitive: true });
  }
  if (tiffModel) {
    pushUniqueField(target.deviceAndCamera, { label: 'Camera Model', value: tiffModel, sensitive: true });
  }
}

// ---------------------------------------------------------------------------
// 3. PNG CHUNK PARSER (IHDR, tEXt, iTXt, zTXt, pHYs, tIME, eXIf)
// ---------------------------------------------------------------------------

async function inflateBytes(
  data: Uint8Array,
  format: 'deflate' | 'deflate-raw'
): Promise<Uint8Array | null> {
  if (typeof DecompressionStream === 'undefined') return null;
  try {
    const copy = new Uint8Array(data.byteLength);
    copy.set(data);
    const stream = new Blob([copy]).stream().pipeThrough(new DecompressionStream(format));
    const buf = await new Response(stream).arrayBuffer();
    return new Uint8Array(buf);
  } catch {
    return null;
  }
}

async function parsePngChunks(bytes: Uint8Array): Promise<ExifParseOutcome> {
  const outcome: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };

  if (bytes.length < 24) return outcome;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 8; // Skip 8-byte PNG signature

  const colorTypeMap: Record<number, string> = {
    0: 'Grayscale',
    2: 'Truecolor (RGB)',
    3: 'Indexed Palette',
    4: 'Grayscale + Alpha',
    6: 'Truecolor + Alpha (RGBA)',
  };

  while (offset + 12 <= bytes.length) {
    const length = view.getUint32(offset, false);
    const type = decodeAsciiSafe(bytes, offset + 4, 4);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > bytes.length) break;

    if (type === 'IHDR' && length >= 13) {
      const width = view.getUint32(dataStart, false);
      const height = view.getUint32(dataStart + 4, false);
      const bitDepth = bytes[dataStart + 8];
      const colorType = bytes[dataStart + 9];
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'Image Dimensions',
        value: `${width} × ${height} px`,
        mono: true,
      });
      pushUniqueField(outcome.technicalAndContainer, {
        label: 'PNG Color Profile',
        value: `${bitDepth}-bit ${colorTypeMap[colorType] || `Type ${colorType}`}`,
      });
    } else if (type === 'pHYs' && length >= 9) {
      const ppuX = view.getUint32(dataStart, false);
      const ppuY = view.getUint32(dataStart + 4, false);
      const unit = bytes[dataStart + 8];
      if (unit === 1 && ppuX > 0 && ppuY > 0) {
        const dpiX = Math.round(ppuX * 0.0254);
        const dpiY = Math.round(ppuY * 0.0254);
        pushUniqueField(outcome.deviceAndCamera, {
          label: 'Resolution (DPI)',
          value: dpiX === dpiY ? `${dpiX} DPI` : `${dpiX} × ${dpiY} DPI`,
          mono: true,
        });
      }
    } else if (type === 'tIME' && length >= 7) {
      const year = view.getUint16(dataStart, false);
      const month = String(bytes[dataStart + 2]).padStart(2, '0');
      const day = String(bytes[dataStart + 3]).padStart(2, '0');
      const hour = String(bytes[dataStart + 4]).padStart(2, '0');
      const min = String(bytes[dataStart + 5]).padStart(2, '0');
      const sec = String(bytes[dataStart + 6]).padStart(2, '0');
      pushUniqueField(outcome.timestamps, {
        label: 'PNG tIME Chunk (UTC)',
        value: `${year}-${month}-${day} ${hour}:${min}:${sec} UTC`,
        mono: true,
      });
    } else if (type === 'eXIf' && length >= 8) {
      const exif = parseTiffExifBuffer(bytes, dataStart);
      exif.deviceAndCamera.forEach((f) => pushUniqueField(outcome.deviceAndCamera, f));
      exif.authorAndSoftware.forEach((f) => pushUniqueField(outcome.authorAndSoftware, f));
      exif.timestamps.forEach((f) => pushUniqueField(outcome.timestamps, f));
      if (exif.gps) outcome.gps = exif.gps;
    } else if (type === 'tEXt' && length > 1) {
      const chunkBytes = bytes.subarray(dataStart, dataEnd);
      const sep = chunkBytes.indexOf(0);
      if (sep > 0) {
        const keyword = latin1Decoder.decode(chunkBytes.subarray(0, sep)).trim();
        const text = latin1Decoder.decode(chunkBytes.subarray(sep + 1)).trim();
        classifyPngTextChunk(keyword, text, outcome);
      }
    } else if (type === 'zTXt' && length > 3) {
      const chunkBytes = bytes.subarray(dataStart, dataEnd);
      const sep = chunkBytes.indexOf(0);
      if (sep > 0 && sep + 2 < chunkBytes.length && chunkBytes[sep + 1] === 0) {
        const keyword = latin1Decoder.decode(chunkBytes.subarray(0, sep)).trim();
        const inflated = await inflateBytes(chunkBytes.subarray(sep + 2), 'deflate');
        if (inflated) {
          const text = decodeUtf8Safe(inflated).trim();
          classifyPngTextChunk(keyword, text, outcome);
        }
      }
    } else if (type === 'iTXt' && length > 5) {
      const chunkBytes = bytes.subarray(dataStart, dataEnd);
      const sep1 = chunkBytes.indexOf(0);
      if (sep1 > 0 && sep1 + 3 < chunkBytes.length) {
        const keyword = latin1Decoder.decode(chunkBytes.subarray(0, sep1)).trim();
        const compFlag = chunkBytes[sep1 + 1];
        // Skip compression method (sep1 + 2), language tag (null-terminated), translated keyword (null-terminated)
        const sep2 = chunkBytes.indexOf(0, sep1 + 3);
        const sep3 = sep2 >= 0 ? chunkBytes.indexOf(0, sep2 + 1) : -1;
        if (sep3 >= 0) {
          const textRaw = chunkBytes.subarray(sep3 + 1);
          let text = '';
          if (compFlag === 1) {
            const inflated = await inflateBytes(textRaw, 'deflate');
            if (inflated) text = decodeUtf8Safe(inflated).trim();
          } else {
            text = decodeUtf8Safe(textRaw).trim();
          }
          if (keyword === 'XML:com.adobe.xmp' && text) {
            extractXmpMetadata(text, outcome);
          } else if (text) {
            classifyPngTextChunk(keyword, text, outcome);
          }
        }
      }
    }

    if (type === 'IEND') break;
    offset = dataEnd + 4;
  }

  return outcome;
}

function classifyPngTextChunk(keyword: string, text: string, outcome: ExifParseOutcome): void {
  if (!keyword || !text) return;
  const lower = keyword.toLowerCase();
  if (lower.includes('time') || lower.includes('date')) {
    pushUniqueField(outcome.timestamps, {
      label: `PNG ${keyword}`,
      value: text,
      mono: true,
    });
    return;
  }
  const isAiPrompt =
    lower === 'parameters' ||
    lower === 'prompt' ||
    lower === 'workflow' ||
    lower.includes('generation');
  const isSensitive =
    isAiPrompt ||
    lower.includes('author') ||
    lower.includes('software') ||
    lower.includes('source') ||
    lower.includes('creator');

  pushUniqueField(outcome.authorAndSoftware, {
    label: isAiPrompt ? `AI Prompt (${keyword})` : `PNG ${keyword}`,
    value: text.length > 420 ? `${text.slice(0, 420)}…` : text,
    sensitive: isSensitive,
  });
}

// ---------------------------------------------------------------------------
// 4. WEBP RIFF CHUNK PARSER
// ---------------------------------------------------------------------------

function parseWebpChunks(bytes: Uint8Array): ExifParseOutcome {
  const outcome: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };
  if (bytes.length < 16) return outcome;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 12;

  while (offset + 8 <= bytes.length) {
    const fourcc = decodeAsciiSafe(bytes, offset, 4);
    const size = view.getUint32(offset + 4, true);
    const dataStart = offset + 8;
    const dataEnd = Math.min(dataStart + size, bytes.length);

    if (fourcc === 'VP8X' && size >= 10 && dataStart + 10 <= bytes.length) {
      const width = 1 + (bytes[dataStart + 4] | (bytes[dataStart + 5] << 8) | (bytes[dataStart + 6] << 16));
      const height = 1 + (bytes[dataStart + 7] | (bytes[dataStart + 8] << 8) | (bytes[dataStart + 9] << 16));
      pushUniqueField(outcome.deviceAndCamera, {
        label: 'Image Dimensions',
        value: `${width} × ${height} px`,
        mono: true,
      });
    } else if (fourcc === 'EXIF' && size >= 8) {
      const hasPrefix = decodeAsciiSafe(bytes, dataStart, 6) === 'Exif\0\0';
      const exif = parseTiffExifBuffer(bytes, hasPrefix ? dataStart + 6 : dataStart);
      exif.deviceAndCamera.forEach((f) => pushUniqueField(outcome.deviceAndCamera, f));
      exif.authorAndSoftware.forEach((f) => pushUniqueField(outcome.authorAndSoftware, f));
      exif.timestamps.forEach((f) => pushUniqueField(outcome.timestamps, f));
      if (exif.gps) outcome.gps = exif.gps;
    } else if (fourcc === 'XMP ' && size > 10) {
      const xml = decodeUtf8Safe(bytes, dataStart, dataEnd - dataStart);
      extractXmpMetadata(xml, outcome);
    }

    offset = dataStart + size + (size % 2);
  }
  return outcome;
}

// ---------------------------------------------------------------------------
// 5. PDF METADATA PARSER (/Info Dictionary + XMP + Version + Page Count)
// ---------------------------------------------------------------------------

export function decodePdfDate(raw: string): string {
  const cleaned = raw.trim().replace(/^D:/i, '');
  const m = cleaned.match(
    /^(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Z+-])?(\d{2})?'?(\d{2})?'?/
  );
  if (!m) return raw;
  const year = m[1];
  const month = m[2] || '01';
  const day = m[3] || '01';
  const hour = m[4] || '00';
  const min = m[5] || '00';
  const sec = m[6] || '00';
  const tzSign = m[7] || 'Z';
  const tzH = m[8] || '00';
  const tzM = m[9] || '00';
  const tz = tzSign === 'Z' ? 'UTC' : `UTC${tzSign}${tzH}:${tzM}`;
  return `${year}-${month}-${day} ${hour}:${min}:${sec} ${tz}`;
}

function decodePdfLiteralOrHex(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('<') && trimmed.endsWith('>')) {
    const hex = trimmed.slice(1, -1).replace(/\s+/g, '');
    if (hex.length < 2) return '';
    const out = new Uint8Array(Math.floor(hex.length / 2));
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16) || 0;
    }
    if (out.length >= 2 && out[0] === 0xfe && out[1] === 0xff) {
      // UTF-16BE
      let str = '';
      for (let i = 2; i + 1 < out.length; i += 2) {
        str += String.fromCharCode((out[i] << 8) | out[i + 1]);
      }
      return str.trim();
    }
    return decodeUtf8Safe(out).trim();
  }

  // Literal string (...)
  let inner = trimmed;
  if (inner.startsWith('(') && inner.endsWith(')')) {
    inner = inner.slice(1, -1);
  }
  return inner
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\\(/g, '(')
    .replace(/\\\)/g, ')')
    .replace(/\\\\/g, '\\')
    .trim();
}

function extractPdfInfoKey(text: string, key: string): string | null {
  // Match /Key (literal string with escaped parens) OR /Key <hex string>
  const regex = new RegExp(`\\/${key}\\s*(\\((?:\\\\.|[^\\\\)])*\\)|<[0-9A-Fa-f\\s]+>)`);
  const m = text.match(regex);
  if (!m || !m[1]) return null;
  const decoded = decodePdfLiteralOrHex(m[1]);
  return decoded || null;
}

function parsePdfMetadata(bytes: Uint8Array): ExifParseOutcome {
  const outcome: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };

  // Cap string decode to 2MB for very large PDFs (scan head + tail where Info/XMP live)
  let pdfText: string;
  if (bytes.length <= 2 * 1024 * 1024) {
    pdfText = latin1Decoder.decode(bytes);
  } else {
    const head = latin1Decoder.decode(bytes.subarray(0, 1024 * 1024));
    const tail = latin1Decoder.decode(bytes.subarray(bytes.length - 1024 * 1024));
    pdfText = `${head}\n${tail}`;
  }

  const verMatch = pdfText.slice(0, 64).match(/%PDF-(\d+\.\d+)/);
  if (verMatch) {
    pushUniqueField(outcome.technicalAndContainer, {
      label: 'PDF Specification Version',
      value: `PDF ${verMatch[1]}`,
      mono: true,
    });
  }

  // Count pages: prefer explicit /Type /Page (not /Pages) or fallback to /Pages /Count
  const pageMatches = pdfText.match(/\/Type\s*\/Page\b(?!s)/g);
  const countMatches = Array.from(pdfText.matchAll(/\/Type\s*\/Pages[\s\S]{0,160}?\/Count\s+(\d+)/g));
  let pageCount = pageMatches ? pageMatches.length : 0;
  for (const cm of countMatches) {
    const n = parseInt(cm[1], 10);
    if (n > pageCount) pageCount = n;
  }
  if (pageCount > 0) {
    pushUniqueField(outcome.technicalAndContainer, {
      label: 'Total Page Count',
      value: `${pageCount} ${pageCount === 1 ? 'page' : 'pages'}`,
      mono: true,
    });
  }

  const infoKeys: Array<{ key: string; label: string; sensitive?: boolean }> = [
    { key: 'Title', label: 'Document Title' },
    { key: 'Author', label: 'Author', sensitive: true },
    { key: 'Subject', label: 'Subject' },
    { key: 'Keywords', label: 'Keywords' },
    { key: 'Creator', label: 'Creator Application', sensitive: true },
    { key: 'Producer', label: 'PDF Producer / OS Library', sensitive: true },
  ];

  for (const item of infoKeys) {
    const val = extractPdfInfoKey(pdfText, item.key);
    if (val) {
      pushUniqueField(outcome.authorAndSoftware, {
        label: item.label,
        value: val,
        sensitive: item.sensitive,
      });
    }
  }

  const creationDate = extractPdfInfoKey(pdfText, 'CreationDate');
  if (creationDate) {
    pushUniqueField(outcome.timestamps, {
      label: 'PDF Creation Date',
      value: decodePdfDate(creationDate),
      mono: true,
      sensitive: true,
    });
  }

  const modDate = extractPdfInfoKey(pdfText, 'ModDate');
  if (modDate) {
    pushUniqueField(outcome.timestamps, {
      label: 'PDF Modified Date',
      value: decodePdfDate(modDate),
      mono: true,
    });
  }

  // Extract embedded XMP XML packet if present
  const xmpStart = pdfText.indexOf('<x:xmpmeta');
  const xmpEnd = xmpStart >= 0 ? pdfText.indexOf('</x:xmpmeta>', xmpStart) : -1;
  if (xmpStart >= 0 && xmpEnd > xmpStart) {
    const xmpXml = pdfText.slice(xmpStart, xmpEnd + 12);
    extractXmpMetadata(xmpXml, outcome);
  }

  return outcome;
}

// ---------------------------------------------------------------------------
// 6. ZIP & OOXML (DOCX / XLSX / PPTX) METADATA PARSER
// ---------------------------------------------------------------------------

const ZIP_COMPRESSION_NAMES: Record<number, string> = {
  0: 'Stored (Uncompressed)',
  8: 'Deflate',
  9: 'Deflate64',
  12: 'BZIP2',
  14: 'LZMA',
};

function decodeDosDateTime(dosDate: number, dosTime: number): string {
  const year = ((dosDate >> 9) & 0x7f) + 1980;
  const month = String((dosDate >> 5) & 0x0f).padStart(2, '0');
  const day = String(dosDate & 0x1f).padStart(2, '0');
  const hour = String((dosTime >> 11) & 0x1f).padStart(2, '0');
  const min = String((dosTime >> 5) & 0x3f).padStart(2, '0');
  const sec = String((dosTime & 0x1f) * 2).padStart(2, '0');
  return `${year}-${month}-${day} ${hour}:${min}:${sec}`;
}

async function parseZipAndOoxml(
  bytes: Uint8Array
): Promise<{ outcome: ExifParseOutcome; entries: ZipEntryMeta[]; isOoxml: boolean }> {
  const outcome: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };
  const entries: ZipEntryMeta[] = [];
  let isOoxml = false;

  if (bytes.length < 30) return { outcome, entries, isOoxml };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Locate End of Central Directory (PK\x05\x06) scanning backwards up to 65KB
  let eocdPos = -1;
  const minPos = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= minPos; i--) {
    if (
      bytes[i] === 0x50 &&
      bytes[i + 1] === 0x4b &&
      bytes[i + 2] === 0x05 &&
      bytes[i + 3] === 0x06
    ) {
      eocdPos = i;
      break;
    }
  }

  const targetXmlPayloads = new Map<string, Uint8Array>();

  if (eocdPos >= 0) {
    const totalEntries = view.getUint16(eocdPos + 10, true);
    const cdOffset = view.getUint32(eocdPos + 16, true);
    let pos = cdOffset;

    for (let i = 0; i < Math.min(totalEntries, 500); i++) {
      if (pos + 46 > bytes.length) break;
      if (
        bytes[pos] !== 0x50 ||
        bytes[pos + 1] !== 0x4b ||
        bytes[pos + 2] !== 0x01 ||
        bytes[pos + 3] !== 0x02
      ) {
        break;
      }

      const method = view.getUint16(pos + 10, true);
      const dosTime = view.getUint16(pos + 12, true);
      const dosDate = view.getUint16(pos + 14, true);
      const compSize = view.getUint32(pos + 20, true);
      const uncompSize = view.getUint32(pos + 24, true);
      const nameLen = view.getUint16(pos + 28, true);
      const extraLen = view.getUint16(pos + 30, true);
      const commentLen = view.getUint16(pos + 32, true);
      const localHeaderOffset = view.getUint32(pos + 42, true);

      const name = decodeUtf8Safe(bytes, pos + 46, nameLen);
      entries.push({
        name,
        compressionMethod: ZIP_COMPRESSION_NAMES[method] || `Method ${method}`,
        compressedSize: compSize,
        uncompressedSize: uncompSize,
        modifiedAt: decodeDosDateTime(dosDate, dosTime),
      });

      const lower = name.toLowerCase();
      if (lower === 'docprops/core.xml' || lower === 'docprops/app.xml' || lower === '[content_types].xml') {
        isOoxml = true;
      }

      if (
        (lower === 'docprops/core.xml' || lower === 'docprops/app.xml') &&
        localHeaderOffset + 30 <= bytes.length
      ) {
        const lhNameLen = view.getUint16(localHeaderOffset + 26, true);
        const lhExtraLen = view.getUint16(localHeaderOffset + 28, true);
        const dataOffset = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
        if (dataOffset + compSize <= bytes.length) {
          const slice = bytes.subarray(dataOffset, dataOffset + compSize);
          if (method === 0) {
            targetXmlPayloads.set(lower, slice);
          } else if (method === 8) {
            const inflated = await inflateBytes(slice, 'deflate-raw');
            if (inflated) targetXmlPayloads.set(lower, inflated);
          }
        }
      }

      pos += 46 + nameLen + extraLen + commentLen;
    }
  } else {
    // Fallback: walk local file headers directly
    let pos = 0;
    while (pos + 30 <= bytes.length && entries.length < 300) {
      if (
        bytes[pos] !== 0x50 ||
        bytes[pos + 1] !== 0x4b ||
        bytes[pos + 2] !== 0x03 ||
        bytes[pos + 3] !== 0x04
      ) {
        break;
      }
      const method = view.getUint16(pos + 8, true);
      const dosTime = view.getUint16(pos + 10, true);
      const dosDate = view.getUint16(pos + 12, true);
      const compSize = view.getUint32(pos + 18, true);
      const uncompSize = view.getUint32(pos + 22, true);
      const nameLen = view.getUint16(pos + 26, true);
      const extraLen = view.getUint16(pos + 28, true);
      const name = decodeUtf8Safe(bytes, pos + 30, nameLen);
      const dataStart = pos + 30 + nameLen + extraLen;

      entries.push({
        name,
        compressionMethod: ZIP_COMPRESSION_NAMES[method] || `Method ${method}`,
        compressedSize: compSize,
        uncompressedSize: uncompSize,
        modifiedAt: decodeDosDateTime(dosDate, dosTime),
      });

      const lower = name.toLowerCase();
      if (lower === 'docprops/core.xml' || lower === 'docprops/app.xml') {
        isOoxml = true;
        if (dataStart + compSize <= bytes.length) {
          const slice = bytes.subarray(dataStart, dataStart + compSize);
          if (method === 0) targetXmlPayloads.set(lower, slice);
          else if (method === 8) {
            const inflated = await inflateBytes(slice, 'deflate-raw');
            if (inflated) targetXmlPayloads.set(lower, inflated);
          }
        }
      }

      if (compSize === 0 && method === 8) break;
      pos = dataStart + compSize;
    }
  }

  pushUniqueField(outcome.technicalAndContainer, {
    label: 'Archive Contained Files',
    value: `${entries.length} ${entries.length === 1 ? 'entry' : 'entries'}`,
    mono: true,
  });

  if (entries.length > 0) {
    const methods = Array.from(new Set(entries.map((e) => e.compressionMethod))).join(', ');
    pushUniqueField(outcome.technicalAndContainer, {
      label: 'Compression Method',
      value: methods,
    });
  }

  const coreBytes = targetXmlPayloads.get('docprops/core.xml');
  if (coreBytes) {
    const coreXml = decodeUtf8Safe(coreBytes);
    const creator = extractXmlTagValue(coreXml, 'dc:creator');
    const lastModBy = extractXmlTagValue(coreXml, 'cp:lastModifiedBy');
    const title = extractXmlTagValue(coreXml, 'dc:title');
    const subject = extractXmlTagValue(coreXml, 'dc:subject');
    const keywords = extractXmlTagValue(coreXml, 'cp:keywords');
    const revision = extractXmlTagValue(coreXml, 'cp:revision');
    const created = extractXmlTagValue(coreXml, 'dcterms:created');
    const modified = extractXmlTagValue(coreXml, 'dcterms:modified');

    if (creator) {
      pushUniqueField(outcome.authorAndSoftware, {
        label: 'Author (dc:creator)',
        value: creator,
        sensitive: true,
      });
    }
    if (lastModBy) {
      pushUniqueField(outcome.authorAndSoftware, {
        label: 'Last Modified By',
        value: lastModBy,
        sensitive: true,
      });
    }
    if (title) pushUniqueField(outcome.authorAndSoftware, { label: 'Document Title', value: title });
    if (subject) pushUniqueField(outcome.authorAndSoftware, { label: 'Subject', value: subject });
    if (keywords) pushUniqueField(outcome.authorAndSoftware, { label: 'Keywords', value: keywords });
    if (revision) {
      pushUniqueField(outcome.technicalAndContainer, {
        label: 'Revision Count',
        value: `Rev. ${revision}`,
        mono: true,
      });
    }
    if (created) {
      pushUniqueField(outcome.timestamps, {
        label: 'Document Created',
        value: created,
        mono: true,
        sensitive: true,
      });
    }
    if (modified) {
      pushUniqueField(outcome.timestamps, {
        label: 'Document Modified',
        value: modified,
        mono: true,
      });
    }
  }

  const appBytes = targetXmlPayloads.get('docprops/app.xml');
  if (appBytes) {
    const appXml = decodeUtf8Safe(appBytes);
    const app = extractXmlTagValue(appXml, 'Application');
    const appVer = extractXmlTagValue(appXml, 'AppVersion');
    const company = extractXmlTagValue(appXml, 'Company');
    const manager = extractXmlTagValue(appXml, 'Manager');
    const pages = extractXmlTagValue(appXml, 'Pages');
    const words = extractXmlTagValue(appXml, 'Words');
    const slides = extractXmlTagValue(appXml, 'Slides');

    if (app) {
      pushUniqueField(outcome.authorAndSoftware, {
        label: 'Authoring Application',
        value: appVer ? `${app} (v${appVer})` : app,
        sensitive: true,
      });
    }
    if (company) {
      pushUniqueField(outcome.authorAndSoftware, {
        label: 'Organization / Company',
        value: company,
        sensitive: true,
      });
    }
    if (manager) {
      pushUniqueField(outcome.authorAndSoftware, {
        label: 'Manager',
        value: manager,
        sensitive: true,
      });
    }
    if (pages) {
      pushUniqueField(outcome.technicalAndContainer, { label: 'Pages', value: pages, mono: true });
    }
    if (words) {
      pushUniqueField(outcome.technicalAndContainer, { label: 'Word Count', value: words, mono: true });
    }
    if (slides) {
      pushUniqueField(outcome.technicalAndContainer, { label: 'Slides', value: slides, mono: true });
    }
  }

  return { outcome, entries, isOoxml };
}

// ---------------------------------------------------------------------------
// 7. AUDIO & VIDEO METADATA PARSERS (MP3 ID3v2, WAV INFO, MP4/MOV Atoms)
// ---------------------------------------------------------------------------

function decodeId3Text(frameData: Uint8Array): string {
  if (frameData.length === 0) return '';
  const encoding = frameData[0];
  const payload = frameData.subarray(1);
  if (encoding === 0) return latin1Decoder.decode(payload).replace(/\0+$/, '').trim();
  if (encoding === 3) return decodeUtf8Safe(payload).replace(/\0+$/, '').trim();
  if (encoding === 1 || encoding === 2) {
    // UTF-16 with or without BOM
    let start = 0;
    let littleEndian = false;
    if (payload.length >= 2 && payload[0] === 0xff && payload[1] === 0xfe) {
      littleEndian = true;
      start = 2;
    } else if (payload.length >= 2 && payload[0] === 0xfe && payload[1] === 0xff) {
      littleEndian = false;
      start = 2;
    }
    let out = '';
    for (let i = start; i + 1 < payload.length; i += 2) {
      const code = littleEndian
        ? payload[i] | (payload[i + 1] << 8)
        : (payload[i] << 8) | payload[i + 1];
      if (code === 0) break;
      out += String.fromCharCode(code);
    }
    return out.trim();
  }
  return decodeUtf8Safe(frameData).replace(/\0+$/, '').trim();
}

function parseMp3Id3(bytes: Uint8Array): ExifParseOutcome {
  const outcome: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };

  if (bytes.length >= 10 && bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) {
    const version = bytes[3];
    const revision = bytes[4];
    const tagSize =
      ((bytes[6] & 0x7f) << 21) |
      ((bytes[7] & 0x7f) << 14) |
      ((bytes[8] & 0x7f) << 7) |
      (bytes[9] & 0x7f);

    pushUniqueField(outcome.technicalAndContainer, {
      label: 'ID3 Tag Version',
      value: `ID3v2.${version}.${revision}`,
      mono: true,
    });

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const end = Math.min(10 + tagSize, bytes.length);
    let pos = 10;

    const frameMap: Record<string, { label: string; bucket: 'author' | 'time'; sensitive?: boolean }> = {
      TIT2: { label: 'Track Title (TIT2)', bucket: 'author' },
      TPE1: { label: 'Artist (TPE1)', bucket: 'author', sensitive: true },
      TPE2: { label: 'Album Artist (TPE2)', bucket: 'author', sensitive: true },
      TALB: { label: 'Album (TALB)', bucket: 'author' },
      TYER: { label: 'Recording Year (TYER)', bucket: 'time' },
      TDRC: { label: 'Recording Time (TDRC)', bucket: 'time' },
      TENC: { label: 'Encoded By (TENC)', bucket: 'author', sensitive: true },
      TSSE: { label: 'Encoder Software/Hardware (TSSE)', bucket: 'author', sensitive: true },
      TCON: { label: 'Genre (TCON)', bucket: 'author' },
    };

    while (pos + 10 <= end) {
      const frameId = decodeAsciiSafe(bytes, pos, 4);
      if (!/^[A-Z0-9]{4}$/.test(frameId)) break;
      const frameSize =
        version === 4
          ? ((bytes[pos + 4] & 0x7f) << 21) |
            ((bytes[pos + 5] & 0x7f) << 14) |
            ((bytes[pos + 6] & 0x7f) << 7) |
            (bytes[pos + 7] & 0x7f)
          : view.getUint32(pos + 4, false);
      if (frameSize <= 0 || pos + 10 + frameSize > end) break;

      const meta = frameMap[frameId];
      if (meta) {
        const val = decodeId3Text(bytes.subarray(pos + 10, pos + 10 + frameSize));
        if (val) {
          const target = meta.bucket === 'time' ? outcome.timestamps : outcome.authorAndSoftware;
          pushUniqueField(target, {
            label: meta.label,
            value: val,
            sensitive: meta.sensitive,
            mono: meta.bucket === 'time',
          });
        }
      }
      pos += 10 + frameSize;
    }
  }

  return outcome;
}

function parseWavMetadata(bytes: Uint8Array): ExifParseOutcome {
  const outcome: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };
  if (bytes.length < 20) return outcome;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 12;

  const infoTags: Record<string, { label: string; sensitive?: boolean; time?: boolean }> = {
    INAM: { label: 'Title (INAM)' },
    IART: { label: 'Artist / Author (IART)', sensitive: true },
    ISFT: { label: 'Software (ISFT)', sensitive: true },
    ICRD: { label: 'Creation Date (ICRD)', time: true },
    ICMT: { label: 'Comment (ICMT)' },
    ICOP: { label: 'Copyright (ICOP)' },
  };

  while (offset + 8 <= bytes.length) {
    const id = decodeAsciiSafe(bytes, offset, 4);
    const size = view.getUint32(offset + 4, true);
    const dataStart = offset + 8;
    const dataEnd = Math.min(dataStart + size, bytes.length);

    if (id === 'fmt ' && size >= 16 && dataStart + 16 <= bytes.length) {
      const channels = view.getUint16(dataStart + 2, true);
      const sampleRate = view.getUint32(dataStart + 4, true);
      const bitsPerSample = view.getUint16(dataStart + 14, true);
      pushUniqueField(outcome.technicalAndContainer, {
        label: 'Audio Stream Format',
        value: `${sampleRate} Hz · ${channels} ch · ${bitsPerSample}-bit PCM`,
        mono: true,
      });
    } else if (id === 'LIST' && size >= 4 && decodeAsciiSafe(bytes, dataStart, 4) === 'INFO') {
      let sub = dataStart + 4;
      while (sub + 8 <= dataEnd) {
        const subId = decodeAsciiSafe(bytes, sub, 4);
        const subSize = view.getUint32(sub + 4, true);
        const subVal = decodeUtf8Safe(bytes, sub + 8, Math.min(subSize, dataEnd - (sub + 8)))
          .replace(/\0+$/, '')
          .trim();
        const spec = infoTags[subId];
        if (spec && subVal) {
          const target = spec.time ? outcome.timestamps : outcome.authorAndSoftware;
          pushUniqueField(target, {
            label: spec.label,
            value: subVal,
            sensitive: spec.sensitive,
            mono: spec.time,
          });
        }
        sub += 8 + subSize + (subSize % 2);
      }
    }

    offset = dataStart + size + (size % 2);
  }
  return outcome;
}

function parseIso6709Gps(raw: string): GpsTelemetry | null {
  const m = raw.match(/([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?/);
  if (!m) return null;
  const lat = Number(parseFloat(m[1]).toFixed(6));
  const lon = Number(parseFloat(m[2]).toFixed(6));
  if (Number.isNaN(lat) || Number.isNaN(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) {
    return null;
  }
  const alt = m[3] ? Number(parseFloat(m[3]).toFixed(1)) : undefined;
  return {
    latitude: lat,
    longitude: lon,
    latitudeDms: formatDms(lat, 'N', 'S'),
    longitudeDms: formatDms(lon, 'E', 'W'),
    altitudeMeters: alt,
    source: 'MP4/MOV ISO 6709 Atom (©xyz)',
  };
}

function parseMp4MovAtoms(bytes: Uint8Array): ExifParseOutcome {
  const outcome: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };
  if (bytes.length < 16) return outcome;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // QuickTime Mac epoch: Jan 1, 1904 UTC -> Unix epoch offset = 2082844800 seconds
  const MAC_EPOCH_OFFSET = 2082844800;

  const walkAtoms = (start: number, end: number, depth: number) => {
    if (depth > 6) return;
    let pos = start;
    while (pos + 8 <= end) {
      let size = view.getUint32(pos, false);
      const type = decodeAsciiSafe(bytes, pos + 4, 4);
      let headerSize = 8;
      if (size === 1 && pos + 16 <= end) {
        const hi = view.getUint32(pos + 8, false);
        const lo = view.getUint32(pos + 12, false);
        size = hi * 0x100000000 + lo;
        headerSize = 16;
      } else if (size === 0) {
        size = end - pos;
      }
      if (size < headerSize || pos + size > end) break;

      const dataStart = pos + headerSize;
      const dataEnd = pos + size;

      if (type === 'ftyp' && dataEnd - dataStart >= 8) {
        const majorBrand = decodeAsciiSafe(bytes, dataStart, 4).trim();
        const brands: string[] = [];
        for (let b = dataStart + 8; b + 4 <= dataEnd; b += 4) {
          const br = decodeAsciiSafe(bytes, b, 4).trim();
          if (br) brands.push(br);
        }
        pushUniqueField(outcome.technicalAndContainer, {
          label: 'Container Major Brand',
          value: majorBrand,
          mono: true,
        });
        if (brands.length > 0) {
          pushUniqueField(outcome.technicalAndContainer, {
            label: 'Compatible Brands',
            value: brands.join(', '),
            mono: true,
          });
        }
      } else if (type === 'mvhd' && dataEnd - dataStart >= 20) {
        const version = bytes[dataStart];
        let createdSec = 0;
        let modSec = 0;
        let timescale = 0;
        let duration = 0;
        if (version === 0 && dataEnd - dataStart >= 20) {
          createdSec = view.getUint32(dataStart + 4, false);
          modSec = view.getUint32(dataStart + 8, false);
          timescale = view.getUint32(dataStart + 12, false);
          duration = view.getUint32(dataStart + 16, false);
        } else if (version === 1 && dataEnd - dataStart >= 32) {
          createdSec = view.getUint32(dataStart + 8, false);
          modSec = view.getUint32(dataStart + 16, false);
          timescale = view.getUint32(dataStart + 20, false);
          duration = view.getUint32(dataStart + 28, false);
        }
        if (createdSec > MAC_EPOCH_OFFSET) {
          const d = new Date((createdSec - MAC_EPOCH_OFFSET) * 1000);
          if (!Number.isNaN(d.getTime())) {
            pushUniqueField(outcome.timestamps, {
              label: 'Media Creation Time (mvhd)',
              value: d.toISOString(),
              mono: true,
              sensitive: true,
            });
          }
        }
        if (modSec > MAC_EPOCH_OFFSET) {
          const d = new Date((modSec - MAC_EPOCH_OFFSET) * 1000);
          if (!Number.isNaN(d.getTime())) {
            pushUniqueField(outcome.timestamps, {
              label: 'Media Modified Time (mvhd)',
              value: d.toISOString(),
              mono: true,
            });
          }
        }
        if (timescale > 0 && duration > 0) {
          const secs = duration / timescale;
          pushUniqueField(outcome.technicalAndContainer, {
            label: 'Duration & Timescale',
            value: `${secs.toFixed(2)} s (${timescale} Hz)`,
            mono: true,
          });
        }
      } else if (type === 'moov' || type === 'udta' || type === 'ilst') {
        walkAtoms(dataStart, dataEnd, depth + 1);
      } else if (type === 'meta' && dataEnd - dataStart > 12) {
        // QuickTime/MP4 meta box has 4-byte version/flags before child boxes
        walkAtoms(dataStart + 4, dataEnd, depth + 1);
      } else if (type === '\xa9xyz') {
        const str = decodeUtf8Safe(bytes, dataStart, dataEnd - dataStart);
        const gps = parseIso6709Gps(str);
        if (gps) outcome.gps = gps;
      } else if (type === '\xa9too' || type === '\xa9swr' || type === '\xa9nam' || type === '\xa9ART' || type === '\xa9mak' || type === '\xa9mod') {
        const text = extractMp4AtomText(bytes, dataStart, dataEnd);
        if (text) {
          if (type === '\xa9mak') {
            pushUniqueField(outcome.deviceAndCamera, { label: 'Camera Make', value: text, sensitive: true });
          } else if (type === '\xa9mod') {
            pushUniqueField(outcome.deviceAndCamera, { label: 'Camera Model', value: text, sensitive: true });
          } else if (type === '\xa9too' || type === '\xa9swr') {
            pushUniqueField(outcome.authorAndSoftware, { label: 'Encoder / Software', value: text, sensitive: true });
          } else if (type === '\xa9ART') {
            pushUniqueField(outcome.authorAndSoftware, { label: 'Artist / Author', value: text, sensitive: true });
          } else if (type === '\xa9nam') {
            pushUniqueField(outcome.authorAndSoftware, { label: 'Media Title', value: text });
          }
        }
      }

      pos = dataEnd;
    }
  };

  walkAtoms(0, bytes.length, 0);

  // Fallback scan for QuickTime ©xyz GPS string in udta/meta if nested inside custom keys
  if (!outcome.gps) {
    const scanLen = Math.min(bytes.length, 512 * 1024);
    const headStr = latin1Decoder.decode(bytes.subarray(0, scanLen));
    const xyzIdx = headStr.indexOf('\xa9xyz');
    if (xyzIdx >= 0) {
      const gps = parseIso6709Gps(headStr.slice(xyzIdx + 4, xyzIdx + 48));
      if (gps) outcome.gps = gps;
    }
  }

  return outcome;
}

function extractMp4AtomText(bytes: Uint8Array, start: number, end: number): string {
  // Handle nested 'data' sub-box (iTunes ilst format) or QuickTime 2-byte length + 2-byte lang prefix
  const slice = bytes.subarray(start, end);
  if (slice.length >= 16 && decodeAsciiSafe(slice, 4, 4) === 'data') {
    return decodeUtf8Safe(slice, 16).replace(/\0+$/, '').trim();
  }
  if (slice.length > 4) {
    const clean = decodeUtf8Safe(slice, 4).replace(/\0+$/, '').trim();
    if (/^[\x20-\x7E]+$/.test(clean)) return clean;
  }
  return decodeUtf8Safe(slice).replace(/[^\x20-\x7E]+/g, ' ').trim();
}

// ---------------------------------------------------------------------------
// 8. RAW PRINTABLE STRINGS SAMPLER (Safe chunked loop)
// ---------------------------------------------------------------------------

export function extractInterestingRawStrings(bytes: Uint8Array): string[] {
  const limit = Math.min(bytes.length, MAX_STRING_SCAN_BYTES);
  const found = new Set<string>();
  let current = '';

  const flush = () => {
    const trimmed = current.trim();
    if (trimmed.length >= 6 && trimmed.length <= 140) {
      // Filter out high-noise random ASCII bursts; prefer readable tokens/metadata words
      if (/[A-Za-z]{3,}/.test(trimmed) && !/^([A-Za-z0-9])\1{5,}$/.test(trimmed)) {
        found.add(trimmed);
      }
    }
    current = '';
  };

  for (let i = 0; i < limit && found.size < MAX_RAW_STRINGS; i++) {
    const b = bytes[i];
    if (b >= 0x20 && b <= 0x7e) {
      current += String.fromCharCode(b);
      if (current.length > 140) {
        flush();
      }
    } else if (current.length > 0) {
      flush();
    }
  }
  if (current.length > 0 && found.size < MAX_RAW_STRINGS) flush();

  return Array.from(found);
}

// ---------------------------------------------------------------------------
// 9. FORMAT DETECTOR & PRIVACY RISK CLASSIFIER
// ---------------------------------------------------------------------------

function detectContainerFormat(
  bytes: Uint8Array,
  ext: string,
  claimedMime: string
): {
  format: string;
  category: MetadataReport['file']['detectedCategory'];
  canScrubImage: boolean;
  scrubMime?: 'image/jpeg' | 'image/png' | 'image/webp';
} {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { format: 'JPEG Image (JFIF/EXIF)', category: 'image', canScrubImage: true, scrubMime: 'image/jpeg' };
  }
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return { format: 'PNG Image', category: 'image', canScrubImage: true, scrubMime: 'image/png' };
  }
  if (
    bytes.length >= 12 &&
    decodeAsciiSafe(bytes, 0, 4) === 'RIFF' &&
    decodeAsciiSafe(bytes, 8, 4) === 'WEBP'
  ) {
    return { format: 'WebP Image', category: 'image', canScrubImage: true, scrubMime: 'image/webp' };
  }
  if (
    bytes.length >= 4 &&
    ((bytes[0] === 0x49 && bytes[1] === 0x49 && bytes[2] === 0x2a && bytes[3] === 0x00) ||
      (bytes[0] === 0x4d && bytes[1] === 0x4d && bytes[2] === 0x00 && bytes[3] === 0x2a))
  ) {
    return { format: 'TIFF Image', category: 'image', canScrubImage: false };
  }
  if (bytes.length >= 5 && decodeAsciiSafe(bytes, 0, 5) === '%PDF-') {
    return { format: 'PDF Document', category: 'pdf', canScrubImage: false };
  }
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    (bytes[2] === 0x03 || bytes[2] === 0x05)
  ) {
    if (ext === 'docx') return { format: 'Word Document (OOXML DOCX)', category: 'office', canScrubImage: false };
    if (ext === 'xlsx') return { format: 'Excel Workbook (OOXML XLSX)', category: 'office', canScrubImage: false };
    if (ext === 'pptx') return { format: 'PowerPoint Presentation (OOXML PPTX)', category: 'office', canScrubImage: false };
    return { format: 'ZIP Archive', category: 'archive', canScrubImage: false };
  }
  if (bytes.length >= 3 && decodeAsciiSafe(bytes, 0, 3) === 'ID3') {
    return { format: 'MP3 Audio (ID3v2)', category: 'audio', canScrubImage: false };
  }
  if (
    bytes.length >= 12 &&
    decodeAsciiSafe(bytes, 0, 4) === 'RIFF' &&
    decodeAsciiSafe(bytes, 8, 4) === 'WAVE'
  ) {
    return { format: 'WAV Audio (RIFF)', category: 'audio', canScrubImage: false };
  }
  if (bytes.length >= 12 && decodeAsciiSafe(bytes, 4, 4) === 'ftyp') {
    const brand = decodeAsciiSafe(bytes, 8, 4).toLowerCase();
    if (brand.startsWith('heic') || brand.startsWith('mif1') || brand.startsWith('avif')) {
      return { format: 'HEIC / AVIF Image (ISO-BMFF)', category: 'image', canScrubImage: false };
    }
    if (brand.startsWith('qt')) {
      return { format: 'QuickTime Video (MOV)', category: 'video', canScrubImage: false };
    }
    return { format: 'MP4 / ISO-BMFF Media', category: 'video', canScrubImage: false };
  }
  if (claimedMime.startsWith('image/')) {
    return { format: claimedMime, category: 'image', canScrubImage: false };
  }
  return {
    format: ext !== 'none' ? `Generic Binary (.${ext})` : 'Generic Binary File',
    category: 'generic',
    canScrubImage: false,
  };
}

function assessPrivacyRisk(
  gps: GpsTelemetry | null,
  sections: MetadataReport['sections']
): MetadataReport['privacy'] {
  const findings: PrivacyFinding[] = [];

  if (gps) {
    findings.push({
      category: 'gps',
      severity: 'high',
      title: 'Exact GPS Location Coordinates Exposed',
      detail: `Embedded coordinates (${gps.latitude.toFixed(5)}°, ${gps.longitude.toFixed(5)}°) pinpoint where this file was captured.`,
    });
  }

  const serialField = sections.deviceAndCamera.find((f) =>
    f.label.toLowerCase().includes('serial')
  );
  if (serialField) {
    findings.push({
      category: 'device',
      severity: 'high',
      title: 'Unique Hardware Serial Number Found',
      detail: `${serialField.label}: ${serialField.value} can tie multiple files back to one physical camera.`,
    });
  }

  const authorFields = sections.authorAndSoftware.filter((f) =>
    /author|creator|artist|modified by|owner|company|manager/i.test(f.label)
  );
  if (authorFields.length > 0) {
    findings.push({
      category: 'author',
      severity: 'medium',
      title: 'Author / Organization Identity Embedded',
      detail: authorFields.map((f) => `${f.label}: ${f.value}`).slice(0, 3).join(' · '),
    });
  }

  const cameraFields = sections.deviceAndCamera.filter((f) =>
    /make|model|host device/i.test(f.label)
  );
  if (cameraFields.length > 0) {
    findings.push({
      category: 'device',
      severity: 'medium',
      title: 'Device & Camera Fingerprint Detected',
      detail: cameraFields.map((f) => f.value).join(' '),
    });
  }

  const softwareFields = sections.authorAndSoftware.filter((f) =>
    /software|editor|producer|application|encoder/i.test(f.label)
  );
  if (softwareFields.length > 0) {
    findings.push({
      category: 'software',
      severity: 'medium',
      title: 'Editing Software / OS Toolchain History',
      detail: softwareFields.map((f) => f.value).slice(0, 2).join(' · '),
    });
  }

  const aiPrompt = sections.authorAndSoftware.find((f) =>
    f.label.toLowerCase().includes('ai prompt')
  );
  if (aiPrompt) {
    findings.push({
      category: 'ai-prompt',
      severity: 'medium',
      title: 'Embedded AI Generation Prompt Metadata',
      detail: 'PNG textual chunks retain generation parameters and prompt history.',
    });
  }

  const hasHigh = findings.some((f) => f.severity === 'high');
  if (hasHigh) {
    return {
      level: 'high',
      headline: 'High Privacy Exposure — Sensitive Location or Hardware Identifiers Detected',
      summary:
        'This file embeds high-risk identifying metadata (such as exact GPS coordinates or hardware serial numbers). Strip metadata before sharing publicly.',
      findings,
    };
  }

  if (findings.length > 0) {
    return {
      level: 'medium',
      headline: 'Sensitive Metadata Detected — Author, Device, or Software History Found',
      summary:
        'No GPS coordinates were found, but personal author names, camera/device identifiers, or authoring software fingerprints are embedded.',
      findings,
    };
  }

  return {
    level: 'clean',
    headline: 'Clean / Stripped Metadata — No Sensitive Personal Telemetry Found',
    summary:
      'No GPS coordinates, author identities, camera fingerprints, or software editing history were detected inside this file.',
    findings: [],
  };
}

// ---------------------------------------------------------------------------
// 10. MAIN PUBLIC ENTRYPOINT
// ---------------------------------------------------------------------------

export async function analyzeFileMetadata(input: {
  name: string;
  type: string;
  lastModified: number;
  bytes: Uint8Array;
}): Promise<MetadataReport> {
  const { name, type, lastModified, bytes } = input;
  const ext = extractExtension(name);
  const detected = detectContainerFormat(bytes, ext, type || '');

  const [hashes] = await Promise.all([computeFileHashes(bytes)]);

  const modDate = new Date(lastModified || Date.now());
  const lastModifiedUtc = Number.isNaN(modDate.getTime())
    ? 'Unknown'
    : modDate.toISOString();
  const lastModifiedLocal = Number.isNaN(modDate.getTime())
    ? 'Unknown'
    : modDate.toLocaleString('en-US', {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });

  let parsed: ExifParseOutcome = {
    deviceAndCamera: [],
    authorAndSoftware: [],
    timestamps: [],
    technicalAndContainer: [],
    gps: null,
  };
  let zipEntries: ZipEntryMeta[] = [];
  let finalFormat = detected.format;
  let finalCategory = detected.category;

  if (detected.format.startsWith('JPEG')) {
    parsed = parseJpegSegments(bytes);
  } else if (detected.format.startsWith('PNG')) {
    parsed = await parsePngChunks(bytes);
  } else if (detected.format.startsWith('WebP')) {
    parsed = parseWebpChunks(bytes);
  } else if (detected.format.startsWith('TIFF')) {
    parsed = parseTiffExifBuffer(bytes, 0);
  } else if (detected.category === 'pdf') {
    parsed = parsePdfMetadata(bytes);
  } else if (detected.category === 'office' || detected.category === 'archive') {
    const zipResult = await parseZipAndOoxml(bytes);
    parsed = zipResult.outcome;
    zipEntries = zipResult.entries;
    if (zipResult.isOoxml && finalCategory === 'archive') {
      finalCategory = 'office';
      finalFormat = 'Office OpenXML Document (OOXML)';
    }
  } else if (detected.format.startsWith('MP3')) {
    parsed = parseMp3Id3(bytes);
  } else if (detected.format.startsWith('WAV')) {
    parsed = parseWavMetadata(bytes);
  } else if (detected.category === 'video' || detected.format.includes('ISO-BMFF')) {
    parsed = parseMp4MovAtoms(bytes);
  }

  // Always include file-system lastModified timestamps
  pushUniqueField(parsed.timestamps, {
    label: 'File Last Modified (UTC)',
    value: lastModifiedUtc,
    mono: true,
  });
  pushUniqueField(parsed.timestamps, {
    label: 'File Last Modified (Local)',
    value: lastModifiedLocal,
    mono: true,
  });

  const sections: MetadataReport['sections'] = {
    deviceAndCamera: parsed.deviceAndCamera,
    authorAndSoftware: parsed.authorAndSoftware,
    timestamps: parsed.timestamps,
    technicalAndContainer: parsed.technicalAndContainer,
  };

  const privacy = assessPrivacyRisk(parsed.gps, sections);
  const rawStrings = extractInterestingRawStrings(bytes);
  const totalFieldsExtracted =
    sections.deviceAndCamera.length +
    sections.authorAndSoftware.length +
    sections.timestamps.length +
    sections.technicalAndContainer.length +
    (parsed.gps ? 5 : 0);

  return {
    analyzedAtIso: new Date().toISOString(),
    file: {
      name,
      extension: ext,
      claimedMime: type || 'application/octet-stream',
      detectedFormat: finalFormat,
      detectedCategory: finalCategory,
      sizeBytes: bytes.byteLength,
      sizeFormatted: formatExactSize(bytes.byteLength),
      lastModifiedUtc,
      lastModifiedLocal,
      sha256: hashes.sha256,
      sha1: hashes.sha1,
      canScrubImage: detected.canScrubImage,
      scrubMime: detected.scrubMime,
    },
    privacy,
    gps: parsed.gps,
    sections,
    zipEntries,
    rawStrings,
    totalFieldsExtracted,
  };
}

// ---------------------------------------------------------------------------
// 11. BUILT-IN DETERMINISTIC SAMPLE GENERATORS (100% Real Binary Payloads)
// ---------------------------------------------------------------------------

/** Builds a valid APP1 EXIF + GPS binary segment (Little-Endian TIFF) */
export function buildSampleExifApp1Segment(): Uint8Array {
  const buf = new Uint8Array(2048);
  const view = new DataView(buf.buffer);

  // APP1 marker + placeholder length + "Exif\0\0"
  buf[0] = 0xff;
  buf[1] = 0xe1;
  const exifHeader = [0x45, 0x78, 0x69, 0x66, 0x00, 0x00];
  buf.set(exifHeader, 4);

  const tiffStart = 10;
  // Little-Endian TIFF Header: "II", 42, IFD0 offset = 8
  buf[tiffStart] = 0x49;
  buf[tiffStart + 1] = 0x49;
  view.setUint16(tiffStart + 2, 42, true);
  view.setUint32(tiffStart + 4, 8, true);

  interface EntryDef {
    tag: number;
    type: number;
    count: number;
    inlineVal?: number;
    dataBytes?: Uint8Array;
  }

  const asciiBytes = (s: string): Uint8Array => {
    const out = new Uint8Array(s.length + 1);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0x7f;
    out[s.length] = 0;
    return out;
  };

  const rationalBytes = (pairs: Array<[number, number]>): Uint8Array => {
    const out = new Uint8Array(pairs.length * 8);
    const v = new DataView(out.buffer);
    pairs.forEach(([n, d], idx) => {
      v.setUint32(idx * 8, n, true);
      v.setUint32(idx * 8 + 4, d, true);
    });
    return out;
  };

  // Layout offsets relative to tiffStart
  const ifd0EntriesCount = 7; // Make, Model, Orientation, Software, DateTime, ExifIFD, GPSIFD
  const ifd0Offset = 8;
  const ifd0Size = 2 + ifd0EntriesCount * 12 + 4;

  const exifEntriesCount = 10;
  const exifIfdOffset = ifd0Offset + ifd0Size;
  const exifIfdSize = 2 + exifEntriesCount * 12 + 4;

  const gpsEntriesCount = 9;
  const gpsIfdOffset = exifIfdOffset + exifIfdSize;
  const gpsIfdSize = 2 + gpsEntriesCount * 12 + 4;

  let dataCursor = gpsIfdOffset + gpsIfdSize;

  const writeIfd = (relOffset: number, entries: EntryDef[]) => {
    const abs = tiffStart + relOffset;
    view.setUint16(abs, entries.length, true);
    entries.forEach((entry, idx) => {
      const ePos = abs + 2 + idx * 12;
      view.setUint16(ePos, entry.tag, true);
      view.setUint16(ePos + 2, entry.type, true);
      view.setUint32(ePos + 4, entry.count, true);

      if (entry.dataBytes) {
        if (entry.dataBytes.length <= 4) {
          buf.set(entry.dataBytes, ePos + 8);
        } else {
          view.setUint32(ePos + 8, dataCursor, true);
          buf.set(entry.dataBytes, tiffStart + dataCursor);
          dataCursor += entry.dataBytes.length + (entry.dataBytes.length % 2);
        }
      } else if (entry.inlineVal !== undefined) {
        if (entry.type === 3) {
          view.setUint16(ePos + 8, entry.inlineVal, true);
        } else {
          view.setUint32(ePos + 8, entry.inlineVal, true);
        }
      }
    });
    // Next IFD offset = 0
    view.setUint32(abs + 2 + entries.length * 12, 0, true);
  };

  const makeB = asciiBytes('Apple');
  const modelB = asciiBytes('iPhone 15 Pro');
  const softwareB = asciiBytes('iOS 17.6.1 / Adobe Lightroom 9.4');
  const dateTimeB = asciiBytes('2026:03:18 16:42:11');

  writeIfd(ifd0Offset, [
    { tag: 0x010f, type: 2, count: makeB.length, dataBytes: makeB },
    { tag: 0x0110, type: 2, count: modelB.length, dataBytes: modelB },
    { tag: 0x0112, type: 3, count: 1, inlineVal: 1 },
    { tag: 0x0131, type: 2, count: softwareB.length, dataBytes: softwareB },
    { tag: 0x0132, type: 2, count: dateTimeB.length, dataBytes: dateTimeB },
    { tag: 0x8769, type: 4, count: 1, inlineVal: exifIfdOffset },
    { tag: 0x8825, type: 4, count: 1, inlineVal: gpsIfdOffset },
  ]);

  const dtOrigB = asciiBytes('2026:03:18 16:41:09');
  const lensModelB = asciiBytes('iPhone 15 Pro back triple camera 6.765mm f/1.78');
  const serialB = asciiBytes('SN-AP15P-8942104');

  writeIfd(exifIfdOffset, [
    { tag: 0x829a, type: 5, count: 1, dataBytes: rationalBytes([[1, 1250]]) },
    { tag: 0x829d, type: 5, count: 1, dataBytes: rationalBytes([[178, 100]]) },
    { tag: 0x8827, type: 3, count: 1, inlineVal: 64 },
    { tag: 0x9003, type: 2, count: dtOrigB.length, dataBytes: dtOrigB },
    { tag: 0x9209, type: 3, count: 1, inlineVal: 16 }, // Off, did not fire
    { tag: 0x920a, type: 5, count: 1, dataBytes: rationalBytes([[6765, 1000]]) },
    { tag: 0xa002, type: 4, count: 1, inlineVal: 4032 },
    { tag: 0xa003, type: 4, count: 1, inlineVal: 3024 },
    { tag: 0xa431, type: 2, count: serialB.length, dataBytes: serialB },
    { tag: 0xa434, type: 2, count: lensModelB.length, dataBytes: lensModelB },
  ]);

  // Golden Gate Bridge, San Francisco: 37.819929 N, 122.478255 W, Altitude 67.4m
  const latRefB = asciiBytes('N');
  const lonRefB = asciiBytes('W');
  const gpsDateB = asciiBytes('2026:03:18');

  writeIfd(gpsIfdOffset, [
    { tag: 0x0001, type: 2, count: latRefB.length, dataBytes: latRefB },
    {
      tag: 0x0002,
      type: 5,
      count: 3,
      dataBytes: rationalBytes([
        [37, 1],
        [49, 1],
        [1174, 100],
      ]),
    },
    { tag: 0x0003, type: 2, count: lonRefB.length, dataBytes: lonRefB },
    {
      tag: 0x0004,
      type: 5,
      count: 3,
      dataBytes: rationalBytes([
        [122, 1],
        [28, 1],
        [4172, 100],
      ]),
    },
    { tag: 0x0005, type: 1, count: 1, dataBytes: new Uint8Array([0]) },
    { tag: 0x0006, type: 5, count: 1, dataBytes: rationalBytes([[674, 10]]) },
    {
      tag: 0x0007,
      type: 5,
      count: 3,
      dataBytes: rationalBytes([
        [23, 1],
        [41, 1],
        [9, 1],
      ]),
    },
    { tag: 0x0011, type: 5, count: 1, dataBytes: rationalBytes([[2145, 10]]) },
    { tag: 0x001d, type: 2, count: gpsDateB.length, dataBytes: gpsDateB },
  ]);

  const totalApp1Length = tiffStart + dataCursor;
  // APP1 segment length excludes the 2-byte marker (0xFF 0xE1)
  view.setUint16(2, totalApp1Length - 2, false);
  return buf.slice(0, totalApp1Length);
}

/** Injects an APP1 EXIF segment immediately after a valid JPEG SOI (0xFF 0xD8) marker */
export function injectExifIntoJpeg(jpegBytes: Uint8Array, app1Segment: Uint8Array): Uint8Array {
  if (jpegBytes.length < 2 || jpegBytes[0] !== 0xff || jpegBytes[1] !== 0xd8) {
    return jpegBytes;
  }
  const out = new Uint8Array(2 + app1Segment.length + (jpegBytes.length - 2));
  out[0] = 0xff;
  out[1] = 0xd8;
  out.set(app1Segment, 2);
  out.set(jpegBytes.subarray(2), 2 + app1Segment.length);
  return out;
}

/** Valid 1x1 baseline JPEG bytes (works in Node & every browser) for deterministic testing */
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

export function buildSampleGpsJpeg(baseJpegBytes?: Uint8Array): {
  name: string;
  type: string;
  lastModified: number;
  bytes: Uint8Array;
} {
  const app1 = buildSampleExifApp1Segment();
  const merged = injectExifIntoJpeg(baseJpegBytes || MINIMAL_VALID_JPEG, app1);
  return {
    name: 'IMG_4821_Coastal_Recon.jpg',
    type: 'image/jpeg',
    lastModified: Date.UTC(2026, 2, 18, 23, 42, 11),
    bytes: merged,
  };
}

export function buildSampleAuthorPdf(): {
  name: string;
  type: string;
  lastModified: number;
  bytes: Uint8Array;
} {
  const xmpPacket = `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
    <rdf:Description rdf:about=""
      xmlns:dc="http://purl.org/dc/elements/1.1/"
      xmlns:xmp="http://ns.adobe.com/xap/1.0/"
      xmlns:pdf="http://ns.adobe.com/pdf/1.3/">
      <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Q3 Incident Response &amp; Network Audit</rdf:li></rdf:Alt></dc:title>
      <dc:creator><rdf:Seq><rdf:li>Elena Vance (Senior Security Architect)</rdf:li></rdf:Seq></dc:creator>
      <xmp:CreatorTool>Microsoft Word for macOS 16.84</xmp:CreatorTool>
      <pdf:Producer>macOS Version 14.5 Quartz PDFContext</pdf:Producer>
      <xmp:CreateDate>2026-04-12T09:14:22-07:00</xmp:CreateDate>
      <xmp:ModifyDate>2026-04-14T15:38:05-07:00</xmp:ModifyDate>
    </rdf:Description>
  </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>`;

  const pdfSource = `%PDF-1.7
1 0 obj
<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj
4 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj
5 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj
6 0 obj
<< /Type /Metadata /Subtype /XML /Length ${xmpPacket.length} >>
stream
${xmpPacket}
endstream
endobj
7 0 obj
<<
  /Title (Q3 Incident Response & Network Audit)
  /Author (Elena Vance)
  /Subject (Confidential Infrastructure Forensics & Internal Subnet Map)
  /Keywords (incident-response, forensics, internal-audit, subnet-map)
  /Creator (Microsoft Word for macOS 16.84)
  /Producer (macOS Version 14.5 Quartz PDFContext)
  /CreationDate (D:20260412091422-07'00')
  /ModDate (D:20260414153805-07'00')
>>
endobj
trailer
<< /Root 1 0 R /Info 7 0 R >>
%%EOF
`;

  const encoded = new TextEncoder().encode(pdfSource);
  return {
    name: 'Q3_Network_Audit_Confidential.pdf',
    type: 'application/pdf',
    lastModified: Date.UTC(2026, 3, 14, 22, 38, 5),
    bytes: encoded,
  };
}
