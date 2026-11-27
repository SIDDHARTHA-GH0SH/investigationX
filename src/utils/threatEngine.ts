import {
  calculateShannonEntropy,
  detectTrailerAnomalies,
  formatByteSize,
  formatHexPreview,
  type HexDumpRow,
} from './stegoEngine';

export type IndicatorKind = 'url' | 'mac' | 'sha256' | 'ip' | 'unknown';
export type CheckStatus = 'PASS' | 'WARN' | 'CRITICAL';
export type VerdictTier = 'SECURE' | 'SUSPICIOUS' | 'CRITICAL THREAT';

export interface ForensicCheck {
  id: string;
  category: string;
  title: string;
  status: CheckStatus;
  scoreImpact: number;
  explanation: string;
  remediation: string;
  evidence?: string[];
}

export interface ZipEntryAudit {
  filename: string;
  compressedSize: number;
  uncompressedSize: number;
  isEncrypted: boolean;
  isDoubleExtension: boolean;
  isDangerousScript: boolean;
}

export interface UnifiedThreatReport {
  id: string;
  targetType: 'file' | 'url' | 'mac' | 'sha256';
  targetLabel: string;
  scannedAt: string;
  threatScore: number;
  verdict: VerdictTier;
  summary: string;
  checks: ForensicCheck[];
  metadata: Array<{ label: string; value: string }>;
  hexRows?: HexDumpRow[];
  suspiciousStrings?: string[];
  zipEntries?: ZipEntryAudit[];
}

// ============================================================================
// 1. SMART INDICATOR AUTO-DETECTION
// ============================================================================

const MAC_REGEX = /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/;
const SHA256_REGEX = /^[0-9A-Fa-f]{64}$/;
const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)(\.(25[0-5]|2[0-4]\d|[01]?\d\d?)){3}$/;

export function detectIndicatorType(rawInput: string): IndicatorKind {
  const value = rawInput.trim();
  if (!value) return 'unknown';
  if (MAC_REGEX.test(value)) return 'mac';
  if (SHA256_REGEX.test(value)) return 'sha256';
  if (IPV4_REGEX.test(value)) return 'ip';
  if (/^https?:\/\//i.test(value) || /^[a-z0-9-]+(\.[a-z0-9-]+)+([/?#:].*)?$/i.test(value)) {
    return 'url';
  }
  return 'unknown';
}

export function classifyVerdict(score: number): VerdictTier {
  if (score >= 50) return 'CRITICAL THREAT';
  if (score >= 16) return 'SUSPICIOUS';
  return 'SECURE';
}

// ============================================================================
// 2. ENGINE 1: DEEP RANSOMWARE, TROJAN & DOCUMENT STATIC BINARY ANALYZER
// ============================================================================

const RANSOMWARE_EXTENSIONS = [
  '.lockbit', '.blackcat', '.akira', '.play', '.royal', '.conti', '.revil',
  '.ryuk', '.wannacry', '.wncry', '.cerber', '.alphv', '.clop', '.hive',
  '.babuk', '.maze', '.dharma', '.phobos', '.djvu', '.locked', '.crypted',
];

const RANSOM_NOTE_PATTERNS = [
  /readme[_ -]?to[_ -]?decrypt/i,
  /how[_ -]?to[_ -]?recover[_ -]?files/i,
  /decrypt[_ -]?instructions/i,
  /restore[_ -]?my[_ -]?files/i,
  /your files (have been|are) encrypted/i,
  /pay (the )?ransom/i,
  /bitcoin wallet/i,
  /tor browser/i,
];

const SHADOW_AND_CRYPTO_IOCS = [
  'vssadmin delete shadows',
  'vssadmin.exe delete shadows',
  'wbadmin delete catalog',
  'bcdedit /set',
  'recoveryenabled no',
  'wmic shadowcopy delete',
  'bootstatuspolicy ignoreallfailures',
  'cryptencrypt',
  'bcryptencrypt',
  'chacha20',
  'salsa20',
];

const LOLBIN_AND_DROPPER_IOCS = [
  'powershell -enc',
  'powershell.exe -enc',
  '-encodedcommand',
  'iex (new-object net.webclient)',
  'invoke-expression',
  'new-object net.webclient',
  'downloadstring(',
  'wscript.shell',
  'cmd.exe /c',
  'mshta http',
  'rundll32',
  'regsvr32 /s',
  'certutil -urlcache',
  'bitsadmin /transfer',
  'frombase64string',
];

const COMPRESSED_MEDIA_EXTENSIONS = new Set([
  'zip', 'gz', 'bz2', 'xz', '7z', 'rar', 'jpg', 'jpeg', 'png', 'webp',
  'gif', 'mp4', 'mkv', 'webm', 'mov', 'mp3', 'aac', 'ogg', 'flac',
  'docx', 'xlsx', 'pptx', 'pdf', 'apk', 'jar',
]);

const DOCUMENT_OR_MEDIA_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'txt', 'csv',
  'jpg', 'jpeg', 'png', 'webp', 'gif', 'bmp', 'mp4', 'mkv', 'webm', 'mov',
  'mp3', 'wav', 'aac',
]);

const DANGEROUS_ZIP_EXTENSIONS = new Set([
  'exe', 'scr', 'dll', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse',
  'hta', 'msi', 'com', 'pif', 'lnk', 'iso', 'img', 'wsf',
]);

function getExtension(filename: string): string {
  const parts = filename.toLowerCase().split('.');
  return parts.length > 1 ? parts[parts.length - 1] : '';
}

/**
 * Safely decodes printable ASCII + UTF-16LE ASCII-like runs from a binary buffer
 * using chunked loops (never String.fromCharCode(...largeArray)).
 */
export function extractPrintableTextChunked(bytes: Uint8Array, maxScanBytes = 2_000_000): string {
  const limit = Math.min(bytes.byteLength, maxScanBytes);
  const chunks: string[] = [];
  const CHUNK_SIZE = 8192;

  for (let start = 0; start < limit; start += CHUNK_SIZE) {
    const end = Math.min(limit, start + CHUNK_SIZE);
    let piece = '';
    for (let i = start; i < end; i++) {
      const b = bytes[i];
      if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) {
        piece += String.fromCharCode(b);
      } else if (b === 0) {
        // Skip null bytes so simple UTF-16LE Windows commands remain readable
        continue;
      } else {
        piece += ' ';
      }
    }
    chunks.push(piece);
  }
  return chunks.join('');
}

export function detectMagicSignature(bytes: Uint8Array): {
  type: string;
  isExecutable: boolean;
  label: string;
} {
  if (bytes.byteLength < 2) {
    return { type: 'unknown', isExecutable: false, label: 'Empty / Tiny Binary' };
  }

  // Windows PE (MZ)
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return { type: 'pe', isExecutable: true, label: 'Windows PE Executable (4D 5A / MZ)' };
  }
  // Linux ELF
  if (bytes.byteLength >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return { type: 'elf', isExecutable: true, label: 'Linux ELF Binary (7F 45 4C 46)' };
  }
  // Mach-O
  if (
    bytes.byteLength >= 4 &&
    ((bytes[0] === 0xcf && bytes[1] === 0xfa && bytes[2] === 0xed && bytes[3] === 0xfe) ||
      (bytes[0] === 0xfe && bytes[1] === 0xed && bytes[2] === 0xfa && bytes[3] === 0xcf) ||
      (bytes[0] === 0xca && bytes[1] === 0xfe && bytes[2] === 0xba && bytes[3] === 0xbe))
  ) {
    return { type: 'macho', isExecutable: true, label: 'macOS Mach-O Binary' };
  }
  // Windows LNK Shortcut (4C 00 00 00 01 14 02 00)
  if (
    bytes.byteLength >= 8 &&
    bytes[0] === 0x4c && bytes[1] === 0x00 && bytes[2] === 0x00 && bytes[3] === 0x00 &&
    bytes[4] === 0x01 && bytes[5] === 0x14 && bytes[6] === 0x02 && bytes[7] === 0x00
  ) {
    return { type: 'lnk', isExecutable: true, label: 'Windows Shortcut Dropper (.LNK)' };
  }
  // ISO 9660 CD001 at 0x8001 or header
  if (
    (bytes.byteLength >= 0x8006 &&
      bytes[0x8001] === 0x43 && bytes[0x8002] === 0x44 && bytes[0x8003] === 0x30 && bytes[0x8004] === 0x30 && bytes[0x8005] === 0x31) ||
    (bytes.byteLength >= 5 &&
      bytes[0] === 0x43 && bytes[1] === 0x44 && bytes[2] === 0x30 && bytes[3] === 0x30 && bytes[4] === 0x31)
  ) {
    return { type: 'iso', isExecutable: true, label: 'ISO-9660 Disk Image (CD001)' };
  }
  // Shebang Script (#!)
  if (bytes[0] === 0x23 && bytes[1] === 0x21) {
    return { type: 'script', isExecutable: true, label: 'Executable Shell Script (#!)' };
  }
  // PDF (%PDF)
  if (bytes.byteLength >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return { type: 'pdf', isExecutable: false, label: 'PDF Document (25 50 44 46)' };
  }
  // ZIP / OOXML (PK\x03\x04)
  if (bytes.byteLength >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return { type: 'zip', isExecutable: false, label: 'ZIP / OOXML Archive (50 4B 03 04)' };
  }
  // PNG
  if (bytes.byteLength >= 4 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return { type: 'png', isExecutable: false, label: 'PNG Image (89 50 4E 47)' };
  }
  // JPEG
  if (bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { type: 'jpeg', isExecutable: false, label: 'JPEG Image (FF D8 FF)' };
  }
  // RTF ({\rtf)
  if (bytes.byteLength >= 5 && bytes[0] === 0x7b && bytes[1] === 0x5c && bytes[2] === 0x72 && bytes[3] === 0x74 && bytes[4] === 0x66) {
    return { type: 'rtf', isExecutable: false, label: 'Rich Text Format ({\\rtf)' };
  }

  return { type: 'generic', isExecutable: false, label: 'Text / Generic Binary Stream' };
}

/**
 * Parses ZIP local file headers (50 4B 03 04) cleanly in client memory without external libraries.
 */
export function parseZipLocalEntries(bytes: Uint8Array, maxEntries = 120): ZipEntryAudit[] {
  const entries: ZipEntryAudit[] = [];
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const decoder = new TextDecoder('utf-8', { fatal: false });
  let cursor = 0;

  while (cursor + 30 <= bytes.byteLength && entries.length < maxEntries) {
    // Find local file header signature 0x04034b50 (50 4B 03 04)
    if (
      bytes[cursor] === 0x50 &&
      bytes[cursor + 1] === 0x4b &&
      bytes[cursor + 2] === 0x03 &&
      bytes[cursor + 3] === 0x04
    ) {
      const flags = dv.getUint16(cursor + 6, true);
      const compressedSize = dv.getUint32(cursor + 18, true);
      const uncompressedSize = dv.getUint32(cursor + 22, true);
      const nameLen = dv.getUint16(cursor + 26, true);
      const extraLen = dv.getUint16(cursor + 28, true);

      const nameStart = cursor + 30;
      const nameEnd = nameStart + nameLen;
      if (nameEnd > bytes.byteLength) break;

      const filename = decoder.decode(bytes.subarray(nameStart, nameEnd));
      const ext = getExtension(filename);
      const isDoubleExtension = /\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|txt|mp4)\.(exe|scr|vbs|js|ps1|bat|cmd|hta|lnk|pif|com)$/i.test(
        filename
      );
      const isDangerousScript = DANGEROUS_ZIP_EXTENSIONS.has(ext);
      const isEncrypted = (flags & 0x01) !== 0;

      if (filename && !filename.endsWith('/')) {
        entries.push({
          filename,
          compressedSize,
          uncompressedSize,
          isEncrypted,
          isDoubleExtension,
          isDangerousScript,
        });
      }

      // Advance past header + data if size is known, otherwise scan forward
      const nextJump = nameEnd + extraLen + (compressedSize > 0 ? compressedSize : 0);
      cursor = nextJump > cursor ? nextJump : nameEnd + extraLen;
    } else {
      cursor++;
    }
  }

  return entries;
}

export interface FileStaticAnalysisResult {
  checks: ForensicCheck[];
  threatScore: number;
  verdict: VerdictTier;
  entropy: number;
  magicLabel: string;
  hexRows: HexDumpRow[];
  suspiciousStrings: string[];
  zipEntries: ZipEntryAudit[];
}

export function analyzeFileStatic(
  filename: string,
  bytes: Uint8Array
): FileStaticAnalysisResult {
  const checks: ForensicCheck[] = [];
  const suspiciousStrings = new Set<string>();
  const ext = getExtension(filename);
  const lowerName = filename.toLowerCase();

  const entropy = calculateShannonEntropy(bytes);
  const hexRows = formatHexPreview(bytes, 64);
  const magic = detectMagicSignature(bytes);
  const printableText = extractPrintableTextChunked(bytes);
  const lowerText = printableText.toLowerCase();

  // Extract embedded URLs or .onion links for forensic strings preview
  const urlMatches = printableText.match(/https?:\/\/[^\s"'<>]{6,120}/gi) || [];
  for (const u of urlMatches.slice(0, 10)) suspiciousStrings.add(u);
  const onionMatches = printableText.match(/[a-z2-7]{16,56}\.onion/gi) || [];
  for (const o of onionMatches.slice(0, 6)) suspiciousStrings.add(o);

  // --- CHECK 1: Magic-Byte vs Extension Spoofing ---
  const isSpoofedExecutable = magic.isExecutable && DOCUMENT_OR_MEDIA_EXTENSIONS.has(ext);
  const hasDoubleExtensionName = /\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|txt|mp4)\.(exe|scr|vbs|js|ps1|bat|cmd|hta|lnk)$/i.test(
    filename
  );

  if (isSpoofedExecutable || hasDoubleExtensionName) {
    checks.push({
      id: 'magic-spoof',
      category: 'Magic-Byte Integrity',
      title: isSpoofedExecutable
        ? 'Disguised Executable / Extension Spoofing Detected'
        : 'Double-Extension Trojan Disguise Detected',
      status: 'CRITICAL',
      scoreImpact: 60,
      explanation: isSpoofedExecutable
        ? `File claims to be .${ext} but its binary header matches ${magic.label}. This is a classic trojan masquerading technique.`
        : `Filename "${filename}" uses a deceptive double extension designed to trick users into executing malware.`,
      remediation: 'Do not open or execute this file. Quarantine or delete it immediately.',
      evidence: [`Detected Header: ${magic.label}`, `Claimed Extension: .${ext || 'none'}`],
    });
  } else {
    checks.push({
      id: 'magic-spoof',
      category: 'Magic-Byte Integrity',
      title: 'Binary Header Matches Claimed File Type',
      status: 'PASS',
      scoreImpact: 0,
      explanation: `First 16 header bytes identify ${magic.label} with no executable spoofing against .${ext || 'bin'}.`,
      remediation: 'No action required for header integrity.',
    });
  }

  // --- CHECK 2: Ransomware Behavior & IOC Signature Scanner ---
  const ransomHits: string[] = [];
  const matchedExt = RANSOMWARE_EXTENSIONS.find((rExt) => lowerName.endsWith(rExt));
  if (matchedExt) ransomHits.push(`Known ransomware extension (${matchedExt})`);

  for (const pattern of RANSOM_NOTE_PATTERNS) {
    if (pattern.test(filename) || pattern.test(printableText)) {
      const m = (filename + ' ' + printableText).match(pattern);
      if (m) {
        ransomHits.push(`Ransom note pattern: "${m[0]}"`);
        suspiciousStrings.add(m[0]);
      }
    }
  }

  for (const ioc of SHADOW_AND_CRYPTO_IOCS) {
    if (lowerText.includes(ioc)) {
      ransomHits.push(`Ransomware command/API: "${ioc}"`);
      suspiciousStrings.add(ioc);
    }
  }

  if (onionMatches.length > 0) {
    ransomHits.push(`Tor .onion payment/C2 address (${onionMatches[0]})`);
  }

  const btcMatch = printableText.match(/\b(bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/);
  const xmrMatch = printableText.match(/\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/);
  if (btcMatch && ransomHits.length > 0) {
    ransomHits.push(`Bitcoin address indicator (${btcMatch[0].slice(0, 14)}...)`);
    suspiciousStrings.add(btcMatch[0]);
  }
  if (xmrMatch) {
    ransomHits.push(`Monero wallet indicator (${xmrMatch[0].slice(0, 14)}...)`);
    suspiciousStrings.add(xmrMatch[0].slice(0, 28) + '...');
  }

  if (ransomHits.length > 0) {
    checks.push({
      id: 'ransomware-ioc',
      category: 'Ransomware IOCs',
      title: `Ransomware Indicators Detected (${ransomHits.length})`,
      status: 'CRITICAL',
      scoreImpact: Math.min(70, 35 + ransomHits.length * 15),
      explanation:
        'Static inspection found signatures associated with ransomware encryption, shadow-copy deletion, or extortion notes.',
      remediation:
        'Isolate this file immediately. Disconnect affected machines from shared drives before running offline AV scans.',
      evidence: ransomHits.slice(0, 6),
    });
  } else {
    checks.push({
      id: 'ransomware-ioc',
      category: 'Ransomware IOCs',
      title: 'No Ransomware Signatures or Shadow-Copy Commands',
      status: 'PASS',
      scoreImpact: 0,
      explanation: 'Scanned for known ransomware extensions, extortion notes, Tor payment portals, and vssadmin/wbadmin wipe commands.',
      remediation: 'No ransomware indicators detected.',
    });
  }

  // --- CHECK 3: Trojan Dropper & Living-off-the-Land (LOLBins) ---
  const dropperHits: string[] = [];
  for (const ioc of LOLBIN_AND_DROPPER_IOCS) {
    if (lowerText.includes(ioc)) {
      dropperHits.push(ioc);
      suspiciousStrings.add(ioc);
    }
  }

  if (dropperHits.length > 0) {
    checks.push({
      id: 'trojan-dropper',
      category: 'Trojan Dropper & Scripts',
      title: `Obfuscated Dropper / LOLBin Commands Found (${dropperHits.length})`,
      status: dropperHits.length >= 2 ? 'CRITICAL' : 'WARN',
      scoreImpact: dropperHits.length >= 2 ? 55 : 28,
      explanation:
        'Embedded commands reference Windows scripting engines or Living-off-the-Land binaries frequently abused to download and execute trojans.',
      remediation:
        'Do not run scripts or enable active content. Inspect the extracted command strings in an isolated sandbox.',
      evidence: dropperHits.slice(0, 6),
    });
  } else {
    checks.push({
      id: 'trojan-dropper',
      category: 'Trojan Dropper & Scripts',
      title: 'No Obfuscated PowerShell / LOLBin Dropper Patterns',
      status: 'PASS',
      scoreImpact: 0,
      explanation: 'No encoded PowerShell, WScript.Shell, certutil downloaders, or mshta execution chains were found.',
      remediation: 'Clean against static dropper rules.',
    });
  }

  // --- CHECK 4: Document Exploits (PDF / Office / RTF) & ZIP Deep Inspection ---
  let zipEntries: ZipEntryAudit[] = [];
  const docFindings: string[] = [];
  let docCritical = false;

  if (ext === 'pdf' || magic.type === 'pdf') {
    const pdfTokens = ['/JavaScript', '/JS', '/OpenAction', '/AA', '/Launch', '/EmbeddedFile', '/RichMedia', '/XFA'];
    for (const tok of pdfTokens) {
      if (printableText.includes(tok)) {
        docFindings.push(`Active PDF object: ${tok}`);
        suspiciousStrings.add(tok);
        if (tok === '/JavaScript' || tok === '/JS' || tok === '/Launch' || tok === '/OpenAction') {
          docCritical = true;
        }
      }
    }
    if (/\/#[0-9A-Fa-f]{2}#[0-9A-Fa-f]{2}/.test(printableText)) {
      docFindings.push('Hex-obfuscated PDF stream name tags (#XX#XX)');
      docCritical = true;
    }
  }

  if (ext === 'rtf' || magic.type === 'rtf') {
    const rtfTokens = ['\\objdata', '\\objocx', '\\objautlink', '\\objupdate'];
    for (const tok of rtfTokens) {
      if (lowerText.includes(tok)) {
        docFindings.push(`RTF embedded exploit marker: ${tok}`);
        suspiciousStrings.add(tok);
        docCritical = true;
      }
    }
  }

  if (magic.type === 'zip' || ['zip', 'docx', 'xlsx', 'pptx', 'docm', 'xlsm'].includes(ext)) {
    zipEntries = parseZipLocalEntries(bytes);
    for (const entry of zipEntries) {
      const lowerEntry = entry.filename.toLowerCase();
      if (lowerEntry.includes('vbaproject.bin')) {
        docFindings.push(`Office VBA Macro binary detected (${entry.filename})`);
        docCritical = true;
      }
      if (lowerEntry.includes('oleobject')) {
        docFindings.push(`Embedded OLE object found (${entry.filename})`);
      }
      if (entry.isDoubleExtension) {
        docFindings.push(`ZIP double-extension disguise: ${entry.filename}`);
        docCritical = true;
      } else if (entry.isDangerousScript) {
        docFindings.push(`Executable/script inside archive: ${entry.filename}`);
        docCritical = true;
      }
      if (entry.isEncrypted) {
        docFindings.push(`Password-encrypted archive entry (evasion risk): ${entry.filename}`);
      }
    }
    if (lowerText.includes('targetmode="external"')) {
      docFindings.push('OOXML external template injection (TargetMode="External")');
      docCritical = true;
    }
    if (lowerText.includes('ddeauto')) {
      docFindings.push('Office DDEAUTO dynamic code execution formula');
      docCritical = true;
    }
  }

  if (docFindings.length > 0) {
    checks.push({
      id: 'doc-archive-audit',
      category: 'Document Macros & Archive Exploits',
      title: `Document / Archive Risk Indicators (${docFindings.length})`,
      status: docCritical ? 'CRITICAL' : 'WARN',
      scoreImpact: docCritical ? 48 : 22,
      explanation:
        'Structural analysis uncovered active scripting, macros, external template references, or dangerous executable files inside the container.',
      remediation:
        'Open only in Protected View with macros and PDF JavaScript disabled, or discard if from an untrusted sender.',
      evidence: docFindings.slice(0, 6),
    });
  } else {
    checks.push({
      id: 'doc-archive-audit',
      category: 'Document Macros & Archive Exploits',
      title: 'Clean Document & Archive Structure',
      status: 'PASS',
      scoreImpact: 0,
      explanation:
        zipEntries.length > 0
          ? `Inspected ${zipEntries.length} internal archive entries with no macros, double extensions, or executable scripts.`
          : 'No PDF JavaScript, Office VBA macros, RTF object exploits, or malicious ZIP payloads detected.',
      remediation: 'Container structure appears clean.',
    });
  }

  // --- CHECK 5: Shannon Entropy & EOF Trailer Forensics ---
  const trailerAnomaly = detectTrailerAnomalies(bytes, filename);
  const isHighEntropyNonMedia = entropy >= 7.85 && !COMPRESSED_MEDIA_EXTENSIONS.has(ext) && bytes.byteLength >= 512;

  if (isHighEntropyNonMedia || trailerAnomaly) {
    const reasons: string[] = [];
    if (isHighEntropyNonMedia) {
      reasons.push(`Shannon Entropy ${entropy.toFixed(2)}/8.00 on .${ext || 'bin'} (possible ransomware encryption or packed payload)`);
    }
    if (trailerAnomaly) {
      reasons.push(trailerAnomaly.summary);
    }
    checks.push({
      id: 'entropy-eof',
      category: 'Shannon Entropy & EOF Tail',
      title: isHighEntropyNonMedia
        ? 'High Entropy Encryption / Packing Anomaly'
        : 'Appended EOF Trailer Bytes Detected',
      status: isHighEntropyNonMedia ? 'WARN' : 'WARN',
      scoreImpact: isHighEntropyNonMedia ? 26 : 20,
      explanation: reasons.join(' '),
      remediation:
        'Inspect appended data in the Steganography Lab decoder or verify the file source before trusting.',
      evidence: reasons,
    });
  } else {
    checks.push({
      id: 'entropy-eof',
      category: 'Shannon Entropy & EOF Tail',
      title: `Nominal Entropy (${entropy.toFixed(2)} bits/byte) & Clean EOF`,
      status: 'PASS',
      scoreImpact: 0,
      explanation: `Measured ${entropy.toFixed(2)} / 8.00 bits/byte across ${formatByteSize(bytes.byteLength)} with no unexpected trailing EOF data.`,
      remediation: 'Entropy profile matches expected file characteristics.',
    });
  }

  const threatScore = Math.min(
    100,
    checks.reduce((sum, c) => sum + c.scoreImpact, 0)
  );

  return {
    checks,
    threatScore,
    verdict: classifyVerdict(threatScore),
    entropy,
    magicLabel: magic.label,
    hexRows,
    suspiciousStrings: Array.from(suspiciousStrings).slice(0, 14),
    zipEntries,
  };
}

// ============================================================================
// 3. ENGINE 2: DEEP URL / LINK & PHISHING VULNERABILITY AUDITOR
// ============================================================================

const RISKY_DOWNLOAD_EXTENSIONS = [
  '.exe', '.scr', '.msi', '.ps1', '.vbs', '.bat', '.cmd', '.hta', '.iso', '.img', '.apk', '.dmg',
];

const HIGH_RISK_TLDS = new Set([
  'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'cam', 'loan', 'work', 'buzz',
]);

const BRAND_KEYWORDS = [
  'paypal', 'microsoft', 'office365', 'google', 'apple', 'icloud', 'amazon',
  'netflix', 'chase', 'wellsfargo', 'bankofamerica', 'coinbase', 'binance',
  'metamask', 'dhl', 'fedex', 'usps', 'dropbox', 'docusign',
];

const REDIRECT_PARAMS = ['redirect', 'next', 'url', 'return', 'returnurl', 'goto', 'target', 'dest', 'continue'];

export interface UrlHeuristicResult {
  normalizedUrl: string;
  hostname: string;
  checks: ForensicCheck[];
  threatScore: number;
  verdict: VerdictTier;
}

export function analyzeUrlHeuristics(rawInput: string): UrlHeuristicResult {
  const trimmed = rawInput.trim();
  const normalizedUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(normalizedUrl);
  } catch {
    throw new Error('Enter a valid website URL (e.g., https://example.com).');
  }

  const checks: ForensicCheck[] = [];
  const hostname = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.toLowerCase();
  const labels = hostname.split('.').filter(Boolean);
  const tld = labels.length > 1 ? labels[labels.length - 1] : '';
  const registrableDomain = labels.length >= 2 ? `${labels[labels.length - 2]}.${tld}` : hostname;

  const isIpHost = IPV4_REGEX.test(hostname) || hostname.includes(':');

  // 1. Direct Malware / Ransomware Payload Link Check
  const matchedPayloadExt = RISKY_DOWNLOAD_EXTENSIONS.find((ext) => pathname.endsWith(ext));
  const isZipOnIp = isIpHost && pathname.endsWith('.zip');
  const isWpUploadMasquerade = pathname.includes('/wp-content/uploads/') && Boolean(matchedPayloadExt || pathname.endsWith('.zip'));

  if (matchedPayloadExt || isZipOnIp || isWpUploadMasquerade) {
    checks.push({
      id: 'url-payload',
      category: 'URL Payload Delivery Audit',
      title: 'Direct Executable / Malware Dropper Link Detected',
      status: 'CRITICAL',
      scoreImpact: 60,
      explanation: `This URL points directly to a high-risk binary or installer (${matchedPayloadExt || '.zip on raw IP'}), a common ransomware/trojan delivery vector.`,
      remediation: 'Never download executables directly from unverified links. Verify publisher signatures from the official vendor website.',
      evidence: [`Path: ${parsed.pathname}`],
    });
  } else {
    checks.push({
      id: 'url-payload',
      category: 'URL Payload Delivery Audit',
      title: 'No Direct Executable Dropper Extension',
      status: 'PASS',
      scoreImpact: 0,
      explanation: 'URL path does not terminate in an executable, script dropper, or disk image extension.',
      remediation: 'No direct payload delivery pattern detected.',
    });
  }

  // 2. Transport & Host Structure (HTTP, Raw IP, Punycode, @ Credential Masking)
  const hostFlags: string[] = [];
  let hostScore = 0;

  if (parsed.protocol === 'http:') {
    hostFlags.push('Unencrypted HTTP transport (vulnerable to MITM interception)');
    hostScore += 18;
  }
  if (isIpHost) {
    hostFlags.push(`Raw IP address hostname (${hostname}) instead of a registered domain`);
    hostScore += 35;
  }
  if (hostname.includes('xn--')) {
    hostFlags.push('Punycode / IDN homograph domain encoding (xn--)');
    hostScore += 38;
  }
  if (parsed.username || parsed.password || trimmed.includes('@')) {
    hostFlags.push('URL contains "@" credential-masking trick');
    hostScore += 42;
  }
  if (labels.length >= 4 && !isIpHost) {
    hostFlags.push(`Excessive subdomain nesting (${labels.length} domain labels)`);
    hostScore += 18;
  }
  if (HIGH_RISK_TLDS.has(tld)) {
    hostFlags.push(`High-abuse top-level domain (.${tld})`);
    hostScore += 18;
  }

  if (hostFlags.length > 0) {
    checks.push({
      id: 'url-host-heuristics',
      category: 'URL Phishing & Obfuscation Audit',
      title: `Suspicious Host / Transport Signals (${hostFlags.length})`,
      status: hostScore >= 35 ? 'CRITICAL' : 'WARN',
      scoreImpact: Math.min(60, hostScore),
      explanation: 'Structural anomalies in the link match common phishing infrastructure or credential-harvesting tactics.',
      remediation: 'Inspect the true registrable domain carefully before entering credentials or downloading files.',
      evidence: hostFlags,
    });
  } else {
    checks.push({
      id: 'url-host-heuristics',
      category: 'URL Phishing & Obfuscation Audit',
      title: 'Clean HTTPS Domain & Standard Host Structure',
      status: 'PASS',
      scoreImpact: 0,
      explanation: `Uses encrypted HTTPS on standard domain "${hostname}" with no IP masking, Punycode, or credential tricks.`,
      remediation: 'Host structure passes baseline security heuristics.',
    });
  }

  // 3. Brand Spoofing & Open-Redirect Query Params
  const spoofFlags: string[] = [];
  let spoofScore = 0;

  const matchedBrand = BRAND_KEYWORDS.find((brand) => {
    const inFullHost = hostname.includes(brand);
    const isOfficialRoot = registrableDomain.startsWith(`${brand}.`);
    return inFullHost && !isOfficialRoot;
  });

  if (matchedBrand) {
    spoofFlags.push(`Brand keyword "${matchedBrand}" appears outside official root domain (${registrableDomain})`);
    spoofScore += 38;
  }

  const foundRedirects: string[] = [];
  for (const [key, val] of parsed.searchParams.entries()) {
    if (REDIRECT_PARAMS.includes(key.toLowerCase()) && (/^https?:\/\//i.test(val) || val.startsWith('//'))) {
      foundRedirects.push(`?${key}=${val.slice(0, 48)}`);
    }
  }
  if (foundRedirects.length > 0) {
    spoofFlags.push(`Open-redirect parameter targeting external URL (${foundRedirects[0]})`);
    spoofScore += 22;
  }

  if (spoofFlags.length > 0) {
    checks.push({
      id: 'url-spoof',
      category: 'Brand Spoofing & Redirects',
      title: 'Potential Phishing Brand Impersonation or Redirect Abuse',
      status: spoofScore >= 35 ? 'CRITICAL' : 'WARN',
      scoreImpact: Math.min(50, spoofScore),
      explanation: 'The URL references a high-value brand on a mismatched root domain or chains an external open-redirect parameter.',
      remediation: 'Navigate manually to the official brand site by typing its domain directly into your browser.',
      evidence: spoofFlags,
    });
  } else {
    checks.push({
      id: 'url-spoof',
      category: 'Brand Spoofing & Redirects',
      title: 'No Brand Impersonation or External Open Redirects',
      status: 'PASS',
      scoreImpact: 0,
      explanation: 'No mismatched brand spoofing keywords or suspicious redirect parameters were identified.',
      remediation: 'No spoofing indicators detected.',
    });
  }

  const threatScore = Math.min(
    100,
    checks.reduce((sum, c) => sum + c.scoreImpact, 0)
  );

  return {
    normalizedUrl: parsed.toString(),
    hostname,
    checks,
    threatScore,
    verdict: classifyVerdict(threatScore),
  };
}

// ============================================================================
// 4. ENGINE 3: MAC ADDRESS FORENSIC & OUI INSPECTOR
// ============================================================================

const BUILTIN_OUI_DB: Record<string, { vendor: string; iotNote?: string }> = {
  '00:50:56': { vendor: 'VMware, Inc. (Virtual Machine NIC)' },
  '00:0C:29': { vendor: 'VMware, Inc. (ESXi / Workstation)' },
  '08:00:27': { vendor: 'Oracle VirtualBox Virtual NIC' },
  '52:54:00': { vendor: 'QEMU / KVM Virtual Machine NIC' },
  'B8:27:EB': { vendor: 'Raspberry Pi Foundation', iotNote: 'Single-board IoT device—verify default SSH credentials are disabled.' },
  'DC:A6:32': { vendor: 'Raspberry Pi Trading Ltd', iotNote: 'Single-board IoT device—keep firmware and SSH keys audited.' },
  '24:6F:28': { vendor: 'Espressif Inc. (ESP32 / IoT Wi-Fi)', iotNote: 'Embedded IoT microcontroller—isolate on a guest/IoT VLAN.' },
  '3C:22:FB': { vendor: 'Apple, Inc.' },
  'F0:18:98': { vendor: 'Apple, Inc.' },
  '00:1A:2B': { vendor: 'Ayecom Technology Co., Ltd.' },
  '00:1B:63': { vendor: 'Apple, Inc.' },
  '00:14:22': { vendor: 'Dell Inc.' },
  '00:1E:C9': { vendor: 'Dell Inc.' },
  '00:1F:29': { vendor: 'Hewlett Packard Enterprise' },
  '00:17:88': { vendor: 'Philips Lighting BV (Hue IoT)', iotNote: 'Smart-home bridge—ensure automatic firmware updates are active.' },
  'C0:25:E9': { vendor: 'TP-Link Technologies Co., Ltd.', iotNote: 'Consumer router/AP—verify admin panel WAN access is disabled and firmware patched.' },
  '50:C7:BF': { vendor: 'TP-Link Technologies Co., Ltd.', iotNote: 'Consumer router/IoT plug—verify default admin credentials were changed.' },
  '18:E8:29': { vendor: 'Ubiquiti Inc.' },
  '00:1A:11': { vendor: 'Google, Inc.' },
  '44:65:0D': { vendor: 'Amazon Technologies Inc.', iotNote: 'Smart speaker / Echo device—segment onto IoT network.' },
  '00:00:0C': { vendor: 'Cisco Systems, Inc.' },
  'A4:4C:C8': { vendor: 'Dell Inc.' },
  'D8:BB:C1': { vendor: 'Micro-Star INTL (MSI)' },
};

export interface MacForensicResult {
  normalizedMac: string;
  ouiPrefix: string;
  isLocallyAdministered: boolean;
  isMulticast: boolean;
  builtinVendor: string | null;
  iotNote: string | null;
  checks: ForensicCheck[];
  threatScore: number;
  verdict: VerdictTier;
}

export function analyzeMacAddress(rawMac: string): MacForensicResult {
  const cleaned = rawMac.trim().toUpperCase().replace(/-/g, ':');
  if (!MAC_REGEX.test(cleaned)) {
    throw new Error('Enter a valid 48-bit MAC address (e.g., 00:1A:2B:3C:4D:5E).');
  }

  const octets = cleaned.split(':').map((hex) => Number.parseInt(hex, 16));
  const firstOctet = octets[0];
  const isMulticast = (firstOctet & 0x01) !== 0;
  const isLocallyAdministered = (firstOctet & 0x02) !== 0;
  const ouiPrefix = cleaned.slice(0, 8);
  const builtin = BUILTIN_OUI_DB[ouiPrefix] ?? null;

  const checks: ForensicCheck[] = [
    {
      id: 'mac-admin-bit',
      category: 'MAC Address Forensics',
      title: isLocallyAdministered
        ? 'Locally Administered Address (Randomized / Spoofed)'
        : 'Universally Administered Address (Burned-In Hardware OUI)',
      status: isLocallyAdministered ? 'WARN' : 'PASS',
      scoreImpact: isLocallyAdministered ? 20 : 0,
      explanation: isLocallyAdministered
        ? `Second least-significant bit of first octet (0x${firstOctet.toString(16).toUpperCase().padStart(2, '0')}) is set—indicating OS privacy MAC randomization, VM assignment, or intentional MAC spoofing.`
        : `First octet (0x${firstOctet.toString(16).toUpperCase().padStart(2, '0')}) indicates an IEEE-assigned burned-in hardware manufacturer OUI (${ouiPrefix}).`,
      remediation: isLocallyAdministered
        ? 'Verify whether this MAC belongs to an iOS/Android private Wi-Fi client or an unauthorized spoofed device on your LAN.'
        : 'Cross-check the vendor OUI against your authorized hardware inventory.',
    },
    {
      id: 'mac-cast-bit',
      category: 'MAC Frame Classification',
      title: isMulticast ? 'Multicast / Broadcast Destination MAC' : 'Standard Unicast Endpoint MAC',
      status: isMulticast ? 'WARN' : 'PASS',
      scoreImpact: isMulticast ? 12 : 0,
      explanation: isMulticast
        ? 'Least-significant bit of first octet is 1—reserved for group multicast or broadcast frames, never a valid physical NIC source address.'
        : 'Standard unicast IEEE 802 endpoint hardware address.',
      remediation: isMulticast
        ? 'If observed as a source MAC in packet captures, investigate for ARP/L2 spoofing.'
        : 'Normal unicast frame classification.',
    },
  ];

  if (builtin?.iotNote) {
    checks.push({
      id: 'mac-iot-advisory',
      category: 'Hardware / IoT Posture',
      title: `IoT / Network Appliance Vendor (${builtin.vendor})`,
      status: 'WARN',
      scoreImpact: 10,
      explanation: builtin.iotNote,
      remediation: 'Confirm firmware is current, change default administrative passwords, and segment IoT devices onto an isolated VLAN.',
    });
  }

  const threatScore = Math.min(
    100,
    checks.reduce((sum, c) => sum + c.scoreImpact, 0)
  );

  return {
    normalizedMac: cleaned,
    ouiPrefix,
    isLocallyAdministered,
    isMulticast,
    builtinVendor: builtin?.vendor ?? null,
    iotNote: builtin?.iotNote ?? null,
    checks,
    threatScore,
    verdict: classifyVerdict(threatScore),
  };
}

// ============================================================================
// 5. REPORT EXPORTERS (.JSON IOC BUNDLE & PRINTABLE HTML)
// ============================================================================

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function buildPrintableHtmlReport(report: UnifiedThreatReport): string {
  const rowsHtml = report.checks
    .map(
      (c) => `
      <tr>
        <td style="padding:10px;border-bottom:1px solid #1e293b;font-weight:600;">${escapeHtml(c.category)}</td>
        <td style="padding:10px;border-bottom:1px solid #1e293b;">${escapeHtml(c.status)}</td>
        <td style="padding:10px;border-bottom:1px solid #1e293b;">
          <strong>${escapeHtml(c.title)}</strong><br/>
          <span style="color:#475569;font-size:12px;">${escapeHtml(c.explanation)}</span>
        </td>
        <td style="padding:10px;border-bottom:1px solid #1e293b;font-size:12px;">${escapeHtml(c.remediation)}</td>
      </tr>`
    )
    .join('');

  const metaHtml = report.metadata
    .map(
      (m) => `<li><strong>${escapeHtml(m.label)}:</strong> <code>${escapeHtml(m.value)}</code></li>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>!nvestigationX Security Report — ${escapeHtml(report.targetLabel)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; max-width: 960px; margin: 32px auto; padding: 0 20px; line-height: 1.5; }
  h1 { margin-bottom: 4px; }
  .banner { padding: 16px 20px; border-radius: 10px; background: #f8fafc; border: 1px solid #cbd5e1; margin: 20px 0; }
  table { width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 13px; }
  th { text-align: left; padding: 10px; background: #f1f5f9; border-bottom: 2px solid #cbd5e1; }
  code { background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
</style>
</head>
<body>
  <h1>!nvestigationX Cyber-Forensic Security Report</h1>
  <p style="color:#475569;margin-top:0;">Generated locally in volatile browser memory · ${escapeHtml(report.scannedAt)}</p>
  <div class="banner">
    <div><strong>Target:</strong> <code>${escapeHtml(report.targetLabel)}</code> (${escapeHtml(report.targetType.toUpperCase())})</div>
    <div style="margin-top:6px;"><strong>Verdict:</strong> ${escapeHtml(report.verdict)} — Threat Score ${report.threatScore}/100</div>
    <p style="margin:8px 0 0;font-size:13px;color:#334155;">${escapeHtml(report.summary)}</p>
  </div>
  <h2>Forensic Metadata</h2>
  <ul>${metaHtml}</ul>
  <h2>Detection Matrix</h2>
  <table>
    <thead><tr><th>Category</th><th>Status</th><th>Finding</th><th>Remediation</th></tr></thead>
    <tbody>${rowsHtml}</tbody>
  </table>
</body>
</html>`;
}
