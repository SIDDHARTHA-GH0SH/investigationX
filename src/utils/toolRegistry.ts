import {
  Database,
  FileCheck2,
  KeyRound,
  Lock,
  MapPin,
  ScanSearch,
  Shield,
  ShieldAlert,
  Wrench,
  type LucideIcon,
} from 'lucide-react';

export type ToolId =
  | 'email'
  | 'directory'
  | 'vt'
  | 'spoof'
  | 'password'
  | 'stego-encode'
  | 'stego-decode'
  | 'metadata'
  | 'recovery';

export type ActiveView = 'hub' | ToolId;

export type ToolAccent =
  | 'cyan'
  | 'blue'
  | 'emerald'
  | 'amber'
  | 'indigo'
  | 'violet'
  | 'purple'
  | 'rose'
  | 'teal';

export interface ForensicToolMeta {
  id: ToolId;
  name: string;
  shortName: string;
  category: string;
  description: string;
  accent: ToolAccent;
  icon: LucideIcon;
  keywords: string[];
}

export const FORENSIC_TOOLS: ForensicToolMeta[] = [
  {
    id: 'email',
    name: 'Email Breach Lookup',
    shortName: 'Email Breach Lookup',
    category: 'Identity & OSINT',
    description:
      'Check dark-web exposure, leaked personal data & public OSINT profiles via XposedOrNot.',
    accent: 'cyan',
    icon: Shield,
    keywords: ['email', 'breach', 'xposedornot', 'osint', 'footprint', 'gravatar', 'github'],
  },
  {
    id: 'directory',
    name: 'Global Breach Directory',
    shortName: 'Global Breach Directory',
    category: 'Threat Intelligence',
    description:
      'Search and filter 800+ indexed global data breaches by industry and password risk.',
    accent: 'blue',
    icon: Database,
    keywords: ['directory', 'catalog', 'breaches', '800', 'database', 'industry'],
  },
  {
    id: 'vt',
    name: 'Link, Document & Scam Text Scanner',
    shortName: 'Link, Doc & Scam Scanner',
    category: 'Malware & Phishing',
    description:
      'Multi-engine VirusTotal v3 scan for URLs, uploaded files, ransomware IOCs, and scam SMS.',
    accent: 'emerald',
    icon: ShieldAlert,
    keywords: ['virustotal', 'url', 'link', 'scam', 'sms', 'phishing', 'malware', 'ransomware'],
  },
  {
    id: 'spoof',
    name: 'True File Format Identifier',
    shortName: 'True File Format Identifier',
    category: 'Binary Forensics',
    description:
      'Detect disguised extensions (.exe or .png hidden as .txt), inspect hex headers & restore files.',
    accent: 'amber',
    icon: FileCheck2,
    keywords: ['format', 'spoof', 'magic', 'bytes', 'hex', 'extension', 'restorer', 'file'],
  },
  {
    id: 'password',
    name: 'Password Strength Analyzer & Generator',
    shortName: 'Password Analyzer',
    category: 'Credential Defense',
    description:
      'Zero-knowledge SHA3 Keccak-512 leak check, crack-time coach & CSPRNG password generator.',
    accent: 'indigo',
    icon: KeyRound,
    keywords: ['password', 'entropy', 'keccak', 'generator', 'passphrase', 'strength'],
  },
  {
    id: 'stego-encode',
    name: 'Steganography (Hide Data)',
    shortName: 'Steganography Encoder',
    category: 'Covert Channels',
    description:
      'Embed secret text or binary files inside PNG pixels, audio/video EOF, or Unicode with AES-256.',
    accent: 'violet',
    icon: Lock,
    keywords: ['steganography', 'hide', 'encode', 'lsb', 'aes', 'embed', 'unicode'],
  },
  {
    id: 'stego-decode',
    name: 'Steganalysis (Decode Data)',
    shortName: 'Steganalysis Decoder',
    category: 'Covert Forensics',
    description:
      'Inspect LSB bit-planes, EOF tail anomalies & Shannon entropy to extract hidden payloads.',
    accent: 'purple',
    icon: ScanSearch,
    keywords: ['steganalysis', 'decode', 'extract', 'bitplane', 'entropy', 'forensic'],
  },
  {
    id: 'metadata',
    name: 'Universal Metadata & GPS Finder',
    shortName: 'Metadata & GPS Finder',
    category: 'EXIF & Privacy Forensics',
    description:
      'Extract hidden GPS coordinates, camera EXIF, PDF author info, Office & media tags, and scrub images locally.',
    accent: 'rose',
    icon: MapPin,
    keywords: ['metadata', 'gps', 'exif', 'location', 'camera', 'pdf', 'author', 'scrub', 'xmp', 'id3'],
  },
  {
    id: 'recovery',
    name: 'Universal File Repair & Recovery',
    shortName: 'File Repair & Recovery',
    category: 'Structural Recovery',
    description:
      'Diagnose corrupted headers & truncated files locally or via EaseUS Fixo MCP OAuth 2.1 PKCE, preview & recover.',
    accent: 'teal',
    icon: Wrench,
    keywords: ['repair', 'recovery', 'corrupt', 'fixo', 'easeus', 'mcp', 'header', 'eof', 'truncated', 'salvage'],
  },
];

export function getToolById(id: ToolId): ForensicToolMeta {
  return FORENSIC_TOOLS.find((t) => t.id === id) || FORENSIC_TOOLS[0];
}

export function getToolAccentClasses(accent: ToolAccent, isActive = false) {
  if (isActive) {
    return {
      card: 'border-[#00F0FF]/55 bg-[#00F0FF]/[0.07] shadow-[0_0_20px_rgba(0,240,255,0.12)]',
      iconBox: 'bg-[#00F0FF]/16 text-[#00F0FF] ring-1 ring-[#00F0FF]/45',
      category: 'text-[#00F0FF]',
    };
  }

  switch (accent) {
    case 'blue':
      return {
        card: 'border-white/[0.08] hover:border-blue-400/40 hover:bg-blue-500/[0.04]',
        iconBox: 'bg-blue-500/14 text-blue-300 ring-1 ring-blue-500/30',
        category: 'text-blue-300/90',
      };
    case 'emerald':
      return {
        card: 'border-white/[0.08] hover:border-emerald-400/40 hover:bg-emerald-500/[0.04]',
        iconBox: 'bg-emerald-500/14 text-emerald-300 ring-1 ring-emerald-500/30',
        category: 'text-emerald-300/90',
      };
    case 'amber':
      return {
        card: 'border-white/[0.08] hover:border-amber-400/40 hover:bg-amber-500/[0.04]',
        iconBox: 'bg-amber-500/14 text-amber-300 ring-1 ring-amber-500/30',
        category: 'text-amber-300/90',
      };
    case 'indigo':
      return {
        card: 'border-white/[0.08] hover:border-indigo-400/40 hover:bg-indigo-500/[0.04]',
        iconBox: 'bg-indigo-500/14 text-indigo-300 ring-1 ring-indigo-500/30',
        category: 'text-indigo-300/90',
      };
    case 'violet':
      return {
        card: 'border-white/[0.08] hover:border-violet-400/40 hover:bg-violet-500/[0.04]',
        iconBox: 'bg-violet-500/14 text-violet-300 ring-1 ring-violet-500/30',
        category: 'text-violet-300/90',
      };
    case 'purple':
      return {
        card: 'border-white/[0.08] hover:border-purple-400/40 hover:bg-purple-500/[0.04]',
        iconBox: 'bg-purple-500/14 text-purple-300 ring-1 ring-purple-500/30',
        category: 'text-purple-300/90',
      };
    case 'rose':
      return {
        card: 'border-white/[0.08] hover:border-rose-400/40 hover:bg-rose-500/[0.04]',
        iconBox: 'bg-rose-500/14 text-rose-300 ring-1 ring-rose-500/30',
        category: 'text-rose-300/90',
      };
    case 'teal':
      return {
        card: 'border-white/[0.08] hover:border-teal-400/40 hover:bg-teal-500/[0.04]',
        iconBox: 'bg-teal-500/14 text-teal-300 ring-1 ring-teal-500/30',
        category: 'text-teal-300/90',
      };
    default:
      return {
        card: 'border-white/[0.08] hover:border-[#00F0FF]/40 hover:bg-[#00F0FF]/[0.04]',
        iconBox: 'bg-[#00F0FF]/12 text-[#00F0FF] ring-1 ring-[#00F0FF]/30',
        category: 'text-[#00F0FF]/90',
      };
  }
}

export interface ToolboxCategoryGroup {
  id: string;
  label: string;
  subtitle: string;
  toolIds: ToolId[];
}

export const TOOLBOX_CATEGORIES: ToolboxCategoryGroup[] = [
  {
    id: 'osint-breach',
    label: 'OSINT & Breach Lookup',
    subtitle: 'Credential leaks, public footprint discovery & global breach records',
    toolIds: ['email', 'directory'],
  },
  {
    id: 'steganography',
    label: 'Steganography',
    subtitle: 'Covert payload embedding, LSB bit-plane forensics & entropy decoding',
    toolIds: ['stego-encode', 'stego-decode'],
  },
  {
    id: 'malware-links',
    label: 'Malware & Link Analysis',
    subtitle: '70+ vendor VirusTotal v3 scanning, IOC inspection & phishing heuristics',
    toolIds: ['vt'],
  },
  {
    id: 'file-forensics',
    label: 'File Forensics, Metadata & Recovery',
    subtitle: 'Magic-byte spoof detection, EXIF/GPS telemetry & structural file repair',
    toolIds: ['spoof', 'metadata', 'recovery'],
  },
  {
    id: 'password-lab',
    label: 'AI Password Lab',
    subtitle: 'Zero-knowledge Keccak-512 leak audits, crack-time coaching & CSPRNG forge',
    toolIds: ['password'],
  },
];

export interface FeaturedCardPreset {
  toolId: ToolId;
  title: string;
  engineTag: string;
  summary: string;
  previewKind:
    | 'breach-radar'
    | 'stego-matrix'
    | 'malware-laser'
    | 'hex-recovery'
    | 'directory-pulse'
    | 'spoof-diff'
    | 'password-entropy'
    | 'stego-encode'
    | 'gps-telemetry';
}

export const FEATURED_CARD_PRESETS: Record<ToolId, FeaturedCardPreset> = {
  email: {
    toolId: 'email',
    title: 'Breach & Leak Intelligence',
    engineTag: 'XposedOrNot Engine',
    summary:
      'Trace exposed credentials, compromised domains, paste dumps, and public OSINT footprints in milliseconds.',
    previewKind: 'breach-radar',
  },
  'stego-decode': {
    toolId: 'stego-decode',
    title: 'Steganography & Steganalysis Lab',
    engineTag: 'LSB & Bit-Plane Forensics',
    summary:
      'Reveal concealed binary payloads, inspect pixel bit-planes, audit Shannon entropy, and decode covert channels.',
    previewKind: 'stego-matrix',
  },
  vt: {
    toolId: 'vt',
    title: 'Multi-Vector Threat & Malware Scanner',
    engineTag: 'VirusTotal v3 & Heuristics',
    summary:
      'Audit suspicious URLs, documents, ransomware IOCs, and scam messages with 70+ security engines.',
    previewKind: 'malware-laser',
  },
  recovery: {
    toolId: 'recovery',
    title: 'Deep File Forensics & Media Recovery',
    engineTag: 'Header Repair & Fixo MCP',
    summary:
      'Reconstruct corrupted file signatures, repair truncated media containers, and salvage damaged evidence.',
    previewKind: 'hex-recovery',
  },
  directory: {
    toolId: 'directory',
    title: 'Global Breach Intelligence Directory',
    engineTag: '800+ Indexed Incidents',
    summary:
      'Query and filter global corporate breach archives by industry sector, record volume, and hash exposure.',
    previewKind: 'directory-pulse',
  },
  spoof: {
    toolId: 'spoof',
    title: 'True File Format & Spoof Inspector',
    engineTag: 'Magic-Byte Hex Analyzer',
    summary:
      'Unmask disguised executables and polyglot files by comparing raw binary headers against claimed extensions.',
    previewKind: 'spoof-diff',
  },
  password: {
    toolId: 'password',
    title: 'Zero-Knowledge Password Defense Lab',
    engineTag: 'Keccak-512 & CSPRNG',
    summary:
      'Measure real crack-time resistance, check anonymous hash prefixes against breaches, and forge hardened keys.',
    previewKind: 'password-entropy',
  },
  'stego-encode': {
    toolId: 'stego-encode',
    title: 'AES-256 Covert Payload Encoder',
    engineTag: 'Encrypted Carrier Studio',
    summary:
      'Embed encrypted notes or binary archives seamlessly inside PNG pixels, media EOF tails, or invisible Unicode.',
    previewKind: 'stego-encode',
  },
  metadata: {
    toolId: 'metadata',
    title: 'Universal Metadata & GPS Telemetry',
    engineTag: 'EXIF · PDF · XMP Scrubber',
    summary:
      'Extract exact camera GPS coordinates, author signatures, and device trails—or scrub metadata locally.',
    previewKind: 'gps-telemetry',
  },
};

export const DEFAULT_FEATURED_IDS: ToolId[] = ['email', 'stego-decode', 'vt', 'recovery'];

export function pickShuffledFeaturedIds(currentIds: ToolId[], seedOffset = 0): ToolId[] {
  const allIds = FORENSIC_TOOLS.map((t) => t.id);
  const rotated = [...allIds];
  // Rotate and mix deterministically/freshly so clicking Shuffle always presents a distinct 4-card set
  const shift = ((seedOffset % allIds.length) + allIds.length) % allIds.length;
  const pool = [...rotated.slice(shift), ...rotated.slice(0, shift)];

  const prioritized = pool.filter((id) => !currentIds.includes(id));
  const fallback = pool.filter((id) => currentIds.includes(id));
  const merged = [...prioritized, ...fallback];

  return merged.slice(0, 4);
}

