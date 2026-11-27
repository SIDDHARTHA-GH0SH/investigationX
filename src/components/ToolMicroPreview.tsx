import type { FeaturedCardPreset } from '../utils/toolRegistry';

interface ToolMicroPreviewProps {
  kind: FeaturedCardPreset['previewKind'];
}

const STEGO_BITS = [
  1, 0, 1, 1, 0, 1, 0, 0,
  0, 1, 1, 0, 1, 0, 1, 1,
  1, 1, 0, 1, 0, 0, 1, 0,
];

export function ToolMicroPreview({ kind }: ToolMicroPreviewProps) {
  switch (kind) {
    case 'breach-radar':
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5"
        >
          <div className="flex items-center gap-3.5">
            {/* Pulsing Radar Sweep */}
            <div className="relative flex h-14 w-14 shrink-0 items-center justify-center rounded-full border border-[#00F0FF]/35 bg-[#00F0FF]/[0.05]">
              <div className="absolute inset-2 rounded-full border border-[#00F0FF]/20" />
              <div className="absolute inset-4 rounded-full border border-[#00F0FF]/15" />
              <div
                className="animate-radar-spin absolute inset-0 rounded-full"
                style={{
                  background:
                    'conic-gradient(from 0deg, rgba(0,240,255,0.52) 0deg, rgba(0,240,255,0.0) 88deg, transparent 360deg)',
                }}
              />
              <span className="relative h-2 w-2 rounded-full bg-[#00F0FF] shadow-[0_0_10px_#00F0FF]" />
            </div>

            {/* Masked Email Hashes */}
            <div className="min-w-0 flex-1 space-y-1.5 font-mono text-[11px]">
              <div className="flex items-center justify-between gap-2 text-slate-300">
                <span className="truncate">a7f9•••@corp.io</span>
                <span className="text-[#00F0FF] tabular-nums">3 hits</span>
              </div>
              <div className="flex items-center justify-between gap-2 text-slate-400">
                <span className="truncate">sha1: 9c4e82•••f1a</span>
                <span className="text-amber-300 tabular-nums">paste</span>
              </div>
              <div className="flex items-center justify-between gap-2 text-slate-500">
                <span className="truncate">osint: gravatar · github</span>
                <span className="text-emerald-300">synced</span>
              </div>
            </div>
          </div>
        </div>
      );

    case 'stego-matrix':
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5"
        >
          {/* Horizontal scan beam */}
          <div className="animate-horizontal-sweep pointer-events-none absolute inset-y-0 left-0 w-14 bg-gradient-to-r from-transparent via-[#A855F7]/35 to-transparent" />

          <div className="flex items-center justify-between font-mono text-[10px] text-slate-400">
            <span className="text-violet-300">LSB BIT-PLANE 0x01</span>
            <span className="tabular-nums text-[#00F0FF]">H = 7.982</span>
          </div>

          <div className="mt-2.5 grid grid-cols-8 gap-1">
            {STEGO_BITS.map((bit, idx) => (
              <div
                key={idx}
                style={{ animationDelay: `${(idx % 6) * 180}ms` }}
                className={`animate-pixel-pulse flex h-4 items-center justify-center rounded-[4px] font-mono text-[9px] tabular-nums ${
                  bit === 1
                    ? 'bg-[#8B5CF6]/28 text-[#E9D5FF] ring-1 ring-[#A855F7]/35'
                    : 'bg-[#00F0FF]/10 text-[#67E8F9]/75 ring-1 ring-[#00F0FF]/20'
                }`}
              >
                {bit}
              </div>
            ))}
          </div>
        </div>
      );

    case 'malware-laser':
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5"
        >
          {/* Vertical Laser Scan Line */}
          <div className="animate-laser-scan pointer-events-none absolute inset-x-0 top-0 h-7 bg-gradient-to-b from-transparent via-emerald-400/25 to-emerald-400/50 border-b border-emerald-300/75" />

          <div className="space-y-1.5 font-mono text-[11px]">
            <div className="flex items-center justify-between gap-2 text-slate-300">
              <span className="truncate text-[#00F0FF]">sha256: 44d88612fea8a8f3•••</span>
              <span className="text-emerald-300 tabular-nums">72/72</span>
            </div>
            <div className="grid grid-cols-3 gap-1.5 pt-1 text-[10px]">
              <div className="rounded-md bg-white/[0.04] px-2 py-1 text-emerald-300">
                URL ✓
              </div>
              <div className="rounded-md bg-white/[0.04] px-2 py-1 text-[#00F0FF]">
                PE IOC ✓
              </div>
              <div className="rounded-md bg-white/[0.04] px-2 py-1 text-amber-300">
                SMS ✓
              </div>
            </div>
          </div>
        </div>
      );

    case 'hex-recovery':
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5 font-mono"
        >
          <div className="flex items-center justify-between text-[10px]">
            <span className="text-slate-400">OFFSET 0x0000</span>
            <span className="text-teal-300">SOI FF D8 FF E0 RESTORED</span>
          </div>
          <div className="mt-2 flex items-center gap-1.5 text-[11px] tabular-nums">
            <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-rose-300 line-through">
              00 00
            </span>
            <span className="text-slate-500">&rarr;</span>
            <span className="rounded bg-teal-500/20 px-1.5 py-0.5 text-teal-200 ring-1 ring-teal-400/35">
              FF D8 FF E0
            </span>
            <span className="truncate text-slate-400">00 10 4A 46</span>
          </div>
          <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
            <div className="animate-hex-restore h-full w-full rounded-full bg-gradient-to-r from-[#00F0FF] via-[#10B981] to-[#3B82F6]" />
          </div>
        </div>
      );

    case 'spoof-diff':
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5 font-mono text-[11px]"
        >
          <div className="flex items-center justify-between text-amber-300">
            <span>CLAIMED: invoice.pdf</span>
            <span>MISMATCH</span>
          </div>
          <div className="mt-2 flex items-center justify-between text-slate-300">
            <span className="text-rose-300">MAGIC: 4D 5A 90 00</span>
            <span className="text-[#00F0FF]">TRUE: WIN32 EXE</span>
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
            <div className="animate-hex-restore h-full w-full rounded-full bg-gradient-to-r from-amber-400 to-rose-500" />
          </div>
        </div>
      );

    case 'gps-telemetry':
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5 font-mono text-[11px]"
        >
          <div className="flex items-center justify-between text-rose-300">
            <span>EXIF GPS LOCK</span>
            <span className="tabular-nums">37.7749° N</span>
          </div>
          <div className="mt-1.5 flex items-center justify-between text-slate-400">
            <span>Sony ILCE-7RM5 · ISO 400</span>
            <span className="text-emerald-300">SCRUB READY</span>
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
            <div className="animate-hex-restore h-full w-full rounded-full bg-gradient-to-r from-rose-400 via-[#8B5CF6] to-[#00F0FF]" />
          </div>
        </div>
      );

    case 'password-entropy':
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5 font-mono text-[11px]"
        >
          <div className="flex items-center justify-between">
            <span className="text-indigo-300">KECCAK-512 PREFIX</span>
            <span className="tabular-nums text-emerald-300">112 bits</span>
          </div>
          <div className="mt-1.5 text-slate-400">0x9a4f1b••• · 0 breach hits</div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
            <div className="animate-hex-restore h-full w-full rounded-full bg-gradient-to-r from-indigo-400 via-[#00F0FF] to-emerald-400" />
          </div>
        </div>
      );

    case 'stego-encode':
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5 font-mono text-[11px]"
        >
          <div className="flex items-center justify-between text-violet-300">
            <span>AES-256-GCM PAYLOAD</span>
            <span>PNG CARRIER</span>
          </div>
          <div className="mt-1.5 text-slate-400">IV 96-bit · PBKDF2 250k rounds</div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
            <div className="animate-hex-restore h-full w-full rounded-full bg-gradient-to-r from-violet-400 via-fuchsia-400 to-[#00F0FF]" />
          </div>
        </div>
      );

    default:
      return (
        <div
          aria-hidden="true"
          className="relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#050914]/80 p-3.5 font-mono text-[11px]"
        >
          <div className="flex items-center justify-between text-blue-300">
            <span>BREACH CATALOG INDEX</span>
            <span className="tabular-nums">800+ EVENTS</span>
          </div>
          <div className="mt-1.5 text-slate-400">Filter by sector, hash &amp; exposure</div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
            <div className="animate-hex-restore h-full w-full rounded-full bg-gradient-to-r from-blue-400 to-[#00F0FF]" />
          </div>
        </div>
      );
  }
}
