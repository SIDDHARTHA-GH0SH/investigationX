import { useState } from 'react';
import { Binary } from 'lucide-react';
import type { HexHeaderByte } from '../utils/fileFormatEngine';

interface HexHeaderInspectorProps {
  bytes: HexHeaderByte[];
  signatureHex: string;
}

export function HexHeaderInspector({
  bytes,
  signatureHex,
}: HexHeaderInspectorProps) {
  const [selectedOffset, setSelectedOffset] = useState<number | null>(null);

  if (bytes.length === 0) return null;

  // Group into 16-byte rows (up to 4 rows = 64 bytes)
  const rows: HexHeaderByte[][] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    rows.push(bytes.slice(i, i + 16));
  }

  const activeByte =
    selectedOffset !== null
      ? bytes.find((b) => b.offset === selectedOffset) || null
      : bytes.find((b) => b.isHighlighted) || bytes[0];

  // Determine first highlight label vs secondary highlight label for cyan/violet distinction
  const firstLabel = bytes.find((b) => b.isHighlighted)?.highlightLabel;

  return (
    <section className="glass-panel rounded-2xl p-6">
      <div className="flex flex-col gap-2 border-b border-white/[0.08] pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2.5">
          <Binary className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
          <h3 className="font-display text-sm font-semibold text-white">
            Interactive 64-Byte Hex &amp; ASCII Header Inspector
          </h3>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
          <span>
            Signature:{' '}
            <code className="font-mono font-semibold text-[#00F0FF]">{signatureHex}</code>
          </span>
        </div>
      </div>

      {/* Synchronized Hex + ASCII Matrix */}
      <div className="mt-4 overflow-x-auto">
        <div className="min-w-[640px] space-y-1.5 font-mono text-xs tabular-nums">
          {/* Column Header */}
          <div className="grid grid-cols-[56px_1fr_176px] items-center gap-4 px-2 pb-1 text-[11px] text-slate-500">
            <span>Offset</span>
            <div className="grid grid-cols-16 gap-1 text-center">
              {Array.from({ length: 16 }, (_, idx) => (
                <span key={idx}>{idx.toString(16).toUpperCase().padStart(2, '0')}</span>
              ))}
            </div>
            <span className="pl-2">ASCII Decoding</span>
          </div>

          {rows.map((row, rowIdx) => {
            const rowOffset = (rowIdx * 16).toString(16).toUpperCase().padStart(4, '0');
            return (
              <div
                key={rowOffset}
                className="grid grid-cols-[56px_1fr_176px] items-center gap-4 rounded-lg bg-[#050811]/80 px-2 py-1.5 ring-1 ring-white/[0.05]"
              >
                <span className="text-slate-500">0x{rowOffset}</span>

                {/* 16 Hex Byte Cells */}
                <div className="grid grid-cols-16 gap-1">
                  {row.map((cell) => {
                    const isSelected = activeByte?.offset === cell.offset;
                    const isSecondaryHighlight =
                      cell.isHighlighted &&
                      firstLabel &&
                      cell.highlightLabel !== firstLabel;

                    return (
                      <button
                        key={cell.offset}
                        type="button"
                        onMouseEnter={() => setSelectedOffset(cell.offset)}
                        onFocus={() => setSelectedOffset(cell.offset)}
                        onClick={() => setSelectedOffset(cell.offset)}
                        aria-label={`Offset 0x${cell.offset.toString(16).padStart(2, '0')}, hex ${cell.hex}, ASCII ${cell.ascii}`}
                        className={`flex h-7 items-center justify-center rounded text-[11px] font-medium transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-white text-[#050811] font-bold'
                            : isSecondaryHighlight
                            ? 'bg-violet-500/25 text-violet-200 ring-1 ring-violet-400/60 shadow-[0_0_10px_rgba(139,92,246,0.22)]'
                            : cell.isHighlighted
                            ? 'bg-[#00F0FF]/20 text-[#00F0FF] ring-1 ring-[#00F0FF]/55 shadow-[0_0_10px_rgba(0,240,255,0.2)]'
                            : 'text-slate-300 hover:bg-white/[0.08] hover:text-white'
                        }`}
                      >
                        {cell.hex}
                      </button>
                    );
                  })}
                  {/* Pad trailing empty columns if < 16 bytes in last row */}
                  {Array.from({ length: 16 - row.length }, (_, padIdx) => (
                    <span key={`pad-${padIdx}`} className="h-7" aria-hidden="true" />
                  ))}
                </div>

                {/* Synchronized ASCII Cells */}
                <div className="flex items-center border-l border-white/[0.08] pl-2.5 tracking-wider">
                  {row.map((cell) => {
                    const isSelected = activeByte?.offset === cell.offset;
                    const isSecondaryHighlight =
                      cell.isHighlighted &&
                      firstLabel &&
                      cell.highlightLabel !== firstLabel;

                    return (
                      <span
                        key={cell.offset}
                        onMouseEnter={() => setSelectedOffset(cell.offset)}
                        className={`inline-flex h-6 w-2.5 items-center justify-center rounded-sm text-[11px] transition-colors ${
                          isSelected
                            ? 'bg-white font-bold text-[#050811]'
                            : isSecondaryHighlight
                            ? 'bg-violet-500/25 text-violet-200'
                            : cell.isHighlighted
                            ? 'bg-[#00F0FF]/20 text-[#00F0FF]'
                            : cell.ascii === '.'
                            ? 'text-slate-600'
                            : 'text-slate-200'
                        }`}
                      >
                        {cell.ascii}
                      </span>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Selected Byte Telemetry Bar */}
      {activeByte && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-3 font-mono text-xs text-slate-400 tabular-nums">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span>
              Offset:{' '}
              <strong className="text-white">
                0x{activeByte.offset.toString(16).toUpperCase().padStart(2, '0')}
              </strong>
            </span>
            <span>
              Hex: <strong className="text-[#00F0FF]">0x{activeByte.hex}</strong>
            </span>
            <span>
              Dec: <strong className="text-slate-200">{activeByte.decimal}</strong>
            </span>
            <span>
              ASCII: <strong className="text-slate-200">&quot;{activeByte.ascii}&quot;</strong>
            </span>
          </div>

          {activeByte.highlightLabel ? (
            <span className="font-semibold text-[#00F0FF]">
              Matched Magic Signature: {activeByte.highlightLabel}
            </span>
          ) : (
            <span className="text-slate-500">Hover or select any byte cell to inspect</span>
          )}
        </div>
      )}
    </section>
  );
}
