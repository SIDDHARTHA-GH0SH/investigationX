import { useRef, useState } from 'react';
import { ArrowUpRight } from 'lucide-react';
import {
  FEATURED_CARD_PRESETS,
  getToolAccentClasses,
  getToolById,
  type ToolId,
} from '../utils/toolRegistry';
import { computeCardTilt } from '../utils/antigravityPhysics';
import { ToolMicroPreview } from './ToolMicroPreview';

interface FeaturedToolCardProps {
  toolId: ToolId;
  onLaunch: (toolId: ToolId) => void;
}

export function FeaturedToolCard({ toolId, onLaunch }: FeaturedToolCardProps) {
  const cardRef = useRef<HTMLButtonElement | null>(null);
  const [tilt, setTilt] = useState({ rotateX: 0, rotateY: 0, glareX: 50, glareY: 50 });
  const [hovered, setHovered] = useState(false);

  const meta = getToolById(toolId);
  const preset = FEATURED_CARD_PRESETS[toolId];
  const styles = getToolAccentClasses(meta.accent, false);
  const Icon = meta.icon;

  const handlePointerMove = (e: React.PointerEvent<HTMLButtonElement>) => {
    if (window.innerWidth < 768) return;
    const rect = cardRef.current?.getBoundingClientRect();
    if (!rect || rect.width === 0 || rect.height === 0) return;

    const relX = (e.clientX - rect.left) / rect.width;
    const relY = (e.clientY - rect.top) / rect.height;
    setTilt(computeCardTilt(relX, relY, 6.5));
  };

  const handlePointerEnter = () => {
    setHovered(true);
  };

  const handlePointerLeave = () => {
    setHovered(false);
    setTilt({ rotateX: 0, rotateY: 0, glareX: 50, glareY: 50 });
  };

  return (
    <button
      ref={cardRef}
      type="button"
      onClick={() => onLaunch(toolId)}
      onPointerMove={handlePointerMove}
      onPointerEnter={handlePointerEnter}
      onPointerLeave={handlePointerLeave}
      style={{
        transform: `perspective(1000px) rotateX(${tilt.rotateX.toFixed(2)}deg) rotateY(${tilt.rotateY.toFixed(2)}deg) translate3d(0, ${hovered ? -4 : 0}px, 0)`,
        willChange: 'transform',
      }}
      className="rainbow-neon-border group flex h-full flex-col justify-between overflow-hidden rounded-2xl p-5 text-left transition-transform duration-200 ease-out focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00F0FF] cursor-pointer"
    >
      {/* Dynamic cursor specular reflection */}
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 rounded-2xl opacity-0 transition-opacity duration-300 group-hover:opacity-100"
        style={{
          background: `radial-gradient(360px circle at ${tilt.glareX}% ${tilt.glareY}%, rgba(0, 240, 255, 0.12), rgba(139, 92, 246, 0.06) 42%, transparent 72%)`,
        }}
      />

      <div className="relative z-10 flex flex-1 flex-col">
        {/* Header Row: Glowing Vector Icon + Engine Subtitle */}
        <div className="flex items-start justify-between gap-4">
          <span
            className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl shadow-[0_0_20px_rgba(0,240,255,0.18)] transition-transform duration-200 group-hover:scale-105 ${styles.iconBox}`}
          >
            <Icon className="h-5 w-5" aria-hidden="true" />
          </span>

          <span className="font-mono text-[11px] font-medium text-slate-400 transition-colors group-hover:text-[#7EE8FA]">
            {preset.engineTag}
          </span>
        </div>

        {/* Title & Summary */}
        <h3 className="mt-4 font-display text-lg font-bold tracking-tight text-[#F8FAFC]">
          {preset.title}
        </h3>
        <p className="mt-1.5 text-sm leading-relaxed text-[#94A3B8]">
          {preset.summary}
        </p>

        {/* Live Micro-Animation Preview */}
        <div className="mt-4">
          <ToolMicroPreview kind={preset.previewKind} />
        </div>
      </div>

      {/* Launch Footer */}
      <div className="relative z-10 mt-4 flex items-center justify-between border-t border-white/[0.08] pt-3.5 text-xs font-semibold text-slate-300 transition-colors group-hover:text-white">
        <span className="font-mono text-[11px] text-slate-400 group-hover:text-[#00F0FF]">
          Open module
        </span>
        <ArrowUpRight
          className="h-4 w-4 text-slate-400 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-[#00F0FF]"
          aria-hidden="true"
        />
      </div>
    </button>
  );
}
