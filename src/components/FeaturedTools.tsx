import { useRef, useState } from 'react';
import { ArrowRight, ArrowUpRight } from 'lucide-react';
import { getToolById, type ToolId } from '../utils/toolRegistry';
import { computeCardTilt } from '../utils/antigravityPhysics';
import { IridescentButton } from './IridescentButton';
import { CinematicReveal } from './CinematicReveal';

interface FeaturedToolsProps {
  onSelectTool: (toolId: ToolId) => void;
  onExploreAll: () => void;
  /** Optional external trigger coordinated with the pinned hero 70%+ transition */
  revealTriggered?: boolean;
}

/**
 * Consistent 4 featured real forensic tools:
 * Steganography & Steganalysis, Email Breach Lookup, Password Strength Analyzer & Generator, and Threat/Link/Document Scanner.
 */
export const FEATURED_FOUR_TOOL_IDS: readonly ToolId[] = [
  'stego-decode',
  'email',
  'password',
  'vt',
] as const;

const TOOL_CONCISE_DESCRIPTIONS: Record<ToolId, string> = {
  'stego-decode':
    'Reveal hidden payloads, inspect pixel bit-planes, and decode or embed covert messages inside media.',
  email:
    'Search exposed credential breaches, paste leaks, and public OSINT footprints for an email address.',
  metadata:
    'Inspect hidden EXIF camera data, GPS coordinates, PDF authorship, and scrub sensitive file tags locally.',
  vt:
    'Audit suspicious links, uploaded files, ransomware indicators, and scam messages across security engines.',
  directory: 'Browse and filter 800+ indexed global breach incidents by sector and exposure type.',
  spoof: 'Compare raw binary magic bytes against claimed extensions to unmask disguised files.',
  password:
    'Analyze password strength, identify security weaknesses, and generate strong, secure passwords to enhance your digital protection.',
  'stego-encode': 'Embed encrypted text or binary archives inside PNG pixels, media tails, or Unicode.',
  recovery: 'Inspect damaged headers, reconstruct truncated containers, and salvage corrupted files.',
};

interface InteractiveToolCardProps {
  toolId: ToolId;
  index: number;
  forceVisible: boolean;
  onSelectTool: (toolId: ToolId) => void;
}

function InteractiveToolCard({
  toolId,
  index,
  forceVisible,
  onSelectTool,
}: InteractiveToolCardProps) {
  const cardRef = useRef<HTMLButtonElement | null>(null);
  const [tilt, setTilt] = useState({ rx: 0, ry: 0, gx: 50, gy: 50, hovered: false });

  const tool = getToolById(toolId);
  const Icon = tool.icon;
  const description = TOOL_CONCISE_DESCRIPTIONS[toolId] || tool.description;
  const displayName =
    toolId === 'stego-decode'
      ? 'Steganography & Steganalysis'
      : toolId === 'password'
        ? 'Password Strength Analyzer & Generator'
        : tool.shortName;

  const handlePointerMove = (e: React.PointerEvent<HTMLButtonElement>) => {
    if (e.pointerType !== 'mouse' || window.innerWidth < 768) return;
    const rect = cardRef.current?.getBoundingClientRect();
    if (!rect || rect.width === 0 || rect.height === 0) return;

    const relX = (e.clientX - rect.left) / rect.width;
    const relY = (e.clientY - rect.top) / rect.height;
    const computed = computeCardTilt(relX, relY, 6.2);

    setTilt({
      rx: computed.rotateX,
      ry: computed.rotateY,
      gx: computed.glareX,
      gy: computed.glareY,
      hovered: true,
    });
  };

  const handlePointerLeave = () => {
    setTilt({ rx: 0, ry: 0, gx: 50, gy: 50, hovered: false });
  };

  // Sequential staggered cadence (130ms apart) starting after heading + subtitle emerge
  const delayMs = 230 + index * 130;

  return (
    <CinematicReveal
      distancePx={148}
      initialScale={0.9}
      initialBlurPx={11}
      initialRotateX={12}
      durationMs={860}
      delayMs={delayMs}
      masked
      neonEdgePulse
      forceVisible={forceVisible}
      className="h-full"
      innerClassName="h-full"
      testId={`featured-tool-card-${toolId}`}
    >
      <button
        ref={cardRef}
        type="button"
        onClick={() => onSelectTool(toolId)}
        onPointerMove={handlePointerMove}
        onPointerLeave={handlePointerLeave}
        style={{
          transform: tilt.hovered
            ? `perspective(960px) rotateX(${tilt.rx.toFixed(2)}deg) rotateY(${tilt.ry.toFixed(2)}deg) translate3d(0, -6px, 0)`
            : 'perspective(960px) rotateX(0deg) rotateY(0deg) translate3d(0, 0, 0)',
          willChange: 'transform',
        }}
        className="ix-iridescent group relative flex h-full w-full flex-col justify-between overflow-hidden rounded-2xl p-6 text-left focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00E5FF] cursor-pointer"
      >
        {/* Cursor-following subtle radial rainbow reflection inside the card */}
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 rounded-2xl opacity-0 transition-opacity duration-250 group-hover:opacity-100"
          style={{
            background: `radial-gradient(240px circle at ${tilt.gx}% ${tilt.gy}%, rgba(0, 229, 255, 0.14), rgba(120, 58, 255, 0.08) 46%, transparent 74%)`,
          }}
        />

        {/* Subtle ambient blue top reflection */}
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-6 top-0 h-px bg-gradient-to-r from-transparent via-[#4388FF]/65 to-transparent opacity-60 transition-opacity duration-300 group-hover:opacity-100"
        />

        <div className="relative z-10">
          {/* Animated icon with subtle scale/rotation emergence */}
          <span className="ix-icon-reveal inline-flex h-11 w-11 items-center justify-center rounded-xl border border-[#4388FF]/30 bg-[#0066FF]/12 text-[#00E5FF] shadow-[0_0_18px_rgba(0,102,255,0.22)] transition-all duration-300 group-hover:scale-105 group-hover:border-[#00E5FF]/55 group-hover:shadow-[0_0_24px_rgba(0,229,255,0.42)]">
            <Icon className="h-5 w-5 transition-transform duration-300 group-hover:scale-110" aria-hidden="true" />
          </span>

          <h3 className="mt-5 font-display text-lg font-bold leading-snug tracking-tight text-[#F5F7FF]">
            {displayName}
          </h3>

          <p className="mt-2.5 text-sm leading-relaxed text-[#9BA5BC]">
            {description}
          </p>
        </div>

        <div className="relative z-10 mt-6 flex items-center justify-between border-t border-white/[0.07] pt-4 text-xs font-semibold text-[#9BA5BC] transition-colors group-hover:text-[#F5F7FF]">
          <span>Open tool</span>
          <ArrowUpRight
            className="h-4 w-4 text-[#4388FF] transition-all duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-[#00E5FF]"
            aria-hidden="true"
          />
        </div>
      </button>
    </CinematicReveal>
  );
}

export function FeaturedTools({
  onSelectTool,
  onExploreAll,
  revealTriggered = false,
}: FeaturedToolsProps) {
  return (
    <section
      id="tools"
      aria-label="Featured Forensic Tools"
      className="scene-3d scroll-mt-24 py-16 sm:py-24"
    >
      {/* Masked Heading & Subtitle Sequence */}
      <div className="mx-auto max-w-2xl text-center">
        <CinematicReveal
          distancePx={112}
          initialScale={0.93}
          initialBlurPx={9}
          initialRotateX={8}
          durationMs={760}
          delayMs={0}
          masked
          forceVisible={revealTriggered}
          testId="featured-tools-heading"
        >
          <h2 className="font-display text-3xl font-bold tracking-tight text-[#F5F7FF] text-balance sm:text-4xl lg:text-[2.75rem]">
            Your Investigation Starts Here.
          </h2>
        </CinematicReveal>

        <CinematicReveal
          distancePx={96}
          initialScale={0.94}
          initialBlurPx={8}
          initialRotateX={7}
          durationMs={740}
          delayMs={115}
          masked
          forceVisible={revealTriggered}
        >
          <p className="mt-3.5 text-base leading-relaxed text-[#9BA5BC] sm:text-lg">
            Explore the tools behind every digital discovery.
          </p>
        </CinematicReveal>
      </div>

      {/* Responsive 4-Column Desktop / 2-Column Tablet / 1-Column Mobile Staggered Grid */}
      <div
        data-testid="featured-tools-grid"
        className="mt-12 grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4"
      >
        {FEATURED_FOUR_TOOL_IDS.map((toolId, idx) => (
          <InteractiveToolCard
            key={toolId}
            toolId={toolId}
            index={idx}
            forceVisible={revealTriggered}
            onSelectTool={onSelectTool}
          />
        ))}
      </div>

      {/* Centered Explore All Tools Button — Appears After the 4 Cards Emerge */}
      <div className="mt-12 flex justify-center">
        <CinematicReveal
          distancePx={104}
          initialScale={0.85}
          initialBlurPx={9}
          initialRotateX={10}
          durationMs={780}
          delayMs={820}
          masked
          neonEdgePulse
          forceVisible={revealTriggered}
          testId="featured-tools-explore-btn"
        >
          <IridescentButton onClick={onExploreAll} variant="primary" size="md">
            <span>Explore All Tools</span>
            <ArrowRight
              className="h-4 w-4 text-[#00E5FF] transition-transform duration-200 group-hover:translate-x-1"
              aria-hidden="true"
            />
          </IridescentButton>
        </CinematicReveal>
      </div>
    </section>
  );
}
