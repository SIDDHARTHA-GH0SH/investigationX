import { useEffect, useRef, useState } from 'react';
import {
  ChevronDown,
  Compass,
  Cpu,
  Layers,
  LayoutGrid,
  RotateCcw,
  ShieldCheck,
  Shuffle,
} from 'lucide-react';
import {
  DEFAULT_FEATURED_IDS,
  FORENSIC_TOOLS,
  pickShuffledFeaturedIds,
  type ToolId,
} from '../utils/toolRegistry';
import { computeScroll3DState } from '../utils/antigravityPhysics';
import { TypewriterTerminal } from './TypewriterTerminal';
import { FeaturedToolCard } from './FeaturedToolCard';

interface HomepageExperienceProps {
  onSelectTool: (toolId: ToolId) => void;
  onOpenToolbox: () => void;
}

const MANIFESTO_PANELS = [
  {
    index: '01',
    title: 'Precision Digital Forensics',
    kicker: 'Deep Packet & Binary Inspection',
    icon: ShieldCheck,
    offsetClass: 'lg:mr-24',
    accentClass: 'text-[#00F0FF]',
    copy: 'Modern threats hide behind spoofed extensions, encrypted pixels, and silent credential leaks. !nvestigationX unifies deep packet-level file inspection, metadata extraction, and global breach telemetry inside a single zero-friction workspace.',
  },
  {
    index: '02',
    title: 'Client-Side Privacy & Speed',
    kicker: 'Volatile Local Execution',
    icon: Cpu,
    offsetClass: 'lg:ml-24',
    accentClass: 'text-[#A78BFA]',
    copy: 'Engineered for speed and operational discretion. Inspect suspicious files, decode steganographic payloads, and generate cryptographic passwords directly in your browser without unnecessary friction.',
  },
  {
    index: '03',
    title: 'Unified Investigative Arsenal',
    kicker: 'Nine Modular Engines',
    icon: Layers,
    offsetClass: 'lg:mx-12',
    accentClass: 'text-emerald-300',
    copy: 'From verifying compromised accounts and scanning malicious URLs to repairing corrupted media files and tracing EXIF coordinates, every utility is one click away inside the unified Toolbox.',
  },
] as const;

export function HomepageExperience({
  onSelectTool,
  onOpenToolbox,
}: HomepageExperienceProps) {
  const [featuredIds, setFeaturedIds] = useState<ToolId[]>(DEFAULT_FEATURED_IDS);
  const [shuffleStep, setShuffleStep] = useState(0);
  const [visiblePanels, setVisiblePanels] = useState<Record<string, boolean>>({});

  const heroLayerRef = useRef<HTMLDivElement | null>(null);
  const showcaseLayerRef = useRef<HTMLDivElement | null>(null);
  const showcaseAnchorRef = useRef<HTMLElement | null>(null);
  const panelRefs = useRef<(HTMLElement | null)[]>([]);

  const isDefaultOrder =
    featuredIds.length === DEFAULT_FEATURED_IDS.length &&
    featuredIds.every((id, idx) => id === DEFAULT_FEATURED_IDS[idx]);

  // GPU-accelerated scroll-linked 3D depth choreography (zero React re-renders per scroll frame)
  useEffect(() => {
    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    if (prefersReducedMotion) return;

    let rafId = 0;

    const applyScrollTransforms = () => {
      rafId = 0;
      const isCompact = window.innerWidth < 768;
      const state = computeScroll3DState(window.scrollY, window.innerHeight);

      if (heroLayerRef.current) {
        const z = isCompact ? state.heroTranslateZ * 0.45 : state.heroTranslateZ;
        heroLayerRef.current.style.transform = `translate3d(0, ${(state.heroProgress * -24).toFixed(1)}px, ${z.toFixed(1)}px) scale(${state.heroScale.toFixed(4)})`;
        heroLayerRef.current.style.opacity = state.heroOpacity.toFixed(3);
      }

      if (showcaseLayerRef.current) {
        const rotX = isCompact ? state.showcaseRotateX * 0.35 : state.showcaseRotateX;
        const z = isCompact ? state.showcaseTranslateZ * 0.4 : state.showcaseTranslateZ;
        const y = isCompact ? state.showcaseTranslateY * 0.45 : state.showcaseTranslateY;
        showcaseLayerRef.current.style.transform = `translate3d(0, ${y.toFixed(1)}px, ${z.toFixed(1)}px) rotateX(${rotX.toFixed(2)}deg)`;
        showcaseLayerRef.current.style.opacity = state.showcaseOpacity.toFixed(3);
      }
    };

    const scheduleFrame = () => {
      if (!rafId) {
        rafId = window.requestAnimationFrame(applyScrollTransforms);
      }
    };

    applyScrollTransforms();
    window.addEventListener('scroll', scheduleFrame, { passive: true });
    window.addEventListener('resize', scheduleFrame, { passive: true });

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('scroll', scheduleFrame);
      window.removeEventListener('resize', scheduleFrame);
    };
  }, []);

  // IntersectionObserver for Section C staggered 3D storytelling panels
  useEffect(() => {
    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    if (prefersReducedMotion || typeof IntersectionObserver === 'undefined') {
      setVisiblePanels({ '01': true, '02': true, '03': true });
      return;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          const panelId = entry.target.getAttribute('data-panel-id');
          if (panelId && entry.isIntersecting) {
            setVisiblePanels((prev) => (prev[panelId] ? prev : { ...prev, [panelId]: true }));
          }
        });
      },
      { threshold: 0.16, rootMargin: '0px 0px -40px 0px' }
    );

    panelRefs.current.forEach((el) => {
      if (el) observer.observe(el);
    });

    return () => observer.disconnect();
  }, []);

  const handleScrollToModules = () => {
    showcaseAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleShuffleFeatured = () => {
    const nextStep = shuffleStep + 2;
    setShuffleStep(nextStep);
    setFeaturedIds((prev) => pickShuffledFeaturedIds(prev, nextStep));
  };

  const handleResetFeatured = () => {
    setShuffleStep(0);
    setFeaturedIds(DEFAULT_FEATURED_IDS);
  };

  return (
    <div className="relative space-y-24 pb-16 sm:space-y-32">
      {/* SECTION A: Hero Section — Typing Purpose Introduction (Above the Fold) */}
      <section
        aria-label="InvestigationX Hero"
        className="scene-3d relative flex min-h-[calc(100vh-5.5rem)] flex-col items-center justify-center py-10 text-center sm:py-14"
      >
        <div
          ref={heroLayerRef}
          style={{ willChange: 'transform, opacity' }}
          className="mx-auto flex w-full max-w-[920px] flex-col items-center"
        >
          {/* Status Pill Badge (explicitly requested in brief) */}
          <div className="glass-panel inline-flex items-center gap-2.5 rounded-full px-4 py-1.5 font-mono text-[11px] font-medium tracking-[0.14em] text-[#A5F3FC] sm:text-xs">
            <span
              aria-hidden="true"
              className="animate-neon-pulse h-2 w-2 rounded-full bg-[#00F0FF]"
            />
            <span>AUTONOMOUS CYBER-FORENSIC &amp; OSINT SUITE</span>
          </div>

          {/* High-Contrast Metallic-Cyan Headline */}
          <h1 className="mt-7 font-display text-5xl font-extrabold tracking-tight text-balance sm:text-7xl lg:text-[5.25rem] lg:leading-[1.04]">
            <span className="text-[#00F0FF] drop-shadow-[0_0_24px_rgba(0,240,255,0.65)]">!</span>
            <span className="hero-metallic-text">nvestigation</span>
            <span className="bg-gradient-to-br from-[#38BDF8] via-[#8B5CF6] to-[#EC4899] bg-clip-text text-transparent drop-shadow-[0_0_28px_rgba(139,92,246,0.55)]">
              X
            </span>
          </h1>

          {/* Dynamic Typewriter Intro */}
          <div className="mt-8 w-full">
            <TypewriterTerminal />
          </div>

          {/* Primary & Secondary Action Triggers */}
          <div className="mt-9 flex flex-wrap items-center justify-center gap-4">
            <button
              type="button"
              onClick={onOpenToolbox}
              className="rainbow-neon-border rainbow-neon-border-strong inline-flex min-h-[48px] items-center gap-2.5 rounded-xl px-7 py-3 font-display text-sm font-semibold text-white transition-transform hover:-translate-y-0.5 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00F0FF] whitespace-nowrap cursor-pointer"
            >
              <LayoutGrid className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
              <span>Launch Toolbox</span>
            </button>

            <button
              type="button"
              onClick={handleScrollToModules}
              className="glass-panel glass-panel-hover inline-flex min-h-[48px] items-center gap-2.5 rounded-xl px-6 py-3 font-display text-sm font-semibold text-slate-200 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00F0FF] whitespace-nowrap cursor-pointer"
            >
              <Compass className="h-4 w-4 text-slate-300" aria-hidden="true" />
              <span>Explore Modules</span>
            </button>
          </div>
        </div>

        {/* Bottom Scroll Indicator */}
        <button
          type="button"
          onClick={handleScrollToModules}
          className="mt-12 inline-flex flex-col items-center gap-2 font-mono text-[11px] tracking-[0.2em] text-slate-400 transition-colors hover:text-[#00F0FF] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00F0FF] sm:mt-16 cursor-pointer"
        >
          <span>SCROLL TO INITIALIZE 3D WORKSPACE</span>
          <ChevronDown className="animate-scroll-bob h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
        </button>
      </section>

      {/* SECTION B: Scroll-Triggered 3D Showcase — 4 Featured Tool Cards & Toolbox Launcher */}
      <section
        ref={showcaseAnchorRef}
        id="featured-modules"
        aria-label="Featured Forensic Modules"
        className="scene-3d scroll-mt-24"
      >
        <div
          ref={showcaseLayerRef}
          style={{ willChange: 'transform, opacity', transformOrigin: '50% 0%' }}
          className="space-y-8"
        >
          {/* Section Header + Dynamic Shuffle Control */}
          <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
            <div className="max-w-2xl">
              <p className="font-mono text-xs font-medium tracking-wider text-[#00F0FF]">
                CORE FORENSIC ENGINES · {FORENSIC_TOOLS.length} MODULES INTEGRATED
              </p>
              <h2 className="mt-2 font-display text-3xl font-bold tracking-tight text-[#F8FAFC] text-balance sm:text-4xl">
                Interactive Forensic Workspace
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-[#94A3B8] sm:text-base">
                Select any live engine below to launch directly into its dedicated analysis lab, or shuffle the featured deck across all {FORENSIC_TOOLS.length} cyber-forensic modules.
              </p>
            </div>

            <div className="flex items-center gap-2.5 self-start sm:self-end">
              <button
                type="button"
                onClick={handleShuffleFeatured}
                className="glass-panel glass-panel-hover inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 font-mono text-xs font-medium text-slate-200 hover:text-[#00F0FF] whitespace-nowrap cursor-pointer"
              >
                <Shuffle className="h-3.5 w-3.5 text-[#00F0FF]" aria-hidden="true" />
                <span>Shuffle Modules</span>
              </button>

              {!isDefaultOrder && (
                <button
                  type="button"
                  onClick={handleResetFeatured}
                  aria-label="Restore core 4 featured modules"
                  className="glass-panel glass-panel-hover inline-flex min-h-[40px] items-center gap-1.5 rounded-xl px-3.5 py-2 font-mono text-xs font-medium text-slate-300 hover:text-white whitespace-nowrap cursor-pointer"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Core 4</span>
                </button>
              )}
            </div>
          </div>

          {/* 4 Featured Tool Cards (Responsive 2x2 Grid with 3D Mouse Tilt) */}
          <div
            data-testid="featured-tools-grid"
            className="grid grid-cols-1 gap-6 md:grid-cols-2"
          >
            {featuredIds.map((toolId) => (
              <FeaturedToolCard
                key={toolId}
                toolId={toolId}
                onLaunch={onSelectTool}
              />
            ))}
          </div>

          {/* Centered High-Impact Action Trigger Below the 4 Cards */}
          <div className="flex flex-col items-center justify-center pt-4 text-center">
            <button
              type="button"
              onClick={onOpenToolbox}
              className="rainbow-neon-border rainbow-neon-border-strong inline-flex min-h-[54px] items-center gap-3 rounded-2xl px-8 py-3.5 font-display text-sm font-semibold text-white transition-transform hover:-translate-y-0.5 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00F0FF] sm:text-base whitespace-nowrap cursor-pointer"
            >
              <LayoutGrid className="h-4.5 w-4.5 text-[#00F0FF]" aria-hidden="true" />
              <span>Open Full Toolbox (All Modules)</span>
            </button>
            <p className="mt-3 font-mono text-xs text-slate-400">
              Instant command switcher across all {FORENSIC_TOOLS.length} utilities · Press{' '}
              <kbd className="rounded border border-white/15 bg-white/[0.06] px-1.5 py-0.5 text-[11px] text-slate-200">
                Ctrl+K
              </kbd>{' '}
              anywhere
            </p>
          </div>
        </div>
      </section>

      {/* SECTION C: Scroll-Animated Narrative & Platform Manifesto (3D Storytelling Cards) */}
      <section aria-label="Platform Manifesto" className="scene-3d space-y-10 pt-4">
        <div className="max-w-2xl">
          <p className="font-mono text-xs font-medium tracking-wider text-[#A78BFA]">
            ARCHITECTURE &amp; OPERATIONAL MANIFESTO
          </p>
          <h2 className="mt-2 font-display text-3xl font-bold tracking-tight text-[#F8FAFC] text-balance sm:text-4xl">
            Engineered for High-Velocity Digital Investigation
          </h2>
        </div>

        <div className="space-y-6">
          {MANIFESTO_PANELS.map((panel, idx) => {
            const Icon = panel.icon;
            const isVisible = Boolean(visiblePanels[panel.index]);

            return (
              <article
                key={panel.index}
                data-panel-id={panel.index}
                ref={(el) => {
                  panelRefs.current[idx] = el;
                }}
                style={{
                  transform: isVisible
                    ? 'translate3d(0, 0, 0) rotateX(0deg)'
                    : 'translate3d(0, 28px, -36px) rotateX(5deg)',
                  opacity: isVisible ? 1 : 0.4,
                  transition:
                    'transform 520ms cubic-bezier(0.16, 1, 0.3, 1), opacity 520ms cubic-bezier(0.16, 1, 0.3, 1)',
                  willChange: 'transform, opacity',
                }}
                className={`glass-panel group relative overflow-hidden rounded-2xl p-6 sm:p-8 ${panel.offsetClass}`}
              >
                <div className="flex flex-col gap-5 sm:flex-row sm:items-start sm:gap-7">
                  {/* Editorial Index & Glowing Icon */}
                  <div className="flex items-center gap-4 sm:flex-col sm:items-start sm:gap-3">
                    <span className="font-mono text-xs font-semibold tracking-[0.18em] text-slate-400 tabular-nums">
                      PANEL {panel.index}
                    </span>
                    <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-white/[0.12] bg-white/[0.04] shadow-[0_0_20px_rgba(0,240,255,0.12)]">
                      <Icon className={`h-5 w-5 ${panel.accentClass}`} aria-hidden="true" />
                    </span>
                  </div>

                  {/* Narrative Content */}
                  <div className="min-w-0 flex-1">
                    <p className={`font-mono text-xs font-medium ${panel.accentClass}`}>
                      {panel.kicker}
                    </p>
                    <h3 className="mt-1.5 font-display text-xl font-bold tracking-tight text-[#F8FAFC] sm:text-2xl">
                      {panel.title}
                    </h3>
                    <p className="mt-3 max-w-3xl text-sm leading-relaxed text-[#94A3B8] sm:text-[15px]">
                      {panel.copy}
                    </p>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      </section>
    </div>
  );
}
