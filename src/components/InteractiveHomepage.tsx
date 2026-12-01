import { useEffect, useRef, useState } from 'react';
import { ArrowRight, Download } from 'lucide-react';
import type { ToolId } from '../utils/toolRegistry';
import type { PWAInstallController } from '../hooks/usePWAInstall';
import { clamp, computePinnedHeroTimeline } from '../utils/digitalDnaEngine';
import { TypewriterIntroduction } from './TypewriterIntroduction';
import { IridescentButton } from './IridescentButton';
import { FeaturedTools } from './FeaturedTools';
import { PlatformStory } from './PlatformStory';
import { AboutSection } from './AboutSection';
import { FinalCallToAction } from './FinalCallToAction';

interface InteractiveHomepageProps {
  onSelectTool: (toolId: ToolId) => void;
  onOpenToolbox: () => void;
  pwaInstall: PWAInstallController;
}

export function InteractiveHomepage({
  onSelectTool,
  onOpenToolbox,
  pwaInstall,
}: InteractiveHomepageProps) {
  const runwayRef = useRef<HTMLDivElement | null>(null);
  const heroContentRef = useRef<HTMLDivElement | null>(null);
  const [toolsRevealTriggered, setToolsRevealTriggered] = useState(false);

  // Frame-locked pinned hero scroll choreography:
  // 0%-15%: hero stays crisp while massive DNA begins camera approach
  // 15%-50%: hero typography recedes smoothly in 3D space while DNA zooms 2.5x-3.5x
  // 70%-100%: hands off smoothly to Featured Tools bottom-to-top emergence
  useEffect(() => {
    const prefersReducedMotion =
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
    if (prefersReducedMotion) {
      setToolsRevealTriggered(true);
      return;
    }

    let rafId = 0;

    const updatePinnedHero = () => {
      rafId = 0;
      const runway = runwayRef.current;
      const heroNode = heroContentRef.current;
      if (!runway || !heroNode) return;

      const vh = Math.max(window.innerHeight, 1);
      const pinDistancePx = Math.max(vh * 0.65, runway.offsetHeight - vh);
      const pinProgress = clamp(window.scrollY / pinDistancePx, 0, 1);
      const timeline = computePinnedHeroTimeline(pinProgress, window.innerWidth < 768);

      heroNode.style.opacity = timeline.heroOpacity.toFixed(3);
      heroNode.style.transform =
        timeline.pinProgress <= 0.002
          ? 'translate3d(0, 0, 0) scale(1) rotateX(0deg)'
          : `translate3d(0, ${timeline.heroTranslateY.toFixed(1)}px, 0) scale(${timeline.heroScale.toFixed(4)}) rotateX(${timeline.heroRotateX.toFixed(2)}deg)`;
      heroNode.style.filter =
        timeline.heroBlurPx > 0.15 ? `blur(${timeline.heroBlurPx.toFixed(2)}px)` : 'none';
      heroNode.style.pointerEvents = timeline.heroOpacity < 0.08 ? 'none' : 'auto';
      heroNode.setAttribute('data-pin-phase', timeline.phase);

      if (timeline.shouldRevealTools) {
        setToolsRevealTriggered((prev) => (prev ? prev : true));
      }
    };

    const schedule = () => {
      if (!rafId) {
        rafId = window.requestAnimationFrame(updatePinnedHero);
      }
    };

    updatePinnedHero();
    window.addEventListener('scroll', schedule, { passive: true });
    window.addEventListener('resize', schedule, { passive: true });

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('scroll', schedule);
      window.removeEventListener('resize', schedule);
    };
  }, []);

  const scrollToElement = (id: string) => {
    const target = document.getElementById(id);
    target?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div id="home" className="relative">
      {/* PINNED FIRST-SCROLL RUNWAY (~145vh pinned travel on desktop, ~85vh on mobile) */}
      <div
        ref={runwayRef}
        data-testid="pinned-hero-runway"
        className="relative h-[185vh] sm:h-[245vh]"
      >
        <section
          aria-label="Investigation X Hero"
          className="scene-3d sticky top-16 flex h-[calc(100dvh-4.5rem)] flex-col justify-between pt-4 pb-8 sm:top-20 sm:h-[calc(100vh-5.5rem)] sm:pt-10 sm:pb-8"
        >
          <div className="my-auto flex w-full items-center py-2 sm:py-8">
            {/* Left-Center Editorial Typography with Unbounded Feathered Reading Scrim */}
            <div
              ref={heroContentRef}
              data-testid="hero-typography-layer"
              style={{ willChange: 'transform, opacity, filter', transformOrigin: '24% 50%' }}
              className="relative w-full max-w-[650px] py-4 pr-0 sm:py-8 sm:pr-10"
            >
              <div
                aria-hidden="true"
                className="hero-reading-scrim pointer-events-none absolute -inset-x-4 -inset-y-24 -z-10 sm:-inset-x-36 sm:-inset-y-28"
              />
              <p className="font-mono text-[11px] font-medium tracking-[0.26em] text-[#4388FF] uppercase sm:text-xs">
                DIGITAL FORENSICS REIMAGINED
              </p>

              <h1 className="mt-3.5 font-display text-[clamp(2.45rem,5.6vw,4.65rem)] font-extrabold leading-[1.04] tracking-tight text-[#F5F7FF] text-balance sm:mt-4">
                Uncover the{' '}
                <span className="ix-heading-gradient">Digital Truth.</span>
              </h1>

              <p className="mt-3 font-display text-lg font-medium tracking-tight text-[#D3DCF0] sm:mt-3.5 sm:text-2xl">
                Every Trace Has a Story.
              </p>

              {/* Smooth 6-Sentence Typewriter Dialogue */}
              <div className="mt-4 sm:mt-5">
                <TypewriterIntroduction align="left" />
              </div>

              {/* Static Description */}
              <p className="mt-3.5 max-w-[580px] text-sm leading-relaxed text-[#9BA5BC] sm:mt-4 sm:text-base sm:leading-relaxed">
                Investigation X brings digital forensics and investigative utilities together in one unified environment. Explore digital evidence, examine hidden information, and uncover the details behind every digital trace.
              </p>

              {/* Primary & Secondary Hero Buttons */}
              <div
                data-testid="hero-cta-row"
                className="mt-5 flex flex-wrap items-center gap-2 min-[390px]:gap-2.5 sm:mt-8 sm:gap-4"
              >
                <IridescentButton
                  onClick={() => scrollToElement('tools')}
                  variant="primary"
                  size="hero"
                >
                  <span>Start Investigating</span>
                  <ArrowRight
                    className="h-4 w-4 shrink-0 text-[#00E5FF] transition-transform duration-200 group-hover:translate-x-1"
                    aria-hidden="true"
                  />
                </IridescentButton>

                <IridescentButton
                  onClick={() => scrollToElement('about')}
                  variant="secondary"
                  size="hero"
                >
                  <span>Explore Our Purpose</span>
                </IridescentButton>
              </div>

              {/* Compact Pill Install CTA directly below, aligned with Start Investigating */}
              {!pwaInstall.isInstalled && (
                <div className="mt-2.5 flex items-center sm:mt-3.5">
                  <button
                    type="button"
                    data-testid="hero-install-btn"
                    onClick={pwaInstall.openDialog}
                    disabled={pwaInstall.isOpeningPrompt}
                    aria-label="Install Investigation X"
                    className="ix-install-hero-btn group inline-flex h-[44px] items-center justify-center gap-2 rounded-full px-[16px] font-display text-[13px] font-semibold tracking-tight text-[#F5F7FF] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#00E5FF] disabled:opacity-70 min-[390px]:px-[18px] min-[390px]:text-[13.5px] sm:h-[46px] sm:px-5 sm:text-sm cursor-pointer"
                  >
                    <Download
                      className="h-4 w-4 shrink-0 text-[#00E5FF] transition-transform duration-200 group-hover:translate-y-0.5"
                      aria-hidden="true"
                    />
                    <span>{pwaInstall.isOpeningPrompt ? 'Opening…' : 'Install'}</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* FEATURED FORENSIC TOOLS (Disappear-to-Appear Masked Staggered Emergence + Explore All Tools) */}
      <FeaturedTools
        onSelectTool={onSelectTool}
        onExploreAll={onOpenToolbox}
        revealTriggered={toolsRevealTriggered}
      />

      {/* PLATFORM STORY — Coordinated Masked Dialogue & 3 Procedural Visual Chapters */}
      <PlatformStory />

      {/* ABOUT INVESTIGATION X — Staggered Narrative & Frosted-Glass Capabilities */}
      <AboutSection />

      {/* FINAL CALL TO ACTION — Illuminated Particle X + Launch Investigation X */}
      <FinalCallToAction onLaunchToolbox={onOpenToolbox} />
    </div>
  );
}
