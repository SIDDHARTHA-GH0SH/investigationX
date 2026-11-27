import { ArrowRight } from 'lucide-react';
import { StoryChapterVisual } from './StoryChapterVisual';
import { IridescentButton } from './IridescentButton';
import { CinematicReveal } from './CinematicReveal';

interface FinalCallToActionProps {
  onLaunchToolbox: () => void;
}

export function FinalCallToAction({ onLaunchToolbox }: FinalCallToActionProps) {
  return (
    <section
      aria-label="Launch Investigation X"
      className="relative py-24 text-center sm:py-32"
    >
      {/* Large Illuminated X-Shaped Particle Formation */}
      <CinematicReveal
        distancePx={132}
        initialScale={0.88}
        initialBlurPx={12}
        initialRotateX={10}
        durationMs={920}
        masked
        className="mx-auto mb-6 max-w-[360px]"
      >
        <StoryChapterVisual kind="cta-x" className="h-[220px] sm:h-[260px]" />
      </CinematicReveal>

      <div className="relative z-10 mx-auto max-w-2xl space-y-5">
        <CinematicReveal
          distancePx={116}
          initialScale={0.92}
          initialBlurPx={10}
          initialRotateX={9}
          durationMs={820}
          delayMs={140}
          masked
        >
          <h2 className="ix-heading-gradient font-display text-3xl font-extrabold tracking-tight text-balance sm:text-5xl">
            The Truth Is in the Details.
          </h2>
        </CinematicReveal>

        <CinematicReveal
          distancePx={98}
          initialScale={0.94}
          initialBlurPx={8}
          initialRotateX={7}
          durationMs={760}
          delayMs={245}
          masked
        >
          <p className="text-base leading-relaxed text-[#9BA5BC] sm:text-lg">
            Every investigation begins with a question. What will you discover?
          </p>
        </CinematicReveal>

        <div className="pt-4">
          <CinematicReveal
            distancePx={104}
            initialScale={0.85}
            initialBlurPx={9}
            initialRotateX={10}
            durationMs={800}
            delayMs={370}
            masked
            neonEdgePulse
          >
            <IridescentButton onClick={onLaunchToolbox} variant="primary" size="lg">
              <span>Launch Investigation X</span>
              <ArrowRight
                className="h-4 w-4 text-[#00E5FF] transition-transform duration-200 group-hover:translate-x-1"
                aria-hidden="true"
              />
            </IridescentButton>
          </CinematicReveal>
        </div>
      </div>
    </section>
  );
}
