import { Compass, Layers, Search, Sparkles } from 'lucide-react';
import { CinematicReveal } from './CinematicReveal';

const CAPABILITIES = [
  {
    title: 'Unified forensic toolbox',
    detail: 'Switch cleanly between steganography, metadata inspection, email lookup, and threat scanning.',
    icon: Layers,
  },
  {
    title: 'Digital evidence exploration',
    detail: 'Inspect raw file headers, embedded tags, exposed breach records, and covert channels.',
    icon: Search,
  },
  {
    title: 'Accessible investigative workflows',
    detail: 'Structured workspaces designed for fast navigation without visual clutter or friction.',
    icon: Compass,
  },
  {
    title: 'Modern interactive experience',
    detail: 'Fluid responsive surfaces engineered for desktop, tablet, and mobile investigation.',
    icon: Sparkles,
  },
] as const;

export function AboutSection() {
  return (
    <section
      id="about"
      aria-label="About Investigation X"
      className="scroll-mt-24 border-t border-white/[0.08] py-20 sm:py-28"
    >
      <div className="grid grid-cols-1 gap-12 lg:grid-cols-12 lg:items-start">
        {/* Left Narrative Column — Heading First, Then Supporting Narrative */}
        <div className="space-y-5 lg:col-span-5">
          <CinematicReveal
            distancePx={92}
            initialScale={0.94}
            initialBlurPx={8}
            initialRotateX={8}
            durationMs={720}
            masked
          >
            <p className="font-mono text-xs font-medium tracking-[0.18em] text-[#4388FF] uppercase">
              About Investigation X
            </p>
          </CinematicReveal>

          <CinematicReveal
            distancePx={116}
            initialScale={0.92}
            initialBlurPx={10}
            initialRotateX={9}
            durationMs={820}
            delayMs={90}
            masked
          >
            <h2 className="font-display text-3xl font-bold tracking-tight text-[#F5F7FF] text-balance sm:text-4xl">
              Built for the Curious. Designed for Discovery.
            </h2>
          </CinematicReveal>

          <CinematicReveal
            distancePx={112}
            initialScale={0.94}
            initialBlurPx={8}
            initialRotateX={7}
            durationMs={780}
            delayMs={185}
            masked
          >
            <p className="text-base leading-relaxed text-[#9BA5BC]">
              Investigation X is a unified digital forensics platform created to make investigative utilities easier to explore and access. It brings together tools for examining digital information, exploring hidden details, and supporting responsible cybersecurity research.
            </p>
            <p className="mt-4 text-xs leading-relaxed text-[#9BA5BC]/85">
              Designed for authorized investigation, education, and responsible cybersecurity research.
            </p>
          </CinematicReveal>
        </div>

        {/* Right Four Staggered Frosted-Glass Capability Cards */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-7">
          {CAPABILITIES.map((item, idx) => {
            const Icon = item.icon;
            return (
              <CinematicReveal
                key={item.title}
                distancePx={142}
                initialScale={0.9}
                initialBlurPx={10}
                initialRotateX={11}
                durationMs={840}
                delayMs={160 + idx * 120}
                masked
                neonEdgePulse
                className="h-full"
                innerClassName="h-full"
              >
                <div className="glass-panel ix-iridescent h-full rounded-2xl p-5">
                  <span className="ix-icon-reveal inline-flex h-9 w-9 items-center justify-center rounded-lg border border-[#4388FF]/25 bg-[#0066FF]/12 text-[#00E5FF]">
                    <Icon className="h-4 w-4" aria-hidden="true" />
                  </span>
                  <h3 className="mt-4 font-display text-base font-semibold text-[#F5F7FF]">
                    {item.title}
                  </h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#9BA5BC]">
                    {item.detail}
                  </p>
                </div>
              </CinematicReveal>
            );
          })}
        </div>
      </div>
    </section>
  );
}
