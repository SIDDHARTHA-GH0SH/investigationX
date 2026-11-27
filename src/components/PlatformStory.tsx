import { StoryChapterVisual, type StoryVisualKind } from './StoryChapterVisual';
import { CinematicReveal } from './CinematicReveal';

const PROGRESSIVE_DIALOGUE_LINES = [
  'An image can contain more than pixels.',
  'A file can reveal more than its contents.',
  'An email can carry valuable digital clues.',
  'Even the smallest detail can lead to a meaningful discovery.',
] as const;

interface ChapterSpec {
  number: string;
  label: string;
  headline: string;
  body: string;
  visual: StoryVisualKind;
}

const STORY_CHAPTERS: ChapterSpec[] = [
  {
    number: '01',
    label: 'Investigate',
    headline: 'Every investigation begins with curiosity.',
    body: 'Explore digital information and identify available traces using investigative utilities.',
    visual: 'lens',
  },
  {
    number: '02',
    label: 'Analyze',
    headline: 'Information becomes meaningful through analysis.',
    body: "Examine digital files, hidden information, and available evidence using the platform's existing capabilities.",
    visual: 'rings',
  },
  {
    number: '03',
    label: 'Discover',
    headline: 'The smallest detail can change the bigger picture.',
    body: 'Explore findings and uncover meaningful connections within available digital information.',
    visual: 'x-formation',
  },
];

export function PlatformStory() {
  return (
    <section
      id="features"
      aria-label="Platform Story"
      className="scroll-mt-24 space-y-24 py-20 sm:space-y-28 sm:py-28"
    >
      {/* Editorial Masked Bottom-to-Top Dialogue */}
      <div className="mx-auto max-w-4xl space-y-10 text-center">
        <CinematicReveal
          distancePx={124}
          initialScale={0.93}
          initialBlurPx={10}
          initialRotateX={8}
          durationMs={820}
          masked
        >
          <h2 className="font-display text-3xl font-bold tracking-tight text-[#F5F7FF] text-balance sm:text-5xl">
            Not everything is visible at first glance.
          </h2>
        </CinematicReveal>

        <div className="space-y-5 pt-4">
          {PROGRESSIVE_DIALOGUE_LINES.map((line, idx) => (
            <CinematicReveal
              key={line}
              distancePx={108}
              initialScale={0.94}
              initialBlurPx={9}
              initialRotateX={8}
              durationMs={780}
              delayMs={idx * 105}
              masked
            >
              <p className="font-display text-xl font-medium tracking-tight text-[#CBD5E1] sm:text-2xl lg:text-[1.75rem]">
                {line}
              </p>
            </CinematicReveal>
          ))}
        </div>

        {/* Main Statement Reveal */}
        <div className="pt-8">
          <CinematicReveal
            distancePx={136}
            initialScale={0.9}
            initialBlurPx={11}
            initialRotateX={10}
            durationMs={880}
            masked
          >
            <p className="ix-heading-gradient font-display text-3xl font-extrabold tracking-tight text-balance sm:text-4xl lg:text-5xl">
              Investigation X helps you look beyond the surface.
            </p>
          </CinematicReveal>

          <CinematicReveal
            distancePx={104}
            initialScale={0.94}
            initialBlurPx={8}
            initialRotateX={7}
            durationMs={780}
            delayMs={125}
            masked
          >
            <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-[#9BA5BC] sm:text-lg">
              Built for digital exploration and cybersecurity research, Investigation X brings essential forensic utilities together in one accessible environment.
            </p>
          </CinematicReveal>
        </div>
      </div>

      {/* Three Sequential Procedural Visual Chapters */}
      <div className="space-y-12 sm:space-y-16">
        {STORY_CHAPTERS.map((chapter, idx) => {
          const isReversed = idx % 2 === 1;

          return (
            <article
              key={chapter.number}
              className="grid grid-cols-1 items-center gap-8 border-t border-white/[0.07] pt-10 md:grid-cols-12 md:gap-12"
            >
              {/* Chapter Text Column */}
              <div
                className={`space-y-4 md:col-span-7 ${
                  isReversed ? 'md:order-2' : 'md:order-1'
                }`}
              >
                <CinematicReveal
                  distancePx={96}
                  initialScale={0.94}
                  initialBlurPx={8}
                  initialRotateX={8}
                  durationMs={720}
                  masked
                >
                  <p className="font-mono text-xs font-medium tracking-[0.18em] text-[#00E5FF] uppercase">
                    Chapter {chapter.number} — {chapter.label}
                  </p>
                </CinematicReveal>

                <CinematicReveal
                  distancePx={118}
                  initialScale={0.92}
                  initialBlurPx={9}
                  initialRotateX={9}
                  durationMs={800}
                  delayMs={90}
                  masked
                >
                  <h3 className="font-display text-2xl font-bold tracking-tight text-[#F5F7FF] text-balance sm:text-3xl">
                    {chapter.headline}
                  </h3>
                </CinematicReveal>

                <CinematicReveal
                  distancePx={104}
                  initialScale={0.94}
                  initialBlurPx={8}
                  initialRotateX={7}
                  durationMs={760}
                  delayMs={175}
                  masked
                >
                  <p className="max-w-xl text-base leading-relaxed text-[#9BA5BC]">
                    {chapter.body}
                  </p>
                </CinematicReveal>
              </div>

              {/* Procedural Animation Visual Column */}
              <div
                className={`md:col-span-5 ${isReversed ? 'md:order-1' : 'md:order-2'}`}
              >
                <CinematicReveal
                  distancePx={152}
                  initialScale={0.89}
                  initialBlurPx={12}
                  initialRotateX={12}
                  durationMs={900}
                  delayMs={140}
                  masked
                  neonEdgePulse
                >
                  <div className="glass-panel ix-iridescent rounded-2xl p-3">
                    <StoryChapterVisual kind={chapter.visual} className="h-[210px] sm:h-[235px]" />
                  </div>
                </CinematicReveal>
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
}
