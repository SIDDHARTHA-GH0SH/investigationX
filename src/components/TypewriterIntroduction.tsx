import { useEffect, useState } from 'react';

export const HERO_DIALOGUE_SEQUENCE = [
  'Every image holds information.',
  'Every file leaves a trace.',
  'Every detail has meaning.',
  'Look beyond the visible.',
  'Decode the hidden.',
  'Your investigation begins here.',
] as const;

interface TypewriterIntroductionProps {
  align?: 'left' | 'center';
}

export function TypewriterIntroduction({ align = 'left' }: TypewriterIntroductionProps) {
  const [reducedMotion, setReducedMotion] = useState(false);
  const [lineIndex, setLineIndex] = useState(0);
  const [charCount, setCharCount] = useState(HERO_DIALOGUE_SEQUENCE[0].length - 6);
  const [phase, setPhase] = useState<'typing' | 'holding' | 'clearing'>('typing');

  useEffect(() => {
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      setReducedMotion(true);
    }
  }, []);

  useEffect(() => {
    if (reducedMotion) return;

    const currentLine = HERO_DIALOGUE_SEQUENCE[lineIndex];
    const isFinalLine = lineIndex === HERO_DIALOGUE_SEQUENCE.length - 1;

    let delay = 44;
    if (phase === 'typing') {
      delay = charCount >= currentLine.length ? (isFinalLine ? 4200 : 1800) : 44;
    } else if (phase === 'holding') {
      delay = 220;
    } else {
      delay = 22;
    }

    const timer = window.setTimeout(() => {
      if (phase === 'typing') {
        if (charCount < currentLine.length) {
          setCharCount((c) => c + 1);
        } else {
          setPhase('clearing');
        }
      } else if (phase === 'clearing') {
        if (charCount > 0) {
          setCharCount((c) => Math.max(0, c - 2));
        } else {
          setLineIndex((i) => (i + 1) % HERO_DIALOGUE_SEQUENCE.length);
          setPhase('holding');
        }
      } else {
        setPhase('typing');
      }
    }, delay);

    return () => window.clearTimeout(timer);
  }, [charCount, lineIndex, phase, reducedMotion]);

  const displayed = reducedMotion
    ? HERO_DIALOGUE_SEQUENCE[HERO_DIALOGUE_SEQUENCE.length - 1]
    : HERO_DIALOGUE_SEQUENCE[lineIndex].slice(0, charCount);

  return (
    <div
      data-testid="hero-typewriter"
      className={`flex min-h-[2.25rem] max-w-[600px] items-center sm:min-h-[2.5rem] ${
        align === 'center' ? 'mx-auto justify-center text-center' : 'justify-start text-left'
      }`}
    >
      <p
        aria-live="polite"
        className="font-mono text-sm font-medium tracking-wide text-[#00E5FF] sm:text-base"
      >
        <span>{displayed}</span>
        {!reducedMotion && (
          <span
            aria-hidden="true"
            className="animate-cursor-blink ml-1 inline-block h-[1.05em] w-[2px] translate-y-[2px] bg-[#0066FF] shadow-[0_0_12px_#00E5FF]"
          />
        )}
      </p>
    </div>
  );
}
