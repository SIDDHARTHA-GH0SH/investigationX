import { useEffect, useState } from 'react';
import { Terminal } from 'lucide-react';

export const PURPOSE_STATEMENTS = [
  'Uncover exposed credentials & global data breaches in milliseconds...',
  'Detect hidden payloads, steganography & spoofed file signatures...',
  'Audit suspicious URLs, malware vectors, EXIF telemetry & corrupted media...',
  'Zero-trace client-side forensics. Built for rapid digital investigation.',
] as const;

export function TypewriterTerminal() {
  const [prefersReducedMotion, setPrefersReducedMotion] = useState(false);
  const [statementIndex, setStatementIndex] = useState(0);
  const [charCount, setCharCount] = useState(PURPOSE_STATEMENTS[0].length - 12);
  const [phase, setPhase] = useState<'typing' | 'pausing' | 'deleting'>('typing');

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    if (mq?.matches) {
      setPrefersReducedMotion(true);
    }
  }, []);

  useEffect(() => {
    if (prefersReducedMotion) return;

    const currentText = PURPOSE_STATEMENTS[statementIndex];
    let delay = 36;

    if (phase === 'typing') {
      if (charCount >= currentText.length) {
        delay = 3400;
      } else {
        delay = 34;
      }
    } else if (phase === 'pausing') {
      delay = 220;
    } else {
      delay = 16;
    }

    const timer = window.setTimeout(() => {
      if (phase === 'typing') {
        if (charCount < currentText.length) {
          setCharCount((c) => c + 1);
        } else {
          setPhase('deleting');
        }
      } else if (phase === 'deleting') {
        if (charCount > 0) {
          setCharCount((c) => Math.max(0, c - 2));
        } else {
          setStatementIndex((i) => (i + 1) % PURPOSE_STATEMENTS.length);
          setPhase('pausing');
        }
      } else {
        setPhase('typing');
      }
    }, delay);

    return () => window.clearTimeout(timer);
  }, [charCount, phase, prefersReducedMotion, statementIndex]);

  const currentStatement = PURPOSE_STATEMENTS[statementIndex];
  const visibleText = prefersReducedMotion
    ? PURPOSE_STATEMENTS[0]
    : currentStatement.slice(0, charCount);

  return (
    <div
      data-testid="typewriter-terminal"
      className="glass-panel mx-auto w-full max-w-[760px] rounded-2xl px-4 py-3.5 text-left sm:px-5 sm:py-4"
    >
      <div className="flex items-center justify-between gap-3 border-b border-white/[0.08] pb-2.5 font-mono text-[11px] text-slate-400">
        <span className="inline-flex items-center gap-2 text-slate-300">
          <Terminal className="h-3.5 w-3.5 text-[#00F0FF]" aria-hidden="true" />
          <span>forensic-console</span>
        </span>
        <div className="flex items-center gap-1.5" aria-hidden="true">
          {PURPOSE_STATEMENTS.map((_, idx) => (
            <span
              key={idx}
              className={`h-1.5 rounded-full transition-all duration-300 ${
                idx === statementIndex
                  ? 'w-5 bg-[#00F0FF] shadow-[0_0_8px_rgba(0,240,255,0.75)]'
                  : 'w-1.5 bg-white/15'
              }`}
            />
          ))}
        </div>
      </div>

      <div className="mt-3 flex min-h-[3.1rem] items-center font-mono text-sm leading-relaxed text-[#E2F7FF] sm:min-h-[2.75rem] sm:text-[15px]">
        <span className="mr-2.5 select-none text-[#00F0FF]" aria-hidden="true">
          $
        </span>
        <p className="m-0 flex-1 break-words" aria-live="polite">
          <span>{visibleText}</span>
          <span
            aria-hidden="true"
            className="animate-cursor-blink ml-1 inline-block h-[1.05em] w-[0.52em] translate-y-[2px] rounded-[2px] bg-[#00F0FF] shadow-[0_0_12px_rgba(0,240,255,0.9)]"
          />
        </p>
      </div>
    </div>
  );
}
