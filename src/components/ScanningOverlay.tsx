import { useEffect, useState } from 'react';
import { Shield } from 'lucide-react';

interface ScanningOverlayProps {
  email: string;
}

const SCAN_MESSAGES = [
  'Querying 11.7B+ exposed records...',
  'Analyzing dark web pastes...',
  'Calculating password risk score...',
  'Mapping breach timeline and compromised data classes...',
];

export function ScanningOverlay({ email }: ScanningOverlayProps) {
  const [messageIndex, setMessageIndex] = useState(0);

  useEffect(() => {
    const interval = setInterval(() => {
      setMessageIndex((prev) => (prev + 1) % SCAN_MESSAGES.length);
    }, 650);
    return () => clearInterval(interval);
  }, []);

  return (
    <section
      aria-live="polite"
      aria-busy="true"
      className="animate-fade-up mx-auto my-8 flex w-full max-w-2xl flex-col items-center rounded-2xl glass-panel px-6 py-12 text-center relative overflow-hidden"
    >
      {/* Subtle vertical laser scan beam */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-28 bg-gradient-to-b from-transparent via-[#00F0FF]/12 to-transparent animate-laser-scan"
      />

      {/* Radar sweep graphic */}
      <div className="relative flex h-32 w-32 items-center justify-center">
        <svg
          viewBox="0 0 128 128"
          className="absolute inset-0 h-full w-full"
          aria-hidden="true"
        >
          <circle
            cx="64"
            cy="64"
            r="60"
            fill="none"
            stroke="rgba(0, 240, 255, 0.16)"
            strokeWidth="1"
          />
          <circle
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke="rgba(0, 240, 255, 0.22)"
            strokeWidth="1"
            strokeDasharray="4 4"
          />
          <circle
            cx="64"
            cy="64"
            r="24"
            fill="none"
            stroke="rgba(59, 130, 246, 0.3)"
            strokeWidth="1"
          />
          <line x1="64" y1="4" x2="64" y2="124" stroke="rgba(148, 163, 184, 0.12)" strokeWidth="1" />
          <line x1="4" y1="64" x2="124" y2="64" stroke="rgba(148, 163, 184, 0.12)" strokeWidth="1" />
        </svg>

        {/* Rotating radar cone */}
        <div
          aria-hidden="true"
          className="absolute inset-1 rounded-full animate-radar-spin"
          style={{
            background:
              'conic-gradient(from 0deg, rgba(0, 240, 255, 0.38) 0deg, rgba(0, 240, 255, 0.04) 68deg, transparent 92deg)',
          }}
        />

        <div className="relative flex h-12 w-12 items-center justify-center rounded-full bg-[#060913] ring-1 ring-[#00F0FF]/45 shadow-[0_0_24px_rgba(0,240,255,0.28)]">
          <Shield className="h-5 w-5 text-[#00F0FF]" aria-hidden="true" />
        </div>
      </div>

      <h2 className="mt-7 font-display text-xl font-semibold text-white">
        Scanning identity exposure
      </h2>
      <p className="mt-1.5 font-mono text-xs text-slate-400 break-all">
        {email}
      </p>

      <div className="mt-5 h-6 flex items-center justify-center">
        <p className="text-sm font-medium text-[#00F0FF]">
          {SCAN_MESSAGES[messageIndex]}
        </p>
      </div>

      {/* Progress steps indicator */}
      <div className="mt-6 flex items-center gap-2" aria-hidden="true">
        {SCAN_MESSAGES.map((_, idx) => (
          <span
            key={idx}
            className={`h-1 rounded-full transition-all duration-300 ${
              idx === messageIndex
                ? 'w-8 bg-[#00F0FF]'
                : idx < messageIndex
                ? 'w-3 bg-[#3B82F6]'
                : 'w-3 bg-white/15'
            }`}
          />
        ))}
      </div>
    </section>
  );
}
