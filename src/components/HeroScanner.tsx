import { useState, type FormEvent } from 'react';
import { AlertCircle, ArrowRight, Lock, Mail, Search, Shield } from 'lucide-react';
import { validateEmail } from '../utils/breachParser';

interface HeroScannerProps {
  email: string;
  onEmailChange: (value: string) => void;
  onSubmitScan: (email: string) => void;
  onTrySample: () => void;
  isScanning: boolean;
  compact?: boolean;
}

export function HeroScanner({
  email,
  onEmailChange,
  onSubmitScan,
  onTrySample,
  isScanning,
  compact = false,
}: HeroScannerProps) {
  const [isFocused, setIsFocused] = useState(false);
  const [hasInteracted, setHasInteracted] = useState(false);
  const [submitAttempted, setSubmitAttempted] = useState(false);

  const validation = validateEmail(email);
  const showValidationError =
    !validation.valid && (submitAttempted || (hasInteracted && email.trim().length > 0));

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmitAttempted(true);
    const check = validateEmail(email);
    if (!check.valid) {
      return;
    }
    onSubmitScan(check.normalized);
  };

  if (compact) {
    return (
      <section aria-label="Scan another email" className="w-full">
        <form onSubmit={handleSubmit} noValidate>
          <div
            className={`rounded-2xl p-[1.5px] transition-all duration-200 ${
              isFocused
                ? 'focus-glow-ring shadow-[0_0_28px_rgba(0,240,255,0.2)]'
                : 'bg-white/[0.1]'
            }`}
          >
            <div className="flex flex-col gap-3 rounded-[15px] bg-[#0A1020] p-3 sm:flex-row sm:items-center">
              <div className="relative flex-1">
                <label htmlFor="compact-email-input" className="sr-only">
                  Email address to scan
                </label>
                <Mail
                  className="pointer-events-none absolute left-3.5 top-1/2 h-4.5 w-4.5 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  id="compact-email-input"
                  type="email"
                  inputMode="email"
                  autoComplete="off"
                  spellCheck={false}
                  value={email}
                  disabled={isScanning}
                  onFocus={() => setIsFocused(true)}
                  onBlur={() => {
                    setIsFocused(false);
                    setHasInteracted(true);
                  }}
                  onChange={(e) => {
                    onEmailChange(e.target.value);
                    if (submitAttempted) setSubmitAttempted(false);
                  }}
                  placeholder="Scan another email address..."
                  aria-invalid={showValidationError}
                  aria-describedby={showValidationError ? 'compact-email-error' : undefined}
                  className="h-11 w-full rounded-xl bg-white/[0.04] pl-10 pr-4 text-sm text-white placeholder:text-slate-400 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={isScanning}
                className="inline-flex h-11 items-center justify-center gap-2 rounded-xl bg-[#00F0FF] px-5 text-sm font-semibold text-[#060913] transition-colors hover:bg-[#38f4ff] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
                <span>{isScanning ? 'Scanning...' : 'Scan Email'}</span>
              </button>
            </div>
          </div>

          {showValidationError && (
            <p
              id="compact-email-error"
              role="alert"
              className="mt-2 flex items-center gap-1.5 text-xs text-rose-400"
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{validation.error}</span>
            </p>
          )}
        </form>
      </section>
    );
  }

  return (
    <section
      id="scanner-input"
      className="mx-auto flex w-full max-w-4xl flex-col items-center pt-10 pb-12 sm:pt-16 sm:pb-16"
    >
      <p className="mb-4 text-sm font-medium tracking-wide text-[#00F0FF]">
        Live XposedOrNot Exposure Intelligence
      </p>

      <h1 className="max-w-3xl text-center font-display text-4xl font-bold tracking-tight text-white [text-wrap:balance] sm:text-5xl lg:text-[3.5rem] lg:leading-[1.08]">
        Detect exposed credentials before they become account takeovers.
      </h1>

      <p className="mt-5 max-w-2xl text-center text-base leading-relaxed text-slate-300 sm:text-lg">
        Query over 11.7 billion breached records, leaked password strength metrics, and public dark-web pastes directly in volatile browser memory.
      </p>

      {/* Floating Glass Search Card with animated glowing border ring on focus */}
      <div className="mt-9 w-full max-w-2xl">
        <form onSubmit={handleSubmit} noValidate>
          <div
            className={`rounded-2xl p-[1.5px] transition-all duration-200 ${
              isFocused
                ? 'focus-glow-ring shadow-[0_0_42px_rgba(0,240,255,0.22)]'
                : showValidationError
                ? 'bg-rose-500/60 shadow-[0_0_24px_rgba(239,68,68,0.18)]'
                : 'bg-gradient-to-r from-white/15 via-[#00F0FF]/25 to-[#3B82F6]/25'
            }`}
          >
            <div className="rounded-[15px] bg-[#0A1020]/95 p-4 backdrop-blur-xl sm:p-5">
              <label
                htmlFor="hero-email-input"
                className="mb-2 block text-xs font-medium text-slate-300"
              >
                Email address
              </label>

              <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
                <div className="relative flex-1">
                  <Mail
                    className={`pointer-events-none absolute left-4 top-1/2 h-5 w-5 -translate-y-1/2 transition-colors ${
                      isFocused ? 'text-[#00F0FF]' : 'text-slate-400'
                    }`}
                    aria-hidden="true"
                  />
                  <input
                    id="hero-email-input"
                    type="email"
                    inputMode="email"
                    autoComplete="off"
                    spellCheck={false}
                    value={email}
                    disabled={isScanning}
                    onFocus={() => setIsFocused(true)}
                    onBlur={() => {
                      setIsFocused(false);
                      setHasInteracted(true);
                    }}
                    onChange={(e) => {
                      onEmailChange(e.target.value);
                      if (submitAttempted) setSubmitAttempted(false);
                    }}
                    placeholder="name@company.com"
                    aria-invalid={showValidationError}
                    aria-describedby={showValidationError ? 'hero-email-error' : 'hero-privacy-note'}
                    className="h-13 w-full rounded-xl border border-white/[0.08] bg-[#060913]/80 pl-12 pr-4 text-base text-white placeholder:text-slate-500 transition-colors focus:border-[#00F0FF]/50 focus:outline-none"
                  />
                </div>

                <button
                  type="submit"
                  disabled={isScanning}
                  className="inline-flex h-13 items-center justify-center gap-2 rounded-xl bg-[#00F0FF] px-6 text-sm font-semibold text-[#060913] transition-colors hover:bg-[#3df5ff] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <span>{isScanning ? 'Scanning...' : 'Scan Email'}</span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>

              {showValidationError && (
                <p
                  id="hero-email-error"
                  role="alert"
                  className="mt-3 flex items-center gap-2 text-sm text-rose-400"
                >
                  <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{validation.error}</span>
                </p>
              )}

              <div className="mt-4 flex flex-col items-start justify-between gap-3 border-t border-white/[0.07] pt-4 sm:flex-row sm:items-center">
                <button
                  type="button"
                  onClick={onTrySample}
                  disabled={isScanning}
                  className="inline-flex min-h-[36px] items-center gap-2 rounded-lg bg-white/[0.05] px-3 py-1.5 text-xs font-medium text-slate-200 ring-1 ring-white/[0.1] transition-colors hover:bg-white/[0.1] hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] disabled:opacity-50 cursor-pointer"
                >
                  <Shield className="h-3.5 w-3.5 text-[#00F0FF]" aria-hidden="true" />
                  <span>Scan Sample Email (test@example.com)</span>
                </button>

                <p
                  id="hero-privacy-note"
                  className="flex items-center gap-1.5 text-xs text-slate-400"
                >
                  <Lock className="h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden="true" />
                  <span>Volatile memory only · Never stored</span>
                </p>
              </div>
            </div>
          </div>
        </form>
      </div>

      {/* Zero-Storage Privacy & Telemetry Architecture Strip */}
      <div
        id="privacy-model"
        className="mt-14 grid w-full max-w-4xl grid-cols-1 gap-6 border-t border-white/[0.08] pt-10 sm:grid-cols-3"
      >
        <div>
          <h2 className="font-display text-sm font-semibold text-white">
            Zero-Storage Architecture
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            Queried email addresses stay strictly in volatile browser memory—never written to localStorage, cookies, or third-party databases.
          </p>
        </div>

        <div>
          <h2 className="font-display text-sm font-semibold text-white">
            Password Strength Profiling
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            Separates plaintext leaks and weak hashes from strong cryptographic hashes so you can prioritize credential rotation immediately.
          </p>
        </div>

        <div>
          <h2 className="font-display text-sm font-semibold text-white">
            Live XposedOrNot v1 Feed
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            Connects directly to the open-source XposedOrNot REST API for real-time breach timelines, exposed data classes, and paste checks.
          </p>
        </div>
      </div>
    </section>
  );
}
