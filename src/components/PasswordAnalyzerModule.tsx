import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import {
  analyzePasswordLocally,
  generateCsprngPassword,
  generateFortifiedSuggestions,
  type FortifiedSuggestion,
  type GeneratorOptions,
} from '../utils/passwordAnalyzer';
import { computeKeccak512Hex } from '../utils/hashUtils';
import {
  checkPasswordKAnonymity,
  type PasswordBreachCheckResult,
} from '../services/passwordApi';

function getGradePalette(grade: ReturnType<typeof analyzePasswordLocally>['grade']) {
  switch (grade) {
    case 'Compromised':
    case 'Critical':
      return {
        text: 'text-rose-400',
        stroke: '#EF4444',
        border: 'border-rose-500/45',
        bg: 'bg-rose-500/[0.08]',
      };
    case 'Weak':
      return {
        text: 'text-amber-400',
        stroke: '#F59E0B',
        border: 'border-amber-500/40',
        bg: 'bg-amber-500/[0.07]',
      };
    case 'Moderate':
      return {
        text: 'text-[#00F0FF]',
        stroke: '#00F0FF',
        border: 'border-[#00F0FF]/35',
        bg: 'bg-[#00F0FF]/[0.06]',
      };
    default:
      return {
        text: 'text-emerald-400',
        stroke: '#10B981',
        border: 'border-emerald-500/40',
        bg: 'bg-emerald-500/[0.07]',
      };
  }
}

export function PasswordAnalyzerModule() {
  // Strictly volatile RAM state — never stored in localStorage/sessionStorage
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [breachResult, setBreachResult] = useState<PasswordBreachCheckResult | null>(null);
  const [isCheckingBreach, setIsCheckingBreach] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [suggestions, setSuggestions] = useState<FortifiedSuggestion[]>(() =>
    generateFortifiedSuggestions()
  );
  const [genOptions, setGenOptions] = useState<GeneratorOptions>({
    length: 20,
    includeUpper: true,
    includeLower: true,
    includeDigits: true,
    includeSymbols: true,
  });
  const [customGenerated, setCustomGenerated] = useState<string>(() =>
    generateCsprngPassword({
      length: 20,
      includeUpper: true,
      includeLower: true,
      includeDigits: true,
      includeSymbols: true,
    })
  );

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  // Reset previous breach result whenever password changes
  const handlePasswordInput = (next: string) => {
    abortRef.current?.abort();
    setPassword(next);
    setBreachResult(null);
    setIsCheckingBreach(false);
  };

  const keccakPrefix = useMemo(() => {
    if (!password) return '';
    return computeKeccak512Hex(password, 0x01).slice(0, 10);
  }, [password]);

  const analysis = useMemo(
    () =>
      analyzePasswordLocally(
        password,
        breachResult?.status === 'exposed' ? breachResult.count : 0
      ),
    [password, breachResult]
  );

  const runLiveBreachCheck = async (candidate = password) => {
    if (!candidate) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setIsCheckingBreach(true);
    try {
      const res = await checkPasswordKAnonymity(candidate, controller.signal);
      if (!controller.signal.aborted) {
        setBreachResult(res);
      }
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setBreachResult({
          status: 'error',
          keccakPrefix: computeKeccak512Hex(candidate, 0x01).slice(0, 10),
          count: 0,
          message: 'Unable to reach XposedOrNot Password API right now.',
        });
      }
    } finally {
      if (!controller.signal.aborted) {
        setIsCheckingBreach(false);
      }
    }
  };

  const testPreset = (sample: string) => {
    setPassword(sample);
    setShowPassword(true);
    setBreachResult(null);
    void runLiveBreachCheck(sample);
  };

  const handleCopy = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const regenerateCustom = (nextOpts: GeneratorOptions) => {
    setGenOptions(nextOpts);
    setCustomGenerated(generateCsprngPassword(nextOpts));
  };

  const palette = getGradePalette(analysis.grade);
  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (analysis.score / 100) * circumference;

  return (
    <div className="animate-fade-up space-y-6">
      {/* Module Header */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <p className="text-xs font-medium text-emerald-400">
              Zero-Knowledge Keccak-512 k-Anonymity · Local AI Structural Forensics · CSPRNG
            </p>
            <h1 className="mt-1 font-display text-2xl font-bold text-white sm:text-3xl">
              Password Strength Analyzer &amp; Cryptographic Generator
            </h1>
            <p className="mt-1.5 max-w-3xl text-sm text-slate-400">
              Evaluate entropy, GPU cluster crack time, leetspeak/dictionary roots, and keyboard walks locally—then check leaked credential exposure via XposedOrNot k-anonymity sending only the first 10 hex characters of the Keccak-512 hash.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => testPreset('P@ssw0rd2026!')}
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl bg-amber-500/12 px-3.5 py-2 text-xs font-medium text-amber-300 ring-1 ring-amber-500/30 transition-colors hover:bg-amber-500/20 cursor-pointer"
            >
              <span>Test Weak Pattern</span>
            </button>
            <button
              type="button"
              onClick={() => testPreset('123456')}
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl bg-rose-500/12 px-3.5 py-2 text-xs font-medium text-rose-300 ring-1 ring-rose-500/30 transition-colors hover:bg-rose-500/20 cursor-pointer"
            >
              <span>Test Breached Sample</span>
            </button>
          </div>
        </div>
      </section>

      {/* Main Input & Live Score Bento Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: Input + Live k-Anonymity Leak Check */}
        <section className="glass-panel flex flex-col justify-between rounded-2xl p-6 lg:col-span-7">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="password-audit-input"
                className="font-display text-base font-semibold text-white"
              >
                Inspect Password Locally
              </label>
              <span className="font-mono text-xs text-slate-400">
                Volatile RAM only · Never transmitted in plaintext
              </span>
            </div>

            <div className="relative mt-3.5">
              <Lock
                className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                id="password-audit-input"
                type={showPassword ? 'text' : 'password'}
                autoComplete="off"
                spellCheck={false}
                value={password}
                onChange={(e) => handlePasswordInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && password) {
                    e.preventDefault();
                    void runLiveBreachCheck(password);
                  }
                }}
                placeholder="Type or paste a password to analyze structural entropy..."
                className="h-12 w-full rounded-xl border border-white/[0.12] bg-[#04070D]/90 pl-10 pr-12 font-mono text-sm text-white placeholder:text-slate-500 focus:border-emerald-400/60 focus:outline-none"
              />
              <button
                type="button"
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                onClick={() => setShowPassword((prev) => !prev)}
                className="absolute right-2 top-1/2 flex h-9 w-9 -translate-y-1/2 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-white/[0.06] hover:text-white cursor-pointer"
              >
                {showPassword ? (
                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Eye className="h-4 w-4" aria-hidden="true" />
                )}
              </button>
            </div>

            {/* Character Class Coverage Bar */}
            <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              {[
                { label: 'Lowercase (a-z)', active: analysis.hasLower },
                { label: 'Uppercase (A-Z)', active: analysis.hasUpper },
                { label: 'Digits (0-9)', active: analysis.hasDigits },
                { label: 'Symbols (!@#)', active: analysis.hasSymbols },
              ].map((cls) => (
                <div
                  key={cls.label}
                  className={`flex items-center gap-2 rounded-xl px-3 py-2 text-xs ring-1 ${
                    cls.active
                      ? 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30'
                      : 'bg-[#04070D]/60 text-slate-400 ring-white/[0.07]'
                  }`}
                >
                  <CheckCircle2
                    className={`h-3.5 w-3.5 shrink-0 ${
                      cls.active ? 'text-emerald-400' : 'text-slate-600'
                    }`}
                    aria-hidden="true"
                  />
                  <span className="truncate">{cls.label}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Zero-Knowledge k-Anonymity Breach Verification Bar */}
          <div className="mt-5 border-t border-white/[0.08] pt-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <p className="text-xs font-medium text-slate-200">
                  Live XposedOrNot k-Anonymity Breach Check
                </p>
                <p className="mt-0.5 font-mono text-xs text-slate-400 truncate">
                  {keccakPrefix
                    ? `Keccak-512 prefix transmitted: ${keccakPrefix}••••••••••`
                    : 'Enter a password to compute its 10-char Keccak-512 prefix'}
                </p>
              </div>

              <button
                type="button"
                disabled={!password || isCheckingBreach}
                onClick={() => void runLiveBreachCheck(password)}
                className="inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl bg-emerald-400 px-4 py-2 text-xs font-semibold text-[#04070D] transition-colors hover:bg-emerald-300 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{isCheckingBreach ? 'Querying Corpus...' : 'Check Breach Corpus'}</span>
              </button>
            </div>

            {breachResult && (
              <div
                data-testid="password-breach-result"
                data-status={breachResult.status}
                className={`mt-3.5 flex items-start gap-3 rounded-xl border p-3.5 text-xs ${
                  breachResult.status === 'exposed'
                    ? 'border-rose-500/45 bg-rose-500/[0.1] text-rose-200'
                    : breachResult.status === 'safe'
                    ? 'border-emerald-500/40 bg-emerald-500/[0.09] text-emerald-200'
                    : 'border-amber-500/40 bg-amber-500/[0.09] text-amber-200'
                }`}
              >
                {breachResult.status === 'exposed' ? (
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                ) : breachResult.status === 'safe' ? (
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                )}
                <div className="min-w-0">
                  <p className="font-semibold">
                    {breachResult.status === 'exposed'
                      ? `Compromised Password — ${breachResult.count.toLocaleString('en-US')} Exposed Hits`
                      : breachResult.status === 'safe'
                      ? 'Zero Known Leaks Matched'
                      : 'Lookup Notice'}
                  </p>
                  <p className="mt-0.5 opacity-90">{breachResult.message}</p>
                </div>
              </div>
            )}
          </div>
        </section>

        {/* Right: Strength Gauge & GPU Crack Telemetry */}
        <section
          data-testid="password-strength-summary"
          className={`glass-panel flex flex-col justify-between rounded-2xl border p-6 lg:col-span-5 ${
            password ? `${palette.border} ${palette.bg}` : 'border-white/[0.08]'
          }`}
        >
          <div className="flex items-center gap-5">
            <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
              <svg className="h-24 w-24 -rotate-90" viewBox="0 0 92 92" aria-hidden="true">
                <circle
                  cx="46"
                  cy="46"
                  r={radius}
                  fill="none"
                  stroke="rgba(148,163,184,0.16)"
                  strokeWidth="7"
                />
                <circle
                  cx="46"
                  cy="46"
                  r={radius}
                  fill="none"
                  stroke={password ? palette.stroke : '#334155'}
                  strokeWidth="7"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={password ? dashOffset : circumference}
                  className="transition-all duration-300 ease-out"
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="font-mono text-2xl font-bold text-white tabular-nums">
                  {password ? analysis.score : '—'}
                </span>
                <span className="font-mono text-[10px] text-slate-400">/ 100</span>
              </div>
            </div>

            <div className="min-w-0">
              <p className="text-xs text-slate-400">Strength Verdict</p>
              <p
                className={`mt-0.5 font-display text-2xl font-bold ${
                  password ? palette.text : 'text-slate-300'
                }`}
              >
                {password ? analysis.grade : 'Awaiting Input'}
              </p>
              <p className="mt-1 font-mono text-xs text-slate-400 tabular-nums">
                {password
                  ? `${analysis.length} chars · ${analysis.uniqueChars} unique · Pool ${analysis.poolSize}`
                  : 'Real-time entropy & pattern engine ready'}
              </p>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-2 gap-3 border-t border-white/[0.08] pt-4 text-xs">
            <div className="rounded-xl bg-[#04070D]/70 p-3 ring-1 ring-white/[0.07]">
              <p className="text-slate-400">Effective Entropy</p>
              <p className="mt-1 font-mono text-base font-semibold text-white tabular-nums">
                {password ? `${analysis.effectiveEntropyBits} bits` : '0 bits'}
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-slate-500 tabular-nums">
                Shannon: {analysis.shannonBitsPerChar} b/ch
              </p>
            </div>

            <div className="rounded-xl bg-[#04070D]/70 p-3 ring-1 ring-white/[0.07]">
              <p className="text-slate-400">Fast GPU Rig (100B/s)</p>
              <p className="mt-1 font-mono text-sm font-semibold text-white">
                {analysis.gpuCrackTime}
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                Argon2id: {analysis.argon2CrackTime}
              </p>
            </div>
          </div>
        </section>
      </div>

      {/* Structural Pattern Diagnostics & Coaching */}
      {password && (
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
            <h2 className="font-display text-base font-semibold text-white">
              AI Structural Pattern Diagnostics &amp; Hardening Coaching
            </h2>
            <span className="font-mono text-xs text-slate-400">
              {analysis.alerts.length} vulnerability pattern{analysis.alerts.length === 1 ? '' : 's'} flagged
            </span>
          </div>

          {analysis.alerts.length > 0 ? (
            <div className="mt-4 divide-y divide-white/[0.07]">
              {analysis.alerts.map((alert) => (
                <div key={alert.id} className="py-3 first:pt-1 last:pb-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <AlertTriangle
                        className={`h-4 w-4 shrink-0 ${
                          alert.severity === 'critical' ? 'text-rose-400' : 'text-amber-400'
                        }`}
                        aria-hidden="true"
                      />
                      <span className="font-mono text-xs text-slate-400">{alert.category}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <h3 className="text-sm font-semibold text-white">{alert.title}</h3>
                    </div>
                    <span className="font-mono text-xs text-rose-400 tabular-nums">
                      -{alert.penaltyBits} bits
                    </span>
                  </div>
                  <p className="mt-1 pl-6 text-xs leading-relaxed text-slate-300">
                    {alert.detail}
                  </p>
                </div>
              ))}
            </div>
          ) : (
            <div className="mt-4 flex items-center gap-3 rounded-xl bg-emerald-500/[0.08] p-4 text-sm text-emerald-200 ring-1 ring-emerald-500/30">
              <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" aria-hidden="true" />
              <span>
                No dictionary roots, leetspeak substitutions, keyboard walks, predictable years, or sequential runs detected.
              </span>
            </div>
          )}

          {analysis.coachingTips.length > 0 && (
            <div className="mt-4 border-t border-white/[0.07] pt-3.5 text-xs text-slate-300">
              <p className="font-semibold text-white">Actionable Hardening Guidance</p>
              <ul className="mt-1.5 list-disc space-y-1 pl-5 text-slate-400">
                {analysis.coachingTips.map((tip, idx) => (
                  <li key={idx}>{tip}</li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      {/* 3 One-Click CSPRNG Fortified Upgrades */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              <h2 className="font-display text-base font-semibold text-white">
                One-Click CSPRNG Fortified Upgrades
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Generated locally via browser <code className="font-mono text-slate-300">crypto.getRandomValues()</code> with rejection sampling to eliminate modulo bias.
            </p>
          </div>

          <button
            type="button"
            onClick={() => setSuggestions(generateFortifiedSuggestions())}
            className="inline-flex min-h-[38px] items-center gap-2 rounded-xl bg-white/[0.06] px-3.5 py-2 text-xs font-semibold text-slate-200 ring-1 ring-white/[0.12] transition-colors hover:bg-white/[0.12] hover:text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Regenerate All</span>
          </button>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
          {suggestions.map((item) => (
            <article
              key={item.id}
              className="flex flex-col justify-between gap-3 rounded-xl bg-[#04070D]/80 p-4 ring-1 ring-white/[0.08]"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-white">{item.label}</h3>
                  <span className="font-mono text-xs text-emerald-400 tabular-nums shrink-0">
                    ~{item.entropyBits} bits
                  </span>
                </div>
                <p className="mt-0.5 text-[11px] text-slate-400">{item.strategy}</p>
                <p className="mt-3 rounded-lg bg-white/[0.04] px-3 py-2.5 font-mono text-xs text-emerald-200 break-all ring-1 ring-white/[0.06]">
                  {item.value}
                </p>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopy(item.id, item.value)}
                  className="inline-flex min-h-[36px] flex-1 items-center justify-center gap-1.5 rounded-lg bg-emerald-400/15 px-3 py-1.5 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/35 transition-colors hover:bg-emerald-400/25 cursor-pointer"
                >
                  {copiedId === item.id ? (
                    <>
                      <Check className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPassword(item.value);
                    setShowPassword(true);
                    setBreachResult(null);
                  }}
                  className="inline-flex min-h-[36px] items-center justify-center rounded-lg bg-white/[0.05] px-3 py-1.5 text-xs font-medium text-slate-300 ring-1 ring-white/[0.1] transition-colors hover:bg-white/[0.1] hover:text-white cursor-pointer"
                >
                  Audit
                </button>
              </div>
            </article>
          ))}
        </div>

        {/* Custom CSPRNG Key Forge */}
        <div className="mt-5 border-t border-white/[0.08] pt-5">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap items-center gap-4 text-xs">
              <label className="flex items-center gap-2.5 text-slate-300">
                <span>Length:</span>
                <input
                  type="range"
                  min={12}
                  max={40}
                  value={genOptions.length}
                  onChange={(e) =>
                    regenerateCustom({ ...genOptions, length: Number(e.target.value) })
                  }
                  className="accent-emerald-400 cursor-pointer"
                />
                <span className="w-7 font-mono font-semibold text-white tabular-nums">
                  {genOptions.length}
                </span>
              </label>

              {(
                [
                  { key: 'includeUpper', label: 'A-Z' },
                  { key: 'includeLower', label: 'a-z' },
                  { key: 'includeDigits', label: '0-9' },
                  { key: 'includeSymbols', label: 'Symbols' },
                ] as const
              ).map((opt) => (
                <label
                  key={opt.key}
                  className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={genOptions[opt.key]}
                    onChange={(e) =>
                      regenerateCustom({ ...genOptions, [opt.key]: e.target.checked })
                    }
                    className="h-3.5 w-3.5 rounded accent-emerald-400"
                  />
                  <span className="font-mono">{opt.label}</span>
                </label>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <code className="max-w-full rounded-lg bg-[#04070D]/90 px-3 py-2 font-mono text-xs text-slate-100 ring-1 ring-white/[0.1] break-all">
                {customGenerated}
              </code>
              <button
                type="button"
                onClick={() => regenerateCustom(genOptions)}
                aria-label="Generate new custom password"
                className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-white/[0.06] text-slate-200 ring-1 ring-white/[0.12] hover:bg-white/[0.12] cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => void handleCopy('custom-gen', customGenerated)}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg bg-[#00F0FF] px-3.5 py-1.5 text-xs font-semibold text-[#04070D] hover:bg-[#3df5ff] cursor-pointer"
              >
                {copiedId === 'custom-gen' ? (
                  <>
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copy Key</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
