import { CheckCircle2, KeyRound, Lock, RefreshCw, ShieldCheck } from 'lucide-react';
import type { ScanReport } from '../types/breach';

interface SafeResultViewProps {
  report: ScanReport;
  onScanAnother: () => void;
  onTrySample: () => void;
}

const HYGIENE_CHECKLIST = [
  {
    title: 'Keep unique passwords everywhere',
    detail: 'Use a password manager to generate 16+ character credentials so a future single-site breach cannot cascade.',
    icon: KeyRound,
  },
  {
    title: 'Prefer passkeys or authenticator 2FA',
    detail: 'Hardware passkeys and TOTP authenticator apps neutralize credential-stuffing and SMS-interception attacks.',
    icon: Lock,
  },
  {
    title: 'Re-check periodically',
    detail: 'New corporate and third-party dumps surface continuously; periodic checks catch silent exposures early.',
    icon: RefreshCw,
  },
];

export function SafeResultView({
  report,
  onScanAnother,
  onTrySample,
}: SafeResultViewProps) {
  return (
    <section
      aria-label="Safe scan result"
      className="animate-fade-up space-y-6"
    >
      <div className="relative overflow-hidden rounded-2xl glass-panel border-emerald-500/30 p-6 sm:p-10">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-24 right-0 h-72 w-72 rounded-full bg-emerald-500/12 blur-3xl"
        />

        <div className="relative flex flex-col items-start gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-5">
            <div className="flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/40 shadow-[0_0_32px_rgba(16,185,129,0.22)]">
              <ShieldCheck className="h-9 w-9" aria-hidden="true" />
            </div>

            <div>
              <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-emerald-400">
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                <span>Safe · Zero Breaches Found</span>
              </div>
              <h2 className="mt-1.5 font-display text-2xl font-bold text-white sm:text-3xl">
                No known exposures detected
              </h2>
              <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-300">
                <span className="font-mono text-white">{report.email}</span> did not appear in any indexed XposedOrNot data breaches or public paste dumps.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onScanAnother}
              className="min-h-[42px] rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[#04130d] transition-colors hover:bg-emerald-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400 whitespace-nowrap cursor-pointer"
            >
              Scan Another Email
            </button>
            <button
              type="button"
              onClick={onTrySample}
              className="min-h-[42px] rounded-xl bg-white/[0.06] px-4 py-2.5 text-sm font-medium text-slate-200 ring-1 ring-white/[0.12] transition-colors hover:bg-white/[0.12] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] whitespace-nowrap cursor-pointer"
            >
              Preview Breached Demo
            </button>
          </div>
        </div>

        {/* Clean 4-column zero-exposure summary strip */}
        <div className="mt-8 grid grid-cols-2 gap-4 border-t border-white/[0.08] pt-6 sm:grid-cols-4">
          <div>
            <p className="text-xs text-slate-400">Risk Score</p>
            <p className="mt-1 font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
              0 / 100
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Breaches Found</p>
            <p className="mt-1 font-mono text-2xl font-semibold text-white tabular-nums">
              0
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Public Pastes</p>
            <p className="mt-1 font-mono text-2xl font-semibold text-white tabular-nums">
              0
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Password Exposure</p>
            <p className="mt-1 text-base font-semibold text-emerald-400">
              None Detected
            </p>
          </div>
        </div>
      </div>

      {/* Proactive security checklist */}
      <div className="rounded-2xl glass-panel p-6 sm:p-8">
        <h3 className="font-display text-lg font-semibold text-white">
          Keep this account protected
        </h3>
        <div className="mt-5 grid grid-cols-1 gap-6 md:grid-cols-3">
          {HYGIENE_CHECKLIST.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.title} className="space-y-2">
                <div className="flex items-center gap-2.5 text-sm font-semibold text-white">
                  <Icon className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
                  <span>{item.title}</span>
                </div>
                <p className="text-sm leading-relaxed text-slate-400">{item.detail}</p>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
