import { Activity, CheckCircle2, Info, RefreshCw, Shield, X } from 'lucide-react';
import type { VtEngineStatus } from '../services/virusTotalClient';

interface VtQuotaPopoverProps {
  isOpen: boolean;
  status: VtEngineStatus;
  onRefreshStatus: () => void;
  onClose: () => void;
}

export function VtQuotaPopover({
  isOpen,
  status,
  onRefreshStatus,
  onClose,
}: VtQuotaPopoverProps) {
  if (!isOpen) return null;

  const { configured, quota } = status;
  const usedInMinute = Math.max(0, quota.perMinuteLimit - quota.remainingInMinute);
  const minutePct = Math.min(100, (usedInMinute / Math.max(1, quota.perMinuteLimit)) * 100);
  const dailyPct = Math.min(100, (quota.dailyUsed / Math.max(1, quota.dailyLimit)) * 100);

  return (
    <div className="border-b border-white/[0.08] bg-[#070B16]/96 backdrop-blur-2xl">
      <div className="mx-auto max-w-[1280px] px-4 py-4 sm:px-6 lg:px-8">
        <div className="glass-panel rounded-2xl border-[#00F0FF]/25 p-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                <h2 className="font-display text-sm font-semibold text-white">
                  VirusTotal API v3 Server Proxy &amp; Free-Tier Rate Protection
                </h2>
              </div>
              <p className="mt-1 max-w-2xl text-xs text-slate-400">
                Requests route through the secure server-side <code className="font-mono text-slate-300">/api/vt/*</code> proxy so API credentials never enter browser storage and CORS restrictions are avoided automatically.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onRefreshStatus}
                className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg bg-white/[0.05] px-3 py-1.5 text-xs font-medium text-slate-200 ring-1 ring-white/[0.1] transition-colors hover:bg-white/[0.1] cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Refresh</span>
              </button>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close VirusTotal engine status panel"
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-white/[0.08] hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-3">
            {/* Connection State */}
            <div className="rounded-xl border border-white/[0.08] bg-[#050811]/75 p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                Server Secret Status
              </p>
              {configured ? (
                <div className="mt-2 flex items-start gap-2">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                  <div>
                    <p className="text-xs font-semibold text-emerald-300">
                      VirusTotal v3 Proxy Connected
                    </p>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      Live 70+ security vendor consensus enabled for URLs, domains, IPs, file hashes, and sandbox uploads.
                    </p>
                  </div>
                </div>
              ) : (
                <div className="mt-2 flex items-start gap-2">
                  <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                  <div>
                    <p className="text-xs font-semibold text-amber-300">
                      Local Forensic Fallback Active
                    </p>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      Set <code className="font-mono text-amber-200">VIRUSTOTAL_API_KEY</code> in AI Studio{' '}
                      <strong className="text-slate-200">Settings &rarr; Secrets</strong> to unlock live 70+ vendor telemetry.
                    </p>
                  </div>
                </div>
              )}
            </div>

            {/* Per-Minute Sliding Window */}
            <div className="rounded-xl border border-white/[0.08] bg-[#050811]/75 p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Minute Window (4 req/min)
                </span>
                <span className="font-mono font-semibold tabular-nums text-[#00F0FF]">
                  {quota.remainingInMinute}/{quota.perMinuteLimit} left
                </span>
              </div>
              <div className="mt-2.5 h-2 overflow-hidden rounded-full bg-white/[0.07]">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    quota.remainingInMinute === 0
                      ? 'bg-rose-500'
                      : quota.remainingInMinute === 1
                      ? 'bg-amber-400'
                      : 'bg-[#00F0FF]'
                  }`}
                  style={{ width: `${minutePct}%` }}
                />
              </div>
              <p className="mt-2 text-[11px] text-slate-400">
                {quota.resetInSec > 0
                  ? `Cooldown active — next request slot opens in ${quota.resetInSec}s.`
                  : 'Instant cached lookups consume 1 request; hash-first checks preserve quota.'}
              </p>
            </div>

            {/* Daily Quota */}
            <div className="rounded-xl border border-white/[0.08] bg-[#050811]/75 p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Daily Free-Tier Quota
                </span>
                <span className="font-mono font-semibold tabular-nums text-emerald-300">
                  {quota.dailyUsed}/{quota.dailyLimit} used
                </span>
              </div>
              <div className="mt-2.5 h-2 overflow-hidden rounded-full bg-white/[0.07]">
                <div
                  className="h-full rounded-full bg-emerald-400 transition-all duration-300"
                  style={{ width: `${dailyPct}%` }}
                />
              </div>
              <p className="mt-2 flex items-center gap-1.5 text-[11px] text-slate-400">
                <Shield className="h-3 w-3 shrink-0 text-emerald-400" aria-hidden="true" />
                <span>Local binary heuristics &amp; Google DoH always run without quota limits.</span>
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
