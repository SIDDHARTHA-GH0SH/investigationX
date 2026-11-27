import { AlertTriangle, Database, FileWarning, KeyRound, ShieldAlert } from 'lucide-react';
import type { ScanReport } from '../types/breach';
import { formatCompactNumber } from '../utils/breachParser';
import { AnimatedCounter } from './AnimatedCounter';
import { RiskGauge } from './RiskGauge';

interface ThreatSummaryBannerProps {
  report: ScanReport;
}

export function ThreatSummaryBanner({ report }: ThreatSummaryBannerProps) {
  const { passwordStrength } = report;
  const criticalPwdCount = passwordStrength.plainText + passwordStrength.easyToCrack;
  const pwdTotal =
    passwordStrength.plainText +
    passwordStrength.easyToCrack +
    passwordStrength.strongHash +
    passwordStrength.unknown;

  const passwordRiskSummary =
    criticalPwdCount > 0
      ? {
          label: 'High Risk',
          detail: `${passwordStrength.plainText} plaintext · ${passwordStrength.easyToCrack} easy-to-crack`,
          tone: 'text-rose-400',
        }
      : passwordStrength.strongHash > 0
      ? {
          label: 'Moderate',
          detail: `${passwordStrength.strongHash} strongly hashed`,
          tone: 'text-amber-400',
        }
      : {
          label: 'Unconfirmed',
          detail: `${passwordStrength.unknown} unknown storage`,
          tone: 'text-slate-300',
        };

  const pctPlain = pwdTotal > 0 ? (passwordStrength.plainText / pwdTotal) * 100 : 0;
  const pctEasy = pwdTotal > 0 ? (passwordStrength.easyToCrack / pwdTotal) * 100 : 0;
  const pctStrong = pwdTotal > 0 ? (passwordStrength.strongHash / pwdTotal) * 100 : 0;
  const pctUnknown = pwdTotal > 0 ? (passwordStrength.unknown / pwdTotal) * 100 : 0;

  return (
    <section aria-label="Threat summary" className="space-y-4">
      {/* Header strip showing scanned identity & mode */}
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-rose-400">
            <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>Exposure Detected</span>
          </span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span className="font-mono text-sm text-white break-all">{report.email}</span>
        </div>

        <p className="text-xs text-slate-400">
          {report.sourceMode === 'quick-check'
            ? 'Retrieved via XposedOrNot Quick-Check Fallback'
            : 'Live XposedOrNot Analytics Telemetry · Volatile Memory Only'}
        </p>
      </div>

      {/* Bento Top Row: Risk Gauge + 4 KPI Tiles */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Risk Score Gauge Cell */}
        <div className="glass-panel rounded-2xl p-6 lg:col-span-5 flex items-center">
          <RiskGauge score={report.riskScore} label={report.riskLabel} />
        </div>

        {/* 4 KPI Counters Grid */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-7">
          {/* KPI 1: Total Breaches Found */}
          <div className="glass-panel rounded-2xl p-5 flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-400">Total Breaches Found</span>
              <AlertTriangle className="h-4 w-4 text-rose-400" aria-hidden="true" />
            </div>
            <div className="mt-3">
              <AnimatedCounter
                value={report.totalBreaches}
                className="text-3xl font-bold text-white"
              />
              <p className="mt-1 text-xs text-slate-400">
                Indexed compromised platforms
              </p>
            </div>
          </div>

          {/* KPI 2: Exposed Records Count */}
          <div className="glass-panel rounded-2xl p-5 flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-400">Exposed Records Count</span>
              <Database className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
            </div>
            <div className="mt-3">
              <AnimatedCounter
                value={report.totalExposedRecords}
                formatter={formatCompactNumber}
                className="text-3xl font-bold text-white"
              />
              <p className="mt-1 text-xs text-slate-400">
                Aggregate records across affected breaches
              </p>
            </div>
          </div>

          {/* KPI 3: Public Pastes Count */}
          <div className="glass-panel rounded-2xl p-5 flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-400">Public Pastes Count</span>
              <FileWarning
                className={`h-4 w-4 ${report.pastesCount > 0 ? 'text-amber-400' : 'text-emerald-400'}`}
                aria-hidden="true"
              />
            </div>
            <div className="mt-3">
              <AnimatedCounter
                value={report.pastesCount}
                className={`text-3xl font-bold ${report.pastesCount > 0 ? 'text-amber-400' : 'text-white'}`}
              />
              <p className="mt-1 text-xs text-slate-400">
                {report.pastesCount > 0
                  ? 'Appearances in dark-web / pastebin dumps'
                  : 'No public paste dumps recorded'}
              </p>
            </div>
          </div>

          {/* KPI 4: Password Exposure Risk */}
          <div className="glass-panel rounded-2xl p-5 flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-400">Password Exposure Risk</span>
              <KeyRound className={`h-4 w-4 ${passwordRiskSummary.tone}`} aria-hidden="true" />
            </div>
            <div className="mt-3">
              <p className={`font-display text-2xl font-bold ${passwordRiskSummary.tone}`}>
                {passwordRiskSummary.label}
              </p>
              <p className="mt-1 font-mono text-xs text-slate-400 tabular-nums">
                {passwordRiskSummary.detail}
              </p>
              {pwdTotal > 0 && (
                <div
                  className="mt-3 flex h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]"
                  role="img"
                  aria-label={`Password breakdown: ${passwordStrength.plainText} plaintext, ${passwordStrength.easyToCrack} easy to crack, ${passwordStrength.strongHash} strong hash, ${passwordStrength.unknown} unknown`}
                >
                  {pctPlain > 0 && (
                    <div style={{ width: `${pctPlain}%` }} className="bg-rose-500" />
                  )}
                  {pctEasy > 0 && (
                    <div style={{ width: `${pctEasy}%` }} className="bg-amber-500" />
                  )}
                  {pctStrong > 0 && (
                    <div style={{ width: `${pctStrong}%` }} className="bg-[#3B82F6]" />
                  )}
                  {pctUnknown > 0 && (
                    <div style={{ width: `${pctUnknown}%` }} className="bg-slate-600" />
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
