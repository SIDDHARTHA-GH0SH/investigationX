import { useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ExternalLink,
  KeyRound,
  ShieldAlert,
} from 'lucide-react';
import type { BreachItem } from '../types/breach';
import {
  formatCompactNumber,
  getRemediationSteps,
  isPasswordDataClass,
  isSensitiveDataClass,
} from '../utils/breachParser';

interface BreachCardProps {
  breach: BreachItem;
}

function getInitials(name: string): string {
  const words = name.replace(/[^a-zA-Z0-9\s]/g, ' ').trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return 'BR';
  if (words.length === 1) return words[0].slice(0, 2).toUpperCase();
  return `${words[0][0]}${words[1][0]}`.toUpperCase();
}

function getPasswordRiskBadge(risk: BreachItem['passwordRisk']) {
  switch (risk) {
    case 'plaintext':
      return { label: 'Plaintext Password', className: 'text-rose-400' };
    case 'easytocrack':
      return { label: 'Weak Hash', className: 'text-amber-400' };
    case 'hardtocrack':
      return { label: 'Strong Hash', className: 'text-sky-400' };
    default:
      return { label: 'Unknown Hash', className: 'text-slate-400' };
  }
}

export function BreachCard({ breach }: BreachCardProps) {
  const [logoFailed, setLogoFailed] = useState(false);
  const [isExpanded, setIsExpanded] = useState(false);

  const remediationSteps = getRemediationSteps(breach);
  const passwordRiskMeta = getPasswordRiskBadge(breach.passwordRisk);
  const showLogo = Boolean(breach.logo) && !logoFailed;

  return (
    <article className="glass-panel glass-panel-hover flex flex-col justify-between rounded-2xl p-5">
      <div>
        {/* Card Header: Logo / Fallback Monogram + Name + Domain + Industry */}
        <div className="flex items-start gap-3.5">
          <div
            className={`flex h-12 w-12 shrink-0 items-center justify-center overflow-hidden rounded-xl ${
              showLogo
                ? 'bg-slate-100/95 p-1.5 ring-1 ring-white/25'
                : 'bg-white/[0.06] ring-1 ring-white/[0.12]'
            }`}
          >
            {showLogo ? (
              <img
                src={breach.logo}
                alt={`${breach.name} logo`}
                referrerPolicy="no-referrer"
                loading="lazy"
                onError={() => setLogoFailed(true)}
                className="h-full w-full object-contain"
              />
            ) : (
              <span
                aria-hidden="true"
                className="font-display text-sm font-bold tracking-wide text-[#00F0FF]"
              >
                {getInitials(breach.name)}
              </span>
            )}
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-display text-base font-semibold text-white truncate">
                {breach.name}
              </h3>
              {breach.verified && (
                <span
                  title="Verified breach incident"
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-400 shrink-0"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Verified</span>
                </span>
              )}
            </div>

            <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-400">
              {breach.domain && (
                <span className="truncate max-w-[160px] text-slate-300">{breach.domain}</span>
              )}
              {breach.domain && <span aria-hidden="true">·</span>}
              <span className="truncate">{breach.industry}</span>
            </div>
          </div>
        </div>

        {/* Breach Year & Affected Users Metadata Row */}
        <div className="mt-4 flex items-center justify-between gap-3 border-y border-white/[0.07] py-2.5 text-xs">
          <div>
            <span className="text-slate-400">Breach Year </span>
            <span className="font-mono font-medium text-white tabular-nums">
              {breach.dateLabel}
            </span>
          </div>
          <div className="text-right">
            <span className="font-mono font-semibold text-slate-100 tabular-nums">
              {breach.recordsCount > 0
                ? `${formatCompactNumber(breach.recordsCount)} records`
                : 'Undisclosed size'}
            </span>
          </div>
        </div>

        {/* Compromised Data Tags (Passwords highlighted in glowing crimson) */}
        <div className="mt-4">
          <p className="text-[11px] font-medium text-slate-400">Compromised Data</p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {breach.exposedData.length === 0 ? (
              <span className="text-xs text-slate-400">Email address exposure</span>
            ) : (
              breach.exposedData.map((tag) => {
                const isPwd = isPasswordDataClass(tag);
                const isSensitive = !isPwd && isSensitiveDataClass(tag);
                return (
                  <span
                    key={tag}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium ${
                      isPwd
                        ? 'bg-rose-500/18 text-rose-300 ring-1 ring-rose-500/55 shadow-[0_0_12px_rgba(239,68,68,0.32)]'
                        : isSensitive
                        ? 'bg-amber-500/12 text-amber-300 ring-1 ring-amber-500/30'
                        : 'bg-white/[0.05] text-slate-300 ring-1 ring-white/[0.09]'
                    }`}
                  >
                    {isPwd && <KeyRound className="h-3 w-3 shrink-0" aria-hidden="true" />}
                    <span>{tag}</span>
                  </span>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* Expandable Incident Details & Remediation Drawer */}
      <div className="mt-5 pt-3 border-t border-white/[0.07]">
        <button
          type="button"
          onClick={() => setIsExpanded((prev) => !prev)}
          aria-expanded={isExpanded}
          aria-label={`${isExpanded ? 'Hide' : 'View'} incident details and remediation for ${breach.name}`}
          className="flex min-h-[38px] w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-xs font-medium text-[#00F0FF] transition-colors hover:bg-white/[0.04] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] cursor-pointer"
        >
          <span>View Incident Details &amp; Remediation</span>
          <ChevronDown
            className={`h-4 w-4 shrink-0 transition-transform duration-200 ${
              isExpanded ? 'rotate-180' : ''
            }`}
            aria-hidden="true"
          />
        </button>

        {isExpanded && (
          <div className="animate-fade-up mt-3 space-y-3.5 rounded-xl bg-[#060913]/75 p-4 ring-1 ring-white/[0.07]">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-medium text-slate-300">Incident Summary</span>
              <span className={`font-mono text-[11px] font-medium ${passwordRiskMeta.className}`}>
                {passwordRiskMeta.label}
              </span>
            </div>

            <p className="text-xs leading-relaxed text-slate-300">
              {breach.details}
            </p>

            <div className="border-t border-white/[0.07] pt-3">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-white">
                <ShieldAlert className="h-3.5 w-3.5 text-[#00F0FF]" aria-hidden="true" />
                <span>Recommended Remediation</span>
              </div>
              <ul className="mt-2 space-y-1.5 text-xs leading-relaxed text-slate-300">
                {remediationSteps.map((step, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-[#00F0FF]" aria-hidden="true" />
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>

            {breach.references && breach.references.startsWith('http') && (
              <div className="pt-1">
                <a
                  href={breach.references}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[#00F0FF] hover:underline"
                >
                  <span>Source disclosure report</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </a>
              </div>
            )}
          </div>
        )}
      </div>
    </article>
  );
}
