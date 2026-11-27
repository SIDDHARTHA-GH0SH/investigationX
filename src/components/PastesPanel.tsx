import { AlertTriangle, FileText } from 'lucide-react';
import type { PasteItem } from '../types/breach';
import { formatCompactNumber } from '../utils/breachParser';

interface PastesPanelProps {
  pastesCount: number;
  summaryDomain: string;
  summaryTimestamp: string;
  pastes: PasteItem[];
}

export function PastesPanel({
  pastesCount,
  summaryDomain,
  summaryTimestamp,
  pastes,
}: PastesPanelProps) {
  if (pastesCount <= 0 && pastes.length === 0) {
    return null;
  }

  return (
    <section
      aria-label="Dark web and public pastes exposure"
      className="glass-panel rounded-2xl border-amber-500/30 p-6"
    >
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2.5">
          <AlertTriangle className="h-4.5 w-4.5 text-amber-400 shrink-0" aria-hidden="true" />
          <h2 className="font-display text-base font-semibold text-white">
            Public Pastes &amp; Dark-Web Dumps ({pastesCount})
          </h2>
        </div>

        {(summaryDomain || summaryTimestamp) && (
          <p className="font-mono text-xs text-slate-400">
            {[summaryDomain, summaryTimestamp].filter(Boolean).join(' · ')}
          </p>
        )}
      </div>

      <p className="mt-2 text-sm text-slate-300">
        This email address was spotted in public paste dumps often circulated on credential-stuffing forums. Treat any reused passwords associated with this address as compromised.
      </p>

      {pastes.length > 0 && (
        <div className="mt-4 divide-y divide-white/[0.07] border-t border-white/[0.07]">
          {pastes.slice(0, 8).map((paste) => (
            <div
              key={paste.id}
              className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
            >
              <div className="flex items-center gap-2 text-slate-200">
                <FileText className="h-3.5 w-3.5 text-amber-400 shrink-0" aria-hidden="true" />
                <span className="font-medium">{paste.source}</span>
              </div>
              <div className="flex items-center gap-3 font-mono text-slate-400 tabular-nums">
                <span>{paste.date}</span>
                {paste.recordsCount > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>{formatCompactNumber(paste.recordsCount)} records</span>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
