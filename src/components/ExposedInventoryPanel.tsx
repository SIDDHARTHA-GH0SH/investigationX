import { Building2, Fingerprint } from 'lucide-react';
import type { BreachItem } from '../types/breach';

interface ExposedInventoryPanelProps {
  breaches: BreachItem[];
}

interface InventoryCategory {
  id: string;
  label: string;
  severity: 'critical' | 'warn' | 'info';
  keywords: string[];
}

const INVENTORY_CATEGORIES: InventoryCategory[] = [
  {
    id: 'passwords',
    label: 'Passwords / Credentials',
    severity: 'critical',
    keywords: ['password', 'pass', 'credential', 'pin'],
  },
  {
    id: 'phone',
    label: 'Phone Numbers',
    severity: 'warn',
    keywords: ['phone', 'mobile', 'sms'],
  },
  {
    id: 'address',
    label: 'Physical Addresses & Locations',
    severity: 'warn',
    keywords: ['physical address', 'mailing address', 'home address', 'geographic', 'postal', 'zip code'],
  },
  {
    id: 'ip',
    label: 'IP Addresses & Device Metadata',
    severity: 'warn',
    keywords: ['ip address', 'ip_address', 'device', 'browser'],
  },
  {
    id: 'names',
    label: 'Full Names & Usernames',
    severity: 'info',
    keywords: ['name', 'username'],
  },
  {
    id: 'dob',
    label: 'Dates of Birth & Identity IDs',
    severity: 'critical',
    keywords: ['birth', 'dob', 'ssn', 'government', 'passport', 'credit'],
  },
];

export function ExposedInventoryPanel({ breaches }: ExposedInventoryPanelProps) {
  if (breaches.length === 0) return null;

  // Build Exposed Personal Data Inventory mapping each category -> platforms
  const inventoryRows = INVENTORY_CATEGORIES.map((cat) => {
    const matchedPlatforms: string[] = [];
    for (const b of breaches) {
      const joined = b.exposedData.join(' ').toLowerCase();
      if (cat.keywords.some((kw) => joined.includes(kw))) {
        matchedPlatforms.push(b.name);
      }
    }
    return {
      ...cat,
      platforms: matchedPlatforms,
    };
  }).filter((row) => row.platforms.length > 0);

  // Build Platform Industry Breakdown from exact breach industry metadata
  const industryCounts = new Map<string, number>();
  for (const b of breaches) {
    const ind = b.industry && b.industry !== 'Unspecified' ? b.industry : 'Other / Unclassified';
    industryCounts.set(ind, (industryCounts.get(ind) ?? 0) + 1);
  }
  const topIndustries = Array.from(industryCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 7);
  const maxInd = topIndustries[0]?.[1] ?? 1;

  return (
    <section
      aria-label="Exposed personal data inventory and industry distribution"
      className="grid grid-cols-1 gap-4 lg:grid-cols-12 items-stretch"
    >
      {/* Left: Exposed Personal Data Inventory */}
      <div className="glass-panel min-w-0 overflow-hidden rounded-2xl p-6 lg:col-span-7 flex flex-col">
        <div className="flex items-center gap-2">
          <Fingerprint className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
          <h2 className="font-display text-base font-semibold text-white">
            Exposed Personal Data Inventory
          </h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Direct attribution of sensitive identity fields leaked across indexed breach incidents.
        </p>

        {inventoryRows.length === 0 ? (
          <p className="mt-4 text-xs text-slate-400">
            Granular attribute attribution is unavailable for this breach record set.
          </p>
        ) : (
          <div className="mt-4 divide-y divide-white/[0.07]">
            {inventoryRows.map((row) => (
              <div
                key={row.id}
                className="flex flex-col gap-1.5 py-3 first:pt-1 last:pb-0 sm:flex-row sm:items-baseline sm:justify-between"
              >
                <div className="min-w-0">
                  <span
                    className={`text-xs font-semibold ${
                      row.severity === 'critical'
                        ? 'text-rose-400'
                        : row.severity === 'warn'
                        ? 'text-amber-300'
                        : 'text-slate-200'
                    }`}
                  >
                    {row.label}
                  </span>
                  <p className="mt-0.5 text-xs text-slate-400 truncate">
                    {row.platforms.slice(0, 5).join(', ')}
                    {row.platforms.length > 5
                      ? ` +${row.platforms.length - 5} more`
                      : ''}
                  </p>
                </div>

                <span className="font-mono text-xs text-slate-300 tabular-nums shrink-0">
                  {row.platforms.length}{' '}
                  {row.platforms.length === 1 ? 'platform' : 'platforms'}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Right: Platform Industry Breakdown */}
      <div className="glass-panel min-w-0 overflow-hidden rounded-2xl p-6 lg:col-span-5 flex flex-col">
        <div className="flex items-center gap-2">
          <Building2 className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
          <h2 className="font-display text-base font-semibold text-white">
            Compromised Platform Sectors
          </h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Industry distribution across all {breaches.length} matched breach incidents.
        </p>

        <div className="mt-4 space-y-3 flex-1">
          {topIndustries.map(([industry, count]) => {
            const pct = Math.max(6, Math.round((count / maxInd) * 100));
            return (
              <div key={industry}>
                <div className="flex items-center justify-between gap-3 text-xs">
                  <span className="truncate font-medium text-slate-200">{industry}</span>
                  <span className="font-mono text-slate-400 tabular-nums shrink-0">
                    {count}
                  </span>
                </div>
                <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07]">
                  <div
                    style={{ width: `${pct}%` }}
                    className="animate-bar-grow h-full rounded-full bg-gradient-to-r from-[#3B82F6] to-[#00F0FF]"
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
