import { useMemo, useState } from 'react';
import { ArrowDownWideNarrow, Search, X } from 'lucide-react';
import type { BreachFilterMode, BreachItem, BreachSortMode } from '../types/breach';
import { filterAndSortBreaches } from '../utils/breachParser';
import { BreachCard } from './BreachCard';

interface BreachGridSectionProps {
  breaches: BreachItem[];
  selectedDataClass: string | null;
  onClearDataClass: () => void;
}

const INITIAL_PAGE_SIZE = 24;

export function BreachGridSection({
  breaches,
  selectedDataClass,
  onClearDataClass,
}: BreachGridSectionProps) {
  const [filter, setFilter] = useState<BreachFilterMode>('all');
  const [sort, setSort] = useState<BreachSortMode>('newest');
  const [searchQuery, setSearchQuery] = useState('');
  const [visibleCount, setVisibleCount] = useState(INITIAL_PAGE_SIZE);

  const counts = useMemo(() => {
    const recentThreshold = new Date().getFullYear() - 2;
    return {
      all: breaches.length,
      password: breaches.filter((b) => b.hasPasswordExposure).length,
      recent: breaches.filter((b) => b.year !== null && b.year >= recentThreshold).length,
    };
  }, [breaches]);

  const filteredBreaches = useMemo(
    () =>
      filterAndSortBreaches(breaches, {
        filter,
        sort,
        searchQuery,
        selectedDataClass,
      }),
    [breaches, filter, sort, searchQuery, selectedDataClass]
  );

  const displayedBreaches = filteredBreaches.slice(0, visibleCount);
  const remainingCount = Math.max(0, filteredBreaches.length - displayedBreaches.length);

  const handleFilterChange = (nextFilter: BreachFilterMode) => {
    setFilter(nextFilter);
    setVisibleCount(INITIAL_PAGE_SIZE);
  };

  const resetAllFilters = () => {
    setFilter('all');
    setSearchQuery('');
    onClearDataClass();
    setVisibleCount(INITIAL_PAGE_SIZE);
  };

  return (
    <section aria-label="Breached applications and websites" className="space-y-5">
      {/* Toolbar Header */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h2 className="font-display text-xl font-bold text-white">
            Breached Apps &amp; Websites
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Showing{' '}
            <span className="font-mono font-medium text-white tabular-nums">
              {filteredBreaches.length}
            </span>{' '}
            of{' '}
            <span className="font-mono font-medium text-slate-300 tabular-nums">
              {breaches.length}
            </span>{' '}
            compromised platforms.
          </p>
        </div>

        {/* Controls: Segmented Filter + Search + Sort */}
        <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center">
          {/* Segmented Filter Controls */}
          <div
            role="group"
            aria-label="Filter breached platforms"
            className="inline-flex items-center gap-1 rounded-xl bg-white/[0.04] p-1 ring-1 ring-white/[0.09]"
          >
            {(
              [
                { id: 'all', label: `All (${counts.all})` },
                { id: 'password', label: `Password Exposed (${counts.password})` },
                { id: 'recent', label: `Recent Breaches (${counts.recent})` },
              ] as const
            ).map((tab) => {
              const isActive = filter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => handleFilterChange(tab.id)}
                  aria-pressed={isActive}
                  className={`min-h-[36px] rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    isActive
                      ? 'bg-[#00F0FF] text-[#060913] font-semibold'
                      : 'text-slate-300 hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {/* Search within results */}
          <div className="relative min-w-[200px] flex-1 sm:flex-initial">
            <label htmlFor="breach-search-input" className="sr-only">
              Search breached platforms
            </label>
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              id="breach-search-input"
              type="search"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setVisibleCount(INITIAL_PAGE_SIZE);
              }}
              placeholder="Search breaches..."
              className="h-10 w-full rounded-xl border border-white/[0.1] bg-white/[0.04] pl-9 pr-8 text-xs text-white placeholder:text-slate-400 focus:border-[#00F0FF]/50 focus:outline-none"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                aria-label="Clear search query"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>

          {/* Sort selector */}
          <div className="relative flex items-center">
            <label htmlFor="breach-sort-select" className="sr-only">
              Sort breaches
            </label>
            <ArrowDownWideNarrow
              className="pointer-events-none absolute left-3 h-4 w-4 text-slate-400"
              aria-hidden="true"
            />
            <select
              id="breach-sort-select"
              value={sort}
              onChange={(e) => setSort(e.target.value as BreachSortMode)}
              className="h-10 appearance-none rounded-xl border border-white/[0.1] bg-[#0B1222] pl-9 pr-8 text-xs font-medium text-slate-200 focus:border-[#00F0FF]/50 focus:outline-none cursor-pointer"
            >
              <option value="newest">Sort: Newest First</option>
              <option value="largest">Sort: Largest Breach</option>
            </select>
          </div>
        </div>
      </div>

      {/* Active Data Class filter indicator (if clicked in Exposed Data Breakdown chart) */}
      {selectedDataClass && (
        <div className="flex items-center justify-between gap-3 rounded-xl bg-[#00F0FF]/10 px-4 py-2.5 text-xs ring-1 ring-[#00F0FF]/30">
          <span className="text-slate-200">
            Filtered by exposed attribute:{' '}
            <strong className="font-semibold text-[#00F0FF]">{selectedDataClass}</strong>
          </span>
          <button
            type="button"
            onClick={onClearDataClass}
            className="inline-flex items-center gap-1 font-medium text-[#00F0FF] hover:underline cursor-pointer"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Remove filter</span>
          </button>
        </div>
      )}

      {/* Results Grid or Empty Filter State */}
      {filteredBreaches.length === 0 ? (
        <div className="glass-panel rounded-2xl p-10 text-center">
          <p className="font-display text-base font-semibold text-white">
            No breached platforms match your current filters
          </p>
          <p className="mt-1.5 text-sm text-slate-400">
            Try adjusting your search keywords or resetting the active filters.
          </p>
          <button
            type="button"
            onClick={resetAllFilters}
            className="mt-5 min-h-[40px] rounded-xl bg-white/[0.08] px-4 py-2 text-xs font-medium text-white ring-1 ring-white/[0.14] transition-colors hover:bg-white/[0.14] cursor-pointer"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <>
          <div
            data-testid="breach-cards-grid"
            className="grid grid-cols-1 items-start gap-4 md:grid-cols-2 xl:grid-cols-3"
          >
            {displayedBreaches.map((breach) => (
              <BreachCard key={breach.id} breach={breach} />
            ))}
          </div>

          {remainingCount > 0 && (
            <div className="flex flex-wrap items-center justify-center gap-3 pt-4">
              <button
                type="button"
                onClick={() => setVisibleCount((prev) => prev + 24)}
                className="min-h-[42px] rounded-xl bg-white/[0.07] px-5 py-2.5 text-sm font-medium text-white ring-1 ring-white/[0.12] transition-colors hover:bg-white/[0.13] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] cursor-pointer"
              >
                Show {Math.min(24, remainingCount)} More ({remainingCount} remaining)
              </button>
              <button
                type="button"
                onClick={() => setVisibleCount(filteredBreaches.length)}
                className="min-h-[42px] rounded-xl px-4 py-2.5 text-sm font-medium text-slate-300 transition-colors hover:text-white cursor-pointer"
              >
                Show All {filteredBreaches.length}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
