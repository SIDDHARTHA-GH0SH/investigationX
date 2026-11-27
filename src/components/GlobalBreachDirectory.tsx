import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowDownWideNarrow,
  ChevronLeft,
  ChevronRight,
  Database,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  BreachItem,
  BreachSortMode,
  PasswordRiskType,
  VerifiedFilterMode,
} from '../types/breach';
import {
  fetchGlobalBreaches,
  NetworkScanError,
  RateLimitError,
} from '../services/xposedApi';
import {
  filterAndSortDirectoryBreaches,
  formatCompactNumber,
} from '../utils/breachParser';
import { BreachCard } from './BreachCard';

interface GlobalBreachDirectoryProps {
  onRateLimit: () => void;
  onErrorToast: (title: string, message: string) => void;
}

const PAGE_SIZE = 24;

export function GlobalBreachDirectory({
  onRateLimit,
  onErrorToast,
}: GlobalBreachDirectoryProps) {
  const [breaches, setBreaches] = useState<BreachItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [industry, setIndustry] = useState('all');
  const [passwordRisk, setPasswordRisk] = useState<'all' | PasswordRiskType>('all');
  const [verified, setVerified] = useState<VerifiedFilterMode>('all');
  const [sort, setSort] = useState<BreachSortMode>('largest');
  const [page, setPage] = useState(1);

  const loadCatalog = useCallback(
    async (forceRefresh = false) => {
      setIsLoading(true);
      setLoadError(null);
      try {
        const list = await fetchGlobalBreaches(forceRefresh);
        setBreaches(list);
      } catch (err) {
        if (err instanceof RateLimitError) {
          onRateLimit();
          setLoadError('Rate limit reached. Wait 2 seconds and retry loading the directory.');
        } else if (err instanceof NetworkScanError) {
          onErrorToast('Catalog load failed', err.message);
          setLoadError(err.message);
        } else {
          const msg = 'Unable to load the XposedOrNot global breach directory right now.';
          onErrorToast('Catalog load failed', msg);
          setLoadError(msg);
        }
      } finally {
        setIsLoading(false);
      }
    },
    [onErrorToast, onRateLimit]
  );

  useEffect(() => {
    void loadCatalog(false);
  }, [loadCatalog]);

  const industries = useMemo(() => {
    const set = new Set<string>();
    for (const item of breaches) {
      if (item.industry) set.add(item.industry);
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [breaches]);

  const catalogMetrics = useMemo(() => {
    let totalRecords = 0;
    let verifiedCount = 0;
    let weakOrPlainCount = 0;

    for (const item of breaches) {
      totalRecords += item.recordsCount;
      if (item.verified) verifiedCount++;
      if (item.passwordRisk === 'plaintext' || item.passwordRisk === 'easytocrack') {
        weakOrPlainCount++;
      }
    }

    return {
      totalPlatforms: breaches.length,
      totalRecords,
      verifiedCount,
      weakOrPlainCount,
    };
  }, [breaches]);

  const filteredBreaches = useMemo(
    () =>
      filterAndSortDirectoryBreaches(breaches, {
        searchQuery,
        industry,
        passwordRisk,
        verified,
        sort,
      }),
    [breaches, searchQuery, industry, passwordRisk, verified, sort]
  );

  const totalPages = Math.max(1, Math.ceil(filteredBreaches.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageStart = (safePage - 1) * PAGE_SIZE;
  const pageItems = filteredBreaches.slice(pageStart, pageStart + PAGE_SIZE);

  const resetFilters = () => {
    setSearchQuery('');
    setIndustry('all');
    setPasswordRisk('all');
    setVerified('all');
    setPage(1);
  };

  const hasActiveFilters =
    searchQuery.trim().length > 0 ||
    industry !== 'all' ||
    passwordRisk !== 'all' ||
    verified !== 'all';

  return (
    <div className="animate-fade-up space-y-6">
      {/* Directory Header & Live Catalog KPIs */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div>
            <p className="text-xs font-medium text-[#00F0FF]">
              Live XposedOrNot v1 Global Breach Catalog
            </p>
            <h1 className="mt-1 font-display text-2xl font-bold text-white sm:text-3xl">
              Global Breach Directory
            </h1>
            <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
              Search and filter every publicly indexed data breach in the XposedOrNot catalog. Cached strictly in volatile session memory.
            </p>
          </div>

          <button
            type="button"
            onClick={() => void loadCatalog(true)}
            disabled={isLoading}
            className="inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl bg-white/[0.06] px-4 py-2 text-xs font-medium text-slate-200 ring-1 ring-white/[0.12] transition-colors hover:bg-white/[0.12] hover:text-white disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh Catalog</span>
          </button>
        </div>

        {/* 4-Column Catalog Summary Strip */}
        <div className="mt-6 grid grid-cols-2 gap-4 border-t border-white/[0.08] pt-5 sm:grid-cols-4">
          <div>
            <p className="text-xs text-slate-400">Indexed Platforms</p>
            <p className="mt-1 font-mono text-2xl font-bold text-white tabular-nums">
              {isLoading ? '—' : catalogMetrics.totalPlatforms.toLocaleString('en-US')}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Total Exposed Records</p>
            <p className="mt-1 font-mono text-2xl font-bold text-[#00F0FF] tabular-nums">
              {isLoading ? '—' : formatCompactNumber(catalogMetrics.totalRecords)}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Verified Disclosures</p>
            <p className="mt-1 font-mono text-2xl font-bold text-emerald-400 tabular-nums">
              {isLoading ? '—' : catalogMetrics.verifiedCount.toLocaleString('en-US')}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Plaintext / Weak Hashes</p>
            <p className="mt-1 font-mono text-2xl font-bold text-rose-400 tabular-nums">
              {isLoading ? '—' : catalogMetrics.weakOrPlainCount.toLocaleString('en-US')}
            </p>
          </div>
        </div>
      </section>

      {/* Filter & Search Command Bar */}
      <section aria-label="Directory filters" className="glass-panel rounded-2xl p-4 sm:p-5">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-12">
          {/* Search by Name / Domain */}
          <div className="relative lg:col-span-4">
            <label htmlFor="dir-search" className="sr-only">
              Search breach directory by platform name or domain
            </label>
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              id="dir-search"
              type="search"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search name, domain, or data..."
              className="h-10 w-full rounded-xl border border-white/[0.1] bg-[#050811]/80 pl-10 pr-8 text-xs text-white placeholder:text-slate-400 focus:border-[#00F0FF]/55 focus:outline-none"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setPage(1);
                }}
                aria-label="Clear directory search"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>

          {/* Industry Filter */}
          <div className="lg:col-span-2">
            <label htmlFor="dir-industry" className="sr-only">
              Filter by industry
            </label>
            <select
              id="dir-industry"
              value={industry}
              onChange={(e) => {
                setIndustry(e.target.value);
                setPage(1);
              }}
              className="h-10 w-full rounded-xl border border-white/[0.1] bg-[#0B1222] px-3 text-xs font-medium text-slate-200 focus:border-[#00F0FF]/55 focus:outline-none cursor-pointer"
            >
              <option value="all">Industry: All ({industries.length})</option>
              {industries.map((ind) => (
                <option key={ind} value={ind}>
                  {ind}
                </option>
              ))}
            </select>
          </div>

          {/* Password Risk Filter */}
          <div className="lg:col-span-2">
            <label htmlFor="dir-pwd-risk" className="sr-only">
              Filter by password risk
            </label>
            <select
              id="dir-pwd-risk"
              value={passwordRisk}
              onChange={(e) => {
                setPasswordRisk(e.target.value as 'all' | PasswordRiskType);
                setPage(1);
              }}
              className="h-10 w-full rounded-xl border border-white/[0.1] bg-[#0B1222] px-3 text-xs font-medium text-slate-200 focus:border-[#00F0FF]/55 focus:outline-none cursor-pointer"
            >
              <option value="all">Password: All</option>
              <option value="plaintext">Plaintext</option>
              <option value="easytocrack">Easy to Crack</option>
              <option value="hardtocrack">Strong Hash</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>

          {/* Verified Status Filter */}
          <div className="lg:col-span-2">
            <label htmlFor="dir-verified" className="sr-only">
              Filter by verification status
            </label>
            <select
              id="dir-verified"
              value={verified}
              onChange={(e) => {
                setVerified(e.target.value as VerifiedFilterMode);
                setPage(1);
              }}
              className="h-10 w-full rounded-xl border border-white/[0.1] bg-[#0B1222] px-3 text-xs font-medium text-slate-200 focus:border-[#00F0FF]/55 focus:outline-none cursor-pointer"
            >
              <option value="all">Verified: All</option>
              <option value="verified">Verified Only</option>
              <option value="unverified">Unverified Only</option>
            </select>
          </div>

          {/* Sort */}
          <div className="relative lg:col-span-2">
            <label htmlFor="dir-sort" className="sr-only">
              Sort global breaches
            </label>
            <ArrowDownWideNarrow
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <select
              id="dir-sort"
              value={sort}
              onChange={(e) => {
                setSort(e.target.value as BreachSortMode);
                setPage(1);
              }}
              className="h-10 w-full appearance-none rounded-xl border border-white/[0.1] bg-[#0B1222] pl-9 pr-3 text-xs font-medium text-slate-200 focus:border-[#00F0FF]/55 focus:outline-none cursor-pointer"
            >
              <option value="largest">Largest Breach</option>
              <option value="newest">Newest First</option>
            </select>
          </div>
        </div>

        <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <p>
            Showing{' '}
            <span className="font-mono font-semibold text-white tabular-nums">
              {filteredBreaches.length === 0 ? 0 : pageStart + 1}–
              {Math.min(pageStart + PAGE_SIZE, filteredBreaches.length)}
            </span>{' '}
            of{' '}
            <span className="font-mono font-semibold text-slate-200 tabular-nums">
              {filteredBreaches.length.toLocaleString('en-US')}
            </span>{' '}
            matching breaches
          </p>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={resetFilters}
              className="font-medium text-[#00F0FF] hover:underline cursor-pointer"
            >
              Reset all filters
            </button>
          )}
        </div>
      </section>

      {/* Content States: Loading Skeletons / Error / Empty / Grid + Pagination */}
      {isLoading ? (
        <div
          aria-busy="true"
          aria-label="Loading global breach directory"
          className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3"
        >
          {Array.from({ length: 6 }).map((_, idx) => (
            <div key={idx} className="glass-panel h-60 animate-pulse rounded-2xl p-5">
              <div className="flex items-center gap-3.5">
                <div className="h-12 w-12 rounded-xl bg-white/[0.08]" />
                <div className="flex-1 space-y-2">
                  <div className="h-4 w-36 rounded bg-white/[0.08]" />
                  <div className="h-3 w-24 rounded bg-white/[0.05]" />
                </div>
              </div>
              <div className="mt-5 h-8 rounded bg-white/[0.05]" />
              <div className="mt-4 flex gap-2">
                <div className="h-6 w-20 rounded bg-white/[0.06]" />
                <div className="h-6 w-24 rounded bg-white/[0.06]" />
              </div>
            </div>
          ))}
        </div>
      ) : loadError ? (
        <div className="glass-panel rounded-2xl border-rose-500/30 p-8 text-center">
          <AlertTriangle className="mx-auto h-8 w-8 text-rose-400" aria-hidden="true" />
          <h2 className="mt-3 font-display text-lg font-semibold text-white">
            Unable to load Global Breach Directory
          </h2>
          <p className="mt-1.5 text-sm text-slate-300">{loadError}</p>
          <button
            type="button"
            onClick={() => void loadCatalog(true)}
            className="mt-5 min-h-[40px] rounded-xl bg-[#00F0FF] px-5 py-2 text-xs font-semibold text-[#050811] hover:bg-[#3df5ff] cursor-pointer"
          >
            Retry Catalog Fetch
          </button>
        </div>
      ) : pageItems.length === 0 ? (
        <div className="glass-panel rounded-2xl p-10 text-center">
          <Database className="mx-auto h-8 w-8 text-slate-500" aria-hidden="true" />
          <p className="mt-3 font-display text-base font-semibold text-white">
            No breaches match these filters
          </p>
          <p className="mt-1 text-sm text-slate-400">
            Clear or relax your search terms and filters to browse the full catalog.
          </p>
          <button
            type="button"
            onClick={resetFilters}
            className="mt-4 min-h-[40px] rounded-xl bg-white/[0.08] px-4 py-2 text-xs font-medium text-white ring-1 ring-white/[0.14] hover:bg-white/[0.14] cursor-pointer"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <>
          <div
            data-testid="directory-breach-grid"
            className="grid grid-cols-1 items-start gap-4 md:grid-cols-2 xl:grid-cols-3"
          >
            {pageItems.map((breach) => (
              <BreachCard key={breach.id} breach={breach} />
            ))}
          </div>

          {/* Pagination Controls (24 cards / page) */}
          {totalPages > 1 && (
            <nav
              aria-label="Directory pagination"
              className="flex flex-wrap items-center justify-between gap-4 rounded-2xl glass-panel px-5 py-3.5"
            >
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <ShieldCheck className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                <span>
                  Page{' '}
                  <strong className="font-mono text-white tabular-nums">{safePage}</strong> of{' '}
                  <strong className="font-mono text-white tabular-nums">{totalPages}</strong> (24 per page)
                </span>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={safePage <= 1}
                  onClick={() => {
                    setPage((p) => Math.max(1, p - 1));
                    window.scrollTo({ top: 0, behavior: 'smooth' });
                  }}
                  className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl bg-white/[0.06] px-3.5 py-2 text-xs font-medium text-slate-200 ring-1 ring-white/[0.12] transition-colors hover:bg-white/[0.12] disabled:opacity-40 cursor-pointer"
                >
                  <ChevronLeft className="h-4 w-4" aria-hidden="true" />
                  <span>Previous</span>
                </button>

                <button
                  type="button"
                  disabled={safePage >= totalPages}
                  onClick={() => {
                    setPage((p) => Math.min(totalPages, p + 1));
                    window.scrollTo({ top: 0, behavior: 'smooth' });
                  }}
                  className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl bg-[#00F0FF] px-3.5 py-2 text-xs font-semibold text-[#050811] transition-colors hover:bg-[#3df5ff] disabled:opacity-40 cursor-pointer"
                >
                  <span>Next Page</span>
                  <ChevronRight className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
            </nav>
          )}
        </>
      )}
    </div>
  );
}
