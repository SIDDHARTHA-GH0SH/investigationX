import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  Check,
  Home,
  Search,
  X,
} from 'lucide-react';
import {
  FORENSIC_TOOLS,
  TOOLBOX_CATEGORIES,
  getToolAccentClasses,
  getToolById,
  type ActiveView,
  type ForensicToolMeta,
  type ToolId,
} from '../utils/toolRegistry';
import { InvestigationXMark } from './BrandLogo';

interface ToolsLauncherModalProps {
  isOpen: boolean;
  activeView: ActiveView;
  onSelectTool: (tool: ToolId) => void;
  onGoToHub: () => void;
  onOpenSettings: () => void;
  onClose: () => void;
}

export function ToolsLauncherModal({
  isOpen,
  activeView,
  onSelectTool,
  onGoToHub,
  onOpenSettings,
  onClose,
}: ToolsLauncherModalProps) {
  const [query, setQuery] = useState('');
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!isOpen) {
      setQuery('');
      return;
    }
    const timer = setTimeout(() => inputRef.current?.focus(), 40);
    return () => clearTimeout(timer);
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  const categorizedGroups = useMemo(() => {
    const q = query.trim().toLowerCase();

    return TOOLBOX_CATEGORIES.map((category) => {
      const seen = new Set<ToolId>();
      const tools = category.toolIds
        .filter((id) => {
          if (seen.has(id)) return false;
          seen.add(id);
          return true;
        })
        .map((id) => getToolById(id))
        .filter((tool) => {
          if (!q) return true;
          return (
            tool.name.toLowerCase().includes(q) ||
            tool.category.toLowerCase().includes(q) ||
            category.label.toLowerCase().includes(q) ||
            tool.description.toLowerCase().includes(q) ||
            tool.keywords.some((k) => k.includes(q))
          );
        });

      return { ...category, tools };
    }).filter((group) => group.tools.length > 0);
  }, [query]);

  const flatMatches: ForensicToolMeta[] = useMemo(
    () => categorizedGroups.flatMap((g) => g.tools),
    [categorizedGroups]
  );

  if (!isOpen) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Investigation X Complete Toolbox"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-[#020309]/82 px-4 pt-12 pb-10 backdrop-blur-md sm:pt-16"
    >
      <div className="ix-iridescent ix-iridescent-primary glass-panel-dense animate-fade-up w-full max-w-[1020px] overflow-hidden rounded-2xl">
        {/* Top Command Search Bar */}
        <div className="flex flex-col gap-3 border-b border-white/[0.09] p-4 sm:flex-row sm:items-center sm:justify-between sm:px-6 sm:py-5">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#00DFFF]"
              aria-hidden="true"
            />
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && flatMatches.length > 0) {
                  e.preventDefault();
                  onSelectTool(flatMatches[0].id);
                  onClose();
                }
              }}
              placeholder="Search forensic tools (steganography, email, metadata, gps, virustotal, spoof, repair, password)..."
              aria-label="Filter forensic tools"
              className="h-11 w-full rounded-xl border border-[#426BFF]/25 bg-[#040713]/90 pl-10 pr-4 text-sm text-[#F5F7FF] placeholder:text-[#9BA6BE]/70 focus:border-[#00DFFF]/70 focus:outline-none"
            />
          </div>

          <div className="flex items-center justify-between gap-2.5 sm:justify-end">
            <button
              type="button"
              onClick={() => {
                onGoToHub();
                onClose();
              }}
              className={`inline-flex min-h-[40px] items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                activeView === 'hub'
                  ? 'bg-[#1677FF]/18 text-[#00DFFF] ring-1 ring-[#00DFFF]/45'
                  : 'bg-white/[0.05] text-[#CBD5E1] ring-1 ring-white/[0.12] hover:bg-white/[0.1] hover:text-white'
              }`}
            >
              <Home className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Home</span>
            </button>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close Toolbox"
              className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-white/[0.1] bg-white/[0.04] text-[#CBD5E1] transition-colors hover:bg-white/[0.1] hover:text-white cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Categorized Forensic Modules Body */}
        <div className="max-h-[68vh] overflow-y-auto p-4 sm:p-6">
          {categorizedGroups.length === 0 ? (
            <div className="py-12 text-center text-sm text-[#9BA6BE]">
              No forensic utilities match &quot;{query}&quot;.
            </div>
          ) : (
            <div className="space-y-6">
              {categorizedGroups.map((group) => (
                <section key={group.id} aria-label={group.label}>
                  <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2 border-b border-white/[0.07] pb-2">
                    <h3 className="font-display text-sm font-bold tracking-tight text-[#F5F7FF]">
                      {group.label}
                    </h3>
                    <p className="text-xs text-[#9BA6BE]">{group.subtitle}</p>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {group.tools.map((tool) => {
                      const Icon = tool.icon;
                      const isActive = activeView === tool.id;
                      const styles = getToolAccentClasses(tool.accent, isActive);

                      return (
                        <button
                          key={tool.id}
                          type="button"
                          data-active={isActive ? 'true' : undefined}
                          onClick={() => {
                            onSelectTool(tool.id);
                            onClose();
                          }}
                          className="ix-iridescent group flex flex-col justify-between rounded-xl p-4 text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00DFFF] cursor-pointer"
                        >
                          <div>
                            <div className="flex items-start justify-between gap-2">
                              <span
                                className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${styles.iconBox}`}
                              >
                                <Icon className="h-4 w-4" aria-hidden="true" />
                              </span>

                              {isActive ? (
                                <span className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#39FF88]">
                                  <Check className="h-3 w-3" aria-hidden="true" />
                                  <span>Active</span>
                                </span>
                              ) : (
                                <ArrowUpRight
                                  className="h-4 w-4 text-slate-500 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-[#00DFFF]"
                                  aria-hidden="true"
                                />
                              )}
                            </div>

                            <h4 className="mt-3 font-display text-sm font-semibold text-[#F5F7FF]">
                              {tool.name}
                            </h4>
                            <p className="mt-1 text-xs leading-relaxed text-[#9BA6BE]">
                              {tool.description}
                            </p>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </section>
              ))}
            </div>
          )}
        </div>

        {/* Toolbox Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] bg-[#040712]/90 px-5 py-3 text-xs text-[#9BA6BE]">
          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-2 font-mono text-[11px] text-[#CBD5E1]">
              <InvestigationXMark className="h-5 w-5 shrink-0" />
              <span>{FORENSIC_TOOLS.length} Forensic Utilities Available</span>
            </span>
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenSettings();
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-white/[0.04] px-2.5 py-1 font-mono text-[11px] text-[#CBD5E1] transition-colors hover:border-[#00DFFF]/45 hover:text-[#00DFFF] cursor-pointer"
            >
              <Activity className="h-3 w-3 text-[#00DFFF]" aria-hidden="true" />
              <span>VirusTotal Proxy &amp; Quota</span>
            </button>
          </div>
          <span className="hidden font-mono text-[11px] text-[#9BA6BE] sm:inline">
            Ctrl+K to toggle · Esc to close
          </span>
        </div>
      </div>
    </div>
  );
}
