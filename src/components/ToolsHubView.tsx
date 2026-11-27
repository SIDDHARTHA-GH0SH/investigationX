import { ArrowRight, Lock } from 'lucide-react';
import {
  FORENSIC_TOOLS,
  getToolAccentClasses,
  type ToolId,
} from '../utils/toolRegistry';

interface ToolsHubViewProps {
  onSelectTool: (tool: ToolId) => void;
}

export function ToolsHubView({ onSelectTool }: ToolsHubViewProps) {
  return (
    <div className="animate-fade-up space-y-8">
      {/* Focused Hub Hero */}
      <section className="glass-panel rounded-2xl p-6 sm:p-8">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl">
            <p className="text-xs font-medium text-[#00F0FF]">
              All-in-One Cyber Forensic, Threat Intelligence &amp; Digital Investigation Suite · {FORENSIC_TOOLS.length} Modules
            </p>
            <h1 className="mt-1.5 font-mono text-2xl font-bold tracking-tight text-white text-balance sm:text-4xl">
              <span className="text-[#00F0FF] drop-shadow-[0_0_10px_rgba(0,240,255,0.6)]">!</span>
              <span>nvestigation</span>
              <span className="text-[#A78BFA] drop-shadow-[0_0_12px_rgba(139,92,246,0.7)]">X</span>
            </h1>
            <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
              Investigate breached accounts, scan suspicious URLs and files with VirusTotal v3, extract hidden EXIF/GPS metadata, unmask spoofed file extensions, audit passwords, or inspect steganographic carriers—all from one distraction-free launcher.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-slate-400">
            <span className="inline-flex items-center gap-1.5 text-emerald-300">
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>100% Local Memory</span>
            </span>
            <span aria-hidden="true">·</span>
            <span>Press Ctrl+K anywhere</span>
          </div>
        </div>
      </section>

      {/* Responsive 2-col / 3-col Forensic Tools Grid */}
      <section aria-label="All forensic tools">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {FORENSIC_TOOLS.map((tool) => {
            const Icon = tool.icon;
            const styles = getToolAccentClasses(tool.accent, false);

            return (
              <button
                key={tool.id}
                type="button"
                onClick={() => onSelectTool(tool.id)}
                className={`glass-panel group flex flex-col justify-between rounded-2xl border p-6 text-left transition-all duration-200 hover:-translate-y-0.5 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] cursor-pointer ${styles.card}`}
              >
                <div>
                  <div className="flex items-center justify-between gap-3">
                    <span
                      className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ${styles.iconBox}`}
                    >
                      <Icon className="h-5 w-5" aria-hidden="true" />
                    </span>
                    <span className={`text-xs font-medium ${styles.category}`}>
                      {tool.category}
                    </span>
                  </div>

                  <h2 className="mt-4 font-display text-base font-bold text-white">
                    {tool.name}
                  </h2>
                  <p className="mt-1.5 text-sm leading-relaxed text-slate-400">
                    {tool.description}
                  </p>
                </div>

                <div className="mt-5 flex items-center justify-between border-t border-white/[0.07] pt-3.5 text-xs font-semibold text-slate-300 transition-colors group-hover:text-white">
                  <span>Launch tool</span>
                  <ArrowRight
                    className="h-4 w-4 text-slate-400 transition-all group-hover:translate-x-1 group-hover:text-[#00F0FF]"
                    aria-hidden="true"
                  />
                </div>
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
}
