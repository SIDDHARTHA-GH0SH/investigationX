import { useState } from 'react';
import { BarChart3, Layers } from 'lucide-react';
import type { ExposedDataStat, TimelinePoint } from '../types/breach';

interface AnalyticsChartsProps {
  exposedDataStats: ExposedDataStat[];
  timeline: TimelinePoint[];
  selectedDataClass: string | null;
  onSelectDataClass: (label: string | null) => void;
}

export function AnalyticsCharts({
  exposedDataStats,
  timeline,
  selectedDataClass,
  onSelectDataClass,
}: AnalyticsChartsProps) {
  const [hoveredYear, setHoveredYear] = useState<TimelinePoint | null>(null);
  const [showAllDataClasses, setShowAllDataClasses] = useState(false);

  const visibleDataStats = showAllDataClasses
    ? exposedDataStats
    : exposedDataStats.slice(0, 8);
  const maxDataCount = exposedDataStats.reduce((max, item) => Math.max(max, item.count), 1);

  const maxTimelineCount = timeline.reduce((max, pt) => Math.max(max, pt.count), 1);
  const peakPoint = timeline.reduce<TimelinePoint | null>(
    (best, pt) => (!best || pt.count > best.count ? pt : best),
    null
  );
  const activePoint = hoveredYear || peakPoint;
  const activeYearsCount = timeline.filter((pt) => pt.count > 0).length;
  const latestBreachYear = [...timeline].reverse().find((pt) => pt.count > 0)?.year ?? null;

  // SVG coordinate system for Breach Timeline chart
  const svgWidth = 560;
  const svgHeight = 230;
  const padLeft = 28;
  const padRight = 14;
  const padTop = 20;
  const padBottom = 34;
  const plotWidth = svgWidth - padLeft - padRight;
  const plotHeight = svgHeight - padTop - padBottom;

  const barStep = timeline.length > 0 ? plotWidth / timeline.length : plotWidth;
  const barWidth = Math.max(8, Math.min(26, barStep * 0.62));

  const areaPoints = timeline.map((pt, idx) => {
    const cx = padLeft + idx * barStep + barStep / 2;
    const cy = padTop + plotHeight - (pt.count / maxTimelineCount) * plotHeight;
    return { ...pt, cx, cy };
  });

  const linePath =
    areaPoints.length > 1
      ? areaPoints
          .map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${p.cx.toFixed(1)} ${p.cy.toFixed(1)}`)
          .join(' ')
      : '';

  const areaPath =
    areaPoints.length > 1
      ? `${linePath} L ${areaPoints[areaPoints.length - 1].cx.toFixed(1)} ${(padTop + plotHeight).toFixed(1)} L ${areaPoints[0].cx.toFixed(1)} ${(padTop + plotHeight).toFixed(1)} Z`
      : '';

  return (
    <section
      aria-label="Visual breach analytics"
      className="grid grid-cols-1 gap-4 lg:grid-cols-12 items-stretch"
    >
      {/* Left: Exposed Data Breakdown */}
      <div className="glass-panel min-w-0 overflow-hidden rounded-2xl p-6 lg:col-span-6 flex flex-col">
        <div className="flex items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
              <h2 className="font-display text-base font-semibold text-white">
                Exposed Data Breakdown
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Click any compromised attribute to filter matching breaches below.
            </p>
          </div>
          {selectedDataClass && (
            <button
              type="button"
              onClick={() => onSelectDataClass(null)}
              className="text-xs font-medium text-[#00F0FF] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              Clear filter
            </button>
          )}
        </div>

        {visibleDataStats.length === 0 ? (
          <div className="mt-6 flex flex-1 items-center justify-center rounded-xl border border-dashed border-white/10 p-8 text-sm text-slate-400">
            Detailed attribute breakdown is not available for this scan mode.
          </div>
        ) : (
          <>
            <div className="mt-4 space-y-1.5 flex-1">
              {visibleDataStats.map((stat) => {
                const widthPct = Math.max(4, Math.round((stat.count / maxDataCount) * 100));
                const isSelected =
                  selectedDataClass?.toLowerCase() === stat.label.toLowerCase();

                return (
                  <button
                    key={stat.label}
                    type="button"
                    onClick={() =>
                      onSelectDataClass(isSelected ? null : stat.label)
                    }
                    aria-pressed={isSelected}
                    className={`group block w-full rounded-xl px-3 py-1.5 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00F0FF] cursor-pointer ${
                      isSelected
                        ? 'bg-[#00F0FF]/12 ring-1 ring-[#00F0FF]/45'
                        : 'hover:bg-white/[0.04]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3 text-xs">
                      <span
                        className={`font-medium truncate ${
                          stat.isPassword
                            ? 'text-rose-400'
                            : isSelected
                            ? 'text-[#00F0FF]'
                            : 'text-slate-200'
                        }`}
                      >
                        {stat.label}
                      </span>
                      <span className="font-mono text-xs text-slate-400 tabular-nums shrink-0">
                        {stat.count} {stat.count === 1 ? 'breach' : 'breaches'}
                      </span>
                    </div>
                    <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07]">
                      <div
                        style={{ width: `${widthPct}%` }}
                        className={`animate-bar-grow h-full rounded-full ${
                          stat.isPassword
                            ? 'bg-gradient-to-r from-rose-500 to-rose-400 shadow-[0_0_10px_rgba(239,68,68,0.65)]'
                            : stat.isSensitive
                            ? 'bg-gradient-to-r from-amber-500 to-amber-400'
                            : 'bg-gradient-to-r from-[#3B82F6] to-[#00F0FF]'
                        }`}
                      />
                    </div>
                  </button>
                );
              })}
            </div>

            {exposedDataStats.length > 8 && (
              <div className="mt-3 border-t border-white/[0.07] pt-3">
                <button
                  type="button"
                  onClick={() => setShowAllDataClasses((prev) => !prev)}
                  className="text-xs font-medium text-slate-300 transition-colors hover:text-[#00F0FF] cursor-pointer"
                >
                  {showAllDataClasses
                    ? 'Show top 8 exposed attributes'
                    : `Show all ${exposedDataStats.length} exposed attributes`}
                </button>
              </div>
            )}
          </>
        )}
      </div>

      {/* Right: Breach Timeline Chart */}
      <div className="glass-panel min-w-0 overflow-hidden rounded-2xl p-6 lg:col-span-6 flex flex-col justify-between">
        <div>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <BarChart3 className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                <h2 className="font-display text-base font-semibold text-white">
                  Breach Timeline by Year
                </h2>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Historical distribution of discovered exposures across indexed years.
              </p>
            </div>

            {activePoint && (
              <div className="text-right">
                <p className="font-mono text-xs text-slate-400 tabular-nums">
                  {hoveredYear ? 'Selected Year' : 'Peak Year'} · {activePoint.year}
                </p>
                <p className="font-mono text-lg font-semibold text-[#00F0FF] tabular-nums">
                  {activePoint.count} {activePoint.count === 1 ? 'breach' : 'breaches'}
                </p>
              </div>
            )}
          </div>

          {timeline.length > 0 && (
            <div className="mt-4 grid grid-cols-3 gap-3 border-y border-white/[0.07] py-3 text-xs">
              <div>
                <p className="text-slate-400">Active Years</p>
                <p className="mt-0.5 font-mono font-semibold text-white tabular-nums">
                  {activeYearsCount} yrs
                </p>
              </div>
              <div>
                <p className="text-slate-400">First Exposure</p>
                <p className="mt-0.5 font-mono font-semibold text-white tabular-nums">
                  {timeline[0].year}
                </p>
              </div>
              <div>
                <p className="text-slate-400">Latest Incident</p>
                <p className="mt-0.5 font-mono font-semibold text-white tabular-nums">
                  {latestBreachYear ?? '—'}
                </p>
              </div>
            </div>
          )}
        </div>

        {timeline.length === 0 ? (
          <div className="mt-6 flex flex-1 items-center justify-center rounded-xl border border-dashed border-white/10 p-8 text-sm text-slate-400">
            Yearly timeline telemetry is unavailable for this email.
          </div>
        ) : (
          <div className="mt-4 flex flex-1 flex-col justify-between">
            <div className="my-auto w-full overflow-x-auto">
              <svg
                viewBox={`0 0 ${svgWidth} ${svgHeight}`}
                className="h-60 w-full min-w-[360px]"
                role="img"
                aria-label="Bar and area chart showing data breaches per year"
              >
                <defs>
                  <linearGradient id="timelineAreaGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#00F0FF" stopOpacity="0.22" />
                    <stop offset="100%" stopColor="#00F0FF" stopOpacity="0.0" />
                  </linearGradient>
                  <linearGradient id="timelineBarGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#00F0FF" />
                    <stop offset="100%" stopColor="#3B82F6" />
                  </linearGradient>
                </defs>

                {/* Horizontal guide lines */}
                {[0, 0.5, 1].map((ratio) => {
                  const y = padTop + plotHeight * (1 - ratio);
                  const tickVal = Math.round(maxTimelineCount * ratio);
                  return (
                    <g key={ratio}>
                      <line
                        x1={padLeft}
                        y1={y}
                        x2={svgWidth - padRight}
                        y2={y}
                        stroke="rgba(148, 163, 184, 0.12)"
                        strokeDasharray={ratio === 0 ? undefined : '3 4'}
                      />
                      <text
                        x={padLeft - 6}
                        y={y + 3.5}
                        textAnchor="end"
                        fill="#64748b"
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {tickVal}
                      </text>
                    </g>
                  );
                })}

                {/* Soft area fill under trend */}
                {areaPath && <path d={areaPath} fill="url(#timelineAreaGrad)" />}
                {linePath && (
                  <path
                    d={linePath}
                    fill="none"
                    stroke="rgba(0, 240, 255, 0.45)"
                    strokeWidth="1.5"
                  />
                )}

                {/* Interactive bars */}
                {areaPoints.map((pt, idx) => {
                  const barH = Math.max(
                    pt.count > 0 ? 4 : 0,
                    (pt.count / maxTimelineCount) * plotHeight
                  );
                  const x = pt.cx - barWidth / 2;
                  const y = padTop + plotHeight - barH;
                  const isActive = activePoint?.year === pt.year;
                  const showLabel =
                    timeline.length <= 10 ||
                    idx === 0 ||
                    idx === timeline.length - 1 ||
                    idx % Math.ceil(timeline.length / 7) === 0;

                  return (
                    <g
                      key={pt.year}
                      onMouseEnter={() => setHoveredYear(pt)}
                      onMouseLeave={() => setHoveredYear(null)}
                      onFocus={() => setHoveredYear(pt)}
                      onBlur={() => setHoveredYear(null)}
                      tabIndex={0}
                      role="button"
                      aria-label={`${pt.year}: ${pt.count} breaches`}
                      className="cursor-pointer focus:outline-none"
                    >
                      {/* Invisible full-height hover column */}
                      <rect
                        x={padLeft + idx * barStep}
                        y={padTop}
                        width={barStep}
                        height={plotHeight}
                        fill="transparent"
                      />
                      <rect
                        x={x}
                        y={y}
                        width={barWidth}
                        height={barH}
                        rx="4"
                        fill={isActive ? '#00F0FF' : 'url(#timelineBarGrad)'}
                        opacity={isActive ? 1 : 0.78}
                      />
                      {showLabel && (
                        <text
                          x={pt.cx}
                          y={svgHeight - 10}
                          textAnchor="middle"
                          fill={isActive ? '#f8fafc' : '#94a3b8'}
                          fontSize="10"
                          fontFamily="JetBrains Mono, monospace"
                        >
                          {pt.year}
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>
            </div>

            <div className="mt-3 flex items-center justify-between border-t border-white/[0.07] pt-3 text-xs text-slate-400">
              <span>
                Span: <strong className="font-mono text-slate-200">{timeline[0].year}</strong> –{' '}
                <strong className="font-mono text-slate-200">{timeline[timeline.length - 1].year}</strong>
              </span>
              <span>Hover or focus bars to inspect yearly totals</span>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
