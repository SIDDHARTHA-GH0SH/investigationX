import { useEffect, useState } from 'react';
import type { RiskLevel } from '../types/breach';
import { AnimatedCounter } from './AnimatedCounter';

interface RiskGaugeProps {
  score: number;
  label: RiskLevel;
}

function getRiskVisuals(label: RiskLevel) {
  switch (label) {
    case 'Critical':
      return {
        stroke: '#EF4444',
        glow: 'rgba(239, 68, 68, 0.35)',
        textClass: 'text-rose-400',
        summary: 'Critical exposure',
      };
    case 'High':
      return {
        stroke: '#F97316',
        glow: 'rgba(249, 115, 22, 0.3)',
        textClass: 'text-orange-400',
        summary: 'High exposure',
      };
    case 'Moderate':
      return {
        stroke: '#F59E0B',
        glow: 'rgba(245, 158, 11, 0.3)',
        textClass: 'text-amber-400',
        summary: 'Moderate exposure',
      };
    case 'Low':
      return {
        stroke: '#00F0FF',
        glow: 'rgba(0, 240, 255, 0.3)',
        textClass: 'text-[#00F0FF]',
        summary: 'Low exposure',
      };
    default:
      return {
        stroke: '#10B981',
        glow: 'rgba(16, 185, 129, 0.3)',
        textClass: 'text-emerald-400',
        summary: 'No exposure',
      };
  }
}

export function RiskGauge({ score, label }: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const targetOffset = circumference - (clamped / 100) * circumference;
  const [strokeOffset, setStrokeOffset] = useState(circumference);
  const visuals = getRiskVisuals(label);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      setStrokeOffset(targetOffset);
    });
    return () => cancelAnimationFrame(id);
  }, [targetOffset]);

  return (
    <div className="flex items-center gap-5">
      <div className="relative flex h-32 w-32 shrink-0 items-center justify-center">
        <svg
          viewBox="0 0 128 128"
          className="h-full w-full -rotate-90"
          role="img"
          aria-label={`Risk score ${clamped} out of 100, ${label} risk`}
        >
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke="rgba(148, 163, 184, 0.14)"
            strokeWidth="10"
          />
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke={visuals.stroke}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeOffset}
            style={{
              filter: `drop-shadow(0 0 8px ${visuals.glow})`,
              transition: 'stroke-dashoffset 850ms cubic-bezier(0.16, 1, 0.3, 1)',
            }}
          />
        </svg>

        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <AnimatedCounter
            value={clamped}
            className="text-3xl font-bold text-white"
          />
          <span className="text-[11px] font-medium text-slate-400">/ 100</span>
        </div>
      </div>

      <div className="min-w-0">
        <p className="text-xs font-medium text-slate-400">Exposure Risk Index</p>
        <p className={`mt-1 font-display text-2xl font-bold ${visuals.textClass}`}>
          {label} Risk
        </p>
        <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
          Calculated from breach severity, recency, and exposed password strength.
        </p>
      </div>
    </div>
  );
}
