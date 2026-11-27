import { useEffect, useRef } from 'react';
import { clamp, lerp } from '../utils/particleFieldEngine';

interface AtmosphericWavesProps {
  calmMode?: boolean;
}

interface WaveRibbonSpec {
  baseYRatio: number;
  amplitude: number;
  freqA: number;
  freqB: number;
  speedA: number;
  speedB: number;
  phase: number;
  thickness: number;
  colorStops: [string, string, string];
  parallaxFactor: number;
}

const WAVE_RIBBONS: WaveRibbonSpec[] = [
  {
    baseYRatio: 0.80,
    amplitude: 58,
    freqA: 0.0021,
    freqB: 0.0044,
    speedA: 0.24,
    speedB: -0.17,
    phase: 0.4,
    thickness: 250,
    colorStops: ['rgba(57, 41, 168, 0.34)', 'rgba(22, 119, 255, 0.26)', 'rgba(2, 3, 9, 0)'],
    parallaxFactor: 18,
  },
  {
    baseYRatio: 0.86,
    amplitude: 48,
    freqA: 0.0028,
    freqB: 0.0052,
    speedA: -0.21,
    speedB: 0.28,
    phase: 2.1,
    thickness: 220,
    colorStops: ['rgba(22, 119, 255, 0.36)', 'rgba(0, 223, 255, 0.14)', 'rgba(2, 3, 9, 0)'],
    parallaxFactor: 26,
  },
  {
    baseYRatio: 0.91,
    amplitude: 42,
    freqA: 0.0018,
    freqB: 0.0039,
    speedA: 0.19,
    speedB: 0.14,
    phase: 4.0,
    thickness: 210,
    colorStops: ['rgba(104, 61, 255, 0.32)', 'rgba(168, 85, 247, 0.16)', 'rgba(2, 3, 9, 0)'],
    parallaxFactor: 34,
  },
  {
    baseYRatio: 0.74,
    amplitude: 64,
    freqA: 0.0015,
    freqB: 0.0031,
    speedA: -0.15,
    speedB: 0.22,
    phase: 5.2,
    thickness: 190,
    colorStops: ['rgba(66, 107, 255, 0.22)', 'rgba(57, 41, 168, 0.16)', 'rgba(2, 3, 9, 0)'],
    parallaxFactor: 14,
  },
];

export function AtmosphericWaves({ calmMode = false }: AtmosphericWavesProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const calmRef = useRef(calmMode);
  calmRef.current = calmMode;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = 1; // Soft atmospheric blur looks silky at 1x and stays locked 60fps everywhere

    const pointer = { x: 0.5, y: 0.5, tx: 0.5, ty: 0.5 };
    let scrollNorm = 0;

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      // Soft atmospheric aurora waves look silky at 0.5x scale and cost 75% fewer pixels
      dpr = 0.5;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();

    const handlePointerMove = (e: PointerEvent) => {
      if (e.pointerType !== 'mouse') return;
      pointer.tx = clamp(e.clientX / Math.max(1, width), 0, 1);
      pointer.ty = clamp(e.clientY / Math.max(1, height), 0, 1);
    };

    const handleScroll = () => {
      const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      scrollNorm = clamp(window.scrollY / maxScroll, 0, 1);
    };

    handleScroll();

    const renderFrame = (timeSec: number) => {
      pointer.x = lerp(pointer.x, pointer.tx, 0.08);
      pointer.y = lerp(pointer.y, pointer.ty, 0.08);

      ctx.clearRect(0, 0, width, height);

      const isCalm = calmRef.current;
      const intensity = isCalm ? 0.42 : lerp(0.84, 1.18, scrollNorm);
      const mouseOffsetX = (pointer.x - 0.5) * 90;
      const mouseOffsetY = (pointer.y - 0.5) * 32;

      // Upper deep midnight-navy atmospheric bloom (subtle depth)
      const topGrad = ctx.createRadialGradient(
        width * (0.5 + (pointer.x - 0.5) * 0.08),
        height * 0.14,
        20,
        width * 0.5,
        height * 0.14,
        Math.max(width, height) * 0.62
      );
      topGrad.addColorStop(0, `rgba(8, 15, 36, ${(0.55 * intensity).toFixed(3)})`);
      topGrad.addColorStop(0.55, `rgba(57, 41, 168, ${(0.08 * intensity).toFixed(3)})`);
      topGrad.addColorStop(1, 'rgba(2, 3, 9, 0)');
      ctx.fillStyle = topGrad;
      ctx.fillRect(0, 0, width, height);

      // Soft lower luminous ocean / aurora energy waves
      ctx.save();
      ctx.globalCompositeOperation = 'screen';

      const ribbons = width < 768 ? WAVE_RIBBONS.slice(0, 2) : WAVE_RIBBONS;
      const stepX = width < 768 ? 64 : 48;

      for (let r = 0; r < ribbons.length; r++) {
        const spec = ribbons[r];
        const scrollLift = scrollNorm * (65 + r * 22);
        const baseY =
          height * spec.baseYRatio - scrollLift + mouseOffsetY * (spec.parallaxFactor / 26);

        ctx.beginPath();
        const pts: { x: number; y: number }[] = [];
        for (let x = -stepX; x <= width + stepX * 2; x += stepX) {
          const sx = x + mouseOffsetX * (spec.parallaxFactor / 30);
          const wave =
            Math.sin(sx * spec.freqA + timeSec * spec.speedA + spec.phase) * spec.amplitude +
            Math.sin(sx * spec.freqB + timeSec * spec.speedB + spec.phase * 1.7) *
              (spec.amplitude * 0.45) +
            Math.cos(sx * 0.0011 - timeSec * 0.12 + r) * (spec.amplitude * 0.25);

          pts.push({ x, y: baseY + wave });
        }

        const fillGrad = ctx.createLinearGradient(0, baseY - spec.thickness * 0.4, 0, height + 60);
        fillGrad.addColorStop(0, spec.colorStops[1]);
        fillGrad.addColorStop(0.35, spec.colorStops[0]);
        fillGrad.addColorStop(1, spec.colorStops[2]);

        ctx.moveTo(pts[0].x, height + 80);
        ctx.lineTo(pts[0].x, pts[0].y);
        for (let i = 1; i < pts.length - 1; i++) {
          const midX = (pts[i].x + pts[i + 1].x) * 0.5;
          const midY = (pts[i].y + pts[i + 1].y) * 0.5;
          ctx.quadraticCurveTo(pts[i].x, pts[i].y, midX, midY);
        }
        const last = pts[pts.length - 1];
        ctx.lineTo(last.x, last.y);
        ctx.lineTo(last.x, height + 80);
        ctx.closePath();

        ctx.globalAlpha = clamp(intensity, 0.25, 1);
        ctx.fillStyle = fillGrad;
        ctx.fill();

        // Luminous aurora ridge highlight along the wave crest
        ctx.beginPath();
        ctx.moveTo(pts[0].x, pts[0].y);
        for (let i = 1; i < pts.length - 1; i++) {
          const midX = (pts[i].x + pts[i + 1].x) * 0.5;
          const midY = (pts[i].y + pts[i + 1].y) * 0.5;
          ctx.quadraticCurveTo(pts[i].x, pts[i].y, midX, midY);
        }
        ctx.lineWidth = r === 1 ? 2.6 : 1.8;
        const ridgeGrad = ctx.createLinearGradient(0, 0, width, 0);
        ridgeGrad.addColorStop(0, 'rgba(22, 119, 255, 0)');
        ridgeGrad.addColorStop(0.28, r % 2 === 0 ? 'rgba(66, 107, 255, 0.36)' : 'rgba(0, 223, 255, 0.30)');
        ridgeGrad.addColorStop(0.68, r % 2 === 0 ? 'rgba(104, 61, 255, 0.36)' : 'rgba(168, 85, 247, 0.26)');
        ridgeGrad.addColorStop(1, 'rgba(57, 41, 168, 0)');
        ctx.strokeStyle = ridgeGrad;
        ctx.stroke();
      }

      ctx.restore();
    };

    renderFrame(0);

    if (prefersReducedMotion) {
      window.addEventListener('resize', resize, { passive: true });
      return () => window.removeEventListener('resize', resize);
    }

    let rafId = 0;
    let lastPaint = 0;
    let frameInterval = 34; // ~30fps for slow ambient aurora waves; adapts cleanly under load
    const start = performance.now();
    const tick = (now: number) => {
      if (!document.hidden && now - lastPaint >= frameInterval) {
        const t0 = performance.now();
        renderFrame((now - start) * 0.001);
        const dt = performance.now() - t0;
        frameInterval = dt > 12 ? 95 : 34;
        lastPaint = now;
      }
      rafId = window.requestAnimationFrame(tick);
    };

    rafId = window.requestAnimationFrame(tick);
    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    window.addEventListener('scroll', handleScroll, { passive: true });

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('scroll', handleScroll);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      data-testid="atmospheric-waves-canvas"
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 h-full w-full"
    />
  );
}
