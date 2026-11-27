import { useEffect, useRef } from 'react';
import { lerp } from '../utils/particleFieldEngine';

export type StoryVisualKind = 'lens' | 'rings' | 'x-formation' | 'cta-x';

interface StoryChapterVisualProps {
  kind: StoryVisualKind;
  className?: string;
}

interface XNode {
  scatterX: number;
  scatterY: number;
  targetX: number;
  targetY: number;
  phase: number;
  size: number;
  color: string;
}

function buildXNodes(width: number, height: number, count: number): XNode[] {
  const cx = width * 0.5;
  const cy = height * 0.5;
  const arm = Math.min(width, height) * 0.34;
  const nodes: XNode[] = [];
  const palette = ['#00DFFF', '#1677FF', '#426BFF', '#683DFF', '#A855F7', '#F5F7FF'];

  for (let i = 0; i < count; i++) {
    const diag = i % 2 === 0 ? 1 : -1;
    const t = ((Math.floor(i / 2) / Math.max(1, Math.floor(count / 2) - 1)) - 0.5) * 2;
    const jitter = Math.sin(i * 12.9898) * (arm * 0.085);
    const targetX = cx + t * arm + jitter;
    const targetY = cy + t * arm * diag + Math.cos(i * 7.31) * (arm * 0.085);

    const scatterAngle = i * 2.39996;
    const scatterRadius = Math.min(width, height) * (0.28 + ((i * 17) % 100) / 380);
    const scatterX = cx + Math.cos(scatterAngle) * scatterRadius;
    const scatterY = cy + Math.sin(scatterAngle) * scatterRadius;

    nodes.push({
      scatterX,
      scatterY,
      targetX,
      targetY,
      phase: (i * 0.31) % (Math.PI * 2),
      size: 1.1 + ((i * 7) % 10) * 0.14,
      color: palette[i % palette.length],
    });
  }

  return nodes;
}

export function StoryChapterVisual({ kind, className = '' }: StoryChapterVisualProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    let isInView = false;

    let width = container.clientWidth || 260;
    let height = container.clientHeight || 220;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let xNodes: XNode[] = [];

    const resize = () => {
      width = Math.max(180, container.clientWidth || 260);
      height = Math.max(160, container.clientHeight || 220);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (kind === 'x-formation' || kind === 'cta-x') {
        xNodes = buildXNodes(width, height, kind === 'cta-x' ? 190 : 120);
      }
    };

    resize();

    const draw = (timeSec: number) => {
      ctx.clearRect(0, 0, width, height);
      const cx = width * 0.5;
      const cy = height * 0.5;
      const minDim = Math.min(width, height);

      if (kind === 'lens') {
        // Chapter 01: Particle formation resembling a luminous scanning optical lens
        const outerR = minDim * 0.36;
        const glow = ctx.createRadialGradient(cx, cy, 4, cx, cy, outerR * 1.35);
        glow.addColorStop(0, 'rgba(0, 223, 255, 0.22)');
        glow.addColorStop(0.5, 'rgba(22, 119, 255, 0.08)');
        glow.addColorStop(1, 'rgba(2, 3, 9, 0)');
        ctx.fillStyle = glow;
        ctx.beginPath();
        ctx.arc(cx, cy, outerR * 1.35, 0, Math.PI * 2);
        ctx.fill();

        // Concentric particle aperture rings
        for (let ring = 0; ring < 3; ring++) {
          const r = outerR * (0.48 + ring * 0.26);
          const dots = 22 + ring * 14;
          const speed = (ring % 2 === 0 ? 1 : -1) * (0.28 + ring * 0.09);

          for (let i = 0; i < dots; i++) {
            const a = (i / dots) * Math.PI * 2 + timeSec * speed;
            const pulse = Math.sin(timeSec * 2 + i * 0.5 + ring) * 2.5;
            const px = cx + Math.cos(a) * (r + pulse);
            const py = cy + Math.sin(a) * (r + pulse);
            const alpha = 0.25 + ((Math.sin(a - timeSec * 1.8) + 1) * 0.35);
            ctx.fillStyle =
              ring === 1
                ? `rgba(0, 223, 255, ${alpha.toFixed(3)})`
                : `rgba(66, 107, 255, ${alpha.toFixed(3)})`;
            ctx.beginPath();
            ctx.arc(px, py, ring === 1 ? 1.7 : 1.25, 0, Math.PI * 2);
            ctx.fill();
          }
        }

        // Subtle sweeping optical focal arc
        const sweep = timeSec * 1.15;
        ctx.save();
        ctx.strokeStyle = 'rgba(0, 223, 255, 0.65)';
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(cx, cy, outerR * 0.74, sweep, sweep + 1.05);
        ctx.stroke();
        ctx.restore();
      } else if (kind === 'rings') {
        // Chapter 02: Multiple translucent blue rings rotating around a central light
        const rBase = minDim * 0.35;

        const core = ctx.createRadialGradient(cx, cy, 2, cx, cy, rBase * 0.75);
        core.addColorStop(0, 'rgba(240, 249, 255, 0.92)');
        core.addColorStop(0.22, 'rgba(0, 223, 255, 0.45)');
        core.addColorStop(0.55, 'rgba(22, 119, 255, 0.16)');
        core.addColorStop(1, 'rgba(2, 3, 9, 0)');
        ctx.fillStyle = core;
        ctx.beginPath();
        ctx.arc(cx, cy, rBase * 0.75, 0, Math.PI * 2);
        ctx.fill();

        ctx.save();
        ctx.globalCompositeOperation = 'lighter';
        for (let i = 0; i < 4; i++) {
          ctx.save();
          ctx.translate(cx, cy);
          ctx.rotate(timeSec * (0.28 + i * 0.09) * (i % 2 === 0 ? 1 : -1) + i * 0.65);
          const rx = rBase * (0.64 + i * 0.12);
          const ry = rx * (0.34 + Math.sin(timeSec * 0.7 + i) * 0.14);

          const ringGrad = ctx.createLinearGradient(-rx, 0, rx, 0);
          ringGrad.addColorStop(0, 'rgba(0, 223, 255, 0.72)');
          ringGrad.addColorStop(0.5, 'rgba(22, 119, 255, 0.35)');
          ringGrad.addColorStop(1, 'rgba(104, 61, 255, 0.68)');

          ctx.strokeStyle = ringGrad;
          ctx.lineWidth = i === 1 ? 2 : 1.35;
          ctx.beginPath();
          ctx.ellipse(0, 0, rx, Math.max(10, Math.abs(ry)), 0, 0, Math.PI * 2);
          ctx.stroke();

          // Orbiting light bead on each ring
          const beadA = timeSec * (1.2 + i * 0.35);
          ctx.fillStyle = '#E0F2FE';
          ctx.beginPath();
          ctx.arc(
            Math.cos(beadA) * rx,
            Math.sin(beadA) * Math.max(10, Math.abs(ry)),
            2.1,
            0,
            Math.PI * 2
          );
          ctx.fill();
          ctx.restore();
        }
        ctx.restore();
      } else {
        // Chapter 03 & Final CTA: Tiny scattered particles smoothly converging into an illuminated X
        const converge =
          prefersReducedMotion
            ? 0.96
            : kind === 'cta-x'
            ? 0.84 + Math.sin(timeSec * 0.65) * 0.12
            : 0.55 + Math.sin(timeSec * 0.85) * 0.43;

        const arm = minDim * 0.34;
        const glow = ctx.createRadialGradient(cx, cy, 4, cx, cy, arm * 1.45);
        glow.addColorStop(0, 'rgba(22, 119, 255, 0.22)');
        glow.addColorStop(0.55, 'rgba(104, 61, 255, 0.10)');
        glow.addColorStop(1, 'rgba(2, 3, 9, 0)');
        ctx.fillStyle = glow;
        ctx.beginPath();
        ctx.arc(cx, cy, arm * 1.45, 0, Math.PI * 2);
        ctx.fill();

        // Subtle glowing X backbone shimmer as particles lock in
        ctx.save();
        ctx.globalAlpha = Math.max(0, (converge - 0.5) * 0.65);
        const xGrad = ctx.createLinearGradient(cx - arm, cy - arm, cx + arm, cy + arm);
        xGrad.addColorStop(0, 'rgba(0, 223, 255, 0.65)');
        xGrad.addColorStop(0.5, 'rgba(66, 107, 255, 0.45)');
        xGrad.addColorStop(1, 'rgba(168, 85, 247, 0.65)');
        ctx.strokeStyle = xGrad;
        ctx.lineWidth = kind === 'cta-x' ? 2.2 : 1.5;
        ctx.beginPath();
        ctx.moveTo(cx - arm, cy - arm);
        ctx.lineTo(cx + arm, cy + arm);
        ctx.moveTo(cx + arm, cy - arm);
        ctx.lineTo(cx - arm, cy + arm);
        ctx.stroke();
        ctx.restore();

        for (let i = 0; i < xNodes.length; i++) {
          const n = xNodes[i];
          const px =
            lerp(n.scatterX, n.targetX, converge) +
            Math.cos(timeSec * 1.1 + n.phase) * (1 - converge) * 10;
          const py =
            lerp(n.scatterY, n.targetY, converge) +
            Math.sin(timeSec * 0.9 + n.phase) * (1 - converge) * 10;

          ctx.fillStyle = n.color;
          ctx.globalAlpha = 0.38 + converge * 0.56;
          ctx.beginPath();
          ctx.arc(px, py, n.size, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.globalAlpha = 1;
      }
    };

    draw(0);

    if (prefersReducedMotion) {
      window.addEventListener('resize', resize, { passive: true });
      return () => window.removeEventListener('resize', resize);
    }

    const observer =
      typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              isInView = Boolean(entries[0]?.isIntersecting);
            },
            { threshold: 0.05 }
          )
        : null;
    observer?.observe(container);

    let rafId = 0;
    const start = performance.now();
    const tick = (now: number) => {
      if (isInView && !document.hidden) {
        draw((now - start) * 0.001);
      }
      rafId = window.requestAnimationFrame(tick);
    };

    rafId = window.requestAnimationFrame(tick);
    window.addEventListener('resize', resize, { passive: true });

    return () => {
      window.cancelAnimationFrame(rafId);
      observer?.disconnect();
      window.removeEventListener('resize', resize);
    };
  }, [kind]);

  return (
    <div ref={containerRef} className={`relative w-full overflow-hidden ${className}`}>
      <canvas ref={canvasRef} aria-hidden="true" className="h-full w-full" />
    </div>
  );
}
