import { useEffect, useRef } from 'react';
import {
  INTERACTION_RAINBOW,
  MICRO_PARTICLE_COLORS,
  computeCinematicScrollMetrics,
  createMicroParticleField,
  lerp,
  stepMicroParticleField,
  type MicroParticle,
  type ReactivePointer,
} from '../utils/particleFieldEngine';

interface ReactiveParticleFieldProps {
  calmMode?: boolean;
}

export function ReactiveParticleField({ calmMode = false }: ReactiveParticleFieldProps) {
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
    const hasFinePointer =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(pointer: fine)').matches;

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    let particles: MicroParticle[] = [];

    const pointer: ReactivePointer = {
      x: width * 0.5,
      y: height * 0.45,
      targetX: width * 0.5,
      targetY: height * 0.45,
      vx: 0,
      vy: 0,
      speed: 0,
      active: false,
    };

    const rebuildField = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      particles = createMicroParticleField(width, height, calmRef.current, 9001);
    };

    rebuildField();

    const handlePointerMove = (e: PointerEvent) => {
      if (e.pointerType !== 'mouse' && !hasFinePointer) return;
      const dx = e.clientX - pointer.targetX;
      const dy = e.clientY - pointer.targetY;
      pointer.vx = lerp(pointer.vx, dx, 0.35);
      pointer.vy = lerp(pointer.vy, dy, 0.35);
      pointer.speed = Math.hypot(pointer.vx, pointer.vy);
      pointer.targetX = e.clientX;
      pointer.targetY = e.clientY;
      pointer.active = true;
    };

    const handlePointerLeave = () => {
      pointer.active = false;
    };

    const drawFrame = (timeSec: number) => {
      ctx.clearRect(0, 0, width, height);

      // Smooth pointer tracking + speed decay
      const prevX = pointer.x;
      const prevY = pointer.y;
      pointer.x = lerp(pointer.x, pointer.targetX, 0.16);
      pointer.y = lerp(pointer.y, pointer.targetY, 0.16);
      pointer.vx = lerp(pointer.vx, pointer.x - prevX, 0.2);
      pointer.vy = lerp(pointer.vy, pointer.y - prevY, 0.2);
      pointer.speed = lerp(pointer.speed, Math.hypot(pointer.vx, pointer.vy), 0.15);

      const maxScroll = Math.max(
        window.innerHeight * 2,
        document.documentElement.scrollHeight - window.innerHeight
      );
      const scrollMetrics = calmRef.current
        ? computeCinematicScrollMetrics(0, height, maxScroll)
        : computeCinematicScrollMetrics(window.scrollY, height, maxScroll);

      if (!prefersReducedMotion) {
        stepMicroParticleField(
          particles,
          pointer,
          width,
          height,
          timeSec,
          scrollMetrics,
          hasFinePointer && !calmRef.current
        );
      }

      // Render hundreds of crisp tiny pixels, light points, and subtle directional dashes
      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        const base = MICRO_PARTICLE_COLORS[p.colorIndex];
        let r: number = base.r;
        let g: number = base.g;
        let b: number = base.b;

        if (p.rainbowMix > 0.05) {
          const rainbowIdx =
            (p.rainbowHueIdx + Math.floor(timeSec * 1.4)) % INTERACTION_RAINBOW.length;
          const neon = INTERACTION_RAINBOW[rainbowIdx];
          r = Math.round(lerp(r, neon.r, p.rainbowMix));
          g = Math.round(lerp(g, neon.g, p.rainbowMix));
          b = Math.round(lerp(b, neon.b, p.rainbowMix));
        }

        const alpha = Math.min(0.95, p.baseAlpha + p.boost * 0.56);
        const radius = p.size * (1 + p.boost * 0.55);

        // Subtle miniature bloom strictly for cursor-excited particles
        if (p.boost > 0.25) {
          ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${(p.boost * 0.22).toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(p.x, p.y, radius * 3.1, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${alpha.toFixed(3)})`;

        if (p.isDash) {
          const velMag = Math.hypot(p.vx, p.vy);
          const angle = velMag > 0.25 ? Math.atan2(p.vy, p.vx) : p.phase;
          const dashLen = radius * (2.6 + Math.min(3.5, velMag * 0.7));
          ctx.strokeStyle = `rgba(${r}, ${g}, ${b}, ${alpha.toFixed(3)})`;
          ctx.lineWidth = Math.max(0.75, radius * 0.75);
          ctx.beginPath();
          ctx.moveTo(p.x - Math.cos(angle) * dashLen * 0.5, p.y - Math.sin(angle) * dashLen * 0.5);
          ctx.lineTo(p.x + Math.cos(angle) * dashLen * 0.5, p.y + Math.sin(angle) * dashLen * 0.5);
          ctx.stroke();
        } else if (radius <= 1.55) {
          // Crisp sub-1.6px micro-pixels render 4x faster with fillRect than arc paths
          const d = radius * 1.85;
          ctx.fillRect(p.x - d * 0.5, p.y - d * 0.5, d, d);
        } else {
          ctx.beginPath();
          ctx.arc(p.x, p.y, radius, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    };

    drawFrame(0);

    if (prefersReducedMotion) {
      window.addEventListener('resize', rebuildField, { passive: true });
      return () => window.removeEventListener('resize', rebuildField);
    }

    let rafId = 0;
    let lastDraw = 0;
    let minInterval = 16; // 60fps on GPU; automatically adapts if software CPU frame > 14ms
    const start = performance.now();
    const loop = (now: number) => {
      if (!document.hidden && now - lastDraw >= minInterval) {
        const t0 = performance.now();
        drawFrame((now - start) * 0.001);
        const workMs = performance.now() - t0;
        minInterval = workMs > 14 ? 56 : 16;
        lastDraw = now;
      }
      rafId = window.requestAnimationFrame(loop);
    };

    rafId = window.requestAnimationFrame(loop);
    window.addEventListener('resize', rebuildField, { passive: true });
    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    document.addEventListener('mouseleave', handlePointerLeave);
    window.addEventListener('blur', handlePointerLeave);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', rebuildField);
      window.removeEventListener('pointermove', handlePointerMove);
      document.removeEventListener('mouseleave', handlePointerLeave);
      window.removeEventListener('blur', handlePointerLeave);
    };
  }, [calmMode]);

  return (
    <canvas
      ref={canvasRef}
      data-testid="reactive-particle-canvas"
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-[1] h-full w-full"
    />
  );
}
