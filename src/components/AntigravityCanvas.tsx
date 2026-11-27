import { useEffect, useRef } from 'react';
import {
  ANTIGRAVITY_PALETTE,
  RAINBOW_BOOST_PALETTE,
  createParticleField,
  lerp,
  stepParticleField,
  type AntigravityParticle,
  type PointerState,
} from '../utils/antigravityPhysics';

export function AntigravityCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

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
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let particles: AntigravityParticle[] = [];

    const pointer: PointerState = {
      x: width * 0.5,
      y: height * 0.4,
      targetX: width * 0.5,
      targetY: height * 0.4,
      active: false,
    };

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      particles = createParticleField(width, height, 2026);
    };

    resize();

    const handlePointerMove = (e: PointerEvent) => {
      pointer.targetX = e.clientX;
      pointer.targetY = e.clientY;
      pointer.active = true;
    };

    const handleTouchMove = (e: TouchEvent) => {
      if (e.touches.length > 0) {
        pointer.targetX = e.touches[0].clientX;
        pointer.targetY = e.touches[0].clientY;
        pointer.active = true;
      }
    };

    const handlePointerLeave = () => {
      pointer.active = false;
    };

    const drawFrame = (timeSec: number) => {
      ctx.clearRect(0, 0, width, height);

      // Smooth pointer interpolation
      pointer.x = lerp(pointer.x, pointer.targetX, 0.13);
      pointer.y = lerp(pointer.y, pointer.targetY, 0.13);

      const interactionRadius = width < 768 ? 135 : 172;

      if (!prefersReducedMotion) {
        stepParticleField(particles, pointer, timeSec, {
          interactionRadius,
        });
      }

      // Collect particles close to pointer for radar filaments
      const nearPointer: AntigravityParticle[] = [];
      const filamentRadius = interactionRadius * 1.05;
      const filamentRadiusSq = filamentRadius * filamentRadius;

      if (pointer.active) {
        for (let i = 0; i < particles.length; i++) {
          const p = particles[i];
          const dx = p.x - pointer.x;
          const dy = p.y - pointer.y;
          if (dx * dx + dy * dy < filamentRadiusSq) {
            nearPointer.push(p);
          }
        }

        // Draw faint forensic radar filaments between nearby dots & pointer
        ctx.lineWidth = 0.85;
        for (let i = 0; i < nearPointer.length; i++) {
          const a = nearPointer[i];
          const dPointer = Math.hypot(a.x - pointer.x, a.y - pointer.y);
          const pointerAlpha = Math.max(0, 1 - dPointer / filamentRadius) * 0.13;
          if (pointerAlpha > 0.01) {
            ctx.strokeStyle = `rgba(0, 240, 255, ${pointerAlpha.toFixed(3)})`;
            ctx.beginPath();
            ctx.moveTo(pointer.x, pointer.y);
            ctx.lineTo(a.x, a.y);
            ctx.stroke();
          }

          for (let j = i + 1; j < nearPointer.length; j++) {
            const b = nearPointer[j];
            const dist = Math.hypot(a.x - b.x, a.y - b.y);
            if (dist < 115) {
              const pairAlpha = (1 - dist / 115) * 0.14;
              ctx.strokeStyle = `rgba(0, 240, 255, ${pairAlpha.toFixed(3)})`;
              ctx.beginPath();
              ctx.moveTo(a.x, a.y);
              ctx.lineTo(b.x, b.y);
              ctx.stroke();
            }
          }
        }
      }

      // Render micro-dots & constellation micro-nodes
      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        const baseColor = ANTIGRAVITY_PALETTE[p.colorIndex];
        const boost = p.boost;

        let r: number = baseColor.r;
        let g: number = baseColor.g;
        let b: number = baseColor.b;

        if (boost > 0.04) {
          const angle = Math.atan2(p.y - pointer.y, p.x - pointer.x);
          const normalizedAngle = (angle + Math.PI) / (Math.PI * 2);
          const rainbowIdx =
            Math.floor((normalizedAngle + timeSec * 0.12) * RAINBOW_BOOST_PALETTE.length) %
            RAINBOW_BOOST_PALETTE.length;
          const neon = RAINBOW_BOOST_PALETTE[(rainbowIdx + RAINBOW_BOOST_PALETTE.length) % RAINBOW_BOOST_PALETTE.length];
          const mix = Math.min(0.85, boost * 0.9);
          r = Math.round(lerp(r, neon.r, mix));
          g = Math.round(lerp(g, neon.g, mix));
          b = Math.round(lerp(b, neon.b, mix));
        }

        const alpha = Math.min(0.96, p.baseAlpha + boost * 0.58);
        const radius = p.radius * (1 + boost * 0.85);

        // Soft luminescence halo for cursor-excited micro-nodes
        if (boost > 0.15) {
          ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${(boost * 0.24).toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(p.x, p.y, radius * 2.8, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, radius, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    // Draw initial frame immediately
    drawFrame(0);

    if (prefersReducedMotion) {
      window.addEventListener('resize', resize);
      return () => {
        window.removeEventListener('resize', resize);
      };
    }

    let rafId = 0;
    const startTime = performance.now();

    const loop = (now: number) => {
      if (!document.hidden) {
        drawFrame((now - startTime) * 0.001);
      }
      rafId = window.requestAnimationFrame(loop);
    };

    rafId = window.requestAnimationFrame(loop);

    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    window.addEventListener('touchmove', handleTouchMove, { passive: true });
    document.addEventListener('mouseleave', handlePointerLeave);
    window.addEventListener('blur', handlePointerLeave);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('touchmove', handleTouchMove);
      document.removeEventListener('mouseleave', handlePointerLeave);
      window.removeEventListener('blur', handlePointerLeave);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      data-testid="antigravity-canvas"
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 h-full w-full"
    />
  );
}
