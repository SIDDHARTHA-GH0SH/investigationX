import { useEffect, useRef } from 'react';
import { lerp } from '../utils/particleFieldEngine';

interface CursorLightingProps {
  disabled?: boolean;
}

export function CursorLighting({ disabled = false }: CursorLightingProps) {
  const glowRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (disabled) return;
    const prefersReducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    const hasFinePointer = window.matchMedia?.('(pointer: fine)').matches;
    if (prefersReducedMotion || !hasFinePointer) return;

    const el = glowRef.current;
    if (!el) return;

    let x = window.innerWidth * 0.5;
    let y = window.innerHeight * 0.35;
    let tx = x;
    let ty = y;
    let visible = false;
    let rafId = 0;

    const tick = () => {
      rafId = 0;
      if (document.hidden) return;
      x = lerp(x, tx, 0.11);
      y = lerp(y, ty, 0.11);
      el.style.transform = `translate3d(${(x - 240).toFixed(1)}px, ${(y - 240).toFixed(1)}px, 0)`;
      if (Math.abs(tx - x) > 0.5 || Math.abs(ty - y) > 0.5) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const onPointerMove = (e: PointerEvent) => {
      if (e.pointerType !== 'mouse') return;
      tx = e.clientX;
      ty = e.clientY;
      if (!visible) {
        visible = true;
        el.style.opacity = '1';
      }
      if (!rafId) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const onLeave = () => {
      visible = false;
      el.style.opacity = '0';
    };

    window.addEventListener('pointermove', onPointerMove, { passive: true });
    document.addEventListener('mouseleave', onLeave);

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('pointermove', onPointerMove);
      document.removeEventListener('mouseleave', onLeave);
    };
  }, [disabled]);

  if (disabled) return null;

  return (
    <div
      ref={glowRef}
      aria-hidden="true"
      style={{
        opacity: 0,
        willChange: 'transform, opacity',
        background:
          'radial-gradient(circle, rgba(22, 119, 255, 0.14) 0%, rgba(0, 223, 255, 0.06) 30%, rgba(104, 61, 255, 0.04) 52%, transparent 72%)',
      }}
      className="pointer-events-none fixed left-0 top-0 z-[2] h-[480px] w-[480px] rounded-full transition-opacity duration-500"
    />
  );
}
