import { useEffect, useRef } from 'react';
import {
  clamp,
  computeDnaScrollScene,
  computeDnaSpineGeometry,
  createDigitalDnaField,
  getAdaptiveDnaParticleCount,
  lerp,
  projectDigitalDnaFrame,
  type DnaParticle,
  type DnaProjectedParticle,
  type DnaSpineGeometry,
} from '../utils/digitalDnaEngine';

interface DigitalDnaCanvasProps {
  calmMode?: boolean;
}

interface GlowSpriteSet {
  cyan: HTMLCanvasElement;
  blue: HTMLCanvasElement;
  violet: HTMLCanvasElement;
  magenta: HTMLCanvasElement;
  orange: HTMLCanvasElement;
  green: HTMLCanvasElement;
}

function createGlowSprite(r: number, g: number, b: number): HTMLCanvasElement {
  const size = 40;
  const off = document.createElement('canvas');
  off.width = size;
  off.height = size;
  const octx = off.getContext('2d');
  if (!octx) return off;

  const half = size / 2;
  const grad = octx.createRadialGradient(half, half, 0.5, half, half, half);
  grad.addColorStop(0, `rgba(255, 255, 255, 0.92)`);
  grad.addColorStop(0.22, `rgba(${r}, ${g}, ${b}, 0.72)`);
  grad.addColorStop(0.55, `rgba(${r}, ${g}, ${b}, 0.22)`);
  grad.addColorStop(1, `rgba(${r}, ${g}, ${b}, 0)`);
  octx.fillStyle = grad;
  octx.fillRect(0, 0, size, size);
  return off;
}

export function DigitalDnaCanvas({ calmMode = false }: DigitalDnaCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const calmRef = useRef(calmMode);
  calmRef.current = calmMode;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d', { alpha: true });
    if (!ctx) return;

    const prefersReducedMotion =
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
    const finePointer =
      window.matchMedia?.('(pointer: fine)').matches ?? true;

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    let geometry: DnaSpineGeometry = computeDnaSpineGeometry(width, height);
    let particles: DnaParticle[] = createDigitalDnaField(
      getAdaptiveDnaParticleCount(width, calmRef.current, prefersReducedMotion),
      1337
    );
    const projectedBuffer: DnaProjectedParticle[] = [];

    const sprites: GlowSpriteSet = {
      cyan: createGlowSprite(0, 229, 255),
      blue: createGlowSprite(0, 102, 255),
      violet: createGlowSprite(120, 58, 255),
      magenta: createGlowSprite(255, 54, 188),
      orange: createGlowSprite(255, 173, 54),
      green: createGlowSprite(57, 255, 136),
    };

    const pointer = {
      x: -9999,
      y: -9999,
      targetX: -9999,
      targetY: -9999,
      active: false,
      parallaxX: 0,
      parallaxY: 0,
      targetParallaxX: 0,
      targetParallaxY: 0,
    };

    let lastCalm = calmRef.current;

    const rebuildField = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 1.75);
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      geometry = computeDnaSpineGeometry(width, height);
      particles = createDigitalDnaField(
        getAdaptiveDnaParticleCount(width, calmRef.current, prefersReducedMotion),
        1337
      );
      lastCalm = calmRef.current;
    };

    rebuildField();

    const onPointerMove = (e: PointerEvent) => {
      pointer.targetX = e.clientX;
      pointer.targetY = e.clientY;
      pointer.active = true;
      if (width > 0 && height > 0) {
        pointer.targetParallaxX = clamp((e.clientX / width - 0.5) * 2, -1, 1);
        pointer.targetParallaxY = clamp((e.clientY / height - 0.5) * 2, -1, 1);
      }
    };

    const onPointerLeave = () => {
      pointer.active = false;
      pointer.targetParallaxX = 0;
      pointer.targetParallaxY = 0;
    };

    const onTouchStart = (e: TouchEvent) => {
      const touch = e.touches[0];
      if (!touch) return;
      pointer.targetX = touch.clientX;
      pointer.targetY = touch.clientY;
      pointer.x = touch.clientX;
      pointer.y = touch.clientY;
      pointer.active = true;
    };

    const onTouchEnd = () => {
      pointer.active = false;
    };

    const drawAtmosphericBackdrop = (lightingShift: number, calm: boolean) => {
      // Subtle volumetric electric-blue & violet diagonal aura aligned strictly along the DNA axis
      const alphaScale = calm ? 0.42 : 1;

      const x1 = geometry.centerX - geometry.dirX * geometry.spanLength * 0.24;
      const y1 = geometry.centerY - geometry.dirY * geometry.spanLength * 0.24;
      const g1 = ctx.createRadialGradient(x1, y1, 12, x1, y1, Math.max(width, height) * 0.46);
      g1.addColorStop(0, `rgba(0, 102, 255, ${(0.17 * alphaScale).toFixed(3)})`);
      g1.addColorStop(0.42, `rgba(120, 58, 255, ${(0.085 * alphaScale).toFixed(3)})`);
      g1.addColorStop(1, 'rgba(2, 2, 5, 0)');
      ctx.fillStyle = g1;
      ctx.fillRect(0, 0, width, height);

      const x2 = geometry.centerX + geometry.dirX * geometry.spanLength * 0.22;
      const y2 = geometry.centerY + geometry.dirY * geometry.spanLength * 0.22;
      const g2 = ctx.createRadialGradient(x2, y2, 10, x2, y2, Math.max(width, height) * 0.44);
      g2.addColorStop(
        0,
        `rgba(${Math.round(lerp(0, 120, lightingShift))}, ${Math.round(
          lerp(229, 58, lightingShift)
        )}, 255, ${(0.12 * alphaScale).toFixed(3)})`
      );
      g2.addColorStop(0.5, `rgba(0, 102, 255, ${(0.06 * alphaScale).toFixed(3)})`);
      g2.addColorStop(1, 'rgba(2, 2, 5, 0)');
      ctx.fillStyle = g2;
      ctx.fillRect(0, 0, width, height);
    };

    const drawParticleDot = (
      p: DnaProjectedParticle,
      dotAlphaScale: number,
      dirX: number,
      dirY: number
    ) => {
      const a = p.alpha * dotAlphaScale;
      if (a <= 0.015) return;

      // Flowing neon ribbon streak for selected strand particles during 50%-80% fly-through transition
      if (p.ribbonFactor > 0.04) {
        const ribbonLen = (24 + p.ribbonFactor * 54) * clamp(p.perspScale, 0.85, 1.6);
        ctx.globalAlpha = clamp(a * (0.34 + p.ribbonFactor * 0.42), 0.04, 0.78);
        ctx.strokeStyle = `rgb(${p.r},${p.g},${p.b})`;
        ctx.lineWidth = clamp(p.size * 0.95, 1, 2.35);
        ctx.beginPath();
        ctx.moveTo(p.sx - dirX * ribbonLen * 0.65, p.sy - dirY * ribbonLen * 0.65);
        ctx.lineTo(p.sx + dirX * ribbonLen * 0.35, p.sy + dirY * ribbonLen * 0.35);
        ctx.stroke();
      }

      // Subtle bloom sprite reserved for brightest foreground highlights & rainbow-energy peaks
      if ((p.depth > 0.56 && p.size > 1.55) || p.pulseBoost > 0.54) {
        const sprite =
          p.r > 190 && p.g > 110
            ? sprites.orange
            : p.r > 175
            ? sprites.magenta
            : p.g > 205 && p.b < 195
            ? sprites.green
            : p.g > 185
            ? sprites.cyan
            : p.r > 95
            ? sprites.violet
            : sprites.blue;
        const glowRadius = p.size * (3.6 + p.pulseBoost * 2.8);
        ctx.globalAlpha = clamp(a * (0.28 + p.pulseBoost * 0.34), 0.02, 0.66);
        ctx.drawImage(
          sprite,
          p.sx - glowRadius,
          p.sy - glowRadius,
          glowRadius * 2,
          glowRadius * 2
        );
      }

      ctx.globalAlpha = a;
      ctx.fillStyle = `rgb(${p.r},${p.g},${p.b})`;

      if (p.isDash && p.kind !== 'ambient') {
        const dashLen = p.size * 2.75;
        ctx.strokeStyle = `rgb(${p.r},${p.g},${p.b})`;
        ctx.lineWidth = Math.max(0.85, p.size * 0.72);
        ctx.beginPath();
        ctx.moveTo(p.sx - dirX * dashLen * 0.5, p.sy - dirY * dashLen * 0.5);
        ctx.lineTo(p.sx + dirX * dashLen * 0.5, p.sy + dirY * dashLen * 0.5);
        ctx.stroke();
      } else if (p.size <= 1.45) {
        const d = p.size * 1.65;
        ctx.fillRect(p.sx - d * 0.5, p.sy - d * 0.5, d, d);
      } else {
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, p.size, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    let rafId = 0;
    let lastDrawMs = 0;
    let lastAttrUpdateMs = 0;
    let cachedPinDistancePx: number | undefined;
    const startMs = performance.now();

    const measurePinDistance = () => {
      const runwayEl = document.querySelector<HTMLElement>(
        '[data-testid="pinned-hero-runway"]'
      );
      if (runwayEl) {
        cachedPinDistancePx = Math.max(height * 0.65, runwayEl.offsetHeight - height);
      } else {
        cachedPinDistancePx = undefined;
      }
    };

    measurePinDistance();

    const renderFrame = (nowMs: number) => {
      if (lastCalm !== calmRef.current) {
        rebuildField();
        measurePinDistance();
      } else if (!calmRef.current && cachedPinDistancePx === undefined) {
        measurePinDistance();
      }

      const dtSec = clamp((nowMs - (lastDrawMs || nowMs - 16)) / 1000, 0.008, 0.22);
      const timeSec = (nowMs - startMs) * 0.001;

      // Pinpoint pointer tracking for localized decoding; smooth lerp reserved for subtle camera parallax
      if (pointer.active) {
        pointer.x = pointer.targetX;
        pointer.y = pointer.targetY;
      }
      pointer.parallaxX = lerp(pointer.parallaxX, pointer.targetParallaxX, 0.06);
      pointer.parallaxY = lerp(pointer.parallaxY, pointer.targetParallaxY, 0.06);

      const maxScroll = Math.max(
        height * 2,
        document.documentElement.scrollHeight - height
      );
      const isMobile = width < 768;
      const scrollScene = calmRef.current
        ? {
            heroExit: 1,
            pinProgress: 1,
            phase: 'release' as const,
            enterStructure: 0,
            cameraZoom: 1.05,
            depthSeparation: 1,
            throughSpread: 0,
            ribbonIntensity: 0,
            backdropDarkness: 0.54,
            focusShiftX: 0.06,
            focusShiftY: 0,
            twistOffset: 0,
            dnaOpacity: 0.52,
            lightingShift: 0.35,
          }
        : computeDnaScrollScene(
            window.scrollY,
            height,
            maxScroll,
            cachedPinDistancePx,
            isMobile
          );

      const projected = projectDigitalDnaFrame(
        {
          particles,
          geometry,
          width,
          height,
          timeSec,
          nowMs,
          dtSec,
          pointerX: pointer.x,
          pointerY: pointer.y,
          pointerActive: pointer.active && (finePointer || isMobile),
          parallaxX: pointer.parallaxX,
          parallaxY: pointer.parallaxY,
          scrollScene,
          calmMode: calmRef.current,
          reducedMotion: prefersReducedMotion,
          decodeRadiusPx: isMobile ? 54 : 62,
        },
        projectedBuffer
      );

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      drawAtmosphericBackdrop(scrollScene.lightingShift, calmRef.current);

      const margin = 64;
      const decodedList: DnaProjectedParticle[] = [];

      // Pass 1: Back hemisphere (depth < 0)
      ctx.save();
      ctx.globalCompositeOperation = 'lighter';
      for (let i = 0; i < projected.length; i++) {
        const p = projected[i];
        if (p.depth >= 0) continue;
        if (
          p.sx < -margin ||
          p.sx > width + margin ||
          p.sy < -margin ||
          p.sy > height + margin
        ) {
          continue;
        }
        if (p.decodeBlend > 0.04) {
          decodedList.push(p);
        }
        const dotWeight = 1 - p.decodeBlend;
        if (dotWeight > 0.03) {
          drawParticleDot(p, dotWeight, geometry.dirX, geometry.dirY);
        }
      }

      // Pass 2: Front hemisphere (depth >= 0) — sharper, brighter foreground particles
      for (let i = 0; i < projected.length; i++) {
        const p = projected[i];
        if (p.depth < 0) continue;
        if (
          p.sx < -margin ||
          p.sx > width + margin ||
          p.sy < -margin ||
          p.sy > height + margin
        ) {
          continue;
        }
        if (p.decodeBlend > 0.04) {
          decodedList.push(p);
        }
        const dotWeight = 1 - p.decodeBlend;
        if (dotWeight > 0.03) {
          drawParticleDot(p, dotWeight, geometry.dirX, geometry.dirY);
        }
      }
      ctx.restore();

      // Pass 3: Localized Alphanumeric Decoded Characters (hero-only, 7-11px monospace, original neon color)
      if (decodedList.length > 0) {
        // Keep the clearest, closest foreground particles (max 58) so characters stay crisp & legible
        if (decodedList.length > 58) {
          decodedList.sort(
            (a, b) =>
              b.decodeBlend * (1.2 + b.depth * 0.4) -
              a.decodeBlend * (1.2 + a.depth * 0.4)
          );
          decodedList.length = 58;
        }

        ctx.save();
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        let currentFontPx = -1;

        for (let i = 0; i < decodedList.length; i++) {
          const p = decodedList[i];
          const fontPx = clamp(
            Math.round((7.4 + (p.depth + 1) * 1.25) * clamp(p.perspScale, 0.9, 1.16)),
            7,
            11
          );
          if (fontPx !== currentFontPx) {
            ctx.font = `600 ${fontPx}px "JetBrains Mono", ui-monospace, monospace`;
            currentFontPx = fontPx;
          }

          const charAlpha = clamp(
            p.decodeBlend * (0.58 + ((p.depth + 1) * 0.5) * 0.42) * scrollScene.dnaOpacity,
            0.08,
            1
          );
          // Preserve each particle's original blue, cyan, violet, or rainbow neon color
          const cr = Math.round(lerp(p.r, 245, p.decodeBlend * 0.14));
          const cg = Math.round(lerp(p.g, 250, p.decodeBlend * 0.14));
          const cb = Math.round(lerp(p.b, 255, p.decodeBlend * 0.1));

          ctx.globalAlpha = charAlpha;
          ctx.fillStyle = `rgb(${cr},${cg},${cb})`;
          ctx.fillText(p.char, p.sx, p.sy);
        }
        ctx.restore();
      }

      // Pass 4: Progressive obsidian depth veil behind incoming lower sections (70%-100%+)
      if (scrollScene.backdropDarkness > 0.01) {
        const veilAlpha = clamp(scrollScene.backdropDarkness * 0.78, 0, 0.58);
        const veilGrad = ctx.createLinearGradient(0, 0, 0, height);
        veilGrad.addColorStop(0, `rgba(2, 2, 5, ${(veilAlpha * 0.72).toFixed(3)})`);
        veilGrad.addColorStop(0.55, `rgba(2, 2, 5, ${veilAlpha.toFixed(3)})`);
        veilGrad.addColorStop(1, `rgba(5, 7, 16, ${(veilAlpha * 1.08).toFixed(3)})`);
        ctx.fillStyle = veilGrad;
        ctx.fillRect(0, 0, width, height);
      }

      // Expose live 3D camera & decode state cleanly on the canvas element (zero React re-renders)
      if (nowMs - lastAttrUpdateMs > 160) {
        canvas.setAttribute('data-decoded-count', String(decodedList.length));
        canvas.setAttribute('data-camera-zoom', scrollScene.cameraZoom.toFixed(2));
        canvas.setAttribute('data-pin-phase', scrollScene.phase);
        canvas.setAttribute('data-pin-progress', scrollScene.pinProgress.toFixed(2));
        lastAttrUpdateMs = nowMs;
      }
    };

    let timeoutId = 0;
    let alive = true;

    if (prefersReducedMotion) {
      renderFrame(performance.now());
    } else {
      const tick = (nowMs: number) => {
        if (!alive) return;
        if (document.hidden) {
          timeoutId = window.setTimeout(() => {
            if (alive) rafId = window.requestAnimationFrame(tick);
          }, 180);
          return;
        }

        const t0 = performance.now();
        renderFrame(nowMs);
        const workMs = performance.now() - t0;
        lastDrawMs = nowMs;

        // Hardware GPU: silky 60fps rAF. Software renderer: yield idle compositor window cleanly.
        if (workMs > 16) {
          const pauseMs = clamp(Math.round(workMs * 2.2), 45, 110);
          timeoutId = window.setTimeout(() => {
            if (alive) rafId = window.requestAnimationFrame(tick);
          }, pauseMs);
        } else {
          rafId = window.requestAnimationFrame(tick);
        }
      };
      rafId = window.requestAnimationFrame(tick);
    }

    const onResize = () => {
      rebuildField();
      measurePinDistance();
      if (prefersReducedMotion) {
        renderFrame(performance.now());
      }
    };

    window.addEventListener('resize', onResize, { passive: true });
    window.addEventListener('pointermove', onPointerMove, { passive: true });
    document.addEventListener('mouseleave', onPointerLeave);
    window.addEventListener('touchstart', onTouchStart, { passive: true });
    window.addEventListener('touchend', onTouchEnd, { passive: true });

    return () => {
      alive = false;
      window.cancelAnimationFrame(rafId);
      window.clearTimeout(timeoutId);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('pointermove', onPointerMove);
      document.removeEventListener('mouseleave', onPointerLeave);
      window.removeEventListener('touchstart', onTouchStart);
      window.removeEventListener('touchend', onTouchEnd);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      data-testid="digital-dna-canvas"
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 h-full w-full"
    />
  );
}
