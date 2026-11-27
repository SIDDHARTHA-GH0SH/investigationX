import { useEffect, useRef } from 'react';
import { clamp, computeCinematicScrollMetrics, lerp } from '../utils/particleFieldEngine';

interface RibbonDescriptor {
  tiltX: number;
  tiltY: number;
  tiltZ: number;
  speed: number;
  wobbleAmp: number;
  wobbleFreq: number;
  radiusFactor: number;
  width: number;
  hueStart: string;
  hueMid: string;
  hueEnd: string;
  phase: number;
}

const INTERNAL_RIBBONS: RibbonDescriptor[] = [
  {
    tiltX: 0.48,
    tiltY: 0.2,
    tiltZ: 0.15,
    speed: 0.52,
    wobbleAmp: 0.14,
    wobbleFreq: 3,
    radiusFactor: 0.88,
    width: 2.3,
    hueStart: 'rgba(0, 223, 255, 0.92)',
    hueMid: 'rgba(22, 119, 255, 0.68)',
    hueEnd: 'rgba(104, 61, 255, 0.18)',
    phase: 0.2,
  },
  {
    tiltX: -0.62,
    tiltY: 0.55,
    tiltZ: -0.25,
    speed: -0.44,
    wobbleAmp: 0.17,
    wobbleFreq: 2,
    radiusFactor: 0.81,
    width: 2.0,
    hueStart: 'rgba(191, 232, 255, 0.92)',
    hueMid: 'rgba(66, 107, 255, 0.72)',
    hueEnd: 'rgba(168, 85, 247, 0.24)',
    phase: 1.5,
  },
  {
    tiltX: 0.92,
    tiltY: -0.35,
    tiltZ: 0.65,
    speed: 0.36,
    wobbleAmp: 0.16,
    wobbleFreq: 4,
    radiusFactor: 0.74,
    width: 1.8,
    hueStart: 'rgba(0, 223, 255, 0.76)',
    hueMid: 'rgba(104, 61, 255, 0.64)',
    hueEnd: 'rgba(255, 59, 200, 0.22)',
    phase: 2.9,
  },
  {
    tiltX: -0.28,
    tiltY: -0.82,
    tiltZ: 0.42,
    speed: 0.61,
    wobbleAmp: 0.13,
    wobbleFreq: 3,
    radiusFactor: 0.92,
    width: 1.5,
    hueStart: 'rgba(235, 248, 255, 0.95)',
    hueMid: 'rgba(0, 223, 255, 0.65)',
    hueEnd: 'rgba(22, 119, 255, 0.16)',
    phase: 4.1,
  },
  {
    tiltX: 1.24,
    tiltY: 0.7,
    tiltZ: -0.5,
    speed: -0.31,
    wobbleAmp: 0.18,
    wobbleFreq: 2,
    radiusFactor: 0.65,
    width: 2.4,
    hueStart: 'rgba(104, 61, 255, 0.78)',
    hueMid: 'rgba(66, 107, 255, 0.52)',
    hueEnd: 'rgba(0, 223, 255, 0.16)',
    phase: 5.4,
  },
  {
    tiltX: -1.05,
    tiltY: 0.18,
    tiltZ: 0.88,
    speed: 0.48,
    wobbleAmp: 0.12,
    wobbleFreq: 5,
    radiusFactor: 0.84,
    width: 1.35,
    hueStart: 'rgba(147, 197, 253, 0.88)',
    hueMid: 'rgba(22, 119, 255, 0.56)',
    hueEnd: 'rgba(168, 85, 247, 0.2)',
    phase: 0.95,
  },
  {
    tiltX: 0.18,
    tiltY: 1.15,
    tiltZ: -0.78,
    speed: -0.56,
    wobbleAmp: 0.15,
    wobbleFreq: 3,
    radiusFactor: 0.78,
    width: 1.7,
    hueStart: 'rgba(0, 223, 255, 0.84)',
    hueMid: 'rgba(66, 107, 255, 0.58)',
    hueEnd: 'rgba(255, 59, 200, 0.16)',
    phase: 3.45,
  },
];

function rotatePoint3D(
  x: number,
  y: number,
  z: number,
  rx: number,
  ry: number,
  rz: number
): [number, number, number] {
  // Rotate around X
  const cx = Math.cos(rx);
  const sx = Math.sin(rx);
  const y1 = y * cx - z * sx;
  const z1 = y * sx + z * cx;

  // Rotate around Y
  const cy = Math.cos(ry);
  const sy = Math.sin(ry);
  const x2 = x * cy + z1 * sy;
  const z2 = -x * sy + z1 * cy;

  // Rotate around Z
  const cz = Math.cos(rz);
  const sz = Math.sin(rz);
  const x3 = x2 * cz - y1 * sz;
  const y3 = x2 * sz + y1 * cz;

  return [x3, y3, z2];
}

export function HolographicOrb() {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    let size = 320;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const mouse = {
      nx: 0,
      ny: 0,
      tnx: 0,
      tny: 0,
      proximity: 0,
      tProximity: 0,
    };

    const resize = () => {
      const rect = container.getBoundingClientRect();
      size = Math.max(210, Math.min(360, Math.round(rect.width || 300)));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(size * dpr);
      canvas.height = Math.floor(size * dpr);
      canvas.style.width = `${size}px`;
      canvas.style.height = `${size}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();

    const handlePointerMove = (e: PointerEvent) => {
      if (e.pointerType !== 'mouse') return;
      const rect = container.getBoundingClientRect();
      const cx = rect.left + rect.width * 0.5;
      const cy = rect.top + rect.height * 0.5;
      const dx = e.clientX - cx;
      const dy = e.clientY - cy;
      mouse.tnx = clamp(dx / (window.innerWidth * 0.45), -1, 1);
      mouse.tny = clamp(dy / (window.innerHeight * 0.45), -1, 1);

      const dist = Math.hypot(dx, dy);
      mouse.tProximity = clamp(1 - dist / (size * 1.15), 0, 1);
    };

    const handleLeave = () => {
      mouse.tnx = 0;
      mouse.tny = 0;
      mouse.tProximity = 0;
    };

    const drawOrb = (timeSec: number) => {
      mouse.nx = lerp(mouse.nx, mouse.tnx, 0.08);
      mouse.ny = lerp(mouse.ny, mouse.tny, 0.08);
      mouse.proximity = lerp(mouse.proximity, mouse.tProximity, 0.08);

      const maxScroll = Math.max(
        window.innerHeight * 2,
        document.documentElement.scrollHeight - window.innerHeight
      );
      const scroll = computeCinematicScrollMetrics(window.scrollY, window.innerHeight, maxScroll);

      // Gentle float & scroll rise transform applied via GPU transform on container
      const floatY = prefersReducedMotion ? 0 : Math.sin(timeSec * 1.15) * 7;
      container.style.transform = `translate3d(${(mouse.nx * 10).toFixed(1)}px, ${(floatY + scroll.orbRiseY * 0.55).toFixed(1)}px, 0) scale(${lerp(1, 1.18, scroll.orbExpand).toFixed(3)})`;
      container.style.opacity = clamp(0.18 + scroll.orbOpacity * 0.82, 0.18, 1).toFixed(3);

      ctx.clearRect(0, 0, size, size);

      const cx = size * 0.5;
      const cy = size * 0.5;
      const baseRadius = size * 0.365;
      const energyBoost = 1 + mouse.proximity * 0.28 + scroll.orbExpand * 0.22;

      // 1. Volumetric outer atmospheric aura
      const auraGrad = ctx.createRadialGradient(
        cx + mouse.nx * 14,
        cy + mouse.ny * 14,
        baseRadius * 0.35,
        cx,
        cy,
        baseRadius * 1.42
      );
      auraGrad.addColorStop(0, `rgba(22, 119, 255, ${(0.22 * energyBoost).toFixed(3)})`);
      auraGrad.addColorStop(0.55, `rgba(104, 61, 255, ${(0.14 * energyBoost).toFixed(3)})`);
      auraGrad.addColorStop(0.82, `rgba(0, 223, 255, ${(0.06 * energyBoost).toFixed(3)})`);
      auraGrad.addColorStop(1, 'rgba(2, 3, 9, 0)');
      ctx.fillStyle = auraGrad;
      ctx.beginPath();
      ctx.arc(cx, cy, baseRadius * 1.42, 0, Math.PI * 2);
      ctx.fill();

      // 2. Transparent dark-blue liquid core with organic silhouette deformation
      ctx.save();
      ctx.beginPath();
      const shellSteps = 96;
      for (let i = 0; i <= shellSteps; i++) {
        const theta = (i / shellSteps) * Math.PI * 2;
        const morph =
          Math.sin(theta * 3 + timeSec * 1.1) * 2.4 +
          Math.cos(theta * 5 - timeSec * 0.85) * 1.6 +
          Math.sin(theta * 2 + mouse.nx * 2.5) * 1.8;
        const r = baseRadius + morph * (1 + scroll.orbExpand * 0.7);
        const px = cx + Math.cos(theta) * r;
        const py = cy + Math.sin(theta) * r;
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();

      // Nearly transparent deep navy interior with Fresnel rim brightening
      const coreGrad = ctx.createRadialGradient(
        cx - baseRadius * 0.24 + mouse.nx * 18,
        cy - baseRadius * 0.24 + mouse.ny * 18,
        baseRadius * 0.08,
        cx,
        cy,
        baseRadius * 1.04
      );
      coreGrad.addColorStop(0, 'rgba(10, 22, 58, 0.26)');
      coreGrad.addColorStop(0.58, 'rgba(5, 11, 32, 0.44)');
      coreGrad.addColorStop(0.84, `rgba(22, 119, 255, ${(0.28 * energyBoost).toFixed(3)})`);
      coreGrad.addColorStop(0.95, `rgba(0, 223, 255, ${(0.56 * energyBoost).toFixed(3)})`);
      coreGrad.addColorStop(1, `rgba(224, 244, 255, ${(0.72 * energyBoost).toFixed(3)})`);
      ctx.fillStyle = coreGrad;
      ctx.fill();

      // Clip interior translucent membranes & ribbons slightly beyond rim so scroll expansion breathes cleanly
      ctx.save();
      if (scroll.orbExpand < 0.35) {
        ctx.clip();
      }

      // 3. Overlapping translucent membrane-like surfaces inside the orb
      ctx.globalCompositeOperation = 'lighter';
      for (let m = 0; m < 3; m++) {
        const mAngle = timeSec * (0.38 + m * 0.14) * (m % 2 === 0 ? 1 : -1) + m * 2.1;
        const mx = cx + Math.cos(mAngle) * baseRadius * 0.22 + mouse.nx * 14;
        const my = cy + Math.sin(mAngle * 1.3) * baseRadius * 0.2 + mouse.ny * 14;
        const rx = baseRadius * (0.64 + Math.sin(timeSec + m) * 0.08);
        const ry = baseRadius * (0.36 + Math.cos(timeSec * 0.8 + m) * 0.07);

        ctx.save();
        ctx.translate(mx, my);
        ctx.rotate(mAngle * 0.65 + mouse.nx * 0.4);
        const memGrad = ctx.createRadialGradient(0, 0, rx * 0.05, 0, 0, rx);
        if (m === 0) {
          memGrad.addColorStop(0, 'rgba(0, 223, 255, 0.16)');
          memGrad.addColorStop(0.6, 'rgba(22, 119, 255, 0.11)');
          memGrad.addColorStop(1, 'rgba(22, 119, 255, 0)');
        } else if (m === 1) {
          memGrad.addColorStop(0, 'rgba(104, 61, 255, 0.18)');
          memGrad.addColorStop(0.65, 'rgba(66, 107, 255, 0.09)');
          memGrad.addColorStop(1, 'rgba(104, 61, 255, 0)');
        } else {
          memGrad.addColorStop(0, 'rgba(220, 242, 255, 0.15)');
          memGrad.addColorStop(0.55, 'rgba(0, 223, 255, 0.08)');
          memGrad.addColorStop(1, 'rgba(0, 223, 255, 0)');
        }
        ctx.scale(1, ry / rx);
        ctx.fillStyle = memGrad;
        ctx.beginPath();
        ctx.arc(0, 0, rx, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }

      // 4. 3D-Projected Luminous Curved Liquid-Light Energy Ribbons
      const ribbonExpansion = 1 + scroll.orbExpand * 0.34;
      const samples = 72;

      for (let rIdx = 0; rIdx < INTERNAL_RIBBONS.length; rIdx++) {
        const rb = INTERNAL_RIBBONS[rIdx];
        const rotX = rb.tiltX + Math.sin(timeSec * 0.34 + rb.phase) * 0.42 + mouse.ny * 0.55;
        const rotY = rb.tiltY + timeSec * rb.speed * 0.55 + mouse.nx * 0.65;
        const rotZ = rb.tiltZ + Math.cos(timeSec * 0.28 + rb.phase) * 0.35;

        const projected: { x: number; y: number; z: number }[] = [];

        for (let s = 0; s <= samples; s++) {
          const u = (s / samples) * Math.PI * 2;
          const wave =
            1 +
            Math.sin(u * rb.wobbleFreq + timeSec * 1.45 + rb.phase) * rb.wobbleAmp +
            Math.cos(u * 2 - timeSec * 0.9 + rIdx) * (rb.wobbleAmp * 0.45);
          const rad = baseRadius * rb.radiusFactor * wave * ribbonExpansion;

          const lx = Math.cos(u) * rad;
          const ly = Math.sin(u) * rad * 0.92;
          const lz =
            Math.sin(u * 2 + timeSec * 1.15 + rb.phase) * (baseRadius * 0.24 * ribbonExpansion);

          const [px, py, pz] = rotatePoint3D(lx, ly, lz, rotX, rotY, rotZ);
          const perspective = 420 / (420 - pz * 0.65);

          projected.push({
            x: cx + px * perspective,
            y: cy + py * perspective,
            z: pz,
          });
        }

        // Draw ribbon as glowing soft bloom underlayer + crisp luminous filament core
        const first = projected[0];
        const mid = projected[Math.floor(samples / 2)];
        const grad = ctx.createLinearGradient(first.x, first.y, mid.x, mid.y);
        grad.addColorStop(0, rb.hueStart);
        grad.addColorStop(0.5, rb.hueMid);
        grad.addColorStop(1, rb.hueEnd);

        ctx.beginPath();
        ctx.moveTo(projected[0].x, projected[0].y);
        for (let s = 1; s < projected.length - 1; s++) {
          const mx = (projected[s].x + projected[s + 1].x) * 0.5;
          const my = (projected[s].y + projected[s + 1].y) * 0.5;
          ctx.quadraticCurveTo(projected[s].x, projected[s].y, mx, my);
        }
        ctx.closePath();

        // Soft volumetric ribbon halo
        ctx.strokeStyle = grad;
        ctx.lineWidth = rb.width * 3.4;
        ctx.globalAlpha = 0.16 * energyBoost;
        ctx.stroke();

        // Crisp liquid-light filament
        ctx.lineWidth = rb.width;
        ctx.globalAlpha = 0.72 * energyBoost;
        ctx.stroke();
      }

      ctx.restore(); // end interior clip

      // 5. Fresnel outer rim illumination & bright white-blue specular edge arcs
      ctx.globalCompositeOperation = 'lighter';

      // Full Fresnel electric-blue glass rim
      ctx.beginPath();
      for (let i = 0; i <= shellSteps; i++) {
        const theta = (i / shellSteps) * Math.PI * 2;
        const morph =
          Math.sin(theta * 3 + timeSec * 1.1) * 2.4 +
          Math.cos(theta * 5 - timeSec * 0.85) * 1.6 +
          Math.sin(theta * 2 + mouse.nx * 2.5) * 1.8;
        const r = baseRadius + morph * (1 + scroll.orbExpand * 0.7);
        const px = cx + Math.cos(theta) * r;
        const py = cy + Math.sin(theta) * r;
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();

      const rimGrad = ctx.createLinearGradient(
        cx - baseRadius,
        cy - baseRadius,
        cx + baseRadius,
        cy + baseRadius
      );
      rimGrad.addColorStop(0, 'rgba(235, 248, 255, 0.95)');
      rimGrad.addColorStop(0.28, 'rgba(0, 223, 255, 0.85)');
      rimGrad.addColorStop(0.62, 'rgba(22, 119, 255, 0.72)');
      rimGrad.addColorStop(0.88, 'rgba(104, 61, 255, 0.78)');
      rimGrad.addColorStop(1, 'rgba(0, 223, 255, 0.88)');

      ctx.strokeStyle = rimGrad;
      ctx.lineWidth = 4.5;
      ctx.globalAlpha = 0.24 * energyBoost;
      ctx.stroke();

      ctx.lineWidth = 1.65;
      ctx.globalAlpha = 0.88 * energyBoost;
      ctx.stroke();

      // Selected bright white-blue specular edge arcs (top-left & bottom-right)
      const arcShift = timeSec * 0.22 + mouse.nx * 0.35;
      ctx.beginPath();
      ctx.arc(cx, cy, baseRadius + 0.5, -Math.PI * 0.82 + arcShift, -Math.PI * 0.24 + arcShift);
      ctx.strokeStyle = 'rgba(240, 249, 255, 0.94)';
      ctx.lineWidth = 2.1;
      ctx.globalAlpha = 0.78;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx, cy, baseRadius + 0.5, Math.PI * 0.12 - arcShift * 0.6, Math.PI * 0.52 - arcShift * 0.6);
      ctx.strokeStyle = 'rgba(168, 85, 247, 0.75)';
      ctx.lineWidth = 1.6;
      ctx.globalAlpha = 0.55;
      ctx.stroke();

      ctx.restore();
    };

    drawOrb(0);

    if (prefersReducedMotion) {
      window.addEventListener('resize', resize, { passive: true });
      return () => window.removeEventListener('resize', resize);
    }

    let isInView = true;
    const observer =
      typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              isInView = Boolean(entries[0]?.isIntersecting);
            },
            { threshold: 0.02 }
          )
        : null;
    observer?.observe(container);

    let rafId = 0;
    let lastDraw = 0;
    let minInterval = 16;
    const start = performance.now();
    const tick = (now: number) => {
      if (isInView && !document.hidden && now - lastDraw >= minInterval) {
        const t0 = performance.now();
        drawOrb((now - start) * 0.001);
        const workMs = performance.now() - t0;
        minInterval = workMs > 12 ? 60 : 16;
        lastDraw = now;
      }
      rafId = window.requestAnimationFrame(tick);
    };

    rafId = window.requestAnimationFrame(tick);
    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    document.addEventListener('mouseleave', handleLeave);

    return () => {
      window.cancelAnimationFrame(rafId);
      observer?.disconnect();
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', handlePointerMove);
      document.removeEventListener('mouseleave', handleLeave);
    };
  }, []);

  return (
    <div
      ref={containerRef}
      style={{ willChange: 'transform, opacity' }}
      className="relative mx-auto flex h-[184px] w-[184px] items-center justify-center sm:h-[268px] sm:w-[268px] lg:h-[300px] lg:w-[300px]"
    >
      <canvas
        ref={canvasRef}
        data-testid="holographic-orb-canvas"
        aria-label="Interactive holographic energy sphere"
        role="img"
        className="h-full w-full"
      />
    </div>
  );
}
