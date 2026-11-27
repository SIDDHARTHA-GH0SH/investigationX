export interface MicroParticle {
  id: number;
  baseX: number;
  baseY: number;
  x: number;
  y: number;
  vx: number;
  vy: number;
  depth: number; // 0.35 (far) to 1.0 (near)
  size: number;  // 0.7px to 2.2px
  isDash: boolean;
  baseAlpha: number;
  colorIndex: number;
  phase: number;
  speed: number;
  streamLane: number;
  boost: number;
  rainbowMix: number;
  rainbowHueIdx: number;
}

export interface ReactivePointer {
  x: number;
  y: number;
  targetX: number;
  targetY: number;
  vx: number;
  vy: number;
  speed: number;
  active: boolean;
}

export interface CinematicScrollMetrics {
  normalized: number; // 0..1 across full homepage
  heroFade: number;   // 0..1 during sequence 1
  orbRiseY: number;
  orbScale: number;
  orbExpand: number;  // 0..1 internal ribbon expansion
  orbOpacity: number;
  waveIntensity: number;
  tunnelFactor: number; // peaks during hero->tools transition
  toolsReveal: number;  // 0..1
  storyStreamFactor: number; // 0..1
}

export const MICRO_PARTICLE_COLORS = [
  { r: 22, g: 119, b: 255 },  // Electric blue #1677FF
  { r: 0, g: 223, b: 255 },   // Neon cyan #00DFFF
  { r: 220, g: 235, b: 255 }, // White-blue
  { r: 104, g: 61, b: 255 },  // Electric violet #683DFF
  { r: 168, g: 85, b: 247 },  // Neon purple #A855F7
  { r: 255, g: 59, b: 200 },  // Occasional neon magenta #FF3BC8
  { r: 57, g: 255, b: 136 },  // Occasional neon green #39FF88
  { r: 255, g: 158, b: 68 },  // Occasional amber-orange
] as const;

export const INTERACTION_RAINBOW = [
  { r: 0, g: 223, b: 255 },   // Cyan
  { r: 22, g: 119, b: 255 },  // Electric blue
  { r: 104, g: 61, b: 255 },  // Violet
  { r: 255, g: 59, b: 200 },  // Magenta
  { r: 255, g: 158, b: 68 },  // Orange
  { r: 57, g: 255, b: 136 },  // Neon green
] as const;

export function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

export function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

export function smoothstep(edge0: number, edge1: number, x: number): number {
  const t = clamp((x - edge0) / Math.max(0.0001, edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Adaptive particle count per device viewport class:
 * Desktop (>=1024px): 580-760, Tablet (768-1023px): 320, Mobile (<768px): 150.
 */
export function getAdaptiveParticleCount(width: number, calmMode = false): number {
  const base = width >= 1024 ? 640 : width >= 768 ? 320 : 150;
  return calmMode ? Math.round(base * 0.42) : base;
}

/**
 * Generates hundreds of micro-pixels, points of light, and tiny dashes across the viewport,
 * keeping the central text focal band slightly calmer for effortless legibility.
 */
export function createMicroParticleField(
  width: number,
  height: number,
  calmMode = false,
  seed = 9001
): MicroParticle[] {
  const w = Math.max(320, width);
  const h = Math.max(320, height);
  const count = getAdaptiveParticleCount(w, calmMode);
  const rng = mulberry32(seed);
  const particles: MicroParticle[] = [];

  for (let i = 0; i < count; i++) {
    let baseX = rng() * w;
    let baseY = rng() * h;

    // Softly steer excess density out of the central text column so hero copy stays serene
    const nx = (baseX / w - 0.5) * 2;
    const ny = (baseY / h - 0.54) * 2;
    const centerDist = Math.hypot(nx * 1.1, ny * 1.45);
    if (centerDist < 0.58 && rng() < 0.64) {
      const pushAngle = Math.atan2(ny, nx) + (rng() - 0.5) * 0.6;
      const targetR = 0.62 + rng() * 0.45;
      baseX = clamp(w * (0.5 + Math.cos(pushAngle) * targetR * 0.48), 8, w - 8);
      baseY = clamp(h * (0.52 + Math.sin(pushAngle) * targetR * 0.46), 8, h - 8);
    }

    const depth = 0.35 + rng() * 0.65;
    const size = 0.72 + rng() * 1.45 * (0.65 + depth * 0.35); // ~0.7px - 2.2px
    const isDash = rng() < 0.22;

    // Color weighting: ~88% electric blue, cyan, white-blue, violet; ~12% subtle accent sparks
    const roll = rng();
    let colorIndex = 0;
    if (roll < 0.32) colorIndex = 0;      // Electric blue
    else if (roll < 0.56) colorIndex = 1; // Cyan
    else if (roll < 0.74) colorIndex = 2; // White-blue
    else if (roll < 0.85) colorIndex = 3; // Electric violet
    else if (roll < 0.91) colorIndex = 4; // Neon purple
    else if (roll < 0.95) colorIndex = 5; // Magenta
    else if (roll < 0.98) colorIndex = 6; // Neon green
    else colorIndex = 7;                  // Orange

    const baseAlpha = (0.18 + rng() * 0.46) * (0.55 + depth * 0.45);

    particles.push({
      id: i,
      baseX,
      baseY,
      x: baseX,
      y: baseY,
      vx: 0,
      vy: 0,
      depth,
      size,
      isDash,
      baseAlpha: calmMode ? baseAlpha * 0.65 : baseAlpha,
      colorIndex,
      phase: rng() * Math.PI * 2,
      speed: 0.25 + rng() * 0.65,
      streamLane: Math.floor(rng() * 7),
      boost: 0,
      rainbowMix: 0,
      rainbowHueIdx: Math.floor(rng() * INTERACTION_RAINBOW.length),
    });
  }

  return particles;
}

/**
 * Computes scroll-linked 3D progression across the 4 cinematic homepage sequences.
 */
export function computeCinematicScrollMetrics(
  scrollY: number,
  viewportHeight: number,
  totalScrollableHeight: number
): CinematicScrollMetrics {
  const vh = Math.max(480, viewportHeight);
  const maxScroll = Math.max(vh * 2, totalScrollableHeight);
  const normalized = clamp(scrollY / maxScroll, 0, 1);

  const heroFade = smoothstep(0.02, 0.22, scrollY / vh);
  const orbRiseY = -135 * heroFade || 0;
  const orbScale = lerp(1, 1.38, smoothstep(0.05, 0.85, scrollY / vh));
  const orbExpand = smoothstep(0.08, 0.92, scrollY / vh);
  const orbOpacity = clamp(1 - smoothstep(0.35, 1.05, scrollY / vh), 0, 1);

  // Peaks in the hero -> tools transition corridor
  const tunnelIn = smoothstep(0.18, 0.58, scrollY / vh);
  const tunnelOut = 1 - smoothstep(0.75, 1.25, scrollY / vh);
  const tunnelFactor = clamp(tunnelIn * tunnelOut, 0, 1);

  const toolsReveal = smoothstep(0.28, 0.88, scrollY / vh);
  const storyStreamFactor = smoothstep(0.38, 0.72, normalized);
  const waveIntensity = lerp(0.72, 1.25, smoothstep(0.2, 0.85, normalized));

  return {
    normalized,
    heroFade,
    orbRiseY,
    orbScale,
    orbExpand,
    orbOpacity,
    waveIntensity,
    tunnelFactor,
    toolsReveal,
    storyStreamFactor,
  };
}

/**
 * Steps micro-particle physics with organic noise drift, scroll-driven stream/tunnel formations,
 * and genuine pointer position + velocity ripple/swirl/rainbow excitation.
 */
export function stepMicroParticleField(
  particles: MicroParticle[],
  pointer: ReactivePointer,
  width: number,
  height: number,
  timeSec: number,
  scrollMetrics: CinematicScrollMetrics,
  allowPointerInteraction: boolean
): void {
  const influenceRadius = width >= 1024 ? 155 : 118;
  const radiusSq = influenceRadius * influenceRadius;
  const speedBoost = clamp(pointer.speed / 26, 0, 1.65);

  const cx = width * 0.5;
  const cy = height * 0.5;

  for (let i = 0; i < particles.length; i++) {
    const p = particles[i];

    // Organic curl-like harmonic drift
    const angleNoise =
      Math.sin(p.baseY * 0.0042 + timeSec * p.speed * 0.55 + p.phase) +
      Math.cos(p.baseX * 0.0038 - timeSec * p.speed * 0.42);
    let targetX = p.baseX + Math.cos(angleNoise * 1.4) * (10 + p.depth * 14);
    let targetY = p.baseY + Math.sin(angleNoise * 1.4) * (8 + p.depth * 12);

    // Sequence 2: curved 3D wave/tunnel formation during hero -> tools transition
    if (scrollMetrics.tunnelFactor > 0.02) {
      const dxC = p.baseX - cx;
      const dyC = p.baseY - cy;
      const waveOffset = Math.sin(p.baseX * 0.01 + timeSec * 1.2 + p.depth * 3) * 34;
      const radialExpand = 1 + scrollMetrics.tunnelFactor * 0.24 * p.depth;
      targetX = lerp(targetX, cx + dxC * radialExpand, scrollMetrics.tunnelFactor * 0.72);
      targetY = lerp(targetY, cy + dyC * radialExpand + waveOffset, scrollMetrics.tunnelFactor * 0.72);
    }

    // Sequence 4: flowing horizontal streams through platform story & closing CTA
    if (scrollMetrics.storyStreamFactor > 0.05) {
      const laneY = ((p.streamLane + 0.5) / 7) * height;
      const streamWave = Math.sin(p.baseX * 0.008 + timeSec * 0.9 + p.streamLane) * 26;
      const flowShift = ((timeSec * (18 + p.depth * 24) + p.baseX) % width) - p.baseX;
      targetX += flowShift * 0.08 * scrollMetrics.storyStreamFactor;
      targetY = lerp(targetY, laneY + streamWave, scrollMetrics.storyStreamFactor * 0.26);
    }

    // Spring pull back toward natural equilibrium
    p.vx += (targetX - p.x) * 0.044;
    p.vy += (targetY - p.y) * 0.044;

    let targetBoost = scrollMetrics.tunnelFactor * 0.28;
    let targetRainbow =
      scrollMetrics.tunnelFactor > 0.25 && ((p.id + Math.floor(timeSec * 2)) % 9 === 0)
        ? scrollMetrics.tunnelFactor * 0.65
        : 0;

    if (allowPointerInteraction && pointer.active) {
      const dx = p.x - pointer.x;
      const dy = p.y - pointer.y;
      const distSq = dx * dx + dy * dy;

      if (distSq < radiusSq) {
        const dist = Math.sqrt(distSq) || 0.001;
        const proximity = 1 - dist / influenceRadius;
        const falloff = proximity * proximity;
        const nx = dx / dist;
        const ny = dy / dist;

        const forceScale = (1 + speedBoost * 0.9) * (0.6 + p.depth * 0.55);

        if (proximity > 0.42) {
          // Inner zone: gentle repulsion + swirling flow around pointer
          p.vx += (nx * 2.15 - ny * 0.72) * falloff * forceScale * 2.4;
          p.vy += (ny * 2.15 + nx * 0.72) * falloff * forceScale * 2.4;
        } else {
          // Outer wake: subtle swirl + gentle attraction toward pointer movement vector
          p.vx += (-ny * 0.65 + pointer.vx * 0.055) * proximity * forceScale;
          p.vy += (nx * 0.65 + pointer.vy * 0.055) * proximity * forceScale;
        }

        targetBoost = Math.max(targetBoost, proximity * (0.85 + speedBoost * 0.35));

        // Selected nearby particles briefly shimmer into rainbow spectrum
        if (proximity > 0.26 && p.id % 3 === 0) {
          targetRainbow = Math.max(targetRainbow, proximity * 0.95);
        }
      }
    }

    p.vx *= 0.84;
    p.vy *= 0.84;
    p.x += p.vx;
    p.y += p.vy;
    p.boost = lerp(p.boost, targetBoost, 0.16);
    p.rainbowMix = lerp(p.rainbowMix, targetRainbow, 0.14);
  }
}
