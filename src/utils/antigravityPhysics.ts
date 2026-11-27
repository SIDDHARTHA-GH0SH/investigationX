export interface AntigravityParticle {
  id: number;
  baseX: number;
  baseY: number;
  x: number;
  y: number;
  vx: number;
  vy: number;
  radius: number;
  baseAlpha: number;
  colorIndex: number;
  phase: number;
  driftSpeed: number;
  driftAmpX: number;
  driftAmpY: number;
  boost: number;
}

export interface PointerState {
  x: number;
  y: number;
  targetX: number;
  targetY: number;
  active: boolean;
}

export interface Scroll3DState {
  heroProgress: number;
  showcaseProgress: number;
  heroTranslateZ: number;
  heroScale: number;
  heroOpacity: number;
  showcaseRotateX: number;
  showcaseTranslateZ: number;
  showcaseTranslateY: number;
  showcaseOpacity: number;
}

export interface CardTiltTransform {
  rotateX: number;
  rotateY: number;
  glareX: number;
  glareY: number;
}

export const ANTIGRAVITY_PALETTE = [
  { r: 0, g: 240, b: 255 },    // Electric cyan (#00F0FF)
  { r: 59, g: 130, b: 246 },   // Cobalt blue (#3B82F6)
  { r: 168, g: 85, b: 247 },   // Soft violet (#A855F7)
  { r: 248, g: 250, b: 252 },  // Crisp micro-white
] as const;

export const RAINBOW_BOOST_PALETTE = [
  { r: 0, g: 240, b: 255 },    // Electric cyan
  { r: 59, g: 130, b: 246 },   // Cobalt blue
  { r: 139, g: 92, b: 246 },   // Ultraviolet
  { r: 236, g: 72, b: 153 },   // Neon magenta
  { r: 16, g: 185, b: 129 },   // Cyber emerald
  { r: 245, g: 158, b: 11 },   // Amber
] as const;

/**
 * Deterministic PRNG (mulberry32) so particle fields look structured and organic
 * without erratic clustering across reloads.
 */
export function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

export function lerp(start: number, end: number, alpha: number): number {
  return start + (end - start) * alpha;
}

/**
 * Creates a structured yet organic spatial field of micro-dots across the viewport.
 * Automatically scales density down on smaller viewports to preserve 60fps.
 */
export function createParticleField(
  width: number,
  height: number,
  seed = 1337
): AntigravityParticle[] {
  const safeWidth = Math.max(320, width);
  const safeHeight = Math.max(320, height);
  const isCompact = safeWidth < 768;
  const targetSpacing = isCompact ? 68 : 74;

  const cols = Math.max(6, Math.ceil(safeWidth / targetSpacing));
  const rows = Math.max(6, Math.ceil(safeHeight / targetSpacing));
  const cellW = safeWidth / cols;
  const cellH = safeHeight / rows;

  const rng = createSeededRng(seed);
  const particles: AntigravityParticle[] = [];
  let id = 0;

  for (let row = 0; row < rows; row++) {
    for (let col = 0; col < cols; col++) {
      // Jitter within each lattice cell to feel organic yet evenly distributed
      const jitterX = (rng() - 0.5) * cellW * 0.72;
      const jitterY = (rng() - 0.5) * cellH * 0.72;
      const baseX = (col + 0.5) * cellW + jitterX;
      const baseY = (row + 0.5) * cellH + jitterY;

      const colorRoll = rng();
      const colorIndex =
        colorRoll < 0.34 ? 0 : colorRoll < 0.58 ? 1 : colorRoll < 0.78 ? 2 : 3;

      const radius = 1.45 + rng() * 1.55; // 1.45px to 3.0px
      const baseAlpha = colorIndex === 3 ? 0.22 + rng() * 0.14 : 0.32 + rng() * 0.34;

      particles.push({
        id: id++,
        baseX,
        baseY,
        x: baseX,
        y: baseY,
        vx: 0,
        vy: 0,
        radius,
        baseAlpha,
        colorIndex,
        phase: rng() * Math.PI * 2,
        driftSpeed: 0.35 + rng() * 0.55,
        driftAmpX: 4 + rng() * 7,
        driftAmpY: 5 + rng() * 9,
        boost: 0,
      });
    }
  }

  return particles;
}

/**
 * Advances one frame of antigravity cursor repulsion, upward zero-gravity buoyancy,
 * subtle orbital swirl, and elastic spring recovery back to equilibrium.
 */
export function stepParticleField(
  particles: AntigravityParticle[],
  pointer: PointerState,
  timeSec: number,
  options?: {
    interactionRadius?: number;
    repulsionStrength?: number;
    swirlStrength?: number;
    buoyancyLift?: number;
    springStiffness?: number;
    damping?: number;
  }
): void {
  const radius = options?.interactionRadius ?? 168;
  const radiusSq = radius * radius;
  const repulsion = options?.repulsionStrength ?? 2.45;
  const swirl = options?.swirlStrength ?? 0.62;
  const buoyancy = options?.buoyancyLift ?? 0.78;
  const stiffness = options?.springStiffness ?? 0.048;
  const damping = options?.damping ?? 0.85;

  for (let i = 0; i < particles.length; i++) {
    const p = particles[i];

    // Weightless idle zero-gravity equilibrium orbit
    const targetX = p.baseX + Math.sin(timeSec * p.driftSpeed + p.phase) * p.driftAmpX;
    const targetY =
      p.baseY + Math.cos(timeSec * (p.driftSpeed * 0.85) + p.phase * 1.3) * p.driftAmpY;

    // Elastic pull back toward floating equilibrium
    p.vx += (targetX - p.x) * stiffness;
    p.vy += (targetY - p.y) * stiffness;

    let targetBoost = 0;

    if (pointer.active) {
      const dx = p.x - pointer.x;
      const dy = p.y - pointer.y;
      const distSq = dx * dx + dy * dy;

      if (distSq < radiusSq) {
        const dist = Math.sqrt(distSq) || 0.001;
        const proximity = 1 - dist / radius;
        const falloff = proximity * proximity;

        const nx = dx / dist;
        const ny = dy / dist;

        // Radial magnetic repulsion + tangential swirl + upward antigravity lift
        p.vx += (nx * repulsion - ny * swirl) * falloff * 3.1;
        p.vy += (ny * repulsion + nx * swirl) * falloff * 3.1 - buoyancy * falloff * 2.2;

        targetBoost = proximity;
      }
    }

    p.vx *= damping;
    p.vy *= damping;
    p.x += p.vx;
    p.y += p.vy;
    p.boost = lerp(p.boost, targetBoost, 0.16);
  }
}

/**
 * Computes scroll-linked 3D perspective transforms for Section A (Hero receding)
 * and Section B (Showcase rotating & rising forward in Z-space).
 */
export function computeScroll3DState(
  scrollY: number,
  viewportHeight: number
): Scroll3DState {
  const vh = Math.max(480, viewportHeight);
  const heroProgress = clamp(scrollY / (vh * 0.85), 0, 1);
  const showcaseProgress = clamp((scrollY - vh * 0.12) / (vh * 0.65), 0, 1);

  return {
    heroProgress,
    showcaseProgress,
    heroTranslateZ: -120 * heroProgress || 0,
    heroScale: 1 - 0.06 * heroProgress,
    heroOpacity: 1 - 0.72 * heroProgress,
    showcaseRotateX: 14 * (1 - showcaseProgress) || 0,
    showcaseTranslateZ: -90 * (1 - showcaseProgress) || 0,
    showcaseTranslateY: 42 * (1 - showcaseProgress) || 0,
    showcaseOpacity: 0.35 + 0.65 * showcaseProgress,
  };
}

/**
 * Computes responsive 3D mouse-tilt angles for featured tool cards.
 */
export function computeCardTilt(
  relativeX: number,
  relativeY: number,
  maxTiltDeg = 7.5
): CardTiltTransform {
  const clampedX = clamp(relativeX, 0, 1);
  const clampedY = clamp(relativeY, 0, 1);
  const rotateY = (clampedX - 0.5) * 2 * maxTiltDeg;
  const rotateX = (0.5 - clampedY) * 2 * maxTiltDeg;

  return {
    rotateX,
    rotateY,
    glareX: clampedX * 100,
    glareY: clampedY * 100,
  };
}
