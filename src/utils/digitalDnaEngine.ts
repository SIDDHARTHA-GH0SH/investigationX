export type DnaParticleKind = 'strandA' | 'strandB' | 'bridge' | 'ambient';

export type PinnedScrollPhase =
  | 'hero-hold'
  | 'dna-zoom'
  | 'through-structure'
  | 'depth-transition'
  | 'release';

export interface DnaParticle {
  kind: DnaParticleKind;
  /** Normalized longitudinal position along the spine [0, 1) (0 = top-right, 1 = bottom-left) */
  baseU: number;
  /** Bridge interpolation [-1, 1] from strandA to strandB (0 for strands) */
  bridgeT: number;
  /** Radial jitter in helix-radius fractions */
  radialJitter: number;
  /** Angular jitter in radians */
  angleJitter: number;
  /** Depth/axis jitter */
  axialJitter: number;
  /** Projected base dot radius in CSS px (0.6 - 2.2) */
  baseSize: number;
  /** Brightness / alpha weight (0.35 - 1.0) */
  luminance: number;
  /** Color bias in [0, 1] across electric-blue -> cyan -> violet */
  colorBias: number;
  /** Occasional tiny illuminated dash instead of a dot */
  isDash: boolean;
  /** Smoothly interpolated dot-to-alphanumeric decode state [0, 1] */
  decodeBlend: number;
  /** Current decoded glyph index into DNA_DECODE_CHARSET */
  charIndex: number;
  /** Next timestamp (ms) when glyph is allowed to mutate (150-600ms randomized) */
  nextCharAt: number;
  /** Deterministic phase offset for gentle scintillation */
  shimmerPhase: number;
}

export interface PinnedHeroTimeline {
  /** Normalized progress [0, 1] across the pinned hero zoom runway */
  pinProgress: number;
  /** Current named timeline phase */
  phase: PinnedScrollPhase;
  /** Hero typography opacity (1 -> 0 across 15%-50%) */
  heroOpacity: number;
  /** Hero typography backward 3D scale (1 -> 0.84) */
  heroScale: number;
  /** Hero typography upward/depth shift in px */
  heroTranslateY: number;
  /** Hero typography backward 3D rotationX in deg */
  heroRotateX: number;
  /** Subtle transient blur on hero exit in px */
  heroBlurPx: number;
  /** Camera zoom factor (1.0 -> ~3.45 peak in zoom/through phases, easing to ~1.42 below) */
  cameraZoom: number;
  /** Depth separation boost between front and rear strands [1.0 -> 1.75] */
  depthSeparation: number;
  /** Radial outward spread as camera flies through the DNA structure [0 -> 1] */
  throughSpread: number;
  /** Flowing neon ribbon intensity for selected particles during 50%-80% transition [0 -> 1] */
  ribbonIntensity: number;
  /** Background darkening veil behind incoming content [0 -> 0.58] */
  backdropDarkness: number;
  /** Overall DNA visibility multiplier */
  dnaOpacity: number;
  /** True once user reaches 70%+ to coordinate Featured Tools emergence */
  shouldRevealTools: boolean;
}

export interface DnaScrollScene {
  /** Normalized scroll across hero + transition [0, 1] */
  heroExit: number;
  /** Normalized pinned timeline progress [0, 1] */
  pinProgress: number;
  /** Current pinned phase */
  phase: PinnedScrollPhase;
  /** Normalized Scene 2 immersion progress [0, 1] (entering the DNA structure) */
  enterStructure: number;
  /** Camera zoom factor (1.0 in hero -> ~3.45 entering -> ~1.38 deep workspace) */
  cameraZoom: number;
  /** Depth separation multiplier between front & rear strands */
  depthSeparation: number;
  /** Outward particle fly-through spread [0 -> 1] */
  throughSpread: number;
  /** Flowing neon ribbon streak strength [0 -> 1] */
  ribbonIntensity: number;
  /** Progressive darkening behind lower sections [0 -> 0.58] */
  backdropDarkness: number;
  /** Horizontal focus shift in viewport width fractions */
  focusShiftX: number;
  /** Vertical focus shift in viewport height fractions */
  focusShiftY: number;
  /** Twist acceleration boost as user passes through the structure */
  twistOffset: number;
  /** Overall DNA visibility multiplier so lower sections remain effortlessly readable */
  dnaOpacity: number;
  /** Atmospheric violet/blue lighting shift [0, 1] */
  lightingShift: number;
}

export interface DnaRgb {
  r: number;
  g: number;
  b: number;
}

export interface DnaProjectedParticle {
  index: number;
  sx: number;
  sy: number;
  depth: number; // normalized [-1 back .. +1 front]
  perspScale: number;
  size: number;
  alpha: number;
  r: number;
  g: number;
  b: number;
  pulseBoost: number;
  ribbonFactor: number;
  decodeBlend: number;
  char: string;
  isDash: boolean;
  kind: DnaParticleKind;
}

export interface DnaSpineGeometry {
  centerX: number;
  centerY: number;
  /** Unit vector pointing TOP-RIGHT -> BOTTOM-LEFT */
  dirX: number;
  dirY: number;
  /** Unit perpendicular vector in screen plane */
  perpX: number;
  perpY: number;
  /** Total spine span in px (extends well beyond top-right and bottom-left viewport bounds) */
  spanLength: number;
  /** Massive helix radius in px (diameter ~35-55% of desktop viewport height) */
  helixRadius: number;
  /** Number of helical turns across full spanLength */
  turns: number;
}

export const DNA_DECODE_CHARSET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz01234567890123456789#@%+*:/[]{}<>=&$';

export const DNA_PALETTE = {
  bgPrimary: '#020205',
  bgMidnight: '#050710',
  bgNavy: '#080B18',
  electricBlue: { r: 0, g: 102, b: 255 },
  holoBlue: { r: 67, g: 136, b: 255 },
  neonCyan: { r: 0, g: 229, b: 255 },
  electricViolet: { r: 120, g: 58, b: 255 },
  neonPurple: { r: 168, g: 85, b: 247 },
  neonMagenta: { r: 255, g: 54, b: 188 },
  neonOrange: { r: 255, g: 173, b: 54 },
  neonGreen: { r: 57, g: 255, b: 136 },
} as const;

const RAINBOW_STOPS: readonly DnaRgb[] = [
  DNA_PALETTE.neonCyan,
  DNA_PALETTE.electricBlue,
  DNA_PALETTE.electricViolet,
  DNA_PALETTE.neonPurple,
  DNA_PALETTE.neonMagenta,
  DNA_PALETTE.neonOrange,
  DNA_PALETTE.neonGreen,
  DNA_PALETTE.neonCyan,
];

export function clamp(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, val));
}

export function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

export function smoothstep(edge0: number, edge1: number, x: number): number {
  if (edge0 === edge1) return x < edge0 ? 0 : 1;
  const t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}

/** Deterministic PRNG (Mulberry32) so tests and initial DNA composition are clean & reproducible */
export function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Adaptive particle count budget:
 * - Desktop capable: 3,400 particles (lush massive DNA within 2,000-6,000 spec, 60fps ready)
 * - Tablet: 2,100 particles
 * - Mobile: 1,050 particles
 * - Calm mode (inside tool pages): 780 particles
 */
export function getAdaptiveDnaParticleCount(
  viewportWidth: number,
  calmMode = false,
  reducedMotion = false
): number {
  if (calmMode) return viewportWidth < 768 ? 460 : 780;
  if (reducedMotion) return viewportWidth < 768 ? 720 : 1900;
  if (viewportWidth >= 1280) return 3400;
  if (viewportWidth >= 900) return 2600;
  if (viewportWidth >= 640) return 1800;
  return 1050;
}

/**
 * Computes MASSIVE diagonal spine geometry running STRICTLY from beyond TOP-RIGHT
 * to beyond BOTTOM-LEFT.
 *
 * Diameter occupies ~44-50% of desktop viewport height (within 35-55% requirement),
 * ~2-2.5x larger than the prior iteration so the visitor stands beside a colossal
 * living digital double helix sweeping across the entire screen.
 */
export function computeDnaSpineGeometry(
  width: number,
  height: number
): DnaSpineGeometry {
  const safeW = Math.max(320, width);
  const safeH = Math.max(480, height);
  const isMobile = safeW < 768;

  // Desktop: ~37.5 deg diagonal from horizontal (within 35-45 deg requirement)
  // Mobile portrait: ~50 deg so the diagonal clearly travels top-right -> bottom-left
  const angleRad = ((isMobile ? 50 : 37.5) * Math.PI) / 180;

  // Direction vector from TOP-RIGHT (+x, -y) toward BOTTOM-LEFT (-x, +y)
  const dirX = -Math.cos(angleRad);
  const dirY = Math.sin(angleRad);

  // Perpendicular vector in screen plane
  const perpX = -dirY;
  const perpY = dirX;

  const diag = Math.hypot(safeW, safeH);
  // Exceed viewport diagonal substantially so strands & bridges extend naturally past both corners
  const spanLength = diag * 1.68;

  // Massive sculptural double-helix radius:
  // Desktop 1440x900 -> radius ~212px -> total diameter ~424px (~47% of 900px viewport height!)
  const helixRadius = isMobile
    ? clamp(safeW * 0.36, 128, 175)
    : clamp(safeH * 0.235, 175, 260);

  // Centered slightly right-of-center so the colossal DNA dominates the screen while left-center copy reads crisply
  const centerX = isMobile ? safeW * 0.54 : safeW * 0.56;
  const centerY = isMobile ? safeH * 0.46 : safeH * 0.5;

  return {
    centerX,
    centerY,
    dirX,
    dirY,
    perpX,
    perpY,
    spanLength,
    helixRadius,
    turns: isMobile ? 3.5 : 4.25,
  };
}

/**
 * Generates the particle cloud composing the massive 3D double helix:
 * - Two intertwined multi-layered helical strands (~62% of particles) with dense glowing cores
 * - Regularly spaced, crisp particle-based base-pair crossbars (~31% of particles)
 * - Subtle deep-space ambient dust (~7% of particles)
 */
export function createDigitalDnaField(
  totalParticles: number,
  seed = 1337
): DnaParticle[] {
  const rng = createSeededRng(seed);
  const count = Math.max(200, Math.round(totalParticles));
  const strandCountEach = Math.floor(count * 0.31);
  const bridgeBudget = Math.floor(count * 0.31);

  const particles: DnaParticle[] = [];

  const spawnStrand = (kind: 'strandA' | 'strandB', n: number) => {
    for (let i = 0; i < n; i++) {
      const baseU = (i + rng() * 0.85) / n;
      // Tight dense luminous core (70%) + structured volumetric inner sheath (30%)
      const layerRoll = rng();
      const radialSpread =
        layerRoll < 0.7
          ? (rng() - 0.5) * 0.052
          : layerRoll < 0.92
          ? (rng() - 0.5) * 0.115
          : (rng() - 0.5) * 0.19;
      const angleSpread =
        layerRoll < 0.7 ? (rng() - 0.5) * 0.075 : (rng() - 0.5) * 0.17;

      particles.push({
        kind,
        baseU,
        bridgeT: 0,
        radialJitter: radialSpread,
        angleJitter: angleSpread,
        axialJitter: (rng() - 0.5) * 0.003,
        baseSize:
          layerRoll < 0.62
            ? 0.95 + rng() * 0.95
            : layerRoll < 0.88
            ? 0.68 + rng() * 0.68
            : 1.5 + rng() * 0.68,
        luminance: layerRoll < 0.7 ? 0.8 + rng() * 0.2 : 0.5 + rng() * 0.36,
        colorBias: kind === 'strandA' ? rng() * 0.5 : 0.44 + rng() * 0.56,
        isDash: rng() < 0.09,
        decodeBlend: 0,
        charIndex: Math.floor(rng() * DNA_DECODE_CHARSET.length),
        nextCharAt: 150 + rng() * 300,
        shimmerPhase: rng() * Math.PI * 2,
      });
    }
  };

  spawnStrand('strandA', strandCountEach);
  spawnStrand('strandB', strandCountEach);

  // Regularly spaced crisp particle-based base-pair crossbars spanning the massive diameter
  const rungCount = clamp(Math.round(bridgeBudget / 34), 24, 38);
  const perRung = Math.max(14, Math.floor(bridgeBudget / rungCount));
  for (let r = 0; r < rungCount; r++) {
    const rungU = (r + 0.5) / rungCount;
    for (let j = 0; j < perRung; j++) {
      const frac = perRung > 1 ? j / (perRung - 1) : 0.5;
      const bridgeT = lerp(-0.95, 0.95, frac) + (rng() - 0.5) * 0.02;
      particles.push({
        kind: 'bridge',
        baseU: rungU,
        bridgeT: clamp(bridgeT, -0.98, 0.98),
        radialJitter: (rng() - 0.5) * 0.022,
        angleJitter: (rng() - 0.5) * 0.028,
        axialJitter: (rng() - 0.5) * 0.0018,
        baseSize: 0.75 + rng() * 0.88,
        luminance: 0.64 + (1 - Math.abs(bridgeT) * 0.2) * 0.34,
        colorBias: 0.14 + frac * 0.68 + (rng() - 0.5) * 0.08,
        isDash: rng() < 0.18,
        decodeBlend: 0,
        charIndex: Math.floor(rng() * DNA_DECODE_CHARSET.length),
        nextCharAt: 150 + rng() * 300,
        shimmerPhase: rng() * Math.PI * 2,
      });
    }
  }

  // Sparse deep-space digital dust fills exact remaining particle budget
  const remainingAmbient = Math.max(20, count - particles.length);
  for (let i = 0; i < remainingAmbient; i++) {
    particles.push({
      kind: 'ambient',
      baseU: rng(),
      bridgeT: (rng() - 0.5) * 2,
      radialJitter: (rng() - 0.5) * 3.8,
      angleJitter: rng() * Math.PI * 2,
      axialJitter: (rng() - 0.5) * 0.04,
      baseSize: 0.62 + rng() * 0.82,
      luminance: 0.18 + rng() * 0.32,
      colorBias: rng(),
      isDash: rng() < 0.04,
      decodeBlend: 0,
      charIndex: Math.floor(rng() * DNA_DECODE_CHARSET.length),
      nextCharAt: 200 + rng() * 400,
      shimmerPhase: rng() * Math.PI * 2,
    });
  }

  return particles;
}

/**
 * Smoothly samples the rainbow neon spectrum:
 * Cyan -> Electric Blue -> Violet -> Purple -> Magenta -> Orange -> Green -> Cyan
 */
export function sampleRainbowSpectrum(phase: number): DnaRgb {
  const wrapped = ((phase % 1) + 1) % 1;
  const scaled = wrapped * (RAINBOW_STOPS.length - 1);
  const idx = Math.floor(scaled);
  const frac = scaled - idx;
  const c0 = RAINBOW_STOPS[idx] ?? RAINBOW_STOPS[0];
  const c1 = RAINBOW_STOPS[idx + 1] ?? RAINBOW_STOPS[0];
  return {
    r: Math.round(lerp(c0.r, c1.r, frac)),
    g: Math.round(lerp(c0.g, c1.g, frac)),
    b: Math.round(lerp(c0.b, c1.b, frac)),
  };
}

/**
 * Computes travelling rainbow neon energy intensity along longitudinal parameter u ∈ [0, 1).
 * Pulses enter from top-right (u = 0) and travel smoothly toward bottom-left (u = 1).
 */
export function evaluateRainbowEnergyPulse(
  u: number,
  timeSec: number,
  lightingShift = 0
): { intensity: number; color: DnaRgb } {
  const p1Center = ((timeSec * 0.145 + 0.18) % 1.34) - 0.17;
  const p2Center = ((timeSec * 0.098 + 0.72) % 1.44) - 0.22;

  const d1 = Math.abs(u - p1Center);
  const d2 = Math.abs(u - p2Center);

  const w1 = Math.exp(-(d1 * d1) / (2 * 0.088 * 0.088));
  const w2 = Math.exp(-(d2 * d2) / (2 * 0.068 * 0.068)) * 0.88;

  const presence1 = 0.8 + 0.2 * Math.sin(timeSec * 0.55);
  const presence2 = 0.66 + 0.34 * Math.sin(timeSec * 0.41 + 1.8);

  const rawIntensity = clamp(
    Math.max(w1 * presence1, w2 * presence2) + lightingShift * 0.08,
    0,
    1
  );

  const spectrumPhase = u * 2.4 - timeSec * 0.28 + lightingShift * 0.18;
  const color = sampleRainbowSpectrum(spectrumPhase);
  return { intensity: rawIntensity, color };
}

/**
 * Computes baseline electric-blue / holographic-blue / cyan / violet DNA color.
 */
export function sampleBaselineDnaColor(
  colorBias: number,
  depth01: number,
  lightingShift = 0
): DnaRgb {
  const b = clamp(colorBias + lightingShift * 0.14, 0, 1);
  let r: number;
  let g: number;
  let bl: number;

  if (b < 0.38) {
    const t = b / 0.38;
    r = lerp(DNA_PALETTE.neonCyan.r, DNA_PALETTE.holoBlue.r, t);
    g = lerp(DNA_PALETTE.neonCyan.g, DNA_PALETTE.holoBlue.g, t);
    bl = lerp(DNA_PALETTE.neonCyan.b, DNA_PALETTE.holoBlue.b, t);
  } else if (b < 0.72) {
    const t = (b - 0.38) / 0.34;
    r = lerp(DNA_PALETTE.holoBlue.r, DNA_PALETTE.electricBlue.r, t);
    g = lerp(DNA_PALETTE.holoBlue.g, DNA_PALETTE.electricBlue.g, t);
    bl = lerp(DNA_PALETTE.holoBlue.b, DNA_PALETTE.electricBlue.b, t);
  } else {
    const t = (b - 0.72) / 0.28;
    r = lerp(DNA_PALETTE.electricBlue.r, DNA_PALETTE.electricViolet.r, t);
    g = lerp(DNA_PALETTE.electricBlue.g, DNA_PALETTE.electricViolet.g, t);
    bl = lerp(DNA_PALETTE.electricBlue.b, DNA_PALETTE.electricViolet.b, t);
  }

  const frontHighlight = Math.max(0, (depth01 - 0.62) / 0.38) * 0.28;
  return {
    r: Math.round(lerp(r, 220, frontHighlight)),
    g: Math.round(lerp(g, 244, frontHighlight)),
    b: Math.round(lerp(bl, 255, frontHighlight)),
  };
}

/**
 * Dedicated 5-Phase Pinned First-Scroll Camera Zoom Timeline:
 * - 0%–15%:  hero-hold          -> Maintain massive DNA hero, begin smooth camera approach
 * - 15%–50%: dna-zoom           -> Dramatic 3D perspective camera zoom (up to ~3.2x), fade & recede hero text
 * - 50%–70%: through-structure  -> Fly through enlarged DNA (~3.55x peak), separate particles, flowing neon ribbons
 * - 70%–85%: depth-transition   -> Reduce foreground brightness, darken backdrop, trigger Featured Tools reveal
 * - 85%–100%: release           -> Release pinned hero smoothly into lower forensic universe
 *
 * Fully reversible when scrolling backward.
 */
export function computePinnedHeroTimeline(
  pinProgressRaw: number,
  isMobile = false
): PinnedHeroTimeline {
  const p = clamp(pinProgressRaw, 0, 1);

  let phase: PinnedScrollPhase = 'hero-hold';
  if (p >= 0.85) phase = 'release';
  else if (p >= 0.7) phase = 'depth-transition';
  else if (p >= 0.5) phase = 'through-structure';
  else if (p >= 0.15) phase = 'dna-zoom';

  // Hero text stays crisp during 0-15%, then fades out & moves backward cleanly across 15%-52%
  const textFadeT = smoothstep(0.12, 0.5, p);
  const heroOpacity = clamp(1 - textFadeT, 0, 1);
  const heroScale = lerp(1, 0.85, textFadeT);
  const heroTranslateY = -textFadeT * 52;
  const heroRotateX = textFadeT * 8;
  const heroBlurPx = textFadeT * 7;

  // Camera zoom curve:
  // 0-15%: 1.0 -> 1.24
  // 15-50%: 1.24 -> 3.15 (desktop) / 2.25 (mobile)
  // 50-70%: 3.15 -> 3.55 peak fly-through (desktop) / 2.45 (mobile)
  // 70-100%: eases gently from peak down to ~1.85 as next section emerges
  const maxPeakZoom = isMobile ? 2.4 : 3.55;
  const midZoom = isMobile ? 2.15 : 3.12;
  let cameraZoom = 1;
  if (p <= 0.15) {
    cameraZoom = lerp(1, 1.24, smoothstep(0, 0.15, p));
  } else if (p <= 0.5) {
    cameraZoom = lerp(1.24, midZoom, smoothstep(0.15, 0.5, p));
  } else if (p <= 0.7) {
    cameraZoom = lerp(midZoom, maxPeakZoom, smoothstep(0.5, 0.7, p));
  } else {
    cameraZoom = lerp(maxPeakZoom, isMobile ? 1.45 : 1.85, smoothstep(0.7, 1, p));
  }

  // Depth separation between front & rear strands intensifies as camera enters the helix
  const depthSeparation =
    1 + smoothstep(0.12, 0.62, p) * (isMobile ? 0.45 : 0.78) - smoothstep(0.74, 1, p) * 0.35;

  // Outward fly-through particle separation peaks across 50%-76%
  const throughSpread =
    smoothstep(0.42, 0.68, p) * (1 - smoothstep(0.78, 1, p) * 0.55);

  // Selected particles stretch into flowing luminous neon ribbons across 46%-84%
  const ribbonIntensity =
    smoothstep(0.42, 0.64, p) * (1 - smoothstep(0.76, 0.98, p));

  // Progressive backdrop darkening behind incoming content (70%-100%)
  const backdropDarkness = smoothstep(0.66, 0.94, p) * 0.58;

  // Foreground particle brightness softens across 70%-95% so incoming glass cards read effortlessly
  const dnaOpacity = 1 - smoothstep(0.68, 0.95, p) * 0.46;

  return {
    pinProgress: p || 0,
    phase,
    heroOpacity: Number(heroOpacity.toFixed(4)) || 0,
    heroScale: Number(heroScale.toFixed(4)),
    heroTranslateY: Number(heroTranslateY.toFixed(2)) || 0,
    heroRotateX: Number(heroRotateX.toFixed(2)) || 0,
    heroBlurPx: Number(heroBlurPx.toFixed(2)) || 0,
    cameraZoom: Number(cameraZoom.toFixed(4)),
    depthSeparation: Number(depthSeparation.toFixed(4)),
    throughSpread: Number(throughSpread.toFixed(4)) || 0,
    ribbonIntensity: Number(ribbonIntensity.toFixed(4)) || 0,
    backdropDarkness: Number(backdropDarkness.toFixed(4)) || 0,
    dnaOpacity: clamp(dnaOpacity, 0.48, 1),
    shouldRevealTools: p >= 0.7,
  };
}

/**
 * Combines pinned first-scroll camera zoom with post-pin deep scrolling choreography.
 */
export function computeDnaScrollScene(
  scrollY: number,
  viewportHeight: number,
  maxScroll: number,
  pinDistancePx?: number,
  isMobile = false
): DnaScrollScene {
  const vh = Math.max(viewportHeight, 1);
  const effectivePinDist = Math.max(
    vh * 0.65,
    pinDistancePx ?? vh * (isMobile ? 0.9 : 1.45)
  );
  const pinProgress = clamp(scrollY / effectivePinDist, 0, 1);
  const pinned = computePinnedHeroTimeline(pinProgress, isMobile);

  // Post-pin deep scroll [0, 1] across the rest of the document
  const postScrollSpan = Math.max(vh, maxScroll - effectivePinDist);
  const postProgress = clamp((scrollY - effectivePinDist) / postScrollSpan, 0, 1);

  // Smoothly settle camera zoom from 1.85 -> 1.32 as user explores Story, About, and CTA
  const cameraZoom =
    pinProgress < 1
      ? pinned.cameraZoom
      : lerp(pinned.cameraZoom, isMobile ? 1.18 : 1.32, smoothstep(0, 0.45, postProgress));

  const dnaOpacity =
    pinProgress < 1
      ? pinned.dnaOpacity
      : clamp(lerp(pinned.dnaOpacity, 0.48, smoothstep(0, 0.4, postProgress)), 0.44, 1);

  const backdropDarkness =
    pinProgress < 1
      ? pinned.backdropDarkness
      : clamp(lerp(pinned.backdropDarkness, 0.62, smoothstep(0, 0.35, postProgress)), 0, 0.64);

  const focusShiftX =
    -smoothstep(0.15, 0.62, pinProgress) * 0.08 +
    smoothstep(0.68, 1, pinProgress) * 0.05;
  const focusShiftY =
    -smoothstep(0.15, 0.62, pinProgress) * 0.04 + postProgress * 0.04;

  const totalNorm = clamp(scrollY / Math.max(maxScroll, vh * 2), 0, 1);
  const twistOffset = pinProgress * Math.PI * 1.35 + postProgress * Math.PI * 1.1;
  const lightingShift = clamp(pinProgress * 0.55 + postProgress * 0.45, 0, 1);
  const enterStructure = clamp(
    smoothstep(0.15, 0.58, pinProgress) * (1 - postProgress * 0.6),
    0,
    1
  );

  return {
    heroExit: clamp(1 - pinned.heroOpacity, 0, 1),
    pinProgress: pinned.pinProgress,
    phase: pinned.phase,
    enterStructure: enterStructure || 0,
    cameraZoom: Number(cameraZoom.toFixed(4)),
    depthSeparation: pinned.depthSeparation,
    throughSpread:
      pinProgress < 1
        ? pinned.throughSpread
        : pinned.throughSpread * (1 - smoothstep(0, 0.4, postProgress)),
    ribbonIntensity:
      pinProgress < 1
        ? pinned.ribbonIntensity
        : pinned.ribbonIntensity * (1 - smoothstep(0, 0.35, postProgress)),
    backdropDarkness: backdropDarkness || 0,
    focusShiftX: focusShiftX || 0,
    focusShiftY: focusShiftY || 0,
    twistOffset: twistOffset || 0,
    dnaOpacity,
    lightingShift: clamp(lightingShift + totalNorm * 0.1, 0, 1),
  };
}

/**
 * Enables localized alphanumeric decoding strictly during the initial homepage hero state
 * before the scroll-controlled DNA zoom-in animation begins, smoothly fading to 0 as soon
 * as scroll zoom starts and automatically reactivating when returning to the initial hero state.
 */
export function computeHeroDecodeGate(
  pinProgress: number,
  calmMode = false
): number {
  if (calmMode) return 0;
  return 1 - smoothstep(0.02, 0.14, clamp(pinProgress, 0, 1));
}

/**
 * Evaluates smooth localized dot-to-alphanumeric decoding factor [0, 1] for a particle
 * based purely on its distance to the pointer (no circular border, smooth falloff).
 */
export function computeDecodeProximity(
  sx: number,
  sy: number,
  pointerX: number,
  pointerY: number,
  pointerActive: boolean,
  radiusPx = 62
): number {
  if (!pointerActive || radiusPx <= 0) return 0;
  const dx = sx - pointerX;
  const dy = sy - pointerY;
  const distSq = dx * dx + dy * dy;
  const maxDistSq = radiusPx * radiusPx;
  if (distSq >= maxDistSq) return 0;
  const dist = Math.sqrt(distSq);
  return smoothstep(radiusPx, radiusPx * 0.22, dist);
}

export interface ProjectDnaParams {
  particles: DnaParticle[];
  geometry: DnaSpineGeometry;
  width: number;
  height: number;
  timeSec: number;
  nowMs: number;
  dtSec: number;
  pointerX: number;
  pointerY: number;
  pointerActive: boolean;
  /** Subtle normalized pointer parallax [-1, 1] */
  parallaxX: number;
  parallaxY: number;
  scrollScene: DnaScrollScene;
  calmMode?: boolean;
  reducedMotion?: boolean;
  decodeRadiusPx?: number;
}

/**
 * Projects every particle in 3D space with true perspective camera movement:
 * - Motion A: Continuous 3D axial rotation
 * - Motion B: Seamless running particle flow (top-right -> bottom-left)
 * - Motion C: Organic bending, breathing spiral amplitude, subtle camera parallax
 * - Pinned Scroll Camera Zoom: Actual perspective camera approach + depth separation + fly-through spread
 * - Travelling rainbow neon energy pulses + flowing neon ribbon factor during Scene transition
 * - Per-frame localized dot-to-alphanumeric decoding on live post-zoom screen coordinates
 */
export function projectDigitalDnaFrame(
  params: ProjectDnaParams,
  outBuffer?: DnaProjectedParticle[]
): DnaProjectedParticle[] {
  const {
    particles,
    geometry,
    width,
    height,
    timeSec,
    nowMs,
    dtSec,
    pointerX,
    pointerY,
    pointerActive,
    parallaxX,
    parallaxY,
    scrollScene,
    calmMode = false,
    reducedMotion = false,
    decodeRadiusPx = 62,
  } = params;

  const t = reducedMotion ? 0 : timeSec;
  const rotSpeed = calmMode ? 0.34 : 0.62;
  const flowSpeed = calmMode ? 0.018 : 0.036;

  // True 3D perspective camera:
  // Moving cameraZ closer to the helix increases apparent size up to ~3.5x while
  // preventing near-plane clipping (clamped denominator >= 210).
  const focalLength = Math.max(920, Math.min(width, height) * 1.28);
  const cameraZ = focalLength / Math.max(0.75, scrollScene.cameraZoom);

  const originX =
    geometry.centerX +
    scrollScene.focusShiftX * width +
    parallaxX * (calmMode ? 8 : 20);
  const originY =
    geometry.centerY +
    scrollScene.focusShiftY * height +
    parallaxY * (calmMode ? 6 : 14);

  const bendAmp = geometry.helixRadius * (calmMode ? 0.05 : 0.075);
  const globalAlphaScale = (calmMode ? 0.45 : 1) * scrollScene.dnaOpacity;
  // Framerate-independent exponential smoothing (~240ms wall-clock fade in/out across 15Hz-120Hz)
  const blendStep = clamp(1 - Math.exp(-dtSec * 12.5), 0.08, 0.85);
  const heroDecodeGate = computeHeroDecodeGate(scrollScene.pinProgress, calmMode);
  const depthSep = scrollScene.depthSeparation;
  const spread = scrollScene.throughSpread;
  const ribbonBase = scrollScene.ribbonIntensity;

  const out = outBuffer ?? new Array<DnaProjectedParticle>(particles.length);
  out.length = particles.length;

  for (let i = 0; i < particles.length; i++) {
    const p = particles[i];

    // Motion B: Continuous seamless flow along the spine from top-right (u=0) -> bottom-left (u=1)
    const u = ((p.baseU + t * flowSpeed) % 1 + 1) % 1;
    const s = u - 0.5 + p.axialJitter; // [-0.5, +0.5] along spanLength
    const spineDist = s * geometry.spanLength;

    // Motion C: Subtle organic bending & breathing spiral amplitude
    const organicBend =
      Math.sin(u * Math.PI * 3.0 - t * 0.46) * bendAmp +
      Math.cos(u * Math.PI * 1.6 + t * 0.3) * bendAmp * 0.4;
    const ampMod = 1 + 0.055 * Math.sin(u * Math.PI * 3.8 + t * 0.52);
    // Outward expansion during 50%-70% fly-through separates formations smoothly around the camera
    const flySpreadScale =
      p.kind === 'ambient' ? 1 + spread * 0.55 : 1 + spread * (0.28 + Math.abs(p.radialJitter) * 1.6);
    const localRadius = geometry.helixRadius * ampMod * flySpreadScale;

    // Motion A: Continuous 3D double-helix rotation + scroll-driven twist
    const baseAngle =
      u * geometry.turns * Math.PI * 2 +
      t * rotSpeed +
      scrollScene.twistOffset +
      parallaxX * 0.18;

    let perpOffset = 0;
    let zLocal = 0;

    if (p.kind === 'strandA' || p.kind === 'strandB') {
      const strandPhase = p.kind === 'strandA' ? 0 : Math.PI;
      const theta = baseAngle + strandPhase + p.angleJitter;
      const r = localRadius * (1 + p.radialJitter);
      perpOffset = Math.cos(theta) * r;
      zLocal = Math.sin(theta) * r * depthSep;
    } else if (p.kind === 'bridge') {
      const theta = baseAngle + p.angleJitter;
      const r = localRadius * (1 + p.radialJitter);
      perpOffset = Math.cos(theta) * r * p.bridgeT;
      zLocal = Math.sin(theta) * r * p.bridgeT * depthSep;
    } else {
      const theta = p.angleJitter + t * 0.14;
      const r = localRadius * Math.abs(p.radialJitter);
      perpOffset = Math.cos(theta) * r;
      zLocal = Math.sin(theta) * r * 1.2 - localRadius * 0.5;
    }

    // Subtle organic depth undulation
    const zWave = Math.sin(u * Math.PI * 2.2 - t * 0.4) * localRadius * 0.16;
    const zWorld = clamp(zLocal + zWave, -focalLength * 0.72, cameraZ - 210);

    // True 3D perspective projection (near-plane safe)
    const denom = Math.max(210, cameraZ - zWorld);
    const perspScale = focalLength / denom;

    const worldX =
      geometry.dirX * spineDist +
      geometry.perpX * (perpOffset + organicBend);
    const worldY =
      geometry.dirY * spineDist +
      geometry.perpY * (perpOffset + organicBend);

    const sx = originX + worldX * perspScale;
    const sy = originY + worldY * perspScale;

    // Normalized depth [-1 far back .. +1 closest front]
    const depth = clamp(zLocal / Math.max(1, localRadius * depthSep * 1.15), -1, 1);
    const depth01 = (depth + 1) * 0.5;

    // Baseline electric-blue / cyan / violet + travelling rainbow neon energy pulse
    const baseRgb = sampleBaselineDnaColor(
      p.colorBias,
      depth01,
      scrollScene.lightingShift
    );
    const pulse =
      p.kind === 'ambient'
        ? { intensity: 0, color: baseRgb }
        : evaluateRainbowEnergyPulse(u, t, scrollScene.lightingShift);

    const pulseMix =
      p.kind === 'bridge'
        ? clamp(pulse.intensity * 0.92, 0, 1)
        : clamp(pulse.intensity * 0.9, 0, 1);

    const r = Math.round(lerp(baseRgb.r, pulse.color.r, pulseMix));
    const g = Math.round(lerp(baseRgb.g, pulse.color.g, pulseMix));
    const b = Math.round(lerp(baseRgb.b, pulse.color.b, pulseMix));

    // Selected strand particles stretch into subtle flowing neon ribbons during 50%-80% transition
    const ribbonFactor =
      ribbonBase > 0.04 && (p.kind === 'strandA' || p.kind === 'strandB') && i % 5 === 0
        ? ribbonBase * (0.45 + depth01 * 0.55)
        : 0;

    // Localized Dot-to-Alphanumeric Decoding evaluated EVERY frame strictly during initial hero state
    const canDecode = heroDecodeGate > 0.005 && p.kind !== 'ambient';
    const targetDecode = canDecode
      ? computeDecodeProximity(
          sx,
          sy,
          pointerX,
          pointerY,
          pointerActive,
          decodeRadiusPx
        ) * heroDecodeGate
      : 0;

    p.decodeBlend = lerp(p.decodeBlend, targetDecode, blendStep);
    if (p.decodeBlend < 0.025 && targetDecode === 0) {
      p.decodeBlend = 0;
    }

    if (p.decodeBlend > 0.06 && nowMs >= p.nextCharAt) {
      const stepHash = Math.floor(
        Math.abs(Math.sin(i * 12.9898 + nowMs * 0.013) * 43758.5453)
      );
      p.charIndex = (p.charIndex + 1 + (stepHash % 17)) % DNA_DECODE_CHARSET.length;
      // Randomized character transition cadence between 150ms and 450ms
      p.nextCharAt = nowMs + 150 + (stepHash % 301);
    }

    // Depth-modulated particle size grows smoothly as camera approaches without turning into huge blobs
    const zoomSizeLift = 1 + clamp((scrollScene.cameraZoom - 1) * 0.22, 0, 0.55);
    const size = clamp(
      p.baseSize * (0.72 + depth01 * 0.68) * clamp(perspScale, 0.76, 1.58) * zoomSizeLift +
        pulseMix * 0.44,
      0.65,
      3.25
    );

    const shimmer = 0.89 + 0.11 * Math.sin(t * 2.1 + p.shimmerPhase);
    const depthAlpha = 0.3 + depth01 * 0.7;
    const alpha = clamp(
      p.luminance * depthAlpha * shimmer * globalAlphaScale * (1.06 + pulseMix * 0.35),
      0.05,
      0.99
    );

    out[i] = {
      index: i,
      sx,
      sy,
      depth,
      perspScale,
      size,
      alpha,
      r,
      g,
      b,
      pulseBoost: pulseMix,
      ribbonFactor,
      decodeBlend: p.decodeBlend,
      char: DNA_DECODE_CHARSET[p.charIndex] ?? 'X',
      isDash: p.isDash,
      kind: p.kind,
    };
  }

  return out;
}
