import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeDecodeProximity,
  computeDnaScrollScene,
  computeDnaSpineGeometry,
  computeHeroDecodeGate,
  computePinnedHeroTimeline,
  createDigitalDnaField,
  DNA_DECODE_CHARSET,
  evaluateRainbowEnergyPulse,
  getAdaptiveDnaParticleCount,
  projectDigitalDnaFrame,
} from './digitalDnaEngine';

test('getAdaptiveDnaParticleCount scales within 2,000-6,000 on desktop and adapts for tablet, mobile, and calm tool mode', () => {
  const desktop = getAdaptiveDnaParticleCount(1440, false, false);
  const tablet = getAdaptiveDnaParticleCount(820, false, false);
  const mobile = getAdaptiveDnaParticleCount(390, false, false);
  const calm = getAdaptiveDnaParticleCount(1440, true, false);

  assert.ok(desktop >= 2000 && desktop <= 6000, `desktop count ${desktop}`);
  assert.ok(tablet < desktop && tablet >= 1200);
  assert.ok(mobile < tablet && mobile >= 700);
  assert.ok(calm < desktop && calm >= 400);
});

test('computeDnaSpineGeometry produces a massive diagonal DNA (35-55% viewport height diameter) from top-right to bottom-left', () => {
  const geo = computeDnaSpineGeometry(1440, 900);

  // dirX must be negative (moving left) and dirY must be positive (moving down)
  assert.ok(geo.dirX < 0, 'spine direction X must go right -> left');
  assert.ok(geo.dirY > 0, 'spine direction Y must go top -> bottom');

  const angleDeg = (Math.atan2(geo.dirY, -geo.dirX) * 180) / Math.PI;
  assert.ok(angleDeg >= 35 && angleDeg <= 45, `expected 35-45 deg, got ${angleDeg}`);

  // Massive diameter requirement: 35% - 55% of desktop viewport height (900px)
  const diameterPct = ((geo.helixRadius * 2) / 900) * 100;
  assert.ok(
    diameterPct >= 35 && diameterPct <= 55,
    `expected diameter 35-55% of viewport height, got ${diameterPct.toFixed(1)}%`
  );

  // Start (u=0) must be well beyond top-right; end (u=1) well beyond bottom-left
  const startX = geo.centerX - geo.dirX * (geo.spanLength * 0.5);
  const startY = geo.centerY - geo.dirY * (geo.spanLength * 0.5);
  const endX = geo.centerX + geo.dirX * (geo.spanLength * 0.5);
  const endY = geo.centerY + geo.dirY * (geo.spanLength * 0.5);

  assert.ok(startX > 1440 && startY < 0, `start (${startX}, ${startY}) must extend beyond top-right`);
  assert.ok(endX < 0 && endY > 900, `end (${endX}, ${endY}) must extend beyond bottom-left`);
});

test('createDigitalDnaField produces exact particle count with intertwined strands and particle bridges', () => {
  const field = createDigitalDnaField(3000, 42);
  assert.equal(field.length, 3000);

  const counts = { strandA: 0, strandB: 0, bridge: 0, ambient: 0 };
  for (const p of field) {
    counts[p.kind]++;
    assert.ok(p.baseSize >= 0.55 && p.baseSize <= 2.3);
    assert.ok(p.baseU >= 0 && p.baseU <= 1);
  }

  assert.ok(counts.strandA > 800);
  assert.ok(counts.strandB > 800);
  assert.ok(counts.bridge > 750);
  assert.ok(counts.ambient > 50);
});

test('computePinnedHeroTimeline follows exact 5-phase scroll timeline and reverses cleanly', () => {
  const p0 = computePinnedHeroTimeline(0, false);
  const p10 = computePinnedHeroTimeline(0.1, false);
  const p35 = computePinnedHeroTimeline(0.35, false);
  const p62 = computePinnedHeroTimeline(0.62, false);
  const p78 = computePinnedHeroTimeline(0.78, false);
  const p95 = computePinnedHeroTimeline(0.95, false);

  assert.equal(p0.phase, 'hero-hold');
  assert.equal(p0.heroOpacity, 1);
  assert.equal(p0.cameraZoom, 1);

  assert.equal(p10.phase, 'hero-hold');
  assert.ok(p10.cameraZoom > 1.05 && p10.heroOpacity > 0.9);

  assert.equal(p35.phase, 'dna-zoom');
  assert.ok(p35.cameraZoom > 2.0, `expected strong zoom in dna-zoom, got ${p35.cameraZoom}`);
  assert.ok(p35.heroOpacity < 0.6 && p35.heroScale < 1);

  assert.equal(p62.phase, 'through-structure');
  assert.ok(p62.cameraZoom >= 2.5 && p62.cameraZoom <= 4.0, `peak zoom ${p62.cameraZoom} must be 2.5-4x`);
  assert.equal(p62.heroOpacity, 0);
  assert.ok(p62.ribbonIntensity > 0.5, 'flowing neon ribbons should activate during fly-through');
  assert.ok(p62.throughSpread > 0.4, 'particle separation should expand during fly-through');

  assert.equal(p78.phase, 'depth-transition');
  assert.equal(p78.shouldRevealTools, true);
  assert.ok(p78.backdropDarkness > 0.15);
  assert.ok(p78.dnaOpacity < 1);

  assert.equal(p95.phase, 'release');
  assert.equal(p95.shouldRevealTools, true);

  // Reverse scroll determinism check
  const backToZero = computePinnedHeroTimeline(0, false);
  assert.deepEqual(backToZero, p0);
});

test('running DNA flow advances particles top-right to bottom-left and 3D rotation varies depth', () => {
  const geo = computeDnaSpineGeometry(1440, 900);
  const field = createDigitalDnaField(600, 77);
  const scrollScene = computeDnaScrollScene(0, 900, 4200, 1300, false);

  const frame0 = projectDigitalDnaFrame({
    particles: field,
    geometry: geo,
    width: 1440,
    height: 900,
    timeSec: 0,
    nowMs: 0,
    dtSec: 0.016,
    pointerX: -999,
    pointerY: -999,
    pointerActive: false,
    parallaxX: 0,
    parallaxY: 0,
    scrollScene,
  });

  const frame1 = projectDigitalDnaFrame({
    particles: field,
    geometry: geo,
    width: 1440,
    height: 900,
    timeSec: 1.2,
    nowMs: 1200,
    dtSec: 0.016,
    pointerX: -999,
    pointerY: -999,
    pointerActive: false,
    parallaxX: 0,
    parallaxY: 0,
    scrollScene,
  });

  let movedLeftDown = 0;
  let depthChanged = 0;
  for (let i = 0; i < field.length; i++) {
    if (field[i].kind !== 'strandA') continue;
    if (field[i].baseU > 0.2 && field[i].baseU < 0.8) {
      if (frame1[i].sx < frame0[i].sx && frame1[i].sy > frame0[i].sy) {
        movedLeftDown++;
      }
      if (Math.abs(frame1[i].depth - frame0[i].depth) > 0.05) {
        depthChanged++;
      }
    }
  }
  assert.ok(movedLeftDown > 20, 'particles must flow continuously top-right -> bottom-left');
  assert.ok(depthChanged > 40, '3D rotation must vary particle depth continuously');
});

test('localized dot-to-alphanumeric decoding works in hero state, mutates when stationary, fades out on scroll zoom, and reactivates on return', () => {
  const geo = computeDnaSpineGeometry(1440, 900);
  const field = createDigitalDnaField(1000, 99);
  const heroScene = computeDnaScrollScene(0, 900, 4200, 1300, false);
  const zoomScene = computeDnaScrollScene(460, 900, 4200, 1300, false);

  assert.equal(computeHeroDecodeGate(0, false), 1);
  assert.equal(computeHeroDecodeGate(0.25, false), 0);
  assert.equal(computeHeroDecodeGate(0, true), 0);
  assert.ok(zoomScene.cameraZoom > 1.8);

  const initial = projectDigitalDnaFrame({
    particles: field,
    geometry: geo,
    width: 1440,
    height: 900,
    timeSec: 0,
    nowMs: 0,
    dtSec: 0.016,
    pointerX: -999,
    pointerY: -999,
    pointerActive: false,
    parallaxX: 0,
    parallaxY: 0,
    scrollScene: heroScene,
  });

  const targetParticle = initial.find(
    (p) => p.kind === 'strandA' && p.sx > 350 && p.sx < 1150 && p.sy > 180 && p.sy < 720
  );
  assert.ok(targetParticle, 'should find a visible hero DNA particle');

  // Verify tight 40-75px localized radius (62px default)
  assert.equal(
    computeDecodeProximity(targetParticle.sx, targetParticle.sy, targetParticle.sx, targetParticle.sy, true, 62),
    1
  );
  assert.equal(
    computeDecodeProximity(targetParticle.sx + 76, targetParticle.sy, targetParticle.sx, targetParticle.sy, true, 62),
    0
  );

  // 1. Stationary pointer in initial hero state -> nearby particles decode & mutate every 150-450ms
  let latest = initial;
  const observedChars = new Set<string>();
  let peakDecodedHero = 0;

  for (let step = 1; step <= 18; step++) {
    latest = projectDigitalDnaFrame({
      particles: field,
      geometry: geo,
      width: 1440,
      height: 900,
      timeSec: step * 0.04,
      nowMs: step * 40,
      dtSec: 0.04,
      pointerX: targetParticle.sx,
      pointerY: targetParticle.sy,
      pointerActive: true,
      parallaxX: 0,
      parallaxY: 0,
      scrollScene: heroScene,
      decodeRadiusPx: 62,
    });
    const nearNow = latest.filter((p) => p.decodeBlend > 0.25).length;
    if (nearNow > peakDecodedHero) peakDecodedHero = nearNow;
    for (const p of latest) {
      if (p.decodeBlend > 0.3) {
        observedChars.add(p.char);
        assert.ok(DNA_DECODE_CHARSET.includes(p.char));
      }
    }
  }

  const undecodedFarCount = latest.filter((p) => p.decodeBlend === 0).length;
  assert.ok(peakDecodedHero > 0, 'nearby hero particles must decode when pointer is stationary');
  assert.ok(undecodedFarCount > field.length * 0.85, 'distant particles must remain ordinary dots');
  assert.ok(observedChars.size >= 3, 'decoded characters must randomly mutate across intervals');

  // 2. Scroll zoom starts -> characters smoothly fade out over ~250-350ms back to normal dots
  for (let step = 19; step <= 32; step++) {
    latest = projectDigitalDnaFrame({
      particles: field,
      geometry: geo,
      width: 1440,
      height: 900,
      timeSec: step * 0.032,
      nowMs: step * 32,
      dtSec: 0.032,
      pointerX: targetParticle.sx,
      pointerY: targetParticle.sy,
      pointerActive: true,
      parallaxX: 0,
      parallaxY: 0,
      scrollScene: zoomScene,
      decodeRadiusPx: 62,
    });
  }
  const remainingDuringZoom = latest.filter((p) => p.decodeBlend > 0.05).length;
  assert.equal(remainingDuringZoom, 0, 'decoded characters must smoothly fade out once scroll zoom starts');

  // 3. Scroll back to initial hero state -> decoding automatically reactivates
  const backAtHeroTarget = latest.find(
    (p) => p.kind === 'strandA' && p.sx > 300 && p.sx < 1150 && p.sy > 150 && p.sy < 750
  );
  // First project one frame at heroScene to get live hero coordinates
  const heroReturnFrame = projectDigitalDnaFrame({
    particles: field,
    geometry: geo,
    width: 1440,
    height: 900,
    timeSec: 1.1,
    nowMs: 1100,
    dtSec: 0.032,
    pointerX: backAtHeroTarget?.sx ?? geo.centerX,
    pointerY: backAtHeroTarget?.sy ?? geo.centerY,
    pointerActive: true,
    parallaxX: 0,
    parallaxY: 0,
    scrollScene: heroScene,
    decodeRadiusPx: 62,
  });
  const reactivateSpot = heroReturnFrame.find(
    (p) => p.kind === 'strandA' && p.sx > 350 && p.sx < 1150 && p.sy > 180 && p.sy < 720
  );
  assert.ok(reactivateSpot);

  let reactivatedPeak = 0;
  for (let step = 1; step <= 8; step++) {
    latest = projectDigitalDnaFrame({
      particles: field,
      geometry: geo,
      width: 1440,
      height: 900,
      timeSec: 1.1 + step * 0.032,
      nowMs: 1100 + step * 32,
      dtSec: 0.032,
      pointerX: reactivateSpot.sx,
      pointerY: reactivateSpot.sy,
      pointerActive: true,
      parallaxX: 0,
      parallaxY: 0,
      scrollScene: heroScene,
      decodeRadiusPx: 62,
    });
    const nearNow = latest.filter((p) => p.decodeBlend > 0.25).length;
    if (nearNow > reactivatedPeak) reactivatedPeak = nearNow;
  }
  assert.ok(reactivatedPeak > 0, 'mouse decoding must automatically reactivate upon returning to initial hero state');
});

test('travelling rainbow energy pulses illuminate along longitudinal u', () => {
  const pulseAtWave = evaluateRainbowEnergyPulse(0.28, 0.7, 0);
  const pulseFar = evaluateRainbowEnergyPulse(0.95, 0.7, 0);
  assert.ok(pulseAtWave.intensity > pulseFar.intensity);
});
