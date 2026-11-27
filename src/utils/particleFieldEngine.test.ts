import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeCinematicScrollMetrics,
  createMicroParticleField,
  getAdaptiveParticleCount,
  stepMicroParticleField,
  type ReactivePointer,
} from './particleFieldEngine';

test('getAdaptiveParticleCount scales appropriately for desktop, tablet, mobile, and calm tool mode', () => {
  const desktop = getAdaptiveParticleCount(1440, false);
  const tablet = getAdaptiveParticleCount(820, false);
  const mobile = getAdaptiveParticleCount(390, false);
  const desktopCalm = getAdaptiveParticleCount(1440, true);

  assert.ok(desktop >= 500 && desktop <= 1200, `desktop count ${desktop} should be within 500-1200`);
  assert.ok(tablet >= 250 && tablet <= 500, `tablet count ${tablet} should be within 250-500`);
  assert.ok(mobile >= 100 && mobile <= 250, `mobile count ${mobile} should be within 100-250`);
  assert.ok(desktopCalm < desktop, 'calm mode on tool views should use fewer particles');
});

test('createMicroParticleField spawns sub-2.2px particles with depth and varied colors', () => {
  const particles = createMicroParticleField(1440, 900, false, 123);
  assert.equal(particles.length, getAdaptiveParticleCount(1440, false));

  for (const p of particles) {
    assert.ok(p.size >= 0.7 && p.size <= 2.3, `expected micro particle size, got ${p.size}`);
    assert.ok(p.depth >= 0.35 && p.depth <= 1.0);
    assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y));
  }
});

test('stepMicroParticleField responds to real pointer coordinates and velocity, then recovers', () => {
  const particles = createMicroParticleField(1280, 800, false, 77);
  // Find a particle divisible by 3 so rainbow excitation also triggers
  const target = particles.find((p) => p.id % 3 === 0)!;
  const startX = target.x;
  const startY = target.y;

  const pointer: ReactivePointer = {
    x: startX - 18,
    y: startY + 12,
    targetX: startX - 18,
    targetY: startY + 12,
    vx: 14,
    vy: -8,
    speed: 16,
    active: true,
  };

  const scroll = computeCinematicScrollMetrics(0, 800, 3200);
  for (let i = 0; i < 8; i++) {
    stepMicroParticleField(particles, pointer, 1280, 800, i * 0.016, scroll, true);
  }

  const moved = Math.hypot(target.x - startX, target.y - startY);
  assert.ok(moved > 3, `expected particle to displace under cursor, moved ${moved}`);
  assert.ok(target.boost > 0.3, 'nearby particle should brighten');
  assert.ok(target.rainbowMix > 0.2, 'selected nearby particle should shift toward rainbow');

  // Pointer moves away -> boost and rainbow shimmer fade back
  pointer.active = false;
  for (let i = 0; i < 90; i++) {
    stepMicroParticleField(particles, pointer, 1280, 800, 1 + i * 0.016, scroll, true);
  }
  assert.ok(target.boost < 0.05);
  assert.ok(target.rainbowMix < 0.05);
});

test('computeCinematicScrollMetrics tracks hero fade, orb expansion, tunnel corridor, and story streams', () => {
  const top = computeCinematicScrollMetrics(0, 900, 3600);
  assert.equal(top.normalized, 0);
  assert.equal(top.orbRiseY, 0);
  assert.equal(top.orbOpacity, 1);
  assert.equal(top.tunnelFactor, 0);

  const midTransition = computeCinematicScrollMetrics(540, 900, 3600);
  assert.ok(midTransition.orbRiseY < -40, 'orb should rise upward as user scrolls');
  assert.ok(midTransition.orbExpand > 0.4, 'orb ribbons should expand on scroll');
  assert.ok(midTransition.tunnelFactor > 0.5, 'tunnel factor should peak during hero->tools transition');

  const bottom = computeCinematicScrollMetrics(3600, 900, 3600);
  assert.equal(bottom.normalized, 1);
  assert.equal(bottom.storyStreamFactor, 1);
});
