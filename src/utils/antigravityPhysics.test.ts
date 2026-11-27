import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeCardTilt,
  computeScroll3DState,
  createParticleField,
  stepParticleField,
} from './antigravityPhysics';

test('createParticleField builds denser field on desktop and lighter field on mobile', () => {
  const desktop = createParticleField(1440, 900, 42);
  const mobile = createParticleField(390, 844, 42);

  assert.ok(desktop.length >= 180, `expected >=180 desktop particles, got ${desktop.length}`);
  assert.ok(mobile.length < desktop.length, 'mobile should spawn fewer particles for 60fps');

  for (const p of desktop) {
    assert.ok(p.radius >= 1.4 && p.radius <= 3.1, 'particle radius should remain micro-scaled');
    assert.ok(Number.isFinite(p.baseX) && Number.isFinite(p.baseY));
  }
});

test('stepParticleField repels and lifts particles within pointer radius and recovers when idle', () => {
  const particles = createParticleField(800, 600, 7);
  const target = particles[Math.floor(particles.length / 2)];
  const initialX = target.x;
  const initialY = target.y;

  // Position pointer slightly below-left of target particle
  const pointer = {
    x: initialX - 24,
    y: initialY + 24,
    targetX: initialX - 24,
    targetY: initialY + 24,
    active: true,
  };

  for (let i = 0; i < 6; i++) {
    stepParticleField(particles, pointer, i * 0.016);
  }

  const displacedDist = Math.hypot(target.x - initialX, target.y - initialY);
  assert.ok(displacedDist > 5, `expected noticeable repulsion displacement, got ${displacedDist}`);
  assert.ok(target.boost > 0.25, 'nearby particle should receive luminescence boost');
  assert.ok(target.y < initialY, 'antigravity buoyancy should lift displaced particle upward');

  // Move pointer away and verify elastic recovery
  pointer.active = false;
  for (let i = 0; i < 120; i++) {
    stepParticleField(particles, pointer, 1 + i * 0.016);
  }
  assert.ok(target.boost < 0.05, 'luminescence boost should fade back to idle');
});

test('computeScroll3DState transitions hero Z-recession and showcase 3D leveling cleanly', () => {
  const top = computeScroll3DState(0, 900);
  assert.equal(top.heroTranslateZ, 0);
  assert.equal(top.heroScale, 1);
  assert.equal(top.heroOpacity, 1);
  assert.equal(top.showcaseRotateX, 14);

  const scrolled = computeScroll3DState(900, 900);
  assert.equal(scrolled.heroTranslateZ, -120);
  assert.ok(Math.abs(scrolled.heroScale - 0.94) < 1e-6);
  assert.equal(scrolled.showcaseRotateX, 0);
  assert.equal(scrolled.showcaseTranslateZ, 0);
  assert.equal(scrolled.showcaseOpacity, 1);
});

test('computeCardTilt maps pointer coordinates symmetrically within max angle', () => {
  const center = computeCardTilt(0.5, 0.5, 8);
  assert.equal(center.rotateX, 0);
  assert.equal(center.rotateY, 0);

  const topRight = computeCardTilt(1, 0, 8);
  assert.equal(topRight.rotateY, 8);
  assert.equal(topRight.rotateX, 8);

  const bottomLeft = computeCardTilt(0, 1, 8);
  assert.equal(bottomLeft.rotateY, -8);
  assert.equal(bottomLeft.rotateX, -8);
});

test('toolbox categories cover every forensic tool and shuffle yields 4 distinct tools', async () => {
  const {
    DEFAULT_FEATURED_IDS,
    FORENSIC_TOOLS,
    TOOLBOX_CATEGORIES,
    pickShuffledFeaturedIds,
  } = await import('./toolRegistry');

  const categorizedIds = new Set(TOOLBOX_CATEGORIES.flatMap((c) => c.toolIds));
  assert.equal(TOOLBOX_CATEGORIES.length, 5);
  for (const tool of FORENSIC_TOOLS) {
    assert.ok(categorizedIds.has(tool.id), `tool ${tool.id} must appear in a toolbox category`);
  }

  const shuffled = pickShuffledFeaturedIds(DEFAULT_FEATURED_IDS, 2);
  assert.equal(shuffled.length, 4);
  assert.equal(new Set(shuffled).size, 4);
  assert.notDeepEqual(shuffled, DEFAULT_FEATURED_IDS);
});

