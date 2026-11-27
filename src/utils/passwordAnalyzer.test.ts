import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { computeKeccak512Hex } from './hashUtils';
import {
  analyzePasswordLocally,
  formatDurationFromSeconds,
  generateCsprngPassword,
  generateDicewarePassphrase,
  generateFortifiedSuggestions,
} from './passwordAnalyzer';

test('computeKeccak512Hex matches NIST SHA3-512 (0x06) and XposedOrNot Keccak-512 (0x01)', () => {
  const expectedSha3 = crypto.createHash('sha3-512').update('123456').digest('hex');
  assert.equal(computeKeccak512Hex('123456', 0x06), expectedSha3);

  // Known XposedOrNot k-anonymity prefix for "123456"
  const keccak = computeKeccak512Hex('123456', 0x01);
  assert.equal(keccak.length, 128);
  assert.equal(keccak.slice(0, 10), '808d63ba47');
});

test('analyzePasswordLocally flags leetspeak dictionary words, keyboard walks, dates, and breached counts', () => {
  const weak = analyzePasswordLocally('P@ssw0rd2026!', 42500);
  assert.equal(weak.grade, 'Compromised');
  assert.ok(weak.score <= 15);
  assert.ok(weak.alerts.some((a) => a.id === 'breached-password'));
  assert.ok(weak.alerts.some((a) => a.id === 'dictionary-leet'));
  assert.ok(weak.alerts.some((a) => a.id === 'date-year'));

  const walk = analyzePasswordLocally('qwerty1234', 0);
  assert.ok(walk.alerts.some((a) => a.id === 'keyboard-walk'));
  assert.ok(walk.score < 35);

  const strong = analyzePasswordLocally('K9#vR2!mQ7$xL4@nP8&wT3^z', 0);
  assert.ok(strong.score >= 85);
  assert.equal(strong.grade, 'Fortress');
  assert.equal(strong.alerts.length, 0);
});

test('CSPRNG password and Diceware generators produce high-entropy unique outputs', () => {
  const pw = generateCsprngPassword({
    length: 20,
    includeUpper: true,
    includeLower: true,
    includeDigits: true,
    includeSymbols: true,
  });
  assert.equal(pw.length, 20);
  assert.match(pw, /[A-Z]/);
  assert.match(pw, /[a-z]/);
  assert.match(pw, /[0-9]/);
  assert.match(pw, /[^a-zA-Z0-9]/);

  const phrase = generateDicewarePassphrase(5);
  assert.equal(phrase.split('-').length, 6); // 5 words + 2-digit suffix

  const suggestions = generateFortifiedSuggestions();
  assert.equal(suggestions.length, 3);
  assert.ok(suggestions.every((s) => s.entropyBits >= 40));

  assert.equal(formatDurationFromSeconds(0.0005), 'Instant (< 1 ms)');
  assert.equal(formatDurationFromSeconds(120), '2 minutes');
});
