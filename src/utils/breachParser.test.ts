import test from 'node:test';
import assert from 'node:assert/strict';
import {
  filterAndSortBreaches,
  formatCompactNumber,
  getRemediationSteps,
  normalizeAnalyticsResponse,
  normalizeQuickCheckResponse,
  validateEmail,
} from './breachParser';
import type { RawBreachAnalyticsResponse } from '../types/breach';

test('validateEmail accepts valid addresses and rejects invalid formats', () => {
  assert.equal(validateEmail('test@example.com').valid, true);
  assert.equal(validateEmail('  security.team+tag@company.io  ').normalized, 'security.team+tag@company.io');
  assert.equal(validateEmail('').valid, false);
  assert.equal(validateEmail('not-an-email').valid, false);
  assert.equal(validateEmail('user@localhost').valid, false);
});

test('formatCompactNumber formats millions, thousands, and billions cleanly', () => {
  assert.equal(formatCompactNumber(0), '0');
  assert.equal(formatCompactNumber(842), '842');
  assert.equal(formatCompactNumber(445899), '445.9K');
  assert.equal(formatCompactNumber(152400000), '152.4M');
  assert.equal(formatCompactNumber(2000000000), '2B');
});

test('normalizeAnalyticsResponse returns safe report for clean / null payloads', () => {
  const cleanPayload: RawBreachAnalyticsResponse = {
    BreachMetrics: null,
    BreachesSummary: { site: '' },
    ExposedBreaches: null,
    ExposedPastes: null,
    PasteMetrics: null,
    PastesSummary: { cnt: 0, domain: '', tmpstmp: '' },
  };
  const report = normalizeAnalyticsResponse('clean@example.com', cleanPayload);
  assert.equal(report.status, 'safe');
  assert.equal(report.totalBreaches, 0);
  assert.equal(report.riskScore, 0);
  assert.equal(report.riskLabel, 'Safe');
});

test('normalizeAnalyticsResponse parses full XposedOrNot payload accurately', () => {
  const samplePayload: RawBreachAnalyticsResponse = {
    BreachMetrics: {
      risk: [{ risk_label: 'Critical', risk_score: 92 }],
      passwords_strength: [{ PlainText: 1, EasyToCrack: 1, StrongHash: 0, Unknown: 1 }],
      yearwise_details: [{ y2018: 0, y2019: 1, y2020: 0, y2025: 2 }],
      xposed_data: [
        {
          children: [
            {
              name: '🔒 Security Practices',
              children: [{ name: 'data_Passwords', value: 2 }],
            },
            {
              name: '📞 Communication',
              children: [{ name: 'data_Email addresses', value: 3 }],
            },
          ],
        },
      ],
    },
    BreachesSummary: { site: 'AlphaApp;BetaCloud;GammaShop' },
    ExposedBreaches: {
      breaches_details: [
        {
          breach: 'AlphaApp',
          domain: 'alpha.example',
          industry: 'Technology',
          logo: 'https://xposedornot.com/static/logos/Alpha.png',
          xposed_date: '2025',
          xposed_records: 1200000,
          xposed_data: 'Email addresses;Passwords;Phone numbers',
          password_risk: 'plaintext',
          verified: 'Yes',
          details: 'AlphaApp suffered an unauthorized database dump.',
        },
        {
          breach: 'BetaCloud',
          domain: 'beta.example',
          industry: 'SaaS',
          xposed_date: '2019',
          xposed_records: 50000000,
          xposed_data: 'Email addresses;Usernames',
          password_risk: 'unknown',
          verified: 'No',
          details: 'BetaCloud exposed marketing contact records.',
        },
        {
          breach: 'GammaShop',
          domain: 'gamma.example',
          industry: 'Retail',
          xposed_date: '2025',
          xposed_records: 500000,
          xposed_data: 'Email addresses;Passwords',
          password_risk: 'easytocrack',
          verified: 'Yes',
          details: 'GammaShop credentials were leaked.',
        },
      ],
    },
    PastesSummary: { cnt: 2, domain: 'pastebin.com', tmpstmp: '2024-03-11' },
    ExposedPastes: {
      pastes_details: [
        { pasteId: 'p1', domain: 'pastebin.com', xposed_date: '2024-03-11', xposed_records: 4100 },
      ],
    },
  };

  const report = normalizeAnalyticsResponse('victim@example.com', samplePayload);
  assert.equal(report.status, 'breached');
  assert.equal(report.riskScore, 92);
  assert.equal(report.riskLabel, 'Critical');
  assert.equal(report.totalBreaches, 3);
  assert.equal(report.totalExposedRecords, 51700000);
  assert.equal(report.pastesCount, 2);
  assert.equal(report.passwordStrength.plainText, 1);
  assert.equal(report.exposedDataStats[0].label, 'Email addresses');
  assert.equal(report.exposedDataStats[1].label, 'Passwords');
  assert.equal(report.exposedDataStats[1].isPassword, true);
  // Leading 0 year 2018 trimmed, 2019..2025 preserved
  assert.deepEqual(report.timeline, [
    { year: 2019, count: 1 },
    { year: 2020, count: 0 },
    { year: 2025, count: 2 },
  ]);

  // Filtering and sorting
  const passwordOnly = filterAndSortBreaches(report.breaches, {
    filter: 'password',
    sort: 'newest',
    searchQuery: '',
    referenceYear: 2026,
  });
  assert.equal(passwordOnly.length, 2);
  assert.equal(passwordOnly[0].name, 'AlphaApp');

  const largestFirst = filterAndSortBreaches(report.breaches, {
    filter: 'all',
    sort: 'largest',
    searchQuery: '',
    referenceYear: 2026,
  });
  assert.equal(largestFirst[0].name, 'BetaCloud');

  const recentOnly = filterAndSortBreaches(report.breaches, {
    filter: 'recent',
    sort: 'newest',
    searchQuery: '',
    referenceYear: 2026,
  });
  assert.equal(recentOnly.length, 2);

  const searchGamma = filterAndSortBreaches(report.breaches, {
    filter: 'all',
    sort: 'newest',
    searchQuery: 'retail',
    referenceYear: 2026,
  });
  assert.equal(searchGamma.length, 1);
  assert.equal(searchGamma[0].name, 'GammaShop');

  // Remediation steps include plaintext & phone advice for AlphaApp
  const steps = getRemediationSteps(report.breaches[0]);
  assert.ok(steps.some((s) => s.toLowerCase().includes('plaintext')));
  assert.ok(steps.some((s) => s.toLowerCase().includes('sim-swap')));
});

test('normalizeQuickCheckResponse handles fallback check-email payload', () => {
  const report = normalizeQuickCheckResponse('fallback@example.com', {
    status: 'success',
    email: 'fallback@example.com',
    breaches: [['Adobe', 'LinkedIn', 'Dropbox']],
  });
  assert.equal(report.status, 'breached');
  assert.equal(report.sourceMode, 'quick-check');
  assert.equal(report.totalBreaches, 3);

  const clean = normalizeQuickCheckResponse('clean@example.com', {
    Error: 'Not found',
    email: null,
  });
  assert.equal(clean.status, 'safe');
});
