import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyVtStatsVerdict,
  computeVtUrlId,
  normalizeUrlForVt,
  parseVtAnalysisStatus,
  parseVtFilePayload,
  parseVtUrlOrNetworkPayload,
} from './virusTotalParser';
import {
  analyzeScamMessage,
  extractLinksFromMessage,
} from './scamMessageAnalyzer';

describe('VirusTotal API v3 Identifier & Parser Engine', () => {
  it('normalizes URLs and computes URL-safe Base64 ID without trailing padding', () => {
    const normalized = normalizeUrlForVt('example.com/login?a=1');
    assert.equal(normalized, 'https://example.com/login?a=1');

    const urlId = computeVtUrlId('https://example.com/');
    assert.equal(urlId.includes('='), false);
    assert.equal(urlId.includes('+'), false);
    assert.equal(urlId.includes('/'), false);
    assert.equal(urlId, 'aHR0cHM6Ly9leGFtcGxlLmNvbS8');
  });

  it('classifies consensus verdicts strictly per 0 / 1-2 / 3+ rules', () => {
    assert.equal(
      classifyVtStatsVerdict({ malicious: 0, suspicious: 0, harmless: 72, undetected: 10, timeout: 0, total: 82 }),
      'CLEAN'
    );
    assert.equal(
      classifyVtStatsVerdict({ malicious: 1, suspicious: 0, harmless: 70, undetected: 10, timeout: 0, total: 81 }),
      'SUSPICIOUS'
    );
    assert.equal(
      classifyVtStatsVerdict({ malicious: 0, suspicious: 2, harmless: 70, undetected: 10, timeout: 0, total: 82 }),
      'SUSPICIOUS'
    );
    assert.equal(
      classifyVtStatsVerdict({ malicious: 3, suspicious: 0, harmless: 68, undetected: 10, timeout: 0, total: 81 }),
      'MALICIOUS'
    );
  });

  it('parses a VirusTotal URL payload with sorted vendor detections and metadata', () => {
    const payload = {
      data: {
        id: 'abc123',
        attributes: {
          last_analysis_stats: { malicious: 4, suspicious: 1, harmless: 65, undetected: 5 },
          categories: { Forcepoint: 'phishing', BitDefender: 'malware' },
          tags: ['phishing', 'suspicious-redirect'],
          reputation: -42,
          last_final_url: 'https://evil-login.xyz/capture',
          last_http_response_code: 200,
          title: 'Account Verification Portal',
          last_analysis_date: 1730000000,
          last_analysis_results: {
            AlphaClean: { engine_name: 'AlphaClean', category: 'harmless', result: 'clean' },
            ZetaShield: { engine_name: 'ZetaShield', category: 'malicious', result: 'phishing' },
            MidGuard: { engine_name: 'MidGuard', category: 'suspicious', result: 'suspicious' },
          },
        },
      },
    };

    const report = parseVtUrlOrNetworkPayload(payload, 'https://short.ly/x', 'url');
    assert.equal(report.verdict, 'MALICIOUS');
    assert.equal(report.stats.malicious, 4);
    assert.equal(report.stats.total, 75);
    assert.equal(report.vendors[0].engineName, 'ZetaShield');
    assert.equal(report.vendors[1].engineName, 'MidGuard');
    assert.equal(report.vendors[2].engineName, 'AlphaClean');
    assert.equal(report.finalUrl, 'https://evil-login.xyz/capture');
    assert.equal(report.httpResponseCode, 200);
    assert.ok(report.categories.includes('phishing'));
  });

  it('parses a VirusTotal File payload including popular threat label, YARA, and Sigma rules', () => {
    const eicarSha256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
    const payload = {
      data: {
        id: eicarSha256,
        attributes: {
          sha256: eicarSha256,
          md5: '44d88612fea8a8f36de82e1278abb02f',
          meaningful_name: 'eicar.com.txt',
          type_description: 'EICAR virus test file',
          size: 68,
          last_analysis_stats: { malicious: 64, suspicious: 0, harmless: 0, undetected: 8 },
          popular_threat_classification: {
            suggested_threat_label: 'trojan.eicar/test',
            popular_threat_category: [{ value: 'trojan' }],
          },
          crowdsourced_yara_results: [
            { rule_name: 'EICAR_Test_Signature', source: 'YARA-Rules', description: 'Standard AV test string' },
          ],
          sigma_analysis_results: [
            { rule_title: 'Suspicious Dropper Execution', rule_level: 'high', rule_source: 'SigmaHQ' },
          ],
          last_analysis_results: {
            Kaspersky: { engine_name: 'Kaspersky', category: 'malicious', result: 'EICAR-Test-File' },
          },
        },
      },
    };

    const report = parseVtFilePayload(payload, 'sample.bin', eicarSha256);
    assert.equal(report.verdict, 'MALICIOUS');
    assert.equal(report.popularThreatLabel, 'trojan.eicar/test');
    assert.equal(report.yaraMatches.length, 1);
    assert.equal(report.sigmaMatches.length, 1);
    assert.equal(report.vendors[0].result, 'EICAR-Test-File');
  });

  it('parses polling analysis payloads accurately', () => {
    const status = parseVtAnalysisStatus({
      data: {
        attributes: {
          status: 'completed',
          stats: { malicious: 0, suspicious: 0, harmless: 70, undetected: 2 },
          results: {
            GoogleSafebrowsing: { engine_name: 'Google Safebrowsing', category: 'harmless', result: 'clean' },
          },
        },
      },
    });
    assert.equal(status.status, 'completed');
    assert.equal(status.stats.harmless, 70);
    assert.equal(status.vendors.length, 1);
  });
});

describe('Scam Text, SMS & Phishing Message Analyzer', () => {
  it('extracts URLs, bare shortlinks, and raw IP links from SMS text', () => {
    const links = extractLinksFromMessage(
      'Alert: visit bit.ly/sbi-kyc99 or http://185.220.101.4/verify now! Contact support@bank.com.'
    );
    assert.equal(links.length, 2);
    assert.equal(links[0].hostname, 'bit.ly');
    assert.equal(links[0].isShortener, true);
    assert.equal(links[1].isRawIp, true);
    assert.equal(links[1].isHttpOnly, true);
  });

  it('flags banking KYC + OTP + brand mismatch SMS as HIGH-RISK SCAM with safe JSX highlight segments', () => {
    const sms =
      'URGENT: Your SBI YONO account will be suspended within 2 hours due to KYC expired. Enter your OTP at http://sbi-kyc-verify.xyz/login now!';
    const report = analyzeScamMessage(sms);

    assert.equal(report.verdict, 'HIGH-RISK SCAM');
    assert.ok(report.riskScore >= 60);
    assert.ok(report.findings.some((f) => f.category === 'Urgency & Fear'));
    assert.ok(report.findings.some((f) => f.category === 'Financial / OTP / Seed Theft'));
    assert.ok(report.findings.some((f) => f.category === 'Brand Impersonation'));

    // Reconstructing segments must match original trimmed text with zero overlap or data loss
    const reconstructed = report.segments.map((s) => s.text).join('');
    assert.equal(reconstructed, sms.trim());
    assert.ok(report.segments.some((s) => s.highlighted));
  });

  it('detects Cyrillic homoglyphs and invisible zero-width Unicode characters', () => {
    // Cyrillic 'а' (\u0430) inside Latin text + zero-width space (\u200B)
    const obfuscated = 'Verify your P\u0430yPal\u200B account immediately to unlock funds.';
    const report = analyzeScamMessage(obfuscated);
    assert.ok(report.findings.some((f) => f.category === 'Unicode Obfuscation'));
  });

  it('keeps clean legitimate messages LOW RISK', () => {
    const benign =
      'Hi Alex, our weekly product design sync starts at 2:00 PM in Conference Room B. See you there!';
    const report = analyzeScamMessage(benign);
    assert.equal(report.verdict, 'LOW RISK');
    assert.equal(report.riskScore, 0);
    assert.equal(report.extractedLinks.length, 0);
  });
});
