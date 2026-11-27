import test from 'node:test';
import assert from 'node:assert/strict';
import { computeMd5Hex, computeSha256Hex } from './hashUtils';
import { analyzeFileForensics, parseZipLocalHeaders } from './malwareAnalyzer';
import {
  buildMacForensicReport,
  buildUrlForensicReport,
  detectIndicatorType,
  generatePrintableHtmlReport,
  parseMacAddressBits,
} from './indicatorAnalyzer';

test('RFC 1321 MD5 and Web Crypto SHA-256 produce exact cryptographic digests', async () => {
  const empty = new Uint8Array(0);
  assert.equal(computeMd5Hex(empty), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(
    await computeSha256Hex(empty),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
  );

  const abc = new TextEncoder().encode('abc');
  assert.equal(computeMd5Hex(abc), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(
    await computeSha256Hex(abc),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
});

test('Ransomware & Trojan analyzer flags spoofed PE magic bytes, shadow-copy deletion, and LOLBins', async () => {
  // Fake PDF carrying Windows PE "MZ" header + ransomware vssadmin + PowerShell -enc dropper
  const payloadText =
    'MZ\x90\x00vssadmin delete shadows /all /quiet\n' +
    'powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=\n' +
    'README_TO_DECRYPT: http://abcdefghijklmnop.onion';
  const bytes = new TextEncoder().encode(payloadText);

  const report = await analyzeFileForensics('invoice_2026.pdf', 'application/pdf', bytes);
  assert.equal(report.verdict, 'CRITICAL THREAT');
  assert.ok(report.threatScore >= 50);

  const magicCheck = report.checks.find((c) => c.id === 'magic-integrity');
  assert.equal(magicCheck?.status, 'CRITICAL');

  const ransomCheck = report.checks.find((c) => c.id === 'ransomware-ioc');
  assert.equal(ransomCheck?.status, 'CRITICAL');

  const lolbinCheck = report.checks.find((c) => c.id === 'trojan-lolbins');
  assert.equal(lolbinCheck?.status, 'CRITICAL');
});

test('PDF exploit and ZIP double-extension / encrypted entry audit', async () => {
  const maliciousPdf = new TextEncoder().encode(
    '%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /Launch /cmd >> endobj\n%%EOF'
  );
  const pdfReport = await analyzeFileForensics('contract.pdf', 'application/pdf', maliciousPdf);
  const docCheck = pdfReport.checks.find((c) => c.id === 'doc-exploits');
  assert.equal(docCheck?.status, 'CRITICAL');

  // Craft a minimal valid ZIP local header containing "invoice.pdf.exe" with encrypted flag bit 0 set
  const innerName = new TextEncoder().encode('invoice.pdf.exe');
  const zipBuf = new ArrayBuffer(30 + innerName.byteLength);
  const zipBytes = new Uint8Array(zipBuf);
  const view = new DataView(zipBuf);
  zipBytes.set([0x50, 0x4b, 0x03, 0x04], 0);
  view.setUint16(6, 0x0001, true); // password-protected flag
  view.setUint16(26, innerName.byteLength, true);
  zipBytes.set(innerName, 30);

  const entries = parseZipLocalHeaders(zipBytes);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].filename, 'invoice.pdf.exe');
  assert.equal(entries[0].isDoubleExtension, true);
  assert.equal(entries[0].isEncrypted, true);

  const zipReport = await analyzeFileForensics('documents.zip', 'application/zip', zipBytes);
  assert.equal(zipReport.verdict, 'SUSPICIOUS');
  assert.equal(zipReport.archiveEntries?.length, 1);
});

test('Smart indicator detection and URL phishing / direct payload heuristics', () => {
  assert.equal(detectIndicatorType('https://example.com/login'), 'url');
  assert.equal(detectIndicatorType('192.168.1.44'), 'ip');
  assert.equal(detectIndicatorType('00:1B:63:84:45:E6'), 'mac');
  assert.equal(
    detectIndicatorType('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    'sha256'
  );

  const phishingReport = buildUrlForensicReport(
    'http://login.secure.paypal-verify.xyz/wp-content/uploads/update.exe?redirect=https://evil.top'
  );
  assert.equal(phishingReport.verdict, 'CRITICAL THREAT');
  assert.ok(phishingReport.threatScore >= 80);

  const safeReport = buildUrlForensicReport('https://xposedornot.com/api_doc');
  assert.equal(safeReport.verdict, 'SECURE');
  assert.equal(safeReport.threatScore, 0);

  // Printable HTML escapes dynamic fields safely
  const html = generatePrintableHtmlReport(phishingReport);
  assert.ok(html.includes('!nvestigationX Cyber-Forensic Security Report'));
  assert.ok(html.includes('CRITICAL THREAT'));
});

test('MAC address IEEE 802 UAA/LAA bit inspection and OUI vendor resolution', () => {
  const apple = parseMacAddressBits('00:1B:63:11:22:33');
  assert.equal(apple.isLocallyAdministered, false);
  assert.equal(apple.isMulticast, false);
  assert.equal(apple.localVendor, 'Apple, Inc.');

  const randomized = buildMacForensicReport('02:42:AC:11:00:02');
  assert.equal(randomized.macInfo?.addressType, 'LAA (Randomized / Locally Administered)');
  assert.equal(randomized.verdict, 'SUSPICIOUS');
});

test('Website 7-point audit detects XSS/SQLi query vectors and non-standard ports, and binary scanner detects PNG EOF trailers', async () => {
  const xssUrl = buildUrlForensicReport(
    'http://portal.example.org:8444/search?q=<script>alert(1)</script>&id=1%27%20OR%201=1'
  );
  assert.equal(xssUrl.verdict, 'CRITICAL THREAT');
  const injCheck = xssUrl.checks.find((c) => c.id === 'url-injection-audit');
  assert.equal(injCheck?.status, 'CRITICAL');

  // Craft minimal PNG with 300 trailing bytes appended after IEND
  const pngWithTrailer = new Uint8Array(8 + 12 + 300);
  pngWithTrailer.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  pngWithTrailer.set([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82], 8);
  const pngReport = await analyzeFileForensics('avatar.png', 'image/png', pngWithTrailer);
  const docCheck = pngReport.checks.find((c) => c.id === 'doc-exploits');
  assert.equal(docCheck?.status, 'WARN');
});

