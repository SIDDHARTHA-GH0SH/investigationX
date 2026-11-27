import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCorruptedJpegSample,
  buildCorruptedWavSample,
  buildMcpJsonRpcRepairPayload,
  buildTruncatedPdfSample,
  buildTruncatedZipSample,
  diagnoseAndRepairFile,
  generatePkcePair,
  isTrustedEaseusUrl,
} from './fileRecoveryEngine';

test('PKCE S256 generator creates URL-safe verifier, challenge, and state, and URL allowlist blocks untrusted hosts', async () => {
  const pkce = await generatePkcePair();
  assert.equal(pkce.method, 'S256');
  assert.ok(pkce.codeVerifier.length >= 43);
  assert.ok(pkce.codeChallenge.length >= 43);
  assert.ok(!/[+/=]/.test(pkce.codeVerifier));
  assert.ok(!/[+/=]/.test(pkce.codeChallenge));
  assert.ok(pkce.state.length >= 20);

  assert.equal(isTrustedEaseusUrl('https://repair.easeus.com/oauth/authorize'), true);
  assert.equal(isTrustedEaseusUrl('https://auth.easeus.com/token'), true);
  assert.equal(isTrustedEaseusUrl('http://repair.easeus.com/oauth'), false);
  assert.equal(isTrustedEaseusUrl('https://evil.example.com/repair.easeus.com'), false);
  assert.equal(isTrustedEaseusUrl('javascript:alert(1)'), false);
});

test('Corrupted JPEG sample (00 00 00 00 header + missing FF D9) is diagnosed and fully repaired', async () => {
  const sample = buildCorruptedJpegSample();
  const report = await diagnoseAndRepairFile(sample);

  assert.equal(report.originalHealth, 'Corrupted Header & Missing EOF');
  assert.equal(report.recoveryStatus, 'REPAIRED & VERIFIED');
  assert.equal(report.detectedMime, 'image/jpeg');
  assert.equal(report.recoveredFilename, 'recovered_damaged_evidence_photo.jpg');
  assert.ok(report.repairsApplied.length >= 2);
  // Repaired bytes start with FF D8 FF and end with FF D9
  assert.equal(report.repairedBytes[0], 0xff);
  assert.equal(report.repairedBytes[1], 0xd8);
  assert.equal(report.repairedBytes[2], 0xff);
  assert.equal(report.repairedBytes[report.repairedBytes.length - 2], 0xff);
  assert.equal(report.repairedBytes[report.repairedBytes.length - 1], 0xd9);
});

test('Truncated & corrupted-header PDF sample is restored with %PDF-1.7 header and %%EOF trailer', async () => {
  const sample = buildTruncatedPdfSample();
  const report = await diagnoseAndRepairFile(sample);

  assert.equal(report.originalHealth, 'Corrupted Header & Missing EOF');
  assert.equal(report.recoveryStatus, 'REPAIRED & VERIFIED');
  assert.equal(report.detectedMime, 'application/pdf');
  const text = new TextDecoder().decode(report.repairedBytes);
  assert.ok(text.startsWith('%PDF-1.7\n'));
  assert.ok(text.includes('%%EOF'));
});

test('Truncated ZIP archive missing Central Directory & EOCD is rebuilt with valid PK\\x05\\x06', async () => {
  const sample = buildTruncatedZipSample();
  const report = await diagnoseAndRepairFile(sample);

  assert.equal(report.originalHealth, 'Truncated Container');
  assert.equal(report.recoveryStatus, 'REPAIRED & VERIFIED');
  assert.equal(report.salvagedEntries.length, 2);
  assert.equal(report.salvagedEntries[0].name, 'evidence/manifest.txt');
  // Must end with 22-byte EOCD signature 50 4B 05 06
  const eocdStart = report.repairedBytes.length - 22;
  assert.equal(report.repairedBytes[eocdStart], 0x50);
  assert.equal(report.repairedBytes[eocdStart + 1], 0x4b);
  assert.equal(report.repairedBytes[eocdStart + 2], 0x05);
  assert.equal(report.repairedBytes[eocdStart + 3], 0x06);
});

test('Corrupted PNG signature and missing IEND chunk are repaired accurately', async () => {
  const damagedPng = new Uint8Array(25);
  // Zeroed 8-byte PNG signature + valid IHDR chunk header at offset 12
  damagedPng[11] = 13;
  damagedPng.set([0x49, 0x48, 0x44, 0x52], 12);

  const report = await diagnoseAndRepairFile({
    filename: 'broken_scan.png',
    bytes: damagedPng,
  });

  assert.equal(report.originalHealth, 'Corrupted Header & Missing EOF');
  assert.equal(report.recoveryStatus, 'REPAIRED & VERIFIED');
  assert.deepEqual(Array.from(report.repairedBytes.slice(0, 8)), [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  ]);
  assert.deepEqual(Array.from(report.repairedBytes.slice(-8)), [
    0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
  ]);
});

test('Corrupted WAV RIFF/WAVE header and MP3 garbage prefix are repaired cleanly', async () => {
  const wav = new Uint8Array(64);
  wav.set([0x00, 0x00, 0x00, 0x00], 0); // broken RIFF
  wav.set([0x64, 0x61, 0x74, 0x61], 36); // 'data'
  const wavReport = await diagnoseAndRepairFile({ filename: 'audio.wav', bytes: wav });
  assert.equal(wavReport.recoveryStatus, 'REPAIRED & VERIFIED');
  assert.equal(new TextDecoder().decode(wavReport.repairedBytes.slice(0, 4)), 'RIFF');
  assert.equal(new TextDecoder().decode(wavReport.repairedBytes.slice(8, 12)), 'WAVE');
  const wavView = new DataView(wavReport.repairedBytes.buffer);
  assert.equal(wavView.getUint32(4, true), 56);

  const mp3 = new Uint8Array([0x00, 0x11, 0x22, 0x33, 0xff, 0xfb, 0x90, 0x64, 0x00, 0x00]);
  const mp3Report = await diagnoseAndRepairFile({ filename: 'recording.mp3', bytes: mp3 });
  assert.equal(mp3Report.recoveryStatus, 'REPAIRED & VERIFIED');
  assert.equal(mp3Report.repairedBytes[0], 0xff);
  assert.equal(mp3Report.repairedBytes[1], 0xfb);
  assert.equal(mp3Report.repairedBytes.length, 6);
});

test('Zero-byte file reports UNRECOVERABLE and MCP JSON-RPC payload encodes cleanly', async () => {
  const zeroReport = await diagnoseAndRepairFile({
    filename: 'empty.pdf',
    bytes: new Uint8Array(0),
  });
  assert.equal(zeroReport.originalHealth, 'Zero-Byte File');
  assert.equal(zeroReport.recoveryStatus, 'UNRECOVERABLE');

  const rpc = buildMcpJsonRpcRepairPayload('test.jpg', 'image/jpeg', new Uint8Array([1, 2, 3]));
  assert.equal(rpc.jsonrpc, '2.0');
  assert.equal(rpc.method, 'tools/call');
});

test('Built-in corrupted WAV sample reconstructs RIFF/WAVE header and exact PCM data size', async () => {
  const sample = buildCorruptedWavSample();
  const report = await diagnoseAndRepairFile(sample);

  assert.equal(report.originalHealth, 'Corrupted Header');
  assert.equal(report.recoveryStatus, 'REPAIRED & VERIFIED');
  assert.equal(report.detectedMime, 'audio/wav');
  assert.equal(new TextDecoder().decode(report.repairedBytes.slice(0, 4)), 'RIFF');
  assert.equal(new TextDecoder().decode(report.repairedBytes.slice(8, 12)), 'WAVE');
  const view = new DataView(report.repairedBytes.buffer, report.repairedBytes.byteOffset);
  assert.equal(view.getUint32(4, true), report.repairedBytes.length - 8);
  assert.equal(view.getUint32(40, true), report.repairedBytes.length - 44);
  assert.ok(report.repairsApplied.length >= 3);
});

