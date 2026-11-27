import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractForensicPayload,
  inspectForensicPacket,
  packForensicPayload,
  STEGO_MAGIC_STRING,
} from './stegoProtocol';
import { DecryptionError } from './stegoCrypto';
import {
  calculateImageLsbCapacity,
  calculateShannonEntropy,
  detectTrailerAnomalies,
  embedBytesInEOFTail,
  embedBytesInRGBA,
  embedBytesInZeroWidthText,
  extractPacketFromRGBA,
  extractZeroWidthPacketFromText,
  formatHexPreview,
  generateLsbBitPlaneRGBA,
  scanBytesForMagicPacket,
  stripZeroWidthChars,
} from './stegoEngine';
import {
  filterAndSortDirectoryBreaches,
  normalizeGlobalBreachesResponse,
} from './breachParser';

test('XONSTEG1 raw & AES-256-GCM encrypted packet round-trip + wrong password check', async () => {
  const payload = new TextEncoder().encode('Top-secret forensic evidence payload #42');
  const rawPacket = await packForensicPayload({
    filename: 'evidence_report.txt',
    mimeType: 'text/plain',
    data: payload,
  });

  const parsedRaw = inspectForensicPacket(rawPacket);
  assert.ok(parsedRaw);
  assert.equal(parsedRaw.magic, STEGO_MAGIC_STRING);
  assert.equal(parsedRaw.isEncrypted, false);
  assert.equal(parsedRaw.filename, 'evidence_report.txt');
  assert.equal(parsedRaw.mimeType, 'text/plain');

  const extractedRaw = await extractForensicPayload(parsedRaw);
  assert.equal(new TextDecoder().decode(extractedRaw.data), 'Top-secret forensic evidence payload #42');

  // Encrypted round-trip
  const encPacket = await packForensicPayload({
    filename: 'keyfile.pdf',
    mimeType: 'application/pdf',
    data: payload,
    password: 'StrongForensicPassword!2026',
  });

  const parsedEnc = inspectForensicPacket(encPacket);
  assert.ok(parsedEnc);
  assert.equal(parsedEnc.isEncrypted, true);
  assert.equal(parsedEnc.filename, 'keyfile.pdf');
  assert.equal(parsedEnc.mimeType, 'application/pdf');

  // Wrong password must fail cleanly with DecryptionError
  await assert.rejects(
    () => extractForensicPayload(parsedEnc, 'WrongPassword'),
    DecryptionError
  );

  // Correct password recovers exact bytes
  const extractedEnc = await extractForensicPayload(parsedEnc, 'StrongForensicPassword!2026');
  assert.deepEqual(extractedEnc.data, payload);
});

test('Image RGBA LSB steganography round-trip, capacity limit, and bit-plane map', async () => {
  // 64x64 RGBA canvas = 4096 pixels -> 1536 bytes capacity
  assert.equal(calculateImageLsbCapacity(64, 64), 1536);

  const rgba = new Uint8ClampedArray(64 * 64 * 4);
  for (let i = 0; i < rgba.length; i += 4) {
    rgba[i] = 120;
    rgba[i + 1] = 180;
    rgba[i + 2] = 210;
    rgba[i + 3] = 255;
  }

  const binarySecret = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0xde, 0xad, 0xbe, 0xef]);
  const packet = await packForensicPayload({
    filename: 'secret.pdf',
    mimeType: 'application/pdf',
    data: binarySecret,
    password: 'pixel-key',
  });

  const stegoRgba = embedBytesInRGBA(rgba, packet);
  const parsed = extractPacketFromRGBA(stegoRgba);
  assert.ok(parsed);
  assert.equal(parsed.isEncrypted, true);
  assert.equal(parsed.filename, 'secret.pdf');

  const extracted = await extractForensicPayload(parsed, 'pixel-key');
  assert.deepEqual(extracted.data, binarySecret);

  // Capacity overflow throws error
  const oversized = new Uint8Array(2000);
  assert.throws(() => embedBytesInRGBA(rgba, oversized), /exceeds image LSB capacity/i);

  // Bit-plane visualizer produces high-contrast 0 or 255 values
  const plane = generateLsbBitPlaneRGBA(stegoRgba, 'rgb');
  assert.equal(plane.length, stegoRgba.length);
  assert.ok(plane[0] === 0 || plane[0] === 255);
  assert.equal(plane[3], 255);
});

test('Audio/Video EOF binary tail append & PNG/JPEG/PDF trailer anomaly detection', async () => {
  // Minimal PNG header + IEND chunk
  const pngCarrier = new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x00,
    0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
  ]);
  const packet = await packForensicPayload({
    filename: 'note.txt',
    mimeType: 'text/plain',
    data: new TextEncoder().encode('Hidden in EOF tail'),
  });

  const stegoPng = embedBytesInEOFTail(pngCarrier, packet);
  const hit = scanBytesForMagicPacket(stegoPng);
  assert.ok(hit);
  assert.equal(hit.offset, pngCarrier.byteLength);
  assert.equal(hit.packet.filename, 'note.txt');

  const anomaly = detectTrailerAnomalies(stegoPng, 'sample.png');
  assert.ok(anomaly);
  assert.equal(anomaly.format, 'PNG');
  assert.equal(anomaly.trailingBytes, packet.byteLength);

  // JPEG FF D9 anomaly
  const jpegWithTail = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9, 0xaa, 0xbb, 0xcc]);
  const jpegAnomaly = detectTrailerAnomalies(jpegWithTail, 'photo.jpg');
  assert.ok(jpegAnomaly);
  assert.equal(jpegAnomaly.format, 'JPEG');
  assert.equal(jpegAnomaly.trailingBytes, 3);
});

test('Zero-Width Unicode text steganography preserves visible text and extracts encrypted payload', async () => {
  const carrier = 'Quarterly security audit log. All perimeter systems operating normally.';
  const secret = new TextEncoder().encode('Meet at Pier 7 at 23:00 UTC');
  const packet = await packForensicPayload({
    filename: 'dispatch.txt',
    mimeType: 'text/plain',
    data: secret,
    password: 'zw-secret-pass',
  });

  const stegoText = embedBytesInZeroWidthText(carrier, packet);
  assert.equal(stripZeroWidthChars(stegoText), carrier);
  assert.ok(stegoText.length > carrier.length);

  const inspection = extractZeroWidthPacketFromText(stegoText);
  assert.ok(inspection.zeroWidthCount > 0);
  assert.ok(inspection.packet);
  assert.equal(inspection.packet.isEncrypted, true);

  const extracted = await extractForensicPayload(inspection.packet, 'zw-secret-pass');
  assert.equal(new TextDecoder().decode(extracted.data), 'Meet at Pier 7 at 23:00 UTC');
});

test('Shannon entropy and hex header preview telemetry', () => {
  const zeros = new Uint8Array(256);
  assert.equal(calculateShannonEntropy(zeros), 0);

  const uniform = new Uint8Array(256);
  for (let i = 0; i < 256; i++) uniform[i] = i;
  assert.equal(Number(calculateShannonEntropy(uniform).toFixed(2)), 8);

  const hexRows = formatHexPreview(new Uint8Array([0x58, 0x4f, 0x4e, 0x53, 0x00]), 16);
  assert.equal(hexRows.length, 1);
  assert.equal(hexRows[0].offset, '00000000');
  assert.equal(hexRows[0].hex, '58 4F 4E 53 00');
  assert.equal(hexRows[0].ascii, 'XONS.');
});

test('Global Breach Directory parser and multi-faceted filters', () => {
  const catalog = normalizeGlobalBreachesResponse({
    status: 'success',
    exposedBreaches: [
      {
        breachID: 'CyrusOne',
        breachedDate: '2026-08-01T00:00:00+00:00',
        domain: 'cyrusone.com',
        industry: 'Information Technology',
        passwordRisk: 'unknown',
        verified: true,
        exposedData: ['Email addresses', 'Names'],
        exposedRecords: 357752,
        exposureDescription: 'Data center breach.',
      },
      {
        breachID: 'LegacyForum',
        breachedDate: '2018-04-01T00:00:00+00:00',
        domain: 'legacy.example',
        industry: 'Entertainment',
        passwordRisk: 'plaintext',
        verified: false,
        exposedData: ['Email addresses', 'Passwords'],
        exposedRecords: 5000000,
        exposureDescription: 'Forum credentials dumped in plaintext.',
      },
    ],
  });

  assert.equal(catalog.length, 2);

  const plaintextOnly = filterAndSortDirectoryBreaches(catalog, {
    searchQuery: '',
    industry: 'all',
    passwordRisk: 'plaintext',
    verified: 'all',
    sort: 'largest',
  });
  assert.equal(plaintextOnly.length, 1);
  assert.equal(plaintextOnly[0].name, 'LegacyForum');

  const verifiedNewest = filterAndSortDirectoryBreaches(catalog, {
    searchQuery: 'cyrus',
    industry: 'Information Technology',
    passwordRisk: 'all',
    verified: 'verified',
    sort: 'newest',
  });
  assert.equal(verifiedNewest.length, 1);
  assert.equal(verifiedNewest[0].name, 'CyrusOne');
});
