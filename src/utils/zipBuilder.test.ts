import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildStoreZipArchive,
  computeCrc32,
  normalizeZipEntryPath,
  parseStoreZipEntries,
} from './zipBuilder';

test('CRC32 matches standard IEEE 802.3 vector for ASCII "123456789"', () => {
  const data = new TextEncoder().encode('123456789');
  assert.equal(computeCrc32(data), 0xcbf43926);
});

test('normalizeZipEntryPath preserves subfolders and blocks Zip Slip traversal', () => {
  assert.equal(
    normalizeZipEntryPath('Vacation_Backup/Day1/IMG_001.jpg'),
    'recovered/Vacation_Backup/Day1/IMG_001.jpg'
  );
  assert.equal(
    normalizeZipEntryPath('../../etc/passwd'),
    'recovered/etc/passwd'
  );
  assert.equal(
    normalizeZipEntryPath('Case\\Sub\\doc.pdf'),
    'recovered/Case/Sub/doc.pdf'
  );
});

test('buildStoreZipArchive creates valid Store-Mode ZIP preserving folder hierarchy & CRC32', () => {
  const enc = new TextEncoder();
  const imgBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9]);
  const pdfBytes = enc.encode('%PDF-1.7\n1 0 obj\nendobj\n%%EOF\n');
  const wavBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x41, 0x56, 0x45]);

  const zipBytes = buildStoreZipArchive([
    { path: normalizeZipEntryPath('Case_Backup/Photos/photo.jpg'), data: imgBytes },
    { path: normalizeZipEntryPath('Case_Backup/Reports/brief.pdf'), data: pdfBytes },
    { path: normalizeZipEntryPath('Case_Backup/Audio/memo.wav'), data: wavBytes },
  ]);

  // Verify Local File Header signature at offset 0 (50 4B 03 04)
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  assert.equal(view.getUint32(0, true), 0x04034b50);
  // Verify End of Central Directory signature at last 22 bytes (50 4B 05 06)
  assert.equal(view.getUint32(zipBytes.length - 22, true), 0x06054b50);

  const parsed = parseStoreZipEntries(zipBytes);
  assert.equal(parsed.length, 3);
  assert.equal(parsed[0].path, 'recovered/Case_Backup/Photos/photo.jpg');
  assert.equal(parsed[0].compressionMethod, 0);
  assert.equal(parsed[0].crc32, computeCrc32(imgBytes));
  assert.deepEqual(Array.from(parsed[0].data), Array.from(imgBytes));

  assert.equal(parsed[1].path, 'recovered/Case_Backup/Reports/brief.pdf');
  assert.equal(parsed[1].crc32, computeCrc32(pdfBytes));
  assert.deepEqual(Array.from(parsed[1].data), Array.from(pdfBytes));

  assert.equal(parsed[2].path, 'recovered/Case_Backup/Audio/memo.wav');
  assert.equal(parsed[2].crc32, computeCrc32(wavBytes));
  assert.deepEqual(Array.from(parsed[2].data), Array.from(wavBytes));
});

test('buildStoreZipArchive deduplicates colliding entry paths cleanly', () => {
  const a = new Uint8Array([1, 2, 3]);
  const b = new Uint8Array([4, 5, 6]);
  const zipBytes = buildStoreZipArchive([
    { path: 'recovered/report.pdf', data: a },
    { path: 'recovered/report.pdf', data: b },
  ]);

  const parsed = parseStoreZipEntries(zipBytes);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].path, 'recovered/report.pdf');
  assert.equal(parsed[1].path, 'recovered/report (2).pdf');
  assert.deepEqual(Array.from(parsed[1].data), [4, 5, 6]);
});
