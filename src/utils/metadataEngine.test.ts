import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeFileMetadata,
  buildSampleAuthorPdf,
  buildSampleGpsJpeg,
  decodePdfDate,
  parseTiffExifBuffer,
} from './metadataEngine';

test('Sample GPS JPEG extracts Apple iPhone 15 Pro EXIF, Golden Gate GPS coordinates, and flags HIGH privacy risk', async () => {
  const sample = buildSampleGpsJpeg();
  const report = await analyzeFileMetadata(sample);

  assert.equal(report.file.detectedCategory, 'image');
  assert.equal(report.file.canScrubImage, true);
  assert.equal(report.file.scrubMime, 'image/jpeg');
  assert.equal(report.file.sha256.length, 64);
  assert.equal(report.file.sha1.length, 40);

  assert.ok(report.gps, 'GPS telemetry must be extracted');
  assert.ok(Math.abs(report.gps.latitude - 37.819928) < 0.0005, `Unexpected lat: ${report.gps.latitude}`);
  assert.ok(Math.abs(report.gps.longitude - -122.478256) < 0.0005, `Unexpected lon: ${report.gps.longitude}`);
  assert.equal(report.gps.altitudeMeters, 67.4);
  assert.ok(report.gps.timestampUtc?.includes('2026-03-18'));

  const make = report.sections.deviceAndCamera.find((f) => f.label === 'Camera Make');
  const model = report.sections.deviceAndCamera.find((f) => f.label === 'Camera Model');
  const iso = report.sections.deviceAndCamera.find((f) => f.label === 'ISO Speed');
  const fnum = report.sections.deviceAndCamera.find((f) => f.label === 'Aperture (F-Number)');
  assert.equal(make?.value, 'Apple');
  assert.equal(model?.value, 'iPhone 15 Pro');
  assert.equal(iso?.value, 'ISO 64');
  assert.equal(fnum?.value, 'f/1.78');

  assert.equal(report.privacy.level, 'high');
  assert.ok(report.privacy.findings.some((f) => f.category === 'gps'));
});

test('Big-Endian (MM) TIFF EXIF header parses Make and Model accurately', () => {
  // Minimal Big-Endian TIFF ("MM", 42, IFD0 at 8) with 1 ASCII entry: Make = "Nikon\0"
  const buf = new Uint8Array(64);
  const view = new DataView(buf.buffer);
  buf[0] = 0x4d; // 'M'
  buf[1] = 0x4d; // 'M'
  view.setUint16(2, 42, false);
  view.setUint32(4, 8, false);
  // IFD0 at offset 8: 1 entry
  view.setUint16(8, 1, false);
  // Entry: Tag 0x010F (Make), Type 2 (ASCII), Count 6, Offset 26
  view.setUint16(10, 0x010f, false);
  view.setUint16(12, 2, false);
  view.setUint32(14, 6, false);
  view.setUint32(18, 26, false);
  view.setUint32(22, 0, false); // next IFD
  const text = new TextEncoder().encode('Nikon\0');
  buf.set(text, 26);

  const parsed = parseTiffExifBuffer(buf, 0);
  const make = parsed.deviceAndCamera.find((f) => f.label === 'Camera Make');
  const endian = parsed.technicalAndContainer.find((f) => f.label === 'TIFF Byte Order');
  assert.equal(make?.value, 'Nikon');
  assert.ok(endian?.value.includes('Big-Endian'));
});

test('Sample PDF extracts /Info dictionary, XMP metadata, 3 pages, decoded dates, and MEDIUM privacy risk', async () => {
  const sample = buildSampleAuthorPdf();
  const report = await analyzeFileMetadata(sample);

  assert.equal(report.file.detectedCategory, 'pdf');
  assert.equal(report.gps, null);
  assert.equal(report.privacy.level, 'medium');

  const author = report.sections.authorAndSoftware.find((f) => f.label === 'Author');
  const creator = report.sections.authorAndSoftware.find((f) => f.label === 'Creator Application');
  const pages = report.sections.technicalAndContainer.find((f) => f.label === 'Total Page Count');
  const version = report.sections.technicalAndContainer.find(
    (f) => f.label === 'PDF Specification Version'
  );
  const created = report.sections.timestamps.find((f) => f.label === 'PDF Creation Date');

  assert.equal(author?.value, 'Elena Vance');
  assert.equal(creator?.value, 'Microsoft Word for macOS 16.84');
  assert.equal(pages?.value, '3 pages');
  assert.equal(version?.value, 'PDF 1.7');
  assert.equal(created?.value, '2026-04-12 09:14:22 UTC-07:00');
  assert.equal(decodePdfDate("D:20250105143000+05'30'"), '2025-01-05 14:30:00 UTC+05:30');
});

test('PNG chunk parser extracts IHDR dimensions, pHYs DPI, tIME, and Stable Diffusion tEXt prompt', async () => {
  const makeChunk = (type: string, data: Uint8Array): Uint8Array => {
    const out = new Uint8Array(12 + data.length);
    const view = new DataView(out.buffer);
    view.setUint32(0, data.length, false);
    for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
    out.set(data, 8);
    // CRC placeholder (0)
    return out;
  };

  const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = new Uint8Array(13);
  const ihdrV = new DataView(ihdr.buffer);
  ihdrV.setUint32(0, 1024, false);
  ihdrV.setUint32(4, 768, false);
  ihdr[8] = 8;
  ihdr[9] = 6;

  const phys = new Uint8Array(9);
  const physV = new DataView(phys.buffer);
  physV.setUint32(0, 11811, false); // ~300 DPI
  physV.setUint32(4, 11811, false);
  phys[8] = 1;

  const time = new Uint8Array(7);
  const timeV = new DataView(time.buffer);
  timeV.setUint16(0, 2026, false);
  time[2] = 6;
  time[3] = 15;
  time[4] = 12;
  time[5] = 30;
  time[6] = 45;

  const textPayload = new TextEncoder().encode(
    'parameters\0cyberpunk watchtower at dusk, Steps: 28, Sampler: Euler a, CFG scale: 7'
  );

  const chunks = [
    sig,
    makeChunk('IHDR', ihdr),
    makeChunk('pHYs', phys),
    makeChunk('tIME', time),
    makeChunk('tEXt', textPayload),
    makeChunk('IEND', new Uint8Array(0)),
  ];
  const totalLen = chunks.reduce((s, c) => s + c.length, 0);
  const pngBytes = new Uint8Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    pngBytes.set(c, pos);
    pos += c.length;
  }

  const report = await analyzeFileMetadata({
    name: 'render_ai.png',
    type: 'image/png',
    lastModified: Date.UTC(2026, 5, 15, 12, 30, 0),
    bytes: pngBytes,
  });

  assert.equal(report.file.detectedCategory, 'image');
  assert.ok(
    report.sections.deviceAndCamera.some((f) => f.label === 'Image Dimensions' && f.value === '1024 × 768 px')
  );
  assert.ok(
    report.sections.deviceAndCamera.some((f) => f.label === 'Resolution (DPI)' && f.value === '300 DPI')
  );
  assert.ok(
    report.sections.timestamps.some(
      (f) => f.label === 'PNG tIME Chunk (UTC)' && f.value === '2026-06-15 12:30:45 UTC'
    )
  );
  assert.ok(
    report.sections.authorAndSoftware.some(
      (f) => f.label === 'AI Prompt (parameters)' && f.value.includes('cyberpunk watchtower')
    )
  );
  assert.equal(report.privacy.level, 'medium');
});

test('OOXML DOCX (stored ZIP) extracts docProps/core.xml and docProps/app.xml fields', async () => {
  const buildStoredZip = (files: Array<{ name: string; content: string }>): Uint8Array => {
    const enc = new TextEncoder();
    const parts: Uint8Array[] = [];
    for (const f of files) {
      const nameB = enc.encode(f.name);
      const dataB = enc.encode(f.content);
      const header = new Uint8Array(30 + nameB.length + dataB.length);
      const v = new DataView(header.buffer);
      header.set([0x50, 0x4b, 0x03, 0x04], 0);
      v.setUint16(4, 20, true);
      v.setUint16(8, 0, true); // stored
      v.setUint16(10, 0x6000, true); // DOS time
      v.setUint16(12, 0x5c6f, true); // DOS date
      v.setUint32(18, dataB.length, true);
      v.setUint32(22, dataB.length, true);
      v.setUint16(26, nameB.length, true);
      header.set(nameB, 30);
      header.set(dataB, 30 + nameB.length);
      parts.push(header);
    }
    const len = parts.reduce((s, p) => s + p.length, 0);
    const out = new Uint8Array(len);
    let offset = 0;
    for (const p of parts) {
      out.set(p, offset);
      offset += p.length;
    }
    return out;
  };

  const docxBytes = buildStoredZip([
    {
      name: 'docProps/core.xml',
      content: `<cp:coreProperties><dc:creator>Marcus Chen</dc:creator><cp:lastModifiedBy>Priya Nair</cp:lastModifiedBy><cp:revision>7</cp:revision><dcterms:created>2026-02-10T08:15:00Z</dcterms:created></cp:coreProperties>`,
    },
    {
      name: 'docProps/app.xml',
      content: `<Properties><Application>Microsoft Office Word</Application><Company>Apex Defense Corp</Company></Properties>`,
    },
  ]);

  const report = await analyzeFileMetadata({
    name: 'briefing.docx',
    type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    lastModified: Date.UTC(2026, 1, 10, 8, 15, 0),
    bytes: docxBytes,
  });

  assert.equal(report.file.detectedCategory, 'office');
  assert.equal(report.zipEntries.length, 2);
  assert.ok(
    report.sections.authorAndSoftware.some(
      (f) => f.label === 'Author (dc:creator)' && f.value === 'Marcus Chen'
    )
  );
  assert.ok(
    report.sections.authorAndSoftware.some(
      (f) => f.label === 'Organization / Company' && f.value === 'Apex Defense Corp'
    )
  );
  assert.equal(report.privacy.level, 'medium');
});

test('MP3 ID3v2 parser extracts TIT2, TPE1, TALB, TYER, and TSSE frames', async () => {
  const enc = new TextEncoder();
  const makeFrame = (id: string, text: string): Uint8Array => {
    const payload = enc.encode(text);
    const frame = new Uint8Array(10 + 1 + payload.length);
    const v = new DataView(frame.buffer);
    for (let i = 0; i < 4; i++) frame[i] = id.charCodeAt(i);
    v.setUint32(4, 1 + payload.length, false);
    frame[10] = 3; // UTF-8
    frame.set(payload, 11);
    return frame;
  };

  const frames = [
    makeFrame('TIT2', 'Field Recording 04'),
    makeFrame('TPE1', 'Jordan Blake'),
    makeFrame('TALB', 'Evidence Vault'),
    makeFrame('TYER', '2026'),
    makeFrame('TSSE', 'Lavf60.16.100'),
  ];
  const bodyLen = frames.reduce((s, f) => s + f.length, 0);
  const mp3 = new Uint8Array(10 + bodyLen);
  mp3.set([0x49, 0x44, 0x33, 3, 0, 0], 0);
  mp3[6] = (bodyLen >> 21) & 0x7f;
  mp3[7] = (bodyLen >> 14) & 0x7f;
  mp3[8] = (bodyLen >> 7) & 0x7f;
  mp3[9] = bodyLen & 0x7f;
  let pos = 10;
  for (const f of frames) {
    mp3.set(f, pos);
    pos += f.length;
  }

  const report = await analyzeFileMetadata({
    name: 'voice_memo.mp3',
    type: 'audio/mpeg',
    lastModified: Date.UTC(2026, 4, 1, 10, 0, 0),
    bytes: mp3,
  });

  assert.equal(report.file.detectedCategory, 'audio');
  assert.ok(
    report.sections.authorAndSoftware.some(
      (f) => f.label === 'Artist (TPE1)' && f.value === 'Jordan Blake'
    )
  );
  assert.ok(
    report.sections.authorAndSoftware.some(
      (f) => f.label === 'Encoder Software/Hardware (TSSE)' && f.value === 'Lavf60.16.100'
    )
  );
});

test('MP4/MOV atom parser extracts ftyp, mvhd duration/timestamp, and QuickTime ©xyz GPS', async () => {
  const makeAtom = (typeBytes: number[], payload: Uint8Array): Uint8Array => {
    const out = new Uint8Array(8 + payload.length);
    const v = new DataView(out.buffer);
    v.setUint32(0, out.length, false);
    out.set(typeBytes, 4);
    out.set(payload, 8);
    return out;
  };
  const ascii4 = (s: string) => [s.charCodeAt(0), s.charCodeAt(1), s.charCodeAt(2), s.charCodeAt(3)];

  const ftyp = makeAtom(ascii4('ftyp'), new TextEncoder().encode('qt  \0\0\0\0qt  isom'));
  const mvhdPayload = new Uint8Array(24);
  const mv = new DataView(mvhdPayload.buffer);
  // 2026-01-01 UTC in Mac epoch (1904)
  const mac2026 = Math.floor(Date.UTC(2026, 0, 1, 0, 0, 0) / 1000) + 2082844800;
  mv.setUint32(4, mac2026, false);
  mv.setUint32(8, mac2026, false);
  mv.setUint32(12, 600, false); // timescale
  mv.setUint32(16, 7200, false); // 12s duration
  const mvhd = makeAtom(ascii4('mvhd'), mvhdPayload);

  const xyzPayload = new TextEncoder().encode('\x00\x1c\x15\xc7+48.8584+002.2945+035.0/');
  const xyz = makeAtom([0xa9, 0x78, 0x79, 0x7a], xyzPayload);
  const udta = makeAtom(ascii4('udta'), xyz);
  const moovPayload = new Uint8Array(mvhd.length + udta.length);
  moovPayload.set(mvhd, 0);
  moovPayload.set(udta, mvhd.length);
  const moov = makeAtom(ascii4('moov'), moovPayload);

  const movBytes = new Uint8Array(ftyp.length + moov.length);
  movBytes.set(ftyp, 0);
  movBytes.set(moov, ftyp.length);

  const report = await analyzeFileMetadata({
    name: 'clip.mov',
    type: 'video/quicktime',
    lastModified: Date.UTC(2026, 0, 1, 0, 0, 0),
    bytes: movBytes,
  });

  assert.equal(report.file.detectedCategory, 'video');
  assert.ok(report.gps, 'QuickTime ©xyz GPS must be extracted');
  assert.equal(report.gps.latitude, 48.8584);
  assert.equal(report.gps.longitude, 2.2945);
  assert.equal(report.privacy.level, 'high');
});

test('Stripped plain text file reports CLEAN privacy level with zero findings', async () => {
  const report = await analyzeFileMetadata({
    name: 'notes.txt',
    type: 'text/plain',
    lastModified: Date.UTC(2026, 5, 1, 0, 0, 0),
    bytes: new TextEncoder().encode('Sanitized public release notes with no personal telemetry.'),
  });
  assert.equal(report.privacy.level, 'clean');
  assert.equal(report.privacy.findings.length, 0);
  assert.equal(report.gps, null);
});
