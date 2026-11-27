import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeFileSpoof,
  buildRestoredFilename,
  buildValidSyntheticPng,
  detectTrueFileFormat,
  generateDemoSpoofSample,
} from './fileFormatEngine';

function buildMinimalZipWithEntry(entryName: string): Uint8Array {
  const nameBytes = new TextEncoder().encode(entryName);
  const buf = new ArrayBuffer(30 + nameBytes.byteLength + 4);
  const bytes = new Uint8Array(buf);
  const view = new DataView(buf);
  bytes.set([0x50, 0x4b, 0x03, 0x04], 0);
  view.setUint16(26, nameBytes.byteLength, true);
  bytes.set(nameBytes, 30);
  return bytes;
}

describe('True File Format Identifier & Extension Spoof Engine', () => {
  it('identifies image formats (PNG, JPEG, GIF, WebP, BMP, ICO, TIFF, SVG)', () => {
    assert.equal(detectTrueFileFormat(buildValidSyntheticPng()).trueExtension, '.png');
    assert.equal(detectTrueFileFormat(new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 16])).trueExtension, '.jpg');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('GIF89a\x01\x00')).trueExtension, '.gif');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('RIFF\x24\x00\x00\x00WEBPVP8 ')).trueExtension, '.webp');
    assert.equal(detectTrueFileFormat(new Uint8Array([0x42, 0x4d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).trueExtension, '.bmp');
    assert.equal(detectTrueFileFormat(new Uint8Array([0x00, 0x00, 0x01, 0x00, 0x01, 0x00])).trueExtension, '.ico');
    assert.equal(detectTrueFileFormat(new Uint8Array([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00])).trueExtension, '.tif');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>')).trueExtension, '.svg');
  });

  it('identifies documents, OOXML containers, SQLite, JSON, XML, HTML, CSV, and UTF-8 text', () => {
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('%PDF-1.7\n...')).trueExtension, '.pdf');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('{\\rtf1\\ansi Hello}')).trueExtension, '.rtf');
    assert.equal(
      detectTrueFileFormat(new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])).trueExtension,
      '.doc'
    );
    assert.equal(detectTrueFileFormat(buildMinimalZipWithEntry('word/document.xml')).trueExtension, '.docx');
    assert.equal(detectTrueFileFormat(buildMinimalZipWithEntry('xl/workbook.xml')).trueExtension, '.xlsx');
    assert.equal(detectTrueFileFormat(buildMinimalZipWithEntry('ppt/presentation.xml')).trueExtension, '.pptx');
    assert.equal(
      detectTrueFileFormat(new TextEncoder().encode('SQLite format 3\0extra')).trueExtension,
      '.sqlite'
    );
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('{"ok":true,"count":3}')).trueExtension, '.json');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('<?xml version="1.0"?><root/>')).trueExtension, '.xml');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('<!DOCTYPE html><html><body>Hi</body></html>')).trueExtension, '.html');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('id,name,role\n1,Alice,SOC\n2,Bob,IR')).trueExtension, '.csv');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('Plain incident response notes.')).trueExtension, '.txt');
  });

  it('identifies archives & disk images (ZIP, RAR, 7z, GZIP, TAR, ISO)', () => {
    assert.equal(detectTrueFileFormat(buildMinimalZipWithEntry('readme.txt')).trueExtension, '.zip');
    assert.equal(detectTrueFileFormat(new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01])).trueExtension, '.rar');
    assert.equal(detectTrueFileFormat(new Uint8Array([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])).trueExtension, '.7z');
    assert.equal(detectTrueFileFormat(new Uint8Array([0x1f, 0x8b, 0x08, 0x00])).trueExtension, '.gz');

    const tar = new Uint8Array(300);
    tar.set(new TextEncoder().encode('ustar'), 257);
    assert.equal(detectTrueFileFormat(tar).trueExtension, '.tar');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('CD001\x01')).trueExtension, '.iso');
  });

  it('identifies audio & video containers (MP4, MOV, WebM, AVI, MP3, WAV, FLAC, OGG)', () => {
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('\x00\x00\x00\x18ftypisom')).trueExtension, '.mp4');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('\x00\x00\x00\x14ftypqt  ')).trueExtension, '.mov');
    assert.equal(
      detectTrueFileFormat(new Uint8Array([0x1a, 0x45, 0xdf, 0xa3, 0x77, 0x65, 0x62, 0x6d])).trueExtension,
      '.webm'
    );
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('RIFF\x20\x00\x00\x00AVI LIST')).trueExtension, '.avi');
    assert.equal(detectTrueFileFormat(new Uint8Array([0x49, 0x44, 0x33, 0x03, 0x00])).trueExtension, '.mp3');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('RIFF\x24\x00\x00\x00WAVEfmt ')).trueExtension, '.wav');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('fLaC\x00\x00\x00')).trueExtension, '.flac');
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('OggS\x00\x02')).trueExtension, '.ogg');
  });

  it('identifies high-risk executables & scripts (EXE, ELF, Mach-O, LNK, APK, Java Class, Shell, PowerShell)', () => {
    assert.equal(detectTrueFileFormat(new Uint8Array([0x4d, 0x5a, 0x90, 0x00])).trueExtension, '.exe');
    assert.equal(detectTrueFileFormat(new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1])).trueExtension, '.elf');
    assert.equal(detectTrueFileFormat(new Uint8Array([0xcf, 0xfa, 0xed, 0xfe, 7, 0])).trueExtension, '.macho');
    assert.equal(
      detectTrueFileFormat(new Uint8Array([0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])).trueExtension,
      '.lnk'
    );
    assert.equal(detectTrueFileFormat(buildMinimalZipWithEntry('AndroidManifest.xml')).trueExtension, '.apk');
    assert.equal(
      detectTrueFileFormat(new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x3d])).trueExtension,
      '.class'
    );
    assert.equal(detectTrueFileFormat(new TextEncoder().encode('#!/bin/bash\necho hi')).trueExtension, '.sh');
    assert.equal(
      detectTrueFileFormat(new TextEncoder().encode('powershell.exe -NoProfile Invoke-Expression $x')).trueExtension,
      '.ps1'
    );
  });

  it('classifies the 3 built-in safe spoof samples accurately with restored filenames and hex highlights', async () => {
    const spoofedPng = generateDemoSpoofSample('spoofed-png');
    const rep1 = await analyzeFileSpoof(spoofedPng.filename, spoofedPng.claimedMime, spoofedPng.bytes);
    assert.equal(rep1.verdict, 'spoofed');
    assert.equal(rep1.claimedExtension, '.png');
    assert.equal(rep1.detected.trueExtension, '.txt');
    assert.equal(rep1.restoredFilename, 'secret_notes.txt');

    const spoofedTxt = generateDemoSpoofSample('spoofed-txt');
    const rep2 = await analyzeFileSpoof(spoofedTxt.filename, spoofedTxt.claimedMime, spoofedTxt.bytes);
    assert.equal(rep2.verdict, 'spoofed');
    assert.equal(rep2.claimedExtension, '.txt');
    assert.equal(rep2.detected.trueExtension, '.png');
    assert.equal(rep2.restoredFilename, 'system_log.png');
    assert.equal(rep2.hexHeader.slice(0, 8).every((b) => b.isHighlighted), true);

    const exeMasq = generateDemoSpoofSample('exe-masquerade');
    const rep3 = await analyzeFileSpoof(exeMasq.filename, exeMasq.claimedMime, exeMasq.bytes);
    assert.equal(rep3.verdict, 'critical_masquerade');
    assert.equal(rep3.claimedExtension, '.pdf');
    assert.equal(rep3.detected.trueExtension, '.exe');
    assert.equal(rep3.restoredFilename, 'invoice_2026.exe');
    assert.equal(rep3.hexHeader[0].hex, '4D');
    assert.equal(rep3.hexHeader[1].hex, '5A');
    assert.equal(rep3.hexHeader[0].isHighlighted, true);
  });

  it('marks authentic matching files as AUTHENTIC MATCH and builds clean restored names', async () => {
    const png = buildValidSyntheticPng();
    const rep = await analyzeFileSpoof('diagram.png', 'image/png', png);
    assert.equal(rep.verdict, 'authentic');
    assert.equal(buildRestoredFilename('archive_without_ext', '.zip'), 'archive_without_ext.zip');
  });
});
