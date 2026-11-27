import { decryptBytesAESGCM, encryptBytesAESGCM } from './stegoCrypto';

export const STEGO_MAGIC_STRING = 'XONSTEG1';
export const STEGO_MAGIC_BYTES = new Uint8Array([
  0x58, 0x4f, 0x4e, 0x53, 0x54, 0x45, 0x47, 0x31,
]); // "XONSTEG1"

export const FLAG_RAW = 0x00;
export const FLAG_ENCRYPTED = 0x01;

// Header fixed overhead: Magic (8) + Flag (1) + FilenameLen (2) + MimeLen (2) + PayloadLen (4)
export const FIXED_HEADER_OVERHEAD = 8 + 1 + 2 + 2 + 4;
// AES-256-GCM overhead: 16B salt + 12B IV + 16B GCM authentication tag
export const AES_GCM_OVERHEAD = 16 + 12 + 16;

export interface ForensicPayloadInput {
  filename: string;
  mimeType: string;
  data: Uint8Array;
  password?: string;
}

export interface ParsedForensicPacket {
  magic: string;
  isEncrypted: boolean;
  encryptionFlag: number;
  filename: string;
  mimeType: string;
  payloadLength: number;
  totalPacketLength: number;
  payloadBytes: Uint8Array;
}

export interface ExtractedSecret {
  filename: string;
  mimeType: string;
  isEncrypted: boolean;
  data: Uint8Array;
}

export function estimateForensicPacketSize(
  filename: string,
  mimeType: string,
  rawByteLength: number,
  isEncrypted: boolean
): number {
  const encoder = new TextEncoder();
  const fnLen = encoder.encode(filename || 'secret.txt').byteLength;
  const mimeLen = encoder.encode(mimeType || 'application/octet-stream').byteLength;
  return (
    FIXED_HEADER_OVERHEAD +
    fnLen +
    mimeLen +
    rawByteLength +
    (isEncrypted ? AES_GCM_OVERHEAD : 0)
  );
}

/**
 * Packages raw or AES-256-GCM encrypted payload with the XONSTEG1 forensic metadata header:
 * [Magic "XONSTEG1" (8B)]
 * [Encryption Flag: 0x01 encrypted | 0x00 raw (1B)]
 * [Filename byte length (uint16 BE) | UTF-8 filename]
 * [MIME type byte length (uint16 BE) | UTF-8 MIME type]
 * [Payload byte length (uint32 BE)]
 * [Payload bytes]
 */
export async function packForensicPayload(
  input: ForensicPayloadInput
): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  const safeFilename = (input.filename || 'secret_payload.bin').trim();
  const safeMime = (input.mimeType || 'application/octet-stream').trim();

  const filenameBytes = encoder.encode(safeFilename);
  const mimeBytes = encoder.encode(safeMime);

  if (filenameBytes.byteLength > 65535) {
    throw new Error('Secret filename is too long to encode in header.');
  }
  if (mimeBytes.byteLength > 65535) {
    throw new Error('MIME type string is too long to encode in header.');
  }

  const trimmedPassword = input.password ?? '';
  const useEncryption = trimmedPassword.length > 0;
  const bodyBytes = useEncryption
    ? await encryptBytesAESGCM(input.data, trimmedPassword)
    : input.data;

  const totalSize =
    FIXED_HEADER_OVERHEAD +
    filenameBytes.byteLength +
    mimeBytes.byteLength +
    bodyBytes.byteLength;

  const buffer = new ArrayBuffer(totalSize);
  const output = new Uint8Array(buffer);
  const view = new DataView(buffer);

  let offset = 0;
  output.set(STEGO_MAGIC_BYTES, offset);
  offset += STEGO_MAGIC_BYTES.byteLength;

  view.setUint8(offset, useEncryption ? FLAG_ENCRYPTED : FLAG_RAW);
  offset += 1;

  view.setUint16(offset, filenameBytes.byteLength, false);
  offset += 2;
  output.set(filenameBytes, offset);
  offset += filenameBytes.byteLength;

  view.setUint16(offset, mimeBytes.byteLength, false);
  offset += 2;
  output.set(mimeBytes, offset);
  offset += mimeBytes.byteLength;

  view.setUint32(offset, bodyBytes.byteLength, false);
  offset += 4;
  output.set(bodyBytes, offset);

  return output;
}

export function matchesMagicAt(bytes: Uint8Array, offset: number): boolean {
  if (offset < 0 || offset + STEGO_MAGIC_BYTES.byteLength > bytes.byteLength) {
    return false;
  }
  for (let i = 0; i < STEGO_MAGIC_BYTES.byteLength; i++) {
    if (bytes[offset + i] !== STEGO_MAGIC_BYTES[i]) {
      return false;
    }
  }
  return true;
}

/**
 * Inspects a candidate Uint8Array starting at `startOffset` for a valid XONSTEG1 packet.
 */
export function inspectForensicPacket(
  bytes: Uint8Array,
  startOffset = 0
): ParsedForensicPacket | null {
  if (!matchesMagicAt(bytes, startOffset)) {
    return null;
  }
  if (bytes.byteLength - startOffset < FIXED_HEADER_OVERHEAD) {
    return null;
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let cursor = startOffset + STEGO_MAGIC_BYTES.byteLength;

  const encryptionFlag = view.getUint8(cursor);
  if (encryptionFlag !== FLAG_RAW && encryptionFlag !== FLAG_ENCRYPTED) {
    return null;
  }
  cursor += 1;

  if (cursor + 2 > bytes.byteLength) return null;
  const filenameLen = view.getUint16(cursor, false);
  cursor += 2;
  if (cursor + filenameLen > bytes.byteLength) return null;
  const filename = new TextDecoder().decode(bytes.subarray(cursor, cursor + filenameLen));
  cursor += filenameLen;

  if (cursor + 2 > bytes.byteLength) return null;
  const mimeLen = view.getUint16(cursor, false);
  cursor += 2;
  if (cursor + mimeLen > bytes.byteLength) return null;
  const mimeType = new TextDecoder().decode(bytes.subarray(cursor, cursor + mimeLen));
  cursor += mimeLen;

  if (cursor + 4 > bytes.byteLength) return null;
  const payloadLength = view.getUint32(cursor, false);
  cursor += 4;
  if (cursor + payloadLength > bytes.byteLength) return null;

  const payloadBytes = bytes.slice(cursor, cursor + payloadLength);
  const totalPacketLength = cursor + payloadLength - startOffset;

  return {
    magic: STEGO_MAGIC_STRING,
    isEncrypted: encryptionFlag === FLAG_ENCRYPTED,
    encryptionFlag,
    filename: filename || 'extracted_payload.bin',
    mimeType: mimeType || 'application/octet-stream',
    payloadLength,
    totalPacketLength,
    payloadBytes,
  };
}

export async function extractForensicPayload(
  packet: ParsedForensicPacket,
  password?: string
): Promise<ExtractedSecret> {
  if (packet.isEncrypted) {
    if (!password || password.length === 0) {
      throw new Error('This hidden payload is AES-256-GCM encrypted. Enter the decryption password.');
    }
    const decrypted = await decryptBytesAESGCM(packet.payloadBytes, password);
    return {
      filename: packet.filename,
      mimeType: packet.mimeType,
      isEncrypted: true,
      data: decrypted,
    };
  }

  return {
    filename: packet.filename,
    mimeType: packet.mimeType,
    isEncrypted: false,
    data: packet.payloadBytes,
  };
}
