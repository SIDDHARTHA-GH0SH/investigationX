const PBKDF2_ITERATIONS = 120_000;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;

export class DecryptionError extends Error {
  constructor(message = 'Incorrect password or corrupted encrypted payload.') {
    super(message);
    this.name = 'DecryptionError';
  }
}

function getCryptoSubtle(): SubtleCrypto {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || !cryptoObj.subtle) {
    throw new Error('Web Crypto API is not available in this browser context.');
  }
  return cryptoObj.subtle;
}

async function deriveAesKey(
  password: string,
  salt: Uint8Array<ArrayBuffer>,
  usage: 'encrypt' | 'decrypt'
): Promise<CryptoKey> {
  const subtle = getCryptoSubtle();
  const encodedPassword = new TextEncoder().encode(password);
  const keyMaterial = await subtle.importKey(
    'raw',
    encodedPassword,
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage]
  );
}

/**
 * Encrypts arbitrary bytes with AES-256-GCM using a PBKDF2-derived key.
 * Output layout: [16-byte random salt | 12-byte random IV | ciphertext + GCM auth tag]
 */
export async function encryptBytesAESGCM(
  plaintext: Uint8Array,
  password: string
): Promise<Uint8Array> {
  const subtle = getCryptoSubtle();
  const salt = new Uint8Array(new ArrayBuffer(SALT_LENGTH));
  const iv = new Uint8Array(new ArrayBuffer(IV_LENGTH));
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);

  const key = await deriveAesKey(password, salt, 'encrypt');
  const safePlaintext = new Uint8Array(new ArrayBuffer(plaintext.byteLength));
  safePlaintext.set(plaintext);

  const encryptedBuffer = await subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    safePlaintext
  );

  const cipherBytes = new Uint8Array(encryptedBuffer);
  const output = new Uint8Array(SALT_LENGTH + IV_LENGTH + cipherBytes.byteLength);
  output.set(salt, 0);
  output.set(iv, SALT_LENGTH);
  output.set(cipherBytes, SALT_LENGTH + IV_LENGTH);
  return output;
}

/**
 * Decrypts a blob produced by encryptBytesAESGCM.
 */
export async function decryptBytesAESGCM(
  encryptedBlob: Uint8Array,
  password: string
): Promise<Uint8Array> {
  if (encryptedBlob.byteLength <= SALT_LENGTH + IV_LENGTH + 16) {
    throw new DecryptionError('Encrypted payload is truncated or malformed.');
  }

  const subtle = getCryptoSubtle();
  const salt = new Uint8Array(new ArrayBuffer(SALT_LENGTH));
  salt.set(encryptedBlob.subarray(0, SALT_LENGTH));

  const iv = new Uint8Array(new ArrayBuffer(IV_LENGTH));
  iv.set(encryptedBlob.subarray(SALT_LENGTH, SALT_LENGTH + IV_LENGTH));

  const cipherSlice = encryptedBlob.subarray(SALT_LENGTH + IV_LENGTH);
  const cipherCopy = new Uint8Array(new ArrayBuffer(cipherSlice.byteLength));
  cipherCopy.set(cipherSlice);

  const key = await deriveAesKey(password, salt, 'decrypt');
  try {
    const plainBuffer = await subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      cipherCopy
    );
    return new Uint8Array(plainBuffer);
  } catch {
    throw new DecryptionError('Wrong decryption password or corrupted AES-GCM payload.');
  }
}
