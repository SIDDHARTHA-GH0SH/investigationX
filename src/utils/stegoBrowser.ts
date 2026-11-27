import { generateLsbBitPlaneRGBA, type BitPlaneChannel } from './stegoEngine';

export interface LoadedImageCanvas {
  imageData: ImageData;
  width: number;
  height: number;
  previewUrl: string;
}

/**
 * Decodes an image Blob/File onto an offscreen HTML5 Canvas and returns raw RGBA pixel data.
 */
export async function loadImageToImageData(blob: Blob): Promise<LoadedImageCanvas> {
  const previewUrl = URL.createObjectURL(blob);

  return new Promise<LoadedImageCanvas>((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      try {
        const width = img.naturalWidth || img.width;
        const height = img.naturalHeight || img.height;
        const canvas = document.createElement('canvas');
        canvas.width = width;
        canvas.height = height;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        if (!ctx) {
          URL.revokeObjectURL(previewUrl);
          reject(new Error('2D canvas context unavailable in this browser.'));
          return;
        }
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, width, height);
        resolve({ imageData, width, height, previewUrl });
      } catch (err) {
        URL.revokeObjectURL(previewUrl);
        reject(err instanceof Error ? err : new Error('Failed to decode image pixels.'));
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(previewUrl);
      reject(new Error('Unable to read image file. Ensure it is a valid PNG, JPEG, or WebP.'));
    };
    img.src = previewUrl;
  });
}

/**
 * Encodes an RGBA pixel buffer to a lossless PNG Blob so LSB pixel bits are preserved bit-for-bit.
 */
export async function encodeRgbaToLosslessPngBlob(
  rgba: Uint8ClampedArray,
  width: number,
  height: number
): Promise<Blob> {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('2D canvas context unavailable.');
  }

  const copy = new Uint8ClampedArray(new ArrayBuffer(rgba.byteLength));
  copy.set(rgba);
  const imageData = new ImageData(copy, width, height);
  ctx.putImageData(imageData, 0, 0);

  return new Promise<Blob>((resolve, reject) => {
    canvas.toBlob(
      (blob) => {
        if (!blob) {
          reject(new Error('Failed to encode lossless PNG output.'));
          return;
        }
        resolve(blob);
      },
      'image/png'
    );
  });
}

/**
 * Renders the amplified LSB Bit-Plane Noise Map onto a visible HTML5 Canvas element.
 */
export function renderBitPlaneToCanvas(
  canvas: HTMLCanvasElement,
  sourceRgba: Uint8ClampedArray,
  width: number,
  height: number,
  channel: BitPlaneChannel = 'rgb'
): void {
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const amplified = generateLsbBitPlaneRGBA(sourceRgba, channel);
  const copy = new Uint8ClampedArray(new ArrayBuffer(amplified.byteLength));
  copy.set(amplified);
  const imgData = new ImageData(copy, width, height);
  ctx.putImageData(imgData, 0, 0);
}

/**
 * Generates a realistic 640x400 lossless PNG carrier image in volatile memory
 * (~96 KB LSB capacity) for quick testing.
 */
export async function createSamplePngCarrier(): Promise<File> {
  const width = 640;
  const height = 400;
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Canvas 2D unavailable.');
  }

  // Deep atmospheric night horizon gradient + subtle architectural grid
  const grad = ctx.createLinearGradient(0, 0, width, height);
  grad.addColorStop(0, '#0b162c');
  grad.addColorStop(0.5, '#132743');
  grad.addColorStop(1, '#1e1b4b');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, width, height);

  const glow = ctx.createRadialGradient(460, 140, 18, 460, 140, 220);
  glow.addColorStop(0, 'rgba(0, 240, 255, 0.34)');
  glow.addColorStop(0.55, 'rgba(139, 92, 246, 0.18)');
  glow.addColorStop(1, 'rgba(5, 8, 17, 0)');
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, width, height);

  // Subtle geometric rings and horizon lines
  ctx.strokeStyle = 'rgba(148, 163, 184, 0.18)';
  ctx.lineWidth = 1;
  for (let x = 40; x < width; x += 40) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let y = 40; y < height; y += 40) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  ctx.strokeStyle = 'rgba(0, 240, 255, 0.42)';
  ctx.lineWidth = 1.5;
  for (const r of [50, 95, 140]) {
    ctx.beginPath();
    ctx.arc(460, 140, r, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Clean synthetic carrier label
  ctx.fillStyle = 'rgba(226, 232, 240, 0.85)';
  ctx.font = '600 18px sans-serif';
  ctx.fillText('FORENSIC CARRIER SAMPLE', 36, 332);
  ctx.fillStyle = 'rgba(148, 163, 184, 0.8)';
  ctx.font = '400 13px monospace';
  ctx.fillText('640x400 Lossless PNG · RGB LSB Ready', 36, 356);

  const blob = await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error('Sample PNG failed'))), 'image/png');
  });

  return new File([blob], 'carrier_horizon.png', { type: 'image/png' });
}

export function createSampleTextCarrier(): File {
  const sampleText = [
    'System Operations Audit Summary',
    'Date: 2026-11-20',
    'Region: Primary Perimeter Cluster',
    '',
    'Routine inspection completed across gateway nodes and external ingress monitors.',
    'All TLS certificates remain valid with zero unexpected configuration drift observed.',
    'Backup snapshots verified for integrity and archived according to retention policy.',
  ].join('\n');

  return new File([sampleText], 'operations_audit.txt', { type: 'text/plain' });
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
