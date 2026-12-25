import jpeg from 'jpeg-js';
import { PNG } from 'pngjs';
import type { Pixels } from '../engine';

/** Reads PNG and JPEG pixels in Node, so QR codes work on the command line too. */
export async function decodeImage(bytes: Uint8Array, mime: string): Promise<Pixels | null> {
  if (mime === 'image/png') {
    // Refuse images whose header claims an absurd size before allocating memory for them.
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes.length < 24 || view.getUint32(16) * view.getUint32(20) > 40_000_000) return null;
    const png = PNG.sync.read(Buffer.from(bytes));
    return { data: new Uint8ClampedArray(png.data), width: png.width, height: png.height };
  }
  if (mime === 'image/jpeg') {
    const image = jpeg.decode(bytes, { useTArray: true, maxResolutionInMP: 40, maxMemoryUsageInMB: 512 });
    return { data: new Uint8ClampedArray(image.data), width: image.width, height: image.height };
  }
  return null;
}
