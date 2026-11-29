/** Small byte helpers with no platform dependencies (Hermes, browsers and Node all run them). Base64 uses the platform's own decoder when there is one. */

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** ASCII only (key ids, recovery keys, fixed labels). */
export function ascii(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c > 0x7f) throw new Error('ASCII only');
    out[i] = c;
  }
  return out;
}

export function fromAscii(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
  return s;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
/** Character code to its 6-bit value, or -1 for a character that is not base64. */
const B64_VALUE = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) table[B64.charCodeAt(i)] = i;
  return table;
})();

/** The platform's own base64, when it has one (Hermes, browsers and Node all have atob / btoa; newer ones Uint8Array.fromBase64). */
type Native = {
  atob?: (s: string) => string;
  btoa?: (s: string) => string;
  Uint8Array: { fromBase64?: (s: string) => Uint8Array } & typeof Uint8Array;
};
const native = globalThis as unknown as Native;
const hasToBase64 = typeof (Uint8Array.prototype as { toBase64?: unknown }).toBase64 === 'function';

/** Bytes as one Latin-1 string, built in chunks so a large file never overflows the call stack. */
function binaryString(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += 0x8000) parts.push(String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + 0x8000))));
  return parts.join('');
}

export function toBase64(bytes: Uint8Array): string {
  if (hasToBase64) return (bytes as Uint8Array & { toBase64: () => string }).toBase64();
  if (native.btoa) return native.btoa(binaryString(bytes));
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!;
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    const n = (a << 16) | ((b ?? 0) << 8) | (c ?? 0);
    parts.push(B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + (b === undefined ? '=' : B64[(n >> 6) & 63]!) + (c === undefined ? '=' : B64[n & 63]!));
  }
  return parts.join('');
}

/** Reads base64; characters that are not base64 (spaces, line breaks, padding) are skipped, as before. */
export function fromBase64(text: string): Uint8Array {
  const clean = /^[A-Za-z0-9+/]*$/.test(text) ? text : text.replace(/[^A-Za-z0-9+/]/g, '');
  // The platform decoders need whole 4-character groups.
  const padded = clean.length % 4 === 0 ? clean : clean.length % 4 === 1 ? null : clean + '='.repeat(4 - (clean.length % 4));
  if (padded !== null) {
    try {
      if (native.Uint8Array.fromBase64) return native.Uint8Array.fromBase64(padded);
      if (native.atob) {
        const bin = native.atob(padded);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
      }
    } catch {
      // Fall back to the reader below, which never throws.
    }
  }
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let bits = 0;
  let value = 0;
  let at = 0;
  for (let i = 0; i < clean.length; i++) {
    value = ((value << 6) | B64_VALUE[clean.charCodeAt(i)]!) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[at++] = (value >> bits) & 0xff;
    }
  }
  return out.subarray(0, at);
}

/** Overwrites a buffer that held key material (best effort; JS may keep copies). */
export function wipe(bytes: Uint8Array): void {
  bytes.fill(0);
}
