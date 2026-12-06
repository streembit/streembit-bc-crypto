/**
 * Bytes and their written forms: lower-case hex, Base64 and UTF-8 text. Keys and signatures have one written
 * form, so reading is strict: hexToBytes accepts lower-case hex only, and base64ToBytes only the text
 * bytesToBase64 writes. Any other spelling of the same bytes is refused.
 *
 * Web APIs only (Web Crypto, atob, btoa, TextEncoder, TextDecoder).
 */

const HEX = '0123456789abcdef';

/** Lowercase hex. */
export function bytesToHex(bytes: Uint8Array): string {
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i];
        out += HEX[b >>> 4] + HEX[b & 0x0f];
    }
    return out;
}

/** Lowercase hex only, the form bytesToHex writes; upper-case hex is refused, so bytes have one spelling. */
export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
    if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) {
        throw new Error('Invalid hex string');
    }
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
}

export function utf8ToBytes(str: string): Uint8Array<ArrayBuffer> {
    return new TextEncoder().encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
    return new TextDecoder().decode(bytes);
}

export function concat(...arrays: Uint8Array[]): Uint8Array<ArrayBuffer> {
    const totalLength = arrays.reduce((sum, arr) => sum + arr.length, 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    for (const arr of arrays) {
        result.set(arr, offset);
        offset += arr.length;
    }
    return result;
}

/** Standard base64 with padding, as Node's Buffer.toString('base64') produces. */
export function bytesToBase64(bytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

/** Only the form bytesToBase64 writes; any other spelling of the same bytes is refused, so bytes have one spelling. */
export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
    if (typeof b64 !== 'string') {
        throw new Error('Invalid Base64 string');
    }
    let binary: string;
    try {
        binary = atob(b64);
    } catch {
        throw new Error('Invalid Base64 string');
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    if (bytesToBase64(bytes) !== b64) {
        throw new Error('Invalid Base64 string');
    }
    return bytes;
}

/** Cryptographically secure random bytes from Web Crypto (globalThis.crypto in Node). */
export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
    const out = new Uint8Array(length);
    globalThis.crypto.getRandomValues(out);
    return out;
}
