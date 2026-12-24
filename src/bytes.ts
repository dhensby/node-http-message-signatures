import { arrayBufferToBase64, base64ToArrayBuffer } from 'structured-headers';

/**
 * Encode text as UTF-8 bytes
 */
export function encodeText(text: string): Uint8Array<ArrayBuffer> {
    // the types for older Node.js versions don't say that the bytes are in a plain `ArrayBuffer`
    return new TextEncoder().encode(text) as Uint8Array<ArrayBuffer>;
}

/**
 * Copy the bytes into an `ArrayBuffer` that holds nothing else. The bytes can be a view of part of
 * a larger buffer (Node.js allocates small `Buffer`s that way)
 */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
    return new Uint8Array(bytes).buffer;
}

export function encodeBase64(bytes: Uint8Array): string {
    return arrayBufferToBase64(toArrayBuffer(bytes));
}

/**
 * Decode base64 or base64url, with or without padding. Returns `null` if the text has any other
 * characters (`atob()` skips whitespace, so it is not enough to catch its errors) or can't be decoded.
 */
export function decodeBase64(text: string): Uint8Array<ArrayBuffer> | null {
    if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(text)) {
        return null;
    }
    try {
        return new Uint8Array(base64ToArrayBuffer(text.replace(/-/g, '+').replace(/_/g, '/')));
    } catch {
        return null;
    }
}
