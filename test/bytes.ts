/**
 * Sinon and chai treat a `Buffer` and a `Uint8Array` with the same bytes as different values, so
 * tests that check the bytes the library passes on need a plain `Uint8Array`
 */
export function utf8(text: string): Uint8Array {
    return new TextEncoder().encode(text);
}

export function base64(text: string): Uint8Array {
    return new Uint8Array(Buffer.from(text, 'base64'));
}
