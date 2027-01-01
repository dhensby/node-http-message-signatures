import { UnknownAlgorithmError } from '../errors';
import { Algorithm, SigningKey, Verifier } from '../types';

/**
 * The parts of a Web Crypto `CryptoKey` that are used here. The `CryptoKey` type is not in the types of
 * every runtime
 */
export interface WebCryptoKey {
    readonly type: string;
    readonly usages: readonly string[];
    readonly algorithm: { readonly name: string };
}

/**
 * The parts of `crypto.subtle` that are used here
 */
export interface WebCryptoSubtle {
    sign(algorithm: { name: string }, key: WebCryptoKey, data: Uint8Array<ArrayBuffer>): Promise<ArrayBuffer>;
    verify(algorithm: { name: string }, key: WebCryptoKey, signature: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>): Promise<boolean>;
}

export interface WebCryptoOptions {
    /**
     * The Web Crypto implementation to use, for runtimes with no global `crypto`, such as Node.js 16 and 18
     * Default: `crypto.subtle`
     */
    subtle?: WebCryptoSubtle;
}

interface WebCryptoAlgorithm {
    alg: Algorithm;
    params: { name: string; hash?: string; saltLength?: number };
}

/**
 * Get the signature algorithm that a key is for, and the parameters that Web Crypto needs to use it
 */
function getAlgorithm(key: WebCryptoKey): WebCryptoAlgorithm {
    const { name, hash, namedCurve } = key.algorithm as { name: string; hash?: { name: string }; namedCurve?: string };
    switch ([name, namedCurve ?? hash?.name].filter(Boolean).join(' ')) {
        case 'Ed25519':
            return { alg: 'ed25519', params: { name } };
        // no context is set, as C2SP httpsig-pq requires
        case 'ML-DSA-44':
            return { alg: 'ml-dsa-44', params: { name } };
        case 'ML-DSA-65':
            return { alg: 'ml-dsa-65', params: { name } };
        case 'ML-DSA-87':
            return { alg: 'ml-dsa-87', params: { name } };
        case 'ECDSA P-256':
            return { alg: 'ecdsa-p256-sha256', params: { name, hash: 'SHA-256' } };
        case 'ECDSA P-384':
            return { alg: 'ecdsa-p384-sha384', params: { name, hash: 'SHA-384' } };
        case 'RSA-PSS SHA-512':
            // RFC 9421 section 3.3.1 requires this salt length
            return { alg: 'rsa-pss-sha512', params: { name, saltLength: 64 } };
        case 'RSASSA-PKCS1-v1_5 SHA-256':
            return { alg: 'rsa-v1_5-sha256', params: { name } };
        case 'HMAC SHA-256':
            return { alg: 'hmac-sha256', params: { name } };
        default:
            throw new UnknownAlgorithmError(`Unsupported Web Crypto key algorithm ${JSON.stringify(key.algorithm)}`);
    }
}

function assertUsage(key: WebCryptoKey, usage: 'sign' | 'verify'): void {
    if (!key.usages.includes(usage)) {
        throw new Error(`The ${key.type} key does not have the "${usage}" usage`);
    }
}

function getSubtle({ subtle }: WebCryptoOptions): WebCryptoSubtle {
    const found = subtle ?? (globalThis as { crypto?: { subtle?: WebCryptoSubtle } }).crypto?.subtle;
    if (!found) {
        throw new Error('There is no global Web Crypto, so the `subtle` option is required');
    }
    return found;
}

/**
 * Create a signer from a Web Crypto `CryptoKey`. The algorithm comes from the key.
 *
 * Throws an `UnknownAlgorithmError` if there is no signature algorithm for the key.
 */
export function createWebCryptoSigner(key: WebCryptoKey, options: WebCryptoOptions & { id?: string } = {}): SigningKey {
    const { alg, params } = getAlgorithm(key);
    assertUsage(key, 'sign');
    const subtle = getSubtle(options);
    return {
        ...(options.id ? { id: options.id } : {}),
        alg,
        sign: async (data) => new Uint8Array(await subtle.sign(params, key, data)),
    };
}

/**
 * Create a verifier from a Web Crypto `CryptoKey`. The algorithm comes from the key.
 *
 * `rsa-pss-sha512` signatures must have the 64 byte salt that RFC 9421 requires, because Web Crypto can't
 * detect the length. Releases of this library up to 1.1.2 signed with a longer salt. `createVerifier()`
 * accepts those signatures.
 *
 * Throws an `UnknownAlgorithmError` if there is no signature algorithm for the key.
 */
export function createWebCryptoVerifier(key: WebCryptoKey, options: WebCryptoOptions = {}): Verifier {
    const { alg, params } = getAlgorithm(key);
    assertUsage(key, 'verify');
    const subtle = getSubtle(options);
    const verifier: Verifier = async (data, signature) => subtle.verify(params, key, signature, data);
    return Object.assign(verifier, { alg });
}
