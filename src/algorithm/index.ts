import {
    BinaryLike,
    createHmac,
    createPrivateKey,
    createPublicKey,
    createSign,
    createVerify,
    KeyLike,
    SignKeyObjectInput,
    SignPrivateKeyInput,
    timingSafeEqual,
    VerifyKeyObjectInput,
    VerifyPublicKeyInput,
    sign,
    verify,
    KeyObject,
} from 'crypto';
import { RSA_PKCS1_PADDING, RSA_PKCS1_PSS_PADDING } from 'constants';
import { SigningKey, Algorithm, SignatureParameters } from '../types';
import { UnknownAlgorithmError } from '../errors';

/**
 * A signing key that uses Node.js crypto. Its signer accepts any bytes and returns a `Buffer`
 */
export interface NodeSigningKey extends SigningKey {
    sign: (data: Uint8Array) => Promise<Buffer>;
}

/**
 * A verifier that uses Node.js crypto. It accepts any bytes
 */
export type NodeVerifier = ((data: Uint8Array, signature: Uint8Array, parameters?: SignatureParameters) => Promise<boolean | null>) & {
    alg: Algorithm;
};

/**
 * The salt length, in bytes, that RFC 9421 section 3.3.1 requires for `rsa-pss-sha512`.
 *
 * Node.js signs with the longest salt that fits the key unless it is told otherwise.
 */
const RSA_PSS_SHA512_SALT_LENGTH = 64;

/**
 * The Node.js key types that each algorithm can use. `hmac-sha256` is not here because its key is a shared secret
 */
const KEY_TYPES: Record<string, string[]> = {
    'rsa-pss-sha512': ['rsa', 'rsa-pss'],
    'rsa-v1_5-sha256': ['rsa'],
    'rsa-v1_5-sha1': ['rsa'],
    'ecdsa-p256-sha256': ['ec'],
    'ecdsa-p384-sha384': ['ec'],
    'ed25519': ['ed25519'],
    'ml-dsa-44': ['ml-dsa-44'],
    'ml-dsa-65': ['ml-dsa-65'],
    'ml-dsa-87': ['ml-dsa-87'],
};

/**
 * The curves, by their name in Node.js and their usual name, that the ECDSA algorithms need
 */
const KEY_CURVES: Record<string, { namedCurve: string; name: string }> = {
    'ecdsa-p256-sha256': { namedCurve: 'prime256v1', name: 'P-256' },
    'ecdsa-p384-sha384': { namedCurve: 'secp384r1', name: 'P-384' },
};

/**
 * Get a `KeyObject` from any form of key that `sign()` and `verify()` accept
 */
function loadKey(input: unknown, load: (key: never) => KeyObject): KeyObject {
    // `{ key: KeyObject }` is a valid input to sign() and verify(), but not to the functions that load keys
    for (const value of [input, (input as { key?: unknown } | null)?.key]) {
        if (value instanceof KeyObject) {
            return value;
        }
        // the same is true for a Web Crypto `CryptoKey`
        if ((value as object | null | undefined)?.constructor?.name === 'CryptoKey') {
            return KeyObject.from(value as never);
        }
    }
    return load(input as never);
}

/**
 * Check that a key is of the right type, and on the right curve, for the algorithm.
 *
 * Node.js picks the algorithm from the key, so without this check the signature could be made with a
 * different algorithm from the one it claims.
 */
function assertKeyType(key: KeyObject, alg: Algorithm): void {
    const type = key.asymmetricKeyType as string | undefined;
    if (!type || !KEY_TYPES[alg].includes(type)) {
        // Node.js 22 can load an ML-DSA key, but it does not know the type and can't use the key
        const actual = type ?? (key.type === 'secret' ? 'secret' : 'of a type that this version of Node.js does not support');
        throw new Error(`The key for ${alg} must be of type ${KEY_TYPES[alg].join(' or ')}, but it is ${actual}`);
    }
    const curve = KEY_CURVES[alg];
    if (curve) {
        const { namedCurve } = (key as unknown as { asymmetricKeyDetails?: { namedCurve?: string } }).asymmetricKeyDetails ?? {};
        if (namedCurve !== curve.namedCurve) {
            throw new Error(`The key for ${alg} must be on the ${curve.name} curve, but it is on ${namedCurve ?? 'an unknown curve'}`);
        }
    }
}

/**
 * Check the type of a key if it can be loaded. A key that can't be loaded is an error when it is used
 */
function checkKey(input: unknown, alg: Algorithm, load: (key: never) => KeyObject): void {
    let key: KeyObject;
    try {
        key = loadKey(input, load);
    } catch {
        return;
    }
    assertKeyType(key, alg);
}

/**
 * Load a key for one of the ML-DSA algorithms, which need a recent version of Node.js
 */
function loadMlDsaKey(input: unknown, alg: Algorithm, load: (key: never) => KeyObject): KeyObject {
    let key: KeyObject;
    try {
        key = loadKey(input, load);
    } catch (e) {
        throw Object.assign(
            new Error(`Unable to load the ${alg} key. ML-DSA needs Node.js 24.6 or later: ${(e as Error).message}`),
            { cause: e },
        );
    }
    if (!key.asymmetricKeyType && key.type !== 'secret') {
        throw new Error(`The key type is not supported by this version of Node.js. ${alg} needs Node.js 24.6 or later`);
    }
    assertKeyType(key, alg);
    return key;
}

/**
 * Check that a shared secret is not a public or private key.
 *
 * A public key is not a secret. If it was used as one, anyone who has it could make a valid signature.
 */
function assertSharedSecret(key: unknown): void {
    let isSecret = false;
    if (key instanceof KeyObject) {
        isSecret = key.type === 'secret';
    } else {
        try {
            // this can load every form of public and private key that the other algorithms can use
            createPublicKey(key as never);
        } catch {
            isSecret = true;
        }
    }
    if (!isSecret) {
        throw new Error('The key for hmac-sha256 must be a shared secret, but it is a public or private key');
    }
}

/**
 * A helper method for easier consumption of the library.
 *
 * Consumers of the library can use this function to create a signer "out of the box" using a PEM
 * file they have access to.
 *
 * @todo - read the key and determine its type automatically to make usage even easier
 */
export function createSigner(key: BinaryLike | KeyLike | SignKeyObjectInput | SignPrivateKeyInput, alg: Algorithm, id?: string): NodeSigningKey {
    const signer = { alg } as NodeSigningKey;
    switch (alg) {
        case 'hmac-sha256':
            assertSharedSecret(key);
            signer.sign = async (data: Uint8Array) => createHmac('sha256', key as BinaryLike).update(data).digest();
            break;
        case 'rsa-pss-sha512':
            checkKey(key, alg, createPrivateKey);
            signer.sign = async (data: Uint8Array) => createSign('sha512').update(data).sign({
                key,
                padding: RSA_PKCS1_PSS_PADDING,
                saltLength: RSA_PSS_SHA512_SALT_LENGTH,
            } as SignPrivateKeyInput);
            break;
        case 'rsa-v1_5-sha256':
            checkKey(key, alg, createPrivateKey);
            signer.sign = async (data: Uint8Array) => createSign('sha256').update(data).sign({
                key,
                padding: RSA_PKCS1_PADDING,
            } as SignPrivateKeyInput);
            break;
        case 'rsa-v1_5-sha1':
            checkKey(key, alg, createPrivateKey);
            // this is legacy for cavage
            signer.sign = async (data: Uint8Array) => createSign('sha1').update(data).sign({
                key,
                padding: RSA_PKCS1_PADDING,
            } as SignPrivateKeyInput);
            break;
        case 'ecdsa-p256-sha256':
            checkKey(key, alg, createPrivateKey);
            signer.sign = async (data: Uint8Array) => createSign('sha256').update(data).sign({
                key: key as KeyObject,
                dsaEncoding: 'ieee-p1363',
            }); 
            break;
        case 'ecdsa-p384-sha384':
            checkKey(key, alg, createPrivateKey);
            signer.sign = async (data: Uint8Array) => createSign('sha384').update(data).sign({
                key: key as KeyObject,
                dsaEncoding: 'ieee-p1363',
            });
            break;
        case 'ed25519':
            checkKey(key, alg, createPrivateKey);
            signer.sign = async (data: Uint8Array) => sign(null, data, key as KeyLike);
            // signer.sign = async (data: Uint8Array) => createSign('ed25519').update(data).sign(key as KeyLike);
            break;
        case 'ml-dsa-44':
        case 'ml-dsa-65':
        case 'ml-dsa-87': {
            const privateKey = loadMlDsaKey(key, alg, createPrivateKey);
            signer.sign = async (data: Uint8Array) => sign(null, data, privateKey);
            break;
        }
        default:
            throw new UnknownAlgorithmError(`Unsupported signing algorithm ${alg}`);
    }
    if (id) {
        signer.id = id;
    }
    return signer;
}

/**
 * A helper method for easier consumption of the library.
 *
 * Consumers of the library can use this function to create a verifier "out of the box" using a PEM
 * file they have access to.
 *
 * Verifiers are a little trickier as they will need to be produced "on demand" and the consumer will
 * need to implement some logic for looking up keys by id (or other aspects of the request if no keyid
 * is supplied) and then returning a validator
 *
 * @todo - attempt to look up algorithm automatically
 */
export function createVerifier(key: BinaryLike | KeyLike | VerifyKeyObjectInput | VerifyPublicKeyInput, alg: Algorithm): NodeVerifier {
    let verifier;
    switch (alg) {
        case 'hmac-sha256':
            assertSharedSecret(key);
            verifier = async (data: Uint8Array, signature: Uint8Array) => {
                const expected = createHmac('sha256', key as BinaryLike).update(data).digest();
                return signature.length === expected.length && timingSafeEqual(signature, expected);
            }
            break;
        case 'rsa-pss-sha512':
            checkKey(key, alg, createPublicKey);
            // No salt length is set, so Node.js detects it from the signature. Releases up to 1.1.2 signed
            // with the longest salt that fits the key, and those signatures must continue to verify.
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha512').update(data).verify({
                key,
                padding: RSA_PKCS1_PSS_PADDING,
            } as VerifyPublicKeyInput, signature);
            break;
        case 'rsa-v1_5-sha1':
            checkKey(key, alg, createPublicKey);
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha1').update(data).verify({
                key,
                padding: RSA_PKCS1_PADDING,
            } as VerifyPublicKeyInput, signature);
            break;
        case 'rsa-v1_5-sha256':
            checkKey(key, alg, createPublicKey);
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha256').update(data).verify({
                key,
                padding: RSA_PKCS1_PADDING,
            } as VerifyPublicKeyInput, signature);
            break;
        case 'ecdsa-p256-sha256':
            checkKey(key, alg, createPublicKey);
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha256').update(data).verify({
                key: key as KeyObject,
                dsaEncoding: 'ieee-p1363',
            }, signature);
            break;
        case 'ecdsa-p384-sha384':
            checkKey(key, alg, createPublicKey);
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha384').update(data).verify({
                key: key as KeyObject,
                dsaEncoding: 'ieee-p1363',
            }, signature);
            break;
        case 'ed25519':
            checkKey(key, alg, createPublicKey);
            verifier = async (data: Uint8Array, signature: Uint8Array) => verify(null, data, key as KeyLike, signature) as unknown as boolean;
            break;
        case 'ml-dsa-44':
        case 'ml-dsa-65':
        case 'ml-dsa-87': {
            const publicKey = loadMlDsaKey(key, alg, createPublicKey);
            verifier = async (data: Uint8Array, signature: Uint8Array) => verify(null, data, publicKey, signature) as unknown as boolean;
            break;
        }
        default:
            throw new UnknownAlgorithmError(`Unsupported signing algorithm ${alg}`);
    }
    return Object.assign(verifier, { alg });
}
