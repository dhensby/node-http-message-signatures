import {
    BinaryLike,
    createHmac,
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
            signer.sign = async (data: Uint8Array) => createHmac('sha256', key as BinaryLike).update(data).digest();
            break;
        case 'rsa-pss-sha512':
            signer.sign = async (data: Uint8Array) => createSign('sha512').update(data).sign({
                key,
                padding: RSA_PKCS1_PSS_PADDING,
                saltLength: RSA_PSS_SHA512_SALT_LENGTH,
            } as SignPrivateKeyInput);
            break;
        case 'rsa-v1_5-sha256':
            signer.sign = async (data: Uint8Array) => createSign('sha256').update(data).sign({
                key,
                padding: RSA_PKCS1_PADDING,
            } as SignPrivateKeyInput);
            break;
        case 'rsa-v1_5-sha1':
            // this is legacy for cavage
            signer.sign = async (data: Uint8Array) => createSign('sha1').update(data).sign({
                key,
                padding: RSA_PKCS1_PADDING,
            } as SignPrivateKeyInput);
            break;
        case 'ecdsa-p256-sha256':
            signer.sign = async (data: Uint8Array) => createSign('sha256').update(data).sign({
                key: key as KeyObject,
                dsaEncoding: 'ieee-p1363',
            }); 
            break;
        case 'ecdsa-p384-sha384':
            signer.sign = async (data: Uint8Array) => createSign('sha384').update(data).sign({
                key: key as KeyObject,
                dsaEncoding: 'ieee-p1363',
            });
            break;
        case 'ed25519':
            signer.sign = async (data: Uint8Array) => sign(null, data, key as KeyLike);
            // signer.sign = async (data: Uint8Array) => createSign('ed25519').update(data).sign(key as KeyLike);
            break;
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
            verifier = async (data: Uint8Array, signature: Uint8Array) => {
                const expected = createHmac('sha256', key as BinaryLike).update(data).digest();
                return signature.length === expected.length && timingSafeEqual(signature, expected);
            }
            break;
        case 'rsa-pss-sha512':
            // No salt length is set, so Node.js detects it from the signature. Releases up to 1.1.2 signed
            // with the longest salt that fits the key, and those signatures must continue to verify.
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha512').update(data).verify({
                key,
                padding: RSA_PKCS1_PSS_PADDING,
            } as VerifyPublicKeyInput, signature);
            break;
        case 'rsa-v1_5-sha1':
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha1').update(data).verify({
                key,
                padding: RSA_PKCS1_PADDING,
            } as VerifyPublicKeyInput, signature);
            break;
        case 'rsa-v1_5-sha256':
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha256').update(data).verify({
                key,
                padding: RSA_PKCS1_PADDING,
            } as VerifyPublicKeyInput, signature);
            break;
        case 'ecdsa-p256-sha256':
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha256').update(data).verify({
                key: key as KeyObject,
                dsaEncoding: 'ieee-p1363',
            }, signature);
            break;
        case 'ecdsa-p384-sha384':
            verifier = async (data: Uint8Array, signature: Uint8Array) => createVerify('sha384').update(data).verify({
                key: key as KeyObject,
                dsaEncoding: 'ieee-p1363',
            }, signature);
            break;
        case 'ed25519':
            verifier = async (data: Uint8Array, signature: Uint8Array) => verify(null, data, key as KeyLike, signature) as unknown as boolean;
            break;
        default:
            throw new UnknownAlgorithmError(`Unsupported signing algorithm ${alg}`);
    }
    return Object.assign(verifier, { alg });
}
