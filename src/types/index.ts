export interface Request {
    method: string;
    url: string | URL;
    headers: Record<string, string | string[]>;
}

export interface Response {
    status: number;
    headers: Record<string, string | string[]>;
}

/**
 * A fetch `Headers` object. Signing makes a copy by passing it to its own constructor
 */
export interface HeadersLike {
    forEach(callback: (value: string, name: string) => void): void;
    set(name: string, value: string): void;
}

/**
 * A request to sign or verify: a plain object, or a fetch `Request`
 */
export interface RequestLike {
    method: string;
    url: string | URL;
    headers: Request['headers'] | HeadersLike;
}

/**
 * A response to sign or verify: a plain object, or a fetch `Response`
 */
export interface ResponseLike {
    status: number;
    headers: Response['headers'] | HeadersLike;
}

/**
 * Signs the data and returns the signature bytes. A Node.js `Buffer` is a `Uint8Array`, so it can be returned as it is.
 *
 * The data is typed as `Uint8Array<ArrayBuffer>` so that it can be passed to Web Crypto.
 */
export type Signer = (data: Uint8Array<ArrayBuffer>) => Promise<Uint8Array>;
export type Verifier = ((data: Uint8Array<ArrayBuffer>, signature: Uint8Array<ArrayBuffer>, parameters?: SignatureParameters) => Promise<boolean | null>) & {
    /**
     * The algorithm that the verifier uses. `createVerifier()` and `createWebCryptoVerifier()` set it
     */
    alg?: Algorithm;
};
export type VerifierFinder<K extends VerifyingKey = VerifyingKey> = (parameters: SignatureParameters) => Promise<K | null>;

export type Algorithm = 'rsa-v1_5-sha256' | 'ecdsa-p256-sha256' | 'ecdsa-p384-sha384' | 'ed25519' | 'hmac-sha256' | 'rsa-pss-sha512' | string;

export interface SigningKey {
    /**
     * The ID of this key
     */
    id?: string;
    /**
     * The algorithm to sign with
     */
    alg?: Algorithm;
    /**
     * The Signer function
     */
    sign: Signer;
}

export interface VerifyingKey {
    /**
     * The ID of this key
     */
    id?: string;
    /**
     * The supported algorithms for this key. `httpbis.verifyMessage()` rejects a signature with a
     * different `alg` parameter
     * Default: the algorithm of the verifier, if this library made it, otherwise any algorithm
     */
    algs?: Algorithm[];
    /**
     * The Verify function
     */
    verify: Verifier;
}

/**
 * The signature parameters to include in signing
 */
export interface SignatureParameters {
    /**
     * The created time for the signature. `null` indicates not to populate the `created` time
     * default: Date.now()
     */
    created?: Date | null;
    /**
     * The time the signature should be deemed to have expired
     * default: Date.now() + 5 mins
     */
    expires?: Date;
    /**
     * A nonce for the request
     */
    nonce?: string;
    /**
     * The algorithm the signature is signed with (overrides the alg provided by the signing key)
     */
    alg?: string;
    /**
     * The key id the signature is signed with (overrides the keyid provided by the signing key)
     */
    keyid?: string;
    /**
     * A tag parameter for the signature
     */
    tag?: string;
    [param: string]: Date | number | string | null | undefined;
}

/**
 * Default parameters to use when signing a request if none are supplied by the consumer
 */
export const defaultParams = [
    'keyid',
    'alg',
    'created',
    'expires',
];

/**
 * A component parser supplied by the consumer to allow applications to define their own logic for
 * extracting components for use in the signature base.
 *
 * This can be useful in circumstances where the application has agreed a specific standard or way
 * of extracting components from messages and/or when new components are added to the specification
 * but not yet supported by the library.
 *
 * The message always has plain headers. For a fetch `Request` or `Response`, it is a plain object with only
 * the headers and the `method` and `url`, or the `status`.
 *
 * Return null to defer to internal logic. An empty array is an error
 */
export type ComponentParser = (name: string, params: Map<string, string | number | boolean>, message: Request | Response, req?: Request) => string[] | null;

export interface CommonConfig {
    /**
     * A component user supplied component parser
     */
    componentParser?: ComponentParser;
}

export interface SignConfig extends CommonConfig {
    key: SigningKey;
    /**
     * The name to try to use for the signature
     * Default: 'sig'
     */
    name?: string;
    /**
     * The parameters to add to the signature
     * Default: see defaultParams
     */
    params?: string[];
    /**
     * The HTTP fields / derived component names to sign
     * Default: none
     */
    fields?: string[];
    /**
     * Specified parameter values to use (eg: created time, expires time, etc)
     * This can be used by consumers to override the default expiration time or explicitly opt-out
     * of adding creation time (by setting `created: null`)
     */
    paramValues?: SignatureParameters,
    /**
     * A list of supported algorithms
     */
    algs?: Algorithm[];
}

/**
 * Options when verifying signatures
 */
export interface VerifyConfig<K extends VerifyingKey = VerifyingKey> extends CommonConfig {
    keyLookup: VerifierFinder<K>;
    /**
     * A date that the signature can't have been marked as `created` after
     * Default: Date.now() + tolerance
     */
    notAfter?: Date | number;
    /**
     * The maximum age of the signature - this effectively overrides the `expires` value for the
     * signature (unless the expires age is less than the maxAge specified)
     * if provided
     *
     * With `cavage.verifyMessage()`, this check is best effort. It uses the `created` parameter if
     * the signature signs `(created)`, otherwise the `Date` header if the signature signs `date`.
     * If the signature signs neither, or the `Date` header is not a valid date, the age is not checked.
     *
     * With `httpbis.verifyMessage()`, this check is best effort. It uses the `created` parameter if
     * the signature has one, otherwise the `Date` header if the signature covers `date`.
     * If the signature has neither, or the `Date` header is not a valid date, the age is not checked.
     */
    maxAge?: number;
    /**
     * A clock tolerance when verifying created/expires times
     * Default: 0
     */
    tolerance?: number;
    /**
     * Any parameters that *must* be in the signature (eg: require a created time)
     *
     * With `cavage.verifyMessage()`, `created` and `expires` must also be signed, ie: `(created)` and
     * `(expires)` must be in the `headers` of the signature. Otherwise anyone could change them.
     * Default: []
     */
    requiredParams?: string[];
    /**
     * Any fields that *must* be in the signature (eg: Authorization, Digest, etc)
     *
     * With `httpbis.verifyMessage()`, a field can have component parameters, and they must match the
     * signature. `content-digest` is the whole field of the message being verified: a signature that
     * only covers `content-digest;req` (the digest of the request) or `content-digest;key="sha-256"`
     * (one member of the field) or `content-digest;sf` (the parsed value, which ignores repeated keys)
     * does not satisfy it. To require those, include the parameters, for
     * example `content-digest;req`. When verifying a response, `req` can be left out for components
     * that only a request has, such as `@method`.
     * Default: []
     */
    requiredFields?: string[];
    /**
     * Verify every signature in the request. By default, only 1 signature will need to be valid
     * for the verification to pass. Only the `httpbis` functions use this option.
     *
     * This does not detect a signature that was removed from the message, because the others are still
     * valid. If you expect more than one signature, use `httpbis.verifySignatures()` and check that the
     * result has a signature from every key that you expect.
     *
     * With `httpbis.verifyMessage()`, if verification does not pass, the order of the signatures
     * does not change the outcome: it throws the error of the first unacceptable signature (with
     * `all`, an unknown key is an error); if there is none, it returns `false` when a signature
     * failed to verify; otherwise it returns `null`, because no result could be determined (for
     * example, the key is unknown or the verifier returned `null`).
     * Default: false
     */
    all?: boolean;
}

/**
 * A signature that `httpbis.verifySignatures()` verified
 */
export interface VerifiedSignature<K extends VerifyingKey = VerifyingKey> {
    /**
     * The name of the signature in the `Signature` and `Signature-Input` headers. The name is not signed,
     * so anyone can change it
     */
    label: string;
    /**
     * The key that verified the signature, as `keyLookup` returned it
     */
    key: K;
    /**
     * The algorithm according to the key: the algorithm of the verifier, or the only one in `algs`. It is
     * `undefined` if the key doesn't tell. `params.alg` is only what the signature says
     */
    alg?: Algorithm;
    /**
     * The signature parameters, as `keyLookup` received them
     */
    params: SignatureParameters;
    /**
     * The components that the signature covers
     */
    components: {
        /**
         * The name in lowercase, for example `@method` or `content-digest`
         */
        name: string;
        /**
         * The component parameters, for example `{ req: true }`
         */
        params: Record<string, string | number | boolean>;
    }[];
}

export function isRequest(obj: Request | Response): obj is Request {
    return !!(obj as Request).method;
}
