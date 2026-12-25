import {
    BareItem,
    parseDictionary,
    parseItem,
    serializeItem,
    serializeList,
    Dictionary as DictionaryType,
    serializeDictionary,
    parseList,
    Parameters,
    isInnerList,
    InnerList,
    arrayBufferToBase64,
    Token,
} from 'structured-headers';
import { Dictionary, parseHeader, quoteString } from '../structured-header';
import {
    Request,
    RequestLike,
    Response,
    ResponseLike,
    SignatureParameters,
    SignConfig,
    VerifiedSignature,
    VerifyConfig,
    VerifyingKey,
    defaultParams,
    isRequest,
    CommonConfig,
} from '../types';
import {
    InvalidSignatureError,
    MalformedSignatureError,
    MissingSignatureError,
    UnknownKeyError,
    UnsupportedAlgorithmError,
    VerificationError,
} from '../errors';
import { encodeBase64, encodeText, toArrayBuffer } from '../bytes';
import { addHeaders, toPlainMessage } from '../messages';
import { checkSignature } from '../verify';

/**
 * Methods are case sensitive (RFC 9421 section 2.2.1), so the case is not changed. The exceptions are
 * the methods that `fetch()` sends in uppercase whatever case they are given in
 */
function normaliseMethod(method: string): string {
    const upperCased = method.toUpperCase();
    return ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT'].includes(upperCased) ? upperCased : method;
}

export function deriveComponent(component: string, params: Map<string, string | number | boolean>, res: Response, req?: Request): string[];
export function deriveComponent(component: string, params: Map<string, string | number | boolean>, req: Request): string[];

/**
 * Components can be derived from requests or responses (which can also be bound to their request).
 * The signature is essentially (component, params, signingSubject, supplementaryData)
 *
 * @todo - prefer pseudo-headers over parsed urls
 */
export function deriveComponent(component: string, params: Map<string, string | number | boolean>, message: Request | Response, req?: Request): string[] {
    // switch the context of the signing data depending on if the `req` flag was passed
    const context = params.has('req') ? req : message;
    if (!context) {
        throw new Error('Missing request in request-response bound component');
    }
    switch (component) {
        case '@method':
            if (!isRequest(context)) {
                throw new Error('Cannot derive @method from response');
            }
            return [normaliseMethod(context.method)];
        case '@target-uri': {
            if (!isRequest(context)) {
                throw new Error('Cannot derive @target-uri on response');
            }
            // the target URI does not include the fragment (RFC 9110 section 7.1)
            return [context.url.toString().split('#')[0]];
        }
        case '@authority': {
            if (!isRequest(context)) {
                throw new Error('Cannot derive @authority on response');
            }
            const { port, protocol, hostname } = typeof context.url === 'string' ? new URL(context.url) : context.url;
            let authority = hostname.toLowerCase();
            if (port && (protocol === 'http:' && port !== '80' || protocol === 'https:' && port !== '443')) {
                authority += `:${port}`;
            }
            return [authority];
        }
        case '@scheme': {
            if (!isRequest(context)) {
                throw new Error('Cannot derive @scheme on response');
            }
            const { protocol } = typeof context.url === 'string' ? new URL(context.url) : context.url;
            return [protocol.slice(0, -1)];
        }
        case '@request-target': {
            if (!isRequest(context)) {
                throw new Error('Cannot derive @request-target on response');
            }
            const { pathname, search } = typeof context.url === 'string' ? new URL(context.url) : context.url;
            // this is really sketchy because the request-target is actually what is in the raw HTTP header
            // so one should avoid signing this value as the application layer just can't know how this
            // is formatted
            return [`${pathname}${search}`];
        }
        case '@path': {
            if (!isRequest(context)) {
                throw new Error('Cannot derive @scheme on response');
            }
            const { pathname } = typeof context.url === 'string' ? new URL(context.url) : context.url;
            // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures#section-2.2.6
            // empty path means use `/`
            return [pathname || '/'];
        }
        case '@query': {
            if (!isRequest(context)) {
                throw new Error('Cannot derive @scheme on response');
            }
            const { search } = typeof context.url === 'string' ? new URL(context.url) : context.url;
            // https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures#section-2.2.7
            // absent query params means use `?`
            return [search || '?'];
        }
        case '@query-param': {
            if (!isRequest(context)) {
                throw new Error('Cannot derive @scheme on response');
            }
            const { searchParams } = typeof context.url === 'string' ? new URL(context.url) : context.url;
            if (!params.has('name')) {
                throw new Error('@query-param must have a named parameter');
            }
            const name = decodeURIComponent((params.get('name') as BareItem).toString());
            if (!searchParams.has(name)) {
                throw new Error(`Expected query parameter "${name}" not found`);
            }
            const values = searchParams.getAll(name);
            // RFC 9421 section 2.2.8: a parameter that occurs multiple times must not be signed
            if (values.length > 1) {
                throw new Error(`Query parameter "${name}" occurs more than once`);
            }
            // encodeURIComponent leaves !'()~ as-is, but the application/x-www-form-urlencoded
            // percent-encode set used by RFC 9421 Section 2.2.8 includes them
            return values.map((value) => encodeURIComponent(value)
                .replace(/[!'()~]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`));
        }
        case '@status': {
            if (isRequest(context)) {
                throw new Error('Cannot obtain @status component for requests');
            }
            return [context.status.toString()];
        }
        default:
            throw new Error(`Unsupported component "${component}"`);
    }
}

export function extractHeader(header: string, params: Map<string, string | number | boolean>, res: Response, req?: Request): string[];
export function extractHeader(header: string, params: Map<string, string | number | boolean>, req: Request): string[];

export function extractHeader(header: string, params: Map<string, string | number | boolean>, { headers }: Request | Response, req?: Request): string[] {
    const context = params.has('req') ? req?.headers : headers;
    if (!context) {
        throw new Error('Missing request in request-response bound component');
    }
    const headerTuple = Object.entries(context).find(([name]) => name.toLowerCase() === header);
    if (!headerTuple) {
        throw new Error(`No header "${header}" found in headers`);
    }
    const values = (Array.isArray(headerTuple[1]) ? headerTuple[1] : [headerTuple[1]]);
    if (params.has('bs') && (params.has('sf') || params.has('key'))) {
        throw new Error('Cannot have both `bs` and (implicit) `sf` parameters');
    }
    if (params.has('sf') || params.has('key')) {
        // strict encoding of field
        const value = values.join(', ');
        const parsed = parseHeader(value);
        if (params.has('key') && !(parsed instanceof Dictionary)) {
            throw new Error('Unable to parse header as dictionary');
        }
        if (params.has('key')) {
            const key = (params.get('key') as BareItem).toString();
            if (!(parsed as Dictionary).has(key)) {
                throw new Error(`Unable to find key "${key}" in structured field`);
            }
            return [(parsed as Dictionary).get(key) as string];
        }
        return [parsed.toString()];
    }
    if (params.has('bs')) {
        return [values.map((val) => {
            const encoded = encodeText(val.trim().replace(/\r?\n\s*/gm, ' '));
            return `:${encodeBase64(encoded)}:`
        }).join(', ')];
    }
    // raw encoding
    return [values.map((val) => val.trim().replace(/\r?\n\s*/gm, ' ')).join(', ')];
}

function normaliseParams(params: Parameters): Map<string, string | number | boolean> {
    const map = new Map<string, string | number | boolean>;
    params.forEach((value, key) => {
        if (value instanceof ArrayBuffer) {
            map.set(key, arrayBufferToBase64(value));
        } else if (value instanceof Token) {
            map.set(key, value.toString());
        } else if (value instanceof Date) {
            map.set(key, Math.floor(value.getTime() / 1000));
        } else if (typeof value === 'number' || typeof value === 'string' || typeof value === 'boolean') {
            map.set(key, value);
        } else {
            map.set(key, value.toString());
        }
    });
    return map;
}

/**
 * Get a string that is the same for equal component identifiers. The order of the parameters is
 * not significant when identifiers are compared (RFC 9421 section 2)
 */
function getComponentId(name: string, params: Parameters): string {
    const sortedParams = Array.from(params.entries()).sort(([a], [b]) => a < b ? -1 : 1);
    return serializeItem([name.toLowerCase(), new Map(sortedParams)]);
}

/**
 * Throws if a component has a parameter that the built-in logic doesn't understand. Ignoring the
 * parameter would sign or verify a different value to the one that the identifier describes
 */
function assertSupportedParams(component: string, params: Map<string, string | number | boolean>): void {
    const flags = component.startsWith('@') ? ['req'] : ['req', 'sf', 'bs'];
    const stringParam = component.startsWith('@') ? (component === '@query-param' ? 'name' : null) : 'key';
    params.forEach((value, param) => {
        if (!flags.includes(param) && param !== stringParam) {
            throw new Error(`Unsupported parameter "${param}" for component "${component}"`);
        }
        if (param === stringParam ? typeof value !== 'string' : value !== true) {
            throw new Error(`Invalid value for parameter "${param}" of component "${component}"`);
        }
    });
}

export function createSignatureBase(config: CommonConfig & { fields: string[] }, res: Response, req?: Request): [string, string[]][];
export function createSignatureBase(config: CommonConfig & { fields: string[] }, req: Request): [string, string[]][];

export function createSignatureBase(config: CommonConfig & { fields: string[] }, res: Request | Response, req?: Request): [string, string[]][] {
    const componentIds = new Set<string>();
    return (config.fields).reduce<[string, string[]][]>((base, fieldName) => {
        const [field, params] = parseItem(quoteString(fieldName)) as [string, Parameters];
        const fieldParams = normaliseParams(params);
        const lcFieldName = field.toLowerCase();
        if (lcFieldName !== '@signature-params') {
            const componentId = getComponentId(lcFieldName, params);
            if (componentIds.has(componentId)) {
                throw new Error(`Duplicate component ${componentId}`);
            }
            componentIds.add(componentId);
            let value: string[] | null = null;
            if (config.componentParser) {
                value = config.componentParser(lcFieldName, fieldParams, res, req) ?? null;
                // without a value, the component would be listed as signed but would not be in the signature base
                if (value?.length === 0) {
                    throw new Error(`The component parser returned no value for ${componentId}`);
                }
            }
            if (value === null) {
                assertSupportedParams(lcFieldName, fieldParams);
                value = field.startsWith('@') ? deriveComponent(lcFieldName, fieldParams, res as Response, req) : extractHeader(lcFieldName, fieldParams, res as Response, req);
            }
            base.push([serializeItem([field, params]), value]);
        }
        return base;
    }, []);
}

export function formatSignatureBase(base: [string, string[]][]): string {
    return base.map(([key, value]) => {
        const quotedKey = serializeItem(parseItem(quoteString(key)));
        return value.map((val) => `${quotedKey}: ${val}`).join('\n');
    }).join('\n');
}

export function createSigningParameters(config: SignConfig): Parameters {
    const now = new Date();
    return (config.params ?? defaultParams).reduce<Parameters>((params, paramName) => {
        let value: string | number = '';
        switch (paramName.toLowerCase()) {
            case 'created':
                // created is optional but recommended. If created is supplied but is null, that's an explicit
                // instruction to *not* include the created parameter
                if (config.paramValues?.created !== null) {
                    const created: Date = config.paramValues?.created ?? now;
                    value = Math.floor(created.getTime() / 1000);
                }
                break;
            case 'expires':
                // attempt to obtain an explicit expires time, otherwise create one that is 300 seconds after
                // creation. Don't add an expires time if there is no created time
                if (config.paramValues?.expires || config.paramValues?.created !== null) {
                    const expires = config.paramValues?.expires ?? new Date((config.paramValues?.created ?? now).getTime() + 300000);
                    value = Math.floor(expires.getTime() / 1000);
                }
                break;
            case 'keyid': {
                // attempt to obtain the keyid omit if missing
                const kid = config.paramValues?.keyid ?? config.key.id ?? null;
                if (kid) {
                    value = kid.toString();
                }
                break;
            }
            case 'alg': {
                // if there is no alg, but it's listed as a required parameter, we should probably
                // throw an error - the problem is that if it's in the default set of params, do we
                // really want to throw if there's no keyid?
                const alg = config.paramValues?.alg ?? config.key.alg ?? null;
                if (alg) {
                    value = alg.toString();
                }
                break;
            }
            default:
                if (config.paramValues?.[paramName] instanceof Date) {
                    value = Math.floor((config.paramValues[paramName] as Date).getTime() / 1000);
                } else if (config.paramValues?.[paramName]) {
                    value = config.paramValues[paramName] as string;
                }
        }
        if (value) {
            params.set(paramName, value);
        }
        return params;
    }, new Map());
}

export function augmentHeaders(headers: Record<string, string | string[]>, signature: Uint8Array, signatureInput: string, name?: string): Record<string, string | string[]> {
    let signatureHeaderName = 'Signature';
    let signatureInputHeaderName = 'Signature-Input';
    let signatureHeader: DictionaryType = new Map();
    let inputHeader: DictionaryType = new Map();
    // check to see if there are already signature/signature-input headers
    // if there are we want to store the current (case-sensitive) name of the header
    // and we want to parse out the current values so we can append our new signature
    for (const header in headers) {
        switch (header.toLowerCase()) {
            case 'signature': {
                signatureHeaderName = header;
                signatureHeader = parseDictionary(Array.isArray(headers[header]) ? (headers[header] as string[]).join(', ') : headers[header] as string);
                break;
            }
            case 'signature-input':
                signatureInputHeaderName = header;
                inputHeader = parseDictionary(Array.isArray(headers[header]) ? (headers[header] as string[]).join(', ') : headers[header] as string);
                break;
        }
    }
    // find a unique signature name for the header. Check if any existing headers already use
    // the name we intend to use, if there are, add incrementing numbers to the signature name
    // until we have a unique name to use
    let signatureName = name ?? 'sig';
    if (signatureHeader.has(signatureName) || inputHeader.has(signatureName)) {
        let count = 0;
        while (signatureHeader.has(`${signatureName}${count}`) || inputHeader.has(`${signatureName}${count}`)) {
            count++;
        }
        signatureName += count.toString();
    }
    // append our signature and signature-inputs to the headers and return
    signatureHeader.set(signatureName, [toArrayBuffer(signature), new Map()]);
    inputHeader.set(signatureName, parseList(signatureInput)[0]);
    return {
        ...headers,
        [signatureHeaderName]: serializeDictionary(signatureHeader),
        [signatureInputHeaderName]: serializeDictionary(inputHeader),
    };
}

/**
 * RFC 9421 section 2.1 requires component names in lowercase. This is only for signing: a signature
 * that was made with another case is still verified with the names that it has
 */
function lowerCaseComponentName(field: string): string {
    const [name, params] = parseItem(quoteString(field)) as [string, Parameters];
    return serializeItem([name.toLowerCase(), params]);
}

export async function signMessage<T extends ResponseLike = Response, U extends RequestLike = Request>(config: SignConfig, res: T, req?: U): Promise<T>;
export async function signMessage<T extends RequestLike = Request>(config: SignConfig, req: T): Promise<T>;

export async function signMessage<T extends RequestLike | ResponseLike = Request | Response, U extends RequestLike = Request>(config: SignConfig, message: T, req?: U): Promise<T> {
    const plainMessage = toPlainMessage(message);
    const signingParameters = createSigningParameters(config);
    const signatureBase = createSignatureBase({
        fields: (config.fields ?? []).map(lowerCaseComponentName),
        componentParser: config.componentParser,
    }, plainMessage as Response, req && toPlainMessage(req));
    const signatureInput = serializeList([
        [
            signatureBase.map(([item]) => parseItem(item)),
            signingParameters,
        ],
    ]);
    signatureBase.push(['"@signature-params"', [signatureInput]]);
    const base = formatSignatureBase(signatureBase);
    // call sign
    const signature = await config.key.sign(encodeText(base));
    const headers = Object.entries(augmentHeaders(plainMessage.headers, signature, signatureInput, config.name));
    return addHeaders(message, Object.fromEntries(headers.filter(([name]) => ['signature', 'signature-input'].includes(name.toLowerCase()))));
}

/**
 * Get the time that a signature was created, in seconds, from signed values only: the `created`
 * parameter, otherwise the `Date` header if the signature covers it. Returns `null` if neither
 * gives a valid time.
 */
function getSignedCreationTime([components, params]: InnerList, { headers }: Request | Response): number | null {
    if (params.has('created')) {
        return params.get('created') as number;
    }
    // only a plain "date" component covers the Date header of this message
    if (!components.some(([name, componentParams]) => name === 'date' && componentParams.size === 0)) {
        return null;
    }
    const [, value] = Object.entries(headers).find(([name]) => name.toLowerCase() === 'date') ?? [];
    const date = Array.isArray(value) ? value.join(', ') : value;
    const time = date ? Date.parse(date) : NaN;
    return Number.isNaN(time) ? null : Math.floor(time / 1000);
}

/**
 * Components that only a request has. On a response, they can only be covered with the `req` parameter
 */
const requestComponents = [
    '@method',
    '@target-uri',
    '@authority',
    '@scheme',
    '@request-target',
    '@path',
    '@query',
    '@query-param',
];

/**
 * Check if a signature covers a required field. The parameters must match too, because they change
 * which value is signed: `content-digest;req` is the digest of the request, not of the response, and
 * `content-digest;key="sha-256"` is only one member of the field. There are these exceptions:
 * - `bs` encodes the field without parsing it, so it also covers the plain field
 * - `sf` with `key` signs the same value as `key` alone, so it also covers the `key` component
 * - `req` is implied when a response signature is required to cover a component that only requests have
 * - `@query-param` without a `name` accepts any query parameter
 *
 * `sf` alone does not cover the plain field. It signs the parsed value, and different fields can parse to
 * the same value: only the last of any repeated dictionary keys is kept
 */
function coversField([components]: InnerList, requiredField: string, message: Request | Response): boolean {
    const [requiredName, requiredParams] = parseItem(quoteString(requiredField)) as [string, Parameters];
    const field = requiredName.toLowerCase();
    const required = getComponentId(field, requiredParams);
    return components.some(([name, componentParams]) => {
        if (typeof name !== 'string' || name.toLowerCase() !== field) {
            return false;
        }
        const params = new Map(componentParams);
        const ignoredParams: string[] = [];
        if (!field.startsWith('@')) {
            ignoredParams.push('bs');
            if (requiredParams.has('key')) {
                ignoredParams.push('sf');
            }
        } else if (requestComponents.includes(field) && !isRequest(message)) {
            ignoredParams.push('req');
        }
        if (field === '@query-param') {
            ignoredParams.push('name');
        }
        ignoredParams.filter((param) => !requiredParams.has(param)).forEach((param) => params.delete(param));
        return getComponentId(field, params) === required;
    });
}

/**
 * The result of checking one signature. `verified` is `null` if it could not be checked, because the key
 * is unknown (there is no `key`) or the verifier could not tell
 */
interface SignatureResult<K extends VerifyingKey> {
    verified: boolean | null;
    label: string;
    params: SignatureParameters;
    input: InnerList;
    key: K | null;
}

interface VerificationResult<K extends VerifyingKey> {
    /**
     * `true` if the verification passes and `false` if a signature does not match. `null` if the result
     * can't be determined
     */
    verified: boolean | null;
    results: SignatureResult<K>[];
}

/**
 * Check all of the signatures. Throws if the verification does not pass and a signature isn't acceptable
 */
async function checkSignatures<K extends VerifyingKey>(config: VerifyConfig<K>, messageLike: RequestLike | ResponseLike, reqLike?: RequestLike): Promise<VerificationResult<K>> {
    const message = toPlainMessage(messageLike);
    const req = reqLike && toPlainMessage(reqLike);
    const { signatures, signatureInputs } = Object.entries(message.headers).reduce<{ signatures?: DictionaryType; signatureInputs?: DictionaryType }>((accum, [name, value]) => {
        switch (name.toLowerCase()) {
            case 'signature':
                return Object.assign(accum, {
                    signatures: parseDictionary(Array.isArray(value) ? value.join(', ') : value),
                });
            case 'signature-input':
                return Object.assign(accum, {
                    signatureInputs: parseDictionary(Array.isArray(value) ? value.join(', ') : value),
                });
            default:
                return accum;
        }
    }, {});
    // no signatures means an indeterminate result
    if (!signatures?.size && !signatureInputs?.size) {
        return { verified: null, results: [] };
    }
    // a missing header means we can't verify the signatures
    if (!signatures?.size || !signatureInputs?.size) {
        throw new Error('Incomplete signature headers');
    }
    const now = Math.floor(Date.now() / 1000);
    // check each signature on its own: it resolves to a result, or rejects if it isn't acceptable
    const outcomes = await Promise.allSettled(Array.from(signatureInputs.entries()).map(async ([label, input]): Promise<SignatureResult<K>> => {
        const signatureParams: SignatureParameters = Array.from(input[1].entries()).reduce((params, [key, value]) => {
            if (value instanceof ArrayBuffer) {
                Object.assign(params, {
                    [key]: arrayBufferToBase64(value),
                });
            } else if (value instanceof Token) {
                Object.assign(params, {
                    [key]: value.toString(),
                });
            } else if (key === 'created' || key === 'expires') {
                Object.assign(params, {
                    [key]: new Date((value as number) * 1000),
                });
            } else {
                Object.assign(params, {
                    [key]: value,
                });
            }
            return params;
        }, {});
        const key = await config.keyLookup(signatureParams);
        // @todo - confirm this is all working as expected
        if (config.all && !key) {
            throw new UnknownKeyError('Unknown key');
        }
        if (!key) {
            return { verified: null, label, params: signatureParams, input: input as InnerList, key: null };
        }
        // without `algs`, the only algorithm is the one that `createVerifier()` was given, if it made the verifier
        const algs = key.algs ?? (key.verify.alg ? [key.verify.alg] : undefined);
        if (input[1].has('alg') && algs?.includes(input[1].get('alg') as string) === false) {
            throw new UnsupportedAlgorithmError('Unsupported key algorithm');
        }
        if (!isInnerList(input)) {
            throw new MalformedSignatureError('Malformed signature input');
        }
        checkSignature(config, {
            hasParam: (param) => input[1].has(param),
            hasField: (field) => coversField(input, field, message),
            created: input[1].get('created') as number | undefined,
            expires: input[1].get('expires') as number | undefined,
            // the creation time is the created parameter, or the date header if the signature covers it
            signedAt: () => getSignedCreationTime(input, message),
        }, now);

        // now look to verify the signature! Build the expected "signing base" and verify it!
        const fields = input[0].map((item) => serializeItem(item));
        const signingBase = createSignatureBase({ fields, componentParser: config.componentParser }, message as Response, req);
        signingBase.push(['"@signature-params"', [serializeList([input])]]);
        const base = formatSignatureBase(signingBase);
        const signature = signatures.get(label);
        if (!signature) {
            throw new MalformedSignatureError('No corresponding signature for input');
        }
        if (!(signature[0] instanceof ArrayBuffer)) {
            throw new MalformedSignatureError('Malformed signature');
        }
        const verified = await key.verify(encodeText(base), new Uint8Array(signature[0]), signatureParams);
        return { verified, label, params: signatureParams, input, key };
    }));
    const results = outcomes.flatMap((outcome) => outcome.status === 'fulfilled' ? [outcome.value] : []);
    const verified = results.filter((result) => result.verified === true).length;
    // with `all`, every signature must verify; otherwise one valid signature is enough
    if (config.all ? verified === outcomes.length : verified > 0) {
        return { verified: true, results };
    }
    // the order of the signatures does not change the outcome: an error (the first in the header)
    // comes before a signature that failed to verify, which comes before an indeterminate result
    const rejected = outcomes.find((outcome): outcome is PromiseRejectedResult => outcome.status === 'rejected');
    if (rejected) {
        throw rejected.reason;
    }
    return { verified: results.some((result) => result.verified === false) ? false : null, results };
}

export async function verifyMessage(config: VerifyConfig, response: ResponseLike, request?: RequestLike): Promise<boolean | null>;
export async function verifyMessage(config: VerifyConfig, request: RequestLike): Promise<boolean | null>;

export async function verifyMessage(config: VerifyConfig, message: RequestLike | ResponseLike, req?: RequestLike): Promise<boolean | null> {
    const { verified } = await checkSignatures(config, message, req);
    return verified;
}

/**
 * Verify a message in the same way as `verifyMessage()`, and return the signatures that verified. There is
 * always at least one: this throws an error in every case where `verifyMessage()` does not return `true`.
 *
 * Throws the same errors as `verifyMessage()`, and also:
 * - `MissingSignatureError` if the message has no signatures
 * - `InvalidSignatureError` if a signature does not match the message
 * - `UnknownKeyError` if there is no key for a signature
 * - `VerificationError` if the verifier could not tell if the signature is valid
 */
export async function verifySignatures<K extends VerifyingKey = VerifyingKey>(config: VerifyConfig<K>, response: ResponseLike, request?: RequestLike): Promise<VerifiedSignature<K>[]>;
export async function verifySignatures<K extends VerifyingKey = VerifyingKey>(config: VerifyConfig<K>, request: RequestLike): Promise<VerifiedSignature<K>[]>;

export async function verifySignatures<K extends VerifyingKey = VerifyingKey>(config: VerifyConfig<K>, message: RequestLike | ResponseLike, req?: RequestLike): Promise<VerifiedSignature<K>[]> {
    const { verified, results } = await checkSignatures(config, message, req);
    if (verified === false) {
        throw new InvalidSignatureError('The signature does not match the message');
    }
    if (!verified) {
        if (!results.length) {
            throw new MissingSignatureError('The message has no signatures');
        }
        if (results.some(({ key }) => !key)) {
            throw new UnknownKeyError('Unknown key');
        }
        throw new VerificationError('The verifier could not check the signature');
    }
    return results.flatMap(({ verified: isVerified, label, params, input: [components], key }) => {
        if (isVerified !== true || !key) {
            return [];
        }
        return [{
            label,
            key,
            alg: key.verify.alg ?? (key.algs?.length === 1 ? key.algs[0] : undefined),
            params,
            components: components.map(([name, componentParams]) => ({
                // a name that is not quoted is a `Token`
                name: String(name).toLowerCase(),
                params: Object.fromEntries(normaliseParams(componentParams)),
                // `createSignatureBase()` ignores this identifier, so nothing was verified for it
            })).filter(({ name }) => name !== '@signature-params'),
        }];
    });
}
