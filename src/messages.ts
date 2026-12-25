import { HeadersLike, Request, RequestLike, Response, ResponseLike } from './types';

type PlainHeaders = Request['headers'];

function isHeadersObject(headers: PlainHeaders | HeadersLike): headers is HeadersLike {
    return typeof headers.forEach === 'function';
}

/**
 * Check for a native message in a way that also works if it comes from a polyfill or another realm
 */
function isNativeMessage(message: RequestLike | ResponseLike, type: 'Request' | 'Response'): boolean {
    return Object.prototype.toString.call(message) === `[object ${type}]`;
}

/**
 * Get the message with plain headers. A message that already has them is returned as it is
 */
export function toPlainMessage(message: RequestLike): Request;
export function toPlainMessage(message: ResponseLike): Response;
export function toPlainMessage(message: RequestLike | ResponseLike): Request | Response;
export function toPlainMessage(message: RequestLike | ResponseLike): Request | Response {
    if (!isHeadersObject(message.headers)) {
        return message as Request | Response;
    }
    const headers = new Map<string, string | string[]>();
    message.headers.forEach((value, name) => {
        // `Headers` joins repeated headers, except for `Set-Cookie`
        const existing = headers.get(name);
        headers.set(name, existing === undefined ? value : [existing, value].flat());
    });
    const plainHeaders = Object.fromEntries(headers);
    // a spread does not copy the properties of native messages, because they are getters on the prototype
    if (isNativeMessage(message, 'Request')) {
        const { method, url } = message as RequestLike;
        return { method, url, headers: plainHeaders };
    }
    if (isNativeMessage(message, 'Response')) {
        return { status: (message as ResponseLike).status, headers: plainHeaders };
    }
    return { ...message, headers: plainHeaders } as Request | Response;
}

/**
 * Get a copy of the message that also has the signature headers. It is the same kind of message as the
 * original: a native `Request` or `Response` gives a new one, and a `Headers` object gives a new `Headers`
 * object. A new `Request` takes over the body. A new `Response` shares it with the original, so only one of
 * them can be read.
 */
export function addHeaders<T extends RequestLike | ResponseLike>(message: T, added: PlainHeaders): T {
    if (!isHeadersObject(message.headers)) {
        return { ...message, headers: { ...message.headers, ...added } };
    }
    // use the constructors of the originals, because the runtime may not have them as globals
    const { constructor: MessageClass } = message as unknown as { constructor: new (input: unknown, init?: unknown) => T };
    if (isNativeMessage(message, 'Request')) {
        if ((message as { mode?: string }).mode === 'no-cors') {
            // browsers silently leave out the signature headers in this mode
            throw new Error('A Request with the "no-cors" mode can not be signed');
        }
        // the constructor resets these if it gets any options, and always does in some versions of Node.js
        const { referrer, referrerPolicy } = message as { referrer?: string; referrerPolicy?: string };
        const request = new MessageClass(message, { referrer, referrerPolicy });
        Object.entries(added).forEach(([name, value]) => (request.headers as unknown as HeadersLike).set(name, value as string));
        return request;
    }
    const { constructor: HeadersClass } = message.headers as unknown as { constructor: new (init: unknown) => HeadersLike };
    const headers = new HeadersClass(message.headers);
    Object.entries(added).forEach(([name, value]) => headers.set(name, value as string));
    if (isNativeMessage(message, 'Response')) {
        const { body, status, statusText } = message as unknown as { body: unknown; status: number; statusText: string };
        return new MessageClass(body, { status, statusText, headers });
    }
    return { ...message, headers };
}
