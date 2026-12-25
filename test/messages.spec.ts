import { expect } from 'chai';
import { cavage, createSigner, createVerifier, httpbis, Request, RequestLike, Response, ResponseLike, SignConfig } from '../src';

type Headers = { get(name: string): string | null; set(name: string, value: string): void; append(name: string, value: string): void; forEach(callback: (value: string, name: string) => void): void };
type Native<T> = Omit<T, 'headers'> & { headers: Headers; url: string; body: unknown; bodyUsed: boolean; text(): Promise<string>; clone(): Native<T> };
type Class<T> = new (...args: unknown[]) => T;

// the types and the runtime don't have these in older Node.js versions
const { Headers, Request: FetchRequest, Response: FetchResponse } = globalThis as unknown as {
    Headers: Class<Headers>;
    Request: Class<Native<RequestLike>>;
    Response: Class<Native<ResponseLike> & { statusText: string }>;
};

(Headers ? describe : describe.skip)('fetch messages', () => {
    const config: SignConfig = { key: createSigner('secret', 'hmac-sha256', 'key') };
    const verifyConfig = { keyLookup: async () => ({ verify: createVerifier('secret', 'hmac-sha256') }) };
    const createRequest = () => new FetchRequest('https://example.com/path?a=1', {
        method: 'POST',
        body: 'hello',
        headers: { 'Content-Type': 'text/plain', 'X-Test': 'one' },
    });

    (['httpbis', 'cavage'] as const).forEach((name) => {
        // the request functions have the same types in both modules, but their overloads differ
        const { signMessage, verifyMessage } = { httpbis, cavage }[name] as typeof cavage;
        describe(name, () => {
            it('signs and verifies a Request', async () => {
                const request = createRequest();
                const signed = await signMessage({ ...config, fields: ['@request-target', 'x-test'] }, request);
                expect(signed).to.be.instanceOf(FetchRequest);
                expect(signed).to.include({ method: 'POST', url: 'https://example.com/path?a=1' });
                expect(signed.headers.get('x-test')).to.equal('one');
                expect(request.headers.get('signature')).to.equal(null);
                expect(await verifyMessage(verifyConfig, signed)).to.equal(true);
                signed.headers.set('x-test', 'two');
                expect(await verifyMessage(verifyConfig, signed)).to.equal(false);
                expect(await signed.text()).to.equal('hello');
            });
            it('signs and verifies a Response', async () => {
                const response = new FetchResponse('hello', { status: 201, statusText: 'Made', headers: { 'X-Test': 'one' } });
                const signed = await signMessage({ ...config, fields: ['x-test'] }, response);
                expect(signed).to.be.instanceOf(FetchResponse);
                expect(signed).to.include({ status: 201, statusText: 'Made' });
                expect(await verifyMessage(verifyConfig, signed)).to.equal(true);
                expect(await signed.text()).to.equal('hello');
                signed.headers.set('x-test', 'two');
                expect(await verifyMessage(verifyConfig, signed)).to.equal(false);
            });
            it('signs and verifies a plain object with a Headers object', async () => {
                const headers = new Headers({ 'X-Test': 'one' });
                const signed = await signMessage({ ...config, fields: ['x-test'] }, { method: 'GET', url: 'https://example.com/', headers, extra: 1 });
                expect(signed.headers).to.be.instanceOf(Headers);
                expect(signed).to.include({ method: 'GET', url: 'https://example.com/', extra: 1 });
                expect(headers.get('signature')).to.equal(null);
                expect(await verifyMessage(verifyConfig, signed)).to.equal(true);
            });
            it('returns null for a message with no signature', async () => {
                expect(await verifyMessage(verifyConfig, createRequest())).to.equal(null);
            });
        });
    });
    it('keeps the options of a Request', async () => {
        const options = { method: 'POST', referrer: '', referrerPolicy: 'no-referrer', redirect: 'manual', credentials: 'omit' };
        const signed = await httpbis.signMessage(config, new FetchRequest('https://example.com/', options));
        expect(signed).to.include(options);
        expect(signed.headers.get('signature')).to.be.a('string');
    });
    it('does not sign a Request that can not have signature headers', async () => {
        try {
            await httpbis.signMessage(config, new FetchRequest('https://example.com/', { mode: 'no-cors' }));
        } catch (e) {
            expect(e).to.have.property('message', 'A Request with the "no-cors" mode can not be signed');
            return;
        }
        expect.fail('Expected to throw');
    });
    it('gives the same signature as a plain message', async () => {
        const options: SignConfig = { ...config, params: ['keyid'], fields: ['@method', '@target-uri', '@authority', '@query', 'x-test', 'content-type'] };
        const signed = await httpbis.signMessage(options, createRequest());
        const plain = await httpbis.signMessage<Request>(options, {
            method: 'POST',
            url: 'https://example.com/path?a=1',
            headers: { 'Content-Type': 'text/plain', 'X-Test': 'one' },
        });
        expect(signed.headers.get('signature')).to.equal(plain.headers['Signature']);
        expect(signed.headers.get('signature-input')).to.equal(plain.headers['Signature-Input']);
    });
    it('adds a signature to the ones that a Request has', async () => {
        const once = await httpbis.signMessage({ ...config, params: [] }, createRequest());
        const twice = await httpbis.signMessage({ ...config, params: [] }, once);
        expect(twice.headers.get('signature-input')).to.equal('sig=(), sig0=()');
        expect(await httpbis.verifyMessage({ ...verifyConfig, all: true }, twice)).to.equal(true);
    });
    it('binds a Response to a Request', async () => {
        const request = createRequest();
        const signed = await httpbis.signMessage({ ...config, fields: ['@status', '@method;req', 'x-test;req'] }, new FetchResponse(null, { status: 204 }), request);
        expect(await httpbis.verifyMessage(verifyConfig, signed, request)).to.equal(true);
        request.headers.set('x-test', 'two');
        expect(await httpbis.verifyMessage(verifyConfig, signed, request)).to.equal(false);
    });
    it('keeps Set-Cookie headers separate', async () => {
        const response = new FetchResponse(null);
        response.headers.append('Set-Cookie', 'a=1');
        response.headers.append('Set-Cookie', 'b=2');
        const signed = await httpbis.signMessage({ ...config, params: [], fields: ['set-cookie;bs'] }, response);
        const plain = await httpbis.signMessage<Response>({ ...config, params: [], fields: ['set-cookie;bs'] }, { status: 200, headers: { 'Set-Cookie': ['a=1', 'b=2'] } });
        expect(signed.headers.get('signature')).to.equal(plain.headers['Signature']);
        const cookies: string[] = [];
        signed.headers.forEach((value, name) => name === 'set-cookie' && cookies.push(value));
        expect(cookies).to.deep.equal(['a=1', 'b=2']);
    });
    it('gives a component parser plain headers', async () => {
        let message: Request | undefined;
        await httpbis.signMessage({
            ...config,
            fields: ['x-test'],
            componentParser: (name, params, received) => {
                message = received as Request;
                return null;
            },
        }, createRequest());
        expect(message).to.deep.equal({
            method: 'POST',
            url: 'https://example.com/path?a=1',
            headers: { 'content-type': 'text/plain', 'x-test': 'one' },
        });
    });
});
