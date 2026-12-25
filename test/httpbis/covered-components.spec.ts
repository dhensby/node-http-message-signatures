import { expect } from 'chai';
import { createHash } from 'crypto';
import { httpbis, createSigner, createVerifier, Request, Response, UnacceptableSignatureError, UnsupportedAlgorithmError, VerifyConfig } from '../../src';

const digest = (body: string) => `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;

describe('httpbis covered components', () => {
    const key = createSigner('secret', 'hmac-sha256', 'key');
    const verifyingKey = { id: 'key', algs: ['hmac-sha256'], verify: createVerifier('secret', 'hmac-sha256') };
    const request: Request = {
        method: 'POST',
        url: 'https://example.com/path?a=1&b=2',
        headers: { 'content-digest': digest('request') },
    };
    const response: Response = {
        status: 200,
        headers: { 'content-digest': digest('response') },
    };

    async function rejection(promise: Promise<unknown>): Promise<Error> {
        try {
            await promise;
        } catch (e) {
            return e as Error;
        }
        return expect.fail('Expected to throw');
    }

    async function verifyResponse(fields: string[], requiredFields: string[], headers: Response['headers'] = {}, config: Partial<VerifyConfig> = {}) {
        const signed = await httpbis.signMessage({ key, fields }, response, request);
        return httpbis.verifyMessage({
            keyLookup: async () => verifyingKey,
            requiredFields,
            ...config,
        }, { ...signed, headers: { ...signed.headers, ...headers } }, request);
    }

    async function verifyRequest(fields: string[], requiredFields: string[], headers: Request['headers'] = {}) {
        const signed = await httpbis.signMessage({ key, fields }, request);
        return httpbis.verifyMessage({
            keyLookup: async () => verifyingKey,
            requiredFields,
        }, { ...signed, headers: { ...signed.headers, ...headers } });
    }

    describe('requiredFields', () => {
        it('does not accept the field of the request for the field of the response', async () => {
            const error = await rejection(verifyResponse(['@status', 'content-digest;req'], ['content-digest'], {
                'content-digest': digest('tampered'),
            }));
            expect(error).to.be.instanceOf(UnacceptableSignatureError);
        });
        it('does not accept one member of a dictionary for the whole field', async () => {
            const headers = { 'content-digest': `${digest('request')}, sha-512=:dGFtcGVyZWQ=:` };
            const error = await rejection(verifyRequest(['content-digest;key="sha-256"'], ['content-digest'], headers));
            expect(error).to.be.instanceOf(UnacceptableSignatureError);
        });
        it('does not accept the field of the response for the field of the request', async () => {
            const error = await rejection(verifyResponse(['content-digest'], ['content-digest;req']));
            expect(error).to.be.instanceOf(UnacceptableSignatureError);
        });
        it('does not accept a different query parameter', async () => {
            const error = await rejection(verifyRequest(['@query-param;name="a"'], ['@query-param;name="b"']));
            expect(error).to.be.instanceOf(UnacceptableSignatureError);
        });
        it('does not accept a different member of a dictionary', async () => {
            const error = await rejection(verifyRequest(['content-digest;key="sha-256"'], ['content-digest;key="sha-512"']));
            expect(error).to.be.instanceOf(UnacceptableSignatureError);
        });
        it('does not accept another encoding when the encoding is required', async () => {
            const error = await rejection(verifyRequest(['content-digest'], ['content-digest;sf']));
            expect(error).to.be.instanceOf(UnacceptableSignatureError);
        });
        it('does not accept the parsed value of a field for the whole field', async () => {
            // the added member is dropped when the field is parsed, so the signature itself is still valid
            const headers = { 'content-digest': `${digest('tampered')}, ${digest('request')}` };
            expect(await verifyRequest(['content-digest;sf'], [], headers)).to.equal(true);
            const error = await rejection(verifyRequest(['content-digest;sf'], ['content-digest'], headers));
            expect(error).to.be.instanceOf(UnacceptableSignatureError);
        });
        const accepted: [string, string][] = [
            ['content-digest', 'content-digest'],
            ['content-digest', 'Content-Digest'],
            ['content-digest;sf', 'content-digest;sf'],
            ['content-digest;sf;key="sha-256"', 'content-digest;key="sha-256"'],
            ['content-digest;bs', 'content-digest'],
            ['content-digest;req', 'content-digest;req'],
            ['content-digest;req;sf', 'content-digest;sf;req'],
            ['content-digest;key="sha-256";req', 'content-digest;req;key="sha-256"'],
            ['@status', '@status'],
            ['@method;req', '@method;req'],
            ['@method;req', '@method'],
            ['@query-param;name="a";req', '@query-param;name="a"'],
            ['@query-param;name="a";req', '@query-param'],
        ];
        accepted.forEach(([signed, required]) => {
            it(`accepts ${signed} when ${required} is required on a response`, async () => {
                expect(await verifyResponse([signed], [required])).to.equal(true);
            });
        });
        it('accepts a field that is signed for both the request and the response', async () => {
            expect(await verifyResponse(['content-digest;req', 'content-digest'], ['content-digest'])).to.equal(true);
        });
    });

    describe('component identifiers', () => {
        const invalid: [string, string[], RegExp][] = [
            ['a repeated component', ['content-digest', 'content-digest'], /Duplicate component/],
            ['a repeated derived component', ['@status', '@status'], /Duplicate component/],
            ['a repeated component with reordered parameters', ['content-digest;req;sf', 'content-digest;sf;req'], /Duplicate component/],
            ['an unknown field parameter', ['content-digest;unknown'], /Unsupported parameter "unknown"/],
            ['an unknown derived component parameter', ['@status;unknown'], /Unsupported parameter "unknown"/],
            ['a field parameter on a derived component', ['@method;req;sf'], /Unsupported parameter "sf"/],
            ['a trailer field', ['content-digest;tr'], /Unsupported parameter "tr"/],
            ['a flag that is not true', ['content-digest;req=?0'], /Invalid value for parameter "req"/],
            ['a key that is not a string', ['content-digest;key=1'], /Invalid value for parameter "key"/],
        ];
        invalid.forEach(([description, fields, message]) => {
            it(`does not sign ${description}`, async () => {
                const error = await rejection(httpbis.signMessage({ key, fields }, response, request));
                expect(error.message).to.match(message);
            });
            it(`does not verify ${description}`, async () => {
                const input = fields.map((field) => field.replace(/^[^;]+/, '"$&"')).join(' ');
                const error = await rejection(httpbis.verifyMessage({
                    keyLookup: async () => ({ verify: async () => true }),
                }, {
                    ...response,
                    headers: {
                        ...response.headers,
                        'signature': 'sig=:AAAA:',
                        'signature-input': `sig=(${input});keyid="key"`,
                    },
                }, request));
                expect(error.message).to.match(message);
            });
        });
        it('allows parameters that the component parser handles', () => {
            expect(httpbis.createSignatureBase({
                fields: ['content-digest;custom'],
                componentParser: (_name, params) => params.has('custom') ? ['value'] : null,
            }, response)).to.deep.equal([['"content-digest";custom', ['value']]]);
        });
    });

    it('does not accept an algorithm that is not in the algs of the key', async () => {
        const signed = await httpbis.signMessage({ key, fields: ['@status'], paramValues: { alg: 'ed25519' } }, response);
        const error = await rejection(httpbis.verifyMessage({ keyLookup: async () => verifyingKey }, signed));
        expect(error).to.be.instanceOf(UnsupportedAlgorithmError);
    });
});
