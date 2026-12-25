import { expect } from 'chai';
import { cavage, httpbis, createSigner, createVerifier, MalformedSignatureError, Request, UnsupportedAlgorithmError, VerifyConfig, VerifyingKey } from '../../src';

describe('httpbis RFC 9421 rules', () => {
    const key = createSigner('secret', 'hmac-sha256', 'key');
    const request: Request = {
        method: 'POST',
        url: 'https://example.com/path?a=1&b=2',
        headers: { 'Content-Type': 'text/plain' },
    };

    async function rejection(promise: Promise<unknown>): Promise<Error> {
        try {
            await promise;
        } catch (e) {
            return e as Error;
        }
        return expect.fail('Expected to throw');
    }

    function verify(message: Request, verifyingKey: Partial<VerifyingKey> = {}, config: Partial<VerifyConfig> = {}) {
        return httpbis.verifyMessage({
            keyLookup: async () => ({ verify: createVerifier('secret', 'hmac-sha256'), ...verifyingKey }),
            ...config,
        }, message);
    }

    /**
     * Sign the signature input as it is, to get signatures that `signMessage()` does not make
     */
    async function signRaw(base: string, input: string): Promise<Request> {
        const signature = await key.sign(Buffer.from(`${base}\n"@signature-params": ${input}`));
        return {
            ...request,
            headers: {
                ...request.headers,
                'Signature-Input': `sig=${input}`,
                'Signature': `sig=:${signature.toString('base64')}:`,
            },
        };
    }

    describe('component names', () => {
        it('signs component names in lowercase', async () => {
            const signed = await httpbis.signMessage({ key, fields: ['Content-Type', '@Method', '@Query-Param;name="a"'], params: [] }, request);
            expect(signed.headers['Signature-Input']).to.equal('sig=("content-type" "@method" "@query-param";name="a")');
            expect(await verify(signed)).to.equal(true);
        });
        it('verifies signatures made with other cases by earlier releases', async () => {
            expect(await verify(await signRaw('"Content-Type": text/plain', '("Content-Type")'))).to.equal(true);
        });
    });

    describe('@method', () => {
        it('keeps the case of the method', () => {
            ['PATCH', 'patch', 'Custom'].forEach((method) => {
                expect(httpbis.deriveComponent('@method', new Map(), { ...request, method })).to.deep.equal([method]);
            });
        });
        it('uses uppercase for the methods that fetch() sends in uppercase', () => {
            ['delete', 'get', 'head', 'options', 'Post', 'put'].forEach((method) => {
                expect(httpbis.deriveComponent('@method', new Map(), { ...request, method })).to.deep.equal([method.toUpperCase()]);
            });
        });
    });

    describe('@query-param', () => {
        const repeated = { ...request, url: 'https://example.com/path?a=1&b=2&a=3' };
        it('does not sign a repeated query parameter', async () => {
            const error = await rejection(httpbis.signMessage({ key, fields: ['@query-param;name="a"'] }, repeated));
            expect(error.message).to.equal('Query parameter "a" occurs more than once');
            await httpbis.signMessage({ key, fields: ['@query-param;name="b"'] }, repeated);
        });
        it('does not verify a repeated query parameter', async () => {
            const signed = await signRaw('"@query-param";name="a": 1\n"@query-param";name="a": 3', '("@query-param";name="a")');
            const error = await rejection(verify({ ...signed, url: repeated.url }));
            expect(error.message).to.equal('Query parameter "a" occurs more than once');
        });
    });

    describe('component parser', () => {
        it('does not sign or verify a component that the parser gives no value for', async () => {
            const componentParser = () => [];
            const message = 'The component parser returned no value for "content-type"';
            const signing = httpbis.signMessage({ key, fields: ['content-type'], componentParser }, request);
            expect((await rejection(signing)).message).to.equal(message);
            const signed = await signRaw('', '("content-type")');
            expect((await rejection(verify(signed, {}, { componentParser }))).message).to.equal(message);
        });
    });

    describe('alg', () => {
        it('rejects an alg that is not the algorithm of the verifier', async () => {
            const signed = await httpbis.signMessage({ key, paramValues: { alg: 'ed25519' } }, request);
            expect(await rejection(verify(signed))).to.be.instanceOf(UnsupportedAlgorithmError);
        });
        it('accepts the algorithm of the verifier, or no alg', async () => {
            expect(await verify(await httpbis.signMessage({ key }, request))).to.equal(true);
            expect(await verify(await httpbis.signMessage({ key, params: ['created'] }, request))).to.equal(true);
        });
        it('uses the algs of the key if it has them', async () => {
            const signed = await httpbis.signMessage({ key, paramValues: { alg: 'custom' } }, request);
            expect(await verify(signed, { algs: ['custom'] })).to.equal(true);
        });
        it('does not check the alg if the algorithm of the verifier is not known', async () => {
            const signed = await httpbis.signMessage({ key, paramValues: { alg: 'custom' } }, request);
            const verifier = createVerifier('secret', 'hmac-sha256');
            expect(await verify(signed, { verify: async (data, signature) => verifier(data, signature) })).to.equal(true);
        });
    });

    describe('created and expires', () => {
        ['created="abc"', 'created=abc', 'created=1.5', 'created=?1', 'created=@1618884473', 'expires="abc"', 'expires=:AAAA:'].forEach((param) => {
            it(`rejects ${param}`, async () => {
                const signed = await signRaw('"content-type": text/plain', `("content-type");${param}`);
                const error = await rejection(verify(signed, {}, { maxAge: 60 }));
                expect(error).to.be.instanceOf(MalformedSignatureError);
            });
        });
    });

    describe('folded fields', () => {
        const folded = { ...request, headers: { 'x-folded': 'one\r\n  two\r\n\tthree' } };
        it('replaces CRLF line folding with a space', () => {
            expect(httpbis.extractHeader('x-folded', new Map(), folded)).to.deep.equal(['one two three']);
            expect(httpbis.extractHeader('x-folded', new Map([['bs', true]]), folded)).to.deep.equal([`:${Buffer.from('one two three').toString('base64')}:`]);
            expect(cavage.extractHeader('x-folded', folded)).to.deep.equal(['one two three']);
        });
    });
});
