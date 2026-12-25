import { expect } from 'chai';
import { httpbis, createSigner, createVerifier, Request, VerifyConfig, VerifyingKey } from '../../src';

describe('httpbis RFC 9421 rules', () => {
    const key = createSigner('secret', 'hmac-sha256', 'key');
    const request: Request = {
        method: 'POST',
        url: 'https://example.com/path?a=1&b=2',
        headers: { 'Content-Type': 'text/plain' },
    };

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
});
