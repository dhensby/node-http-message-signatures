import { expect } from 'chai';
import {
    createSigner,
    createVerifier,
    ExpiredError,
    httpbis,
    InvalidSignatureError,
    MissingSignatureError,
    Request,
    Response,
    UnknownKeyError,
    VerificationError,
    VerifyConfig,
    VerifyingKey,
} from '../../src';

describe('httpbis.verifySignatures', () => {
    interface UserKey extends VerifyingKey {
        user: string;
    }
    const keys: Record<string, UserKey> = {
        a: { user: 'Alice', verify: createVerifier('secret-a', 'hmac-sha256') },
        b: { user: 'Bob', algs: ['hmac-sha256'], verify: async (data, signature) => createVerifier('secret-b', 'hmac-sha256')(data, signature) },
        wrong: { user: 'Eve', verify: createVerifier('other', 'hmac-sha256') },
        undecided: { user: 'Una', verify: async () => null },
    };
    const config: VerifyConfig<UserKey> = { keyLookup: async ({ keyid }) => keys[keyid as string] ?? null };
    const request: Request = { method: 'POST', url: 'https://example.com/path?a=1', headers: { 'Content-Type': 'text/plain' } };

    async function sign(ids: string[], fields: string[] = ['@method'], expires?: Date): Promise<Request> {
        return ids.reduce(async (message, id) => httpbis.signMessage({
            key: createSigner(`secret-${id}`, 'hmac-sha256', id),
            name: id,
            fields,
            paramValues: { expires },
        }, await message), Promise.resolve(request));
    }

    async function rejection(promise: Promise<unknown>): Promise<Error> {
        try {
            await promise;
        } catch (e) {
            return e as Error;
        }
        return expect.fail('Expected to throw');
    }

    it('returns the details of the signature', async () => {
        const expires = new Date(Math.floor(Date.now() / 1000) * 1000 + 60000);
        const [signature, ...others] = await httpbis.verifySignatures(config, await sign(['a'], ['@method', 'Content-Type', '@query-param;name="a"'], expires));
        expect(others).to.deep.equal([]);
        expect(signature.label).to.equal('a');
        expect(signature.key).to.equal(keys.a);
        // this checks that the type of the key is kept
        expect(signature.key.user).to.equal('Alice');
        expect(signature.alg).to.equal('hmac-sha256');
        expect(signature.params).to.include({ keyid: 'a', alg: 'hmac-sha256' });
        expect(signature.params.expires).to.deep.equal(expires);
        expect(signature.components).to.deep.equal([
            { name: '@method', params: {} },
            { name: 'content-type', params: {} },
            { name: '@query-param', params: { name: 'a' } },
        ]);
    });
    it('returns the components of a response that is bound to a request', async () => {
        const response: Response = { status: 200, headers: {} };
        const signed = await httpbis.signMessage({ key: createSigner('secret-a', 'hmac-sha256', 'a'), fields: ['@status', '@method;req'] }, response, request);
        const [{ components }] = await httpbis.verifySignatures(config, signed, request);
        expect(components).to.deep.equal([{ name: '@status', params: {} }, { name: '@method', params: { req: true } }]);
    });
    it('does not return components that are not verified', async () => {
        const [{ components }] = await httpbis.verifySignatures({ keyLookup: async () => ({ verify: async () => true }) }, {
            ...request,
            headers: { 'Signature-Input': 'sig=("@method" "@signature-params" "@signature-params";key="a")', 'Signature': 'sig=:AAAA:' },
        });
        expect(components).to.deep.equal([{ name: '@method', params: {} }]);
    });
    it('returns the components of a signature that does not quote their names', async () => {
        const input = '(content-type);keyid="a"';
        const signature = await createSigner('secret-a', 'hmac-sha256').sign(new TextEncoder().encode(`"content-type": text/plain\n"@signature-params": ${input}`) as Uint8Array<ArrayBuffer>);
        const signed = {
            ...request,
            headers: { ...request.headers, 'Signature-Input': `sig=${input}`, 'Signature': `sig=:${Buffer.from(signature).toString('base64')}:` },
        };
        expect(await httpbis.verifyMessage(config, signed)).to.equal(true);
        const [{ components }] = await httpbis.verifySignatures(config, signed);
        expect(components).to.deep.equal([{ name: 'content-type', params: {} }]);
    });
    it('returns the algorithm of the key, not the one that the signature says', async () => {
        const verify = async () => true;
        const alg = async (key: VerifyingKey) => {
            const signed = await httpbis.signMessage({ key: { sign: async () => new Uint8Array(1), alg: 'one' } }, request);
            const [signature] = await httpbis.verifySignatures({ keyLookup: async () => key }, signed);
            expect(signature.params.alg).to.equal('one');
            return signature.alg;
        };
        expect(await alg({ algs: ['one'], verify })).to.equal('one');
        expect(await alg({ algs: ['one', 'two'], verify })).to.equal(undefined);
        expect(await alg({ verify })).to.equal(undefined);
        expect(await alg({ algs: ['one'], verify: Object.assign(async () => true, { alg: 'two' }) })).to.equal('two');
    });
    it('returns every signature that verified and leaves out the others', async () => {
        const signatures = await httpbis.verifySignatures(config, await sign(['a', 'wrong', 'unknown', 'b', 'undecided']));
        expect(signatures.map(({ label }) => label)).to.deep.equal(['a', 'b']);
    });
    it('returns all of the signatures with `all`', async () => {
        const signatures = await httpbis.verifySignatures({ ...config, all: true }, await sign(['b', 'a']));
        expect(signatures.map(({ key }) => key.user)).to.deep.equal(['Bob', 'Alice']);
    });

    describe('when verification does not pass', () => {
        const cases: [string, string[], boolean, unknown, false | null | 'throws'][] = [
            ['there are no signatures', [], false, MissingSignatureError, null],
            ['there are no signatures, with `all`', [], true, MissingSignatureError, null],
            ['the signature does not match', ['wrong'], false, InvalidSignatureError, false],
            ['one signature does not match, with `all`', ['a', 'wrong'], true, InvalidSignatureError, false],
            ['the key is unknown', ['unknown'], false, UnknownKeyError, null],
            ['one key is unknown, with `all`', ['a', 'unknown'], true, UnknownKeyError, 'throws'],
            ['the verifier can not tell', ['undecided'], false, VerificationError, null],
            ['the verifier can not tell for one signature, with `all`', ['a', 'undecided'], true, VerificationError, null],
        ];
        cases.forEach(([name, ids, all, errorClass, expected]) => {
            it(`throws if ${name}`, async () => {
                const signed = await sign(ids);
                const error = await rejection(httpbis.verifySignatures({ ...config, all }, signed));
                expect(error.constructor).to.equal(errorClass);
                const verified = await httpbis.verifyMessage({ ...config, all }, signed).catch(() => 'throws');
                expect(verified).to.equal(expected);
            });
        });
        it('throws the same error as verifyMessage() if a signature is not acceptable', async () => {
            const signed = await sign(['a'], [], new Date(1000));
            expect(await rejection(httpbis.verifySignatures(config, signed))).to.be.instanceOf(ExpiredError);
            expect(await rejection(httpbis.verifyMessage(config, signed))).to.be.instanceOf(ExpiredError);
        });
    });
});
