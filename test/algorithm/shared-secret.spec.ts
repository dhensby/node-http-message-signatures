import { expect } from 'chai';
import { createHmac, createSecretKey, generateKeyPairSync, KeyObject } from 'crypto';
import { cavage, createSigner, createVerifier, httpbis, SignatureParameters } from '../../src';

const ERROR = 'The key for hmac-sha256 must be a shared secret, but it is a public or private key';

describe('hmac-sha256 shared secrets', () => {
    const pairs: Record<string, { privateKey: KeyObject; publicKey: KeyObject }> = {
        rsa: generateKeyPairSync('rsa', { modulusLength: 2048 }),
        ec: generateKeyPairSync('ec', { namedCurve: 'P-256' }),
        ed25519: generateKeyPairSync('ed25519'),
    };

    Object.entries(pairs).forEach(([type, { privateKey, publicKey }]) => {
        it(`rejects ${type} keys`, () => {
            const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
            const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
            for (const key of [publicKey, publicPem, Buffer.from(publicPem), ` \n${publicPem}`, privateKey, privatePem, Buffer.from(privatePem)]) {
                expect(() => createSigner(key, 'hmac-sha256')).to.throw(ERROR);
                expect(() => createVerifier(key, 'hmac-sha256')).to.throw(ERROR);
            }
        });
    });
    it('rejects PKCS#1 public keys', () => {
        const pem = pairs.rsa.publicKey.export({ type: 'pkcs1', format: 'pem' });
        expect(() => createVerifier(pem, 'hmac-sha256')).to.throw(ERROR);
    });
    it('accepts shared secrets', async () => {
        const data = Buffer.from('some random data');
        for (const secret of ['', 'secret', Buffer.from('secret'), new Uint8Array(64), createSecretKey(Buffer.from('secret'))]) {
            const signature = await createSigner(secret, 'hmac-sha256').sign(data);
            expect(signature).to.deep.equal(createHmac('sha256', secret).update(data).digest());
            expect(await createVerifier(secret, 'hmac-sha256')(data, signature)).to.equal(true);
        }
    });

    describe('when the algorithm comes from the signature', () => {
        const publicPem = pairs.rsa.publicKey.export({ type: 'spki', format: 'pem' }) as string;
        const request = { method: 'POST', url: 'https://example.com/', headers: { host: 'example.com' } };
        // what an attacker, who only has the public key, would send
        const key = {
            id: 'rsa-key',
            alg: 'hmac-sha256',
            sign: async (data: Uint8Array) => createHmac('sha256', publicPem).update(data).digest(),
        };
        const keyLookup = async ({ alg }: SignatureParameters) => ({ verify: createVerifier(publicPem, alg as string) });
        const getError = (promise: Promise<unknown>) => promise.then(() => null, (e: Error) => e.message);

        it('rejects a forged httpbis signature', async () => {
            const forged = await httpbis.signMessage({ key, fields: ['@method'] }, request);
            expect(await getError(httpbis.verifyMessage({ keyLookup }, forged))).to.equal(ERROR);
        });
        it('rejects a forged cavage signature', async () => {
            const forged = await cavage.signMessage({ key, fields: ['@request-target'] }, request);
            expect(await getError(cavage.verifyMessage({ keyLookup }, forged))).to.equal(ERROR);
        });
    });
});
