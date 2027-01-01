import { expect } from 'chai';
import { generateKeyPairSync, KeyObject, webcrypto } from 'crypto';
import { createSigner, createVerifier, createWebCryptoSigner, createWebCryptoVerifier, httpbis, Request, UnknownAlgorithmError, WebCryptoKey, WebCryptoSubtle } from '../../src';

const { subtle } = webcrypto as unknown as { subtle: WebCryptoSubtle };

// the types for older Node.js versions don't have every algorithm
type ImportKey = (format: string, data: unknown, algorithm: unknown, extractable: boolean, usages: string[]) => Promise<WebCryptoKey>;
const importKey: ImportKey = (...args) => (webcrypto as unknown as { subtle: { importKey: ImportKey } }).subtle.importKey(...args);

describe('Web Crypto', () => {
    const data = new TextEncoder().encode('some data') as Uint8Array<ArrayBuffer>;
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const importPair = async ({ privateKey, publicKey }: { privateKey: KeyObject; publicKey: KeyObject }, algorithm: unknown) => ({
        node: [privateKey, publicKey] as const,
        web: [
            await importKey('pkcs8', privateKey.export({ format: 'der', type: 'pkcs8' }), algorithm, false, ['sign']),
            await importKey('spki', publicKey.export({ format: 'der', type: 'spki' }), algorithm, false, ['verify']),
        ] as const,
    });
    const keys: Record<string, () => Promise<{ node: readonly [KeyObject | string, KeyObject | string]; web: readonly [WebCryptoKey, WebCryptoKey] }>> = {
        'ed25519': () => importPair(generateKeyPairSync('ed25519'), { name: 'Ed25519' }),
        'ecdsa-p256-sha256': () => importPair(generateKeyPairSync('ec', { namedCurve: 'P-256' }), { name: 'ECDSA', namedCurve: 'P-256' }),
        'ecdsa-p384-sha384': () => importPair(generateKeyPairSync('ec', { namedCurve: 'P-384' }), { name: 'ECDSA', namedCurve: 'P-384' }),
        'rsa-pss-sha512': () => importPair(rsa, { name: 'RSA-PSS', hash: 'SHA-512' }),
        'rsa-v1_5-sha256': () => importPair(rsa, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }),
        'hmac-sha256': async () => {
            const key = await importKey('raw', Buffer.from('secret'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
            return { node: ['secret', 'secret'], web: [key, key] };
        },
    };

    // decided by version, so that the tests fail, and are not skipped, if there is a problem with the keys
    const [major, minor] = process.versions.node.split('.').map(Number);
    if (major > 24 || (major === 24 && minor >= 7)) {
        ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].forEach((name) => {
            keys[name.toLowerCase()] = () => importPair(generateKeyPairSync(name.toLowerCase() as 'ed25519'), { name });
        });
    }

    Object.entries(keys).forEach(([alg, createKeys]) => {
        it(`signs and verifies ${alg} in the same way as Node.js crypto`, async () => {
            const { node, web } = await createKeys();
            const signer = createWebCryptoSigner(web[0], { id: 'key', subtle });
            const verifier = createWebCryptoVerifier(web[1], { subtle });
            expect(signer).to.include({ id: 'key', alg });
            expect(verifier).to.have.property('alg', alg);
            const signature = new Uint8Array(await signer.sign(data));
            expect(await createVerifier(node[1], alg)(data, signature)).to.equal(true);
            const nodeSignature = new Uint8Array(await createSigner(node[0], alg).sign(data));
            expect(await verifier(data, nodeSignature)).to.equal(true);
            nodeSignature[0] ^= 1;
            expect(await verifier(data, nodeSignature)).to.equal(false);
        });
    });
    it('signs and verifies a message', async () => {
        const { web } = await keys['ecdsa-p256-sha256']();
        const request: Request = { method: 'GET', url: 'https://example.com/', headers: {} };
        const signed = await httpbis.signMessage({ key: createWebCryptoSigner(web[0], { subtle }), fields: ['@method'] }, request);
        const verify = createWebCryptoVerifier(web[1], { subtle });
        expect(await httpbis.verifyMessage({ keyLookup: async () => ({ verify }) }, signed)).to.equal(true);
        expect(await httpbis.verifyMessage({ keyLookup: async () => ({ verify }) }, { ...signed, method: 'POST' })).to.equal(false);
    });
    it('throws for keys that have no signature algorithm', async () => {
        const { publicKey, privateKey } = rsa;
        const { web } = await importPair({ publicKey, privateKey }, { name: 'RSA-PSS', hash: 'SHA-256' });
        expect(() => createWebCryptoSigner(web[0], { subtle })).to.throw(UnknownAlgorithmError, 'RSA-PSS');
        expect(() => createWebCryptoVerifier(web[1], { subtle })).to.throw(UnknownAlgorithmError, 'RSA-PSS');
    });
    it('throws for keys with the wrong usage', async () => {
        const { web } = await keys['ecdsa-p256-sha256']();
        expect(() => createWebCryptoSigner(web[1], { subtle })).to.throw('The public key does not have the "sign" usage');
        expect(() => createWebCryptoVerifier(web[0], { subtle })).to.throw('The private key does not have the "verify" usage');
    });
    describe('without the subtle option', () => {
        const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
        afterEach(() => {
            delete (globalThis as { crypto?: unknown }).crypto;
            if (original) {
                Object.defineProperty(globalThis, 'crypto', original);
            }
        });
        it('uses the global Web Crypto', async () => {
            Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
            const { web } = await keys['hmac-sha256']();
            const signature = new Uint8Array(await createWebCryptoSigner(web[0]).sign(data));
            expect(await createWebCryptoVerifier(web[1])(data, signature)).to.equal(true);
        });
        it('throws if there is no global Web Crypto', async () => {
            Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
            const { web } = await keys['hmac-sha256']();
            expect(() => createWebCryptoSigner(web[0])).to.throw('`subtle` option is required');
        });
    });
});
