import { expect } from 'chai';
import { createSecretKey, generateKeyPairSync, KeyObject, webcrypto } from 'crypto';
import { createSigner, createVerifier } from '../../src';

interface KeyPair {
    privateKey: KeyObject;
    publicKey: KeyObject;
}

describe('key types', () => {
    const keys: Record<string, KeyPair> = {
        'rsa': generateKeyPairSync('rsa', { modulusLength: 2048 }),
        'rsa-pss': generateKeyPairSync('rsa-pss' as 'rsa', { modulusLength: 2048 }),
        'P-256': generateKeyPairSync('ec', { namedCurve: 'P-256' }),
        'P-384': generateKeyPairSync('ec', { namedCurve: 'P-384' }),
        'P-521': generateKeyPairSync('ec', { namedCurve: 'P-521' }),
        'secp256k1': generateKeyPairSync('ec', { namedCurve: 'secp256k1' }),
        'dsa': generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 256 }),
        'ed25519': generateKeyPairSync('ed25519'),
        'ed448': generateKeyPairSync('ed448'),
    };
    const accepted: Record<string, string[]> = {
        'rsa-pss-sha512': ['rsa', 'rsa-pss'],
        'rsa-v1_5-sha256': ['rsa'],
        'rsa-v1_5-sha1': ['rsa'],
        'ecdsa-p256-sha256': ['P-256'],
        'ecdsa-p384-sha384': ['P-384'],
        'ed25519': ['ed25519'],
    };
    const data = Buffer.from('some random data');

    Object.entries(accepted).forEach(([alg, names]) => {
        describe(alg, () => {
            Object.entries(keys).forEach(([name, { privateKey, publicKey }]) => {
                const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
                const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
                if (names.includes(name)) {
                    it(`accepts a key of type ${name}`, async () => {
                        for (const key of [privateKey, privatePem]) {
                            const signature = await createSigner(key, alg).sign(data);
                            for (const verifyKey of [publicKey, publicPem, privateKey, privatePem]) {
                                expect(await createVerifier(verifyKey, alg)(data, signature)).to.equal(true);
                            }
                        }
                    });
                } else {
                    it(`rejects a key of type ${name}`, () => {
                        for (const key of [privateKey, privatePem, { key: privateKey }]) {
                            expect(() => createSigner(key, alg)).to.throw(`The key for ${alg} must be`);
                        }
                        for (const key of [publicKey, publicPem, { key: publicKey }, privateKey, privatePem]) {
                            expect(() => createVerifier(key, alg)).to.throw(`The key for ${alg} must be`);
                        }
                    });
                }
            });
            it('rejects a secret key', () => {
                const secret = createSecretKey(Buffer.from('secret'));
                expect(() => createSigner(secret, alg)).to.throw('but it is secret');
                expect(() => createVerifier(secret, alg)).to.throw('but it is secret');
            });
            it('reports a key that can not be loaded when it is used', async () => {
                const signer = createSigner('not a key', alg);
                const error = await signer.sign(data).then(() => null, (e: Error) => e);
                expect(error).to.be.an.instanceOf(Error);
            });
        });
    });
    it('names the curves in the error', () => {
        expect(() => createSigner(keys['P-384'].privateKey, 'ecdsa-p256-sha256'))
            .to.throw('The key for ecdsa-p256-sha256 must be on the P-256 curve, but it is on secp384r1');
        expect(() => createVerifier(keys.secp256k1.publicKey, 'ecdsa-p384-sha384'))
            .to.throw('The key for ecdsa-p384-sha384 must be on the P-384 curve, but it is on secp256k1');
    });
    it('checks the type of a Web Crypto key', async () => {
        const { privateKey, publicKey } = await (webcrypto as unknown as { subtle: { generateKey(...args: unknown[]): Promise<KeyPair> } })
            .subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
        expect(() => createSigner(privateKey, 'ed25519')).to.throw('must be of type ed25519, but it is ec');
        expect(() => createVerifier(publicKey, 'ed25519')).to.throw('must be of type ed25519, but it is ec');
        const signature = await createSigner(privateKey, 'ecdsa-p256-sha256').sign(data);
        expect(await createVerifier(publicKey, 'ecdsa-p256-sha256')(data, signature)).to.equal(true);
    });
});
