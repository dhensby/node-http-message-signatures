import { createPrivateKey, createPublicKey, createSecretKey, generateKeyPairSync, sign, verify } from 'crypto';
import { expect } from 'chai';
import { readFileSync } from 'fs';
import { join } from 'path';
import { createSigner, createVerifier, httpbis } from '../../src';

interface Vector {
    algorithm: string;
    private_key_seed_hex: string;
    public_key_base64: string;
    signature_base_base64: string;
    serialized_signature_input: string;
    deterministic_signature_base64: string;
}

const { vectors } = JSON.parse(readFileSync(join(__dirname, '../etc/httpsig-pq-vectors.json'), 'utf8')) as { vectors: Vector[] };

/**
 * The bytes that come before the raw key in the PKCS#8 (seed only) and SPKI encodings
 */
const DER_PREFIXES: Record<string, { pkcs8: string; spki: string }> = {
    'ml-dsa-44': {
        pkcs8: '3034020100300b060960864801650304031104228020',
        spki: '30820532300b06096086480165030403110382052100',
    },
    'ml-dsa-65': {
        pkcs8: '3034020100300b060960864801650304031204228020',
        spki: '308207b2300b0609608648016503040312038207a100',
    },
    'ml-dsa-87': {
        pkcs8: '3034020100300b060960864801650304031304228020',
        spki: '30820a32300b060960864801650304031303820a2100',
    },
};

function toPem(label: string, der: Buffer): string {
    return `-----BEGIN ${label}-----\n${der.toString('base64')}\n-----END ${label}-----\n`;
}

function getKeys({ algorithm, private_key_seed_hex: seed, public_key_base64: publicKey }: Vector) {
    const { pkcs8, spki } = DER_PREFIXES[algorithm];
    return {
        privateKey: toPem('PRIVATE KEY', Buffer.from(pkcs8 + seed, 'hex')),
        publicKey: toPem('PUBLIC KEY', Buffer.concat([Buffer.from(spki, 'hex'), Buffer.from(publicKey, 'base64')])),
    };
}

// decided by version, not by loading a key, so that a problem with the test keys fails the tests instead of skipping them
const [major, minor] = process.versions.node.split('.').map(Number);
const supported = major > 24 || (major === 24 && minor >= 6);

describe('ml-dsa', () => {
    vectors.forEach((vector, index) => {
        const { algorithm } = vector;
        const { privateKey, publicKey } = getKeys(vector);
        const data = Buffer.from(vector.signature_base_base64, 'base64');
        const signature = Buffer.from(vector.deterministic_signature_base64, 'base64');

        describe(algorithm, () => {
            (supported ? describe : describe.skip)('with Node.js support', () => {
                it('signs a payload', async () => {
                    const signer = createSigner(privateKey, algorithm, 'my-id');
                    const sig = await signer.sign(data);
                    expect(signer.alg).to.equal(algorithm);
                    expect(signer.id).to.equal('my-id');
                    expect(sig).to.have.length(signature.length);
                    expect(verify(null, data, publicKey, sig)).to.equal(true);
                });
                it('verifies a signature', async () => {
                    const verifier = createVerifier(publicKey, algorithm);
                    expect(verifier).to.have.property('alg', algorithm);
                    expect(await verifier(data, sign(null, data, privateKey))).to.equal(true);
                });
                it('accepts every form of key', async () => {
                    const privateKeyObject = createPrivateKey(privateKey);
                    const publicKeyObject = createPublicKey(publicKey);
                    const signers = [
                        privateKeyObject,
                        { key: privateKeyObject },
                        { key: privateKey },
                        Buffer.from(privateKey),
                    ].map((key) => createSigner(key, algorithm));
                    const verifiers = [
                        publicKeyObject,
                        { key: publicKeyObject },
                        { key: publicKey },
                        Buffer.from(publicKey),
                        privateKeyObject,
                        privateKey,
                    ].map((key) => createVerifier(key, algorithm));
                    const signatures = await Promise.all(signers.map((signer) => signer.sign(data)));
                    for (const verifier of verifiers) {
                        expect(await Promise.all(signatures.map((sig) => verifier(data, sig)))).to.deep.equal([true, true, true, true]);
                    }
                });
                it('verifies the specification example', async () => {
                    expect(await createVerifier(publicKey, algorithm)(data, signature)).to.equal(true);
                });
                it('rejects changed signatures and data', async () => {
                    const verifier = createVerifier(publicKey, algorithm);
                    const flipped = Buffer.from(signature);
                    flipped[0] ^= 1;
                    expect(await verifier(data, flipped)).to.equal(false);
                    expect(await verifier(data, signature.subarray(0, -1))).to.equal(false);
                    expect(await verifier(data, Buffer.concat([signature, Buffer.alloc(1)]))).to.equal(false);
                    expect(await verifier(Buffer.concat([data, Buffer.from('\n')]), signature)).to.equal(false);
                });
                it('verifies the specification example as an HTTP message', async () => {
                    const lines = new Map(data.toString().split('\n').map((line) => {
                        const [, name, value] = line.match(/^"([^"]+)": (.*)$/) as RegExpMatchArray;
                        return [name, value];
                    }));
                    const request = {
                        method: lines.get('@method') as string,
                        url: lines.get('@target-uri') as string,
                        headers: {
                            'host': lines.get('host') as string,
                            'date': lines.get('date') as string,
                            'signature-input': vector.serialized_signature_input.replace('Signature-Input: ', ''),
                            'signature': `sig1=:${vector.deterministic_signature_base64}:`,
                        },
                    };
                    const config = {
                        keyLookup: async () => ({ verify: createVerifier(publicKey, algorithm) }),
                        // the example was created at a fixed time
                        notAfter: new Date(1783368000 * 1000),
                    };
                    expect(await httpbis.verifyMessage(config, request)).to.equal(true);
                    expect(await httpbis.verifyMessage(config, { ...request, method: 'DELETE' })).to.equal(false);
                });
                it('is not accepted for another algorithm', () => {
                    expect(() => createSigner(privateKey, 'ed25519')).to.throw(`must be of type ed25519, but it is ${algorithm}`);
                    expect(() => createVerifier(publicKey, 'ed25519')).to.throw(`must be of type ed25519, but it is ${algorithm}`);
                });
                it('throws if the key is for another algorithm', () => {
                    const other = getKeys(vectors[(index + 1) % vectors.length]);
                    const ed25519 = generateKeyPairSync('ed25519');
                    const message = `The key for ${algorithm} must be of type ${algorithm}, but it is `;
                    expect(() => createSigner(other.privateKey, algorithm)).to.throw(`${message}ml-dsa-`);
                    expect(() => createVerifier(other.publicKey, algorithm)).to.throw(`${message}ml-dsa-`);
                    expect(() => createSigner(ed25519.privateKey, algorithm)).to.throw(`${message}ed25519`);
                    expect(() => createVerifier(ed25519.publicKey, algorithm)).to.throw(`${message}ed25519`);
                });
            });
            (supported ? describe.skip : describe)('without Node.js support', () => {
                it('throws an error that names the Node.js version needed', () => {
                    expect(() => createSigner(privateKey, algorithm)).to.throw('Node.js 24.6 or later');
                    expect(() => createVerifier(publicKey, algorithm)).to.throw('Node.js 24.6 or later');
                });
            });
            it('throws if the key is a secret', () => {
                expect(() => createSigner(createSecretKey(Buffer.from('secret')), algorithm)).to.throw('but it is secret');
            });
            it('throws if the key can not be loaded', () => {
                expect(() => createSigner('not a key', algorithm)).to.throw(`Unable to load the ${algorithm} key`)
                    .with.property('cause').that.is.an.instanceOf(Error);
                expect(() => createVerifier('not a key', algorithm)).to.throw(`Unable to load the ${algorithm} key`);
            });
        });
    });
});
