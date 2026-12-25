import * as cavage from '../../src/cavage';
import { MalformedSignatureError, Request, Response, SigningKey, createSigner, createVerifier } from '../../src';
import { generateKeyPairSync } from 'crypto';
import { base64, utf8 } from '../bytes';
import { expect } from 'chai';
import { describe } from 'mocha';
import * as MockDate from 'mockdate';
import { stub } from 'sinon';

describe('cavage', () => {
    // test the spec as per https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures#section-2.2
    describe('.deriveComponent', () => {
        describe('unbound components', () => {
            it('derives @request-target', () => {
                const req: Request = {
                    method: 'POST',
                    url: 'https://www.example.com/path?param=value',
                    headers: {
                        Host: 'www.example.com',
                    },
                };
                expect(cavage.deriveComponent('@request-target', req)).to.deep.equal([
                    'post /path?param=value',
                ]);
            });
        });
    });
    describe('.extractHeader', () => {
        describe('raw headers', () => {
            const request: Request = {
                method: 'POST',
                url: 'https://www.example.com/',
                headers: {
                    'Host': 'www.example.com',
                    'Date': 'Tue, 20 Apr 2021 02:07:56 GMT',
                    'X-OWS-Header': '  Leading and trailing whitespace.  ',
                    'X-Obs-Fold-Header': 'Obsolete\n    line folding.',
                    'Cache-Control': ['max-age=60', '   must-revalidate'],
                    'Example-Dict': ' a=1,    b=2;x=1;y=2,   c=(a   b   c)',
                    'X-Empty-Header': '',
                },
            };
            it('parses raw fields', () => {
                expect(cavage.extractHeader('host', request)).to.deep.equal(['www.example.com']);
                expect(cavage.extractHeader('date', request)).to.deep.equal(['Tue, 20 Apr 2021 02:07:56 GMT']);
                expect(cavage.extractHeader('X-OWS-Header', request)).to.deep.equal(['Leading and trailing whitespace.']);
                expect(cavage.extractHeader('x-obs-fold-header', request)).to.deep.equal(['Obsolete line folding.']);
                expect(cavage.extractHeader('cache-control', request)).to.deep.equal(['max-age=60, must-revalidate']);
                expect(cavage.extractHeader('example-dict', request)).to.deep.equal(['a=1,    b=2;x=1;y=2,   c=(a   b   c)']);
                expect(cavage.extractHeader('x-empty-header', request)).to.deep.equal(['']);
            });
        });
    });
    describe('.createSignatureBase', () => {
        describe('header fields', () => {
            const request: Request = {
                method: 'POST',
                url: 'https://www.example.com/',
                headers: {
                    'Host': 'www.example.com',
                    'Date': 'Tue, 20 Apr 2021 02:07:56 GMT',
                    'X-OWS-Header': '  Leading and trailing whitespace.  ',
                    'X-Obs-Fold-Header': 'Obsolete\n    line folding.',
                    'Cache-Control': ['max-age=60', '   must-revalidate'],
                    'Example-Dict': ' a=1,    b=2;x=1;y=2,   c=(a   b   c)',
                    'X-Empty-Header': '',
                },
            };
            it('creates a signature base from raw headers', () => {
                expect(cavage.createSignatureBase([
                    'host',
                    'date',
                    'x-ows-header',
                    'x-obs-fold-header',
                    'cache-control',
                    'example-dict',
                ], request, new Map())).to.deep.equal([
                    ['host', ['www.example.com']],
                    ['date', ['Tue, 20 Apr 2021 02:07:56 GMT']],
                    ['x-ows-header', ['Leading and trailing whitespace.']],
                    ['x-obs-fold-header', ['Obsolete line folding.']],
                    ['cache-control', ['max-age=60, must-revalidate']],
                    ['example-dict', ['a=1,    b=2;x=1;y=2,   c=(a   b   c)']],
                ]);
            });
            it('extracts an empty header', () => {
                expect(cavage.createSignatureBase([
                    'X-Empty-Header',
                ], request, new Map())).to.deep.equal([
                    ['x-empty-header', ['']],
                ]);
            });
        });
        describe('derived components', () => {
            const request: Request = {
                method: 'post',
                url: 'https://www.example.com/path?param=value',
                headers: {
                    Host: 'www.example.com',
                },
            };
            it('derives @request-target', () => {
                expect(cavage.createSignatureBase(['@request-target'], request, new Map())).to.deep.equal([
                    ['(request-target)', ['post /path?param=value']],
                ]);
            });
        });
        describe('full example', () => {
            const request: Request = {
                method: 'post',
                url: 'https://example.com/foo?param=Value&Pet=dog',
                headers: {
                    'Host': 'example.com',
                    'Date': 'Tue, 20 Apr 2021 02:07:55 GMT',
                    'Content-Type': 'application/json',
                    'Content-Digest': 'sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:',
                    'Content-Length': '18',
                },
            };
            it('produces a signature base for a request', () => {
                expect(cavage.createSignatureBase([
                    '@request-target',
                    'content-digest',
                    'content-length',
                    'content-type',
                ], request, new Map())).to.deep.equal([
                    ['(request-target)', ['post /foo?param=Value&Pet=dog']],
                    ['content-digest', ['sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:']],
                    ['content-length', ['18']],
                    ['content-type', ['application/json']],
                ]);
            });
        });
    });
    describe('.formatSignatureBase', () => {
        it('derives @request-target', () => {
            expect(cavage.formatSignatureBase([
                ['@request-target', ['post /path?param=value']],
            ])).to.equal('(request-target): post /path?param=value');
        });
        it('formats many headers', () => {
            expect(cavage.formatSignatureBase([
                ['host', ['www.example.com']],
                ['date', ['Tue, 20 Apr 2021 02:07:56 GMT']],
                ['x-ows-header', ['Leading and trailing whitespace.']],
                ['x-obs-fold-header', ['Obsolete line folding.']],
                ['cache-control', ['max-age=60, must-revalidate']],
                ['example-dict', ['a=1,    b=2;x=1;y=2,   c=(a   b   c)']],
                ['x-empty-header', ['']],
            ])).to.equal('host: www.example.com\n' +
                'date: Tue, 20 Apr 2021 02:07:56 GMT\n' +
                'x-ows-header: Leading and trailing whitespace.\n' +
                'x-obs-fold-header: Obsolete line folding.\n' +
                'cache-control: max-age=60, must-revalidate\n' +
                'example-dict: a=1,    b=2;x=1;y=2,   c=(a   b   c)\n' +
                'x-empty-header: ');
        });
    });
    describe('.createSigningParameters', () => {
        before('mock date', () => {
            MockDate.set(new Date('2022-09-27 08:34:12 GMT'));
        });
        after('reset date', () => {
            MockDate.reset();
        });
        describe('default params', () => {
            it('creates a set of default parameters', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        id: '123',
                        sign: () => Promise.resolve(utf8('')),
                        alg: 'rsa123',
                    },
                }).entries())).to.deep.equal([
                    ['keyid', '123'],
                    ['alg', 'rsa123'],
                    ['created', 1664267652],
                    ['expires', 1664267952],
                ]);
            });
            it('omits created if null passed', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        id: '123',
                        sign: () => Promise.resolve(utf8('')),
                        alg: 'rsa123',
                    },
                    paramValues: { created: null },
                } ).entries())).to.deep.equal([
                    ['keyid', '123'],
                    ['alg', 'rsa123'],
                ]);
            });
            it('uses a custom expires if passed', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        id: '123',
                        sign: () => Promise.resolve(utf8('')),
                        alg: 'rsa123',
                    },
                    paramValues: { expires: new Date(Date.now() + 600000) },
                }).entries())).to.deep.equal([
                    ['keyid', '123'],
                    ['alg', 'rsa123'],
                    ['created', 1664267652],
                    ['expires', 1664268252],
                ]);
            });
            it('overrides the keyid', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        id: '123',
                        sign: () => Promise.resolve(utf8('')),
                        alg: 'rsa123',
                    },
                    paramValues: { keyid: '321' },
                }).entries())).to.deep.equal([
                    ['keyid', '321'],
                    ['alg', 'rsa123'],
                    ['created', 1664267652],
                    ['expires', 1664267952],
                ]);
            });
            it('overrides the alg', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        id: '123',
                        sign: () => Promise.resolve(utf8('')),
                        alg: 'rsa123',
                    },
                    paramValues: { alg: 'rsa321' },
                }).entries())).to.deep.equal([
                    ['keyid', '123'],
                    ['alg', 'rsa321'],
                    ['created', 1664267652],
                    ['expires', 1664267952],
                ]);
            });
            it('handles missing alg', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        id: '123',
                        sign: () => Promise.resolve(utf8('')),
                    },
                }).entries())).to.deep.equal([
                    ['keyid', '123'],
                    ['created', 1664267652],
                    ['expires', 1664267952],
                ]);
            });
            it('handles missing keyid', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        sign: () => Promise.resolve(utf8('')),
                    },
                }).entries())).to.deep.equal([
                    ['created', 1664267652],
                    ['expires', 1664267952],
                ]);
            });
            it('returns nothing if no data', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        sign: () => Promise.resolve(utf8('')),
                    },
                    paramValues: { created: null },
                }).entries())).to.deep.equal([]);
            });
        });
        describe('specified params', () => {
            it('returns specified params', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        id: '123',
                        alg: 'rsa',
                        sign: () => Promise.resolve(utf8('')),
                    },
                    params: ['created', 'keyid', 'alg'],
                }).entries())).to.deep.equal([
                    ['created', 1664267652],
                    ['keyid', '123'],
                    ['alg', 'rsa'],
                ]);
            });
            it('returns arbitrary params', () => {
                expect(Array.from(cavage.createSigningParameters({
                    key: {
                        id: '123',
                        alg: 'rsa',
                        sign: () => Promise.resolve(utf8('')),
                    },
                    params: ['created', 'keyid', 'alg', 'custom'],
                    paramValues: { custom: 'value' },
                }).entries())).to.deep.equal([
                    ['created', 1664267652],
                    ['keyid', '123'],
                    ['alg', 'rsa'],
                    ['custom', 'value'],
                ]);
            });
        });
    });
    describe('.signMessage', () => {
        describe('requests', () => {
            const request: Request = {
                method: 'post',
                url: 'https://example.org/foo',
                headers: {
                    'Host': 'example.org',
                    'Date': 'Tue, 07 Jun 2014 20:51:35 GMT',
                    'Content-Type': 'application/json',
                    'Digest': 'SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=',
                    'Content-Length': '18',
                },
            };
            let signer: SigningKey;
            beforeEach('stub signer', () => {
                signer = {
                    sign: stub().resolves(utf8('a fake signature')),
                };
            });
            it('signs a request', async () => {
                const signed = await cavage.signMessage({
                    key: signer,
                    params: [
                        'keyid',
                        'alg',
                        'created',
                        'expires',
                    ],
                    fields: [
                        '@request-target',
                        '@created',
                        '@expires',
                        'host',
                        'digest',
                        'content-length',
                    ],
                    paramValues: {
                        keyid: 'rsa-key-1',
                        alg: 'hs2019',
                        created: new Date(1402170695 * 1000),
                        expires: new Date(1402170995 * 1000),
                    },
                }, request);
                expect(signed.headers).to.deep.equal({
                    'Host': 'example.org',
                    'Date': 'Tue, 07 Jun 2014 20:51:35 GMT',
                    'Content-Type': 'application/json',
                    'Digest': 'SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=',
                    'Content-Length': '18',
                    'Signature': 'keyId="rsa-key-1",algorithm="hs2019",created=1402170695,expires=1402170995,headers="(request-target) (created) (expires) host digest content-length",signature="YSBmYWtlIHNpZ25hdHVyZQ=="',
                });
                expect(signer.sign).to.have.been.calledOnceWithExactly(utf8(
                    '(request-target): post /foo\n' +
                    '(created): 1402170695\n' +
                    '(expires): 1402170995\n' +
                    'host: example.org\n' +
                    'digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=\n' +
                    'content-length: 18',
                ));
            });
            it('encodes a signature that is a plain Uint8Array', async () => {
                // a view into a larger buffer, only the viewed bytes are the signature
                const signature = new Uint8Array([0, 1, 2, 255, 0]).subarray(1, 4);
                const signed = await cavage.signMessage({
                    key: { sign: stub().resolves(signature) },
                    fields: ['host'],
                    params: [],
                }, request);
                expect(signed.headers).to.have.property('Signature', 'headers="host",signature="AQL/"');
            });
        });
        describe('responses', () => {
            const response: Response = {
                status: 503,
                headers: {
                    'Date': 'Tue, 20 Apr 2021 02:07:56 GMT',
                    'Content-Type': 'application/json',
                    'Content-Length': '62',
                },
            };
            let signer: SigningKey;
            beforeEach('stub signer', () => {
                signer = {
                    sign: stub().resolves(utf8('a fake signature')),
                };
            });
            it('signs a response', async () => {
                const signed = await cavage.signMessage({
                    key: signer,
                    fields: ['content-length', 'content-type'],
                    params: ['created', 'keyid'],
                    paramValues: {
                        created: new Date(1618884479 * 1000),
                        keyid: 'test-key-ecc-p256',
                    },
                }, response);
                expect(signed.headers).to.deep.equal({
                    'Date': 'Tue, 20 Apr 2021 02:07:56 GMT',
                    'Content-Type': 'application/json',
                    'Content-Length': '62',
                    'Signature': 'created=1618884479,keyId="test-key-ecc-p256",headers="content-length content-type",signature="YSBmYWtlIHNpZ25hdHVyZQ=="',
                });
                expect(signer.sign).to.have.been.calledOnceWithExactly(utf8(
                    'content-length: 62\n' +
                    'content-type: application/json',
                ));
            });
        });
    });
    describe('.verifyMessage', () => {
        describe('requests', () => {
            const request: Request = {
                method: 'post',
                url: 'https://example.com/foo?param=value&pet=dog',
                headers: {
                    'Host': 'example.com',
                    'Date': 'Tue, 07 Jun 2014 20:51:35 GMT',
                    'Content-Type': 'application/json',
                    'Digest': 'SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=',
                    'Content-Length': '18',
                    'Signature': 'keyId="test-key-a", algorithm="hs2019", created=1402170695, headers="(request-target) (created) host date content-type digest content-length", signature="KXUj1H3ZOhv3Nk4xlRLTn4bOMlMOmFiud3VXrMa9MaLCxnVmrqOX5BulRvB65YW/wQp0oT/nNQpXgOYeY8ovmHlpkRyz5buNDqoOpRsCpLGxsIJ9cX8XVsM9jy+Q1+RIlD9wfWoPHhqhoXt35ZkasuIDPF/AETuObs9QydlsqONwbK+TdQguDK/8Va1Pocl6wK1uLwqcXlxhPEb55EmdYB9pddDyHTADING7K4qMwof2mC3t8Pb0yoLZoZX5a4Or4FrCCKK/9BHAhq/RsVk0dTENMbTB4i7cHvKQu+o9xuYWuxyvBa0Z6NdOb0di70cdrSDEsL5Gz7LBY5J2N9KdGg=="',
                },
            };
            it('verifies a request', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, request);
                expect(valid).to.equal(true);
                expect(keyLookup).to.have.callCount(1);
                expect(verifierStub).to.have.callCount(1);
                expect(verifierStub).to.have.been.calledOnceWithExactly(
                    utf8(
                        '(request-target): post /foo?param=value&pet=dog\n' +
                        '(created): 1402170695\n' +
                        'host: example.com\n' +
                        'date: Tue, 07 Jun 2014 20:51:35 GMT\n' +
                        'content-type: application/json\n' +
                        'digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=\n' +
                        'content-length: 18',
                    ),
                    base64('KXUj1H3ZOhv3Nk4xlRLTn4bOMlMOmFiud3VXrMa9MaLCxnVmrqOX5BulRvB65YW/wQp0oT/nNQpXgOYeY8ovmHlpkRyz5buNDqoOpRsCpLGxsIJ9cX8XVsM9jy+Q1+RIlD9wfWoPHhqhoXt35ZkasuIDPF/AETuObs9QydlsqONwbK+TdQguDK/8Va1Pocl6wK1uLwqcXlxhPEb55EmdYB9pddDyHTADING7K4qMwof2mC3t8Pb0yoLZoZX5a4Or4FrCCKK/9BHAhq/RsVk0dTENMbTB4i7cHvKQu+o9xuYWuxyvBa0Z6NdOb0di70cdrSDEsL5Gz7LBY5J2N9KdGg=='),
                    {
                        created: new Date(1402170695 * 1000),
                        keyid: 'test-key-a',
                        alg: 'rsa-pss-sha512',
                    },
                );
            });
        });
        describe('key algorithms', () => {
            const makeRequest = (algorithm?: string | string[]): Request => ({
                method: 'post',
                url: 'https://example.com/foo',
                headers: {
                    Host: 'example.com',
                    Signature: [
                        'keyId="test-key-a"',
                        ...([] as string[]).concat(algorithm ?? []),
                        'created=1402170695',
                        'headers="(created)"',
                        'signature="YSBmYWtlIHNpZ25hdHVyZQ=="',
                    ].join(', '),
                },
            });
            it('verifies an algorithm that the key allows', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub, algs: ['rsa-v1_5-sha256'] } : null);
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest('algorithm="rsa-sha256"'));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
                expect(verifierStub.firstCall.args[2]).to.have.property('alg', 'rsa-v1_5-sha256');
            });
            it('rejects an algorithm that the key does not allow', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub, algs: ['rsa-v1_5-sha256'] } : null);
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest('algorithm="hmac-sha256"'));
                expect(valid).to.equal(false);
                expect(keyLookup).to.have.callCount(1);
                expect(verifierStub).to.have.callCount(0);
            });
            it('does not restrict a key without algs', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest('algorithm="hmac-sha256"'));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
                expect(verifierStub.firstCall.args[2]).to.have.property('alg', 'hmac-sha256');
            });
            it('does not restrict a signature without an algorithm', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub, algs: ['ed25519'] } : null);
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest());
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
                expect(verifierStub.firstCall.args[2]).to.not.have.property('alg');
            });
            it('does not check hs2019 against the key algs', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub, algs: ['ed25519'] } : null);
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest('algorithm="hs2019"'));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
            it('checks the algorithm that is passed to the verifier when it is repeated', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub, algs: ['ed25519'] } : null);
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest(['algorithm="hs2019"', 'Algorithm="hmac-sha256"']));
                expect(valid).to.equal(false);
                expect(verifierStub).to.have.callCount(0);
            });
            [
                ['alg="hmac-sha256"'],
                ['algorithm="rsa-sha256"', 'alg="hmac-sha256"'],
                ['algorithm="hs2019"', 'alg="hmac-sha256"'],
            ].forEach((algParams) => {
                it(`checks a literal alg parameter (${algParams.join(', ')})`, async () => {
                    const verifierStub = stub().resolves(true);
                    const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub, algs: ['rsa-v1_5-sha256'] } : null);
                    const valid = await cavage.verifyMessage({
                        keyLookup,
                    }, makeRequest(algParams));
                    expect(valid).to.equal(false);
                    expect(verifierStub).to.have.callCount(0);
                });
            });
        });
        describe('responses', () => {
            const response: Response = {
                status: 200,
                headers: {
                    'Date': 'Tue, 07 Jun 2014 20:51:35 GMT',
                    'Content-Type': 'application/json',
                    'Digest': 'SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=',
                    'Content-Length': '18',
                    'Signature': 'keyId="test-key-a", algorithm="hs2019", created=1402170695, headers="(created) date content-type digest content-length", signature="KXUj1H3ZOhv3Nk4xlRLTn4bOMlMOmFiud3VXrMa9MaLCxnVmrqOX5BulRvB65YW/wQp0oT/nNQpXgOYeY8ovmHlpkRyz5buNDqoOpRsCpLGxsIJ9cX8XVsM9jy+Q1+RIlD9wfWoPHhqhoXt35ZkasuIDPF/AETuObs9QydlsqONwbK+TdQguDK/8Va1Pocl6wK1uLwqcXlxhPEb55EmdYB9pddDyHTADING7K4qMwof2mC3t8Pb0yoLZoZX5a4Or4FrCCKK/9BHAhq/RsVk0dTENMbTB4i7cHvKQu+o9xuYWuxyvBa0Z6NdOb0di70cdrSDEsL5Gz7LBY5J2N9KdGg=="',
                },
            };
            it('verifies a response', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                const result = await cavage.verifyMessage({
                    keyLookup,
                }, response);
                expect(result).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
                expect(verifierStub).to.have.been.calledOnceWithExactly(
                    utf8(
                        '(created): 1402170695\n' +
                        'date: Tue, 07 Jun 2014 20:51:35 GMT\n' +
                        'content-type: application/json\n' +
                        'digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=\n' +
                        'content-length: 18',
                    ),
                    base64('KXUj1H3ZOhv3Nk4xlRLTn4bOMlMOmFiud3VXrMa9MaLCxnVmrqOX5BulRvB65YW/wQp0oT/nNQpXgOYeY8ovmHlpkRyz5buNDqoOpRsCpLGxsIJ9cX8XVsM9jy+Q1+RIlD9wfWoPHhqhoXt35ZkasuIDPF/AETuObs9QydlsqONwbK+TdQguDK/8Va1Pocl6wK1uLwqcXlxhPEb55EmdYB9pddDyHTADING7K4qMwof2mC3t8Pb0yoLZoZX5a4Or4FrCCKK/9BHAhq/RsVk0dTENMbTB4i7cHvKQu+o9xuYWuxyvBa0Z6NdOb0di70cdrSDEsL5Gz7LBY5J2N9KdGg=='),
                    {
                        created: new Date(1402170695 * 1000),
                        keyid: 'test-key-a',
                        alg: 'rsa-pss-sha512',
                    },
                );
            });
        });
        describe('required params and fields', () => {
            // now === 1664267652
            beforeEach(() => {
                MockDate.set(new Date('2022-09-27 08:34:12 GMT'));
            });
            afterEach(() => {
                MockDate.reset();
            });
            const request: Request = {
                method: 'post',
                url: 'https://example.com/foo',
                headers: {
                    'Host': 'example.com',
                    'Content-Type': 'application/json',
                    'Content-Digest': 'sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:',
                    'Signature': 'keyId="test-key-a", algorithm="hs2019", created=1664267652, headers="(request-target) (created) content-digest", signature="YSBmYWtlIHNpZ25hdHVyZQ=="',
                },
            };
            describe('requiredParams', () => {
                it('accepts a signature that has the required params', async () => {
                    const verifierStub = stub().resolves(true);
                    const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                    const valid = await cavage.verifyMessage({
                        keyLookup,
                        requiredParams: ['keyid', 'alg', 'created'],
                    }, request);
                    expect(valid).to.equal(true);
                    expect(verifierStub).to.have.callCount(1);
                });
                it('rejects a signature that is missing a required param', async () => {
                    const verifierStub = stub().resolves(true);
                    const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                    const valid = await cavage.verifyMessage({
                        keyLookup,
                        requiredParams: ['created', 'expires'],
                    }, request);
                    expect(valid).to.equal(false);
                    expect(keyLookup).to.have.callCount(0);
                    expect(verifierStub).to.have.callCount(0);
                });
                // the created and expires checks only read lower case names, so other cases must not satisfy the requirement
                [
                    { param: 'expires', signatureParam: 'Expires=1664267651' },
                    { param: 'created', signatureParam: 'Created=1664267653' },
                ].forEach(({ param, signatureParam }) => {
                    it(`rejects a signature where the required ${param} param has a different case`, async () => {
                        const verifierStub = stub().resolves(true);
                        const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                        const valid = await cavage.verifyMessage({
                            keyLookup,
                            requiredParams: [param],
                        }, {
                            ...request,
                            headers: {
                                ...request.headers,
                                Signature: `keyId="test-key-a", algorithm="hs2019", ${signatureParam}, headers="host", signature="YSBmYWtlIHNpZ25hdHVyZQ=="`,
                            },
                        });
                        expect(valid).to.equal(false);
                        expect(keyLookup).to.have.callCount(0);
                        expect(verifierStub).to.have.callCount(0);
                    });
                });
            });
            describe('requiredFields', () => {
                it('accepts a signature that has the required fields', async () => {
                    const verifierStub = stub().resolves(true);
                    const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                    const valid = await cavage.verifyMessage({
                        keyLookup,
                        requiredFields: ['@request-target', '@created', 'Content-Digest'],
                    }, request);
                    expect(valid).to.equal(true);
                    expect(verifierStub).to.have.callCount(1);
                });
                it('rejects a signature that is missing a required field', async () => {
                    const verifierStub = stub().resolves(true);
                    const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                    // content-type is in the message, but it is not signed
                    const valid = await cavage.verifyMessage({
                        keyLookup,
                        requiredFields: ['content-digest', 'content-type'],
                    }, request);
                    expect(valid).to.equal(false);
                    expect(keyLookup).to.have.callCount(0);
                    expect(verifierStub).to.have.callCount(0);
                });
            });
        });
        describe('unsigned created and expires', () => {
            // now === 1664267652
            beforeEach(() => {
                MockDate.set(new Date('2022-09-27 08:34:12 GMT'));
            });
            afterEach(() => {
                MockDate.reset();
            });
            const { privateKey, publicKey } = generateKeyPairSync('ed25519');
            const key = createSigner(privateKey, 'ed25519', 'test-key-a');
            const keyLookup = async () => ({ verify: createVerifier(publicKey, 'ed25519') });
            const request: Request = {
                method: 'post',
                url: 'https://example.com/foo',
                headers: { Host: 'example.com' },
            };
            const replaceInSignature = (message: Request, from: RegExp, to: string): Request => ({
                ...message,
                headers: {
                    ...message.headers,
                    Signature: (message.headers.Signature as string).replace(from, to),
                },
            });
            it('signs expires by default', async () => {
                const signed = await cavage.signMessage({ key }, request);
                expect(signed.headers.Signature).to.include('headers="(created) (expires)"');
                expect(await cavage.verifyMessage({ keyLookup, requiredParams: ['created', 'expires'] }, signed)).to.equal(true);
                // move the clock past the expiry
                MockDate.set(new Date('2022-09-27 08:44:12 GMT'));
                expect(await cavage.verifyMessage({ keyLookup }, signed)).to.equal(false);
                expect(await cavage.verifyMessage({ keyLookup }, replaceInSignature(signed, /expires=\d+/, 'expires=9999999999'))).to.equal(false);
                expect(await cavage.verifyMessage({ keyLookup }, replaceInSignature(signed, /expires=\d+,/, ''))).to.equal(false);
            });
            it('signs only created if there is no expires parameter', async () => {
                const signed = await cavage.signMessage({ key, params: ['keyid', 'alg', 'created'] }, request);
                expect(signed.headers.Signature).to.include('headers="(created)"');
                expect(await cavage.verifyMessage({ keyLookup }, signed)).to.equal(true);
            });
            it('does not accept an unsigned expires as a required param', async () => {
                const signed = await cavage.signMessage({ key, fields: ['@request-target', '@created', 'host'] }, request);
                expect(await cavage.verifyMessage({ keyLookup }, signed)).to.equal(true);
                const config = { keyLookup, requiredParams: ['created', 'expires'] };
                expect(await cavage.verifyMessage(config, signed)).to.equal(false);
                expect(await cavage.verifyMessage(config, replaceInSignature(signed, /expires=\d+/, 'expires=9999999999'))).to.equal(false);
            });
            it('does not accept an unsigned created as a required param', async () => {
                const signed = await cavage.signMessage({ key, fields: ['@request-target', 'host'] }, request);
                expect(await cavage.verifyMessage({ keyLookup, requiredParams: ['created'] }, signed)).to.equal(false);
            });
        });
        describe('expires', () => {
            // now === 1664267652
            beforeEach(() => {
                MockDate.set(new Date('2022-09-27 08:34:12 GMT'));
            });
            afterEach(() => {
                MockDate.reset();
            });
            const makeRequest = (expires: number): Request => ({
                method: 'post',
                url: 'https://example.com/foo',
                headers: {
                    Host: 'example.com',
                    Signature: `keyId="test-key-a", algorithm="hs2019", created=1664267652, expires=${expires}, headers="(created) (expires)", signature="YSBmYWtlIHNpZ25hdHVyZQ=="`,
                },
            });
            it('rejects an expired signature', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // expires one second before now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest(1664267651));
                expect(valid).to.equal(false);
                expect(verifierStub).to.have.callCount(0);
            });
            it('accepts a signature that has not yet expired', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // expires one second after now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest(1664267653));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
            it('honours tolerance when checking expiry', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // expired two seconds ago, but a five second tolerance keeps it valid
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    tolerance: 5,
                }, makeRequest(1664267650));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
        });
        describe('maxAge', () => {
            // now === 1664267652
            beforeEach(() => {
                MockDate.set(new Date('2022-09-27 08:34:12 GMT'));
            });
            afterEach(() => {
                MockDate.reset();
            });
            const makeRequest = (created: number): Request => ({
                method: 'post',
                url: 'https://example.com/foo',
                headers: {
                    Host: 'example.com',
                    Signature: `keyId="test-key-a", algorithm="hs2019", created=${created}, headers="(created)", signature="YSBmYWtlIHNpZ25hdHVyZQ=="`,
                },
            });
            const makeRequestWithDate = (signature: string, date: string): Request => ({
                method: 'post',
                url: 'https://example.com/foo',
                headers: {
                    Host: 'example.com',
                    Date: date,
                    Signature: signature,
                },
            });
            it('rejects a signature whose signed date header is older than maxAge', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // date is 301 seconds before now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                }, makeRequestWithDate('keyId="test-key-a", algorithm="rsa-sha256", headers="host date", signature="YSBmYWtlIHNpZ25hdHVyZQ=="', 'Tue, 27 Sep 2022 08:29:11 GMT'));
                expect(valid).to.equal(false);
                expect(verifierStub).to.have.callCount(0);
            });
            it('accepts a signature whose signed date header is within maxAge', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // date is 299 seconds before now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                }, makeRequestWithDate('keyId="test-key-a", algorithm="rsa-sha256", headers="host date", signature="YSBmYWtlIHNpZ25hdHVyZQ=="', 'Tue, 27 Sep 2022 08:29:13 GMT'));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
            it('uses the signed created time before the signed date header', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // created is 301 seconds before now, date is now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                }, makeRequestWithDate('keyId="test-key-a", algorithm="hs2019", created=1664267351, headers="(created) date", signature="YSBmYWtlIHNpZ25hdHVyZQ=="', 'Tue, 27 Sep 2022 08:34:12 GMT'));
                expect(valid).to.equal(false);
                expect(verifierStub).to.have.callCount(0);
            });
            it('does not check the age if the signature signs neither the created time nor the date header', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // created and date are 1000 seconds before now, but neither is signed so they are not used
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                }, makeRequestWithDate('keyId="test-key-a", algorithm="hs2019", created=1664266652, headers="host", signature="YSBmYWtlIHNpZ25hdHVyZQ=="', 'Tue, 27 Sep 2022 08:17:32 GMT'));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
            it('does not check the age if the signed date header is not a valid date', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                }, makeRequestWithDate('keyId="test-key-a", algorithm="rsa-sha256", headers="host date", signature="YSBmYWtlIHNpZ25hdHVyZQ=="', 'not a date'));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
            it('rejects a signature older than maxAge', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // created 301 seconds before now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                }, makeRequest(1664267351));
                expect(valid).to.equal(false);
                expect(verifierStub).to.have.callCount(0);
            });
            it('accepts a signature within maxAge', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // created 299 seconds before now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                }, makeRequest(1664267353));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
            it('honours tolerance when checking maxAge', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // created 302 seconds before now, but a five second tolerance keeps it valid
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                    tolerance: 5,
                }, makeRequest(1664267350));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
            it('rejects a signature older than maxAge plus tolerance', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // created 306 seconds before now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    maxAge: 300,
                    tolerance: 5,
                }, makeRequest(1664267346));
                expect(valid).to.equal(false);
                expect(verifierStub).to.have.callCount(0);
            });
        });
        describe('notAfter', () => {
            // now === 1664267652
            beforeEach(() => {
                MockDate.set(new Date('2022-09-27 08:34:12 GMT'));
            });
            afterEach(() => {
                MockDate.reset();
            });
            const makeRequest = (created: number): Request => ({
                method: 'post',
                url: 'https://example.com/foo',
                headers: {
                    Host: 'example.com',
                    Signature: `keyId="test-key-a", algorithm="hs2019", created=${created}, headers="(created)", signature="YSBmYWtlIHNpZ25hdHVyZQ=="`,
                },
            });
            it('rejects a signature created after now by default', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // created one second after now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest(1664267653));
                expect(valid).to.equal(false);
                expect(verifierStub).to.have.callCount(0);
            });
            it('accepts a signature created before notAfter', async () => {
                const verifierStub = stub().resolves(true);
                const keyLookup = stub().callsFake(async ({ keyid }) => keyid === 'test-key-a' ? { verify: verifierStub } : null);
                // created one second after now, but notAfter is two seconds after now
                const valid = await cavage.verifyMessage({
                    keyLookup,
                    notAfter: new Date('2022-09-27 08:34:14 GMT'),
                }, makeRequest(1664267653));
                expect(valid).to.equal(true);
                expect(verifierStub).to.have.callCount(1);
            });
        });
        describe('created and expires that are not numbers', () => {
            ['created', 'expires'].forEach((param) => {
                it(`returns false for ${param}`, async () => {
                    const verify = stub().resolves(true);
                    expect(await cavage.verifyMessage({
                        keyLookup: async () => ({ verify }),
                        maxAge: 60,
                    }, {
                        method: 'GET',
                        url: 'https://example.com/',
                        headers: { Signature: `keyId="key",${param}=abc,headers="(${param})",signature="AAAA"` },
                    })).to.equal(false);
                    expect(verify).to.have.callCount(0);
                });
            });
        });
        describe('malformed signatures and unknown keys', () => {
            // now === 1664267652
            beforeEach(() => {
                MockDate.set(new Date('2022-09-27 08:34:12 GMT'));
            });
            afterEach(() => {
                MockDate.reset();
            });
            const makeRequest = (signature: string): Request => ({
                method: 'post',
                url: 'https://example.com/foo',
                headers: {
                    Host: 'example.com',
                    Signature: signature,
                },
            });
            it('throws if the signature value is missing', async () => {
                const keyLookup = stub().resolves(null);
                try {
                    await cavage.verifyMessage({
                        keyLookup,
                    }, makeRequest('keyId="test-key-a", algorithm="hs2019", created=1664267652, headers="(created)"'));
                } catch (e) {
                    expect(e).to.be.instanceOf(MalformedSignatureError);
                    expect(e).to.have.property('message', 'Missing signature from header');
                    expect(keyLookup).to.have.callCount(0);
                    return;
                }
                expect.fail('Expected to throw');
            });
            it('throws if a parameter is repeated', async () => {
                const keyLookup = stub().resolves(null);
                try {
                    await cavage.verifyMessage({
                        keyLookup,
                    }, makeRequest('keyId="test-key-a", keyId="test-key-b", algorithm="hs2019", created=1664267652, headers="(created)", signature="YSBmYWtlIHNpZ25hdHVyZQ=="'));
                } catch (e) {
                    expect(e).to.be.instanceOf(MalformedSignatureError);
                    expect(e).to.have.property('message', 'Same parameter defined repeatedly');
                    expect(keyLookup).to.have.callCount(0);
                    return;
                }
                expect.fail('Expected to throw');
            });
            it('returns null for an unknown key', async () => {
                const keyLookup = stub().resolves(null);
                const result = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest('keyId="test-key-a", algorithm="hs2019", created=1664267652, headers="(created)", signature="YSBmYWtlIHNpZ25hdHVyZQ=="'));
                expect(result).to.equal(null);
                expect(keyLookup).to.have.callCount(1);
            });
            it('rejects a signature that is not acceptable before it looks up the key', async () => {
                const keyLookup = stub().resolves(null);
                // expired one second before now
                const result = await cavage.verifyMessage({
                    keyLookup,
                }, makeRequest('keyId="test-key-a", algorithm="hs2019", created=1664267652, expires=1664267651, headers="(created) (expires)", signature="YSBmYWtlIHNpZ25hdHVyZQ=="'));
                expect(result).to.equal(false);
                expect(keyLookup).to.have.callCount(0);
            });
            describe('signature encoding', () => {
                // these bytes use both of the characters that differ between base64 and base64url
                const bytes = [251, 239, 190, 255];
                const verifyWith = async (signature: string) => {
                    const verify = stub().resolves(true);
                    const result = await cavage.verifyMessage({
                        keyLookup: stub().resolves({ verify }),
                    }, makeRequest(`keyId="test-key-a", algorithm="hs2019", created=1664267652, headers="(created)", signature="${signature}"`));
                    return { result, verify };
                };
                Object.entries({
                    'base64': '++++/w==',
                    'base64 without padding': '++++/w',
                    'base64url': '----_w==',
                    'base64url without padding': '----_w',
                }).forEach(([name, signature]) => {
                    it(`decodes ${name}`, async () => {
                        const { result, verify } = await verifyWith(signature);
                        expect(result).to.equal(true);
                        expect(verify).to.have.callCount(1);
                        expect(Array.from(verify.firstCall.args[1])).to.deep.equal(bytes);
                    });
                });
                ['***', '!!++++/w==', '++ ++/w==', '+'].forEach((signature) => {
                    it(`does not verify the undecodable signature ${signature}`, async () => {
                        const { result, verify } = await verifyWith(signature);
                        expect(result).to.equal(false);
                        expect(verify).to.have.callCount(0);
                    });
                });
                it('rejects an undecodable signature before it looks up the key', async () => {
                    const keyLookup = stub().resolves(null);
                    const result = await cavage.verifyMessage({
                        keyLookup,
                    }, makeRequest('keyId="test-key-a", algorithm="hs2019", created=1664267652, headers="(created)", signature="***"'));
                    expect(result).to.equal(false);
                    expect(keyLookup).to.have.callCount(0);
                });
                it('writes base64 when the signer returns part of a larger buffer', async () => {
                    const message: Response = { status: 200, headers: {} };
                    const signed = await cavage.signMessage({
                        key: { sign: async () => new Uint8Array([0, 0, ...bytes, 0]).subarray(2, 6) },
                        params: [],
                    }, message);
                    expect(signed.headers.Signature).to.contain('signature="++++/w=="');
                });
            });
        });
    });
});
