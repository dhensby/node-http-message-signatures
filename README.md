# HTTP Message Signatures

[![Node.js CI](https://github.com/dhensby/node-http-message-signatures/actions/workflows/nodejs.yml/badge.svg)](https://github.com/dhensby/node-http-message-signatures/actions/workflows/nodejs.yml)

This library provides a way to perform HTTP message signing as per the HTTP Working Group draft specification for
[HTTP Message Signatures](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures).

HTTP Message Signatures are designed to provide a way to verify the authenticity and integrity of *parts* of an HTTP
message by performing a deterministic serialisation of components of an HTTP Message. More details can be found in the
specifications.

## Specifications

Two specifications are supported by this library:

1. [HTTP Working Group spec](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures)
2. [Network Working Group spec](https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures)

## Approach

As the Network WG specification is now expired and superseded by the HTTP WG one. This library takes a
"HTTP WG" approach. This means that most support and maintenance will go into the HTTP WG
implementation and syntax. The syntax is then back-ported to the legacy specification as much as possible.

## Caveats

The specifications are in draft and are liable to change over time, introducing new features and removing existing ones.
The aim is to support the [latest version of the specification](https://datatracker.ietf.org/doc/html/draft-richanna-http-message-signatures)
and not to try to support each version in isolation. However, this library was last updated against
[revision 13](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures-13) of the HTTP WG specification.

## Limitations in compliance with the specification

As with many libraries and environments, HTTP Requests and Responses are abstracted away from the
developer. This fact is noted in the specification. As such (in compliance with the specification),
consumers of this library should take care to make sure that they are processing signatures that
only cover fields/components whose values can be reliably resolved. Below is a list of limitations
that you should be aware of when selecting a list of parameters to sign or accept.

### Derived component limitations

Many of the derived components are expected to be sourced from what are effectively http2 pseudo
headers. However, if the application is not running in http2 mode or the message being signed is
not being built as a http2 message, then some of these pseudo headers will not be available to the
application and must be derived from a URL.

#### @method

Methods are case-sensitive. This library signs the method as you give it, except that `DELETE`, `GET`, `HEAD`, `OPTIONS`,
`POST` and `PUT` are always signed in uppercase, as `fetch()` sends them. Give any other method in the case that is sent.
For example, Node.js' `http.request()` sends `patch` as `PATCH`, so sign it as `PATCH`.

#### @request-target

The [`@request-target`](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures#section-2.2.5)
component is intended to be the equivalent to the "request target portion of the request line".
See the specification for examples of what this means. In Node.js, this line in requests is automatically
constructed for consumers, so it's not possible to know for certainty what this will be. For incoming
requests, it is possible to extract, but for simplicity’s sake this library does not process the raw
headers for the incoming request and, as such, cannot calculate this value with certainty. It is
recommended that this component is avoided.

### Multiple message component contexts

As described in [section 7.4.4](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures#section-7.4.4)
it is deemed that complex message context resolution is outside the scope of this library.

This means that it is the responsibility of the consumer of this library to construct the equivalent
message context for signatures that need to be reinterpreted based on other signer contexts.


### Padding attacks

As described in [section 7.5.7](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-message-signatures-13#section-7.5.7)
it is expected that the Node.js application has taken steps to ensure that headers are valid and not
"garbage". For this library to take on that obligation would be to widen the scope of the library to
a complete HTTP Message validator.

## Using the library without Node.js

The main entry point includes `createSigner()` and `createVerifier()`, which need Node.js crypto. In browsers and other
runtimes, import `http-message-signatures/core` instead. It has all the other named exports. Use it with
[Web Crypto keys](#using-web-crypto-keys), or [your own signer](#signing-with-your-own-signer) and
[verifier](#verifying-with-your-own-verifier).

```js
import { httpbis } from 'http-message-signatures/core';
```

### Using Web Crypto keys

`createWebCryptoSigner()` and `createWebCryptoVerifier()` use a Web Crypto `CryptoKey`. The signature algorithm comes from
the key:

```js
import { createWebCryptoSigner, createWebCryptoVerifier, httpbis } from 'http-message-signatures/core';

const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);

const signed = await httpbis.signMessage({
    key: createWebCryptoSigner(privateKey, { id: 'my-key-id' }),
    fields: ['@method', '@target-uri'],
}, { method: 'GET', url: 'https://example.com/', headers: {} });

const verified = await httpbis.verifyMessage({
    keyLookup: async ({ keyid }) => keyid === 'my-key-id' ? { verify: createWebCryptoVerifier(publicKey) } : null,
}, signed);
```

They support Ed25519, ECDSA (P-256 and P-384), RSA-PSS with SHA-512, RSASSA-PKCS1-v1_5 with SHA-256 and HMAC with SHA-256.
They also support ML-DSA-44, ML-DSA-65 and ML-DSA-87 if the runtime's Web Crypto does, as it does in Node.js 24.7 or later.
Node.js 16 and 18 have no global `crypto`, so pass `webcrypto.subtle` from `node:crypto` as the `subtle` option.

`createWebCryptoVerifier()` accepts `rsa-pss-sha512` signatures only if they have the 64 byte salt that RFC 9421 requires.
Releases of this library up to 1.1.2 signed with a longer salt. `createVerifier()` accepts those signatures.

## Upgrading from v1

See [UPGRADING.md](https://github.com/dhensby/node-http-message-signatures/blob/alpha/UPGRADING.md).

## Examples

> NB: These examples show the "minimal" signature implementation. That is, they provider a proof of possession of the
key by the sender, but don't provide any integrity over the message. To do that, you must add HTTP fields / components
to the signing object. Please see the tests for further examples, or the type definitions.

### Signing a request (Node.js)

This library has built-in signers/verifiers for Node.js using the native `cryto` package to perform all the required
cryptographic operations. However, this is designed to be easily replaced with any other crypto library/runtime 
including `SubtleCrypto` or even a hosted KMS (Key Management Service).

```js
const { httpbis: { signMessage }, createSigner } = require('http-message-signatures');

(async () => {
    // create a signing key using Node's built in crypto engine.
    // you can supply RSA kets, ECDSA, or ED25519 keys.
    const key = createSigner('sharedsecret', 'hmac-sha256', 'my-key-id');
    // minimal signing of a request - more aspects of the request can be signed by providing additional
    // parameters to the first argument of signMessage.
    const signedRequest = await signMessage({
        key,
    }, {
        method: 'POST',
        url: 'https://example.com',
        headers: {
            'content-type': 'application/json',
            'content-digest': 'sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:',
            'content-length': '19',
        },
        body: '{"hello": "world"}\n',
    });
    // signedRequest now has the `Signature` and `Signature-Input` headers
    console.log(signedRequest);
})().catch(console.error);
```

This will output the following object (note the new `Signature` and `Signature-Input` headers):

```js
{
  method: 'POST',
  url: 'https://example.com',
  headers: {
    'content-type': 'application/json',
    'content-digest': 'sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:',
    'content-length': '19',
    'Signature': 'sig=:RkplfaUzQ4xIkSVP9hT+Y55yAYX9VwSeHmjS5X7d0fE=:',
    'Signature-Input': 'sig=();keyid="my-key-id";alg="hmac-sha256";created=1700669009;expires=1700669309'
  },
  body: '{"hello": "world"}\n'
}
```

### Key types

`createSigner()` and `createVerifier()` throw an error if the key is not of the right type for the algorithm, for example
an RSA key with `ed25519`. `rsa-pss-sha512` accepts both `rsa` and `rsa-pss` keys. An ECDSA key must be on the
curve that the algorithm names: P-256 for `ecdsa-p256-sha256` and P-384 for `ecdsa-p384-sha384`.

### Post-quantum signatures (ML-DSA)

`createSigner()` and `createVerifier()` support `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`, as defined by
[C2SP httpsig-pq](https://c2sp.org/httpsig-pq@v1.0.1). They need Node.js 24.6 or later, and throw an error on older
versions.

```js
const { generateKeyPairSync } = require('node:crypto');
const { createSigner, createVerifier } = require('http-message-signatures');

const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-65');
const key = createSigner(privateKey, 'ml-dsa-65', 'my-key-id');
const verify = createVerifier(publicKey, 'ml-dsa-65');
```

- Store the private key as its 32 byte seed, as Node.js does when it generates the key. The specification does not allow
  keys that only have the expanded form, but this library does not detect them.
- The signatures are large. In the `Signature` header they take about 3.2 KB (`ml-dsa-44`), 4.4 KB (`ml-dsa-65`) or
  6.2 KB (`ml-dsa-87`), so check the header size limits of your servers and proxies.

### Signing with your own signer

It's possible to provide your own signer (this is useful if you're using a secure enclave or key
management service). To do so, you must create an object that conforms to the `SigningKey` interface.

For example, using SubtleCrypto:

```js
const { webcrypto: crypto } = require('node:crypto');

function createMySigner() {
    return {
        id: 'my-key-id',
        alg: 'hmac-sha256',
        async sign(data) {
            const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('sharedsecret'), {
                name: 'HMAC',
                hash: 'SHA-256',
            }, true, ['sign', 'verify']);
            return new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
        },
    };
}
```

### Signing and verifying fetch messages

`signMessage()` and `verifyMessage()` accept a fetch `Request` or `Response`, or a plain object with a `Headers` object as
its `headers`. Signing returns the same kind of message:

```js
const request = new Request('https://example.com/', { method: 'POST', body: 'hello' });
const signedRequest = await httpbis.signMessage({ key, fields: ['@method', '@target-uri'] }, request);
await fetch(signedRequest);
```

- A signed `Request` takes over the body, so you can't read the body of the original or send it. A signed `Response` shares
  its body with the original, so read or send only the signed one. To keep the original, sign a `clone()` of it.
- A `Request` with the `no-cors` mode can't be signed, because browsers leave out the signature headers.
- A signed `Response` has an empty `url`, `redirected` is `false` and `type` is `default`, because the `Response`
  constructor can't set them.
- A `Request` with the `navigate` mode, which a service worker can receive, becomes a `same-origin` one. This happens
  whenever a navigation request is copied with changes.
- Properties that you added to a `Request` or `Response` yourself are not copied, and a `componentParser` does not get them.
- `Headers` joins repeated headers into one value, except for `Set-Cookie`. A `bs` component signs each value on its own, so
  a signature that covers a repeated header with `bs` does not verify if the message has a `Headers` object.

### Verifying a request

Verifying a message requires that there is a key-store that can be used to look-up keys based on the signature parameters,
for example via the signatures `keyid`.

```js
const { httpbis: { verifyMessage }, createVerifier } = require('http-message-signatures');

(async () => {
    // an example keystore for looking up keys by ID
    const keys = new Map();
    keys.set('my-key-id', {
        id: 'my-key-id',
        algs: ['hmac-sha256'],
        // as with signing, you can provide your own verifier here instead of using the built-in helpers
        verify: createVerifier('sharedsecret', 'hmac-sha256'),
    });
    // minimal verification
    const verified = await verifyMessage({
        // logic for finding a key based on the signature parameters
        async keyLookup(params) {
            const keyId = params.keyid;
            // lookup and return key - note, we could also lookup using the alg too (`params.alg`)
            // if there is no key, the signature can't be verified (with `all: true`, `verifyMessage()` throws an error)
            return keys.get(keyId);
        },
    }, {
        method: 'POST',
        url: 'https://example.com',
        headers: {
            'content-type': 'application/json',
            'content-digest': 'sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:',
            'content-length': '19',
            'signature': 'sig=:RkplfaUzQ4xIkSVP9hT+Y55yAYX9VwSeHmjS5X7d0fE=:',
            'signature-input': 'sig=();keyid="my-key-id";alg="hmac-sha256";created=1700669009;expires=1700669309',
        },
    });
    console.log(verified);
})().catch(console.error);
```

Choose the algorithm yourself when you call `createVerifier()`, for example by storing it with the key. Do not take it from
the signature (`params.alg`), because whoever made the signature controls that value.

`httpbis.verifyMessage()` resolves to `true` if the signatures are valid and `false` if they are not. It resolves to
`null` if the result can't be determined, for example when the message has no signatures or no key is found. It throws
an error if a signature is not acceptable, for example because it has expired or is malformed.

If a message has more than one signature, one valid signature is enough by default. Set `all: true` to require every
signature to be valid. If verification does not pass, the order of the signatures does not change the result: the error
of the first unacceptable signature is thrown, otherwise `false` is returned if a signature failed to verify, otherwise
`null` is returned.

`all: true` does not detect a signature that was removed from the message, because the others are still valid. If you
expect more than one signature, [check which signatures were verified](#finding-out-what-was-verified).

`cavage.verifyMessage()` resolves to the same values, but it does not throw an error when a signature is not acceptable.
It resolves to `false` instead, for example when the signature has expired, does not have a required parameter or field,
or uses an algorithm that the key does not allow. It checks the signature times and the required parameters and fields
before it looks up the key, so a signature that fails these checks resolves to `false` even if no key is found. It
throws a `MalformedSignatureError` if the `Signature` header has no signature value or repeats a parameter.

#### Finding out what was verified

`httpbis.verifySignatures()` takes the same arguments as `httpbis.verifyMessage()`, and returns the signatures that
verified:

```js
const signatures = await httpbis.verifySignatures(config, request);

for (const signature of signatures) {
    signature.label; // 'sig'
    signature.key; // the object that `keyLookup` returned
    signature.alg; // the algorithm of the key, if the key tells
    signature.params; // { keyid: 'my-key-id', created: Date, ... }
    signature.components; // [{ name: '@method', params: {} }, ...]
}
```

It never returns an empty list. It throws an error in every case where `verifyMessage()` does not return `true`:
`MissingSignatureError` if there are no signatures, `InvalidSignatureError` if a signature does not match the message, and
`UnknownKeyError` if there is no key.

If you expect signatures from more than one key, check that each key is in the result. Use `key` for this, not `label`,
because labels are not signed. Use `alg` instead of `params.alg`, which is only what the signature says.

#### Requiring fields to be signed

A valid signature only protects the components it covers. Use `requiredFields` to reject signatures that do not cover the
components you rely on. With `httpbis.verifyMessage()`, component parameters are part of the match:

- `content-digest` requires the whole `Content-Digest` field of the message you are verifying.
- `content-digest;req` requires the `Content-Digest` field of the request, when you are verifying a response.
- `content-digest;key="sha-256"` requires only the `sha-256` member of the field.
- `content-digest;sf` requires the parsed value of the field. It does not satisfy `content-digest`, because parsing keeps
  only the last of any repeated keys, so the field can be changed without changing the signed value.

### Verifying a response with request components

The HTTP Message Signatures specification allows for responses to reference parts of the request and incorporate them
within the signature, tightly binding the response to the request. If you expect that request bound signatures will be
used, you can provide the request as an optional parameter to the `verifyMessage()` method:

```js
const { httpbis: { verifyMessage }, createVerifier } = require('http-message-signatures');

(async () => {
    // an example keystore for looking up keys by ID
    const keys = new Map();
    keys.set('my-key-id', {
        id: 'my-key-id',
        algs: ['hmac-sha256'],
        // as with signing, you can provide your own verifier here instead of using the built-in helpers
        verify: createVerifier('sharedsecret', 'hmac-sha256'),
    });
    // minimal verification
    const verified = await verifyMessage({
        // logic for finding a key based on the signature parameters
        async keyLookup(params) {
            const keyId = params.keyid;
            // lookup and return key - note, we could also lookup using the alg too (`params.alg`)
            // if there is no key, the signature can't be verified (with `all: true`, `verifyMessage()` throws an error)
            return keys.get(keyId);
        },
    }, {
        // the response
        status: 200,
        headers: {
            'content-type': 'application/json',
            'content-digest': 'sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:',
            'content-length': '19',
            'signature': 'sig=:RkplfaUzQ4xIkSVP9hT+Y55yAYX9VwSeHmjS5X7d0fE=:',
            'signature-input': 'sig=();keyid="my-key-id";alg="hmac-sha256";created=1700669009;expires=1700669309',
        },
    }, {
        // the request
        method: 'POST',
        url: 'https://example.com',
        headers: {
            'content-type': 'application/json',
            'content-digest': 'sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:',
            'content-length': '19',
            'signature': 'sig=:RkplfaUzQ4xIkSVP9hT+Y55yAYX9VwSeHmjS5X7d0fE=:',
            'signature-input': 'sig=();keyid="my-key-id";alg="hmac-sha256";created=1700669009;expires=1700669309',
        },
    });
    console.log(verified);
})().catch(console.error);
```

### Verifying with your own verifier

As with signing, it's possible to provide your own verifier (this is useful if you're running in an environment that
may not have access to Node.js' native `crypto` package). To do so, you must create an object that conforms to the
`VerifyingKey` interface.

For example, using SubtleCrypto:

```js
const { webcrypto: crypto } = require('node:crypto');
const { httpbis: { verifyMessage } } = require('http-message-signatures/core');

(async () => {
    // an example keystore for looking up keys by ID
    const keys = new Map();
    keys.set('my-key-id', {
        id: 'my-key-id',
        algs: ['hmac-sha256'],
        // provide a custom verify function
        async verify(data, signature, parameters) {
            const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('sharedsecret'), {
                name: 'HMAC',
                hash: 'SHA-256',
            }, true, ['sign', 'verify']);
            return crypto.subtle.verify('HMAC', key, signature, data);
        },
    });
    // minimal verification
    const verified = await verifyMessage({
        // logic for finding a key based on the signature parameters
        async keyLookup(params) {
            const keyId = params.keyid;
            // lookup and return key - note, we could also lookup using the alg too (`params.alg`)
            // if there is no key, the signature can't be verified (with `all: true`, `verifyMessage()` throws an error)
            return keys.get(keyId);
        },
    }, {
        // the request
        method: 'POST',
        url: 'https://example.com',
        headers: {
            'content-type': 'application/json',
            'content-digest': 'sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:',
            'content-length': '19',
            'signature': 'sig=:RkplfaUzQ4xIkSVP9hT+Y55yAYX9VwSeHmjS5X7d0fE=:',
            'signature-input': 'sig=();keyid="my-key-id";alg="hmac-sha256";created=1700669009;expires=1700669309',
        },
    });
    console.log(verified);
})().catch(console.error);
```
