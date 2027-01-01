# Upgrading from v1 to v2

v2 replaces `Buffer` with `Uint8Array`, so that the library can work without Node.js. If you only pass the results of
`createSigner()` and `createVerifier()` to the library, you don't need to change anything.

v2 is a prerelease. To try it, run `npm install http-message-signatures@alpha`.

## Custom signers and verifiers receive a `Uint8Array`

Check every custom `sign` and `verify` function that uses `Buffer` methods on its arguments.

**In JavaScript this can fail silently.** `data.toString('base64')` on a `Uint8Array` does not throw. It ignores the
encoding and returns numbers such as `1,2,255`, so you could sign the wrong bytes. Wrap the bytes first:

```js
// v1
sign: async (data) => kms.sign(data.toString('base64')),

// v2
sign: async (data) => kms.sign(Buffer.from(data).toString('base64')),
```

In TypeScript, arguments typed as `Buffer` no longer compile. Remove the type, or use `Uint8Array`.

You can still return a `Buffer` from `sign`, because a `Buffer` is a `Uint8Array`.

If your tests compare these arguments with a `Buffer`, compare them with a `Uint8Array` instead.

## Deep imports no longer work

Only `http-message-signatures` and `http-message-signatures/core` can be imported. Replace imports such as
`http-message-signatures/lib/httpbis`:

```js
import { httpbis } from 'http-message-signatures/core';
```

`http-message-signatures/core` has everything except `createSigner()` and `createVerifier()`, which need Node.js crypto,
and the default export. Use the named `httpbis` export instead.

## `cavage.verifyMessage()` is stricter about the signature encoding

It accepts base64 and base64url, with or without padding. v1 ignored any other characters, including
spaces. v2 resolves to `false` without looking up the key.

## ECDSA keys must be on the curve that the algorithm names

`createSigner()` and `createVerifier()` throw an error if the key for `ecdsa-p256-sha256` is not on the P-256 curve, or the
key for `ecdsa-p384-sha384` is not on the P-384 curve. v1 accepts any curve.

- With `httpbis`, use the algorithm that matches the key.
- With `cavage`, `ecdsa-p256-sha256` is sent as `ecdsa-sha256`, which allows other curves. To keep using a key on another
  curve, such as P-384 or secp256k1, write your own signer and verifier. They make the same signatures as v1:

```js
const { createSign, createVerify } = require('node:crypto');

const signingKey = {
    id: 'my-key-id',
    alg: 'ecdsa-p256-sha256',
    sign: async (data) => createSign('sha256').update(data).sign({ key: privateKey, dsaEncoding: 'ieee-p1363' }),
};
const verifyingKey = {
    id: 'my-key-id',
    algs: ['ecdsa-p256-sha256'],
    verify: async (data, signature) => createVerify('sha256').update(data).verify({ key: publicKey, dsaEncoding: 'ieee-p1363' }, signature),
};
```

## TypeScript older than 5.7 needs `skipLibCheck`

The types use `Uint8Array<ArrayBuffer>`, so that you can pass the bytes to Web Crypto. TypeScript 5.7 was the first
version to support this. In older versions, set `skipLibCheck` to `true`.
