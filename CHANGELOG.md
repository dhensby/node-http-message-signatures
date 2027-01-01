# Changelog

## [2.0.0-alpha.6](https://github.com/dhensby/node-http-message-signatures/compare/v2.0.0-alpha.5...v2.0.0-alpha.6) (2027-01-01)

### ⚠ BREAKING CHANGES

* createSigner() and createVerifier() throw an error if the
key for ecdsa-p256-sha256 is not on the P-256 curve, or the key for
ecdsa-p384-sha384 is not on the P-384 curve. cavage users who send
ecdsa-sha256 with a key on another curve need their own signer and
verifier, as shown in UPGRADING.md.

Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_0124CbtmuxkNH42iU4bhgMCS

### Features

* support ML-DSA in the Web Crypto signers and verifiers ([444114f](https://github.com/dhensby/node-http-message-signatures/commit/444114f25a73733f4a354db41614e65f2cdeaee0))

### Bug Fixes

* require ECDSA keys to be on the curve that the algorithm names ([73d6d48](https://github.com/dhensby/node-http-message-signatures/commit/73d6d48f46a67326025a49f846563e433dafb2a6))

## [2.0.0-alpha.5](https://github.com/dhensby/node-http-message-signatures/compare/v2.0.0-alpha.4...v2.0.0-alpha.5) (2027-01-01)

### Features

* support ML-DSA signatures ([53f5ad5](https://github.com/dhensby/node-http-message-signatures/commit/53f5ad57869361f37dd50050024d5f6e3a6f6f80)), closes [#317](https://github.com/dhensby/node-http-message-signatures/issues/317)

### Bug Fixes

* reject keys of the wrong type for the algorithm ([fcb9519](https://github.com/dhensby/node-http-message-signatures/commit/fcb9519f1513127c707bd6cfb8fee7518c1e0351))
* reject public and private keys as hmac-sha256 secrets ([24a2c95](https://github.com/dhensby/node-http-message-signatures/commit/24a2c95e520a9b1126b72b304f4dfffeb5b9423d))

## [2.0.0-alpha.4](https://github.com/dhensby/node-http-message-signatures/compare/v2.0.0-alpha.3...v2.0.0-alpha.4) (2026-12-25)

### Bug Fixes

* **cavage:** encode signatures returned as a plain Uint8Array ([7dea7ca](https://github.com/dhensby/node-http-message-signatures/commit/7dea7caaafcce15f92d708a9f81eac8981d585b4))

## [2.0.0-alpha.3](https://github.com/dhensby/node-http-message-signatures/compare/v2.0.0-alpha.2...v2.0.0-alpha.3) (2026-12-25)

### Features

* add signers and verifiers for Web Crypto keys ([4cff639](https://github.com/dhensby/node-http-message-signatures/commit/4cff639bf33892de448a5a967570a5954b3a9a7b))
* **httpbis:** add verifySignatures() to find out what was verified ([c34d17d](https://github.com/dhensby/node-http-message-signatures/commit/c34d17d2c18dfb3f20153f8acdef21d78375e1dd))
* sign and verify fetch Request, Response and Headers objects ([72cce1b](https://github.com/dhensby/node-http-message-signatures/commit/72cce1b56fc8893b4c30a8316a4a4d724990eaa8))

### Bug Fixes

* **httpbis:** reject an empty result from a component parser ([ca972ee](https://github.com/dhensby/node-http-message-signatures/commit/ca972eebe0829bc85b8ea8d64c740ace66829ee8))

## [2.0.0-alpha.2](https://github.com/dhensby/node-http-message-signatures/compare/v2.0.0-alpha.1...v2.0.0-alpha.2) (2026-12-25)

### Bug Fixes

* **httpbis:** do not accept the sf form of a field for the plain field ([fff980c](https://github.com/dhensby/node-http-message-signatures/commit/fff980c918a3230b51b582fdd912469beef7ef43))
* **httpbis:** do not change custom or PATCH methods to uppercase when signing ([2acbe4d](https://github.com/dhensby/node-http-message-signatures/commit/2acbe4d128703ea6c73c5b4c329f2b245631f281))
* **httpbis:** reject a signature alg that differs from the verifier algorithm ([6b7bc11](https://github.com/dhensby/node-http-message-signatures/commit/6b7bc11aba253ff1589c76b35cc674de1010cfc4))
* **httpbis:** reject query parameters that occur more than once ([ed55049](https://github.com/dhensby/node-http-message-signatures/commit/ed55049b93462f716954afe5777dbba5b881c057))
* **httpbis:** sign component names in lowercase ([236bb49](https://github.com/dhensby/node-http-message-signatures/commit/236bb49769c594b760734737ea0ae4b953cbc30a))
* reject created and expires values that are not integers ([8e0049c](https://github.com/dhensby/node-http-message-signatures/commit/8e0049cd686c7a1a8dfc058a8375ac8721f86f8b))
* replace line folding that uses CRLF with a single space ([d25f994](https://github.com/dhensby/node-http-message-signatures/commit/d25f994ccc03948c9327f6a6dca6dc78eddebb50))

## [2.0.0-alpha.1](https://github.com/dhensby/node-http-message-signatures/compare/v1.1.4...v2.0.0-alpha.1) (2026-12-24)

### ⚠ BREAKING CHANGES

* the package now has an exports map, so deep imports such as
http-message-signatures/lib/httpbis no longer work. Import from
http-message-signatures or http-message-signatures/core instead.
* custom signers and verifiers receive a Uint8Array instead of a
Buffer. Wrap it with Buffer.from(data) before you call Buffer methods: in
JavaScript, data.toString('base64') on a Uint8Array does not throw, it returns
comma-separated numbers. cavage.verifyMessage() resolves to false, without
looking up the key, if the signature is not valid base64 or base64url.

### Features

* add a core entry point that does not need Node.js ([59022ce](https://github.com/dhensby/node-http-message-signatures/commit/59022ce41a91fcb39887498fd9a3dcd151ce4e11)), closes [#182](https://github.com/dhensby/node-http-message-signatures/issues/182)
* replace Buffer with Uint8Array ([a1d1e89](https://github.com/dhensby/node-http-message-signatures/commit/a1d1e89f0fe641d425d6efba22f4dbfa74ec3764)), closes [#182](https://github.com/dhensby/node-http-message-signatures/issues/182)

## [1.2.1](https://github.com/dhensby/node-http-message-signatures/compare/v1.2.0...v1.2.1) (2027-01-01)

### Bug Fixes

* reject public and private keys as hmac-sha256 secrets ([24a2c95](https://github.com/dhensby/node-http-message-signatures/commit/24a2c95e520a9b1126b72b304f4dfffeb5b9423d))

## [1.2.0](https://github.com/dhensby/node-http-message-signatures/compare/v1.1.6...v1.2.0) (2027-01-01)

### Features

* support ML-DSA signatures ([53f5ad5](https://github.com/dhensby/node-http-message-signatures/commit/53f5ad57869361f37dd50050024d5f6e3a6f6f80)), closes [#317](https://github.com/dhensby/node-http-message-signatures/issues/317)

### Bug Fixes

* reject keys of the wrong type for the algorithm ([fcb9519](https://github.com/dhensby/node-http-message-signatures/commit/fcb9519f1513127c707bd6cfb8fee7518c1e0351))

## [1.1.6](https://github.com/dhensby/node-http-message-signatures/compare/v1.1.5...v1.1.6) (2026-12-25)

### Bug Fixes

* **cavage:** encode signatures returned as a plain Uint8Array ([7dea7ca](https://github.com/dhensby/node-http-message-signatures/commit/7dea7caaafcce15f92d708a9f81eac8981d585b4))

## [1.1.5](https://github.com/dhensby/node-http-message-signatures/compare/v1.1.4...v1.1.5) (2026-12-25)

### Bug Fixes

* **httpbis:** do not accept the sf form of a field for the plain field ([fff980c](https://github.com/dhensby/node-http-message-signatures/commit/fff980c918a3230b51b582fdd912469beef7ef43))
* **httpbis:** do not change custom or PATCH methods to uppercase when signing ([2acbe4d](https://github.com/dhensby/node-http-message-signatures/commit/2acbe4d128703ea6c73c5b4c329f2b245631f281))
* **httpbis:** reject a signature alg that differs from the verifier algorithm ([6b7bc11](https://github.com/dhensby/node-http-message-signatures/commit/6b7bc11aba253ff1589c76b35cc674de1010cfc4))
* **httpbis:** reject query parameters that occur more than once ([ed55049](https://github.com/dhensby/node-http-message-signatures/commit/ed55049b93462f716954afe5777dbba5b881c057))
* **httpbis:** sign component names in lowercase ([236bb49](https://github.com/dhensby/node-http-message-signatures/commit/236bb49769c594b760734737ea0ae4b953cbc30a))
* reject created and expires values that are not integers ([8e0049c](https://github.com/dhensby/node-http-message-signatures/commit/8e0049cd686c7a1a8dfc058a8375ac8721f86f8b))
* replace line folding that uses CRLF with a single space ([d25f994](https://github.com/dhensby/node-http-message-signatures/commit/d25f994ccc03948c9327f6a6dca6dc78eddebb50))

## [1.1.4](https://github.com/dhensby/node-http-message-signatures/compare/v1.1.3...v1.1.4) (2026-12-24)

### Bug Fixes

* **cavage:** sign expires by default, require it to be signed ([b984271](https://github.com/dhensby/node-http-message-signatures/commit/b984271e299452328a792d93543bd9e624746852))
* **httpbis:** match component parameters when checking required fields ([977a72d](https://github.com/dhensby/node-http-message-signatures/commit/977a72da8dc58cf1603c3c3d8d93bcecd821d953))

## [1.1.3](https://github.com/dhensby/node-http-message-signatures/compare/v1.1.2...v1.1.3) (2026-12-24)

### Bug Fixes

* **algorithm:** sign rsa-pss-sha512 with a 64 byte salt ([ea21d2b](https://github.com/dhensby/node-http-message-signatures/commit/ea21d2b5b7c56dca3bc73f4e988a663a9f015f4e))

## [1.1.2](https://github.com/dhensby/node-http-message-signatures/compare/v1.1.1...v1.1.2) (2026-11-30)

### Bug Fixes

* **httpbis:** percent-encode !'()~ in [@query-param](https://github.com/query-param) values ([5a31587](https://github.com/dhensby/node-http-message-signatures/commit/5a31587f6af758ee998b66310b68c2b6f8eb2930))

## [1.1.1](https://github.com/dhensby/node-http-message-signatures/compare/v1.1.0...v1.1.1) (2026-11-21)

### Bug Fixes

* **httpbis:** exclude the fragment from [@target-uri](https://github.com/target-uri) ([c395785](https://github.com/dhensby/node-http-message-signatures/commit/c395785b43351f780be193f8ed7ef984d7ccd570))

## [1.1.0](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.10...v1.1.0) (2026-11-17)

### Features

* **cavage:** throw MalformedSignatureError for a malformed Signature header ([0363d3b](https://github.com/dhensby/node-http-message-signatures/commit/0363d3b12112e78e8d07831a7bd5a0c240dc2c3a))

## [1.0.10](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.9...v1.0.10) (2026-11-17)

### Bug Fixes

* **cavage:** reject algorithms that the verifying key does not allow ([278c113](https://github.com/dhensby/node-http-message-signatures/commit/278c11381cfb0c5fc837e9620dc0b04038b74484))
* **httpbis:** add clock tolerance to maxAge instead of subtracting it ([7b5a9d0](https://github.com/dhensby/node-http-message-signatures/commit/7b5a9d0e65168bff5f2c4470c8574b15fabd7230))
* **httpbis:** check maxAge against the Date header when created is missing ([7fdfa0d](https://github.com/dhensby/node-http-message-signatures/commit/7fdfa0d6b2e8f24c2757452a2a7f37c83a915336))

## [1.0.9](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.8...v1.0.9) (2026-11-17)

### Bug Fixes

* **cavage:** check maxAge against the signed created time or Date header ([654459e](https://github.com/dhensby/node-http-message-signatures/commit/654459e2abf5faf6e0bd9281d134caf7aad6acff))
* **cavage:** check required params and fields against the right values ([b8bdc6a](https://github.com/dhensby/node-http-message-signatures/commit/b8bdc6a7ce8d880c473365d89c78aee7b201714b))
* **cavage:** enforce maxAge when verifying signatures ([0dcc198](https://github.com/dhensby/node-http-message-signatures/commit/0dcc198607a37853da72d4e66d3bb95dcde5a4ad))

## [1.0.8](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.7...v1.0.8) (2026-11-16)

### Bug Fixes

* **httpbis:** pass expires to key lookup and verifier as a Date ([63ddc9d](https://github.com/dhensby/node-http-message-signatures/commit/63ddc9d9a80e6ac36f463a22a9ea5b0a105f6f3f))

## [1.0.7](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.6...v1.0.7) (2026-11-16)

### Bug Fixes

* **httpbis:** combine results across signatures in verifyMessage ([8674794](https://github.com/dhensby/node-http-message-signatures/commit/86747942377f99cfe0c6d92c8b13b359d5287612))
* **httpbis:** make verifyMessage outcomes independent of signature order ([06d9ab4](https://github.com/dhensby/node-http-message-signatures/commit/06d9ab42e5d8ed23c32969c4e6602fb7b1819559))

## [1.0.6](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.5...v1.0.6) (2026-06-04)

### Bug Fixes

* inverted cavage expires field check ([3290205](https://github.com/dhensby/node-http-message-signatures/commit/32902052e688cdf241f27e7aa31c41afdedc8ec7))

## [1.0.5](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.4...v1.0.5) (2026-04-15)

### Bug Fixes

* migrate to ESLint flat config for ESLint 10 ([6c51a68](https://github.com/dhensby/node-http-message-signatures/commit/6c51a6816b1312380f0a1105ebdd0f3ebf7f96d8))

## [1.0.4](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.3...v1.0.4) (2024-01-16)


### Bug Fixes

* never sign empty set of fields ([fc9ff1f](https://github.com/dhensby/node-http-message-signatures/commit/fc9ff1fccd05b51bc1591afb50fb42728d12645e))

## [1.0.3](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.2...v1.0.3) (2024-01-16)


### Bug Fixes

* use undecoded `@path`, `@query` and `@query-param` according to the spec ([c086d9f](https://github.com/dhensby/node-http-message-signatures/commit/c086d9f7203bb34b9d33942f6e5f9a90fa1a4d11))

## [1.0.2](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.1...v1.0.2) (2024-01-15)


### Bug Fixes

* using specification algorithm for ECDSA signatures (IEEE-P1363 format) ([a1fb91c](https://github.com/dhensby/node-http-message-signatures/commit/a1fb91c8d590b6c15fc8a86fc2b1fa5f0e2ca834))

## [1.0.1](https://github.com/dhensby/node-http-message-signatures/compare/v1.0.0...v1.0.1) (2023-11-28)


### Bug Fixes

* remove spaces between comma separated values in the cavage signature header ([c2ef06f](https://github.com/dhensby/node-http-message-signatures/commit/c2ef06f075469704f54355ac3ae435cbcb660be5))
