import { expect } from 'chai';
import { webcrypto } from 'crypto';
import { existsSync, readFileSync } from 'fs';
import { dirname, join, resolve } from 'path';
import { ModuleKind, ScriptTarget, transpileModule } from 'typescript';
import { createContext, runInContext } from 'vm';
import * as main from '../src';
import type * as CoreModule from '../src/core';

const src = resolve(__dirname, '../src');

/**
 * Load the core entry point with only the globals that browsers also have, and without access to
 * Node.js modules
 */
function loadCore(): typeof CoreModule {
    // a context has its own `ArrayBuffer`, which would not match the bytes that come from outside it
    const context = createContext({ TextEncoder, URL, atob, btoa, ArrayBuffer, Uint8Array });
    const modules = new Map<string, { exports: unknown }>();
    const load = (file: string): unknown => {
        const loaded = modules.get(file);
        if (loaded) {
            return loaded.exports;
        }
        const module = { exports: {} };
        modules.set(file, module);
        const source = readFileSync(file, 'utf8');
        const code = file.endsWith('.ts') ? transpileModule(source, {
            compilerOptions: { module: ModuleKind.CommonJS, target: ScriptTarget.ES2021 },
        }).outputText : source;
        runInContext(`(function (module, exports, require) {${code}\n})`, context, { filename: file })(module, module.exports, (name: string) => {
            if (name === 'structured-headers') {
                return load(require.resolve(name));
            }
            if (!name.startsWith('.')) {
                throw new Error(`${file} must not load "${name}"`);
            }
            const path = join(dirname(file), name);
            const files = [`${path}.ts`, join(path, 'index.ts')];
            return load(files.find((candidate) => existsSync(candidate)) as string);
        });
        return module.exports;
    };
    return load(join(src, 'core.ts')) as typeof CoreModule;
}

describe('core', () => {
    it('exports everything in the main entry point except the Node.js helpers and the default export', () => {
        expect([...Object.keys(loadCore()), 'createSigner', 'createVerifier', 'default'].sort()).to.deep.equal(Object.keys(main).sort());
    });
    (['httpbis', 'cavage'] as const).forEach((name) => {
        it(`signs and verifies with Web Crypto and no Node.js APIs (${name})`, async () => {
            // the request functions have the same types in both modules, but their overloads differ
            const { signMessage, verifyMessage } = loadCore()[name] as typeof main.cavage;
            const { subtle } = webcrypto;
            const key = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
            const request: main.Request = {
                method: 'GET',
                url: 'https://example.com/path',
                headers: { host: 'example.com' },
            };
            const signed = await signMessage({
                key: {
                    id: 'my-key',
                    sign: async (data) => new Uint8Array(await subtle.sign('HMAC', key, data)),
                },
                fields: ['host'],
            }, request);
            const verify = (message: main.Request) => verifyMessage({
                keyLookup: async () => ({
                    verify: (data, signature) => subtle.verify('HMAC', key, signature, data),
                }),
            }, message);
            expect(await verify(signed)).to.equal(true);
            expect(await verify({ ...signed, headers: { ...signed.headers, host: 'example.org' } })).to.equal(false);
        });
    });
});
