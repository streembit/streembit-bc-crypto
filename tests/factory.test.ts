/**
 * The scheme factory: a scheme name gives its provider, a name the package does not implement is refused.
 *
 *   npm test
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { getCrypto, implementedSchemes, SCHEME_SECP256K1, SCHEME_SECP256R1, SCHEME_ED25519, SCHEME_SECP256K1_MLDSA65, SCHEME_ED25519_MLDSA65, SCHEME_MLDSA65, SCHEME_MLDSA87, SCHEME_SECP256K1_MLDSA87, SIGNATURE_SCHEMES } from '../src';
import type { SignatureScheme } from '../src';
import { SchemeProvider } from '../src/provider';
import { Secp256k1Provider } from '../src/providers/secp256k1';
import { Secp256r1Provider } from '../src/providers/secp256r1';
import { Ed25519Provider } from '../src/providers/ed25519';
import { MlDsa65Provider } from '../src/providers/mldsa65';
import { HybridProvider } from '../src/providers/hybrid';

describe('scheme factory', () => {
    it('gives the provider of an implemented scheme, the same instance every time', () => {
        const secp256k1 = getCrypto(SCHEME_SECP256K1);
        assert.ok(secp256k1 instanceof Secp256k1Provider);
        assert.ok(secp256k1 instanceof SchemeProvider);
        assert.equal(secp256k1.scheme, SCHEME_SECP256K1);
        assert.equal(getCrypto(SCHEME_SECP256K1), secp256k1);

        const secp256r1 = getCrypto(SCHEME_SECP256R1);
        assert.ok(secp256r1 instanceof Secp256r1Provider);
        assert.ok(secp256r1 instanceof SchemeProvider);
        assert.equal(secp256r1.scheme, SCHEME_SECP256R1);
        assert.equal(getCrypto(SCHEME_SECP256R1), secp256r1);

        const ed25519 = getCrypto(SCHEME_ED25519);
        assert.ok(ed25519 instanceof Ed25519Provider);
        assert.ok(ed25519 instanceof SchemeProvider);
        assert.equal(ed25519.scheme, SCHEME_ED25519);
        assert.equal(getCrypto(SCHEME_ED25519), ed25519);

        const mldsa65 = getCrypto(SCHEME_MLDSA65);
        assert.ok(mldsa65 instanceof MlDsa65Provider);
        assert.ok(mldsa65 instanceof SchemeProvider);
        assert.equal(mldsa65.scheme, SCHEME_MLDSA65);
        assert.equal(getCrypto(SCHEME_MLDSA65), mldsa65);

        const hybrid = getCrypto(SCHEME_SECP256K1_MLDSA65);
        assert.ok(hybrid instanceof HybridProvider);
        assert.ok(hybrid instanceof SchemeProvider);
        assert.equal(hybrid.scheme, SCHEME_SECP256K1_MLDSA65);
        assert.equal(getCrypto(SCHEME_SECP256K1_MLDSA65), hybrid);

        const ed25519Hybrid = getCrypto(SCHEME_ED25519_MLDSA65);
        assert.ok(ed25519Hybrid instanceof HybridProvider);
        assert.ok(ed25519Hybrid instanceof SchemeProvider);
        assert.equal(ed25519Hybrid.scheme, SCHEME_ED25519_MLDSA65);
        assert.equal(getCrypto(SCHEME_ED25519_MLDSA65), ed25519Hybrid);
        assert.notEqual(ed25519Hybrid, hybrid);
    });

    it('lists the schemes it implements, each one a listed scheme name', () => {
        assert.deepEqual(implementedSchemes(), [SCHEME_SECP256K1, SCHEME_SECP256R1, SCHEME_ED25519, SCHEME_MLDSA65, SCHEME_SECP256K1_MLDSA65, SCHEME_ED25519_MLDSA65]);
        for (const scheme of implementedSchemes()) {
            assert.ok((SIGNATURE_SCHEMES as readonly string[]).includes(scheme));
            assert.equal(getCrypto(scheme).scheme, scheme);
        }
    });

    it('refuses a scheme name it does not implement', () => {
        // listed names without a provider in the table
        for (const scheme of [SCHEME_MLDSA87, SCHEME_SECP256K1_MLDSA87] as const) {
            assert.throws(() => getCrypto(scheme), new RegExp(`The signature scheme ${scheme.replace('+', '\\+')} is not implemented`));
        }
        // a name that is not a scheme name at all, and the name of a property every object has
        assert.throws(() => getCrypto('rsa' as SignatureScheme), /is not implemented/);
        assert.throws(() => getCrypto('toString' as SignatureScheme), /is not implemented/);
        assert.throws(() => getCrypto(undefined as unknown as SignatureScheme), /is not implemented/);
    });
});

describe('providers', () => {
    it('the hybrid is made of its parts in the order of the scheme name, with an entry and a size for each of them', () => {
        const hybrid = getCrypto(SCHEME_SECP256K1_MLDSA65) as HybridProvider;
        assert.equal(hybrid.parts.length, 2);
        assert.ok(hybrid.parts[0] instanceof Secp256k1Provider);
        assert.ok(hybrid.parts[1] instanceof MlDsa65Provider);
        assert.deepEqual(hybrid.parts.map(part => part.scheme), [SCHEME_SECP256K1, SCHEME_MLDSA65]);
        assert.equal(hybrid.entries, 2);
        // the secret holds the two secrets as fields: an entry count, then each secret of 32 bytes with its length of 2
        assert.equal(hybrid.secretLength, 1 + 2 + 32 + 2 + 32);
        assert.equal(hybrid.publicKeyLength, 1985);
        assert.throws(() => new HybridProvider(SCHEME_SECP256K1_MLDSA65, [new Secp256k1Provider()]), /at least two parts/);

        const ed25519Hybrid = getCrypto(SCHEME_ED25519_MLDSA65) as HybridProvider;
        assert.equal(ed25519Hybrid.parts.length, 2);
        assert.ok(ed25519Hybrid.parts[0] instanceof Ed25519Provider);
        assert.ok(ed25519Hybrid.parts[1] instanceof MlDsa65Provider);
        assert.deepEqual(ed25519Hybrid.parts.map(part => part.scheme), [SCHEME_ED25519, SCHEME_MLDSA65]);
        assert.equal(ed25519Hybrid.entries, 2);
        assert.equal(ed25519Hybrid.secretLength, 1 + 2 + 32 + 2 + 32);
        assert.equal(ed25519Hybrid.publicKeyLength, 1984);
    });

    it('the sizes of the single schemes', () => {
        const secp256k1 = new Secp256k1Provider();
        assert.deepEqual([secp256k1.entries, secp256k1.secretLength, secp256k1.publicKeyLength], [1, 32, 33]);
        const secp256r1 = new Secp256r1Provider();
        assert.deepEqual([secp256r1.entries, secp256r1.secretLength, secp256r1.publicKeyLength], [1, 32, 33]);
        const ed25519 = new Ed25519Provider();
        assert.deepEqual([ed25519.entries, ed25519.secretLength, ed25519.publicKeyLength, ed25519.signatureLength], [1, 32, 32, 64]);
        const mldsa65 = new MlDsa65Provider();
        assert.deepEqual([mldsa65.entries, mldsa65.secretLength, mldsa65.publicKeyLength, mldsa65.signatureLength], [1, 32, 1952, 3309]);
    });

    it('every implemented scheme creates a key pair of its own scheme', () => {
        assert.equal(getCrypto(SCHEME_SECP256K1_MLDSA65).createKeyPair().scheme, SCHEME_SECP256K1_MLDSA65);
        assert.equal(getCrypto(SCHEME_ED25519_MLDSA65).createKeyPair().scheme, SCHEME_ED25519_MLDSA65);
        assert.equal(getCrypto(SCHEME_SECP256K1).createKeyPair().scheme, SCHEME_SECP256K1);
        assert.equal(getCrypto(SCHEME_SECP256R1).createKeyPair().scheme, SCHEME_SECP256R1);
        assert.equal(getCrypto(SCHEME_ED25519).createKeyPair().scheme, SCHEME_ED25519);
        assert.equal(getCrypto(SCHEME_MLDSA65).createKeyPair().scheme, SCHEME_MLDSA65);
    });
});
