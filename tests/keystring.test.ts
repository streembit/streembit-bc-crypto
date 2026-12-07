/**
 * A key as the one string a person handles: Base32 of the fields kind, format version, scheme name with its
 * length, key with its length, and checksum. The strings are built here a second time with node:crypto and a
 * Base32 written out below, which share no code with src/.
 *
 *   npm test
 *
 * The keys below are public test values. Never use them for anything but tests.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

import { getCrypto, encodePublicKey, decodePublicKey, encodeSecret, decodeSecret, SCHEME_SECP256K1, SCHEME_SECP256K1_MLDSA65, SCHEME_MLDSA87, SCHEME_ED25519, SCHEME_SECP256K1_SCHNORR } from '../src';
import type { PublicKey, Secret } from '../src';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Base32 of RFC 4648 in upper case, without padding */
function b32(bytes: Uint8Array): string {
    let bits = '';
    for (const byte of bytes) bits += byte.toString(2).padStart(8, '0');
    let out = '';
    for (let i = 0; i < bits.length; i += 5) out += BASE32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
    return out;
}

const sha256 = (data: Uint8Array): Buffer => createHash('sha256').update(data).digest();

const PUBLIC = 0x78;
const SECRET_KIND = 0x90;

/**
 * The key string of its fields, built without src/:
 * kind (1) | format version (1) | scheme name length (1) | scheme name | key length (2, big-endian) | key bytes | checksum (4)
 */
function keyString(kind: number, scheme: string, keyBytes: Uint8Array, version = 1, keyLength = keyBytes.length): string {
    const fields = Buffer.concat([
        Buffer.from([kind]),
        Buffer.from([version]),
        Buffer.from([scheme.length]),
        Buffer.from(scheme, 'ascii'),
        Buffer.from([keyLength >>> 8, keyLength & 0xff]),
        keyBytes
    ]);
    return b32(Buffer.concat([fields, sha256(sha256(fields)).subarray(0, 4)]));
}

const PRIVATE_KEY = Buffer.from('26cf91088c641af09588d845ff7c1c354c6b2c0d911010adfaf44a4447e15860', 'hex');
const PUBLIC_KEY = Buffer.from('039d8e8e9816a8b76818b0efb635577785c026be5d3b46e18241930ab9dd2136cd', 'hex');

const SECRET: Secret = { keysecret: b32(PRIVATE_KEY), scheme: SCHEME_SECP256K1 };
const KEY: PublicKey = { publickey: [b32(PUBLIC_KEY)], scheme: SCHEME_SECP256K1 };

describe('key strings', () => {
    it('the public key string: its fields in Base32, beginning with P, and back', () => {
        const text = encodePublicKey(KEY);
        assert.equal(text, keyString(PUBLIC, 'secp256k1', PUBLIC_KEY));
        assert.equal(text.length, 82);
        assert.equal(text[0], 'P');
        assert.match(text, /^[A-Z2-7]+$/);
        assert.deepEqual(decodePublicKey(text), KEY);
        // a key pair is a public key too; its secret is not written
        const pair = getCrypto(SCHEME_SECP256K1).keyPairOf(SECRET);
        assert.equal(encodePublicKey(pair), text);
        assert.deepEqual(Object.keys(decodePublicKey(text)).sort(), ['publickey', 'scheme']);
    });

    it('the secret string: its fields in Base32, beginning with S, and back', () => {
        const text = encodeSecret(SECRET);
        assert.equal(text, keyString(SECRET_KIND, 'secp256k1', PRIVATE_KEY));
        assert.equal(text.length, 80);
        assert.equal(text[0], 'S');
        assert.deepEqual(decodeSecret(text), SECRET);
        assert.equal(encodeSecret(getCrypto(SCHEME_SECP256K1).keyPairOf(SECRET)), text);
    });

    it('the strings of a new key pair read back to the same key pair', () => {
        const provider = getCrypto(SCHEME_SECP256K1);
        for (let round = 0; round < 20; round++) {
            const pair = provider.createKeyPair();
            const key = decodePublicKey(encodePublicKey(pair));
            const secret = decodeSecret(encodeSecret(pair));
            assert.equal(encodePublicKey(pair)[0], 'P');
            assert.equal(encodeSecret(pair)[0], 'S');
            assert.deepEqual({ ...key, keysecret: secret.keysecret }, pair);
            assert.ok(provider.isKeyPair({ ...key, keysecret: secret.keysecret }));
        }
    });

    it('a string that is cut off or changed is refused', () => {
        for (const [text, decode] of [[encodePublicKey(KEY), decodePublicKey], [encodeSecret(SECRET), decodeSecret]] as const) {
            for (let cut = 1; cut < text.length; cut++) {
                assert.throws(() => decode(text.slice(0, text.length - cut)), /^Error: Not a (public key|secret) string/, `${cut} characters cut off the end`);
            }
            assert.throws(() => decode(text.slice(1)), /^Error: Not a (public key|secret) string/, 'the first character missing');
            for (let at = 0; at < text.length; at++) {
                const other = BASE32[(BASE32.indexOf(text[at]) + 1 + (at % 31)) % 32];
                assert.throws(() => decode(text.slice(0, at) + other + text.slice(at + 1)), /^Error: Not a (public key|secret) string/, `character ${at} changed`);
            }
            assert.throws(() => decode(text.slice(0, 10) + text.slice(11)), /^Error: Not a (public key|secret) string/, 'one character left out');
            assert.throws(() => decode(text.slice(0, 10) + text[11] + text[10] + text.slice(12)), /^Error: Not a (public key|secret) string/, 'two characters swapped');
        }
    });

    it('another spelling of the same bytes is refused', () => {
        const text = encodePublicKey(KEY);
        assert.throws(() => decodePublicKey(text.toLowerCase()), /Base32 in upper case, without padding/);
        assert.throws(() => decodePublicKey(`${text}====`), /Base32 in upper case, without padding/);
        assert.throws(() => decodePublicKey(` ${text}`), /Base32 in upper case, without padding/);
        assert.throws(() => decodePublicKey(`${text}\n`), /Base32 in upper case, without padding/);
        assert.throws(() => decodePublicKey(''), /incomplete/);
        assert.throws(() => decodePublicKey(PUBLIC_KEY.toString('hex')), /Base32 in upper case, without padding/, 'the key in hex');
        assert.throws(() => decodePublicKey(PUBLIC_KEY.toString('base64')), /Base32 in upper case, without padding/, 'the key in Base64');
        assert.throws(() => decodePublicKey(KEY.publickey[0]), /^Error: Not a public key string/, 'the entry of the key, without scheme and checksum');
        assert.throws(() => decodePublicKey(undefined as unknown as string), /^Error: Not a public key string/);
    });

    it('a secret given as a public key, and a public key given as a secret, are refused by their kind', () => {
        assert.throws(() => decodePublicKey(encodeSecret(SECRET)), /Not a public key string: it is a secret string/);
        assert.throws(() => decodeSecret(encodePublicKey(KEY)), /Not a secret string: it is a public key string/);
        // also when the secret and the public key of the scheme have the same length, and before the scheme is looked at:
        // 32 bytes each in these two schemes, which are not implemented yet
        for (const scheme of [SCHEME_ED25519, SCHEME_SECP256K1_SCHNORR]) {
            const bytes = Buffer.alloc(32, 7);
            assert.throws(() => decodePublicKey(keyString(SECRET_KIND, scheme, bytes)), /Not a public key string: it is a secret string/);
            assert.throws(() => decodeSecret(keyString(PUBLIC, scheme, bytes)), /Not a secret string: it is a public key string/);
            assert.throws(() => decodePublicKey(keyString(PUBLIC, scheme, bytes)), /is not implemented/);
        }
        // the same key bytes under the other kind: a string that differs from the first character on
        assert.throws(() => decodePublicKey(keyString(SECRET_KIND, 'secp256k1', PUBLIC_KEY)), /it is a secret string/);
        assert.throws(() => decodePublicKey(keyString(0x00, 'secp256k1', PUBLIC_KEY)), /unknown kind/);
        assert.throws(() => decodeSecret(keyString(0x79, 'secp256k1', PRIVATE_KEY)), /unknown kind/);
    });

    it('the format version and the key length are checked', () => {
        assert.deepEqual(decodePublicKey(keyString(PUBLIC, 'secp256k1', PUBLIC_KEY, 1)), KEY);
        assert.throws(() => decodePublicKey(keyString(PUBLIC, 'secp256k1', PUBLIC_KEY, 0)), /unknown format version 0/);
        assert.throws(() => decodePublicKey(keyString(PUBLIC, 'secp256k1', PUBLIC_KEY, 2)), /unknown format version 2/);
        assert.throws(() => decodeSecret(keyString(SECRET_KIND, 'secp256k1', PRIVATE_KEY, 2)), /unknown format version 2/);
        // a correct checksum over fields whose key length says more or fewer bytes than there are
        assert.throws(() => decodePublicKey(keyString(PUBLIC, 'secp256k1', PUBLIC_KEY, 1, 32)), /the key length does not match/);
        assert.throws(() => decodePublicKey(keyString(PUBLIC, 'secp256k1', PUBLIC_KEY, 1, 34)), /the key length does not match/);
        assert.throws(() => decodePublicKey(keyString(PUBLIC, 'secp256k1', PUBLIC_KEY, 1, 0)), /the key length does not match/);
        assert.throws(() => decodeSecret(keyString(SECRET_KIND, 'secp256k1', PRIVATE_KEY, 1, 0x2000)), /the key length does not match/);
    });

    it('the scheme is read from the string: an unknown name and a scheme that is not implemented are refused', () => {
        assert.throws(() => decodePublicKey(keyString(PUBLIC, 'secp256k2', PUBLIC_KEY)), /unknown signature scheme/);
        assert.throws(() => decodePublicKey(keyString(PUBLIC, 'SECP256K1', PUBLIC_KEY)), /unknown signature scheme/);
        assert.throws(() => decodeSecret(keyString(SECRET_KIND, SCHEME_MLDSA87, Buffer.alloc(32, 7))), /The signature scheme ml-dsa-87 is not implemented/);
        // a hybrid has a form of its own: its name in this form, with the two keys joined, is refused
        assert.throws(() => decodePublicKey(keyString(PUBLIC, SCHEME_SECP256K1_MLDSA65, Buffer.alloc(1985, 7))), /Not a public key string: unknown format version 1/);
        // a well-formed string whose key bytes are no key of its scheme
        assert.throws(() => decodePublicKey(keyString(PUBLIC, 'secp256k1', PUBLIC_KEY.subarray(1))), /Not the bytes of a public key/);
        assert.throws(() => decodeSecret(keyString(SECRET_KIND, 'secp256k1', PRIVATE_KEY.subarray(1))), /has 32 bytes/);
    });

    it('writing refuses a key that is not well formed', () => {
        assert.throws(() => encodePublicKey({ ...KEY, publickey: [KEY.publickey[0].toLowerCase()] }), /Not a well-formed public key/);
        assert.throws(() => encodeSecret({ ...SECRET, keysecret: PRIVATE_KEY.toString('hex') }), /Base32 of its 32 bytes/);
        assert.throws(() => encodePublicKey({ ...KEY, scheme: 'none' as unknown as PublicKey['scheme'] }), /is not implemented/);
    });
});
