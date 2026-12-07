/**
 * The provider of the scheme 'ml-dsa-65' (ML-DSA-65, FIPS 204, the pure variant) against the key vectors of the
 * Streembit hybrid signature and address specification (section 9.3, the ML-DSA seeds and public keys of its test
 * mnemonic) and against implementations that share no code with src/: @noble/post-quantum for the keys, the
 * signing and the verifying, the bip32 library for the derivation, and a Base32 written out below. The provider
 * itself signs and verifies through node:crypto.
 *
 *   npm test
 *
 * The seed and keys below are public test values. Never use them for anything but tests.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';

import { BIP32Factory } from 'bip32';
import * as ecc from 'tiny-secp256k1';
import { ml_dsa65 as noble } from '@noble/post-quantum/ml-dsa.js';
import { blake2b } from '@noble/hashes/blake2.js';

import { getCrypto, encodePublicKey, decodePublicKey, encodeSecret, decodeSecret, SCHEME_MLDSA65, SCHEME_SECP256K1 } from '../src';
import type { KeyPair, PublicKey, Secret, Signature } from '../src';

const COIN_TYPE = 19640701;
const PUBLIC_KEY_BYTES = 1952;
const SIGNATURE_BYTES = 3309;

/** The seed of the specification's test mnemonic, and its ML-DSA seeds and public keys: the BLAKE2b-256 hash and the first and last 8 bytes */
const SPEC = {
    seed: '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840',
    accounts: [
        { account: 0, index: 0, path: "m/44'/19640701'/0'/1'/0'", mldsaSeed: '0e3177d3fe7fcbd7caa5b7f0fdd2e208da818fa1f32fb637b772ab40ccf6579a', publicKeyHash: 'a3f0231f25f1e30da179c9b40f456a03bc5275dc4c63c4935c7cd86cd0138d58', first: 'da6c28a1b2c760f6', last: 'c9b0bda052491d1a' },
        { account: 0, index: 1, path: "m/44'/19640701'/0'/1'/1'", mldsaSeed: '335f588bb3274e28c4fcfab9709235a23a00bcc960f09f499640f29b881251b1', publicKeyHash: '3d50be99f0e8b03e08e1b6c544e28bf121ab481d4e7ca8f979835d85afb9b138', first: 'fac995de00ff2a0a', last: '4d09b5ac82b97a6b' },
        { account: 1, index: 0, path: "m/44'/19640701'/1'/1'/0'", mldsaSeed: '49780fc2019910f217f90fe97134cad0c1c311b4242f7a37daff7b1363ecb36b', publicKeyHash: '2f7225d2b586cf85f87ac2e88939fe4e1a619cf771399487dc6ce6766ac53e52', first: '94ca358fb244d6f4', last: '84366736748ebadf' }
    ]
};

const mldsa = getCrypto(SCHEME_MLDSA65);
const seed = Buffer.from(SPEC.seed, 'hex');
/** The bytes to sign: any bytes, here a text */
const DATA = Buffer.from('the bytes of a file, a message or a transaction', 'utf8');
/** A context a caller may give; the scheme itself knows none */
const CONTEXT = Buffer.from('streembit', 'utf8');
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Base32 of RFC 4648 in upper case, without padding */
function b32(bytes: Uint8Array): string {
    let bits = '';
    for (const byte of bytes) bits += byte.toString(2).padStart(8, '0');
    let out = '';
    for (let i = 0; i < bits.length; i += 5) out += BASE32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
    return out;
}

/** The bytes of a Base32 text */
function unb32(text: string): Buffer {
    let bits = '';
    for (const char of text) bits += BASE32.indexOf(char).toString(2).padStart(5, '0');
    const bytes = Buffer.alloc(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    return bytes;
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const base32OfHex = (text: string): string => b32(Buffer.from(text, 'hex'));
const sha256 = (data: Uint8Array): Buffer => createHash('sha256').update(data).digest();

/** The secret and the key pair of the specification's account 0, index 0 */
const SECRET: Secret = { keysecret: base32OfHex(SPEC.accounts[0].mldsaSeed), scheme: SCHEME_MLDSA65 };
const PAIR: KeyPair = mldsa.keyPairOf(SECRET);
const KEY: PublicKey = { publickey: PAIR.publickey, scheme: SCHEME_MLDSA65 };
const OTHER: KeyPair = mldsa.keyPairOf({ keysecret: base32OfHex(SPEC.accounts[1].mldsaSeed), scheme: SCHEME_MLDSA65 });
/** The keys of the same seed by @noble/post-quantum */
const NOBLE = noble.keygen(Buffer.from(SPEC.accounts[0].mldsaSeed, 'hex'));

/** @noble/post-quantum verifies the Base32 signature over the data with the Base32 key */
function nobleVerifies(data: Uint8Array, signatureBase32: string, publicKeyBase32: string, context?: Uint8Array): boolean {
    try {
        return noble.verify(unb32(signatureBase32), data, unb32(publicKeyBase32), context === undefined ? {} : { context });
    } catch {
        return false;
    }
}

/** @noble/post-quantum signs the data with the expanded private key of the seed; the signature in Base32 */
function nobleSigns(data: Uint8Array, seedBytes: Uint8Array, context?: Uint8Array): string {
    return b32(noble.sign(data, noble.keygen(seedBytes).secretKey, context === undefined ? {} : { context }));
}

describe('ml-dsa-65 provider: keys', () => {
    it('is the provider of the scheme, with its sizes', () => {
        assert.equal(mldsa.scheme, SCHEME_MLDSA65);
        assert.deepEqual([mldsa.entries, mldsa.secretLength, mldsa.publicKeyLength], [1, 32, PUBLIC_KEY_BYTES]);
    });

    it('derives the ML-DSA seeds of the specification and builds their public keys', () => {
        for (const spec of SPEC.accounts) {
            const secret = mldsa.deriveSecret(seed, COIN_TYPE, spec.account, spec.index);
            assert.deepEqual(secret, { keysecret: base32OfHex(spec.mldsaSeed), scheme: SCHEME_MLDSA65 });
            assert.equal(secret.keysecret.length, 52);
            const pair = mldsa.keyPairOf(secret);
            assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'publickey', 'scheme']);
            assert.equal(pair.publickey.length, 1);
            assert.equal(pair.publickey[0].length, 3124);
            const publicKey = mldsa.publicKeyBytes(pair);
            assert.equal(publicKey.length, PUBLIC_KEY_BYTES);
            assert.equal(hex(blake2b(publicKey, { dkLen: 32 })), spec.publicKeyHash);
            assert.equal(hex(publicKey.subarray(0, 8)), spec.first);
            assert.equal(hex(publicKey.subarray(-8)), spec.last);
            // the same key by @noble/post-quantum from the same seed
            assert.equal(pair.publickey[0], b32(noble.keygen(Buffer.from(spec.mldsaSeed, 'hex')).publicKey));
        }
    });

    it('derives like the bip32 library from a fresh seed, on m/44\'/<coin>\'/<account>\'/1\'/<index>\'', () => {
        const fresh = randomBytes(64);
        const root = BIP32Factory(ecc).fromSeed(fresh);
        for (const [coin, account, index] of [[COIN_TYPE, 0, 0], [COIN_TYPE, 3, 7], [1, 0, 2]]) {
            const node = root.derivePath(`m/44'/${coin}'/${account}'/1'/${index}'`);
            assert.equal(mldsa.deriveSecret(fresh, coin, account, index).keysecret, b32(node.privateKey!));
        }
        assert.notEqual(mldsa.deriveSecret(fresh, COIN_TYPE, 0, 0).keysecret, mldsa.deriveSecret(fresh, COIN_TYPE, 0, 1).keysecret);
        // not the secp256k1 key of the same account and index
        assert.notEqual(mldsa.deriveSecret(fresh, COIN_TYPE, 0, 0).keysecret, getCrypto(SCHEME_SECP256K1).deriveSecret(fresh, COIN_TYPE, 0, 0).keysecret);
        assert.throws(() => mldsa.deriveSecret(fresh, COIN_TYPE, -1, 0), /non-negative integers/);
        assert.throws(() => mldsa.deriveSecret(fresh, COIN_TYPE, 0, 1.5), /non-negative integers/);
        assert.throws(() => mldsa.deriveSecret(fresh, Number.NaN, 0, 0), /non-negative integers/);
        assert.throws(() => mldsa.deriveSecret(fresh, COIN_TYPE, 0, 2 ** 31));
    });

    it('creates a new random key pair that is a key pair of the scheme', () => {
        const pair = mldsa.createKeyPair();
        assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'publickey', 'scheme']);
        assert.equal(pair.scheme, SCHEME_MLDSA65);
        assert.match(pair.keysecret, /^[A-Z2-7]{52}$/);
        assert.equal(pair.publickey.length, 1);
        assert.match(pair.publickey[0], /^[A-Z2-7]{3124}$/);
        assert.equal(pair.publickey[0], b32(noble.keygen(unb32(pair.keysecret)).publicKey));
        assert.ok(mldsa.isPublicKey(pair));
        assert.ok(mldsa.isKeyPair(pair));
        assert.notEqual(mldsa.createKeyPair().keysecret, pair.keysecret);
    });

    it('keyPairOf refuses a secret of another scheme or another form', () => {
        const key = SECRET.keysecret;
        assert.throws(() => mldsa.keyPairOf({ keysecret: key, scheme: SCHEME_SECP256K1 }), /not of the scheme ml-dsa-65/);
        assert.throws(() => mldsa.keyPairOf({ keysecret: key.toLowerCase(), scheme: SCHEME_MLDSA65 }), /Base32 of its 32 bytes/);
        assert.throws(() => mldsa.keyPairOf({ keysecret: SPEC.accounts[0].mldsaSeed, scheme: SCHEME_MLDSA65 }), /Base32 of its 32 bytes/, 'the seed in hex');
        assert.throws(() => mldsa.keyPairOf({ keysecret: b32(unb32(key).subarray(1)), scheme: SCHEME_MLDSA65 }), /Base32 of its 32 bytes/);
        assert.throws(() => mldsa.keyPairOf({ keysecret: b32(Buffer.concat([unb32(key), unb32(key)])), scheme: SCHEME_MLDSA65 }), /Base32 of its 32 bytes/);
        assert.throws(() => mldsa.keyPairOf(undefined as unknown as Secret), /not of the scheme ml-dsa-65/);
        // every 32 bytes are a seed, also zero
        assert.equal(mldsa.keyPairOf({ keysecret: b32(Buffer.alloc(32)), scheme: SCHEME_MLDSA65 }).publickey[0], b32(noble.keygen(Buffer.alloc(32)).publicKey));
    });

    it('isPublicKey: one entry, Base32 as written by the package, 1,952 bytes', () => {
        const text = KEY.publickey[0];
        assert.ok(mldsa.isPublicKey(KEY));
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [unb32(text).toString('hex')] }), 'the key in hex');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [unb32(text).toString('base64')] }), 'the key in Base64');
        // other spellings of the same bytes
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [text.toLowerCase()] }), 'lower case');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [`${text}======`] }), 'with padding');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [`${text}A`] }), 'a character too many');
        const otherBits = BASE32[BASE32.indexOf(text.slice(-1)) ^ 1];
        assert.ok(unb32(text.slice(0, -1) + otherBits).equals(unb32(text)));
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [text.slice(0, -1) + otherBits] }), 'unused bits that are not zero');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [` ${text}`] }), 'a leading space');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [text, text] }), 'two entries');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [] }), 'no entry');
        assert.ok(!mldsa.isPublicKey({ ...KEY, scheme: SCHEME_SECP256K1 }), 'another scheme');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [b32(unb32(text).subarray(1))] }), '1,951 bytes');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [b32(Buffer.concat([unb32(text), Buffer.from([0])]))] }), '1,953 bytes');
        assert.ok(!mldsa.isPublicKey({ ...KEY, publickey: [undefined as unknown as string] }));
        assert.ok(!mldsa.isPublicKey(undefined as unknown as PublicKey));
        // FIPS 204 has no public key encoding that is refused: every 1,952 bytes are a public key
        assert.ok(mldsa.isPublicKey({ ...KEY, publickey: [b32(Buffer.alloc(PUBLIC_KEY_BYTES, 0xff))] }));
    });

    it('the public key bytes, and back', () => {
        const bytes = mldsa.publicKeyBytes(KEY);
        assert.equal(bytes.length, PUBLIC_KEY_BYTES);
        assert.ok(Buffer.from(bytes).equals(Buffer.from(NOBLE.publicKey)));
        assert.deepEqual(mldsa.publicKeyFromBytes(bytes), KEY);
        assert.throws(() => mldsa.publicKeyBytes({ ...KEY, scheme: SCHEME_SECP256K1 }), /Not a well-formed public key of the scheme ml-dsa-65/);
        assert.throws(() => mldsa.publicKeyFromBytes(bytes.subarray(1)), /Not the bytes of a public key of the scheme ml-dsa-65/);
    });

    it('isKeyPair: the secret belongs to the public key', () => {
        assert.ok(mldsa.isKeyPair(PAIR));
        assert.ok(!mldsa.isKeyPair({ ...PAIR, keysecret: OTHER.keysecret }), 'the secret of another key');
        assert.ok(!mldsa.isKeyPair({ ...PAIR, publickey: OTHER.publickey }), 'the public key of another secret');
        assert.ok(!mldsa.isKeyPair({ ...PAIR, keysecret: PAIR.keysecret.toLowerCase() }));
        assert.ok(!mldsa.isKeyPair({ ...PAIR, scheme: SCHEME_SECP256K1 }));
    });
});

describe('ml-dsa-65 provider: sign and verify', () => {
    it('sign takes bytes and a secret and gives the signature: the scheme and one entry', async () => {
        const signature = await mldsa.sign(DATA, SECRET);
        assert.deepEqual(Object.keys(signature), ['scheme', 'signature']);
        assert.equal(signature.scheme, SCHEME_MLDSA65);
        assert.equal(signature.signature.length, 1);
        assert.match(signature.signature[0], /^[A-Z2-7]{5295}$/);
        assert.equal(unb32(signature.signature[0]).length, SIGNATURE_BYTES);
        assert.equal(b32(unb32(signature.signature[0])), signature.signature[0]);
        assert.ok(mldsa.verify(DATA, signature, KEY));
        // a key pair is a secret too
        assert.ok(mldsa.verify(DATA, await mldsa.sign(DATA, PAIR), PAIR));
        // any bytes can be signed, also none; the data is signed as it is, not its hash
        assert.ok(mldsa.verify(new Uint8Array(0), await mldsa.sign(new Uint8Array(0), SECRET), KEY));
        const large = randomBytes(100000);
        assert.ok(mldsa.verify(large, await mldsa.sign(large, SECRET), KEY));
        assert.ok(!mldsa.verify(sha256(DATA), signature, KEY));
    });

    it('two signatures of the same data differ, and both verify here and under @noble/post-quantum', async () => {
        const first = await mldsa.sign(DATA, SECRET);
        const second = await mldsa.sign(DATA, SECRET);
        assert.notEqual(first.signature[0], second.signature[0]);
        for (const signature of [first, second]) {
            assert.ok(mldsa.verify(DATA, signature, KEY));
            assert.ok(nobleVerifies(DATA, signature.signature[0], KEY.publickey[0]));
        }
    });

    it('a signature made by @noble/post-quantum verifies here, without and with a context', async () => {
        const seedBytes = Buffer.from(SPEC.accounts[0].mldsaSeed, 'hex');
        assert.ok(mldsa.verify(DATA, { scheme: SCHEME_MLDSA65, signature: [nobleSigns(DATA, seedBytes)] }, KEY));
        assert.ok(mldsa.verify(DATA, { scheme: SCHEME_MLDSA65, signature: [nobleSigns(DATA, seedBytes, CONTEXT)] }, KEY, { context: CONTEXT }));
        assert.ok(!mldsa.verify(DATA, { scheme: SCHEME_MLDSA65, signature: [nobleSigns(DATA, seedBytes, CONTEXT)] }, KEY));
        assert.ok(!mldsa.verify(DATA, { scheme: SCHEME_MLDSA65, signature: [nobleSigns(DATA, seedBytes)] }, KEY, { context: CONTEXT }));
    });

    it('the context comes from the caller: a signature verifies only with the context it was made with', async () => {
        const signature = await mldsa.sign(DATA, SECRET, { context: CONTEXT });
        assert.ok(mldsa.verify(DATA, signature, KEY, { context: CONTEXT }));
        assert.ok(nobleVerifies(DATA, signature.signature[0], KEY.publickey[0], CONTEXT));
        assert.ok(!mldsa.verify(DATA, signature, KEY), 'verified without the context');
        assert.ok(!nobleVerifies(DATA, signature.signature[0], KEY.publickey[0]));
        assert.ok(!mldsa.verify(DATA, signature, KEY, { context: Buffer.from('streembit ', 'utf8') }), 'another context');
        assert.ok(!mldsa.verify(DATA, signature, KEY, { context: new Uint8Array(0) }), 'the empty context');

        // no context is the empty context
        const plain = await mldsa.sign(DATA, SECRET);
        assert.ok(mldsa.verify(DATA, plain, KEY, { context: new Uint8Array(0) }));
        assert.ok(mldsa.verify(DATA, await mldsa.sign(DATA, SECRET, { context: new Uint8Array(0) }), KEY));
        assert.ok(!mldsa.verify(DATA, plain, KEY, { context: CONTEXT }), 'made without the context');

        // a context has at most 255 bytes
        const longest = new Uint8Array(255).fill(7);
        assert.ok(mldsa.verify(DATA, await mldsa.sign(DATA, SECRET, { context: longest }), KEY, { context: longest }));
        await assert.rejects(mldsa.sign(DATA, SECRET, { context: new Uint8Array(256) }));
        assert.ok(!mldsa.verify(DATA, signature, KEY, { context: new Uint8Array(256) }));
        // a context that is not bytes
        await assert.rejects(mldsa.sign(DATA, SECRET, { context: 'streembit' as unknown as Uint8Array }));
        assert.ok(!mldsa.verify(DATA, signature, KEY, { context: 'streembit' as unknown as Uint8Array }));
    });

    it('verify rejects changed data, another key, a changed signature and a signature of other data', async () => {
        const signature = await mldsa.sign(DATA, SECRET);
        assert.ok(!mldsa.verify(Buffer.concat([DATA, Buffer.from([0])]), signature, KEY));
        const changed = Buffer.from(DATA);
        changed[0] ^= 0x01;
        assert.ok(!mldsa.verify(changed, signature, KEY));
        assert.ok(!mldsa.verify(DATA, signature, OTHER));
        const key = unb32(KEY.publickey[0]);
        key[100] ^= 0x01;
        assert.ok(!mldsa.verify(DATA, signature, { ...KEY, publickey: [b32(key)] }), 'the key changed by one bit');
        for (const at of [0, 1000, SIGNATURE_BYTES - 1]) {
            const bytes = unb32(signature.signature[0]);
            bytes[at] ^= 0x01;
            assert.ok(!mldsa.verify(DATA, { ...signature, signature: [b32(bytes)] }, KEY), `the signature changed at byte ${at}`);
            assert.ok(!nobleVerifies(DATA, b32(bytes), KEY.publickey[0]));
        }
        assert.ok(!mldsa.verify(DATA, await mldsa.sign(Buffer.from('other data'), SECRET), KEY));
    });

    it('verify rejects a signature of another length', async () => {
        const signature = await mldsa.sign(DATA, SECRET);
        const bytes = unb32(signature.signature[0]);
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [b32(bytes.subarray(0, SIGNATURE_BYTES - 1))] }, KEY), 'cut off');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [b32(Buffer.concat([bytes, Buffer.from([0])]))] }, KEY), 'a byte too many');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [''] }, KEY), 'empty');
    });

    it('verify rejects every other written form of a key or a signature', async () => {
        const signature = await mldsa.sign(DATA, SECRET);
        const text = signature.signature[0];
        const bytes = unb32(text);
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [bytes.toString('hex')] }, KEY), 'the signature in hex');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [bytes.toString('base64')] }, KEY), 'the signature in Base64');
        assert.ok(!mldsa.verify(DATA, signature, { ...KEY, publickey: [unb32(KEY.publickey[0]).toString('base64')] }), 'the key in Base64');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [text.toLowerCase()] }, KEY), 'lower case');
        assert.ok(!mldsa.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0].toLowerCase()] }), 'the key in lower case');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [`${text}=`] }, KEY), 'with padding');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [`${text}A`] }, KEY), 'a character too many');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [text.slice(0, 20) + '\n' + text.slice(20)] }, KEY), 'a line break');
        // 3,309 bytes leave 3 unused bits in the last character: another spelling of the same bytes
        const otherBits = BASE32[BASE32.indexOf(text.slice(-1)) ^ 1];
        assert.ok(unb32(text.slice(0, -1) + otherBits).equals(bytes));
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [text.slice(0, -1) + otherBits] }, KEY), 'unused bits that are not zero');
    });

    it('verify rejects a signature or a key of another shape: scheme, number of entries', async () => {
        const signature = await mldsa.sign(DATA, SECRET);
        assert.ok(!mldsa.verify(DATA, { ...signature, scheme: SCHEME_SECP256K1 }, KEY), 'a signature of another scheme');
        assert.ok(!mldsa.verify(DATA, signature, { ...KEY, scheme: SCHEME_SECP256K1 }), 'a key of another scheme');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [] }, KEY), 'no entry');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: [signature.signature[0], signature.signature[0]] }, KEY), 'two entries');
        assert.ok(!mldsa.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0], KEY.publickey[0]] }), 'two keys');
        assert.ok(!mldsa.verify(DATA, { ...signature, signature: undefined as unknown as string[] }, KEY));
        assert.ok(!mldsa.verify(DATA, undefined as unknown as Signature, KEY));
        assert.ok(!mldsa.verify(DATA, signature, undefined as unknown as PublicKey));
    });

    it('verify, done by node:crypto, answers as @noble/post-quantum does, for what is accepted and what is rejected', async () => {
        for (let round = 0; round < 12; round++) {
            const pair = mldsa.createKeyPair();
            const other = mldsa.createKeyPair();
            const context = round % 3 === 0 ? undefined : randomBytes(round * 20);
            const data = randomBytes(1 + round * 37);
            const signature = (await mldsa.sign(data, pair, { context })).signature[0];
            const changed = unb32(signature);
            changed[(round * 251) % SIGNATURE_BYTES] ^= 1 << (round % 8);
            const cases: Array<[string, Uint8Array, string, string, Uint8Array | undefined, boolean]> = [
                ['valid', data, signature, pair.publickey[0], context, true],
                ['made by @noble/post-quantum', data, nobleSigns(data, unb32(pair.keysecret), context), pair.publickey[0], context, true],
                ['changed data', Buffer.concat([data, Buffer.from([round])]), signature, pair.publickey[0], context, false],
                ['another key', data, signature, other.publickey[0], context, false],
                ['changed signature', data, b32(changed), pair.publickey[0], context, false],
                ['another context', data, signature, pair.publickey[0], Buffer.from('another context'), false]
            ];
            for (const [label, bytes, sig, publicKey, ctx, expected] of cases) {
                const here = mldsa.verify(bytes, { scheme: SCHEME_MLDSA65, signature: [sig] }, { publickey: [publicKey], scheme: SCHEME_MLDSA65 }, { context: ctx });
                assert.equal(here, expected, label);
                assert.equal(here, nobleVerifies(bytes, sig, publicKey, ctx), `${label}: as @noble/post-quantum`);
            }
        }
    });

    it('sign refuses a secret of another scheme or another form', async () => {
        await assert.rejects(mldsa.sign(DATA, { ...SECRET, scheme: SCHEME_SECP256K1 }), /not of the scheme ml-dsa-65/);
        await assert.rejects(mldsa.sign(DATA, { ...SECRET, keysecret: SECRET.keysecret.toLowerCase() }), /Base32 of its 32 bytes/);
        await assert.rejects(mldsa.sign(DATA, { ...SECRET, keysecret: '' }), /Base32 of its 32 bytes/);
    });
});

describe('ml-dsa-65 provider: key strings', () => {
    /** The key string of its fields, built without src/: the single-key form, format version 1 */
    function keyString(kind: number, keyBytes: Uint8Array): string {
        const fields = Buffer.concat([Buffer.from([kind, 1, SCHEME_MLDSA65.length]), Buffer.from(SCHEME_MLDSA65, 'ascii'), Buffer.from([keyBytes.length >>> 8, keyBytes.length & 0xff]), keyBytes]);
        return b32(Buffer.concat([fields, sha256(sha256(fields)).subarray(0, 4)]));
    }

    it('round trip, and equal to strings built without src/', () => {
        const publicText = encodePublicKey(PAIR);
        assert.equal(publicText, keyString(0x78, NOBLE.publicKey));
        assert.equal(publicText.length, 3152);
        assert.equal(publicText[0], 'P');
        assert.deepEqual(decodePublicKey(publicText), KEY);

        const secretText = encodeSecret(PAIR);
        assert.equal(secretText, keyString(0x90, Buffer.from(SPEC.accounts[0].mldsaSeed, 'hex')));
        assert.equal(secretText.length, 80);
        assert.equal(secretText[0], 'S');
        assert.deepEqual(decodeSecret(secretText), SECRET);

        assert.throws(() => decodePublicKey(secretText), /it is a secret string/);
        assert.throws(() => decodePublicKey(keyString(0x78, NOBLE.publicKey.subarray(1))), /Not the bytes of a public key of the scheme ml-dsa-65/);
        assert.throws(() => decodePublicKey(publicText.slice(0, -1)), /Not a public key string/);
    });
});
