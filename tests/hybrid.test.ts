/**
 * The provider of the hybrid scheme 'secp256k1+ml-dsa-65' against the key vectors of the Streembit hybrid
 * signature and address specification (section 9.3, the keys of its test mnemonic; section 9.5, the signature
 * cases that are about the signature itself) and against implementations that share no code with src/:
 * tiny-secp256k1 for the ECDSA part, @noble/post-quantum for the ML-DSA part, and a Base32 written out below.
 *
 * From outside the hybrid is a scheme like any other: the same provider functions, a public key and a signature
 * that are lists (here of two entries, secp256k1 first, ML-DSA-65 second), and a secret that is one text. The
 * secret holds the two secrets as fields, and so do its key strings, in the entries form, format version 2.
 * A caller written for any scheme, as the SDK is, uses it through the calls it already makes.
 *
 *   npm test
 *
 * The seed and keys below are public test values. Never use them for anything but tests.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';

import * as ecc from 'tiny-secp256k1';
import { ml_dsa65 as noble } from '@noble/post-quantum/ml-dsa.js';
import { blake2b } from '@noble/hashes/blake2.js';

import { getCrypto, implementedSchemes, encodePublicKey, decodePublicKey, encodeSecret, decodeSecret, SCHEME_SECP256K1, SCHEME_SECP256R1, SCHEME_ED25519, SCHEME_MLDSA65, SCHEME_SECP256K1_MLDSA65, SCHEME_ED25519_MLDSA65 } from '../src';
import type { KeyPair, PublicKey, Secret, Signature, SignatureScheme } from '../src';
import { SchemeProvider } from '../src/provider';
import { HybridProvider } from '../src/providers/hybrid';

const SCHEME = SCHEME_SECP256K1_MLDSA65;
const COIN_TYPE = 19640701;

/** The seed of the specification's test mnemonic and the keys of its accounts: the secp256k1 key, the ML-DSA seed, and the ML-DSA public key by its BLAKE2b-256 hash */
const SPEC = {
    seed: '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840',
    accounts: [
        { account: 0, index: 0, privateKey: '26cf91088c641af09588d845ff7c1c354c6b2c0d911010adfaf44a4447e15860', publicKey: '039d8e8e9816a8b76818b0efb635577785c026be5d3b46e18241930ab9dd2136cd', mldsaSeed: '0e3177d3fe7fcbd7caa5b7f0fdd2e208da818fa1f32fb637b772ab40ccf6579a', mldsaPublicKeyHash: 'a3f0231f25f1e30da179c9b40f456a03bc5275dc4c63c4935c7cd86cd0138d58' },
        { account: 0, index: 1, privateKey: '65548c4e30c1a15dab3fc3272fe6a59f3629296a485c6a375bc03d51972c05d9', publicKey: '03314ffa45cd5604a12f520aa60948038823cc2ef401fd3b12ae6eccc36ca63b35', mldsaSeed: '335f588bb3274e28c4fcfab9709235a23a00bcc960f09f499640f29b881251b1', mldsaPublicKeyHash: '3d50be99f0e8b03e08e1b6c544e28bf121ab481d4e7ca8f979835d85afb9b138' },
        { account: 1, index: 0, privateKey: '6a2abefdddd3c49c482455fd13dae01dadf4f3f152ffcbed40d48df65ca1a99a', publicKey: '02ae61cd47996178bd44124a87ff43cc956a5bc2650d3d6316b6dc154c82b1bf70', mldsaSeed: '49780fc2019910f217f90fe97134cad0c1c311b4242f7a37daff7b1363ecb36b', mldsaPublicKeyHash: '2f7225d2b586cf85f87ac2e88939fe4e1a619cf771399487dc6ce6766ac53e52' }
    ]
};

const hybrid = getCrypto(SCHEME);
const seed = Buffer.from(SPEC.seed, 'hex');
/** The bytes to sign: any bytes, here a text */
const DATA = Buffer.from('the bytes of a file, a message or a transaction', 'utf8');
/** The context the caller gives; the package sets none */
const CONTEXT = Buffer.from('streembit', 'utf8');
const OPTIONS = { context: CONTEXT };
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ORDER = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');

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

/** Entries as fields, built without src/: their count, then each entry with its length of two bytes */
function fields(entries: Uint8Array[], count = entries.length): Buffer {
    return Buffer.concat([Buffer.from([count]), ...entries.flatMap(entry => [Buffer.from([entry.length >>> 8, entry.length & 0xff]), Buffer.from(entry)])]);
}

/** The secret of the hybrid of its two secrets, built without src/: one text, the Base32 of the two secrets as fields */
function secretOf(privateKey: Uint8Array, mldsaSeed: Uint8Array): Secret {
    return { keysecret: b32(fields([privateKey, mldsaSeed])), scheme: SCHEME };
}

/** The two secrets inside a secret of the hybrid, read without src/: count 2, length 32, the secp256k1 key, length 32, the ML-DSA seed */
function secretParts(keysecret: string): [Buffer, Buffer] {
    const bytes = unb32(keysecret);
    assert.equal(bytes.length, 69);
    assert.deepEqual([bytes[0], bytes.readUInt16BE(1), bytes.readUInt16BE(35)], [2, 32, 32]);
    return [bytes.subarray(3, 35), bytes.subarray(37, 69)];
}

function pad32(part: Buffer): Buffer {
    const trimmed = part[0] === 0 && part.length > 32 ? part.subarray(1) : part;
    return Buffer.concat([Buffer.alloc(32 - trimmed.length), trimmed]);
}

/** The r and s of a DER ECDSA signature, each 32 bytes. DER: 30 len 02 rlen r 02 slen s */
function derParts(der: Buffer): { r: Buffer; s: Buffer } {
    const rLen = der[3];
    const sLen = der[5 + rLen];
    return { r: pad32(der.subarray(4, 4 + rLen)), s: pad32(der.subarray(6 + rLen, 6 + rLen + sLen)) };
}

/** One DER integer: minimal, with a leading zero byte when the high bit is set */
function derInteger(value: Buffer): Buffer {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start++;
    const trimmed = value.subarray(start);
    const body = trimmed[0] & 0x80 ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed;
    return Buffer.concat([Buffer.from([0x02, body.length]), body]);
}

function derOf(r: Buffer, s: Buffer): Buffer {
    const body = Buffer.concat([derInteger(r), derInteger(s)]);
    return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

/** tiny-secp256k1 verifies the ECDSA entry over SHA-256 of the data with the secp256k1 entry of the key */
function ecdsaPartVerifies(data: Uint8Array, signature: Signature, key: PublicKey): boolean {
    const { r, s } = derParts(unb32(signature.signature[0]));
    return ecc.verify(sha256(data), unb32(key.publickey[0]), Buffer.concat([r, s]));
}

/** @noble/post-quantum verifies the ML-DSA entry over the data with the ML-DSA entry of the key */
function mldsaPartVerifies(data: Uint8Array, signature: Signature, key: PublicKey, context?: Uint8Array): boolean {
    try {
        return noble.verify(unb32(signature.signature[1]), data, unb32(key.publickey[1]), context === undefined ? {} : { context });
    } catch {
        return false;
    }
}

/** A hybrid signature made without src/: tiny-secp256k1 signs SHA-256 of the data (low-S), @noble/post-quantum signs the data */
function signedElsewhere(data: Uint8Array, privateKey: Uint8Array, mldsaSeed: Uint8Array, context?: Uint8Array): Signature {
    const compact = Buffer.from(ecc.sign(sha256(data), privateKey));
    const mldsa = noble.sign(data, noble.keygen(mldsaSeed).secretKey, context === undefined ? {} : { context });
    return { scheme: SCHEME, signature: [b32(derOf(compact.subarray(0, 32), compact.subarray(32, 64))), b32(mldsa)] };
}

const PRIVATE_KEY = Buffer.from(SPEC.accounts[0].privateKey, 'hex');
const MLDSA_SEED = Buffer.from(SPEC.accounts[0].mldsaSeed, 'hex');
const OTHER_PRIVATE_KEY = Buffer.from(SPEC.accounts[1].privateKey, 'hex');
const OTHER_MLDSA_SEED = Buffer.from(SPEC.accounts[1].mldsaSeed, 'hex');

/** The secret, the key pair and the public key of the specification's account 0, index 0, and the key pair of account 0, index 1 */
const SECRET: Secret = secretOf(PRIVATE_KEY, MLDSA_SEED);
const PAIR: KeyPair = hybrid.keyPairOf(SECRET);
const KEY: PublicKey = { publickey: PAIR.publickey, scheme: SCHEME };
const OTHER: KeyPair = hybrid.keyPairOf(secretOf(OTHER_PRIVATE_KEY, OTHER_MLDSA_SEED));

describe('hybrid secp256k1+ml-dsa-65 provider: keys', () => {
    it('is a provider like every other, made of its two parts', () => {
        assert.ok(hybrid instanceof HybridProvider);
        assert.ok(hybrid instanceof SchemeProvider);
        assert.equal(hybrid.scheme, SCHEME);
        assert.equal(getCrypto(SCHEME), hybrid);
        assert.ok(implementedSchemes().includes(SCHEME));
        assert.deepEqual((hybrid as HybridProvider).parts.map(part => part.scheme), [SCHEME_SECP256K1, SCHEME_MLDSA65]);
        assert.deepEqual([hybrid.entries, hybrid.secretLength, hybrid.publicKeyLength], [2, 69, 1985]);
    });

    it('derives both secrets of the specification from the seed of its test mnemonic and builds both public keys', () => {
        for (const spec of SPEC.accounts) {
            const secret = hybrid.deriveSecret(seed, COIN_TYPE, spec.account, spec.index);
            assert.deepEqual(secret, secretOf(Buffer.from(spec.privateKey, 'hex'), Buffer.from(spec.mldsaSeed, 'hex')));
            assert.equal(typeof secret.keysecret, 'string');
            assert.equal(secret.keysecret.length, 111);
            assert.deepEqual(secretParts(secret.keysecret).map(part => hex(part)), [spec.privateKey, spec.mldsaSeed]);
            const pair = hybrid.keyPairOf(secret);
            assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'publickey', 'scheme']);
            assert.equal(pair.scheme, SCHEME);
            assert.equal(pair.keysecret, secret.keysecret);
            assert.equal(pair.publickey.length, 2);
            assert.equal(pair.publickey[0], base32OfHex(spec.publicKey));
            assert.equal(pair.publickey[0].length, 53);
            assert.equal(pair.publickey[1].length, 3124);
            assert.equal(hex(blake2b(unb32(pair.publickey[1]), { dkLen: 32 })), spec.mldsaPublicKeyHash);
            // the entries are those of the two single schemes, from the same seed
            const k1 = getCrypto(SCHEME_SECP256K1).deriveSecret(seed, COIN_TYPE, spec.account, spec.index);
            const mldsa = getCrypto(SCHEME_MLDSA65).deriveSecret(seed, COIN_TYPE, spec.account, spec.index);
            assert.deepEqual(secretParts(secret.keysecret).map(part => b32(part)), [k1.keysecret, mldsa.keysecret]);
            assert.deepEqual(pair.publickey, [getCrypto(SCHEME_SECP256K1).keyPairOf(k1).publickey[0], getCrypto(SCHEME_MLDSA65).keyPairOf(mldsa).publickey[0]]);
            // the public key bytes are the two keys joined, secp256k1 first: what an address is hashed from
            const joined = hybrid.publicKeyBytes(pair);
            assert.equal(joined.length, 1985);
            assert.equal(hex(joined.subarray(0, 33)), spec.publicKey);
            assert.ok(Buffer.from(joined.subarray(33)).equals(unb32(pair.publickey[1])));
            assert.deepEqual(hybrid.publicKeyFromBytes(joined), { publickey: pair.publickey, scheme: SCHEME });
            // the secret bytes are the fields, and back
            assert.ok(Buffer.from(hybrid.secretBytes(secret)).equals(fields([Buffer.from(spec.privateKey, 'hex'), Buffer.from(spec.mldsaSeed, 'hex')])));
            assert.deepEqual(hybrid.secretFromBytes(hybrid.secretBytes(secret)), secret);
        }
        assert.throws(() => hybrid.deriveSecret(seed, COIN_TYPE, -1, 0), /non-negative integers/);
        assert.throws(() => hybrid.deriveSecret(seed, COIN_TYPE, 0, 1.5), /non-negative integers/);
    });

    it('creates a new random key pair: one secret text holding two secrets, and the two public keys that belong to them', () => {
        const pair = hybrid.createKeyPair();
        assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'publickey', 'scheme']);
        assert.equal(pair.scheme, SCHEME);
        assert.match(pair.keysecret, /^[A-Z2-7]{111}$/);
        const [privateKey, mldsaSeed] = secretParts(pair.keysecret);
        assert.ok(!privateKey.equals(mldsaSeed));
        assert.equal(pair.publickey.length, 2);
        assert.equal(b32(ecc.pointFromScalar(privateKey, true)!), pair.publickey[0]);
        assert.equal(b32(noble.keygen(mldsaSeed).publicKey), pair.publickey[1]);
        assert.ok(hybrid.isPublicKey(pair));
        assert.ok(hybrid.isKeyPair(pair));
        assert.notEqual(hybrid.createKeyPair().keysecret, pair.keysecret);
    });

    it('keyPairOf refuses a secret of another scheme or another form', () => {
        const text = SECRET.keysecret;
        assert.throws(() => hybrid.keyPairOf({ keysecret: text, scheme: SCHEME_SECP256K1 }), /not of the scheme secp256k1\+ml-dsa-65/);
        assert.throws(() => hybrid.keyPairOf({ keysecret: text.toLowerCase(), scheme: SCHEME }), /Base32 of its 69 bytes/);
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(PRIVATE_KEY), scheme: SCHEME }), /Base32 of its 69 bytes/, 'the secret of a single scheme');
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(Buffer.concat([PRIVATE_KEY, MLDSA_SEED])), scheme: SCHEME }), /Base32 of its 69 bytes/, 'the two secrets joined, without their lengths');
        assert.throws(() => hybrid.keyPairOf({ keysecret: [b32(PRIVATE_KEY), b32(MLDSA_SEED)] as unknown as string, scheme: SCHEME }), /Base32 of its 69 bytes/, 'a list');
        // 69 bytes that are not two secrets of 32 bytes as fields
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(fields([PRIVATE_KEY, MLDSA_SEED], 3)), scheme: SCHEME }), /Not a well-formed secret of the scheme secp256k1\+ml-dsa-65/, 'an entry count of 3');
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(fields([PRIVATE_KEY, MLDSA_SEED], 1)), scheme: SCHEME }), /Not a well-formed secret/, 'an entry count of 1');
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(fields([PRIVATE_KEY.subarray(1), Buffer.concat([MLDSA_SEED, Buffer.from([0])])])), scheme: SCHEME }), /Not a well-formed secret/, 'entries of 31 and 33 bytes');
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(Buffer.alloc(69)), scheme: SCHEME }), /Not a well-formed secret/, 'no entry');
        assert.throws(() => hybrid.keyPairOf(undefined as unknown as Secret), /not of the scheme/);
        // well formed, and still no key: zero is no secp256k1 private key
        assert.throws(() => hybrid.keyPairOf(secretOf(Buffer.alloc(32), MLDSA_SEED)));
        assert.throws(() => hybrid.secretFromBytes(Buffer.alloc(68)), /has 69 bytes/);
        assert.throws(() => hybrid.secretFromBytes(Buffer.alloc(69)), /Not a well-formed secret/);
    });

    it('isPublicKey: two entries, the secp256k1 key first and the ML-DSA key second, each well formed', () => {
        const [first, second] = KEY.publickey;
        assert.ok(hybrid.isPublicKey(KEY));
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [second, first] }), 'the two keys in the other order');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first] }), 'the secp256k1 key alone');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [second] }), 'the ML-DSA key alone');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first, second, second] }), 'three entries');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [] }), 'no entry');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [b32(Buffer.concat([unb32(first), unb32(second)]))] }), 'the two keys joined into one entry');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first.toLowerCase(), second] }), 'lower case');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first, second.toLowerCase()] }), 'lower case');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first, `${second}A`] }), 'a character too many');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first, b32(unb32(second).subarray(1))] }), 'an ML-DSA key of 1,951 bytes');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [b32(unb32(first).subarray(1)), second] }), 'a secp256k1 key of 32 bytes');
        assert.ok(!hybrid.isPublicKey({ ...KEY, scheme: SCHEME_SECP256K1 }), 'another scheme');
        assert.ok(!hybrid.isPublicKey({ publickey: [first], scheme: SCHEME_SECP256K1 }), 'a public key of a part is no public key of the hybrid');
        assert.ok(!hybrid.isPublicKey(undefined as unknown as PublicKey));
        assert.throws(() => hybrid.publicKeyBytes({ ...KEY, publickey: [first] }), /Not a well-formed public key of the scheme secp256k1\+ml-dsa-65/);
        assert.throws(() => hybrid.publicKeyFromBytes(unb32(first)), /Not the bytes of a public key of the scheme secp256k1\+ml-dsa-65/);
        // the single schemes do not take the hybrid's key
        assert.ok(!getCrypto(SCHEME_SECP256K1).isPublicKey(KEY));
        assert.ok(!getCrypto(SCHEME_MLDSA65).isPublicKey(KEY));
    });

    it('isKeyPair: both secrets belong to their public keys', () => {
        assert.ok(hybrid.isKeyPair(PAIR));
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: OTHER.keysecret }), 'the secrets of another key');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: secretOf(PRIVATE_KEY, OTHER_MLDSA_SEED).keysecret }), 'the ML-DSA seed of another key');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: secretOf(OTHER_PRIVATE_KEY, MLDSA_SEED).keysecret }), 'the secp256k1 secret of another key');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, publickey: [PAIR.publickey[0], OTHER.publickey[1]] }), 'the ML-DSA public key of another secret');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: b32(PRIVATE_KEY) }), 'one secret');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: '' }));
        assert.ok(!hybrid.isKeyPair({ ...PAIR, scheme: SCHEME_SECP256K1 }));
    });
});

describe('hybrid secp256k1+ml-dsa-65 provider: sign and verify', () => {
    it('sign gives two entries, the ECDSA signature first and the ML-DSA signature second, and each part verifies elsewhere (case 1)', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        assert.deepEqual(Object.keys(signature), ['scheme', 'signature']);
        assert.equal(signature.scheme, SCHEME);
        assert.equal(signature.signature.length, 2);
        assert.equal(unb32(signature.signature[0])[0], 0x30, 'DER');
        assert.match(signature.signature[1], /^[A-Z2-7]{5295}$/);
        assert.ok(hybrid.verify(DATA, signature, KEY, OPTIONS));
        assert.ok(ecdsaPartVerifies(DATA, signature, KEY));
        assert.ok(mldsaPartVerifies(DATA, signature, KEY, CONTEXT));
        // each entry is a signature of the part's own scheme, under the same key
        assert.ok(getCrypto(SCHEME_SECP256K1).verify(DATA, { scheme: SCHEME_SECP256K1, signature: [signature.signature[0]] }, { publickey: [KEY.publickey[0]], scheme: SCHEME_SECP256K1 }));
        assert.ok(getCrypto(SCHEME_MLDSA65).verify(DATA, { scheme: SCHEME_MLDSA65, signature: [signature.signature[1]] }, { publickey: [KEY.publickey[1]], scheme: SCHEME_MLDSA65 }, OPTIONS));
        // a key pair is a secret too; any bytes can be signed, also none
        assert.ok(hybrid.verify(DATA, await hybrid.sign(DATA, PAIR, OPTIONS), PAIR, OPTIONS));
        assert.ok(hybrid.verify(new Uint8Array(0), await hybrid.sign(new Uint8Array(0), SECRET, OPTIONS), KEY, OPTIONS));
        const large = randomBytes(100000);
        assert.ok(hybrid.verify(large, await hybrid.sign(large, SECRET, OPTIONS), KEY, OPTIONS));
    });

    it('a signature made by tiny-secp256k1 and @noble/post-quantum verifies here (case 2)', () => {
        assert.ok(hybrid.verify(DATA, signedElsewhere(DATA, PRIVATE_KEY, MLDSA_SEED, CONTEXT), KEY, OPTIONS));
    });

    it('the context comes from the caller: an ML-DSA part made without it, or with another, is rejected (case 3)', async () => {
        assert.ok(!hybrid.verify(DATA, signedElsewhere(DATA, PRIVATE_KEY, MLDSA_SEED), KEY, OPTIONS), 'made without the context');
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        assert.ok(!hybrid.verify(DATA, signature, KEY), 'verified without the context');
        assert.ok(!hybrid.verify(DATA, signature, KEY, { context: Buffer.from('another', 'utf8') }), 'another context');
        // the ECDSA part takes no context and still verifies on its own
        assert.ok(ecdsaPartVerifies(DATA, signature, KEY));
        // without a context on both sides the signature verifies: no context is the empty context
        const plain = await hybrid.sign(DATA, SECRET);
        assert.ok(hybrid.verify(DATA, plain, KEY));
        assert.ok(!hybrid.verify(DATA, plain, KEY, OPTIONS));
    });

    it('one valid part is not enough: either entry changed by one bit is rejected (cases 4 and 5)', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const ecdsa = unb32(signature.signature[0]);
        ecdsa[ecdsa.length - 1] ^= 0x01;
        const changedEcdsa: Signature = { scheme: SCHEME, signature: [b32(ecdsa), signature.signature[1]] };
        assert.ok(!hybrid.verify(DATA, changedEcdsa, KEY, OPTIONS));
        assert.ok(mldsaPartVerifies(DATA, changedEcdsa, KEY, CONTEXT), 'the ML-DSA part alone is still valid');

        const mldsa = unb32(signature.signature[1]);
        mldsa[1000] ^= 0x01;
        const changedMldsa: Signature = { scheme: SCHEME, signature: [signature.signature[0], b32(mldsa)] };
        assert.ok(!hybrid.verify(DATA, changedMldsa, KEY, OPTIONS));
        assert.ok(ecdsaPartVerifies(DATA, changedMldsa, KEY), 'the ECDSA part alone is still valid');
    });

    it('a signature with an entry missing, repeated or in the other order is rejected (case 6)', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const [ecdsa, mldsa] = signature.signature;
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [ecdsa] }, KEY, OPTIONS), 'the ML-DSA signature removed');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [mldsa] }, KEY, OPTIONS), 'the ECDSA signature removed');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [mldsa, ecdsa] }, KEY, OPTIONS), 'the other order');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [ecdsa, ecdsa] }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [ecdsa, mldsa, mldsa] }, KEY, OPTIONS), 'three entries');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [] }, KEY, OPTIONS), 'no entry');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: undefined as unknown as string[] }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, undefined as unknown as Signature, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, signature, undefined as unknown as PublicKey, OPTIONS));
        assert.ok(!hybrid.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0]] }, OPTIONS), 'a key with one entry');
        assert.ok(!hybrid.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[1], KEY.publickey[0]] }, OPTIONS), 'the keys in the other order');
    });

    it('a signature or a key under another scheme name is rejected (case 7)', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        assert.ok(!hybrid.verify(DATA, { ...signature, scheme: SCHEME_SECP256K1 }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, { ...signature, scheme: SCHEME_MLDSA65 }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, signature, { ...KEY, scheme: SCHEME_SECP256K1 }, OPTIONS));
        // the single schemes do not take a hybrid signature or key either
        assert.ok(!getCrypto(SCHEME_SECP256K1).verify(DATA, signature, KEY));
        assert.ok(!getCrypto(SCHEME_MLDSA65).verify(DATA, signature, KEY, OPTIONS));
    });

    it('a part replaced by a valid signature of another key is rejected under this key, and verifies under the key it belongs to (case 8)', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const other = await hybrid.sign(DATA, OTHER, OPTIONS);
        const mixed: Signature = { scheme: SCHEME, signature: [signature.signature[0], other.signature[1]] };
        assert.ok(!hybrid.verify(DATA, mixed, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, mixed, OTHER, OPTIONS));
        // with the ML-DSA public key replaced too, the signature verifies: it is the signature of another hybrid key
        assert.ok(hybrid.verify(DATA, mixed, { publickey: [KEY.publickey[0], OTHER.publickey[1]], scheme: SCHEME }, OPTIONS));
        assert.ok(!hybrid.verify(DATA, signature, OTHER, OPTIONS), 'another key');
    });

    it('changed data is rejected (case 9)', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const changed = Buffer.from(DATA);
        changed[0] ^= 0x01;
        assert.ok(!hybrid.verify(changed, signature, KEY, OPTIONS));
        assert.ok(!hybrid.verify(Buffer.concat([DATA, Buffer.from([0])]), signature, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, await hybrid.sign(Buffer.from('other data'), SECRET, OPTIONS), KEY, OPTIONS));
    });

    it('two signatures of the same data differ in both entries, and both verify (case 10)', async () => {
        const first = await hybrid.sign(DATA, SECRET, OPTIONS);
        const second = await hybrid.sign(DATA, SECRET, OPTIONS);
        assert.notEqual(first.signature[0], second.signature[0]);
        assert.notEqual(first.signature[1], second.signature[1]);
        assert.ok(hybrid.verify(DATA, first, KEY, OPTIONS));
        assert.ok(hybrid.verify(DATA, second, KEY, OPTIONS));
        // the parts of two valid signatures of the same data and key can be put together: each part stands for itself
        assert.ok(hybrid.verify(DATA, { scheme: SCHEME, signature: [first.signature[0], second.signature[1]] }, KEY, OPTIONS));
    });

    it('a high-S ECDSA entry is rejected, which tiny-secp256k1 accepts as valid ECDSA (case 12)', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const { r, s } = derParts(unb32(signature.signature[0]));
        const flipped = Buffer.from((ORDER - BigInt('0x' + s.toString('hex'))).toString(16).padStart(64, '0'), 'hex');
        const highS: Signature = { scheme: SCHEME, signature: [b32(derOf(r, flipped)), signature.signature[1]] };
        assert.ok(ecdsaPartVerifies(DATA, highS, KEY));
        assert.ok(!hybrid.verify(DATA, highS, KEY, OPTIONS));
    });

    it('every other written form of an entry of the key or of the signature is rejected (cases 13 and 14)', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const [ecdsa, mldsa] = signature.signature;
        const [first, second] = KEY.publickey;
        const otherBits = (text: string): string => text.slice(0, -1) + BASE32[BASE32.indexOf(text.slice(-1)) ^ 1];
        const signatures: Array<[string, string[]]> = [
            ['the ECDSA entry in lower case', [ecdsa.toLowerCase(), mldsa]],
            ['the ML-DSA entry in lower case', [ecdsa, mldsa.toLowerCase()]],
            ['the ECDSA entry in hex', [unb32(ecdsa).toString('hex'), mldsa]],
            ['the ML-DSA entry in Base64', [ecdsa, unb32(mldsa).toString('base64')]],
            ['the ECDSA entry with padding', [`${ecdsa}=`, mldsa]],
            ['the ML-DSA entry with a character too many', [ecdsa, `${mldsa}A`]],
            ['the ML-DSA entry with unused bits that are not zero', [ecdsa, otherBits(mldsa)]],
            ['the ML-DSA entry cut off', [ecdsa, b32(unb32(mldsa).subarray(0, 3308))]]
        ];
        for (const [label, entries] of signatures) {
            assert.ok(!hybrid.verify(DATA, { scheme: SCHEME, signature: entries }, KEY, OPTIONS), label);
        }
        assert.ok(unb32(otherBits(mldsa)).equals(unb32(mldsa)));
        const keys: Array<[string, string[]]> = [
            ['the secp256k1 key in lower case', [first.toLowerCase(), second]],
            ['the ML-DSA key in lower case', [first, second.toLowerCase()]],
            ['the secp256k1 key in hex', [unb32(first).toString('hex'), second]],
            ['the ML-DSA key in Base64', [first, unb32(second).toString('base64')]],
            ['the ML-DSA key with unused bits that are not zero', [first, otherBits(second)]],
            ['the secp256k1 key with unused bits that are not zero', [otherBits(first), second]]
        ];
        for (const [label, entries] of keys) {
            assert.ok(!hybrid.verify(DATA, signature, { publickey: entries, scheme: SCHEME }, OPTIONS), label);
        }
    });

    it('verify answers as the two second implementations do together, for what is accepted and what is rejected', async () => {
        for (let round = 0; round < 8; round++) {
            const pair = hybrid.createKeyPair();
            const key: PublicKey = { publickey: pair.publickey, scheme: SCHEME };
            const other = hybrid.createKeyPair();
            const context = round % 2 === 0 ? CONTEXT : randomBytes(round * 30);
            const data = randomBytes(1 + round * 53);
            const signature = await hybrid.sign(data, pair, { context });
            const [privateKey, mldsaSeed] = secretParts(pair.keysecret);
            const elsewhere = signedElsewhere(data, privateKey, mldsaSeed, context);
            const changedData = Buffer.concat([data, Buffer.from([round])]);
            const cases: Array<[string, Uint8Array, Signature, PublicKey, boolean]> = [
                ['valid', data, signature, key, true],
                ['made elsewhere', data, elsewhere, key, true],
                ['the ECDSA part made here, the ML-DSA part elsewhere', data, { scheme: SCHEME, signature: [signature.signature[0], elsewhere.signature[1]] }, key, true],
                ['changed data', changedData, signature, key, false],
                ['another key', data, signature, { publickey: other.publickey, scheme: SCHEME }, false],
                ['the ECDSA key of another pair', data, signature, { publickey: [other.publickey[0], pair.publickey[1]], scheme: SCHEME }, false],
                ['the ML-DSA key of another pair', data, signature, { publickey: [pair.publickey[0], other.publickey[1]], scheme: SCHEME }, false]
            ];
            for (const [label, bytes, sig, publicKey, expected] of cases) {
                const here = hybrid.verify(bytes, sig, publicKey, { context });
                assert.equal(here, expected, label);
                assert.equal(here, ecdsaPartVerifies(bytes, sig, publicKey) && mldsaPartVerifies(bytes, sig, publicKey, context), `${label}: as the second implementations`);
            }
        }
    });

    it('sign refuses a secret of another scheme or another form', async () => {
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, scheme: SCHEME_SECP256K1 }, OPTIONS), /not of the scheme secp256k1\+ml-dsa-65/);
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, keysecret: SECRET.keysecret.toLowerCase() }, OPTIONS), /Base32 of its 69 bytes/);
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, keysecret: b32(PRIVATE_KEY) }, OPTIONS), /Base32 of its 69 bytes/);
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, keysecret: '' }, OPTIONS), /Base32 of its 69 bytes/);
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, keysecret: b32(Buffer.alloc(69)) }, OPTIONS), /Not a well-formed secret/);
        // a context that ML-DSA refuses makes the whole signing fail: no signature with one part is given out
        await assert.rejects(hybrid.sign(DATA, SECRET, { context: new Uint8Array(256) }));
    });
});

describe('hybrid secp256k1+ml-dsa-65 provider: key strings', () => {
    /** The key string of its fields, built without src/: the entries form, format version 2, each entry with its own length */
    function keyString(kind: number, entries: Uint8Array[], count = entries.length, version = 2, scheme: string = SCHEME): string {
        const all = Buffer.concat([Buffer.from([kind, version, scheme.length]), Buffer.from(scheme, 'ascii'), fields(entries, count)]);
        return b32(Buffer.concat([all, sha256(sha256(all)).subarray(0, 4)]));
    }

    /** A key string in the single-key form, format version 1, built without src/ */
    function singleKeyString(kind: number, scheme: string, keyBytes: Uint8Array): string {
        const all = Buffer.concat([Buffer.from([kind, 1, scheme.length]), Buffer.from(scheme, 'ascii'), Buffer.from([keyBytes.length >>> 8, keyBytes.length & 0xff]), keyBytes]);
        return b32(Buffer.concat([all, sha256(sha256(all)).subarray(0, 4)]));
    }

    const publicEntries = [Buffer.from(SPEC.accounts[0].publicKey, 'hex'), unb32(PAIR.publickey[1])];
    const secretEntries = [PRIVATE_KEY, MLDSA_SEED];

    it('the public key string holds both keys, each with its length, and reads back to the two entries', () => {
        const text = encodePublicKey(PAIR);
        assert.equal(text, keyString(0x78, publicEntries));
        assert.equal(text.length, 3226);
        assert.equal(text[0], 'P');
        assert.match(text, /^[A-Z2-7]+$/);
        assert.deepEqual(decodePublicKey(text), KEY);
        // the fields, read here without src/: format version 2, scheme name, entry count 2, length 33, key 1, length 1,952, key 2
        const bytes = unb32(text);
        assert.equal(bytes[1], 2);
        assert.equal(bytes.subarray(3, 22).toString('ascii'), 'secp256k1+ml-dsa-65');
        assert.equal(bytes[22], 2);
        assert.equal(bytes.readUInt16BE(23), 33);
        assert.equal(hex(bytes.subarray(25, 58)), SPEC.accounts[0].publicKey);
        assert.equal(bytes.readUInt16BE(58), 1952);
        assert.equal(bytes.length, 60 + 1952 + 4);
    });

    it('the secret string holds both secrets, each with its length, and reads back to the secret', () => {
        const text = encodeSecret(PAIR);
        assert.equal(text, keyString(0x90, secretEntries));
        assert.equal(text.length, 152);
        assert.equal(text[0], 'S');
        assert.deepEqual(decodeSecret(text), SECRET);
        assert.equal(typeof decodeSecret(text).keysecret, 'string');
        assert.ok(hybrid.isKeyPair({ ...decodePublicKey(encodePublicKey(PAIR)), keysecret: decodeSecret(text).keysecret }));
        // the fields: entry count 2, length 32, the secp256k1 private key, length 32, the ML-DSA seed
        const bytes = unb32(text);
        assert.equal(bytes[22], 2);
        assert.equal(bytes.readUInt16BE(23), 32);
        assert.equal(hex(bytes.subarray(25, 57)), SPEC.accounts[0].privateKey);
        assert.equal(bytes.readUInt16BE(57), 32);
        assert.equal(hex(bytes.subarray(59, 91)), SPEC.accounts[0].mldsaSeed);
    });

    it('the strings of a new key pair read back to the same key pair', () => {
        for (let round = 0; round < 5; round++) {
            const pair = hybrid.createKeyPair();
            assert.deepEqual({ ...decodePublicKey(encodePublicKey(pair)), keysecret: decodeSecret(encodeSecret(pair)).keysecret }, pair);
        }
    });

    it('a string with a count, a length or an order of entries that is not the scheme\'s is refused', () => {
        const [first, second] = publicEntries;
        assert.throws(() => decodePublicKey(keyString(0x78, [first])), /Not the entries of a public key of the scheme secp256k1\+ml-dsa-65/, 'one key');
        assert.throws(() => decodePublicKey(keyString(0x78, [second, first])), /Not the entries of a public key/, 'the other order');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second, second])), /Not the entries of a public key/, 'three keys');
        assert.throws(() => decodePublicKey(keyString(0x78, [Buffer.concat([first, second])])), /Not the entries of a public key/, 'the two keys joined into one entry');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second.subarray(1)])), /Not the entries of a public key/, 'key 2 a byte short');
        assert.throws(() => decodePublicKey(keyString(0x78, [first.subarray(1), second])), /Not the entries of a public key/, 'key 1 a byte short');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second], 1)), /Not a public key string: there are bytes left after the last entry/, 'an entry count of 1 over two entries');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second], 3)), /Not a public key string: the entries do not match the entry count/, 'an entry count of 3 over two entries');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second], 0)), /Not a public key string: it has no entry/);
        assert.throws(() => decodeSecret(keyString(0x90, [secretEntries[0]])), /Not the entries of a secret of the scheme secp256k1\+ml-dsa-65/, 'one secret');
        assert.throws(() => decodeSecret(keyString(0x90, [Buffer.concat(secretEntries)])), /Not the entries of a secret/, 'the two secrets joined into one entry');
        assert.throws(() => decodeSecret(keyString(0x90, [secretEntries[0], secretEntries[1].subarray(1)])), /Not the entries of a secret/, 'secret 2 a byte short');
        assert.throws(() => decodePublicKey(encodeSecret(PAIR)), /it is a secret string/);
        assert.throws(() => decodeSecret(encodePublicKey(PAIR)), /it is a public key string/);
        const text = encodePublicKey(PAIR);
        assert.throws(() => decodePublicKey(text.slice(0, -1)), /Not a public key string/);
        assert.throws(() => decodePublicKey(text.slice(0, 100) + (text[100] === 'A' ? 'B' : 'A') + text.slice(101)), /the checksum does not match/);
    });

    it('a scheme has one form: the hybrid is not read from the single-key form, nor a single scheme from the entries form', () => {
        const single = getCrypto(SCHEME_SECP256K1).keyPairOf({ keysecret: b32(PRIVATE_KEY), scheme: SCHEME_SECP256K1 });
        // the single scheme's strings are as they were: format version 1, 82 and 80 characters
        assert.equal(encodePublicKey(single), singleKeyString(0x78, 'secp256k1', publicEntries[0]));
        assert.equal(encodePublicKey(single).length, 82);
        assert.equal(encodeSecret(single), singleKeyString(0x90, 'secp256k1', PRIVATE_KEY));
        assert.equal(encodeSecret(single).length, 80);
        assert.deepEqual(decodeSecret(encodeSecret(single)), { keysecret: b32(PRIVATE_KEY), scheme: SCHEME_SECP256K1 });
        // the hybrid's name in the single-key form, with the two keys joined or with its secret bytes
        assert.throws(() => decodePublicKey(singleKeyString(0x78, SCHEME, Buffer.concat(publicEntries))), /Not a public key string: unknown format version 1/);
        assert.throws(() => decodeSecret(singleKeyString(0x90, SCHEME, fields(secretEntries))), /Not a secret string: unknown format version 1/);
        // a single scheme's name in the entries form
        assert.throws(() => decodePublicKey(keyString(0x78, [publicEntries[0]], 1, 2, 'secp256k1')), /Not a public key string: unknown format version 2/);
        assert.throws(() => decodeSecret(keyString(0x90, [PRIVATE_KEY], 1, 2, 'secp256k1')), /Not a secret string: unknown format version 2/);
        assert.throws(() => decodePublicKey(keyString(0x78, publicEntries, 2, 3)), /unknown format version 3/);
        // writing refuses a secret that is not the hybrid's
        assert.throws(() => encodeSecret({ keysecret: b32(PRIVATE_KEY), scheme: SCHEME }), /Base32 of its 69 bytes/);
        assert.throws(() => encodePublicKey({ publickey: [PAIR.publickey[0]], scheme: SCHEME }), /Not a well-formed public key of the scheme secp256k1\+ml-dsa-65/);
    });
});

describe('a caller written for any scheme, the scheme held in a variable', () => {
    /** What a caller such as the SDK does with a scheme it is given: only the functions every provider has, and the secret as one text */
    async function useScheme(scheme: SignatureScheme): Promise<void> {
        const provider: SchemeProvider = getCrypto(scheme);
        // an implemented scheme answers, also for a key that is none
        assert.equal(provider.isPublicKey({ publickey: [], scheme }), false);

        const created: KeyPair = provider.createKeyPair();
        const keysecret: string = created.keysecret;
        assert.equal(typeof keysecret, 'string');
        const pair: KeyPair = provider.keyPairOf({ keysecret, scheme });
        assert.deepEqual(pair, created);
        assert.ok(provider.isKeyPair({ keysecret, publickey: pair.publickey, scheme }));

        const derived = provider.deriveSecret(seed, COIN_TYPE, 0, 0);
        assert.equal(typeof derived.keysecret, 'string');
        assert.ok(provider.isKeyPair(provider.keyPairOf({ keysecret: derived.keysecret, scheme })));

        const signature = await provider.sign(DATA, { keysecret, scheme }, { context: CONTEXT });
        assert.equal(signature.scheme, scheme);
        assert.equal(signature.signature.length, pair.publickey.length);
        assert.ok(provider.verify(DATA, { scheme, signature: signature.signature }, { publickey: pair.publickey, scheme }, { context: CONTEXT }));
        assert.ok(!provider.verify(Buffer.concat([DATA, Buffer.from([0])]), signature, { publickey: pair.publickey, scheme }, { context: CONTEXT }));

        // the bytes an address is hashed from, and the strings a person keeps
        assert.equal(provider.publicKeyBytes({ publickey: pair.publickey, scheme }).length, provider.publicKeyLength);
        const publicText = encodePublicKey({ publickey: pair.publickey, scheme });
        const secretText = encodeSecret({ keysecret, scheme });
        assert.equal(publicText[0], 'P');
        assert.equal(secretText[0], 'S');
        assert.deepEqual(decodePublicKey(publicText), { publickey: pair.publickey, scheme });
        assert.deepEqual(decodeSecret(secretText), { keysecret, scheme });
        assert.deepEqual(provider.keyPairOf({ keysecret: decodeSecret(secretText).keysecret, scheme: decodeSecret(secretText).scheme }), pair);
    }

    for (const scheme of [SCHEME_SECP256K1, SCHEME_SECP256R1, SCHEME_ED25519, SCHEME_MLDSA65, SCHEME_SECP256K1_MLDSA65, SCHEME_ED25519_MLDSA65] as const) {
        it(`${scheme}: the same calls create, derive, sign, verify, and write and read the keys`, async () => {
            await useScheme(scheme);
        });
    }

    it('every implemented scheme is covered', () => {
        assert.deepEqual(implementedSchemes(), [SCHEME_SECP256K1, SCHEME_SECP256R1, SCHEME_ED25519, SCHEME_MLDSA65, SCHEME_SECP256K1_MLDSA65, SCHEME_ED25519_MLDSA65]);
    });
});
