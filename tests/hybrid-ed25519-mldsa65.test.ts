/**
 * The provider of the hybrid scheme 'ed25519+ml-dsa-65' against implementations that share no code with src/:
 * @noble/curves in its strict mode for the Ed25519 part, @noble/post-quantum for the ML-DSA part, SLIP-0010 for
 * ed25519 written out below on node:crypto, and a Base32 written out below. The seed is the seed of the test
 * mnemonic of the Streembit hybrid signature and address specification (section 9.2); the ML-DSA seeds are those
 * of its section 9.3, and the Ed25519 keys are those of the same seed at the path of the scheme 'ed25519'.
 *
 * The hybrid is the provider class of 'secp256k1+ml-dsa-65' (./hybrid.test.ts) with other parts: a public key and
 * a signature that are lists of two entries, Ed25519 first, ML-DSA-65 second, and a secret that is one text. The
 * secret holds the two secrets as fields, and so do its key strings, in the entries form, format version 2.
 *
 *   npm test
 *
 * The seed and keys below are public test values. Never use them for anything but tests.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';

import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 as noble } from '@noble/post-quantum/ml-dsa.js';
import { blake2b } from '@noble/hashes/blake2.js';

import { getCrypto, implementedSchemes, encodePublicKey, decodePublicKey, encodeSecret, decodeSecret, SCHEME_ED25519, SCHEME_MLDSA65, SCHEME_SECP256K1_MLDSA65, SCHEME_ED25519_MLDSA65 } from '../src';
import type { KeyPair, PublicKey, Secret, Signature } from '../src';
import { SchemeProvider } from '../src/provider';
import { HybridProvider } from '../src/providers/hybrid';

const SCHEME = SCHEME_ED25519_MLDSA65;
const COIN_TYPE = 19640701;

/** The seed of the specification's test mnemonic and the keys of its accounts: the Ed25519 seed and public key, the ML-DSA seed, and the ML-DSA public key by its BLAKE2b-256 hash */
const SPEC = {
    seed: '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840',
    accounts: [
        { account: 0, index: 0, ed25519Seed: '870b42d9bd60b14eb83abc118495099d846d7f5e1e5ef0ada18de393fe2ceacd', publicKey: '106337594dd420a40fb683f61cd24847c43265e744c89bd0209b5737d71f159a', mldsaSeed: '0e3177d3fe7fcbd7caa5b7f0fdd2e208da818fa1f32fb637b772ab40ccf6579a', mldsaPublicKeyHash: 'a3f0231f25f1e30da179c9b40f456a03bc5275dc4c63c4935c7cd86cd0138d58' },
        { account: 0, index: 1, ed25519Seed: '31c1cf2d9afda8a7735b90d6d1d02e1b7cf97c818caf819717de69dcd3d66d9e', publicKey: 'd4215c694f6b510dac929c7cfbefb457f4bc2f16980eaf9dd865a0680b60190b', mldsaSeed: '335f588bb3274e28c4fcfab9709235a23a00bcc960f09f499640f29b881251b1', mldsaPublicKeyHash: '3d50be99f0e8b03e08e1b6c544e28bf121ab481d4e7ca8f979835d85afb9b138' },
        { account: 1, index: 0, ed25519Seed: 'ba191d19372435ff81fef07aec3ec7fad2137141e1736f12e22f1529d9b054eb', publicKey: 'be6df6c96e67e91bf4fa8ddc229d0b6b0b289cad82d8dac9b35b4804cd704e3a', mldsaSeed: '49780fc2019910f217f90fe97134cad0c1c311b4242f7a37daff7b1363ecb36b', mldsaPublicKeyHash: '2f7225d2b586cf85f87ac2e88939fe4e1a619cf771399487dc6ce6766ac53e52' }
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
/** The order of the group of the base point of ed25519 */
const ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;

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

/**
 * SLIP-0010 for ed25519, written out without src/: the 32-byte private key of the node at a path whose every index is hardened.
 * I = HMAC-SHA512("ed25519 seed", seed); for each index, I = HMAC-SHA512(right half of I, 0x00 || left half of I || index + 2^31 as 4 bytes big-endian).
 */
function slip10Ed25519(walletSeed: Uint8Array, indexes: number[]): Buffer {
    let node = createHmac('sha512', 'ed25519 seed').update(walletSeed).digest();
    for (const index of indexes) {
        const indexBytes = Buffer.alloc(4);
        indexBytes.writeUInt32BE(index + 0x80000000);
        node = createHmac('sha512', node.subarray(32)).update(Buffer.concat([Buffer.from([0]), node.subarray(0, 32), indexBytes])).digest();
    }
    return node.subarray(0, 32);
}

/** Entries as fields, built without src/: their count, then each entry with its length of two bytes */
function fields(entries: Uint8Array[], count = entries.length): Buffer {
    return Buffer.concat([Buffer.from([count]), ...entries.flatMap(entry => [Buffer.from([entry.length >>> 8, entry.length & 0xff]), Buffer.from(entry)])]);
}

/** The secret of the hybrid of its two secrets, built without src/: one text, the Base32 of the two secrets as fields */
function secretOf(ed25519Seed: Uint8Array, mldsaSeed: Uint8Array): Secret {
    return { keysecret: b32(fields([ed25519Seed, mldsaSeed])), scheme: SCHEME };
}

/** The two secrets inside a secret of the hybrid, read without src/: count 2, length 32, the Ed25519 seed, length 32, the ML-DSA seed */
function secretParts(keysecret: string): [Buffer, Buffer] {
    const bytes = unb32(keysecret);
    assert.equal(bytes.length, 69);
    assert.deepEqual([bytes[0], bytes.readUInt16BE(1), bytes.readUInt16BE(35)], [2, 32, 32]);
    return [bytes.subarray(3, 35), bytes.subarray(37, 69)];
}

/** @noble/curves verifies the Ed25519 entry over the data with the Ed25519 entry of the key, under the rules of RFC 8032 without the encodings ZIP-215 adds */
function ed25519PartVerifies(data: Uint8Array, signature: Signature, key: PublicKey): boolean {
    try {
        return ed25519.verify(unb32(signature.signature[0]), data, unb32(key.publickey[0]), { zip215: false });
    } catch {
        return false;
    }
}

/** @noble/post-quantum verifies the ML-DSA entry over the data with the ML-DSA entry of the key */
function mldsaPartVerifies(data: Uint8Array, signature: Signature, key: PublicKey, context?: Uint8Array): boolean {
    try {
        return noble.verify(unb32(signature.signature[1]), data, unb32(key.publickey[1]), context === undefined ? {} : { context });
    } catch {
        return false;
    }
}

/** A hybrid signature made without src/: @noble/curves signs the data with the Ed25519 seed, @noble/post-quantum signs the data */
function signedElsewhere(data: Uint8Array, ed25519Seed: Uint8Array, mldsaSeed: Uint8Array, context?: Uint8Array): Signature {
    const mldsa = noble.sign(data, noble.keygen(mldsaSeed).secretKey, context === undefined ? {} : { context });
    return { scheme: SCHEME, signature: [b32(ed25519.sign(data, ed25519Seed)), b32(mldsa)] };
}

/** The Ed25519 signature with the order of the group added to S: the same signature for an implementation that does not check S */
function addOrderToS(signature: string): string {
    const bytes = unb32(signature);
    const s = BigInt('0x' + Buffer.from(bytes.subarray(32)).reverse().toString('hex')) + ORDER;
    return b32(Buffer.concat([bytes.subarray(0, 32), Buffer.from(s.toString(16).padStart(64, '0'), 'hex').reverse()]));
}

/** Points of small order of ed25519, in their one encoding: the neutral point, the point of order 2, a point of order 4 and a point of order 8 */
const SMALL_ORDER: Array<[string, string]> = [
    ['the neutral point', '0100000000000000000000000000000000000000000000000000000000000000'],
    ['order 2', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'],
    ['order 4', '0000000000000000000000000000000000000000000000000000000000000000'],
    ['order 8', 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a']
];
/** The neutral point with y written as y + p: another encoding of the same point, which RFC 8032 refuses */
const NOT_CANONICAL = 'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f';

const ED25519_SEED = Buffer.from(SPEC.accounts[0].ed25519Seed, 'hex');
const MLDSA_SEED = Buffer.from(SPEC.accounts[0].mldsaSeed, 'hex');
const OTHER_ED25519_SEED = Buffer.from(SPEC.accounts[1].ed25519Seed, 'hex');
const OTHER_MLDSA_SEED = Buffer.from(SPEC.accounts[1].mldsaSeed, 'hex');

/** The secret, the key pair and the public key of account 0, index 0 of the test mnemonic, and the key pair of account 0, index 1 */
const SECRET: Secret = secretOf(ED25519_SEED, MLDSA_SEED);
const PAIR: KeyPair = hybrid.keyPairOf(SECRET);
const KEY: PublicKey = { publickey: PAIR.publickey, scheme: SCHEME };
const OTHER: KeyPair = hybrid.keyPairOf(secretOf(OTHER_ED25519_SEED, OTHER_MLDSA_SEED));

describe('hybrid ed25519+ml-dsa-65 provider: keys', () => {
    it('is a provider like every other, made of its two parts', () => {
        assert.ok(hybrid instanceof HybridProvider);
        assert.ok(hybrid instanceof SchemeProvider);
        assert.equal(hybrid.scheme, SCHEME);
        assert.equal(getCrypto(SCHEME), hybrid);
        assert.ok(implementedSchemes().includes(SCHEME));
        assert.deepEqual((hybrid as HybridProvider).parts.map(part => part.scheme), [SCHEME_ED25519, SCHEME_MLDSA65]);
        assert.deepEqual([hybrid.entries, hybrid.secretLength, hybrid.publicKeyLength], [2, 69, 1984]);
    });

    it('derives both secrets from the seed of the test mnemonic, each on its own path, and builds both public keys', () => {
        for (const spec of SPEC.accounts) {
            // the vectors themselves, by SLIP-0010 written out here and by @noble/curves
            assert.equal(hex(slip10Ed25519(seed, [44, COIN_TYPE, spec.account, 0, spec.index])), spec.ed25519Seed);
            assert.equal(hex(ed25519.getPublicKey(Buffer.from(spec.ed25519Seed, 'hex'))), spec.publicKey);

            const secret = hybrid.deriveSecret(seed, COIN_TYPE, spec.account, spec.index);
            assert.deepEqual(secret, secretOf(Buffer.from(spec.ed25519Seed, 'hex'), Buffer.from(spec.mldsaSeed, 'hex')));
            assert.equal(typeof secret.keysecret, 'string');
            assert.equal(secret.keysecret.length, 111);
            assert.deepEqual(secretParts(secret.keysecret).map(part => hex(part)), [spec.ed25519Seed, spec.mldsaSeed]);
            const pair = hybrid.keyPairOf(secret);
            assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'publickey', 'scheme']);
            assert.equal(pair.scheme, SCHEME);
            assert.equal(pair.keysecret, secret.keysecret);
            assert.equal(pair.publickey.length, 2);
            assert.equal(pair.publickey[0], base32OfHex(spec.publicKey));
            assert.equal(pair.publickey[0].length, 52);
            assert.equal(pair.publickey[1].length, 3124);
            assert.equal(pair.publickey[1], b32(noble.keygen(Buffer.from(spec.mldsaSeed, 'hex')).publicKey));
            assert.equal(hex(blake2b(unb32(pair.publickey[1]), { dkLen: 32 })), spec.mldsaPublicKeyHash);
            // the entries are those of the two single schemes, from the same seed
            const ed = getCrypto(SCHEME_ED25519).deriveSecret(seed, COIN_TYPE, spec.account, spec.index);
            const mldsa = getCrypto(SCHEME_MLDSA65).deriveSecret(seed, COIN_TYPE, spec.account, spec.index);
            assert.deepEqual(secretParts(secret.keysecret).map(part => b32(part)), [ed.keysecret, mldsa.keysecret]);
            assert.deepEqual(pair.publickey, [getCrypto(SCHEME_ED25519).keyPairOf(ed).publickey[0], getCrypto(SCHEME_MLDSA65).keyPairOf(mldsa).publickey[0]]);
            // the public key bytes are the two keys joined, Ed25519 first: what an address is hashed from
            const joined = hybrid.publicKeyBytes(pair);
            assert.equal(joined.length, 1984);
            assert.equal(hex(joined.subarray(0, 32)), spec.publicKey);
            assert.ok(Buffer.from(joined.subarray(32)).equals(unb32(pair.publickey[1])));
            assert.deepEqual(hybrid.publicKeyFromBytes(joined), { publickey: pair.publickey, scheme: SCHEME });
            // the secret bytes are the fields, and back
            assert.ok(Buffer.from(hybrid.secretBytes(secret)).equals(fields([Buffer.from(spec.ed25519Seed, 'hex'), Buffer.from(spec.mldsaSeed, 'hex')])));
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
        const [ed25519Seed, mldsaSeed] = secretParts(pair.keysecret);
        assert.ok(!ed25519Seed.equals(mldsaSeed));
        assert.equal(pair.publickey.length, 2);
        assert.equal(b32(ed25519.getPublicKey(ed25519Seed)), pair.publickey[0]);
        assert.equal(b32(noble.keygen(mldsaSeed).publicKey), pair.publickey[1]);
        assert.ok(hybrid.isPublicKey(pair));
        assert.ok(hybrid.isKeyPair(pair));
        assert.notEqual(hybrid.createKeyPair().keysecret, pair.keysecret);
    });

    it('keyPairOf refuses a secret of another scheme or another form', () => {
        const text = SECRET.keysecret;
        assert.throws(() => hybrid.keyPairOf({ keysecret: text, scheme: SCHEME_ED25519 }), /not of the scheme ed25519\+ml-dsa-65/);
        assert.throws(() => hybrid.keyPairOf({ keysecret: text, scheme: SCHEME_SECP256K1_MLDSA65 }), /not of the scheme ed25519\+ml-dsa-65/, 'the other hybrid');
        assert.throws(() => hybrid.keyPairOf({ keysecret: text.toLowerCase(), scheme: SCHEME }), /Base32 of its 69 bytes/);
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(ED25519_SEED), scheme: SCHEME }), /Base32 of its 69 bytes/, 'the secret of a single scheme');
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(Buffer.concat([ED25519_SEED, MLDSA_SEED])), scheme: SCHEME }), /Base32 of its 69 bytes/, 'the two secrets joined, without their lengths');
        assert.throws(() => hybrid.keyPairOf({ keysecret: [b32(ED25519_SEED), b32(MLDSA_SEED)] as unknown as string, scheme: SCHEME }), /Base32 of its 69 bytes/, 'a list');
        // 69 bytes that are not two secrets of 32 bytes as fields
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(fields([ED25519_SEED, MLDSA_SEED], 3)), scheme: SCHEME }), /Not a well-formed secret of the scheme ed25519\+ml-dsa-65/, 'an entry count of 3');
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(fields([ED25519_SEED, MLDSA_SEED], 1)), scheme: SCHEME }), /Not a well-formed secret/, 'an entry count of 1');
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(fields([ED25519_SEED.subarray(1), Buffer.concat([MLDSA_SEED, Buffer.from([0])])])), scheme: SCHEME }), /Not a well-formed secret/, 'entries of 31 and 33 bytes');
        assert.throws(() => hybrid.keyPairOf({ keysecret: b32(Buffer.alloc(69)), scheme: SCHEME }), /Not a well-formed secret/, 'no entry');
        assert.throws(() => hybrid.keyPairOf(undefined as unknown as Secret), /not of the scheme/);
        assert.throws(() => hybrid.secretFromBytes(Buffer.alloc(68)), /has 69 bytes/);
        assert.throws(() => hybrid.secretFromBytes(Buffer.alloc(69)), /Not a well-formed secret/);
        // every 32 bytes are a seed of both parts, zero included
        const zero = hybrid.keyPairOf(secretOf(Buffer.alloc(32), Buffer.alloc(32)));
        assert.equal(zero.publickey[0], b32(ed25519.getPublicKey(Buffer.alloc(32))));
        assert.ok(hybrid.isKeyPair(zero));
    });

    it('isPublicKey: two entries, the Ed25519 key first and the ML-DSA key second, each well formed', () => {
        const [first, second] = KEY.publickey;
        assert.ok(hybrid.isPublicKey(KEY));
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [second, first] }), 'the two keys in the other order');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first] }), 'the Ed25519 key alone');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [second] }), 'the ML-DSA key alone');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first, second, second] }), 'three entries');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [] }), 'no entry');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [b32(Buffer.concat([unb32(first), unb32(second)]))] }), 'the two keys joined into one entry');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first.toLowerCase(), second] }), 'lower case');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first, second.toLowerCase()] }), 'lower case');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first, `${second}A`] }), 'a character too many');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [first, b32(unb32(second).subarray(1))] }), 'an ML-DSA key of 1,951 bytes');
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [b32(unb32(first).subarray(1)), second] }), 'an Ed25519 key of 31 bytes');
        assert.ok(!hybrid.isPublicKey({ ...KEY, scheme: SCHEME_ED25519 }), 'another scheme');
        assert.ok(!hybrid.isPublicKey({ ...KEY, scheme: SCHEME_SECP256K1_MLDSA65 }), 'the other hybrid');
        assert.ok(!hybrid.isPublicKey({ publickey: [first], scheme: SCHEME_ED25519 }), 'a public key of a part is no public key of the hybrid');
        assert.ok(!hybrid.isPublicKey(undefined as unknown as PublicKey));
        // the rules of the Ed25519 part hold inside the hybrid: no point of small order, no other encoding of a point
        for (const [name, point] of SMALL_ORDER) {
            assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [base32OfHex(point), second] }), name);
        }
        assert.ok(!hybrid.isPublicKey({ ...KEY, publickey: [base32OfHex(NOT_CANONICAL), second] }), 'another encoding of a point');
        assert.throws(() => hybrid.publicKeyBytes({ ...KEY, publickey: [first] }), /Not a well-formed public key of the scheme ed25519\+ml-dsa-65/);
        assert.throws(() => hybrid.publicKeyFromBytes(unb32(first)), /Not the bytes of a public key of the scheme ed25519\+ml-dsa-65/);
        assert.throws(() => hybrid.publicKeyFromBytes(Buffer.concat([Buffer.from(SMALL_ORDER[1][1], 'hex'), unb32(second)])), /Not the entries of a public key of the scheme ed25519\+ml-dsa-65/, 'the right length, the Ed25519 key of small order');
        // the single schemes and the other hybrid do not take the hybrid's key
        assert.ok(!getCrypto(SCHEME_ED25519).isPublicKey(KEY));
        assert.ok(!getCrypto(SCHEME_MLDSA65).isPublicKey(KEY));
        assert.ok(!getCrypto(SCHEME_SECP256K1_MLDSA65).isPublicKey(KEY));
    });

    it('isKeyPair: both secrets belong to their public keys', () => {
        assert.ok(hybrid.isKeyPair(PAIR));
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: OTHER.keysecret }), 'the secrets of another key');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: secretOf(ED25519_SEED, OTHER_MLDSA_SEED).keysecret }), 'the ML-DSA seed of another key');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: secretOf(OTHER_ED25519_SEED, MLDSA_SEED).keysecret }), 'the Ed25519 seed of another key');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, publickey: [PAIR.publickey[0], OTHER.publickey[1]] }), 'the ML-DSA public key of another secret');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, publickey: [OTHER.publickey[0], PAIR.publickey[1]] }), 'the Ed25519 public key of another secret');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: b32(ED25519_SEED) }), 'one secret');
        assert.ok(!hybrid.isKeyPair({ ...PAIR, keysecret: '' }));
        assert.ok(!hybrid.isKeyPair({ ...PAIR, scheme: SCHEME_ED25519 }));
    });
});

describe('hybrid ed25519+ml-dsa-65 provider: sign and verify', () => {
    it('sign gives two entries, the Ed25519 signature first and the ML-DSA signature second, and each part verifies elsewhere', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        assert.deepEqual(Object.keys(signature), ['scheme', 'signature']);
        assert.equal(signature.scheme, SCHEME);
        assert.equal(signature.signature.length, 2);
        assert.match(signature.signature[0], /^[A-Z2-7]{103}$/);
        assert.equal(unb32(signature.signature[0]).length, 64);
        assert.match(signature.signature[1], /^[A-Z2-7]{5295}$/);
        assert.ok(hybrid.verify(DATA, signature, KEY, OPTIONS));
        assert.ok(ed25519PartVerifies(DATA, signature, KEY));
        assert.ok(mldsaPartVerifies(DATA, signature, KEY, CONTEXT));
        // each entry is a signature of the part's own scheme, under the same key
        assert.ok(getCrypto(SCHEME_ED25519).verify(DATA, { scheme: SCHEME_ED25519, signature: [signature.signature[0]] }, { publickey: [KEY.publickey[0]], scheme: SCHEME_ED25519 }));
        assert.ok(getCrypto(SCHEME_MLDSA65).verify(DATA, { scheme: SCHEME_MLDSA65, signature: [signature.signature[1]] }, { publickey: [KEY.publickey[1]], scheme: SCHEME_MLDSA65 }, OPTIONS));
        // a key pair is a secret too; any bytes can be signed, also none
        assert.ok(hybrid.verify(DATA, await hybrid.sign(DATA, PAIR, OPTIONS), PAIR, OPTIONS));
        assert.ok(hybrid.verify(new Uint8Array(0), await hybrid.sign(new Uint8Array(0), SECRET, OPTIONS), KEY, OPTIONS));
        const large = randomBytes(100000);
        assert.ok(hybrid.verify(large, await hybrid.sign(large, SECRET, OPTIONS), KEY, OPTIONS));
    });

    it('a signature made by @noble/curves and @noble/post-quantum verifies here', () => {
        assert.ok(hybrid.verify(DATA, signedElsewhere(DATA, ED25519_SEED, MLDSA_SEED, CONTEXT), KEY, OPTIONS));
    });

    it('the context comes from the caller and goes to the ML-DSA part: made without it, or with another, the signature is rejected', async () => {
        assert.ok(!hybrid.verify(DATA, signedElsewhere(DATA, ED25519_SEED, MLDSA_SEED), KEY, OPTIONS), 'made without the context');
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        assert.ok(!hybrid.verify(DATA, signature, KEY), 'verified without the context');
        assert.ok(!hybrid.verify(DATA, signature, KEY, { context: Buffer.from('another', 'utf8') }), 'another context');
        // the Ed25519 part takes no context and still verifies on its own
        assert.ok(ed25519PartVerifies(DATA, signature, KEY));
        // without a context on both sides the signature verifies: no context is the empty context
        const plain = await hybrid.sign(DATA, SECRET);
        assert.ok(hybrid.verify(DATA, plain, KEY));
        assert.ok(!hybrid.verify(DATA, plain, KEY, OPTIONS));
        // the Ed25519 entry is the same with and without a context
        assert.equal(plain.signature[0], signature.signature[0]);
    });

    it('one valid part is not enough: either entry changed by one bit is rejected', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const ed = unb32(signature.signature[0]);
        ed[ed.length - 1] ^= 0x01;
        const changedEd25519: Signature = { scheme: SCHEME, signature: [b32(ed), signature.signature[1]] };
        assert.ok(!hybrid.verify(DATA, changedEd25519, KEY, OPTIONS));
        assert.ok(mldsaPartVerifies(DATA, changedEd25519, KEY, CONTEXT), 'the ML-DSA part alone is still valid');

        const mldsa = unb32(signature.signature[1]);
        mldsa[1000] ^= 0x01;
        const changedMldsa: Signature = { scheme: SCHEME, signature: [signature.signature[0], b32(mldsa)] };
        assert.ok(!hybrid.verify(DATA, changedMldsa, KEY, OPTIONS));
        assert.ok(ed25519PartVerifies(DATA, changedMldsa, KEY), 'the Ed25519 part alone is still valid');
    });

    it('a signature with an entry missing, repeated or in the other order is rejected', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const [ed, mldsa] = signature.signature;
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [ed] }, KEY, OPTIONS), 'the ML-DSA signature removed');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [mldsa] }, KEY, OPTIONS), 'the Ed25519 signature removed');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [mldsa, ed] }, KEY, OPTIONS), 'the other order');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [ed, ed] }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [ed, mldsa, mldsa] }, KEY, OPTIONS), 'three entries');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: [] }, KEY, OPTIONS), 'no entry');
        assert.ok(!hybrid.verify(DATA, { ...signature, signature: undefined as unknown as string[] }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, undefined as unknown as Signature, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, signature, undefined as unknown as PublicKey, OPTIONS));
        assert.ok(!hybrid.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0]] }, OPTIONS), 'a key with one entry');
        assert.ok(!hybrid.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[1], KEY.publickey[0]] }, OPTIONS), 'the keys in the other order');
    });

    it('a signature or a key under another scheme name is rejected', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        assert.ok(!hybrid.verify(DATA, { ...signature, scheme: SCHEME_ED25519 }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, { ...signature, scheme: SCHEME_MLDSA65 }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, { ...signature, scheme: SCHEME_SECP256K1_MLDSA65 }, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, signature, { ...KEY, scheme: SCHEME_ED25519 }, OPTIONS));
        // the single schemes and the other hybrid do not take a signature or a key of this hybrid either
        assert.ok(!getCrypto(SCHEME_ED25519).verify(DATA, signature, KEY));
        assert.ok(!getCrypto(SCHEME_MLDSA65).verify(DATA, signature, KEY, OPTIONS));
        assert.ok(!getCrypto(SCHEME_SECP256K1_MLDSA65).verify(DATA, signature, KEY, OPTIONS));
        assert.ok(!getCrypto(SCHEME_SECP256K1_MLDSA65).verify(DATA, { ...signature, scheme: SCHEME_SECP256K1_MLDSA65 }, { ...KEY, scheme: SCHEME_SECP256K1_MLDSA65 }, OPTIONS));
    });

    it('a part replaced by a valid signature of another key is rejected under this key, and verifies under the key it belongs to', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const other = await hybrid.sign(DATA, OTHER, OPTIONS);
        const mixed: Signature = { scheme: SCHEME, signature: [signature.signature[0], other.signature[1]] };
        assert.ok(!hybrid.verify(DATA, mixed, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, mixed, OTHER, OPTIONS));
        // with the ML-DSA public key replaced too, the signature verifies: it is the signature of another hybrid key
        assert.ok(hybrid.verify(DATA, mixed, { publickey: [KEY.publickey[0], OTHER.publickey[1]], scheme: SCHEME }, OPTIONS));
        assert.ok(!hybrid.verify(DATA, signature, OTHER, OPTIONS), 'another key');
    });

    it('changed data is rejected', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const changed = Buffer.from(DATA);
        changed[0] ^= 0x01;
        assert.ok(!hybrid.verify(changed, signature, KEY, OPTIONS));
        assert.ok(!hybrid.verify(Buffer.concat([DATA, Buffer.from([0])]), signature, KEY, OPTIONS));
        assert.ok(!hybrid.verify(DATA, await hybrid.sign(Buffer.from('other data'), SECRET, OPTIONS), KEY, OPTIONS));
    });

    it('two signatures of the same data: the Ed25519 entries are equal, the ML-DSA entries differ, and both verify', async () => {
        const first = await hybrid.sign(DATA, SECRET, OPTIONS);
        const second = await hybrid.sign(DATA, SECRET, OPTIONS);
        assert.equal(first.signature[0], second.signature[0]);
        assert.equal(first.signature[0], b32(ed25519.sign(DATA, ED25519_SEED)), 'the signature of @noble/curves');
        assert.notEqual(first.signature[1], second.signature[1]);
        assert.ok(hybrid.verify(DATA, first, KEY, OPTIONS));
        assert.ok(hybrid.verify(DATA, second, KEY, OPTIONS));
        // the parts of two valid signatures of the same data and key can be put together: each part stands for itself
        assert.ok(hybrid.verify(DATA, { scheme: SCHEME, signature: [first.signature[0], second.signature[1]] }, KEY, OPTIONS));
    });

    it('the rules of the Ed25519 part hold inside the hybrid: the order added to S, a key of small order and another encoding are rejected', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const [ed, mldsa] = signature.signature;
        const other = addOrderToS(ed);
        assert.notEqual(other, ed);
        assert.equal(unb32(other).length, 64);
        assert.ok(!hybrid.verify(DATA, { scheme: SCHEME, signature: [other, mldsa] }, KEY, OPTIONS), 'the order of the group added to S');
        // R the neutral point and S zero: the equation of the signature holds for a key of small order, whatever the data
        const forged = b32(Buffer.concat([Buffer.from(SMALL_ORDER[0][1], 'hex'), Buffer.alloc(32)]));
        for (const [name, point] of SMALL_ORDER) {
            assert.ok(!hybrid.verify(DATA, { scheme: SCHEME, signature: [forged, mldsa] }, { publickey: [base32OfHex(point), KEY.publickey[1]], scheme: SCHEME }, OPTIONS), name);
        }
        const notCanonical = Buffer.from(NOT_CANONICAL, 'hex');
        assert.ok(!hybrid.verify(DATA, { scheme: SCHEME, signature: [forged, mldsa] }, { publickey: [b32(notCanonical), KEY.publickey[1]], scheme: SCHEME }, OPTIONS), 'the key in another encoding');
        assert.ok(!hybrid.verify(DATA, { scheme: SCHEME, signature: [b32(Buffer.concat([notCanonical, Buffer.alloc(32)])), mldsa] }, KEY, OPTIONS), 'R in another encoding');
        assert.ok(!hybrid.verify(DATA, { scheme: SCHEME, signature: [forged, mldsa] }, KEY, OPTIONS), 'R the neutral point and S zero under a key that is not of small order');
    });

    it('every other written form of an entry of the key or of the signature is rejected', async () => {
        const signature = await hybrid.sign(DATA, SECRET, OPTIONS);
        const [ed, mldsa] = signature.signature;
        const [first, second] = KEY.publickey;
        const otherBits = (text: string): string => text.slice(0, -1) + BASE32[BASE32.indexOf(text.slice(-1)) ^ 1];
        const signatures: Array<[string, string[]]> = [
            ['the Ed25519 entry in lower case', [ed.toLowerCase(), mldsa]],
            ['the ML-DSA entry in lower case', [ed, mldsa.toLowerCase()]],
            ['the Ed25519 entry in hex', [unb32(ed).toString('hex'), mldsa]],
            ['the ML-DSA entry in Base64', [ed, unb32(mldsa).toString('base64')]],
            ['the Ed25519 entry with padding', [`${ed}=`, mldsa]],
            ['the ML-DSA entry with a character too many', [ed, `${mldsa}A`]],
            ['the Ed25519 entry with unused bits that are not zero', [otherBits(ed), mldsa]],
            ['the ML-DSA entry with unused bits that are not zero', [ed, otherBits(mldsa)]],
            ['the Ed25519 entry cut off', [b32(unb32(ed).subarray(0, 63)), mldsa]],
            ['the ML-DSA entry cut off', [ed, b32(unb32(mldsa).subarray(0, 3308))]]
        ];
        for (const [label, entries] of signatures) {
            assert.ok(!hybrid.verify(DATA, { scheme: SCHEME, signature: entries }, KEY, OPTIONS), label);
        }
        assert.ok(unb32(otherBits(ed)).equals(unb32(ed)));
        assert.ok(unb32(otherBits(mldsa)).equals(unb32(mldsa)));
        const keys: Array<[string, string[]]> = [
            ['the Ed25519 key in lower case', [first.toLowerCase(), second]],
            ['the ML-DSA key in lower case', [first, second.toLowerCase()]],
            ['the Ed25519 key in hex', [unb32(first).toString('hex'), second]],
            ['the ML-DSA key in Base64', [first, unb32(second).toString('base64')]],
            ['the ML-DSA key with unused bits that are not zero', [first, otherBits(second)]],
            ['the Ed25519 key with unused bits that are not zero', [otherBits(first), second]]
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
            const [ed25519Seed, mldsaSeed] = secretParts(pair.keysecret);
            const elsewhere = signedElsewhere(data, ed25519Seed, mldsaSeed, context);
            const changedData = Buffer.concat([data, Buffer.from([round])]);
            const cases: Array<[string, Uint8Array, Signature, PublicKey, boolean]> = [
                ['valid', data, signature, key, true],
                ['made elsewhere', data, elsewhere, key, true],
                ['the Ed25519 part made here, the ML-DSA part elsewhere', data, { scheme: SCHEME, signature: [signature.signature[0], elsewhere.signature[1]] }, key, true],
                ['the order added to S of the Ed25519 part', data, { scheme: SCHEME, signature: [addOrderToS(signature.signature[0]), signature.signature[1]] }, key, false],
                ['changed data', changedData, signature, key, false],
                ['another key', data, signature, { publickey: other.publickey, scheme: SCHEME }, false],
                ['the Ed25519 key of another pair', data, signature, { publickey: [other.publickey[0], pair.publickey[1]], scheme: SCHEME }, false],
                ['the ML-DSA key of another pair', data, signature, { publickey: [pair.publickey[0], other.publickey[1]], scheme: SCHEME }, false]
            ];
            for (const [label, bytes, sig, publicKey, expected] of cases) {
                const here = hybrid.verify(bytes, sig, publicKey, { context });
                assert.equal(here, expected, label);
                assert.equal(here, ed25519PartVerifies(bytes, sig, publicKey) && mldsaPartVerifies(bytes, sig, publicKey, context), `${label}: as the second implementations`);
            }
        }
    });

    it('sign refuses a secret of another scheme or another form', async () => {
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, scheme: SCHEME_ED25519 }, OPTIONS), /not of the scheme ed25519\+ml-dsa-65/);
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, keysecret: SECRET.keysecret.toLowerCase() }, OPTIONS), /Base32 of its 69 bytes/);
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, keysecret: b32(ED25519_SEED) }, OPTIONS), /Base32 of its 69 bytes/);
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, keysecret: '' }, OPTIONS), /Base32 of its 69 bytes/);
        await assert.rejects(hybrid.sign(DATA, { ...SECRET, keysecret: b32(Buffer.alloc(69)) }, OPTIONS), /Not a well-formed secret/);
        // a context that ML-DSA refuses makes the whole signing fail: no signature with one part is given out
        await assert.rejects(hybrid.sign(DATA, SECRET, { context: new Uint8Array(256) }));
    });
});

describe('hybrid ed25519+ml-dsa-65 provider: key strings', () => {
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
    const secretEntries = [ED25519_SEED, MLDSA_SEED];

    it('the public key string holds both keys, each with its length, and reads back to the two entries', () => {
        const text = encodePublicKey(PAIR);
        assert.equal(text, keyString(0x78, publicEntries));
        assert.equal(text.length, 3221);
        assert.equal(text[0], 'P');
        assert.match(text, /^[A-Z2-7]+$/);
        assert.deepEqual(decodePublicKey(text), KEY);
        // the fields, read here without src/: format version 2, scheme name, entry count 2, length 32, key 1, length 1,952, key 2
        const bytes = unb32(text);
        assert.equal(bytes[1], 2);
        assert.equal(bytes[2], 17);
        assert.equal(bytes.subarray(3, 20).toString('ascii'), 'ed25519+ml-dsa-65');
        assert.equal(bytes[20], 2);
        assert.equal(bytes.readUInt16BE(21), 32);
        assert.equal(hex(bytes.subarray(23, 55)), SPEC.accounts[0].publicKey);
        assert.equal(bytes.readUInt16BE(55), 1952);
        assert.equal(bytes.length, 57 + 1952 + 4);
    });

    it('the secret string holds both secrets, each with its length, and reads back to the secret', () => {
        const text = encodeSecret(PAIR);
        assert.equal(text, keyString(0x90, secretEntries));
        assert.equal(text.length, 149);
        assert.equal(text[0], 'S');
        assert.deepEqual(decodeSecret(text), SECRET);
        assert.equal(typeof decodeSecret(text).keysecret, 'string');
        assert.ok(hybrid.isKeyPair({ ...decodePublicKey(encodePublicKey(PAIR)), keysecret: decodeSecret(text).keysecret }));
        // the fields: entry count 2, length 32, the Ed25519 seed, length 32, the ML-DSA seed
        const bytes = unb32(text);
        assert.equal(bytes[20], 2);
        assert.equal(bytes.readUInt16BE(21), 32);
        assert.equal(hex(bytes.subarray(23, 55)), SPEC.accounts[0].ed25519Seed);
        assert.equal(bytes.readUInt16BE(55), 32);
        assert.equal(hex(bytes.subarray(57, 89)), SPEC.accounts[0].mldsaSeed);
        assert.equal(bytes.length, 89 + 4);
    });

    it('the strings of a new key pair read back to the same key pair', () => {
        for (let round = 0; round < 5; round++) {
            const pair = hybrid.createKeyPair();
            assert.deepEqual({ ...decodePublicKey(encodePublicKey(pair)), keysecret: decodeSecret(encodeSecret(pair)).keysecret }, pair);
        }
    });

    it('a string with a count, a length or an order of entries that is not the scheme\'s is refused', () => {
        const [first, second] = publicEntries;
        assert.throws(() => decodePublicKey(keyString(0x78, [first])), /Not the entries of a public key of the scheme ed25519\+ml-dsa-65/, 'one key');
        assert.throws(() => decodePublicKey(keyString(0x78, [second, first])), /Not the entries of a public key/, 'the other order');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second, second])), /Not the entries of a public key/, 'three keys');
        assert.throws(() => decodePublicKey(keyString(0x78, [Buffer.concat([first, second])])), /Not the entries of a public key/, 'the two keys joined into one entry');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second.subarray(1)])), /Not the entries of a public key/, 'key 2 a byte short');
        assert.throws(() => decodePublicKey(keyString(0x78, [first.subarray(1), second])), /Not the entries of a public key/, 'key 1 a byte short');
        assert.throws(() => decodePublicKey(keyString(0x78, [Buffer.from(SMALL_ORDER[1][1], 'hex'), second])), /Not the entries of a public key/, 'key 1 a point of small order');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second], 1)), /Not a public key string: there are bytes left after the last entry/, 'an entry count of 1 over two entries');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second], 3)), /Not a public key string: the entries do not match the entry count/, 'an entry count of 3 over two entries');
        assert.throws(() => decodePublicKey(keyString(0x78, [first, second], 0)), /Not a public key string: it has no entry/);
        assert.throws(() => decodeSecret(keyString(0x90, [secretEntries[0]])), /Not the entries of a secret of the scheme ed25519\+ml-dsa-65/, 'one secret');
        assert.throws(() => decodeSecret(keyString(0x90, [Buffer.concat(secretEntries)])), /Not the entries of a secret/, 'the two secrets joined into one entry');
        assert.throws(() => decodeSecret(keyString(0x90, [secretEntries[0], secretEntries[1].subarray(1)])), /Not the entries of a secret/, 'secret 2 a byte short');
        assert.throws(() => decodePublicKey(encodeSecret(PAIR)), /it is a secret string/);
        assert.throws(() => decodeSecret(encodePublicKey(PAIR)), /it is a public key string/);
        const text = encodePublicKey(PAIR);
        assert.throws(() => decodePublicKey(text.slice(0, -1)), /Not a public key string/);
        assert.throws(() => decodePublicKey(text.slice(0, 100) + (text[100] === 'A' ? 'B' : 'A') + text.slice(101)), /the checksum does not match/);
    });

    it('a scheme has one form: the hybrid is not read from the single-key form, nor a single scheme from the entries form', () => {
        const single = getCrypto(SCHEME_ED25519).keyPairOf({ keysecret: b32(ED25519_SEED), scheme: SCHEME_ED25519 });
        // the single scheme's strings are as they were: format version 1, 77 characters each
        assert.equal(encodePublicKey(single), singleKeyString(0x78, 'ed25519', publicEntries[0]));
        assert.equal(encodePublicKey(single).length, 77);
        assert.equal(encodeSecret(single), singleKeyString(0x90, 'ed25519', ED25519_SEED));
        assert.equal(encodeSecret(single).length, 77);
        assert.deepEqual(decodeSecret(encodeSecret(single)), { keysecret: b32(ED25519_SEED), scheme: SCHEME_ED25519 });
        // the hybrid's name in the single-key form, with the two keys joined or with its secret bytes
        assert.throws(() => decodePublicKey(singleKeyString(0x78, SCHEME, Buffer.concat(publicEntries))), /Not a public key string: unknown format version 1/);
        assert.throws(() => decodeSecret(singleKeyString(0x90, SCHEME, fields(secretEntries))), /Not a secret string: unknown format version 1/);
        // a single scheme's name in the entries form
        assert.throws(() => decodePublicKey(keyString(0x78, [publicEntries[0]], 1, 2, 'ed25519')), /Not a public key string: unknown format version 2/);
        assert.throws(() => decodeSecret(keyString(0x90, [ED25519_SEED], 1, 2, 'ed25519')), /Not a secret string: unknown format version 2/);
        assert.throws(() => decodePublicKey(keyString(0x78, publicEntries, 2, 3)), /unknown format version 3/);
        // the entries of this hybrid under the name of the other hybrid are no key of that scheme
        assert.throws(() => decodePublicKey(keyString(0x78, publicEntries, 2, 2, SCHEME_SECP256K1_MLDSA65)), /Not the entries of a public key of the scheme secp256k1\+ml-dsa-65/);
        // the secret string carries its scheme: the same two secrets under the other hybrid's name are a secret of that scheme, with other keys
        const asOther = decodeSecret(keyString(0x90, secretEntries, 2, 2, SCHEME_SECP256K1_MLDSA65));
        assert.equal(asOther.scheme, SCHEME_SECP256K1_MLDSA65);
        assert.notEqual(getCrypto(SCHEME_SECP256K1_MLDSA65).keyPairOf(asOther).publickey[0], PAIR.publickey[0]);
        // writing refuses a secret or a key that is not the hybrid's
        assert.throws(() => encodeSecret({ keysecret: b32(ED25519_SEED), scheme: SCHEME }), /Base32 of its 69 bytes/);
        assert.throws(() => encodePublicKey({ publickey: [PAIR.publickey[0]], scheme: SCHEME }), /Not a well-formed public key of the scheme ed25519\+ml-dsa-65/);
    });
});
