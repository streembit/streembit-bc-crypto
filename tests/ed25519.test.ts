/**
 * The provider of the scheme 'ed25519' (EdDSA on Curve25519, the pure variant of RFC 8032) against the test
 * vectors of RFC 8032, against the SLIP-0010 test vectors for ed25519, and against an implementation that shares
 * no code with src/: @noble/curves in its strict mode for the keys, the signing and the verifying, node:crypto
 * for the checksum of a key string, and a Base32 written out below.
 *
 *   npm test
 *
 * The seeds and keys below are public test values. Never use them for anything but tests.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';

import { getCrypto, encodePublicKey, decodePublicKey, encodeSecret, decodeSecret, SCHEME_ED25519, SCHEME_SECP256K1 } from '../src';
import type { KeyPair, PublicKey, Secret, Signature } from '../src';
import { nodeAtPathEd25519, privateKeyAtPathEd25519 } from '../src/derivation';

const cryptoEd25519 = getCrypto(SCHEME_ED25519);
const DATA = Buffer.from('the bytes of a file, a message or a transaction', 'utf8');
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
/** The order of the group of the base point */
const ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;

function b32(bytes: Uint8Array): string {
    let bits = '';
    for (const byte of bytes) bits += byte.toString(2).padStart(8, '0');
    let out = '';
    for (let i = 0; i < bits.length; i += 5) out += BASE32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
    return out;
}

function unb32(text: string): Buffer {
    let bits = '';
    for (const char of text) bits += BASE32.indexOf(char).toString(2).padStart(5, '0');
    const bytes = Buffer.alloc(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    return bytes;
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const sha256 = (data: Uint8Array): Buffer => createHash('sha256').update(data).digest();

/** The public key of a seed, by @noble/curves */
function noblePublicKey(seed: Uint8Array): Buffer {
    return Buffer.from(ed25519.getPublicKey(seed));
}

/** True when @noble/curves verifies the signature under the rules of RFC 8032, without the encodings ZIP-215 adds; false when it refuses the bytes */
function nobleVerifies(data: Uint8Array, signature: string, publicKey: string): boolean {
    try {
        return ed25519.verify(unb32(signature), data, unb32(publicKey), { zip215: false });
    } catch {
        return false;
    }
}

/** The signature with the order of the group added to S: the same signature for an implementation that does not check S */
function addOrderToS(signature: string): string {
    const bytes = unb32(signature);
    const s = BigInt('0x' + Buffer.from(bytes.subarray(32)).reverse().toString('hex')) + ORDER;
    return b32(Buffer.concat([bytes.subarray(0, 32), Buffer.from(s.toString(16).padStart(64, '0'), 'hex').reverse()]));
}

/**
 * The key string of its fields, built without src/:
 * kind (1) | format version (1) | scheme name length (1) | scheme name | key length (2, big-endian) | key bytes | checksum (4)
 */
function keyString(kind: number, keyBytes: Uint8Array): string {
    const fields = Buffer.concat([Buffer.from([kind, 1, 'ed25519'.length]), Buffer.from('ed25519', 'ascii'), Buffer.from([keyBytes.length >>> 8, keyBytes.length & 0xff]), keyBytes]);
    return b32(Buffer.concat([fields, sha256(sha256(fields)).subarray(0, 4)]));
}

/** RFC 8032, section 7.1: seed, public key, message, signature */
const RFC8032: Array<[string, string, string, string, string]> = [
    ['test 1', '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', '', 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'],
    ['test 2', '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '72', '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'],
    ['test 3', 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7', 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025', 'af82', '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a']
];

const SEED = RFC8032[0][1];
const SECRET: Secret = { keysecret: b32(Buffer.from(SEED, 'hex')), scheme: SCHEME_ED25519 };
const PAIR: KeyPair = cryptoEd25519.keyPairOf(SECRET);
const KEY: PublicKey = { publickey: PAIR.publickey, scheme: SCHEME_ED25519 };
const OTHER: KeyPair = cryptoEd25519.keyPairOf({ keysecret: b32(Buffer.from(RFC8032[1][1], 'hex')), scheme: SCHEME_ED25519 });

/** Points of small order, in their one encoding: the neutral point, the point of order 2, a point of order 4 and a point of order 8 */
const SMALL_ORDER: Array<[string, string]> = [
    ['the neutral point', '0100000000000000000000000000000000000000000000000000000000000000'],
    ['order 2', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'],
    ['order 4', '0000000000000000000000000000000000000000000000000000000000000000'],
    ['order 8', 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a']
];
/** A number below the order of the group, from 32 bytes written little-endian */
function scalarOf(bytes: Uint8Array): bigint {
    return BigInt('0x' + Buffer.from(bytes).reverse().toString('hex')) % ORDER;
}

/**
 * A signature made by the rules of RFC 8032 with the secret number a under the key bytes given: the key can then
 * have a component of small order, which no signer of the package makes.
 */
function signWithScalar(data: Uint8Array, a: bigint, keyBytes: Uint8Array): string {
    const r = scalarOf(randomBytes(32));
    const rBytes = Buffer.from(ed25519.Point.BASE.multiply(r).toBytes());
    const h = scalarOf(createHash('sha512').update(rBytes).update(keyBytes).update(data).digest());
    const s = (r + h * a) % ORDER;
    return b32(Buffer.concat([rBytes, Buffer.from(s.toString(16).padStart(64, '0'), 'hex').reverse()]));
}

/** A key with a component of small order: the key of the secret number a with the point of small order added */
function mixedOrderKey(a: bigint, smallOrderPoint: string): Buffer {
    return Buffer.from(ed25519.Point.BASE.multiply(a).add(ed25519.Point.fromBytes(Buffer.from(smallOrderPoint, 'hex'), false)).toBytes());
}

/** The neutral point with y written as y + p: another encoding of the same point, which RFC 8032 refuses */
const NOT_CANONICAL = 'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f';

const SEED_1 = '000102030405060708090a0b0c0d0e0f';
const SEED_2 = 'fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542';

/** SLIP-0010, test vectors for ed25519: path, chain code, private key, public key (without the leading 00 the document writes) */
const VECTORS: Array<[string, string, Array<[string, string, string, string]>]> = [
    ['test vector 1', SEED_1, [
        ['m', '90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb', '2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7', 'a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed'],
        ["m/0'", '8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69', '68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3', '8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c'],
        ["m/0'/1'", 'a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14', 'b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2', '1932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187'],
        ["m/0'/1'/2'", '2e69929e00b5ab250f49c3fb1c12f252de4fed2c1db88387094a0f8c4c9ccd6c', '92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9', 'ae98736566d30ed0e9d2f4486a64bc95740d89c7db33f52121f8ea8f76ff0fc1'],
        ["m/0'/1'/2'/2'", '8f6d87f93d750e0efccda017d662a1b31a266e4a6f5993b15f5c1f07f74dd5cc', '30d1dc7e5fc04c31219ab25a27ae00b50f6fd66622f6e9c913253d6511d1e662', '8abae2d66361c879b900d204ad2cc4984fa2aa344dd7ddc46007329ac76c429c'],
        ["m/0'/1'/2'/2'/1000000000'", '68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230', '8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793', '3c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a']
    ]],
    ['test vector 2', SEED_2, [
        ['m', 'ef70a74db9c3a5af931b5fe73ed8e1a53464133654fd55e7a66f8570b8e33c3b', '171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012', '8fe9693f8fa62a4305a140b9764c5ee01e455963744fe18204b4fb948249308a'],
        ["m/0'", '0b78a3226f915c082bf118f83618a618ab6dec793752624cbeb622acb562862d', '1559eb2bbec5790b0c65d8693e4d0875b1747f4970ae8b650486ed7470845635', '86fab68dcb57aa196c77c5f264f215a112c22a912c10d123b0d03c3c28ef1037']
    ]]
];

describe('ed25519 provider: keys', () => {
    it('is the provider of the scheme, with its sizes', () => {
        assert.equal(cryptoEd25519.scheme, SCHEME_ED25519);
        assert.deepEqual([cryptoEd25519.entries, cryptoEd25519.secretLength, cryptoEd25519.publicKeyLength], [1, 32, 32]);
    });

    it('creates a new random key pair that @noble/curves agrees with', () => {
        const pair = cryptoEd25519.createKeyPair();
        assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'publickey', 'scheme']);
        assert.equal(pair.scheme, SCHEME_ED25519);
        assert.match(pair.keysecret, /^[A-Z2-7]{52}$/);
        assert.equal(pair.publickey.length, 1);
        assert.equal(pair.publickey[0].length, 52);
        assert.equal(pair.publickey[0], b32(noblePublicKey(unb32(pair.keysecret))));
        assert.ok(cryptoEd25519.isPublicKey(pair));
        assert.ok(cryptoEd25519.isKeyPair(pair));
        assert.notEqual(cryptoEd25519.createKeyPair().keysecret, pair.keysecret);
    });

    it('keyPairOf gives the public key of RFC 8032 and of @noble/curves', () => {
        for (const [name, seed, publicKey] of RFC8032) {
            const pair = cryptoEd25519.keyPairOf({ keysecret: b32(Buffer.from(seed, 'hex')), scheme: SCHEME_ED25519 });
            assert.equal(hex(unb32(pair.publickey[0])), publicKey, name);
            assert.equal(pair.publickey[0], b32(noblePublicKey(Buffer.from(seed, 'hex'))), name);
            assert.equal(hex(cryptoEd25519.publicKeyBytes(pair)), publicKey, name);
        }
        // every 32 bytes are a seed, zero and all ones included
        for (const seed of [Buffer.alloc(32), Buffer.alloc(32, 0xff)]) {
            assert.equal(cryptoEd25519.keyPairOf({ keysecret: b32(seed), scheme: SCHEME_ED25519 }).publickey[0], b32(noblePublicKey(seed)));
        }
    });

    it('keyPairOf refuses a secret of another scheme or another form', () => {
        const key = SECRET.keysecret;
        assert.throws(() => cryptoEd25519.keyPairOf({ keysecret: key, scheme: SCHEME_SECP256K1 }), /not of the scheme ed25519/);
        assert.throws(() => cryptoEd25519.keyPairOf({ keysecret: key.toLowerCase(), scheme: SCHEME_ED25519 }), /Base32 of its 32 bytes/);
        assert.throws(() => cryptoEd25519.keyPairOf({ keysecret: SEED, scheme: SCHEME_ED25519 }), /Base32 of its 32 bytes/);
        assert.throws(() => cryptoEd25519.keyPairOf({ keysecret: b32(unb32(key).subarray(1)), scheme: SCHEME_ED25519 }), /Base32 of its 32 bytes/);
        assert.throws(() => cryptoEd25519.keyPairOf({ keysecret: b32(Buffer.alloc(64, 7)), scheme: SCHEME_ED25519 }), /Base32 of its 32 bytes/);
        assert.throws(() => cryptoEd25519.keyPairOf(undefined as unknown as Secret));
    });

    it('isPublicKey: one entry, Base32 as written by the package, 32 bytes, the one encoding of a point on the curve, not of small order', () => {
        assert.ok(cryptoEd25519.isPublicKey(KEY));
        const bytes = unb32(KEY.publickey[0]);
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [hex(bytes)] }), 'hex');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [bytes.toString('base64')] }), 'Base64');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [KEY.publickey[0].toLowerCase()] }), 'lower case');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [`${KEY.publickey[0]}====`] }), 'with padding');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [`${KEY.publickey[0]}A`] }), 'a character too many');
        const last = KEY.publickey[0].slice(-1);
        const otherBits = BASE32[BASE32.indexOf(last) ^ 1];
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [KEY.publickey[0].slice(0, -1) + otherBits] }), 'unused bits that are not zero');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [KEY.publickey[0], KEY.publickey[0]] }), 'two entries');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [] }), 'no entry');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, scheme: SCHEME_SECP256K1 }), 'another scheme');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [b32(bytes.subarray(1))] }), '31 bytes');
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [b32(Buffer.concat([bytes, Buffer.from([0])]))] }), '33 bytes');
        assert.ok(!cryptoEd25519.isPublicKey(undefined as unknown as PublicKey));

        // 32 bytes that are not a point on the curve, as @noble/curves says too
        let notAPoint = Buffer.alloc(32);
        let found = false;
        for (let y = 2; y < 200 && !found; y++) {
            notAPoint = Buffer.concat([Buffer.from([y]), Buffer.alloc(31)]);
            try {
                ed25519.Point.fromBytes(notAPoint, false);
            } catch {
                found = true;
            }
        }
        assert.ok(found);
        assert.ok(!cryptoEd25519.isPublicKey({ ...KEY, publickey: [b32(notAPoint)] }), 'not a point on the curve');
    });

    it('isPublicKey refuses a point of small order and another encoding of a point', () => {
        for (const [name, point] of SMALL_ORDER) {
            const bytes = Buffer.from(point, 'hex');
            assert.ok(ed25519.Point.fromBytes(bytes, false).isSmallOrder(), `${name}: of small order, as @noble/curves says`);
            assert.ok(!cryptoEd25519.isPublicKey({ publickey: [b32(bytes)], scheme: SCHEME_ED25519 }), name);
            assert.throws(() => cryptoEd25519.publicKeyFromBytes(bytes), /Not the bytes of a public key/, name);
            assert.throws(() => encodePublicKey({ publickey: [b32(bytes)], scheme: SCHEME_ED25519 }), /Not a well-formed public key/, name);
        }
        assert.ok(!cryptoEd25519.isPublicKey({ publickey: [b32(Buffer.from(NOT_CANONICAL, 'hex'))], scheme: SCHEME_ED25519 }), 'y written as y + p');
        // the key with the sign bit of x changed is another point, the negative one: a key of its own, and not this key
        const negative = Buffer.from(unb32(KEY.publickey[0]));
        negative[31] ^= 0x80;
        assert.ok(cryptoEd25519.isPublicKey({ publickey: [b32(negative)], scheme: SCHEME_ED25519 }));
        assert.ok(!cryptoEd25519.isKeyPair({ ...PAIR, publickey: [b32(negative)] }));
    });

    it('the public key bytes, and back', () => {
        const bytes = cryptoEd25519.publicKeyBytes(KEY);
        assert.equal(bytes.length, 32);
        assert.deepEqual(cryptoEd25519.publicKeyFromBytes(bytes), KEY);
        assert.throws(() => cryptoEd25519.publicKeyBytes({ ...KEY, scheme: SCHEME_SECP256K1 }), /Not a well-formed public key/);
        assert.throws(() => cryptoEd25519.publicKeyFromBytes(bytes.subarray(1)), /Not the bytes of a public key/);
    });

    it('the secret bytes, and back', () => {
        assert.equal(hex(cryptoEd25519.secretBytes(SECRET)), SEED);
        assert.deepEqual(cryptoEd25519.secretFromBytes(Buffer.from(SEED, 'hex')), SECRET);
        assert.throws(() => cryptoEd25519.secretFromBytes(Buffer.alloc(31)), /has 32 bytes/);
    });

    it('isKeyPair: the secret belongs to the public key', () => {
        assert.ok(cryptoEd25519.isKeyPair(PAIR));
        assert.ok(!cryptoEd25519.isKeyPair({ ...PAIR, keysecret: OTHER.keysecret }), 'the secret of another key');
        assert.ok(!cryptoEd25519.isKeyPair({ ...PAIR, publickey: OTHER.publickey }), 'the public key of another secret');
        assert.ok(!cryptoEd25519.isKeyPair({ ...PAIR, keysecret: PAIR.keysecret.toLowerCase() }));
        assert.ok(!cryptoEd25519.isKeyPair({ ...PAIR, scheme: SCHEME_SECP256K1 }));
    });
});

describe('ed25519 provider: derivation, SLIP-0010 for ed25519', () => {
    for (const [name, seedHex, nodes] of VECTORS) {
        it(`gives every node of ${name}`, () => {
            const seed = Buffer.from(seedHex, 'hex');
            for (const [path, chainCode, privateKey, publicKey] of nodes) {
                const node = nodeAtPathEd25519(seed, path);
                assert.equal(hex(node.chainCode), chainCode, `${path}: chain code`);
                assert.equal(hex(node.privateKey), privateKey, `${path}: private key`);
                assert.equal(hex(privateKeyAtPathEd25519(seed, path)), privateKey, `${path}: private key`);
                assert.equal(hex(noblePublicKey(node.privateKey)), publicKey, `${path}: public key`);
                assert.equal(hex(cryptoEd25519.publicKeyBytes(cryptoEd25519.keyPairOf(cryptoEd25519.secretFromBytes(node.privateKey)))), publicKey, `${path}: public key of the provider`);
            }
        });
    }

    it('refuses a path with an index that is not hardened', () => {
        const seed = Buffer.from(SEED_1, 'hex');
        for (const path of ['m/0', "m/44'/0", "m/0/1'", "m/44'/1'/0'/0/0", "m/44'/1'/0'/0'/0"]) {
            assert.throws(() => privateKeyAtPathEd25519(seed, path), /must be hardened/, path);
        }
        assert.equal(privateKeyAtPathEd25519(seed, "m/44'/1'/0'/0'/0'").length, 32);
    });

    it('refuses a path that is not in the written form', () => {
        const seed = Buffer.from(SEED_1, 'hex');
        for (const path of ['', '0', 'm/', 'm//0', "m/0''", 'm/-1', 'm/1.5', 'm/0x1', 'm/ 1', '/0', "m/'", 'M/0']) {
            assert.throws(() => privateKeyAtPathEd25519(seed, path), /derivation path/, JSON.stringify(path));
        }
        assert.throws(() => privateKeyAtPathEd25519(seed, undefined as unknown as string), /derivation path/);
    });

    it('refuses an index of 2^31 or more', () => {
        const seed = Buffer.from(SEED_1, 'hex');
        assert.ok(privateKeyAtPathEd25519(seed, "m/2147483647'"));
        for (const path of ["m/2147483648'", "m/4294967296'", "m/0'/4294967295'"]) {
            assert.throws(() => privateKeyAtPathEd25519(seed, path), /less than 2\^31/, path);
        }
    });

    it('refuses a seed shorter than 128 bits or longer than 512 bits', () => {
        assert.throws(() => privateKeyAtPathEd25519(randomBytes(15), 'm'), /128 to 512 bits/);
        assert.throws(() => privateKeyAtPathEd25519(randomBytes(65), 'm'), /128 to 512 bits/);
        assert.equal(privateKeyAtPathEd25519(randomBytes(16), 'm').length, 32);
        assert.equal(privateKeyAtPathEd25519(randomBytes(64), 'm').length, 32);
    });

    it("deriveSecret gives the key of m/44'/<coin type>'/<account>'/0'/<index>'", () => {
        const seed = randomBytes(64);
        for (const [coin, account, index] of [[19640701, 0, 0], [19640701, 3, 7], [1, 0, 2], [0, 2147483647, 2147483647]]) {
            const secret = cryptoEd25519.deriveSecret(seed, coin, account, index);
            assert.equal(secret.scheme, SCHEME_ED25519);
            assert.equal(secret.keysecret, b32(privateKeyAtPathEd25519(seed, `m/44'/${coin}'/${account}'/0'/${index}'`)));
            assert.ok(cryptoEd25519.isKeyPair(cryptoEd25519.keyPairOf(secret)));
        }
        assert.notEqual(cryptoEd25519.deriveSecret(seed, 1, 0, 0).keysecret, cryptoEd25519.deriveSecret(seed, 1, 0, 1).keysecret);
        assert.notEqual(cryptoEd25519.deriveSecret(seed, 1, 0, 0).keysecret, cryptoEd25519.deriveSecret(seed, 1, 1, 0).keysecret);
        assert.throws(() => cryptoEd25519.deriveSecret(seed, 1, -1, 0), /non-negative integers/);
        assert.throws(() => cryptoEd25519.deriveSecret(seed, 1, 0, 1.5), /non-negative integers/);
        assert.throws(() => cryptoEd25519.deriveSecret(seed, Number.NaN, 0, 0), /non-negative integers/);
        assert.throws(() => cryptoEd25519.deriveSecret(seed, 2147483648, 0, 0), /less than 2\^31/);
        assert.throws(() => cryptoEd25519.deriveSecret(seed, 1, 2147483648, 0), /less than 2\^31/);
        assert.throws(() => cryptoEd25519.deriveSecret(seed, 1, 0, 2147483648), /less than 2\^31/);
        assert.throws(() => cryptoEd25519.deriveSecret(randomBytes(15), 1, 0, 0), /128 to 512 bits/);
    });

    it('a seed gives another key here than under the other schemes', () => {
        const seed = Buffer.from(SEED_2, 'hex');
        const here = cryptoEd25519.deriveSecret(seed, 19640701, 0, 0).keysecret;
        assert.notEqual(here, getCrypto(SCHEME_SECP256K1).deriveSecret(seed, 19640701, 0, 0).keysecret);
    });
});

describe('ed25519 provider: sign and verify', () => {
    it('sign takes bytes and a secret and gives the signature: the scheme and one entry of 64 bytes', async () => {
        const signature = await cryptoEd25519.sign(DATA, SECRET);
        assert.deepEqual(Object.keys(signature), ['scheme', 'signature']);
        assert.equal(signature.scheme, SCHEME_ED25519);
        assert.equal(signature.signature.length, 1);
        assert.equal(signature.signature[0].length, 103);
        assert.equal(b32(unb32(signature.signature[0])), signature.signature[0]);
        assert.equal(unb32(signature.signature[0]).length, 64);
        assert.ok(cryptoEd25519.verify(DATA, signature, KEY));
        assert.ok(cryptoEd25519.verify(DATA, await cryptoEd25519.sign(DATA, PAIR), PAIR));
        assert.ok(cryptoEd25519.verify(new Uint8Array(0), await cryptoEd25519.sign(new Uint8Array(0), SECRET), KEY));
        const large = randomBytes(100000);
        assert.ok(cryptoEd25519.verify(large, await cryptoEd25519.sign(large, SECRET), KEY));
    });

    it('signs the test vectors of RFC 8032 to their signatures, and verifies them', async () => {
        for (const [name, seed, publicKey, message, expected] of RFC8032) {
            const secret: Secret = { keysecret: b32(Buffer.from(seed, 'hex')), scheme: SCHEME_ED25519 };
            const key: PublicKey = { publickey: [b32(Buffer.from(publicKey, 'hex'))], scheme: SCHEME_ED25519 };
            const data = Buffer.from(message, 'hex');
            const signature = await cryptoEd25519.sign(data, secret);
            assert.equal(hex(unb32(signature.signature[0])), expected, name);
            assert.ok(cryptoEd25519.verify(data, { scheme: SCHEME_ED25519, signature: [b32(Buffer.from(expected, 'hex'))] }, key), name);
        }
    });

    it('signing is deterministic: two signatures of the same data are equal, and equal to the signature of @noble/curves', async () => {
        const first = await cryptoEd25519.sign(DATA, SECRET);
        const second = await cryptoEd25519.sign(DATA, SECRET);
        assert.equal(first.signature[0], second.signature[0]);
        assert.equal(first.signature[0], b32(ed25519.sign(DATA, Buffer.from(SEED, 'hex'))));
        assert.ok(nobleVerifies(DATA, first.signature[0], KEY.publickey[0]));
        assert.notEqual(first.signature[0], (await cryptoEd25519.sign(Buffer.from('other data'), SECRET)).signature[0]);
        assert.notEqual(first.signature[0], (await cryptoEd25519.sign(DATA, OTHER)).signature[0]);
    });

    it('a signature made by @noble/curves verifies here', () => {
        const signature: Signature = { scheme: SCHEME_ED25519, signature: [b32(ed25519.sign(DATA, unb32(OTHER.keysecret)))] };
        assert.ok(cryptoEd25519.verify(DATA, signature, OTHER));
    });

    it('verify rejects changed data, another key, a changed signature and a signature of other data', async () => {
        const signature = await cryptoEd25519.sign(DATA, SECRET);
        assert.ok(!cryptoEd25519.verify(Buffer.concat([DATA, Buffer.from([0])]), signature, KEY));
        const changed = Buffer.from(DATA);
        changed[0] ^= 0x01;
        assert.ok(!cryptoEd25519.verify(changed, signature, KEY));
        assert.ok(!cryptoEd25519.verify(DATA, signature, OTHER));
        for (const at of [0, 31, 32, 63]) {
            const bytes = unb32(signature.signature[0]);
            bytes[at] ^= 0x01;
            assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [b32(bytes)] }, KEY), `byte ${at} changed`);
        }
        assert.ok(!cryptoEd25519.verify(DATA, await cryptoEd25519.sign(Buffer.from('other data'), SECRET), KEY));
        const cut = unb32(signature.signature[0]);
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [b32(cut.subarray(0, 63))] }, KEY), 'cut off');
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [b32(Buffer.concat([cut, Buffer.from([0])]))] }, KEY), 'a byte too many');
    });

    it('verify rejects a signature with the order of the group added to S', async () => {
        const signature = await cryptoEd25519.sign(DATA, SECRET);
        const other = addOrderToS(signature.signature[0]);
        assert.notEqual(other, signature.signature[0]);
        assert.equal(unb32(other).length, 64);
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [other] }, KEY));
        assert.ok(!nobleVerifies(DATA, other, KEY.publickey[0]));
    });

    it('verify rejects a key of small order and another encoding of a key or of R', () => {
        // R the neutral point and S zero: the equation of the signature holds for a key of small order, whatever the data
        const neutral = Buffer.from(SMALL_ORDER[0][1], 'hex');
        const forged = b32(Buffer.concat([neutral, Buffer.alloc(32)]));
        for (const [name, point] of SMALL_ORDER) {
            assert.ok(!cryptoEd25519.verify(DATA, { scheme: SCHEME_ED25519, signature: [forged] }, { publickey: [b32(Buffer.from(point, 'hex'))], scheme: SCHEME_ED25519 }), name);
        }
        const notCanonical = Buffer.from(NOT_CANONICAL, 'hex');
        assert.ok(!cryptoEd25519.verify(DATA, { scheme: SCHEME_ED25519, signature: [forged] }, { publickey: [b32(notCanonical)], scheme: SCHEME_ED25519 }), 'the key in another encoding');
        assert.ok(!cryptoEd25519.verify(DATA, { scheme: SCHEME_ED25519, signature: [b32(Buffer.concat([notCanonical, Buffer.alloc(32)]))] }, KEY), 'R in another encoding');
        assert.ok(!cryptoEd25519.verify(DATA, { scheme: SCHEME_ED25519, signature: [forged] }, KEY), 'R the neutral point and S zero under a key that is not of small order');
    });

    it('verify uses the equation without the cofactor: under a key with a component of small order it accepts exactly the signatures that equation accepts', () => {
        // the key is A + T, T the point of order 2. S·B = R + k·(A + T) holds exactly when k·T is the neutral point, that is when k is even;
        // the equation multiplied by the cofactor holds for every one, so @noble/curves accepts them all. A normal key cannot tell the two apart.
        const a = scalarOf(randomBytes(32));
        const keyBytes = mixedOrderKey(a, SMALL_ORDER[1][1]);
        const key: PublicKey = { publickey: [b32(keyBytes)], scheme: SCHEME_ED25519 };
        assert.ok(cryptoEd25519.isPublicKey(key));
        let accepted = 0;
        for (let round = 0; round < 64; round++) {
            const data = randomBytes(1 + round);
            const signature = signWithScalar(data, a, keyBytes);
            const k = scalarOf(createHash('sha512').update(unb32(signature).subarray(0, 32)).update(keyBytes).update(data).digest());
            const here = cryptoEd25519.verify(data, { scheme: SCHEME_ED25519, signature: [signature] }, key);
            assert.equal(here, k % 2n === 0n, `round ${round}`);
            assert.ok(nobleVerifies(data, signature, key.publickey[0]), `round ${round}: accepted with the cofactor`);
            accepted += here ? 1 : 0;
        }
        assert.ok(accepted > 0 && accepted < 64, 'some accepted and some rejected');
    });

    it('verify rejects every other written form of a key or a signature', async () => {
        const signature = await cryptoEd25519.sign(DATA, SECRET);
        const signatureBytes = unb32(signature.signature[0]);
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [signatureBytes.toString('hex')] }, KEY), 'the signature in hex');
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [signatureBytes.toString('base64')] }, KEY), 'the signature in Base64');
        assert.ok(!cryptoEd25519.verify(DATA, signature, { ...KEY, publickey: [hex(unb32(KEY.publickey[0]))] }), 'the key in hex');
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [signature.signature[0].toLowerCase()] }, KEY), 'lower case');
        assert.ok(!cryptoEd25519.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0].toLowerCase()] }), 'the key in lower case');
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [`${signature.signature[0]}=`] }, KEY), 'with padding');
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [signature.signature[0].slice(0, 20) + '\n' + signature.signature[0].slice(20)] }, KEY), 'a line break');
    });

    it('verify rejects a signature or a key of another shape: scheme, number of entries', async () => {
        const signature = await cryptoEd25519.sign(DATA, SECRET);
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, scheme: SCHEME_SECP256K1 }, KEY), 'a signature of another scheme');
        assert.ok(!cryptoEd25519.verify(DATA, signature, { ...KEY, scheme: SCHEME_SECP256K1 }), 'a key of another scheme');
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [] }, KEY), 'no entry');
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: [signature.signature[0], signature.signature[0]] }, KEY), 'two entries');
        assert.ok(!cryptoEd25519.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0], KEY.publickey[0]] }), 'two keys');
        assert.ok(!cryptoEd25519.verify(DATA, { ...signature, signature: undefined as unknown as string[] }, KEY));
        assert.ok(!cryptoEd25519.verify(DATA, undefined as unknown as Signature, KEY));
        assert.ok(!cryptoEd25519.verify(DATA, signature, undefined as unknown as PublicKey));
    });

    it('verify answers as @noble/curves does in its strict mode for what is accepted and what is rejected', async () => {
        for (let round = 0; round < 30; round++) {
            const pair = cryptoEd25519.createKeyPair();
            const other = cryptoEd25519.createKeyPair();
            const data = randomBytes(1 + round * 7);
            const signature = (await cryptoEd25519.sign(data, pair)).signature[0];
            const bytes = unb32(signature);
            const changed = Buffer.from(bytes);
            changed[changed.length - 1 - (round % 20)] ^= 1 << (round % 8);
            const cases: Array<[string, Uint8Array, string, string, boolean]> = [
                ['valid', data, signature, pair.publickey[0], true],
                ['the order added to S', data, addOrderToS(signature), pair.publickey[0], false],
                ['changed data', Buffer.concat([data, Buffer.from([round])]), signature, pair.publickey[0], false],
                ['another key', data, signature, other.publickey[0], false],
                ['changed signature', data, b32(changed), pair.publickey[0], false],
                ['cut off', data, b32(bytes.subarray(0, bytes.length - 1)), pair.publickey[0], false]
            ];
            for (const [label, message, sig, publicKey, expected] of cases) {
                const here = cryptoEd25519.verify(message, { scheme: SCHEME_ED25519, signature: [sig] }, { publickey: [publicKey], scheme: SCHEME_ED25519 });
                assert.equal(here, expected, label);
                assert.equal(here, nobleVerifies(message, sig, publicKey), `${label}: as @noble/curves`);
            }
        }
    });

    it('sign refuses a secret of another scheme or another form, and the options are ignored', async () => {
        await assert.rejects(cryptoEd25519.sign(DATA, { ...SECRET, scheme: SCHEME_SECP256K1 }), /not of the scheme ed25519/);
        await assert.rejects(cryptoEd25519.sign(DATA, { ...SECRET, keysecret: SECRET.keysecret.toLowerCase() }), /Base32 of its 32 bytes/);
        await assert.rejects(cryptoEd25519.sign(DATA, { ...SECRET, keysecret: '' }), /Base32 of its 32 bytes/);
        const withOptions = await cryptoEd25519.sign(DATA, SECRET, { context: new Uint8Array([1, 2, 3]) });
        assert.equal(withOptions.signature[0], (await cryptoEd25519.sign(DATA, SECRET)).signature[0]);
        assert.ok(cryptoEd25519.verify(DATA, withOptions, KEY));
        assert.ok(cryptoEd25519.verify(DATA, withOptions, KEY, { context: new Uint8Array([9]) }));
    });
});

describe('ed25519 provider: key strings', () => {
    it('round trip, and equal to strings built without src/', () => {
        const publicText = encodePublicKey(PAIR);
        const secretText = encodeSecret(PAIR);
        assert.equal(publicText, keyString(0x78, Buffer.from(RFC8032[0][2], 'hex')));
        assert.equal(secretText, keyString(0x90, Buffer.from(SEED, 'hex')));
        assert.equal(publicText.length, 77);
        assert.equal(secretText.length, 77);
        assert.ok(publicText.startsWith('P'));
        assert.ok(secretText.startsWith('S'));
        assert.deepEqual(decodePublicKey(publicText), KEY);
        assert.deepEqual(decodeSecret(secretText), SECRET);
        assert.ok(unb32(publicText).subarray(3, 3 + 7).equals(Buffer.from('ed25519')));
    });

    it('the secret and the public key have the same length: each string is refused as the other by its kind', () => {
        assert.throws(() => decodePublicKey(encodeSecret(PAIR)), /Not a public key string: it is a secret string/);
        assert.throws(() => decodeSecret(encodePublicKey(PAIR)), /Not a secret string: it is a public key string/);
        // the seed under the kind of a public key is a public key string of other bytes, never the secret
        assert.notEqual(keyString(0x78, Buffer.from(SEED, 'hex')), encodePublicKey(PAIR));
    });

    it('a public key string of a point of small order is refused', () => {
        for (const [name, point] of SMALL_ORDER) {
            assert.throws(() => decodePublicKey(keyString(0x78, Buffer.from(point, 'hex'))), /Not the bytes of a public key/, name);
        }
    });
});
