/**
 * The provider of the scheme 'secp256r1' (ECDSA on the NIST P-256 curve) against the SLIP-0010 test vectors for
 * P-256 and against an implementation that shares no code with src/: node:crypto on the curve prime256v1 for the
 * keys, the signing and the verifying, and a Base32 written out below.
 *
 *   npm test
 *
 * The seeds and keys below are public test values. Never use them for anything but tests.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createECDH, createPrivateKey, createPublicKey, randomBytes, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { getCrypto, encodePublicKey, decodePublicKey, encodeSecret, decodeSecret, SCHEME_SECP256K1, SCHEME_SECP256R1 } from '../src';
import type { KeyPair, PublicKey, Secret, Signature } from '../src';
import { nodeAtPathP256, privateKeyAtPathP256 } from '../src/derivation';

const crypto256r1 = getCrypto(SCHEME_SECP256R1);
const DATA = Buffer.from('the bytes of a file, a message or a transaction', 'utf8');
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ORDER = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const HALF_ORDER = ORDER >> 1n;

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

/** The compressed public key of a private key, by node:crypto */
function nodePublicKey(privateKey: Uint8Array): Buffer {
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(Buffer.from(privateKey));
    return ecdh.getPublicKey(null, 'compressed');
}

/** The private key as a node:crypto key object on prime256v1 */
function nodePrivateKeyObject(privateKey: Uint8Array): KeyObject {
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(Buffer.from(privateKey));
    const uncompressed = ecdh.getPublicKey();
    return createPrivateKey({
        key: { kty: 'EC', crv: 'P-256', d: Buffer.from(privateKey).toString('base64url'), x: uncompressed.subarray(1, 33).toString('base64url'), y: uncompressed.subarray(33, 65).toString('base64url') },
        format: 'jwk'
    });
}

function nodePublicKeyObject(compressed: Uint8Array): KeyObject {
    const prefix = Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200', 'hex');
    return createPublicKey({ key: Buffer.concat([prefix, Buffer.from(compressed)]), format: 'der', type: 'spki' });
}

function pad32(part: Buffer): Buffer {
    const trimmed = part[0] === 0 && part.length > 32 ? part.subarray(1) : part;
    return Buffer.concat([Buffer.alloc(32 - trimmed.length), trimmed]);
}

function derParts(der: Buffer): { r: Buffer; s: Buffer } {
    const rLen = der[3];
    const sLen = der[5 + rLen];
    return { r: pad32(der.subarray(4, 4 + rLen)), s: pad32(der.subarray(6 + rLen, 6 + rLen + sLen)) };
}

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

/** The same signature with s replaced by n - s: valid ECDSA in its high-S spelling */
function highS(signatureBase32: string): string {
    const { r, s } = derParts(unb32(signatureBase32));
    const flipped = Buffer.from((ORDER - BigInt('0x' + s.toString('hex'))).toString(16).padStart(64, '0'), 'hex');
    return b32(derOf(r, flipped));
}

/** node:crypto verifies the Base32 DER signature over SHA-256 of the data with the Base32 key */
function nodeVerifies(data: Uint8Array, signatureBase32: string, publicKeyBase32: string): boolean {
    try {
        return cryptoVerify('sha256', data, nodePublicKeyObject(unb32(publicKeyBase32)), unb32(signatureBase32));
    } catch {
        return false;
    }
}

const PRIVATE = '612091aaa12e22dd2abef664f8a01a82cae99ad7441b7ef8110424915c268bc2';
const OTHER_PRIVATE = '6939694369114c67917a182c59ddb8cafc3004e63ca5d3b84403ba8613debc0c';
const SECRET: Secret = { keysecret: b32(Buffer.from(PRIVATE, 'hex')), scheme: SCHEME_SECP256R1 };
const PAIR: KeyPair = crypto256r1.keyPairOf(SECRET);
const KEY: PublicKey = { publickey: PAIR.publickey, scheme: SCHEME_SECP256R1 };
const OTHER: KeyPair = crypto256r1.keyPairOf({ keysecret: b32(Buffer.from(OTHER_PRIVATE, 'hex')), scheme: SCHEME_SECP256R1 });

type Node = [path: string, chainCode: string, privateKey: string, publicKey: string];

const SEED_1 = '000102030405060708090a0b0c0d0e0f';
const SEED_2 = 'fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542';
const SEED_RETRY = 'a7305bc8df8d0951f0cb224c0e95d7707cbdf2c6ce7e8d481fec69c7ff5e9446';

const VECTORS: Array<[string, string, Node[]]> = [
    ['test vector 1', SEED_1, [
        ['m', 'beeb672fe4621673f722f38529c07392fecaa61015c80c34f29ce8b41b3cb6ea', '612091aaa12e22dd2abef664f8a01a82cae99ad7441b7ef8110424915c268bc2', '0266874dc6ade47b3ecd096745ca09bcd29638dd52c2c12117b11ed3e458cfa9e8'],
        ["m/0'", '3460cea53e6a6bb5fb391eeef3237ffd8724bf0a40e94943c98b83825342ee11', '6939694369114c67917a182c59ddb8cafc3004e63ca5d3b84403ba8613debc0c', '0384610f5ecffe8fda089363a41f56a5c7ffc1d81b59a612d0d649b2d22355590c'],
        ["m/0'/1", '4187afff1aafa8445010097fb99d23aee9f599450c7bd140b6826ac22ba21d0c', '284e9d38d07d21e4e281b645089a94f4cf5a5a81369acf151a1c3a57f18b2129', '03526c63f8d0b4bbbf9c80df553fe66742df4676b241dabefdef67733e070f6844'],
        ["m/0'/1/2'", '98c7514f562e64e74170cc3cf304ee1ce54d6b6da4f880f313e8204c2a185318', '694596e8a54f252c960eb771a3c41e7e32496d03b954aeb90f61635b8e092aa7', '0359cf160040778a4b14c5f4d7b76e327ccc8c4a6086dd9451b7482b5a4972dda0'],
        ["m/0'/1/2'/2", 'ba96f776a5c3907d7fd48bde5620ee374d4acfd540378476019eab70790c63a0', '5996c37fd3dd2679039b23ed6f70b506c6b56b3cb5e424681fb0fa64caf82aaa', '029f871f4cb9e1c97f9f4de9ccd0d4a2f2a171110c61178f84430062230833ff20'],
        ["m/0'/1/2'/2/1000000000", 'b9b7b82d326bb9cb5b5b121066feea4eb93d5241103c9e7a18aad40f1dde8059', '21c4f269ef0a5fd1badf47eeacebeeaa3de22eb8e5b0adcd0f27dd99d34d0119', '02216cd26d31147f72427a453c443ed2cde8a1e53c9cc44e5ddf739725413fe3f4']
    ]],
    ['test vector 2', SEED_2, [
        ['m', '96cd4465a9644e31528eda3592aa35eb39a9527769ce1855beafc1b81055e75d', 'eaa31c2e46ca2962227cf21d73a7ef0ce8b31c756897521eb6c7b39796633357', '02c9e16154474b3ed5b38218bb0463e008f89ee03e62d22fdcc8014beab25b48fa'],
        ['m/0', '84e9c258bb8557a40e0d041115b376dd55eda99c0042ce29e81ebe4efed9b86a', 'd7d065f63a62624888500cdb4f88b6d59c2927fee9e6d0cdff9cad555884df6e', '039b6df4bece7b6c81e2adfeea4bcf5c8c8a6e40ea7ffa3cf6e8494c61a1fc82cc'],
        ["m/0/2147483647'", 'f235b2bc5c04606ca9c30027a84f353acf4e4683edbd11f635d0dcc1cd106ea6', '96d2ec9316746a75e7793684ed01e3d51194d81a42a3276858a5b7376d4b94b9', '02f89c5deb1cae4fedc9905f98ae6cbf6cbab120d8cb85d5bd9a91a72f4c068c76'],
        ["m/0/2147483647'/1", '7c0b833106235e452eba79d2bdd58d4086e663bc8cc55e9773d2b5eeda313f3b', '974f9096ea6873a915910e82b29d7c338542ccde39d2064d1cc228f371542bbc', '03abe0ad54c97c1d654c1852dfdc32d6d3e487e75fa16f0fd6304b9ceae4220c64'],
        ["m/0/2147483647'/1/2147483646'", '5794e616eadaf33413aa309318a26ee0fd5163b70466de7a4512fd4b1a5c9e6a', 'da29649bbfaff095cd43819eda9a7be74236539a29094cd8336b07ed8d4eff63', '03cb8cb067d248691808cd6b5a5a06b48e34ebac4d965cba33e6dc46fe13d9b933'],
        ["m/0/2147483647'/1/2147483646'/2", '3bfb29ee8ac4484f09db09c2079b520ea5616df7820f071a20320366fbe226a7', 'bb0a77ba01cc31d77205d51d08bd313b979a71ef4de9b062f8958297e746bd67', '020ee02e18967237cf62672983b253ee62fa4dd431f8243bfeccdf39dbe181387f']
    ]],
    ['derivation retry', SEED_1, [
        ['m', 'beeb672fe4621673f722f38529c07392fecaa61015c80c34f29ce8b41b3cb6ea', '612091aaa12e22dd2abef664f8a01a82cae99ad7441b7ef8110424915c268bc2', '0266874dc6ade47b3ecd096745ca09bcd29638dd52c2c12117b11ed3e458cfa9e8'],
        ["m/28578'", 'e94c8ebe30c2250a14713212f6449b20f3329105ea15b652ca5bdfc68f6c65c2', '06f0db126f023755d0b8d86d4591718a5210dd8d024e3e14b6159d63f53aa669', '02519b5554a4872e8c9c1c847115363051ec43e93400e030ba3c36b52a3e70a5b7'],
        ["m/28578'/33941", '9e87fe95031f14736774cd82f25fd885065cb7c358c1edf813c72af535e83071', '092154eed4af83e078ff9b84322015aefe5769e31270f62c3f66c33888335f3a', '0235bfee614c0d5b2cae260000bb1d0d84b270099ad790022c1ae0b2e782efe120']
    ]],
    ['seed retry', SEED_RETRY, [
        ['m', '7762f9729fed06121fd13f326884c82f59aa95c57ac492ce8c9654e60efd130c', '3b8c18469a4634517d6d0b65448f8e6c62091b45540a1743c5846be55d47d88f', '0383619fadcde31063d8c5cb00dbfe1713f3e6fa169d8541a798752a1c1ca0cb20']
    ]]
];

describe('secp256r1 provider: keys', () => {
    it('is the provider of the scheme, with its sizes', () => {
        assert.equal(crypto256r1.scheme, SCHEME_SECP256R1);
        assert.deepEqual([crypto256r1.entries, crypto256r1.secretLength, crypto256r1.publicKeyLength], [1, 32, 33]);
    });

    it('creates a new random key pair that node:crypto agrees with', () => {
        const pair = crypto256r1.createKeyPair();
        assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'publickey', 'scheme']);
        assert.equal(pair.scheme, SCHEME_SECP256R1);
        assert.match(pair.keysecret, /^[A-Z2-7]{52}$/);
        assert.equal(pair.publickey.length, 1);
        assert.equal(pair.publickey[0].length, 53);
        assert.equal(pair.publickey[0], b32(nodePublicKey(unb32(pair.keysecret))));
        assert.ok(crypto256r1.isPublicKey(pair));
        assert.ok(crypto256r1.isKeyPair(pair));
        assert.notEqual(crypto256r1.createKeyPair().keysecret, pair.keysecret);
    });

    it('keyPairOf gives the public key of node:crypto', () => {
        assert.equal(PAIR.publickey[0], b32(nodePublicKey(Buffer.from(PRIVATE, 'hex'))));
        assert.equal(hex(crypto256r1.publicKeyBytes(PAIR)), '0266874dc6ade47b3ecd096745ca09bcd29638dd52c2c12117b11ed3e458cfa9e8');
    });

    it('keyPairOf refuses a secret of another scheme or another form', () => {
        const key = SECRET.keysecret;
        assert.throws(() => crypto256r1.keyPairOf({ keysecret: key, scheme: SCHEME_SECP256K1 }), /not of the scheme secp256r1/);
        assert.throws(() => crypto256r1.keyPairOf({ keysecret: key.toLowerCase(), scheme: SCHEME_SECP256R1 }), /Base32 of its 32 bytes/);
        assert.throws(() => crypto256r1.keyPairOf({ keysecret: PRIVATE, scheme: SCHEME_SECP256R1 }), /Base32 of its 32 bytes/);
        assert.throws(() => crypto256r1.keyPairOf({ keysecret: b32(unb32(key).subarray(1)), scheme: SCHEME_SECP256R1 }), /Base32 of its 32 bytes/);
        assert.throws(() => crypto256r1.keyPairOf({ keysecret: b32(Buffer.alloc(32)), scheme: SCHEME_SECP256R1 }), 'zero is no private key');
        assert.throws(() => crypto256r1.keyPairOf({ keysecret: b32(Buffer.alloc(32, 0xff)), scheme: SCHEME_SECP256R1 }), 'at least the order');
        assert.throws(() => crypto256r1.keyPairOf(undefined as unknown as Secret));
    });

    it('isPublicKey: one entry, Base32 as written by the package, 33 bytes, a point on the curve', () => {
        assert.ok(crypto256r1.isPublicKey(KEY));
        const bytes = unb32(KEY.publickey[0]);
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [hex(bytes)] }), 'hex');
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [bytes.toString('base64')] }), 'Base64');
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [KEY.publickey[0].toLowerCase()] }), 'lower case');
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [`${KEY.publickey[0]}===`] }), 'with padding');
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [`${KEY.publickey[0]}A`] }), 'a character too many');
        const last = KEY.publickey[0].slice(-1);
        const otherBits = BASE32[BASE32.indexOf(last) ^ 1];
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [KEY.publickey[0].slice(0, -1) + otherBits] }), 'unused bits that are not zero');
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [KEY.publickey[0], KEY.publickey[0]] }), 'two entries');
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [] }), 'no entry');
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, scheme: SCHEME_SECP256K1 }), 'another scheme');
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [b32(bytes.subarray(1))] }), '32 bytes');
        assert.ok(!crypto256r1.isPublicKey(undefined as unknown as PublicKey));

        // 33 bytes with the prefix of a compressed key that are not a point on the curve, as node:crypto says too
        let notAPoint = Buffer.alloc(33);
        let found = false;
        for (let x = 1; x < 200 && !found; x++) {
            notAPoint = Buffer.concat([Buffer.from([0x02]), Buffer.alloc(31), Buffer.from([x])]);
            try {
                nodePublicKeyObject(notAPoint);
            } catch {
                found = true;
            }
        }
        assert.ok(found);
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [b32(notAPoint)] }), 'not a point on the curve');

        // the uncompressed form of a valid key is not the written form
        const ecdh = createECDH('prime256v1');
        ecdh.setPrivateKey(Buffer.from(PRIVATE, 'hex'));
        assert.ok(!crypto256r1.isPublicKey({ ...KEY, publickey: [b32(ecdh.getPublicKey())] }), 'the uncompressed key');
    });

    it('the public key bytes, and back', () => {
        const bytes = crypto256r1.publicKeyBytes(KEY);
        assert.equal(bytes.length, 33);
        assert.deepEqual(crypto256r1.publicKeyFromBytes(bytes), KEY);
        assert.throws(() => crypto256r1.publicKeyBytes({ ...KEY, scheme: SCHEME_SECP256K1 }), /Not a well-formed public key/);
        assert.throws(() => crypto256r1.publicKeyFromBytes(bytes.subarray(1)), /Not the bytes of a public key/);
    });

    it('isKeyPair: the secret belongs to the public key', () => {
        assert.ok(crypto256r1.isKeyPair(PAIR));
        assert.ok(!crypto256r1.isKeyPair({ ...PAIR, keysecret: OTHER.keysecret }), 'the secret of another key');
        assert.ok(!crypto256r1.isKeyPair({ ...PAIR, publickey: OTHER.publickey }), 'the public key of another secret');
        assert.ok(!crypto256r1.isKeyPair({ ...PAIR, keysecret: PAIR.keysecret.toLowerCase() }));
        assert.ok(!crypto256r1.isKeyPair({ ...PAIR, keysecret: b32(Buffer.alloc(32, 0xff)) }), 'not a private key of the curve');
        assert.ok(!crypto256r1.isKeyPair({ ...PAIR, scheme: SCHEME_SECP256K1 }));
    });
});

describe('secp256r1 provider: derivation, SLIP-0010 for P-256', () => {
    for (const [name, seedHex, nodes] of VECTORS) {
        it(`gives every node of ${name}`, () => {
            const seed = Buffer.from(seedHex, 'hex');
            for (const [path, chainCode, privateKey, publicKey] of nodes) {
                const node = nodeAtPathP256(seed, path);
                assert.equal(hex(node.chainCode), chainCode, `${path}: chain code`);
                assert.equal(hex(node.privateKey), privateKey, `${path}: private key`);
                assert.equal(hex(privateKeyAtPathP256(seed, path)), privateKey, `${path}: private key`);
                assert.equal(hex(nodePublicKey(node.privateKey)), publicKey, `${path}: public key`);
            }
        });
    }

    it('refuses a path that is not in the written form', () => {
        const seed = Buffer.from(SEED_1, 'hex');
        for (const path of ['', '0', 'm/', 'm//0', "m/0''", 'm/-1', 'm/1.5', 'm/0x1', 'm/ 1', '/0', "m/'", 'M/0']) {
            assert.throws(() => privateKeyAtPathP256(seed, path), /derivation path/, JSON.stringify(path));
        }
        assert.throws(() => privateKeyAtPathP256(seed, undefined as unknown as string), /derivation path/);
    });

    it('refuses an index of 2^31 or more, with and without an apostrophe', () => {
        const seed = Buffer.from(SEED_1, 'hex');
        assert.ok(privateKeyAtPathP256(seed, "m/2147483647'"));
        for (const path of ['m/2147483648', "m/2147483648'", 'm/4294967296', "m/0/4294967295'"]) {
            assert.throws(() => privateKeyAtPathP256(seed, path), /less than 2\^31/, path);
        }
    });

    it('refuses a seed shorter than 128 bits or longer than 512 bits', () => {
        assert.throws(() => privateKeyAtPathP256(randomBytes(15), 'm'), /128 to 512 bits/);
        assert.throws(() => privateKeyAtPathP256(randomBytes(65), 'm'), /128 to 512 bits/);
        assert.equal(privateKeyAtPathP256(randomBytes(16), 'm').length, 32);
        assert.equal(privateKeyAtPathP256(randomBytes(64), 'm').length, 32);
    });

    it("deriveSecret gives the key of m/44'/<coin type>'/<account>'/0/<index>", () => {
        const seed = randomBytes(64);
        for (const [coin, account, index] of [[19640701, 0, 0], [19640701, 3, 7], [1, 0, 2], [0, 2147483647, 2147483647]]) {
            const secret = crypto256r1.deriveSecret(seed, coin, account, index);
            assert.equal(secret.scheme, SCHEME_SECP256R1);
            assert.equal(secret.keysecret, b32(privateKeyAtPathP256(seed, `m/44'/${coin}'/${account}'/0/${index}`)));
            assert.ok(crypto256r1.isKeyPair(crypto256r1.keyPairOf(secret)));
        }
        assert.notEqual(crypto256r1.deriveSecret(seed, 1, 0, 0).keysecret, crypto256r1.deriveSecret(seed, 1, 0, 1).keysecret);
        assert.throws(() => crypto256r1.deriveSecret(seed, 1, -1, 0), /non-negative integers/);
        assert.throws(() => crypto256r1.deriveSecret(seed, 1, 0, 1.5), /non-negative integers/);
        assert.throws(() => crypto256r1.deriveSecret(seed, Number.NaN, 0, 0), /non-negative integers/);
        assert.throws(() => crypto256r1.deriveSecret(seed, 2147483648, 0, 0), /less than 2\^31/);
        assert.throws(() => crypto256r1.deriveSecret(seed, 1, 2147483648, 0), /less than 2\^31/);
        assert.throws(() => crypto256r1.deriveSecret(seed, 1, 0, 2147483648), /less than 2\^31/);
        assert.throws(() => crypto256r1.deriveSecret(randomBytes(15), 1, 0, 0), /128 to 512 bits/);
    });
});

describe('secp256r1 provider: sign and verify', () => {
    it('sign takes bytes and a secret and gives the signature: the scheme and one entry', async () => {
        const signature = await crypto256r1.sign(DATA, SECRET);
        assert.deepEqual(Object.keys(signature), ['scheme', 'signature']);
        assert.equal(signature.scheme, SCHEME_SECP256R1);
        assert.equal(signature.signature.length, 1);
        assert.equal(b32(unb32(signature.signature[0])), signature.signature[0]);
        assert.equal(unb32(signature.signature[0])[0], 0x30, 'DER');
        assert.ok(crypto256r1.verify(DATA, signature, KEY));
        assert.ok(crypto256r1.verify(DATA, await crypto256r1.sign(DATA, PAIR), PAIR));
        assert.ok(crypto256r1.verify(new Uint8Array(0), await crypto256r1.sign(new Uint8Array(0), SECRET), KEY));
        const large = randomBytes(100000);
        assert.ok(crypto256r1.verify(large, await crypto256r1.sign(large, SECRET), KEY));
    });

    it('a signature made here verifies under node:crypto and is low-S; two signatures of the same data differ', async () => {
        const first = await crypto256r1.sign(DATA, SECRET);
        const second = await crypto256r1.sign(DATA, SECRET);
        assert.ok(nodeVerifies(DATA, first.signature[0], KEY.publickey[0]));
        assert.ok(nodeVerifies(DATA, second.signature[0], KEY.publickey[0]));
        assert.notEqual(first.signature[0], second.signature[0]);
        assert.ok(BigInt('0x' + derParts(unb32(first.signature[0])).s.toString('hex')) <= HALF_ORDER);
    });

    it('a signature made by node:crypto verifies here', () => {
        const der = cryptoSign('sha256', DATA, { key: nodePrivateKeyObject(Buffer.from(PRIVATE, 'hex')), dsaEncoding: 'der' });
        const { s } = derParts(der);
        const low = BigInt('0x' + s.toString('hex')) <= HALF_ORDER;
        const signature: Signature = { scheme: SCHEME_SECP256R1, signature: [b32(low ? der : unb32(highS(b32(der))))] };
        assert.ok(crypto256r1.verify(DATA, signature, KEY));
    });

    it('verify rejects changed data, another key, a changed signature and a signature of other data', async () => {
        const signature = await crypto256r1.sign(DATA, SECRET);
        assert.ok(!crypto256r1.verify(Buffer.concat([DATA, Buffer.from([0])]), signature, KEY));
        const changed = Buffer.from(DATA);
        changed[0] ^= 0x01;
        assert.ok(!crypto256r1.verify(changed, signature, KEY));
        assert.ok(!crypto256r1.verify(DATA, signature, OTHER));
        const bytes = unb32(signature.signature[0]);
        bytes[bytes.length - 1] ^= 0x01;
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [b32(bytes)] }, KEY));
        assert.ok(!crypto256r1.verify(DATA, await crypto256r1.sign(Buffer.from('other data'), SECRET), KEY));
        const cut = unb32(signature.signature[0]);
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [b32(cut.subarray(0, cut.length - 1))] }, KEY), 'cut off');
    });

    it('verify rejects a high-S signature, which node:crypto accepts as valid ECDSA', async () => {
        const signature = await crypto256r1.sign(DATA, SECRET);
        const flipped = highS(signature.signature[0]);
        assert.notEqual(flipped, signature.signature[0]);
        assert.ok(nodeVerifies(DATA, flipped, KEY.publickey[0]));
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [flipped] }, KEY));
    });

    it('verify rejects DER that is not strict', async () => {
        const signature = await crypto256r1.sign(DATA, SECRET);
        const der = unb32(signature.signature[0]);
        const loose = Buffer.concat([Buffer.from([0x30, der[1] + 1, 0x02, der[3] + 1, 0x00]), der.subarray(4)]);
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [b32(loose)] }, KEY));
    });

    it('verify rejects every other written form of a key or a signature', async () => {
        const signature = await crypto256r1.sign(DATA, SECRET);
        const signatureBytes = unb32(signature.signature[0]);
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [signatureBytes.toString('hex')] }, KEY), 'the signature in hex');
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [signatureBytes.toString('base64')] }, KEY), 'the signature in Base64');
        assert.ok(!crypto256r1.verify(DATA, signature, { ...KEY, publickey: [hex(unb32(KEY.publickey[0]))] }), 'the key in hex');
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [signature.signature[0].toLowerCase()] }, KEY), 'lower case');
        assert.ok(!crypto256r1.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0].toLowerCase()] }), 'the key in lower case');
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [`${signature.signature[0]}=`] }, KEY), 'with padding');
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [signature.signature[0].slice(0, 20) + '\n' + signature.signature[0].slice(20)] }, KEY), 'a line break');
    });

    it('verify rejects a signature or a key of another shape: scheme, number of entries', async () => {
        const signature = await crypto256r1.sign(DATA, SECRET);
        assert.ok(!crypto256r1.verify(DATA, { ...signature, scheme: SCHEME_SECP256K1 }, KEY), 'a signature of another scheme');
        assert.ok(!crypto256r1.verify(DATA, signature, { ...KEY, scheme: SCHEME_SECP256K1 }), 'a key of another scheme');
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [] }, KEY), 'no entry');
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: [signature.signature[0], signature.signature[0]] }, KEY), 'two entries');
        assert.ok(!crypto256r1.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0], KEY.publickey[0]] }), 'two keys');
        assert.ok(!crypto256r1.verify(DATA, { ...signature, signature: undefined as unknown as string[] }, KEY));
        assert.ok(!crypto256r1.verify(DATA, undefined as unknown as Signature, KEY));
        assert.ok(!crypto256r1.verify(DATA, signature, undefined as unknown as PublicKey));
    });

    it('verify answers as node:crypto does for what is accepted and what is rejected', async () => {
        for (let round = 0; round < 30; round++) {
            const pair = crypto256r1.createKeyPair();
            const other = crypto256r1.createKeyPair();
            const data = randomBytes(1 + round * 7);
            const signature = (await crypto256r1.sign(data, pair)).signature[0];
            const der = unb32(signature);
            const changed = Buffer.from(der);
            changed[changed.length - 1 - (round % 20)] ^= 1 << (round % 8);
            const cases: Array<[string, Uint8Array, string, string, boolean]> = [
                ['valid', data, signature, pair.publickey[0], true],
                ['high-S', data, highS(signature), pair.publickey[0], false],
                ['changed data', Buffer.concat([data, Buffer.from([round])]), signature, pair.publickey[0], false],
                ['another key', data, signature, other.publickey[0], false],
                ['changed signature', data, b32(changed), pair.publickey[0], false],
                ['cut off', data, b32(der.subarray(0, der.length - 1)), pair.publickey[0], false]
            ];
            for (const [label, bytes, sig, publicKey, expected] of cases) {
                const here = crypto256r1.verify(bytes, { scheme: SCHEME_SECP256R1, signature: [sig] }, { publickey: [publicKey], scheme: SCHEME_SECP256R1 });
                if (label !== 'changed signature') {
                    assert.equal(here, expected, label);
                }
                if (label === 'valid' || label === 'changed data' || label === 'another key') {
                    assert.equal(here, nodeVerifies(bytes, sig, publicKey), `${label}: as node:crypto`);
                }
            }
            assert.ok(nodeVerifies(data, highS(signature), pair.publickey[0]));
        }
    });

    it('sign refuses a secret of another scheme or another form, and the options are ignored', async () => {
        await assert.rejects(crypto256r1.sign(DATA, { ...SECRET, scheme: SCHEME_SECP256K1 }), /not of the scheme secp256r1/);
        await assert.rejects(crypto256r1.sign(DATA, { ...SECRET, keysecret: SECRET.keysecret.toLowerCase() }), /Base32 of its 32 bytes/);
        await assert.rejects(crypto256r1.sign(DATA, { ...SECRET, keysecret: '' }), /Base32 of its 32 bytes/);
        const withOptions = await crypto256r1.sign(DATA, SECRET, { context: new Uint8Array([1, 2, 3]) });
        assert.ok(crypto256r1.verify(DATA, withOptions, KEY));
        assert.ok(crypto256r1.verify(DATA, withOptions, KEY, { context: new Uint8Array([9]) }));
    });
});

describe('secp256r1 provider: key strings', () => {
    it('round trip, and equal to strings built without src/', () => {
        const publicText = encodePublicKey(PAIR);
        const secretText = encodeSecret(PAIR);
        assert.equal(publicText.length, 82);
        assert.equal(secretText.length, 80);
        assert.ok(publicText.startsWith('P'));
        assert.ok(secretText.startsWith('S'));
        assert.deepEqual(decodePublicKey(publicText), KEY);
        assert.deepEqual(decodeSecret(secretText), SECRET);
        assert.ok(unb32(publicText).subarray(3, 3 + 9).equals(Buffer.from('secp256r1')));
    });
});
