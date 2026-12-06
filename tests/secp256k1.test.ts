/**
 * The provider of the scheme 'secp256k1' against the key vectors of the Streembit hybrid signature and address
 * specification (sections 9.2 and 9.3, the secp256k1 keys of its test mnemonic) and against implementations
 * that share no code with src/: the bip32 library for the derivation, tiny-secp256k1 for the keys and the
 * ECDSA signatures, node:crypto for SHA-256.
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

import { getCrypto, SCHEME_SECP256K1, SCHEME_SECP256K1_MLDSA65 } from '../src';
import type { KeyPair, PublicKey, Secret, Signature } from '../src';

const COIN_TYPE = 19640701;

/** The seed of the specification's test mnemonic and its secp256k1 keys */
const SPEC = {
    seed: '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840',
    accounts: [
        { account: 0, index: 0, path: "m/44'/19640701'/0'/0/0", privateKey: '26cf91088c641af09588d845ff7c1c354c6b2c0d911010adfaf44a4447e15860', publicKey: '039d8e8e9816a8b76818b0efb635577785c026be5d3b46e18241930ab9dd2136cd' },
        { account: 0, index: 1, path: "m/44'/19640701'/0'/0/1", privateKey: '65548c4e30c1a15dab3fc3272fe6a59f3629296a485c6a375bc03d51972c05d9', publicKey: '03314ffa45cd5604a12f520aa60948038823cc2ef401fd3b12ae6eccc36ca63b35' },
        { account: 1, index: 0, path: "m/44'/19640701'/1'/0/0", privateKey: '6a2abefdddd3c49c482455fd13dae01dadf4f3f152ffcbed40d48df65ca1a99a', publicKey: '02ae61cd47996178bd44124a87ff43cc956a5bc2650d3d6316b6dc154c82b1bf70' }
    ]
};

const crypto256k1 = getCrypto(SCHEME_SECP256K1);
const seed = Buffer.from(SPEC.seed, 'hex');
/** The bytes to sign: any bytes, here a text */
const DATA = Buffer.from('the bytes of a file, a message or a transaction', 'utf8');
const sha256 = (data: Uint8Array): Buffer => createHash('sha256').update(data).digest();
const base64OfHex = (hex: string): string => Buffer.from(hex, 'hex').toString('base64');

/** The secret and the key pair of the specification's account 0, index 0 */
const SECRET: Secret = { keysecret: SPEC.accounts[0].privateKey, scheme: SCHEME_SECP256K1 };
const PAIR: KeyPair = crypto256k1.keyPairOf(SECRET);
const KEY: PublicKey = { publickey: PAIR.publickey, scheme: SCHEME_SECP256K1 };
const OTHER: KeyPair = crypto256k1.keyPairOf({ keysecret: SPEC.accounts[1].privateKey, scheme: SCHEME_SECP256K1 });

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

/** tiny-secp256k1 verifies the Base64 DER signature over SHA-256 of the data with the Base64 key */
function tinyVerifies(data: Uint8Array, signatureBase64: string, publicKeyBase64: string): boolean {
    const { r, s } = derParts(Buffer.from(signatureBase64, 'base64'));
    return ecc.verify(sha256(data), Buffer.from(publicKeyBase64, 'base64'), Buffer.concat([r, s]));
}

/** tiny-secp256k1 signs SHA-256 of the data (low-S); the DER signature in Base64 */
function tinySigns(data: Uint8Array, privateKeyHex: string): string {
    const compact = Buffer.from(ecc.sign(sha256(data), Buffer.from(privateKeyHex, 'hex')));
    return derOf(compact.subarray(0, 32), compact.subarray(32, 64)).toString('base64');
}

/** The same signature with s replaced by n - s: valid ECDSA in its high-S spelling */
function highS(signatureBase64: string): string {
    const n = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
    const { r, s } = derParts(Buffer.from(signatureBase64, 'base64'));
    const flipped = Buffer.from((n - BigInt('0x' + s.toString('hex'))).toString(16).padStart(64, '0'), 'hex');
    return derOf(r, flipped).toString('base64');
}

describe('secp256k1 provider: keys', () => {
    it('is the provider of the scheme, with its sizes', async () => {
        assert.equal(crypto256k1.scheme, SCHEME_SECP256K1);
        assert.deepEqual([crypto256k1.entries, crypto256k1.secretLength, crypto256k1.publicKeyLength], [1, 64, 33]);
    });

    it('derives the secp256k1 keys of the specification from the seed of its test mnemonic', async () => {
        for (const spec of SPEC.accounts) {
            const secret = crypto256k1.deriveSecret(seed, COIN_TYPE, spec.account, spec.index);
            assert.deepEqual(secret, { keysecret: spec.privateKey, scheme: SCHEME_SECP256K1 });
            const pair = crypto256k1.keyPairOf(secret);
            assert.deepEqual(pair, { keysecret: spec.privateKey, publickey: [base64OfHex(spec.publicKey)], scheme: SCHEME_SECP256K1 });
            assert.equal(pair.publickey[0].length, 44);
            assert.equal(Buffer.from(crypto256k1.publicKeyBytes(pair)).toString('hex'), spec.publicKey);
        }
    });

    it('derives like the bip32 library and tiny-secp256k1 from a fresh seed, on m/44\'/<coin>\'/<account>\'/0/<index>', async () => {
        const fresh = randomBytes(64);
        const root = BIP32Factory(ecc).fromSeed(fresh);
        for (const [coin, account, index] of [[COIN_TYPE, 0, 0], [COIN_TYPE, 3, 7], [1, 0, 2]]) {
            const node = root.derivePath(`m/44'/${coin}'/${account}'/0/${index}`);
            const secret = crypto256k1.deriveSecret(fresh, coin, account, index);
            assert.equal(secret.keysecret, Buffer.from(node.privateKey!).toString('hex'));
            assert.equal(crypto256k1.keyPairOf(secret).publickey[0], Buffer.from(node.publicKey).toString('base64'));
        }
        assert.notEqual(crypto256k1.deriveSecret(fresh, COIN_TYPE, 0, 0).keysecret, crypto256k1.deriveSecret(fresh, COIN_TYPE, 0, 1).keysecret);
        assert.throws(() => crypto256k1.deriveSecret(fresh, COIN_TYPE, -1, 0), /non-negative integers/);
        assert.throws(() => crypto256k1.deriveSecret(fresh, COIN_TYPE, 0, 1.5), /non-negative integers/);
        assert.throws(() => crypto256k1.deriveSecret(fresh, Number.NaN, 0, 0), /non-negative integers/);
    });

    it('creates a new random key pair that is a key pair of the scheme', async () => {
        const pair = crypto256k1.createKeyPair();
        assert.deepEqual(Object.keys(pair).sort(), ['keysecret', 'publickey', 'scheme']);
        assert.equal(pair.scheme, SCHEME_SECP256K1);
        assert.match(pair.keysecret, /^[0-9a-f]{64}$/);
        assert.equal(pair.publickey.length, 1);
        assert.ok(ecc.isPoint(Buffer.from(pair.publickey[0], 'base64')));
        assert.equal(Buffer.from(ecc.pointFromScalar(Buffer.from(pair.keysecret, 'hex'), true)!).toString('base64'), pair.publickey[0]);
        assert.ok(crypto256k1.isPublicKey(pair));
        assert.ok(crypto256k1.isKeyPair(pair));
        assert.notEqual(crypto256k1.createKeyPair().keysecret, pair.keysecret);
    });

    it('keyPairOf refuses a secret of another scheme or another form', async () => {
        const key = SPEC.accounts[0].privateKey;
        assert.throws(() => crypto256k1.keyPairOf({ keysecret: key, scheme: SCHEME_SECP256K1_MLDSA65 }), /not of the scheme secp256k1/);
        assert.throws(() => crypto256k1.keyPairOf({ keysecret: key.toUpperCase(), scheme: SCHEME_SECP256K1 }), /64 lower-case hex/);
        assert.throws(() => crypto256k1.keyPairOf({ keysecret: key.slice(2), scheme: SCHEME_SECP256K1 }), /64 lower-case hex/);
        assert.throws(() => crypto256k1.keyPairOf({ keysecret: key + key, scheme: SCHEME_SECP256K1 }), /64 lower-case hex/);
        assert.throws(() => crypto256k1.keyPairOf({ keysecret: '00'.repeat(32), scheme: SCHEME_SECP256K1 }), 'zero is no private key');
        assert.throws(() => crypto256k1.keyPairOf(undefined as unknown as Secret));
    });

    it('isPublicKey: one entry, Base64 as written by the package, 33 bytes, a point on the curve', async () => {
        assert.ok(crypto256k1.isPublicKey(KEY));
        assert.ok(!crypto256k1.isPublicKey({ ...KEY, publickey: [SPEC.accounts[0].publicKey] }), 'the key in hex');
        // a key whose Base64 text has '+' or '/': the same bytes in the URL-safe alphabet are another spelling
        let withSymbols = crypto256k1.createKeyPair();
        while (!/[+/]/.test(withSymbols.publickey[0])) withSymbols = crypto256k1.createKeyPair();
        const urlSafe = withSymbols.publickey[0].replace(/\+/g, '-').replace(/\//g, '_');
        assert.ok(Buffer.from(urlSafe, 'base64url').equals(Buffer.from(withSymbols.publickey[0], 'base64')));
        assert.ok(crypto256k1.isPublicKey(withSymbols));
        assert.ok(!crypto256k1.isPublicKey({ ...withSymbols, publickey: [urlSafe] }), 'the URL-safe alphabet');
        assert.ok(!crypto256k1.isPublicKey({ ...KEY, publickey: [` ${KEY.publickey[0]}`] }), 'a leading space');
        assert.ok(!crypto256k1.isPublicKey({ ...KEY, publickey: [KEY.publickey[0], KEY.publickey[0]] }), 'two entries');
        assert.ok(!crypto256k1.isPublicKey({ ...KEY, publickey: [] }), 'no entry');
        assert.ok(!crypto256k1.isPublicKey({ ...KEY, scheme: SCHEME_SECP256K1_MLDSA65 }), 'another scheme');
        assert.ok(!crypto256k1.isPublicKey({ ...KEY, publickey: [Buffer.from(SPEC.accounts[0].publicKey.slice(2), 'hex').toString('base64')] }), '32 bytes');
        assert.ok(!crypto256k1.isPublicKey(undefined as unknown as PublicKey));

        // 33 bytes with the prefix of a compressed key that are not a point on the curve, as tiny-secp256k1 says too
        let notAPoint = Buffer.alloc(33);
        for (let x = 1; x < 200; x++) {
            notAPoint = Buffer.concat([Buffer.from([0x02]), Buffer.alloc(31), Buffer.from([x])]);
            if (!ecc.isPoint(notAPoint)) break;
        }
        assert.ok(!ecc.isPoint(notAPoint));
        assert.ok(!crypto256k1.isPublicKey({ ...KEY, publickey: [notAPoint.toString('base64')] }), 'not a point on the curve');
        // the uncompressed form of a valid key is not the written form
        const uncompressed = Buffer.from(ecc.pointCompress(Buffer.from(SPEC.accounts[0].publicKey, 'hex'), false));
        assert.ok(!crypto256k1.isPublicKey({ ...KEY, publickey: [uncompressed.toString('base64')] }), 'the uncompressed key');
    });

    it('the public key bytes, and back', async () => {
        const bytes = crypto256k1.publicKeyBytes(KEY);
        assert.equal(bytes.length, 33);
        assert.equal(Buffer.from(bytes).toString('hex'), SPEC.accounts[0].publicKey);
        assert.deepEqual(crypto256k1.publicKeyFromBytes(bytes), KEY);
        assert.throws(() => crypto256k1.publicKeyBytes({ ...KEY, scheme: SCHEME_SECP256K1_MLDSA65 }), /Not a well-formed public key/);
        assert.throws(() => crypto256k1.publicKeyFromBytes(bytes.subarray(1)), /Not the bytes of a public key/);
    });

    it('the public key as one string is the Base64 of its bytes: for this scheme the same text as the entry', async () => {
        const text = crypto256k1.encodePublicKey(KEY);
        assert.equal(text, base64OfHex(SPEC.accounts[0].publicKey));
        assert.equal(text, KEY.publickey[0]);
        assert.equal(text.length, 44);
        assert.deepEqual(crypto256k1.decodePublicKey(text), KEY);
        assert.throws(() => crypto256k1.decodePublicKey(SPEC.accounts[0].publicKey), /must be the Base64 of its 33 bytes/, 'the key in hex');
        assert.throws(() => crypto256k1.decodePublicKey(text.slice(0, 40)), /must be the Base64 of its 33 bytes/);
        assert.throws(() => crypto256k1.decodePublicKey(`${text}\n`), /must be the Base64 of its 33 bytes/);
        assert.throws(() => crypto256k1.decodePublicKey(''), /must be the Base64 of its 33 bytes/);
    });

    it('isKeyPair: the secret belongs to the public key', async () => {
        assert.ok(crypto256k1.isKeyPair(PAIR));
        assert.ok(!crypto256k1.isKeyPair({ ...PAIR, keysecret: OTHER.keysecret }), 'the secret of another key');
        assert.ok(!crypto256k1.isKeyPair({ ...PAIR, publickey: OTHER.publickey }), 'the public key of another secret');
        assert.ok(!crypto256k1.isKeyPair({ ...PAIR, keysecret: PAIR.keysecret.toUpperCase() }));
        assert.ok(!crypto256k1.isKeyPair({ ...PAIR, keysecret: 'ff'.repeat(32) }), 'not a private key of the curve');
        assert.ok(!crypto256k1.isKeyPair({ ...PAIR, scheme: SCHEME_SECP256K1_MLDSA65 }));
    });
});

describe('secp256k1 provider: sign and verify', () => {
    it('sign takes bytes and a secret and gives the signature: the scheme and one entry', async () => {
        const signature = await crypto256k1.sign(DATA, SECRET);
        assert.deepEqual(Object.keys(signature), ['scheme', 'signature']);
        assert.equal(signature.scheme, SCHEME_SECP256K1);
        assert.equal(signature.signature.length, 1);
        assert.equal(Buffer.from(signature.signature[0], 'base64').toString('base64'), signature.signature[0]);
        assert.equal(Buffer.from(signature.signature[0], 'base64')[0], 0x30, 'DER');
        assert.ok(crypto256k1.verify(DATA, signature, KEY));
        // a key pair is a secret too
        assert.ok(crypto256k1.verify(DATA, await crypto256k1.sign(DATA, PAIR), PAIR));
        // any bytes can be signed, also none
        assert.ok(crypto256k1.verify(new Uint8Array(0), await crypto256k1.sign(new Uint8Array(0), SECRET), KEY));
        const large = randomBytes(100000);
        assert.ok(crypto256k1.verify(large, await crypto256k1.sign(large, SECRET), KEY));
    });

    it('a signature made here verifies under tiny-secp256k1 and is low-S; two signatures of the same data differ', async () => {
        const first = await crypto256k1.sign(DATA, SECRET);
        const second = await crypto256k1.sign(DATA, SECRET);
        assert.ok(tinyVerifies(DATA, first.signature[0], KEY.publickey[0]));
        assert.ok(tinyVerifies(DATA, second.signature[0], KEY.publickey[0]));
        assert.notEqual(first.signature[0], second.signature[0]);
        assert.ok(crypto256k1.verify(DATA, second, KEY));
        const halfOrder = BigInt('0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0');
        assert.ok(BigInt('0x' + derParts(Buffer.from(first.signature[0], 'base64')).s.toString('hex')) <= halfOrder);
    });

    it('a signature made by tiny-secp256k1 verifies here', async () => {
        const signature: Signature = { scheme: SCHEME_SECP256K1, signature: [tinySigns(DATA, SECRET.keysecret)] };
        assert.ok(crypto256k1.verify(DATA, signature, KEY));
    });

    it('verify rejects changed data, another key, a changed signature and a signature of other data', async () => {
        const signature = await crypto256k1.sign(DATA, SECRET);
        assert.ok(!crypto256k1.verify(Buffer.concat([DATA, Buffer.from([0])]), signature, KEY));
        const changed = Buffer.from(DATA);
        changed[0] ^= 0x01;
        assert.ok(!crypto256k1.verify(changed, signature, KEY));
        assert.ok(!crypto256k1.verify(DATA, signature, OTHER));
        const bytes = Buffer.from(signature.signature[0], 'base64');
        bytes[bytes.length - 1] ^= 0x01;
        assert.ok(!crypto256k1.verify(DATA, { ...signature, signature: [bytes.toString('base64')] }, KEY));
        assert.ok(!crypto256k1.verify(DATA, await crypto256k1.sign(Buffer.from('other data'), SECRET), KEY));
    });

    it('verify rejects a high-S signature, which tiny-secp256k1 accepts as valid ECDSA', async () => {
        const signature = await crypto256k1.sign(DATA, SECRET);
        const flipped = highS(signature.signature[0]);
        assert.notEqual(flipped, signature.signature[0]);
        assert.ok(tinyVerifies(DATA, flipped, KEY.publickey[0]));
        assert.ok(!crypto256k1.verify(DATA, { ...signature, signature: [flipped] }, KEY));
    });

    it('verify rejects every other written form of a key or a signature', async () => {
        const signature = await crypto256k1.sign(DATA, SECRET);
        const signatureHex = Buffer.from(signature.signature[0], 'base64').toString('hex');
        assert.ok(!crypto256k1.verify(DATA, { ...signature, signature: [signatureHex] }, KEY), 'the signature in hex');
        assert.ok(!crypto256k1.verify(DATA, signature, { ...KEY, publickey: [SPEC.accounts[0].publicKey] }), 'the key in hex');
        // a signature whose Base64 text ends with padding: the same bytes without the padding are another spelling
        let padded = await crypto256k1.sign(DATA, SECRET);
        while (!padded.signature[0].endsWith('=')) padded = await crypto256k1.sign(DATA, SECRET);
        const unpadded = padded.signature[0].replace(/=+$/, '');
        assert.ok(Buffer.from(unpadded, 'base64').equals(Buffer.from(padded.signature[0], 'base64')));
        assert.ok(crypto256k1.verify(DATA, padded, KEY));
        assert.ok(!crypto256k1.verify(DATA, { ...padded, signature: [unpadded] }, KEY), 'the padding removed');
        assert.ok(!crypto256k1.verify(DATA, { ...signature, signature: [signature.signature[0].slice(0, 20) + '\n' + signature.signature[0].slice(20)] }, KEY), 'a line break');
    });

    it('verify rejects a signature or a key of another shape: scheme, number of entries', async () => {
        const signature = await crypto256k1.sign(DATA, SECRET);
        assert.ok(!crypto256k1.verify(DATA, { ...signature, scheme: SCHEME_SECP256K1_MLDSA65 }, KEY), 'a signature of another scheme');
        assert.ok(!crypto256k1.verify(DATA, signature, { ...KEY, scheme: SCHEME_SECP256K1_MLDSA65 }), 'a key of another scheme');
        assert.ok(!crypto256k1.verify(DATA, { ...signature, signature: [] }, KEY), 'no entry');
        assert.ok(!crypto256k1.verify(DATA, { ...signature, signature: [signature.signature[0], signature.signature[0]] }, KEY), 'two entries');
        assert.ok(!crypto256k1.verify(DATA, signature, { ...KEY, publickey: [KEY.publickey[0], KEY.publickey[0]] }), 'two keys');
        assert.ok(!crypto256k1.verify(DATA, { ...signature, signature: undefined as unknown as string[] }, KEY));
        assert.ok(!crypto256k1.verify(DATA, undefined as unknown as Signature, KEY));
        assert.ok(!crypto256k1.verify(DATA, signature, undefined as unknown as PublicKey));
    });

    it('sign refuses a secret of another scheme or another form', async () => {
        await assert.rejects(crypto256k1.sign(DATA, { ...SECRET, scheme: SCHEME_SECP256K1_MLDSA65 }), /not of the scheme secp256k1/);
        await assert.rejects(crypto256k1.sign(DATA, { ...SECRET, keysecret: SECRET.keysecret.toUpperCase() }), /64 lower-case hex/);
        await assert.rejects(crypto256k1.sign(DATA, { ...SECRET, keysecret: '' }), /64 lower-case hex/);
        // the scheme takes no context and keeps no state: options are accepted and ignored
        const withOptions = await crypto256k1.sign(DATA, SECRET, { context: new Uint8Array([1, 2, 3]) });
        assert.ok(crypto256k1.verify(DATA, withOptions, KEY));
        assert.ok(crypto256k1.verify(DATA, withOptions, KEY, { context: new Uint8Array([9]) }));
    });
});
