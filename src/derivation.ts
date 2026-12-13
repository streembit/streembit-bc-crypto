/**
 * Derivation from a wallet's seed: the private key of the node at a BIP32 path. A provider decides its path
 * and what it uses the 32 bytes for; the coin type of the path comes from the caller.
 *
 * Three derivations: BIP32 for secp256k1 (privateKeyAtPath, on @scure/bip32), SLIP-0010 for the NIST P-256
 * curve (privateKeyAtPathP256, nodeAtPathP256, on @noble/hashes and @noble/curves) and SLIP-0010 for ed25519
 * (privateKeyAtPathEd25519, nodeAtPathEd25519, on @noble/hashes).
 */

import { HDKey } from '@scure/bip32';
import { p256 } from '@noble/curves/nist.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes, concat } from './encoding';

/** Refuses a coin type, an account index or an address index that is not a non-negative integer */
export function requirePathIndexes(coinType: number, accountIndex: number, addressIndex: number): void {
    for (const value of [coinType, accountIndex, addressIndex]) {
        if (!Number.isInteger(value) || value < 0) {
            throw new Error('Coin type, account index and address index must be non-negative integers');
        }
    }
}

/** The 32-byte private key of the node at a BIP32 path of the seed */
export function privateKeyAtPath(seed: Uint8Array, path: string): Uint8Array {
    const node = HDKey.fromMasterSeed(seed).derive(path);
    if (!node.privateKey) {
        throw new Error(`The node at ${path} has no private key`);
    }
    return node.privateKey;
}

const HARDENED = 0x80000000;
const MASTER_KEY_P256 = utf8ToBytes('Nist256p1 seed');
const PATH_FORM = /^m(\/[0-9]+'?)*$/;

const scalarOf = (bytes: Uint8Array): bigint => BigInt('0x' + bytesToHex(bytes));
const bytesOfScalar = (value: bigint): Uint8Array => hexToBytes(value.toString(16).padStart(64, '0'));

/** The indexes of a path in the written form: m, then indexes separated by /, each decimal with or without an apostrophe */
function pathIndexes(path: string): number[] {
    if (typeof path !== 'string' || !PATH_FORM.test(path)) {
        throw new Error(`Not a derivation path in the written form: ${String(path)}`);
    }
    return path.split('/').slice(1).map(part => {
        const hardened = part.endsWith("'");
        const index = Number(hardened ? part.slice(0, -1) : part);
        if (!Number.isSafeInteger(index) || index >= HARDENED) {
            throw new Error(`An index of a derivation path must be less than 2^31: ${part}`);
        }
        return hardened ? index + HARDENED : index;
    });
}

/** The private key and the chain code of the node at a path of the seed, by SLIP-0010 for the NIST P-256 curve */
export function nodeAtPathP256(seed: Uint8Array, path: string): { privateKey: Uint8Array; chainCode: Uint8Array } {
    const indexes = pathIndexes(path);
    if (!(seed instanceof Uint8Array) || seed.length < 16 || seed.length > 64) {
        throw new Error('A seed must be 128 to 512 bits');
    }
    const order = p256.Point.Fn.ORDER;

    let data: Uint8Array = seed;
    let key = 0n;
    let chainCode: Uint8Array;
    for (;;) {
        const i = hmac(sha512, MASTER_KEY_P256, data);
        key = scalarOf(i.subarray(0, 32));
        chainCode = i.slice(32);
        if (key !== 0n && key < order) {
            break;
        }
        data = i;
    }

    for (const index of indexes) {
        const indexBytes = new Uint8Array([(index >>> 24) & 0xff, (index >>> 16) & 0xff, (index >>> 8) & 0xff, index & 0xff]);
        const parent = bytesOfScalar(key);
        const material = index >= HARDENED ? concat(new Uint8Array([0]), parent) : p256.getPublicKey(parent, true);
        let i = hmac(sha512, chainCode, concat(material, indexBytes));
        for (;;) {
            const il = scalarOf(i.subarray(0, 32));
            const child = (il + key) % order;
            if (il < order && child !== 0n) {
                key = child;
                chainCode = i.slice(32);
                break;
            }
            i = hmac(sha512, chainCode, concat(new Uint8Array([1]), i.subarray(32), indexBytes));
        }
    }
    return { privateKey: bytesOfScalar(key), chainCode };
}

/** The 32-byte private key of the node at a path of the seed, by SLIP-0010 for the NIST P-256 curve */
export function privateKeyAtPathP256(seed: Uint8Array, path: string): Uint8Array {
    return nodeAtPathP256(seed, path).privateKey;
}

const MASTER_KEY_ED25519 = utf8ToBytes('ed25519 seed');

/**
 * The private key and the chain code of the node at a path of the seed, by SLIP-0010 for ed25519. Every index of
 * the path is hardened, written with its apostrophe: ed25519 has no other derivation.
 */
export function nodeAtPathEd25519(seed: Uint8Array, path: string): { privateKey: Uint8Array; chainCode: Uint8Array } {
    const indexes = pathIndexes(path);
    if (indexes.some(index => index < HARDENED)) {
        throw new Error(`Every index of an ed25519 derivation path must be hardened: ${path}`);
    }
    if (!(seed instanceof Uint8Array) || seed.length < 16 || seed.length > 64) {
        throw new Error('A seed must be 128 to 512 bits');
    }

    let i = hmac(sha512, MASTER_KEY_ED25519, seed);
    for (const index of indexes) {
        const indexBytes = new Uint8Array([(index >>> 24) & 0xff, (index >>> 16) & 0xff, (index >>> 8) & 0xff, index & 0xff]);
        i = hmac(sha512, i.subarray(32), concat(new Uint8Array([0]), i.subarray(0, 32), indexBytes));
    }
    return { privateKey: i.slice(0, 32), chainCode: i.slice(32) };
}

/** The 32-byte private key of the node at a path of the seed, by SLIP-0010 for ed25519 */
export function privateKeyAtPathEd25519(seed: Uint8Array, path: string): Uint8Array {
    return nodeAtPathEd25519(seed, path).privateKey;
}
