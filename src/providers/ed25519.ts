/**
 * The provider of the scheme 'ed25519': EdDSA on Curve25519, the pure variant of RFC 8032.
 *
 * Public key: one entry, the RFC 8032 encoding of the key (32 bytes) in Base32.
 * Signature: one entry, the RFC 8032 encoding (64 bytes, R then S) in Base32. The data is signed as it is, with
 * no hash before; signing is deterministic, so two signatures of the same data with the same key are equal.
 * Secret: the 32-byte seed of RFC 8032 in Base32. The expanded private key is never kept; it is rebuilt from the seed.
 * Derivation from a wallet's seed: the private key at m/44'/<coin type>'/<account>'/0'/<index>', derived by
 * SLIP-0010 for ed25519 (../derivation), is the seed. The path is hardened at every level; ed25519 has no other.
 * The scheme takes no context and keeps no state: it ignores the options of sign and verify.
 *
 * Signing and verifying are done by Node's built-in node:crypto (OpenSSL). The provider makes its own checks
 * first and hands over only what has passed them: the one written form of the key and of the signature, their
 * lengths, a key that is the one encoding of a point on the curve and is not of small order, a signature whose R
 * is the one encoding of a point on the curve and whose S is below the order of the group. The points are read by
 * @noble/curves. The signature is then verified by OpenSSL, with the equation of RFC 8032 that is not multiplied
 * by the cofactor: S·B = R + k·A. Every verifier of the system is this provider, so a signature has one answer on
 * every machine; another verifier has to use the same equation and the same checks to give the same answer.
 */

import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import { SCHEME_ED25519 } from '../types';
import type { SignatureScheme, PublicKey, Secret, KeyPair, Signature } from '../types';
import { SchemeProvider } from '../provider';
import { bytesToBase32, base32ToBytes, bytesToHex, hexToBytes, concat, randomBytes } from '../encoding';
import { privateKeyAtPathEd25519, requirePathIndexes } from '../derivation';

const SEED_BYTES = 32;
const PUBLIC_KEY_BYTES = 32;
const SIGNATURE_BYTES = 64;
const POINT_BYTES = 32;

/** SubjectPublicKeyInfo header of an Ed25519 public key; the 32 key bytes follow. */
const SPKI_PREFIX = hexToBytes('302a300506032b6570032100');
/** PKCS#8 header of an Ed25519 private key given as its seed; the 32 seed bytes follow. */
const SEED_PREFIX = hexToBytes('302e020100300506032b657004220420');

export class Ed25519Provider extends SchemeProvider {
    readonly scheme: SignatureScheme = SCHEME_ED25519;
    readonly entries = 1;
    readonly secretLength = SEED_BYTES;
    readonly publicKeyLength = PUBLIC_KEY_BYTES;
    /** The number of bytes of a signature */
    readonly signatureLength = SIGNATURE_BYTES;

    createKeyPair(): KeyPair {
        return this.keyPairOf(this.secretFromBytes(randomBytes(SEED_BYTES)));
    }

    keyPairOf(secret: Secret): KeyPair {
        const spki = createPublicKey(this.privateKeyObject(secret)).export({ format: 'der', type: 'spki' });
        return { keysecret: secret.keysecret, publickey: [bytesToBase32(spki.subarray(spki.length - PUBLIC_KEY_BYTES))], scheme: this.scheme };
    }

    async sign(data: Uint8Array, secret: Secret): Promise<Signature> {
        const signature = cryptoSign(null, data, this.privateKeyObject(secret));
        return { scheme: this.scheme, signature: [bytesToBase32(signature)] };
    }

    verify(data: Uint8Array, signature: Signature, publicKey: PublicKey): boolean {
        try {
            const key = this.keyObject(publicKey);
            if (!key || !signature || signature.scheme !== this.scheme) {
                return false;
            }
            const entries = signature.signature;
            if (!Array.isArray(entries) || entries.length !== this.entries || typeof entries[0] !== 'string') {
                return false;
            }
            const bytes = base32ToBytes(entries[0]);
            if (bytes.length !== SIGNATURE_BYTES) {
                return false;
            }
            // R is the one encoding of a point on the curve, or it throws; S is below the order of the group
            ed25519.Point.fromBytes(bytes.subarray(0, POINT_BYTES), false);
            if (scalarOf(bytes.subarray(POINT_BYTES)) >= ed25519.Point.Fn.ORDER) {
                return false;
            }
            return cryptoVerify(null, data, key, bytes);
        } catch {
            return false;
        }
    }

    isPublicKey(key: PublicKey): boolean {
        try {
            return this.keyObject(key) !== null;
        } catch {
            return false;
        }
    }

    publicKeyBytes(key: PublicKey): Uint8Array {
        if (!this.isPublicKey(key)) {
            throw new Error(`Not a well-formed public key of the scheme ${this.scheme}`);
        }
        return base32ToBytes(key.publickey[0]);
    }

    publicKeyFromBytes(bytes: Uint8Array): PublicKey {
        const key: PublicKey = { publickey: [bytesToBase32(bytes)], scheme: this.scheme };
        if (!this.isPublicKey(key)) {
            throw new Error(`Not the bytes of a public key of the scheme ${this.scheme}`);
        }
        return key;
    }

    deriveSecret(seed: Uint8Array, coinType: number, accountIndex: number, addressIndex: number): Secret {
        requirePathIndexes(coinType, accountIndex, addressIndex);
        return this.secretFromBytes(privateKeyAtPathEd25519(seed, `m/44'/${coinType}'/${accountIndex}'/0'/${addressIndex}'`));
    }

    /** The private key object of a secret of this scheme, rebuilt from its seed */
    private privateKeyObject(secret: Secret): KeyObject {
        return createPrivateKey({ key: Buffer.from(concat(SEED_PREFIX, this.secretBytes(secret))), format: 'der', type: 'pkcs8' });
    }

    /**
     * The key object of a well-formed public key of this scheme: one entry in its written form, 32 bytes, the one
     * encoding of a point on the curve that is not of small order. Null when the key has another form or is of
     * small order; throws when the bytes are not the one encoding of a point on the curve.
     */
    private keyObject(key: PublicKey): KeyObject | null {
        if (!key || key.scheme !== this.scheme) {
            return null;
        }
        const entries = key.publickey;
        if (!Array.isArray(entries) || entries.length !== this.entries || typeof entries[0] !== 'string') {
            return null;
        }
        const bytes = base32ToBytes(entries[0]);
        if (bytes.length !== PUBLIC_KEY_BYTES || ed25519.Point.fromBytes(bytes, false).isSmallOrder()) {
            return null;
        }
        return createPublicKey({ key: Buffer.from(concat(SPKI_PREFIX, bytes)), format: 'der', type: 'spki' });
    }
}

/** The number of 32 bytes written little-endian, as RFC 8032 writes S */
function scalarOf(bytes: Uint8Array): bigint {
    return BigInt('0x' + bytesToHex(Uint8Array.from(bytes).reverse()));
}
