/**
 * The base class of the ECDSA providers: the logic the ECDSA schemes share, as MlDsaProvider (./mldsa) is for the
 * ML-DSA parameter sets. A subclass names its scheme, gives its curve and the SubjectPublicKeyInfo header of a
 * compressed key of that curve, and derives its secret from a wallet's seed.
 *
 * Public key: one entry, the compressed key (33 bytes) in Base32.
 * Signature: one entry, the DER signature in Base32. SHA-256 of the data, low-S, RFC 6979 nonce hedged with
 * extra entropy (RFC 6979 section 3.6), so two signatures of the same data differ.
 * Secret: the private key (32 bytes) in Base32.
 * The scheme takes no context and keeps no state: it ignores the options of sign and verify.
 *
 * Signing is done by @noble/curves. Verifying is done by Node's built-in node:crypto (OpenSSL), which is several
 * times faster. OpenSSL accepts more than this scheme allows, a high-S signature for one, so the provider makes
 * its own checks first and hands OpenSSL only what has passed them: the one written form of the key and of the
 * signature, a strict DER signature, low-S, and a compressed key. Whether a signature is valid is then the same
 * answer on every machine, whatever OpenSSL would have tolerated.
 */

import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import type { ECDSA } from '@noble/curves/abstract/weierstrass.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { PublicKey, Secret, KeyPair, Signature } from '../types';
import { SchemeProvider } from '../provider';
import { bytesToBase32, base32ToBytes, concat } from '../encoding';

const SECRET_BYTES = 32;
const PUBLIC_KEY_BYTES = 33;

export abstract class EcdsaProvider extends SchemeProvider {
    readonly entries = 1;
    readonly secretLength = SECRET_BYTES;
    readonly publicKeyLength = PUBLIC_KEY_BYTES;

    /** The curve of the scheme */
    protected abstract readonly curve: ECDSA;
    /** SubjectPublicKeyInfo header of a key of the curve given as its compressed point; the 33 key bytes follow. */
    protected abstract readonly spkiPrefix: Uint8Array;

    createKeyPair(): KeyPair {
        return this.keyPairOf(this.secretFromBytes(this.curve.utils.randomSecretKey()));
    }

    keyPairOf(secret: Secret): KeyPair {
        const publicKey = this.curve.getPublicKey(this.secretBytes(secret), true);
        return { keysecret: secret.keysecret, publickey: [bytesToBase32(publicKey)], scheme: this.scheme };
    }

    async sign(data: Uint8Array, secret: Secret): Promise<Signature> {
        const privateKey = this.secretBytes(secret);
        const compact = this.curve.sign(sha256(data), privateKey, { prehash: false, lowS: true, extraEntropy: true });
        const der = this.curve.Signature.fromBytes(compact, 'compact').toBytes('der');
        return { scheme: this.scheme, signature: [bytesToBase32(der)] };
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
            const der = base32ToBytes(entries[0]);
            // a strict DER signature with r and s in range, or it throws; then low-S
            if (this.curve.Signature.fromBytes(der, 'der').hasHighS()) {
                return false;
            }
            return cryptoVerify('sha256', data, key, der);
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

    /**
     * The key object of a well-formed public key of this scheme: one entry in its written form, 33 bytes, the
     * prefix of a compressed key, a point on the curve. Null when the key has another form; throws when the
     * bytes are no point on the curve.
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
        if (bytes.length !== PUBLIC_KEY_BYTES || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) {
            return null;
        }
        return createPublicKey({ key: Buffer.from(concat(this.spkiPrefix, bytes)), format: 'der', type: 'spki' });
    }
}
