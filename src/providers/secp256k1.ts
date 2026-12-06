/**
 * The provider of the scheme 'secp256k1': ECDSA on the secp256k1 curve over SHA-256.
 *
 * Public key: one entry, the compressed key (33 bytes) in Base32.
 * Signature: one entry, the DER signature in Base32. SHA-256 of the data, low-S, RFC 6979 nonce hedged with
 * extra entropy (RFC 6979 section 3.6), so two signatures of the same data differ.
 * Secret: the private key (32 bytes) in Base32.
 * Derivation from a wallet's seed: the private key at m/44'/<coin type>'/<account>'/0/<index>.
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
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { SCHEME_SECP256K1 } from '../types';
import type { SignatureScheme, PublicKey, Secret, KeyPair, Signature } from '../types';
import { SchemeProvider } from '../provider';
import { bytesToBase32, base32ToBytes, hexToBytes, concat } from '../encoding';
import { privateKeyAtPath, requirePathIndexes } from '../derivation';

const SECRET_BYTES = 32;
const PUBLIC_KEY_BYTES = 33;

/** SubjectPublicKeyInfo header of a secp256k1 key given as its compressed point; the 33 key bytes follow. */
const SPKI_PREFIX = hexToBytes('3036301006072a8648ce3d020106052b8104000a032200');

export class Secp256k1Provider extends SchemeProvider {
    readonly scheme: SignatureScheme = SCHEME_SECP256K1;
    readonly entries = 1;
    readonly secretLength = SECRET_BYTES;
    readonly publicKeyLength = PUBLIC_KEY_BYTES;

    createKeyPair(): KeyPair {
        return this.keyPairOf(this.secretFromBytes(secp256k1.utils.randomSecretKey()));
    }

    keyPairOf(secret: Secret): KeyPair {
        const publicKey = secp256k1.getPublicKey(this.secretBytes(secret), true);
        return { keysecret: secret.keysecret, publickey: [bytesToBase32(publicKey)], scheme: this.scheme };
    }

    async sign(data: Uint8Array, secret: Secret): Promise<Signature> {
        const privateKey = this.secretBytes(secret);
        const compact = secp256k1.sign(sha256(data), privateKey, { prehash: false, lowS: true, extraEntropy: true });
        const der = secp256k1.Signature.fromBytes(compact, 'compact').toBytes('der');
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
            if (secp256k1.Signature.fromBytes(der, 'der').hasHighS()) {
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

    deriveSecret(seed: Uint8Array, coinType: number, accountIndex: number, addressIndex: number): Secret {
        requirePathIndexes(coinType, accountIndex, addressIndex);
        return this.secretFromBytes(privateKeyAtPath(seed, `m/44'/${coinType}'/${accountIndex}'/0/${addressIndex}`));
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
        return createPublicKey({ key: Buffer.from(concat(SPKI_PREFIX, bytes)), format: 'der', type: 'spki' });
    }
}
