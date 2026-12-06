/**
 * The provider of the scheme 'secp256k1': ECDSA on the secp256k1 curve over SHA-256.
 *
 * Public key: one entry, the compressed key (33 bytes) in Base64, 44 characters. For this scheme the public key
 * as one string is the same text as the entry.
 * Signature: one entry, the DER signature in Base64. SHA-256 of the data, low-S, RFC 6979 nonce hedged with
 * extra entropy (RFC 6979 section 3.6), so two signatures of the same data differ. Verification rejects a
 * high-S signature and any other spelling of a valid key or signature.
 * Secret: the private key (32 bytes) as 64 lower-case hex characters.
 * Derivation from a wallet's seed: the private key at m/44'/<coin type>'/<account>'/0/<index>.
 * The scheme takes no context and keeps no state: it ignores the options of sign and verify.
 */

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { SCHEME_SECP256K1 } from '../types';
import type { SignatureScheme, PublicKey, Secret, KeyPair, Signature } from '../types';
import { SchemeProvider } from '../provider';
import { bytesToHex, hexToBytes, bytesToBase64, base64ToBytes } from '../encoding';
import { privateKeyAtPath, requirePathIndexes } from '../derivation';

const SECRET_FORM = /^[0-9a-f]{64}$/;
const PUBLIC_KEY_BYTES = 33;

export class Secp256k1Provider extends SchemeProvider {
    readonly scheme: SignatureScheme = SCHEME_SECP256K1;
    readonly entries = 1;
    readonly secretLength = 64;
    readonly publicKeyLength = PUBLIC_KEY_BYTES;

    createKeyPair(): KeyPair {
        return this.keyPairOf({ keysecret: bytesToHex(secp256k1.utils.randomSecretKey()), scheme: this.scheme });
    }

    keyPairOf(secret: Secret): KeyPair {
        const privateKey = this.privateKeyOf(secret);
        const publicKey = secp256k1.getPublicKey(privateKey, true);
        return { keysecret: secret.keysecret, publickey: [bytesToBase64(publicKey)], scheme: this.scheme };
    }

    async sign(data: Uint8Array, secret: Secret): Promise<Signature> {
        const privateKey = this.privateKeyOf(secret);
        const compact = secp256k1.sign(sha256(data), privateKey, { prehash: false, lowS: true, extraEntropy: true });
        const der = secp256k1.Signature.fromBytes(compact, 'compact').toBytes('der');
        return { scheme: this.scheme, signature: [bytesToBase64(der)] };
    }

    verify(data: Uint8Array, signature: Signature, publicKey: PublicKey): boolean {
        try {
            if (!this.isPublicKey(publicKey)) {
                return false;
            }
            if (!signature || signature.scheme !== this.scheme) {
                return false;
            }
            const entries = signature.signature;
            if (!Array.isArray(entries) || entries.length !== this.entries || typeof entries[0] !== 'string') {
                return false;
            }
            return secp256k1.verify(base64ToBytes(entries[0]), sha256(data), base64ToBytes(publicKey.publickey[0]), { prehash: false, format: 'der', lowS: true });
        } catch {
            return false;
        }
    }

    isPublicKey(key: PublicKey): boolean {
        try {
            if (!key || key.scheme !== this.scheme) {
                return false;
            }
            const entries = key.publickey;
            if (!Array.isArray(entries) || entries.length !== this.entries || typeof entries[0] !== 'string') {
                return false;
            }
            const bytes = base64ToBytes(entries[0]);
            if (bytes.length !== PUBLIC_KEY_BYTES) {
                return false;
            }
            // a compressed key that is a point on the curve; throws when it is not
            secp256k1.Point.fromBytes(bytes);
            return bytes[0] === 0x02 || bytes[0] === 0x03;
        } catch {
            return false;
        }
    }

    publicKeyBytes(key: PublicKey): Uint8Array {
        if (!this.isPublicKey(key)) {
            throw new Error(`Not a well-formed public key of the scheme ${this.scheme}`);
        }
        return base64ToBytes(key.publickey[0]);
    }

    publicKeyFromBytes(bytes: Uint8Array): PublicKey {
        const key: PublicKey = { publickey: [bytesToBase64(bytes)], scheme: this.scheme };
        if (!this.isPublicKey(key)) {
            throw new Error(`Not the bytes of a public key of the scheme ${this.scheme}`);
        }
        return key;
    }

    deriveSecret(seed: Uint8Array, coinType: number, accountIndex: number, addressIndex: number): Secret {
        requirePathIndexes(coinType, accountIndex, addressIndex);
        const privateKey = privateKeyAtPath(seed, `m/44'/${coinType}'/${accountIndex}'/0/${addressIndex}`);
        return { keysecret: bytesToHex(privateKey), scheme: this.scheme };
    }

    /** The private key bytes of a secret of this scheme; throws on another scheme or another form */
    private privateKeyOf(secret: Secret): Uint8Array {
        if (!secret || secret.scheme !== this.scheme) {
            throw new Error(`The secret is not of the scheme ${this.scheme}`);
        }
        if (typeof secret.keysecret !== 'string' || !SECRET_FORM.test(secret.keysecret)) {
            throw new Error(`A secret of the scheme ${this.scheme} must be 64 lower-case hex characters (32 bytes)`);
        }
        return hexToBytes(secret.keysecret);
    }
}
