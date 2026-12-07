/**
 * The base class of the ML-DSA providers (FIPS 204, the pure variant). Everything the parameter sets have in
 * common lives here; a class per parameter set (./mldsa65) extends it with its scheme name and its sizes.
 *
 * Public key: one entry, the raw FIPS 204 encoding in Base32.
 * Signature: one entry, the raw FIPS 204 encoding in Base32. The data is signed as it is, with no hash before;
 * signing is hedged, so two signatures of the same data differ.
 * Secret: the 32-byte seed of the key generation in Base32, whatever the parameter set. The expanded private key
 * is never kept; it is rebuilt from the seed.
 * Derivation from a wallet's seed: the private key of the BIP32 node at m/44'/<coin type>'/<account>'/1'/<index>'
 * is the seed. The path is hardened at every level.
 * Context: the scheme takes one, from the options of sign and verify. A signature made with a context verifies
 * only with the same context; no context is the empty one. A context has at most 255 bytes.
 * The scheme keeps no state: it ignores the store of the options.
 *
 * Signing and verifying are done by Node's built-in node:crypto (OpenSSL). The provider makes its own checks
 * first and hands over only what has passed them: the one written form of the key and of the signature, and
 * their lengths.
 */

import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import type { PublicKey, Secret, KeyPair, Signature, SignOptions, VerifyOptions } from '../types';
import { SchemeProvider } from '../provider';
import { bytesToBase32, base32ToBytes, concat, randomBytes } from '../encoding';
import { privateKeyAtPath, requirePathIndexes } from '../derivation';

const SEED_BYTES = 32;

export abstract class MlDsaProvider extends SchemeProvider {
    readonly entries = 1;
    readonly secretLength = SEED_BYTES;

    /** The number of bytes of a signature of the parameter set */
    abstract readonly signatureLength: number;
    /** SubjectPublicKeyInfo header of a public key of the parameter set in its raw encoding; the key bytes follow. */
    protected abstract readonly spkiPrefix: Uint8Array;
    /** PKCS#8 header of a private key of the parameter set given as its seed; the 32 seed bytes follow. */
    protected abstract readonly seedPrefix: Uint8Array;

    createKeyPair(): KeyPair {
        return this.keyPairOf(this.secretFromBytes(randomBytes(SEED_BYTES)));
    }

    keyPairOf(secret: Secret): KeyPair {
        const spki = createPublicKey(this.privateKeyObject(secret)).export({ format: 'der', type: 'spki' });
        return { keysecret: secret.keysecret, publickey: [bytesToBase32(spki.subarray(spki.length - this.publicKeyLength))], scheme: this.scheme };
    }

    async sign(data: Uint8Array, secret: Secret, options?: SignOptions): Promise<Signature> {
        const key = this.privateKeyObject(secret);
        const signature = cryptoSign(null, data, options?.context === undefined ? key : { key, context: options.context });
        return { scheme: this.scheme, signature: [bytesToBase32(signature)] };
    }

    verify(data: Uint8Array, signature: Signature, publicKey: PublicKey, options?: VerifyOptions): boolean {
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
            if (bytes.length !== this.signatureLength) {
                return false;
            }
            return cryptoVerify(null, data, options?.context === undefined ? key : { key, context: options.context }, bytes);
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
        return this.secretFromBytes(privateKeyAtPath(seed, `m/44'/${coinType}'/${accountIndex}'/1'/${addressIndex}'`));
    }

    /** The private key object of a secret of this scheme, rebuilt from its seed */
    private privateKeyObject(secret: Secret): KeyObject {
        return createPrivateKey({ key: Buffer.from(concat(this.seedPrefix, this.secretBytes(secret))), format: 'der', type: 'pkcs8' });
    }

    /**
     * The key object of a well-formed public key of this scheme: one entry in its written form, of the length of
     * the parameter set. Null when the key has another form; throws when node:crypto refuses the bytes.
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
        if (bytes.length !== this.publicKeyLength) {
            return null;
        }
        return createPublicKey({ key: Buffer.from(concat(this.spkiPrefix, bytes)), format: 'der', type: 'spki' });
    }
}
