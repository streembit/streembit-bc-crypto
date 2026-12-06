/**
 * The provider of one signature scheme. Every scheme the package implements is a class that extends
 * SchemeProvider, so every scheme has the same functions; the factory (./factory) gives back the provider
 * for a scheme name.
 *
 * What goes in and comes out: the bytes to sign or to verify, and the shapes of ./types, a public key, a
 * secret, a key pair and a signature of a scheme. Nothing here names an algorithm, and nothing here knows what
 * carries a key or a signature. A provider holds no key and no state.
 *
 * Written forms. The entries of a public key and of a signature are Base64, exactly as bytesToBase64 writes
 * it; the public key as one string is the Base64 of the scheme's public key bytes; the secret is lower-case
 * hex. Any other spelling of the same bytes is refused.
 */

import type { SignatureScheme, PublicKey, Secret, KeyPair, Signature, SignOptions, VerifyOptions } from './types';
import { bytesToBase64, base64ToBytes } from './encoding';

export abstract class SchemeProvider {
    /** The scheme name of this provider, one of the SCHEME_ names of ./types */
    abstract readonly scheme: SignatureScheme;

    // The sizes of this scheme. A hybrid provider needs them from its parts, to join their values and to
    // split a joined value back into the parts.

    /** The number of entries of a public key and of a signature */
    abstract readonly entries: number;
    /** The number of characters of the secret (keysecret) */
    abstract readonly secretLength: number;
    /** The number of bytes publicKeyBytes gives */
    abstract readonly publicKeyLength: number;

    /** A new random key pair */
    abstract createKeyPair(): KeyPair;

    /** The key pair that belongs to an existing secret */
    abstract keyPairOf(secret: Secret): KeyPair;

    /**
     * Signs the data with the secret and gives the signature. Asynchronous for every scheme: a scheme may have to
     * wait before it gives a signature out, as a stateful one does for the state of its key to be stored.
     * options: what the scheme needs beyond the data and the secret, as its context; a scheme ignores what it does not use.
     */
    abstract sign(data: Uint8Array, secret: Secret, options?: SignOptions): Promise<Signature>;

    /**
     * True when the signature and the public key are of this scheme, are well formed, and the signature verifies
     * over the data with the public key. Never throws. options: the context the signature was made with.
     */
    abstract verify(data: Uint8Array, signature: Signature, publicKey: PublicKey, options?: VerifyOptions): boolean;

    /** True when the public key is well formed for this scheme: the number of entries, and each entry in its written form and length. Never throws. */
    abstract isPublicKey(key: PublicKey): boolean;

    /** The bytes of the public key, the entries joined in the scheme's order */
    abstract publicKeyBytes(key: PublicKey): Uint8Array;

    /** The public key of its bytes, the reverse of publicKeyBytes */
    abstract publicKeyFromBytes(bytes: Uint8Array): PublicKey;

    /** The secret of an address of a wallet, derived from the wallet's seed; the caller gives the coin type of the derivation path */
    abstract deriveSecret(seed: Uint8Array, coinType: number, accountIndex: number, addressIndex: number): Secret;

    /**
     * True when the secret of the key pair belongs to its public key: the public key is well formed and equals the
     * public key of the secret, entry by entry as written. It does not sign, so it uses up nothing of a key and
     * needs no context and no store. Never throws.
     */
    isKeyPair(pair: KeyPair): boolean {
        try {
            if (!this.isPublicKey(pair)) {
                return false;
            }
            const derived = this.keyPairOf({ keysecret: pair.keysecret, scheme: pair.scheme }).publickey;
            return derived.length === pair.publickey.length && derived.every((entry, index) => entry === pair.publickey[index]);
        } catch {
            return false;
        }
    }

    /** The public key as one string: the Base64 of the scheme's public key bytes */
    encodePublicKey(key: PublicKey): string {
        return bytesToBase64(this.publicKeyBytes(key));
    }

    /** The public key of its one string. Throws unless it is the Base64, as bytesToBase64 writes it, of a public key of this scheme. */
    decodePublicKey(text: string): PublicKey {
        let bytes: Uint8Array;
        try {
            bytes = base64ToBytes(text);
        } catch {
            throw new Error(`A public key of the scheme ${this.scheme} must be the Base64 of its ${this.publicKeyLength} bytes`);
        }
        if (bytes.length !== this.publicKeyLength) {
            throw new Error(`A public key of the scheme ${this.scheme} must be the Base64 of its ${this.publicKeyLength} bytes`);
        }
        return this.publicKeyFromBytes(bytes);
    }
}

/** The body of a provider function whose implementation is still to come */
export function notImplemented(scheme: SignatureScheme, name: string): never {
    throw new Error(`${name} is not implemented yet for the scheme ${scheme}`);
}
