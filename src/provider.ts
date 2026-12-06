/**
 * The provider of one signature scheme. Every scheme the package implements is a class that extends
 * SchemeProvider, so every scheme has the same functions; the factory (./factory) gives back the provider
 * for a scheme name.
 *
 * What goes in and comes out: the bytes to sign or to verify, and the shapes of ./types, a public key, a
 * secret, a key pair and a signature of a scheme. Nothing here names an algorithm, and nothing here knows what
 * carries a key or a signature. A provider holds no key and no state.
 *
 * Written forms. The entries of a public key and of a signature, and the secret, are Base32 as bytesToBase32
 * writes it: upper case, without padding. Any other spelling of the same bytes is refused. A key as the one
 * string a person handles, with its scheme and a checksum, is written and read in ./keystring.
 */

import type { SignatureScheme, PublicKey, Secret, KeyPair, Signature, SignOptions, VerifyOptions } from './types';
import { bytesToBase32, base32ToBytes } from './encoding';

export abstract class SchemeProvider {
    /** The scheme name of this provider, one of the SCHEME_ names of ./types */
    abstract readonly scheme: SignatureScheme;

    // The sizes of this scheme. A hybrid provider needs them from its parts, to join their values and to
    // split a joined value back into the parts.

    /** The number of entries of a public key and of a signature */
    abstract readonly entries: number;
    /** The number of bytes of the secret */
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

    /** The bytes of the secret. Throws when the secret is not of this scheme or not in its written form and length. */
    secretBytes(secret: Secret): Uint8Array {
        if (!secret || secret.scheme !== this.scheme) {
            throw new Error(`The secret is not of the scheme ${this.scheme}`);
        }
        let bytes: Uint8Array;
        try {
            bytes = base32ToBytes(secret.keysecret);
        } catch {
            throw new Error(`A secret of the scheme ${this.scheme} must be the Base32 of its ${this.secretLength} bytes`);
        }
        if (bytes.length !== this.secretLength) {
            throw new Error(`A secret of the scheme ${this.scheme} must be the Base32 of its ${this.secretLength} bytes`);
        }
        return bytes;
    }

    /** The secret of its bytes, the reverse of secretBytes */
    secretFromBytes(bytes: Uint8Array): Secret {
        if (bytes.length !== this.secretLength) {
            throw new Error(`A secret of the scheme ${this.scheme} has ${this.secretLength} bytes`);
        }
        return { keysecret: bytesToBase32(bytes), scheme: this.scheme };
    }
}

/** The body of a provider function whose implementation is still to come */
export function notImplemented(scheme: SignatureScheme, name: string): never {
    throw new Error(`${name} is not implemented yet for the scheme ${scheme}`);
}
