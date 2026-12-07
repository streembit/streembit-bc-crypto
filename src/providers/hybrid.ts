/**
 * The provider of a hybrid scheme: several schemes signing the same data, and every one of them must verify.
 *
 * It is made of the providers of single schemes, its parts, in the order of the scheme's name. From outside it
 * is a scheme like any other: it has the functions of every provider, with the same values going in and out.
 *
 * Public key: one entry for each part, in the scheme's order; an entry is what the part's own scheme writes.
 * Signature: one entry for each part, in the same order.
 * Secret: one text, as for every scheme. It is the Base32 of the parts' secrets as fields, one after another:
 *
 *   field                size      content
 *   entry count          1 byte    the number of parts
 *   for each part:
 *     entry length       2 bytes   the number of bytes of the part's secret, big-endian
 *     entry bytes        as said   the bytes of the part's secret
 *
 * Only this package reads inside the secret; a caller keeps it and hands it back as it is.
 * The public key bytes (publicKeyBytes) are the parts' public key bytes joined in the scheme's order.
 *
 * Signing: every part signs the same data, with the same options. Verifying: the signature is valid only when
 * every part's signature verifies with that part's key; one valid part is not enough.
 * Derivation from a wallet's seed: every part derives its own secret from the same seed, coin type, account and
 * index, on its own path.
 * The context of the options goes to every part; a part that takes none ignores it.
 *
 * The scheme name is given with the parts: a hybrid's name is one of the listed names, it is not composed
 * from the names of the parts.
 */

import type { SignatureScheme, PublicKey, Secret, KeyPair, Signature, SignOptions, VerifyOptions } from '../types';
import { SchemeProvider } from '../provider';
import { concat } from '../encoding';

const ENTRY_COUNT_SIZE = 1;
const ENTRY_LENGTH_SIZE = 2;
const MAX_ENTRY_COUNT = 0xff;
const MAX_ENTRY_LENGTH = 0xffff;

/** Entries as fields, one after another: their count, then each entry with its length. Throws for no entry, too many, or an entry that is empty or too long. */
export function packEntries(entries: Uint8Array[]): Uint8Array {
    if (entries.length === 0 || entries.length > MAX_ENTRY_COUNT || entries.some(entry => entry.length === 0 || entry.length > MAX_ENTRY_LENGTH)) {
        throw new Error('no entry, too many entries, or an entry that is empty or too long');
    }
    return concat(new Uint8Array([entries.length]), ...entries.flatMap(entry => [new Uint8Array([entry.length >>> 8, entry.length & 0xff]), entry]));
}

/** The entries of fields written by packEntries: the last entry ends where the bytes end. Throws with what does not match. */
export function unpackEntries(bytes: Uint8Array): Uint8Array[] {
    const count = bytes.length > 0 ? bytes[0] : 0;
    if (count === 0) {
        throw new Error('it has no entry');
    }
    let offset = ENTRY_COUNT_SIZE;
    const entries: Uint8Array[] = [];
    for (let index = 0; index < count; index++) {
        if (offset + ENTRY_LENGTH_SIZE > bytes.length) {
            throw new Error('the entries do not match the entry count');
        }
        const length = (bytes[offset] << 8) | bytes[offset + 1];
        offset += ENTRY_LENGTH_SIZE;
        if (length === 0 || offset + length > bytes.length) {
            throw new Error('an entry length does not match');
        }
        entries.push(bytes.subarray(offset, offset + length));
        offset += length;
    }
    if (offset !== bytes.length) {
        throw new Error('there are bytes left after the last entry');
    }
    return entries;
}

export class HybridProvider extends SchemeProvider {
    readonly scheme: SignatureScheme;
    /** The providers of the parts, in the order of the scheme's name */
    readonly parts: readonly SchemeProvider[];
    /** The number of entries of a public key and of a signature: one for each part */
    readonly entries: number;
    /** The number of bytes of the secret: the parts' secrets as fields */
    readonly secretLength: number;
    /** The number of bytes publicKeyBytes gives: the parts' public key bytes joined */
    readonly publicKeyLength: number;

    constructor(scheme: SignatureScheme, parts: SchemeProvider[]) {
        super();
        if (parts.length < 2) {
            throw new Error(`The hybrid scheme ${scheme} needs at least two parts`);
        }
        if (parts.some(part => part.entries !== 1)) {
            throw new Error(`Every part of the hybrid scheme ${scheme} must be a single scheme`);
        }
        this.scheme = scheme;
        this.parts = parts;
        this.entries = parts.length;
        this.secretLength = ENTRY_COUNT_SIZE + parts.reduce((sum, part) => sum + ENTRY_LENGTH_SIZE + part.secretLength, 0);
        this.publicKeyLength = parts.reduce((sum, part) => sum + part.publicKeyLength, 0);
    }

    createKeyPair(): KeyPair {
        const pairs = this.parts.map(part => part.createKeyPair());
        const secret = this.secretFromEntries(pairs.map((pair, index) => this.parts[index].secretBytes(pair)));
        return { keysecret: secret.keysecret, publickey: pairs.map(pair => pair.publickey[0]), scheme: this.scheme };
    }

    keyPairOf(secret: Secret): KeyPair {
        const secrets = this.partSecrets(secret);
        const pairs = this.parts.map((part, index) => part.keyPairOf(secrets[index]));
        return { keysecret: secret.keysecret, publickey: pairs.map(pair => pair.publickey[0]), scheme: this.scheme };
    }

    async sign(data: Uint8Array, secret: Secret, options?: SignOptions): Promise<Signature> {
        const secrets = this.partSecrets(secret);
        const entries: string[] = [];
        for (const [index, part] of this.parts.entries()) {
            entries.push((await part.sign(data, secrets[index], options)).signature[0]);
        }
        return { scheme: this.scheme, signature: entries };
    }

    verify(data: Uint8Array, signature: Signature, publicKey: PublicKey, options?: VerifyOptions): boolean {
        try {
            if (!signature || signature.scheme !== this.scheme || !publicKey || publicKey.scheme !== this.scheme) {
                return false;
            }
            const signatures = signature.signature;
            const keys = publicKey.publickey;
            if (!this.isList(signatures) || !this.isList(keys)) {
                return false;
            }
            return this.parts.every((part, index) => part.verify(data, { scheme: part.scheme, signature: [signatures[index]] }, { publickey: [keys[index]], scheme: part.scheme }, options));
        } catch {
            return false;
        }
    }

    isPublicKey(key: PublicKey): boolean {
        try {
            if (!key || key.scheme !== this.scheme || !this.isList(key.publickey)) {
                return false;
            }
            return this.parts.every((part, index) => part.isPublicKey({ publickey: [key.publickey[index]], scheme: part.scheme }));
        } catch {
            return false;
        }
    }

    publicKeyBytes(key: PublicKey): Uint8Array {
        return concat(...this.publicKeyEntries(key));
    }

    publicKeyFromBytes(bytes: Uint8Array): PublicKey {
        if (bytes.length !== this.publicKeyLength) {
            throw new Error(`Not the bytes of a public key of the scheme ${this.scheme}`);
        }
        let offset = 0;
        return this.publicKeyFromEntries(this.parts.map(part => bytes.subarray(offset, offset += part.publicKeyLength)));
    }

    /** The secret of its bytes, the reverse of secretBytes. Throws when the bytes are not the parts' secrets as fields. */
    override secretFromBytes(bytes: Uint8Array): Secret {
        const secret = super.secretFromBytes(bytes);
        this.partSecrets(secret);
        return secret;
    }

    deriveSecret(seed: Uint8Array, coinType: number, accountIndex: number, addressIndex: number): Secret {
        return this.secretFromEntries(this.parts.map(part => part.secretBytes(part.deriveSecret(seed, coinType, accountIndex, addressIndex))));
    }

    /** The public key as one run of bytes for each part, in the scheme's order. Throws when the key is not a well-formed public key of this scheme. */
    publicKeyEntries(key: PublicKey): Uint8Array[] {
        if (!this.isPublicKey(key)) {
            throw new Error(`Not a well-formed public key of the scheme ${this.scheme}`);
        }
        return this.parts.map((part, index) => part.publicKeyBytes({ publickey: [key.publickey[index]], scheme: part.scheme }));
    }

    /** The public key of one run of bytes for each part, the reverse of publicKeyEntries */
    publicKeyFromEntries(entries: Uint8Array[]): PublicKey {
        try {
            if (!Array.isArray(entries) || entries.length !== this.entries) {
                throw new Error('another number of entries');
            }
            return { publickey: this.parts.map((part, index) => part.publicKeyFromBytes(entries[index]).publickey[0]), scheme: this.scheme };
        } catch {
            throw new Error(`Not the entries of a public key of the scheme ${this.scheme}`);
        }
    }

    /** The secret as one run of bytes for each part, in the scheme's order. Throws when the secret is not a well-formed secret of this scheme. */
    secretEntries(secret: Secret): Uint8Array[] {
        return this.partSecrets(secret).map((partSecret, index) => this.parts[index].secretBytes(partSecret));
    }

    /** The secret of one run of bytes for each part, the reverse of secretEntries */
    secretFromEntries(entries: Uint8Array[]): Secret {
        try {
            if (!Array.isArray(entries) || entries.length !== this.entries) {
                throw new Error('another number of entries');
            }
            // each part reads its own bytes, so an entry of another length is refused
            this.parts.forEach((part, index) => part.secretFromBytes(entries[index]));
            return super.secretFromBytes(packEntries(entries));
        } catch {
            throw new Error(`Not the entries of a secret of the scheme ${this.scheme}`);
        }
    }

    /** True when the value is a list of texts with one entry for each part */
    private isList(entries: unknown): entries is string[] {
        return Array.isArray(entries) && entries.length === this.entries && entries.every(entry => typeof entry === 'string');
    }

    /** The secret of each part, as a secret of the part's own scheme. Throws when the secret is not a well-formed secret of the hybrid. */
    private partSecrets(secret: Secret): Secret[] {
        const bytes = this.secretBytes(secret);
        try {
            const entries = unpackEntries(bytes);
            if (entries.length !== this.entries) {
                throw new Error('another number of entries');
            }
            return this.parts.map((part, index) => part.secretFromBytes(entries[index]));
        } catch {
            throw new Error(`Not a well-formed secret of the scheme ${this.scheme}`);
        }
    }
}
