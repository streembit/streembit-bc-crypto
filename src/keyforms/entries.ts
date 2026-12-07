/**
 * The entries form of a key string, format version 2: the key of a hybrid scheme, which has one public key and
 * one secret for each of its parts. Each of them is an entry with its own length.
 *
 *   field                size      content
 *   entry count          1 byte    the number of entries: one for each part of the scheme
 *   for each entry:
 *     entry length       2 bytes   the number of bytes of the entry, big-endian
 *     entry bytes        as said   the bytes of that part's public key or of its secret
 *
 * The entries follow one another in the scheme's order. For 'secp256k1+ml-dsa-65' a public key is: entry count 2,
 * length 33, the secp256k1 key, length 1,952, the ML-DSA-65 key. The last entry ends where the checksum begins:
 * a count or a length that says more or fewer bytes than there are is refused, and so is a count or a length
 * that is not the scheme's.
 */

import type { SignatureScheme, PublicKey, Secret } from '../types';
import { getCrypto } from '../factory';
import { HybridProvider, packEntries, unpackEntries } from '../providers/hybrid';
import { KeyForm, DOES_NOT_FIT } from './keyform';

const ENTRY_COUNT_SIZE = 1;

/** The provider of a hybrid scheme, or nothing when the name is not an implemented hybrid. Never throws. */
export function hybridOf(scheme: SignatureScheme): HybridProvider | undefined {
    try {
        const provider = getCrypto(scheme);
        return provider instanceof HybridProvider ? provider : undefined;
    } catch {
        return undefined;
    }
}

export class EntriesKeyForm extends KeyForm {
    readonly version = 2;
    readonly bodyStartSize = ENTRY_COUNT_SIZE;

    uses(scheme: SignatureScheme): boolean {
        return hybridOf(scheme) !== undefined;
    }

    publicKeyBody(key: PublicKey): Uint8Array {
        return this.body(this.hybrid(key.scheme).publicKeyEntries(key));
    }

    publicKeyOf(scheme: SignatureScheme, body: Uint8Array, what: string): PublicKey {
        const entries = this.entries(body, what);
        return this.hybrid(scheme).publicKeyFromEntries(entries);
    }

    secretBody(secret: Secret): Uint8Array {
        return this.body(this.hybrid(secret.scheme).secretEntries(secret));
    }

    secretOf(scheme: SignatureScheme, body: Uint8Array, what: string): Secret {
        const entries = this.entries(body, what);
        return this.hybrid(scheme).secretFromEntries(entries);
    }

    /** The provider of a hybrid scheme; the form is used for the keys of hybrid schemes only */
    private hybrid(scheme: SignatureScheme): HybridProvider {
        const provider = hybridOf(scheme);
        if (!provider) {
            throw new Error(`The scheme ${String(scheme)} is not a hybrid scheme`);
        }
        return provider;
    }

    /** The body of entries: their count, then each entry with its length */
    private body(entries: Uint8Array[]): Uint8Array {
        try {
            return packEntries(entries);
        } catch {
            throw new Error(DOES_NOT_FIT);
        }
    }

    /** The entries of a body: the last entry ends where the body ends */
    private entries(body: Uint8Array, what: string): Uint8Array[] {
        try {
            return unpackEntries(body);
        } catch (error) {
            throw new Error(`Not a ${what} string: ${error instanceof Error ? error.message : 'the entries do not match'}`);
        }
    }
}
