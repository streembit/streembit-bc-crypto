/**
 * The provider of a hybrid scheme: several schemes signing the same data, and every one of them must verify.
 *
 * It is made of other providers, its parts, in the order of the scheme's name. Its values are the parts'
 * values in that order: a public key and a signature hold the parts' entries one after another,
 * the secret and the public key bytes are the parts' secrets and bytes joined. The sizes of the parts say
 * where a joined value is split.
 *
 * The scheme name is given with the parts: a hybrid's name is one of the listed names, it is not composed
 * from the names of the parts.
 */

import type { SignatureScheme, PublicKey, Secret, KeyPair, Signature } from '../types';
import { SchemeProvider, notImplemented } from '../provider';

export class HybridProvider extends SchemeProvider {
    readonly scheme: SignatureScheme;
    readonly parts: readonly SchemeProvider[];
    readonly entries: number;
    readonly secretLength: number;
    readonly publicKeyLength: number;

    constructor(scheme: SignatureScheme, parts: SchemeProvider[]) {
        super();
        if (parts.length < 2) {
            throw new Error(`The hybrid scheme ${scheme} needs at least two parts`);
        }
        this.scheme = scheme;
        this.parts = parts;
        this.entries = parts.reduce((sum, part) => sum + part.entries, 0);
        this.secretLength = parts.reduce((sum, part) => sum + part.secretLength, 0);
        this.publicKeyLength = parts.reduce((sum, part) => sum + part.publicKeyLength, 0);
    }

    createKeyPair(): KeyPair {
        return notImplemented(this.scheme, 'createKeyPair');
    }

    keyPairOf(): KeyPair {
        return notImplemented(this.scheme, 'keyPairOf');
    }

    async sign(): Promise<Signature> {
        return notImplemented(this.scheme, 'sign');
    }

    verify(): boolean {
        return notImplemented(this.scheme, 'verify');
    }

    isPublicKey(): boolean {
        return notImplemented(this.scheme, 'isPublicKey');
    }

    publicKeyBytes(): Uint8Array {
        return notImplemented(this.scheme, 'publicKeyBytes');
    }

    publicKeyFromBytes(): PublicKey {
        return notImplemented(this.scheme, 'publicKeyFromBytes');
    }

    deriveSecret(): Secret {
        return notImplemented(this.scheme, 'deriveSecret');
    }
}
