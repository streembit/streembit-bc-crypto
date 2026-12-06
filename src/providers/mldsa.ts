/**
 * The base class of the ML-DSA providers (FIPS 204, the pure variant). Everything the parameter sets have in
 * common lives here; a class per parameter set (./mldsa65) extends it with its scheme name and its sizes.
 *
 * One entry in a public key and one in a signature. The secret is the 32-byte seed of the key
 * generation, written as 64 lower-case hex characters, whatever the parameter set.
 */

import type { PublicKey, Secret, KeyPair, Signature } from '../types';
import { SchemeProvider, notImplemented } from '../provider';

export abstract class MlDsaProvider extends SchemeProvider {
    readonly entries = 1;
    readonly secretLength = 64;

    /** The number of bytes of a signature of the parameter set */
    abstract readonly signatureLength: number;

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
