/**
 * The single-key form of a key string, format version 1: the key of a single scheme, which has one public key
 * and one secret, as one run of bytes. Every scheme that is not a hybrid is written in it.
 *
 *   field                size      content
 *   key length           2 bytes   the number of bytes of the key, big-endian
 *   key bytes            as said   the bytes of the scheme's public key (publicKeyBytes) or of its secret (secretBytes)
 *
 * The key is everything between its length and the checksum: a length that says more or fewer bytes than there
 * are is refused.
 */

import type { SignatureScheme, PublicKey, Secret } from '../types';
import { getCrypto } from '../factory';
import { concat } from '../encoding';
import { KeyForm, DOES_NOT_FIT } from './keyform';
import { hybridOf } from './entries';

const KEY_LENGTH_SIZE = 2;
const MAX_KEY_LENGTH = 0xffff;

export class SingleKeyForm extends KeyForm {
    readonly version = 1;
    readonly bodyStartSize = KEY_LENGTH_SIZE;

    uses(scheme: SignatureScheme): boolean {
        return hybridOf(scheme) === undefined;
    }

    publicKeyBody(key: PublicKey): Uint8Array {
        return this.body(getCrypto(key.scheme).publicKeyBytes(key));
    }

    publicKeyOf(scheme: SignatureScheme, body: Uint8Array, what: string): PublicKey {
        const keyBytes = this.keyBytes(body, what);
        return getCrypto(scheme).publicKeyFromBytes(keyBytes);
    }

    secretBody(secret: Secret): Uint8Array {
        return this.body(getCrypto(secret.scheme).secretBytes(secret));
    }

    secretOf(scheme: SignatureScheme, body: Uint8Array, what: string): Secret {
        const keyBytes = this.keyBytes(body, what);
        return getCrypto(scheme).secretFromBytes(keyBytes);
    }

    /** The body of key bytes: their length, then the bytes */
    private body(keyBytes: Uint8Array): Uint8Array {
        if (keyBytes.length === 0 || keyBytes.length > MAX_KEY_LENGTH) {
            throw new Error(DOES_NOT_FIT);
        }
        return concat(new Uint8Array([keyBytes.length >>> 8, keyBytes.length & 0xff]), keyBytes);
    }

    /** The key bytes of a body: the key is everything after its length */
    private keyBytes(body: Uint8Array, what: string): Uint8Array {
        const keyLength = (body[0] << 8) | body[1];
        if (keyLength === 0 || KEY_LENGTH_SIZE + keyLength !== body.length) {
            throw new Error(`Not a ${what} string: the key length does not match`);
        }
        return body.subarray(KEY_LENGTH_SIZE);
    }
}
