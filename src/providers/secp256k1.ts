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
 * The ECDSA logic, signing with @noble/curves and verifying through node:crypto after the provider's own checks,
 * is in EcdsaProvider (./ecdsa).
 */

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { SCHEME_SECP256K1 } from '../types';
import type { SignatureScheme, Secret } from '../types';
import { hexToBytes } from '../encoding';
import { privateKeyAtPath, requirePathIndexes } from '../derivation';
import { EcdsaProvider } from './ecdsa';

export class Secp256k1Provider extends EcdsaProvider {
    readonly scheme: SignatureScheme = SCHEME_SECP256K1;
    protected readonly curve = secp256k1;
    /** SubjectPublicKeyInfo header of a secp256k1 key given as its compressed point; the 33 key bytes follow. */
    protected readonly spkiPrefix = hexToBytes('3036301006072a8648ce3d020106052b8104000a032200');

    deriveSecret(seed: Uint8Array, coinType: number, accountIndex: number, addressIndex: number): Secret {
        requirePathIndexes(coinType, accountIndex, addressIndex);
        return this.secretFromBytes(privateKeyAtPath(seed, `m/44'/${coinType}'/${accountIndex}'/0/${addressIndex}`));
    }
}
