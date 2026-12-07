/**
 * The provider of the scheme 'secp256r1': ECDSA on the NIST P-256 curve over SHA-256. The rules are those of
 * 'secp256k1' (./secp256k1), on the other curve; the shared logic is in EcdsaProvider (./ecdsa).
 *
 * Derivation from a wallet's seed: the private key at m/44'/<coin type>'/<account>'/0/<index>, derived by
 * SLIP-0010 for the NIST P-256 curve (../derivation).
 */

import { p256 } from '@noble/curves/nist.js';
import { SCHEME_SECP256R1 } from '../types';
import type { SignatureScheme, Secret } from '../types';
import { hexToBytes } from '../encoding';
import { privateKeyAtPathP256, requirePathIndexes } from '../derivation';
import { EcdsaProvider } from './ecdsa';

export class Secp256r1Provider extends EcdsaProvider {
    readonly scheme: SignatureScheme = SCHEME_SECP256R1;
    protected readonly curve = p256;
    /** SubjectPublicKeyInfo header of a prime256v1 key given as its compressed point; the 33 key bytes follow. */
    protected readonly spkiPrefix = hexToBytes('3039301306072a8648ce3d020106082a8648ce3d030107032200');

    deriveSecret(seed: Uint8Array, coinType: number, accountIndex: number, addressIndex: number): Secret {
        requirePathIndexes(coinType, accountIndex, addressIndex);
        return this.secretFromBytes(privateKeyAtPathP256(seed, `m/44'/${coinType}'/${accountIndex}'/0/${addressIndex}`));
    }
}
