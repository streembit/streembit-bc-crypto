/**
 * The provider of the scheme 'ml-dsa-65': the ML-DSA base class with the sizes of the parameter set 65.
 *
 * Public key: 1,952 bytes, 3,124 Base32 characters. Signature: 3,309 bytes, 5,295 Base32 characters.
 */

import { SCHEME_MLDSA65 } from '../types';
import type { SignatureScheme } from '../types';
import { hexToBytes } from '../encoding';
import { MlDsaProvider } from './mldsa';

export class MlDsa65Provider extends MlDsaProvider {
    readonly scheme: SignatureScheme = SCHEME_MLDSA65;
    readonly publicKeyLength = 1952;
    readonly signatureLength = 3309;
    /** SubjectPublicKeyInfo header of an ML-DSA-65 public key in its raw encoding; the 1,952 key bytes follow. */
    protected readonly spkiPrefix = hexToBytes('308207b2300b0609608648016503040312038207a100');
    /** PKCS#8 header of an ML-DSA-65 private key given as its seed; the 32 seed bytes follow. */
    protected readonly seedPrefix = hexToBytes('3034020100300b060960864801650304031204228020');
}
