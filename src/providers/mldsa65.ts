/**
 * The provider of the scheme 'ml-dsa-65': the ML-DSA base class with the sizes of the parameter set 65.
 */

import { SCHEME_MLDSA65 } from '../types';
import type { SignatureScheme } from '../types';
import { MlDsaProvider } from './mldsa';

export class MlDsa65Provider extends MlDsaProvider {
    readonly scheme: SignatureScheme = SCHEME_MLDSA65;
    readonly publicKeyLength = 1952;
    readonly signatureLength = 3309;
}
