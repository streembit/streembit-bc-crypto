/**
 * The scheme factory: the top level of the package. Asked with a scheme name, it gives back the provider of
 * that scheme. Every provider has the same functions (./provider), so the caller works the same way whatever
 * the scheme is.
 *
 * The table holds one provider per implemented scheme, a single instance each: a provider holds no key and no
 * state. ./types lists every scheme name; the package implements some of them, and a name without
 * an entry is refused. A new scheme is a provider class, if it needs one, and one line here.
 */

import { SCHEME_SECP256K1, SCHEME_SECP256R1, SCHEME_ED25519, SCHEME_MLDSA65, SCHEME_SECP256K1_MLDSA65, SCHEME_ED25519_MLDSA65 } from './types';
import type { SignatureScheme } from './types';
import type { SchemeProvider } from './provider';
import { Secp256k1Provider } from './providers/secp256k1';
import { Secp256r1Provider } from './providers/secp256r1';
import { Ed25519Provider } from './providers/ed25519';
import { MlDsa65Provider } from './providers/mldsa65';
import { HybridProvider } from './providers/hybrid';

const providers: Partial<Record<SignatureScheme, SchemeProvider>> = {
    [SCHEME_SECP256K1]: new Secp256k1Provider(),
    [SCHEME_SECP256R1]: new Secp256r1Provider(),
    [SCHEME_ED25519]: new Ed25519Provider(),
    [SCHEME_MLDSA65]: new MlDsa65Provider(),
    [SCHEME_SECP256K1_MLDSA65]: new HybridProvider(SCHEME_SECP256K1_MLDSA65, [new Secp256k1Provider(), new MlDsa65Provider()]),
    [SCHEME_ED25519_MLDSA65]: new HybridProvider(SCHEME_ED25519_MLDSA65, [new Ed25519Provider(), new MlDsa65Provider()])
};

/** The provider of a scheme. Throws for a name the package does not implement. */
export function getCrypto(scheme: SignatureScheme): SchemeProvider {
    const provider = Object.hasOwn(providers, scheme) ? providers[scheme] : undefined;
    if (!provider) {
        throw new Error(`The signature scheme ${String(scheme)} is not implemented`);
    }
    return provider;
}

/** The scheme names the package implements */
export function implementedSchemes(): SignatureScheme[] {
    return Object.keys(providers) as SignatureScheme[];
}
