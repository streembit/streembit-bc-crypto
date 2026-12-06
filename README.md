# streembit-bc-crypto

Crypto schemes factory prototyping

## What this package is for

Signature schemes behind one factory. A caller asks the factory for the provider of a scheme name and works
with that provider; every provider has the same functions, so the caller works the same way whatever the
scheme is. A new scheme is added here and nowhere else.

The package is plain crypto: bytes to sign or to verify go in, a signature or yes/no comes out. It knows
nothing of what carries a key or a signature, such as a transaction. It defines its own scheme names and
shapes (`src/types.ts`) and depends on its algorithm libraries only.

```typescript
import { getCrypto, SCHEME_SECP256K1 } from 'streembit-bc-crypto';

const scheme = getCrypto(SCHEME_SECP256K1);
const pair = scheme.createKeyPair();                    // { keysecret, publickey, scheme }
const data = new TextEncoder().encode('any bytes');
const signature = await scheme.sign(data, pair);        // { scheme, signature }
const valid = scheme.verify(data, signature, pair);     // true
```

## The two levels

- **The factory** (`src/factory.ts`): `getCrypto(scheme)` gives back the provider of a scheme name, and
  `implementedSchemes()` lists the names the package implements. `src/types.ts` lists every scheme name; a
  name the package does not implement is refused.
- **A provider** (`src/provider.ts`): one scheme. Every provider extends the abstract class `SchemeProvider`
  and so has the same functions: `createKeyPair`, `keyPairOf`, `sign`, `verify`, `isPublicKey`, `isKeyPair`,
  `publicKeyBytes`, `publicKeyFromBytes`, `encodePublicKey`, `decodePublicKey`, `deriveSecret`. A provider
  holds no key and no state.

A hybrid scheme is a provider made of other providers, in the order of the scheme's name.

## Shapes

| Shape | Content |
|---|---|
| `PublicKey` | `publickey`: one entry for each of the scheme's components, in the scheme's order; `scheme` |
| `Secret` | `keysecret`: the secret as one string; `scheme` |
| `KeyPair` | a `PublicKey` together with its `keysecret` |
| `Signature` | `scheme`; `signature`: one entry for each of the scheme's components, in the scheme's order |
| `SignOptions`, `VerifyOptions` | the optional inputs of `sign` and `verify` |
| `StateStore` | implemented by the application for a stateful scheme: `reserve(key, count)` reserves the next one-time keys of a key and stores that for good |

`sign(data: Uint8Array, secret: Secret, options?: SignOptions): Promise<Signature>` and
`verify(data: Uint8Array, signature: Signature, publicKey: PublicKey, options?: VerifyOptions): boolean`.

`sign` is asynchronous for every scheme: a scheme may have to wait before it gives a signature out. `verify` is
synchronous. The options carry what a scheme needs beyond the data and the key, and a scheme ignores what it
does not use:

| Option | For |
|---|---|
| `context` (`sign`, `verify`) | a scheme that takes a context: a signature made with it verifies only with the same context |
| `store` (`sign`) | a stateful scheme: a `StateStore` the application implements, where the state of the key is kept; the scheme stores the state before it gives a signature out |

## Schemes

| Scheme name | Provider | State |
|---|---|---|
| `secp256k1` | `Secp256k1Provider` | implemented |
| `secp256k1+ml-dsa-65` | `HybridProvider` of `Secp256k1Provider` and `MlDsa65Provider` | the classes are in place, their functions are not implemented yet |

## Written forms

The entries of a public key and of a signature are Base64, exactly as `bytesToBase64` writes it. The public
key as one string is the Base64 of the scheme's public key bytes. The secret is lower-case hex. Any other
spelling of the same bytes is refused.

`secp256k1`: ECDSA over SHA-256. The public key is the compressed key, 33 bytes, 44 Base64 characters; the
signature is DER, low-S, and a high-S signature is rejected; the secret is the private key, 64 hex characters;
from a wallet's seed the secret is the private key at `m/44'/<coin type>'/<account>'/0/<index>`.

## Structure

```
src/
  index.ts              the door of the package: the factory, the scheme names and shapes, the byte and text helpers
  types.ts              the scheme names and the shapes: PublicKey, Secret, KeyPair, Signature, SignOptions, VerifyOptions, StateStore
  factory.ts            the table of providers and the lookup by scheme name
  provider.ts           SchemeProvider, the abstract class every provider extends
  encoding.ts           bytes and their written forms: strict lower-case hex and Base64, UTF-8 text
  derivation.ts         the private key at a derivation path of a wallet's seed
  providers/
    secp256k1.ts        Secp256k1Provider
    mldsa.ts            MlDsaProvider, the base class of the ML-DSA parameter sets
    mldsa65.ts          MlDsa65Provider
    hybrid.ts           HybridProvider
tests/
  factory.test.ts
  secp256k1.test.ts     key vectors; the bip32 library and tiny-secp256k1 as second implementations
```

## Development

```bash
npm install
npm run type-check
npm run build        # tsc to dist/
npm test             # node:test through tsx
```

## Licence

MIT. See [LICENSE](LICENSE).
