# streembit-bc-crypto 


The cryptography package of **Streembit Blockchain.**

## Ready for post-quantum improvements

Streembit is moving its signatures towards post-quantum cryptography. This package is built so that the
move is a matter of adding a scheme, not of redesigning the blockchain.

- **Every key and every signature names its scheme.** Nothing in the package assumes one algorithm. A key
  made today and a key made with a later scheme can be told apart and can exist side by side.
- **One interface for every scheme.** A classical scheme, a hybrid and a post-quantum scheme are providers
  with the same functions. Software that signs and verifies through this package does not change when a
  scheme is added.
- **Hybrid before replacement.** A hybrid scheme signs with a classical algorithm and a post-quantum
  algorithm together, and both signatures must verify. An attacker has to break both. This is the
  cautious route while post-quantum algorithms are still young.
- **Standard algorithms only.** The post-quantum schemes named here are the ones standardised by NIST:
  ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and the stateful hash-based LMS and XMSS (SP 800-208).


### The schemes we aim to support

A name with `+` is a hybrid: both algorithms sign, and both signatures must verify.

**Classical**

| Scheme name | Algorithm |
|---|---|
| `secp256k1` | ECDSA on the secp256k1 curve |
| `secp256r1` | ECDSA on the NIST P-256 curve |
| `ed25519` | EdDSA on Curve25519 |
| `secp256k1-schnorr` | Schnorr on the secp256k1 curve |

**ML-DSA (FIPS 204), lattice-based**

| Scheme name | Kind |
|---|---|
| `ml-dsa-65`, `ml-dsa-87` | post-quantum alone |
| `secp256k1+ml-dsa-65`, `secp256k1+ml-dsa-87` | hybrid |
| `secp256r1+ml-dsa-65`, `secp256r1+ml-dsa-87` | hybrid |
| `ed25519+ml-dsa-65`, `ed25519+ml-dsa-87` | hybrid |
| `secp256k1-schnorr+ml-dsa-65`, `secp256k1-schnorr+ml-dsa-87` | hybrid |

**SLH-DSA (FIPS 205), stateless hash-based**

| Scheme name | Kind |
|---|---|
| `slh-dsa-sha2-128s`, `slh-dsa-sha2-128f` | post-quantum alone |
| `slh-dsa-sha2-192s`, `slh-dsa-sha2-192f` | post-quantum alone |
| `slh-dsa-sha2-256s`, `slh-dsa-sha2-256f` | post-quantum alone |
| `slh-dsa-shake-128s`, `slh-dsa-shake-128f` | post-quantum alone |
| `slh-dsa-shake-192s`, `slh-dsa-shake-192f` | post-quantum alone |
| `slh-dsa-shake-256s`, `slh-dsa-shake-256f` | post-quantum alone |
| `secp256k1+slh-dsa-sha2-128s`, `secp256k1+slh-dsa-sha2-128f` | hybrid |
| `secp256k1+slh-dsa-sha2-192s`, `secp256k1+slh-dsa-sha2-192f` | hybrid |
| `secp256k1+slh-dsa-sha2-256s`, `secp256k1+slh-dsa-sha2-256f` | hybrid |
| `secp256k1+slh-dsa-shake-128s`, `secp256k1+slh-dsa-shake-128f` | hybrid |
| `secp256k1+slh-dsa-shake-192s`, `secp256k1+slh-dsa-shake-192f` | hybrid |
| `secp256k1+slh-dsa-shake-256s`, `secp256k1+slh-dsa-shake-256f` | hybrid |

In an SLH-DSA name, `s` is the small-signature variant and `f` the fast one.

**LMS and XMSS (SP 800-208), stateful hash-based**

| Scheme name | Kind |
|---|---|
| `lms-sha256-m32-h10-w1`, `-w2`, `-w4`, `-w8` | post-quantum alone |
| `lms-sha256-m32-h15-w1`, `-w2`, `-w4`, `-w8` | post-quantum alone |
| `lms-sha256-m32-h20-w1`, `-w2`, `-w4`, `-w8` | post-quantum alone |
| `xmss-sha2-10-256`, `xmss-sha2-16-256`, `xmss-sha2-20-256` | post-quantum alone |

In an LMS name, `h` is the tree height, which sets how many signatures a key can make (2 to the power of h),
and `w` sets the signature size. In an XMSS name the first number is the tree height.

Which of these are implemented today is listed under [Schemes](#schemes).

## Factory pattern

A caller asks the factory for the provider of a scheme name and works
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

## The levels

- **The factory** (`src/factory.ts`): `getCrypto(scheme)` gives back the provider of a scheme name, and
  `implementedSchemes()` lists the names the package implements. `src/types.ts` lists every scheme name; a
  name the package does not implement is refused.
- **A provider** (`src/provider.ts`): one scheme. Every provider extends the abstract class `SchemeProvider`
  and so has the same functions: `createKeyPair`, `keyPairOf`, `sign`, `verify`, `isPublicKey`, `isKeyPair`,
  `publicKeyBytes`, `publicKeyFromBytes`, `secretBytes`, `secretFromBytes`, `deriveSecret`. A provider
  holds no key and no state.
- **The key strings** (`src/keyforms/`): `encodePublicKey`, `decodePublicKey`, `encodeSecret`,
  `decodeSecret` write and read a key as the one string a person handles. The string carries its scheme, so
  these are functions of the package and not of a provider.

A hybrid scheme is a provider made of the providers of single schemes, its parts, in the order of the scheme's
name. From outside it is a scheme like any other: the same functions, a public key and a signature that are
lists, and a secret that is one text. A caller written for any scheme uses it through the calls it already makes.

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
| `secp256r1` | `Secp256r1Provider` | implemented |
| `ed25519` | `Ed25519Provider` | implemented |
| `ml-dsa-65` | `MlDsa65Provider` | implemented |
| `secp256k1+ml-dsa-65` | `HybridProvider` of `Secp256k1Provider` and `MlDsa65Provider` | implemented |
| `ed25519+ml-dsa-65` | `HybridProvider` of `Ed25519Provider` and `MlDsa65Provider` | implemented |

## Written forms

Keys and signatures are written in Base32: the standard alphabet of RFC 4648 in upper case, without padding
(`bytesToBase32`, `base32ToBytes`, on `base32nopad` of `@scure/base`). That holds for the entries of a public
key and of a signature and for the secret. A value has one written form: lower case, padding, a character too
many or any other spelling of the same bytes is refused.

Base32 has no special characters and no look-alike characters, and it is read and written in time that grows
in step with the size.

Base32 is the written form of every scheme, the large keys and signatures of the post-quantum schemes
included: an ML-DSA-65 public key of 1,952 bytes is 3,124 characters, and its signature of 3,309 bytes is 5,295
characters. No key and no signature is written in hex or in Base64. `bytesToHex`, `hexToBytes`, `bytesToBase64`
and `base64ToBytes` are in the package as helpers for other data.

### The key strings a person handles

A key that is typed, kept in a file or printed is one string: the Base32 of these fields, one after another
(`src/keyforms/`). The fields around the key are the same for every key string and are written once, in the
base class `KeyForm`; the key itself has a form, named by the format version, and each form is a class of its
own. Format version 1 is the single-key form, `SingleKeyForm`: one public key or one secret, for a single
scheme. Format version 2 is the entries form, `EntriesKeyForm`: one entry for each part of a hybrid scheme. A
scheme has one form, and a string in another form than the form of the scheme it names is refused. The table
below is the single-key form; the entries form is under [secp256k1+ml-dsa-65](#secp256k1ml-dsa-65). The four
functions take and give the keys of every scheme.

| Field | Size | Content |
|---|---|---|
| kind | 1 byte | `0x78` for a public key, `0x90` for a secret |
| format version | 1 byte | `1`, the single-key form |
| scheme name length | 1 byte | the number of bytes of the scheme name |
| scheme name | as said | one of the scheme names, in ASCII |
| key length | 2 bytes | the number of bytes of the key, big-endian |
| key bytes | as said | the bytes of the scheme's public key or of its secret |
| checksum | 4 bytes | the first four bytes of the double SHA-256 of every byte before it |

- **A public key string begins with `P`, a secret string with `S`.** The first Base32 character is the top
  five bits of the kind, and the two values are chosen for that. `decodePublicKey` refuses a secret string and
  `decodeSecret` a public key string, also for a scheme whose secret and public key have the same length.
- **The format version** lets the layout change later without guessing which layout a string has.
- **The scheme name** makes the string complete: reading it needs no scheme beside it.
- **The key length and the checksum** refuse a string that is cut off or changed.

```typescript
import { encodePublicKey, decodePublicKey, encodeSecret, decodeSecret } from 'streembit-bc-crypto';

const text = encodePublicKey(pair);          // the public key string
const key = decodePublicKey(text);           // { publickey, scheme }
const secret = decodeSecret(encodeSecret(pair));   // { keysecret, scheme }
```

### secp256k1

ECDSA over SHA-256. The public key is the compressed key, 33 bytes, 53 Base32 characters; the signature is DER,
low-S, and a high-S signature is rejected; the secret is the private key, 32 bytes, 52 Base32 characters; from
a wallet's seed the secret is the private key at `m/44'/<coin type>'/<account>'/0/<index>`. As key strings the
public key has 82 characters and the secret 80.

Signing is done by `@noble/curves`. Verifying is done by Node's built-in `node:crypto`, which is several times
faster. It accepts more than the scheme allows, so the provider first makes its own checks (the one written
form, a strict DER signature, low-S, a compressed key that is a point on the curve) and hands over only what
has passed them.

### secp256r1

ECDSA on the NIST P-256 curve over SHA-256, with the rules of `secp256k1`. The public key is the compressed key,
33 bytes, 53 Base32 characters; the signature is DER, low-S, and a high-S signature is rejected; the secret is
the private key, 32 bytes, 52 Base32 characters. As key strings the public key has 82 characters and the
secret 80. From a wallet's seed the secret is the private key at `m/44'/<coin type>'/<account>'/0/<index>`,
derived by SLIP-0010 for P-256.

Signing is done by `@noble/curves`. Verifying is done by `node:crypto` after the provider's own checks (the one
written form, a strict DER signature, low-S, a compressed key that is a point on the curve).

### ed25519

EdDSA on Curve25519, the pure variant of RFC 8032: the data is signed as it is, with no hash before. The public
key is the RFC 8032 encoding, 32 bytes, 52 Base32 characters; the signature is the RFC 8032 encoding, 64 bytes,
103 Base32 characters; the secret is the 32-byte seed of RFC 8032, 52 Base32 characters, and the expanded
private key is rebuilt from it and never kept. As key strings the public key and the secret have 77 characters
each; the kind tells them apart, and the first character shows it. From a wallet's seed the secret is the
private key at `m/44'/<coin type>'/<account>'/0'/<index>'`, derived by SLIP-0010 for ed25519; the path is
hardened at every level, because ed25519 has no other derivation.

Signing is deterministic: two signatures of the same data with the same key are equal. The scheme takes no
context and ignores the options of `sign` and `verify`.

Signing and verifying are done by Node's built-in `node:crypto` after the provider's own checks: the one
written form and the lengths of the key and of the signature; a key that is the one encoding of a point on the
curve and is not of small order; a signature whose `R` is the one encoding of a point on the curve and whose
`S` is below the order of the group. A key or a signature that fails one of them is refused. The points are
read by `@noble/curves`. The signature is then verified with the equation of RFC 8032 that is not multiplied by
the cofactor, `S·B = R + k·A`, as OpenSSL does. Every verifier of the system is this provider, so a signature
has one answer on every machine; another verifier has to use the same equation and the same checks.

### ml-dsa-65

ML-DSA-65 of FIPS 204, the pure variant: the data is signed as it is, with no hash before. The public key is
the raw FIPS 204 encoding, 1,952 bytes, 3,124 Base32 characters; the signature is the raw FIPS 204 encoding,
3,309 bytes, 5,295 Base32 characters; the secret is the 32-byte seed of the key generation, 52 Base32
characters, and the expanded private key is rebuilt from it and never kept. As key strings the public key has
3,152 characters and the secret 80. From a wallet's seed the secret is the private key of the BIP32 node at
`m/44'/<coin type>'/<account>'/1'/<index>'`, hardened at every level.

Signing is hedged: two signatures of the same data differ, and both verify. The scheme takes a context, which
the caller gives in the options of `sign` and `verify`: a signature made with a context verifies only with the
same context, no context is the empty one, and a context has at most 255 bytes. The package sets no context of
its own.

Signing and verifying are done by Node's built-in `node:crypto` after the provider's own checks (the one
written form and the lengths of the key and of the signature).

### secp256k1+ml-dsa-65

The hybrid of `secp256k1` and `ml-dsa-65`: both sign the same data, and both signatures must verify. One valid
signature is not enough, so an attacker has to break both algorithms.

| Value | Shape | Content |
|---|---|---|
| public key | a list of two entries | the secp256k1 compressed key, 33 bytes, 53 characters; then the ML-DSA-65 key, 1,952 bytes, 3,124 characters |
| signature | a list of two entries | the secp256k1 signature, DER, low-S; then the ML-DSA-65 signature, 3,309 bytes, 5,295 characters |
| secret | one text, 111 characters | the two secrets as fields, in Base32 |

Every entry of the public key and of the signature is what the single scheme writes, under the rules of that
scheme, and the order is fixed: a key or a signature with an entry missing, one too many or the two in the
other order is refused.

The secret is one text, as for every scheme: a caller keeps it and hands it back as it is, and only this
package reads inside it. Inside are the two secrets as fields, 69 bytes:

| Field | Size | Content |
|---|---|---|
| entry count | 1 byte | `2`, one for each part |
| length of secret 1 | 2 bytes | `32`, big-endian |
| secret 1 | 32 bytes | the secp256k1 private key |
| length of secret 2 | 2 bytes | `32` |
| secret 2 | 32 bytes | the ML-DSA-65 seed |

The context the caller gives goes to the ML-DSA part; the secp256k1 part takes none. From a wallet's seed each
part derives its own secret from the same coin type, account and index: secp256k1 at
`m/44'/<coin type>'/<account>'/0/<index>` and ML-DSA at `m/44'/<coin type>'/<account>'/1'/<index>'`.
`publicKeyBytes` gives the two public keys joined, secp256k1 first, 1,985 bytes.

```typescript
import { getCrypto, encodeSecret, decodeSecret, SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-crypto';

const scheme = getCrypto(SCHEME_SECP256K1_MLDSA65);
const pair = scheme.createKeyPair();                         // { keysecret, publickey: [.., ..], scheme }
const options = { context: new TextEncoder().encode('my application') };
const signature = await scheme.sign(data, pair, options);    // { scheme, signature: [.., ..] }
const valid = scheme.verify(data, signature, pair, options); // true
const secret = decodeSecret(encodeSecret(pair));             // { keysecret, scheme }
```

The key strings of the hybrid are in the entries form, format version 2. Between the scheme name and the
checksum they hold the same fields as the secret above, for the two public keys or for the two secrets:

| Field | Size | Content |
|---|---|---|
| entry count | 1 byte | `2`, one for each part |
| length of entry 1 | 2 bytes | `33` in a public key string, `32` in a secret string, big-endian |
| entry 1 | as said | the secp256k1 public key, or the secp256k1 private key |
| length of entry 2 | 2 bytes | `1952` in a public key string, `32` in a secret string |
| entry 2 | as said | the ML-DSA-65 public key, or the ML-DSA-65 seed |

Reading refuses a count or a length that is not the scheme's, the entries in another order, and bytes left over
after the last entry. The public key string has 3,226 characters and the secret string 152.

### ed25519+ml-dsa-65

The hybrid of `ed25519` and `ml-dsa-65`: both sign the same data, and both signatures must verify. One valid
signature is not enough, so an attacker has to break both algorithms. It is the provider class of
`secp256k1+ml-dsa-65` with other parts.

| Value | Shape | Content |
|---|---|---|
| public key | a list of two entries | the Ed25519 key, 32 bytes, 52 characters; then the ML-DSA-65 key, 1,952 bytes, 3,124 characters |
| signature | a list of two entries | the Ed25519 signature, 64 bytes, 103 characters; then the ML-DSA-65 signature, 3,309 bytes, 5,295 characters |
| secret | one text, 111 characters | the two secrets as fields, in Base32 |

Every entry of the public key and of the signature is what the single scheme writes, under the rules of that
scheme, and the order is fixed: a key or a signature with an entry missing, one too many or the two in the
other order is refused. The rules of `ed25519` hold for the first entry: a key of small order, another encoding
of a point and a signature whose `S` is not below the order of the group are refused.

The secret is one text of 69 bytes, with the fields of the secret of `secp256k1+ml-dsa-65`: the entry count `2`,
the length `32` and the Ed25519 seed, the length `32` and the ML-DSA-65 seed.

The context the caller gives goes to the ML-DSA part; the Ed25519 part takes none. So of two signatures of the
same data with the same key the Ed25519 entries are equal and the ML-DSA entries differ. From a wallet's seed
each part derives its own secret from the same coin type, account and index: Ed25519 at
`m/44'/<coin type>'/<account>'/0'/<index>'` by SLIP-0010 for ed25519, and ML-DSA at
`m/44'/<coin type>'/<account>'/1'/<index>'`. `publicKeyBytes` gives the two public keys joined, Ed25519 first,
1,984 bytes.

```typescript
import { getCrypto, SCHEME_ED25519_MLDSA65 } from 'streembit-bc-crypto';

const scheme = getCrypto(SCHEME_ED25519_MLDSA65);
const pair = scheme.createKeyPair();                         // { keysecret, publickey: [.., ..], scheme }
const options = { context: new TextEncoder().encode('my application') };
const signature = await scheme.sign(data, pair, options);    // { scheme, signature: [.., ..] }
const valid = scheme.verify(data, signature, pair, options); // true
```

The key strings are in the entries form, format version 2, with the fields of the key strings of
`secp256k1+ml-dsa-65`: the entry count `2`, then the two public keys with the lengths `32` and `1952`, or the
two secrets with the lengths `32` and `32`. The public key string has 3,221 characters and the secret string 149.

## Structure

```
src/
  index.ts              the door of the package: the factory, the scheme names and shapes, the byte and text helpers
  types.ts              the scheme names and the shapes: PublicKey, Secret, KeyPair, Signature, SignOptions, VerifyOptions, StateStore
  factory.ts            the table of providers and the lookup by scheme name
  provider.ts           SchemeProvider, the abstract class every provider extends
  encoding.ts           bytes and their written forms: strict Base32, lower-case hex and Base64, UTF-8 text
  derivation.ts         the private key at a derivation path of a wallet's seed: BIP32 for secp256k1, SLIP-0010 for P-256 and for ed25519
  keyforms/             a key as the one string a person handles: scheme, key and checksum in Base32
    index.ts            encodePublicKey, decodePublicKey, encodeSecret, decodeSecret, and the choice of the form
    keyform.ts          KeyForm, the abstract class every form extends: the fields every key string has
    single.ts           SingleKeyForm, format version 1: one public key or one secret, for a single scheme
    entries.ts          EntriesKeyForm, format version 2: one entry for each part of a hybrid scheme
  providers/
    ecdsa.ts            EcdsaProvider, the base class of the ECDSA providers
    secp256k1.ts        Secp256k1Provider
    secp256r1.ts        Secp256r1Provider
    ed25519.ts          Ed25519Provider
    mldsa.ts            MlDsaProvider, the base class of the ML-DSA parameter sets
    mldsa65.ts          MlDsa65Provider
    hybrid.ts           HybridProvider
tests/
  factory.test.ts
  secp256k1.test.ts     key vectors; the bip32 library, tiny-secp256k1 and @noble/curves as second implementations
  secp256r1.test.ts     SLIP-0010 vectors; node:crypto as second implementation
  ed25519.test.ts       RFC 8032 and SLIP-0010 vectors; @noble/curves in its strict mode as second implementation
  mldsa65.test.ts       key vectors; @noble/post-quantum and the bip32 library as second implementations
  hybrid.test.ts        secp256k1+ml-dsa-65: key vectors and signature cases; tiny-secp256k1 and @noble/post-quantum as second implementations; a caller written for any scheme
  hybrid-ed25519-mldsa65.test.ts   ed25519+ml-dsa-65: key vectors and signature cases; @noble/curves in its strict mode and @noble/post-quantum as second implementations
  keystring.test.ts     the key strings: round trips, and what is refused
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
