
// secp256k1 signature scheme
export const SCHEME_SECP256K1 = 'secp256k1';
export const SCHEME_SECP256R1 = 'secp256r1';                    // ECDSA on NIST P-256
export const SCHEME_ED25519 = 'ed25519';                        // EdDSA on Curve25519
export const SCHEME_SECP256K1_SCHNORR = 'secp256k1-schnorr';    // Schnorr on secp256k1

// ML-DSA (FIPS 204)
export const SCHEME_MLDSA65 = 'ml-dsa-65';
export const SCHEME_MLDSA87 = 'ml-dsa-87';

// The signature scheme of every signer: an ECDSA secp256k1 signature and an ML-DSA hybrids
export const SCHEME_SECP256K1_MLDSA65 = 'secp256k1+ml-dsa-65';
export const SCHEME_SECP256K1_MLDSA87 = 'secp256k1+ml-dsa-87';
export const SCHEME_SECP256R1_MLDSA65 = 'secp256r1+ml-dsa-65';
export const SCHEME_SECP256R1_MLDSA87 = 'secp256r1+ml-dsa-87';
export const SCHEME_ED25519_MLDSA65 = 'ed25519+ml-dsa-65';
export const SCHEME_ED25519_MLDSA87 = 'ed25519+ml-dsa-87';
export const SCHEME_SECP256K1_SCHNORR_MLDSA65 = 'secp256k1-schnorr+ml-dsa-65';
export const SCHEME_SECP256K1_SCHNORR_MLDSA87 = 'secp256k1-schnorr+ml-dsa-87';

// Stateless hash-based (SLH-DSA, FIPS 205) — SHA-2 family
export const SCHEME_SECP256K1_SLHDSA_SHA2_128S = 'secp256k1+slh-dsa-sha2-128s';
export const SCHEME_SECP256K1_SLHDSA_SHA2_128F = 'secp256k1+slh-dsa-sha2-128f';
export const SCHEME_SECP256K1_SLHDSA_SHA2_192S = 'secp256k1+slh-dsa-sha2-192s';
export const SCHEME_SECP256K1_SLHDSA_SHA2_192F = 'secp256k1+slh-dsa-sha2-192f';
export const SCHEME_SECP256K1_SLHDSA_SHA2_256S = 'secp256k1+slh-dsa-sha2-256s';
export const SCHEME_SECP256K1_SLHDSA_SHA2_256F = 'secp256k1+slh-dsa-sha2-256f';

// SHAKE family
export const SCHEME_SECP256K1_SLHDSA_SHAKE_128S = 'secp256k1+slh-dsa-shake-128s';
export const SCHEME_SECP256K1_SLHDSA_SHAKE_128F = 'secp256k1+slh-dsa-shake-128f';
export const SCHEME_SECP256K1_SLHDSA_SHAKE_192S = 'secp256k1+slh-dsa-shake-192s';
export const SCHEME_SECP256K1_SLHDSA_SHAKE_192F = 'secp256k1+slh-dsa-shake-192f';
export const SCHEME_SECP256K1_SLHDSA_SHAKE_256S = 'secp256k1+slh-dsa-shake-256s';
export const SCHEME_SECP256K1_SLHDSA_SHAKE_256F = 'secp256k1+slh-dsa-shake-256f';

// SLH-DSA (FIPS 205), stateless — SHA-2 family
export const SCHEME_SLHDSA_SHA2_128S = 'slh-dsa-sha2-128s';
export const SCHEME_SLHDSA_SHA2_128F = 'slh-dsa-sha2-128f';
export const SCHEME_SLHDSA_SHA2_192S = 'slh-dsa-sha2-192s';
export const SCHEME_SLHDSA_SHA2_192F = 'slh-dsa-sha2-192f';
export const SCHEME_SLHDSA_SHA2_256S = 'slh-dsa-sha2-256s';
export const SCHEME_SLHDSA_SHA2_256F = 'slh-dsa-sha2-256f';

// SLH-DSA — SHAKE family
export const SCHEME_SLHDSA_SHAKE_128S = 'slh-dsa-shake-128s';
export const SCHEME_SLHDSA_SHAKE_128F = 'slh-dsa-shake-128f';
export const SCHEME_SLHDSA_SHAKE_192S = 'slh-dsa-shake-192s';
export const SCHEME_SLHDSA_SHAKE_192F = 'slh-dsa-shake-192f';
export const SCHEME_SLHDSA_SHAKE_256S = 'slh-dsa-shake-256s';
export const SCHEME_SLHDSA_SHAKE_256F = 'slh-dsa-shake-256f';

// Stateful (SP 800-208) — tree height sets the max signature count (2^h)
export const SCHEME_LMS_SHA256_M32_H10_W1 = 'lms-sha256-m32-h10-w1';
export const SCHEME_LMS_SHA256_M32_H10_W2 = 'lms-sha256-m32-h10-w2';
export const SCHEME_LMS_SHA256_M32_H10_W4 = 'lms-sha256-m32-h10-w4';
export const SCHEME_LMS_SHA256_M32_H10_W8 = 'lms-sha256-m32-h10-w8';
export const SCHEME_LMS_SHA256_M32_H15_W1 = 'lms-sha256-m32-h15-w1';
export const SCHEME_LMS_SHA256_M32_H15_W2 = 'lms-sha256-m32-h15-w2';
export const SCHEME_LMS_SHA256_M32_H15_W4 = 'lms-sha256-m32-h15-w4';
export const SCHEME_LMS_SHA256_M32_H15_W8 = 'lms-sha256-m32-h15-w8';
export const SCHEME_LMS_SHA256_M32_H20_W1 = 'lms-sha256-m32-h20-w1';
export const SCHEME_LMS_SHA256_M32_H20_W2 = 'lms-sha256-m32-h20-w2';
export const SCHEME_LMS_SHA256_M32_H20_W4 = 'lms-sha256-m32-h20-w4';
export const SCHEME_LMS_SHA256_M32_H20_W8 = 'lms-sha256-m32-h20-w8';

export const SCHEME_XMSS_SHA2_10_256 = 'xmss-sha2-10-256';
export const SCHEME_XMSS_SHA2_16_256 = 'xmss-sha2-16-256';
export const SCHEME_XMSS_SHA2_20_256 = 'xmss-sha2-20-256';


// A public key of a scheme: one entry for each of the scheme's components, in the scheme's order, each the key itself in Base32
export interface PublicKey {
    publickey: string[];
    scheme: SignatureScheme;      // one of the SCHEME_ names
}

// A secret of a scheme. Only this package reads inside it.
export interface Secret {
    keysecret: string;            // the secret as one string: the Base32 of the bytes of the scheme's secret
    scheme: SignatureScheme;      // one of the SCHEME_ names
}

// A key pair of a scheme: the public key together with its secret
export interface KeyPair extends PublicKey {
    keysecret: string;            // the secret that belongs to publickey, as in Secret
}

// A signature of a scheme: one entry for each of the scheme's components, in the scheme's order, each in Base32
export interface Signature {
    scheme: SignatureScheme;      // one of the SCHEME_ names
    signature: string[];
}

// Keeps the state of a key of a stateful scheme: which of its one-time keys are used. A one-time key must never
// sign twice, so the state is stored before a signature is given out. The application implements it, with the
// storage it has; a provider of a stateful scheme calls it while it signs.
export interface StateStore {
    // Reserves the next count one-time keys of the key and answers only when that is stored for good.
    // key: the public key as one string (encodePublicKey). Returns the index of the first reserved one-time key.
    // Two calls, also from two machines, must never be given the same index.
    reserve(key: string, count: number): Promise<number>;
}

// What a caller may give to sign beyond the data and the secret. A provider takes what its scheme needs and
// ignores the rest; a field is added here when a scheme needs another input, so the signature of sign stays.
export interface SignOptions {
    context?: Uint8Array;         // the context of a scheme that takes one: a signature made with it verifies only with the same context
    store?: StateStore;           // where a stateful scheme keeps the state of the key; such a scheme refuses to sign without it
}

// What a caller may give to verify beyond the data, the signature and the public key
export interface VerifyOptions {
    context?: Uint8Array;         // the context the signature was made with
}


// Every scheme name of this file
export const SIGNATURE_SCHEMES = [
    SCHEME_SECP256K1,
    SCHEME_SECP256R1,
    SCHEME_ED25519,
    SCHEME_SECP256K1_SCHNORR,
    SCHEME_MLDSA65,
    SCHEME_MLDSA87,
    SCHEME_SECP256K1_MLDSA65,
    SCHEME_SECP256K1_MLDSA87,
    SCHEME_SECP256R1_MLDSA65,
    SCHEME_SECP256R1_MLDSA87,
    SCHEME_ED25519_MLDSA65,
    SCHEME_ED25519_MLDSA87,
    SCHEME_SECP256K1_SCHNORR_MLDSA65,
    SCHEME_SECP256K1_SCHNORR_MLDSA87,
    SCHEME_SECP256K1_SLHDSA_SHA2_128S,
    SCHEME_SECP256K1_SLHDSA_SHA2_128F,
    SCHEME_SECP256K1_SLHDSA_SHA2_192S,
    SCHEME_SECP256K1_SLHDSA_SHA2_192F,
    SCHEME_SECP256K1_SLHDSA_SHA2_256S,
    SCHEME_SECP256K1_SLHDSA_SHA2_256F,
    SCHEME_SECP256K1_SLHDSA_SHAKE_128S,
    SCHEME_SECP256K1_SLHDSA_SHAKE_128F,
    SCHEME_SECP256K1_SLHDSA_SHAKE_192S,
    SCHEME_SECP256K1_SLHDSA_SHAKE_192F,
    SCHEME_SECP256K1_SLHDSA_SHAKE_256S,
    SCHEME_SECP256K1_SLHDSA_SHAKE_256F,
    SCHEME_SLHDSA_SHA2_128S,
    SCHEME_SLHDSA_SHA2_128F,
    SCHEME_SLHDSA_SHA2_192S,
    SCHEME_SLHDSA_SHA2_192F,
    SCHEME_SLHDSA_SHA2_256S,
    SCHEME_SLHDSA_SHA2_256F,
    SCHEME_SLHDSA_SHAKE_128S,
    SCHEME_SLHDSA_SHAKE_128F,
    SCHEME_SLHDSA_SHAKE_192S,
    SCHEME_SLHDSA_SHAKE_192F,
    SCHEME_SLHDSA_SHAKE_256S,
    SCHEME_SLHDSA_SHAKE_256F,
    SCHEME_LMS_SHA256_M32_H10_W1,
    SCHEME_LMS_SHA256_M32_H10_W2,
    SCHEME_LMS_SHA256_M32_H10_W4,
    SCHEME_LMS_SHA256_M32_H10_W8,
    SCHEME_LMS_SHA256_M32_H15_W1,
    SCHEME_LMS_SHA256_M32_H15_W2,
    SCHEME_LMS_SHA256_M32_H15_W4,
    SCHEME_LMS_SHA256_M32_H15_W8,
    SCHEME_LMS_SHA256_M32_H20_W1,
    SCHEME_LMS_SHA256_M32_H20_W2,
    SCHEME_LMS_SHA256_M32_H20_W4,
    SCHEME_LMS_SHA256_M32_H20_W8,
    SCHEME_XMSS_SHA2_10_256,
    SCHEME_XMSS_SHA2_16_256,
    SCHEME_XMSS_SHA2_20_256,
] as const;

// One of the listed scheme names
export type SignatureScheme = typeof SIGNATURE_SCHEMES[number];