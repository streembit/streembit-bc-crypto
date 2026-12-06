/**
 * streembit-bc-crypto: the signature schemes of the Streembit blockchain behind one factory.
 *
 * getCrypto(scheme) gives the provider of a scheme; every provider has the same functions: bytes to sign or
 * to verify go in, a signature or yes/no comes out. The scheme names and the shapes (public key, secret, key
 * pair, signature) are the package's own (./types). Keys and signatures are written in Base32. A key as the one
 * string a person handles carries its scheme and a checksum (./keystring). The byte and text helpers are exported
 * so that they exist once.
 */

export { getCrypto, implementedSchemes } from './factory';
export type { SchemeProvider } from './provider';
export * from './types';
export { encodePublicKey, decodePublicKey, encodeSecret, decodeSecret } from './keystring';
export { bytesToBase32, base32ToBytes, bytesToHex, hexToBytes, bytesToBase64, base64ToBytes, utf8ToBytes, bytesToUtf8, concat, randomBytes } from './encoding';
