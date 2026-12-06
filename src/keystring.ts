/**
 * A key as the one string a person handles: what is typed on a command line, kept in a file or printed.
 *
 * The string is the Base32 (./encoding: upper case, without padding) of these fields, one after another:
 *
 *   field                size      content
 *   kind                 1 byte    0x78 for a public key, 0x90 for a secret
 *   format version       1 byte    1
 *   scheme name length   1 byte    the number of bytes of the scheme name
 *   scheme name          as said   one of the SCHEME_ names, in ASCII
 *   key length           2 bytes   the number of bytes of the key, big-endian
 *   key bytes            as said   the bytes of the scheme's public key (publicKeyBytes) or of its secret (secretBytes)
 *   checksum             4 bytes   the first four bytes of the double SHA-256 of every byte before it
 *
 * What the fields give:
 * - The kind says which of the two the string is. A secret given where a public key is expected is refused, and
 *   the reverse, also for a scheme whose secret and public key have the same length. The first Base32 character
 *   is the top five bits of the kind, so the two values are chosen to show it to a person: a public key string
 *   begins with 'P', a secret string with 'S'.
 * - The format version lets this layout change later without guessing which layout a string has.
 * - The scheme name makes the string complete: reading it needs no scheme beside it.
 * - The key length and the checksum refuse a string that is cut off or changed.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { SIGNATURE_SCHEMES } from './types';
import type { SignatureScheme, PublicKey, Secret } from './types';
import { getCrypto } from './factory';
import { bytesToBase32, base32ToBytes, utf8ToBytes, bytesToUtf8, concat } from './encoding';

/** The kind of a public key string; its string begins with 'P' */
const KIND_PUBLIC_KEY = 0x78;
/** The kind of a secret string; its string begins with 'S' */
const KIND_SECRET = 0x90;
/** The version of the layout this file writes and reads */
const FORMAT_VERSION = 1;

const KIND_SIZE = 1;
const VERSION_SIZE = 1;
const NAME_LENGTH_SIZE = 1;
const KEY_LENGTH_SIZE = 2;
const CHECKSUM_SIZE = 4;

const MAX_NAME_LENGTH = 0xff;
const MAX_KEY_LENGTH = 0xffff;

function checksum(bytes: Uint8Array): Uint8Array {
    return sha256(sha256(bytes)).slice(0, CHECKSUM_SIZE);
}

/** The key string of a kind, a scheme name and key bytes */
function encodeKeyString(kind: number, scheme: SignatureScheme, keyBytes: Uint8Array): string {
    const name = utf8ToBytes(scheme);
    if (name.length === 0 || name.length > MAX_NAME_LENGTH || keyBytes.length === 0 || keyBytes.length > MAX_KEY_LENGTH) {
        throw new Error('The scheme name or the key is too long or empty for a key string');
    }
    const fields = concat(
        new Uint8Array([kind]),
        new Uint8Array([FORMAT_VERSION]),
        new Uint8Array([name.length]),
        name,
        new Uint8Array([keyBytes.length >>> 8, keyBytes.length & 0xff]),
        keyBytes
    );
    return bytesToBase32(concat(fields, checksum(fields)));
}

/** The scheme name and the key bytes of a key string of the kind; throws when the string is not one, is cut off or is changed */
function decodeKeyString(text: string, kind: number, what: string): { scheme: SignatureScheme; keyBytes: Uint8Array } {
    let bytes: Uint8Array;
    try {
        bytes = base32ToBytes(text);
    } catch {
        throw new Error(`Not a ${what} string: it must be Base32 in upper case, without padding`);
    }
    // the fixed fields, a name and a key of one byte each, and the checksum
    if (bytes.length < KIND_SIZE + VERSION_SIZE + NAME_LENGTH_SIZE + 1 + KEY_LENGTH_SIZE + 1 + CHECKSUM_SIZE) {
        throw new Error(`Not a ${what} string: it is incomplete`);
    }

    // checksum: over every byte before it
    const fields = bytes.subarray(0, bytes.length - CHECKSUM_SIZE);
    const expected = checksum(fields);
    const given = bytes.subarray(bytes.length - CHECKSUM_SIZE);
    if (!expected.every((byte, index) => byte === given[index])) {
        throw new Error(`Not a ${what} string: the checksum does not match, the string is incomplete or changed`);
    }

    let offset = 0;

    // kind
    const givenKind = fields[offset];
    offset += KIND_SIZE;
    if (givenKind !== kind) {
        if (givenKind === KIND_PUBLIC_KEY || givenKind === KIND_SECRET) {
            throw new Error(`Not a ${what} string: it is a ${givenKind === KIND_SECRET ? 'secret' : 'public key'} string`);
        }
        throw new Error(`Not a ${what} string: unknown kind`);
    }

    // format version
    const version = fields[offset];
    offset += VERSION_SIZE;
    if (version !== FORMAT_VERSION) {
        throw new Error(`Not a ${what} string: unknown format version ${version}`);
    }

    // scheme name length, scheme name
    const nameLength = fields[offset];
    offset += NAME_LENGTH_SIZE;
    if (nameLength === 0 || offset + nameLength + KEY_LENGTH_SIZE > fields.length) {
        throw new Error(`Not a ${what} string: the scheme name does not fit`);
    }
    const scheme = bytesToUtf8(fields.subarray(offset, offset + nameLength));
    offset += nameLength;
    if (!(SIGNATURE_SCHEMES as readonly string[]).includes(scheme)) {
        throw new Error(`Not a ${what} string: unknown signature scheme`);
    }

    // key length, key bytes: the key is everything that is left
    const keyLength = (fields[offset] << 8) | fields[offset + 1];
    offset += KEY_LENGTH_SIZE;
    if (keyLength === 0 || offset + keyLength !== fields.length) {
        throw new Error(`Not a ${what} string: the key length does not match`);
    }
    return { scheme: scheme as SignatureScheme, keyBytes: fields.subarray(offset) };
}

/** The public key as the one string a person handles; it begins with 'P' */
export function encodePublicKey(key: PublicKey): string {
    return encodeKeyString(KIND_PUBLIC_KEY, key.scheme, getCrypto(key.scheme).publicKeyBytes(key));
}

/** The public key of its string. Throws when the string is not a public key string, is cut off or changed, or its scheme is not implemented. */
export function decodePublicKey(text: string): PublicKey {
    const { scheme, keyBytes } = decodeKeyString(text, KIND_PUBLIC_KEY, 'public key');
    return getCrypto(scheme).publicKeyFromBytes(keyBytes);
}

/** The secret as the one string a person keeps; it begins with 'S' */
export function encodeSecret(secret: Secret): string {
    return encodeKeyString(KIND_SECRET, secret.scheme, getCrypto(secret.scheme).secretBytes(secret));
}

/** The secret of its string. Throws when the string is not a secret string, is cut off or changed, or its scheme is not implemented. */
export function decodeSecret(text: string): Secret {
    const { scheme, keyBytes } = decodeKeyString(text, KIND_SECRET, 'secret');
    return getCrypto(scheme).secretFromBytes(keyBytes);
}
