/**
 * A key as the one string a person handles: what is typed on a command line, kept in a file or printed.
 *
 * The string is the Base32 (../encoding: upper case, without padding) of these fields, one after another:
 *
 *   field                size      content
 *   kind                 1 byte    0x78 for a public key, 0x90 for a secret
 *   format version       1 byte    the form of the body: 1 is the single-key form (./single), 2 the entries form (./entries)
 *   scheme name length   1 byte    the number of bytes of the scheme name
 *   scheme name          as said   one of the SCHEME_ names, in ASCII
 *   body                 as said   the key, in the form the format version names
 *   checksum             4 bytes   the first four bytes of the double SHA-256 of every byte before it
 *
 * Everything but the body is the same for every form and lives here, in KeyForm: the fields around the body, the
 * checksum, the Base32, and the strict reading with its errors. A form is a class that extends KeyForm with its
 * format version and with how its body is written and read. The functions a caller uses, and the choice of the
 * form, are in ./index.
 *
 * What the fields give:
 * - The kind says which of the two the string is. A secret given where a public key is expected is refused, and
 *   the reverse, also for a scheme whose secret and public key have the same length. The first Base32 character
 *   is the top five bits of the kind, so the two values are chosen to show it to a person: a public key string
 *   begins with 'P', a secret string with 'S'.
 * - The format version says which form the body has, so a form can be added without guessing which one a string has.
 *   A scheme has one form: a string in a form that is not the form of the scheme it names is refused.
 * - The scheme name makes the string complete: reading it needs no scheme beside it.
 * - The lengths inside the body and the checksum refuse a string that is cut off or changed.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { SIGNATURE_SCHEMES } from '../types';
import type { SignatureScheme, PublicKey, Secret } from '../types';
import { bytesToBase32, base32ToBytes, utf8ToBytes, bytesToUtf8, concat } from '../encoding';

/** The kind of a public key string; its string begins with 'P' */
export const KIND_PUBLIC_KEY = 0x78;
/** The kind of a secret string; its string begins with 'S' */
export const KIND_SECRET = 0x90;

const KIND_SIZE = 1;
const VERSION_SIZE = 1;
const NAME_LENGTH_SIZE = 1;
const CHECKSUM_SIZE = 4;
/** The first format version: the single-key form, the only one a reader of the first release knows */
const FIRST_VERSION = 1;
/** The smallest body of any form: a length of two bytes and a key of one byte */
const SMALLEST_BODY_SIZE = 3;

const MAX_NAME_LENGTH = 0xff;

/** What writing answers when a scheme name or a key does not fit the fields of a key string */
export const DOES_NOT_FIT = 'The scheme name or the key is too long or empty for a key string';

function checksum(bytes: Uint8Array): Uint8Array {
    return sha256(sha256(bytes)).slice(0, CHECKSUM_SIZE);
}

export abstract class KeyForm {
    /** The format version of this form, the second field of its key strings */
    abstract readonly version: number;

    /** True when the keys of the scheme are written in this form. A scheme has one form. */
    abstract uses(scheme: SignatureScheme): boolean;

    /** The number of bytes at the start of a body of this form that are there whatever the key is: a scheme name must leave room for them */
    abstract readonly bodyStartSize: number;

    /** The body of a public key in this form. Throws when the key is not a well-formed public key of its scheme. */
    abstract publicKeyBody(key: PublicKey): Uint8Array;

    /** The public key of a body of this form. what names the string in an error. Throws when the body is not in this form or is no public key of the scheme. */
    abstract publicKeyOf(scheme: SignatureScheme, body: Uint8Array, what: string): PublicKey;

    /** The body of a secret in this form. Throws when the secret is not a well-formed secret of its scheme. */
    abstract secretBody(secret: Secret): Uint8Array;

    /** The secret of a body of this form. what names the string in an error. Throws when the body is not in this form or is no secret of the scheme. */
    abstract secretOf(scheme: SignatureScheme, body: Uint8Array, what: string): Secret;

    /** The key string of a kind, a scheme name and a body of this form */
    write(kind: number, scheme: SignatureScheme, body: Uint8Array): string {
        const name = utf8ToBytes(scheme);
        if (name.length === 0 || name.length > MAX_NAME_LENGTH) {
            throw new Error(DOES_NOT_FIT);
        }
        const fields = concat(new Uint8Array([kind]), new Uint8Array([this.version]), new Uint8Array([name.length]), name, body);
        return bytesToBase32(concat(fields, checksum(fields)));
    }
}

/**
 * The form, the scheme name and the body of a key string of the kind; throws when the string is not one, is cut
 * off or is changed. forms are all the forms, each with a format version of its own.
 *
 * A string of a format version after the first is one only together with a scheme of that form. Whatever else is
 * wrong with its scheme name, it is refused by its format version: that is the answer of a reader that knows the
 * first version only, and it stays the answer for every string such a reader could be given.
 */
export function openKeyString(text: string, kind: number, what: string, forms: readonly KeyForm[]): { form: KeyForm; scheme: SignatureScheme; body: Uint8Array } {
    let bytes: Uint8Array;
    try {
        bytes = base32ToBytes(text);
    } catch {
        throw new Error(`Not a ${what} string: it must be Base32 in upper case, without padding`);
    }
    // the fixed fields, a name of one byte, the smallest body, and the checksum
    if (bytes.length < KIND_SIZE + VERSION_SIZE + NAME_LENGTH_SIZE + 1 + SMALLEST_BODY_SIZE + CHECKSUM_SIZE) {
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

    // format version: the form of the body
    const version = fields[offset];
    offset += VERSION_SIZE;
    const form = forms.find(candidate => candidate.version === version);
    const unknownVersion = new Error(`Not a ${what} string: unknown format version ${version}`);
    if (!form) {
        throw unknownVersion;
    }

    // scheme name length, scheme name
    const nameLength = fields[offset];
    offset += NAME_LENGTH_SIZE;
    if (nameLength === 0 || offset + nameLength + form.bodyStartSize > fields.length) {
        throw version === FIRST_VERSION ? new Error(`Not a ${what} string: the scheme name does not fit`) : unknownVersion;
    }
    const scheme = bytesToUtf8(fields.subarray(offset, offset + nameLength));
    offset += nameLength;
    if (!(SIGNATURE_SCHEMES as readonly string[]).includes(scheme)) {
        throw version === FIRST_VERSION ? new Error(`Not a ${what} string: unknown signature scheme`) : unknownVersion;
    }
    // the form of the string must be the form of the scheme it names
    if (!form.uses(scheme as SignatureScheme)) {
        throw unknownVersion;
    }

    // the body is everything that is left
    return { form, scheme: scheme as SignatureScheme, body: fields.subarray(offset) };
}
