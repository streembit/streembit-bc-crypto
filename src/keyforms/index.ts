/**
 * The key strings: a key written as the one string a person handles, and read back. The string carries its
 * scheme, so these are functions of the package and not of a provider.
 *
 * The fields every key string has are in KeyForm (./keyform). The body between them has a form, named by the
 * format version of the string; each form is a class of its own:
 *
 *   format version 1     SingleKeyForm (./single)     one public key or one secret, as one run of bytes
 *
 * Writing uses the form of the key's scheme. Reading takes the form from the format version of the string.
 */

import type { SignatureScheme, PublicKey, Secret } from '../types';
import { KeyForm, KIND_PUBLIC_KEY, KIND_SECRET, openKeyString } from './keyform';
import { SingleKeyForm } from './single';

const single = new SingleKeyForm();

/** Every form, each with a format version of its own */
const forms: readonly KeyForm[] = [single];

/** The form of a format version, or nothing when no form has that version */
function formOfVersion(version: number): KeyForm | undefined {
    return forms.find(form => form.version === version);
}

/** The form in which the keys of a scheme are written. Every scheme the package implements has one public key and one secret. */
function formOfScheme(_scheme: SignatureScheme): KeyForm {
    return single;
}

/** The public key as the one string a person handles; it begins with 'P' */
export function encodePublicKey(key: PublicKey): string {
    const form = formOfScheme(key.scheme);
    return form.write(KIND_PUBLIC_KEY, key.scheme, form.publicKeyBody(key));
}

/** The public key of its string. Throws when the string is not a public key string, is cut off or changed, or its scheme is not implemented. */
export function decodePublicKey(text: string): PublicKey {
    const { form, scheme, body } = openKeyString(text, KIND_PUBLIC_KEY, 'public key', formOfVersion);
    return form.publicKeyOf(scheme, body, 'public key');
}

/** The secret as the one string a person keeps; it begins with 'S' */
export function encodeSecret(secret: Secret): string {
    const form = formOfScheme(secret.scheme);
    return form.write(KIND_SECRET, secret.scheme, form.secretBody(secret));
}

/** The secret of its string. Throws when the string is not a secret string, is cut off or changed, or its scheme is not implemented. */
export function decodeSecret(text: string): Secret {
    const { form, scheme, body } = openKeyString(text, KIND_SECRET, 'secret', formOfVersion);
    return form.secretOf(scheme, body, 'secret');
}
