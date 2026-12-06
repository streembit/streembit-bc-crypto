/**
 * Derivation from a wallet's seed: the private key of the node at a BIP32 path. A provider decides its path
 * and what it uses the 32 bytes for; the coin type of the path comes from the caller.
 */

import { HDKey } from '@scure/bip32';

/** Refuses a coin type, an account index or an address index that is not a non-negative integer */
export function requirePathIndexes(coinType: number, accountIndex: number, addressIndex: number): void {
    for (const value of [coinType, accountIndex, addressIndex]) {
        if (!Number.isInteger(value) || value < 0) {
            throw new Error('Coin type, account index and address index must be non-negative integers');
        }
    }
}

/** The 32-byte private key of the node at a BIP32 path of the seed */
export function privateKeyAtPath(seed: Uint8Array, path: string): Uint8Array {
    const node = HDKey.fromMasterSeed(seed).derive(path);
    if (!node.privateKey) {
        throw new Error(`The node at ${path} has no private key`);
    }
    return node.privateKey;
}
