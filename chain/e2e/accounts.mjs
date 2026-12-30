// Murimaru accounts in JavaScript, the same as `mr-account`: Ed25519 and ML-DSA-44 together, derived
// from a 32-byte seed. Polkadot.js cannot sign like that, so the signer is given to it here.

import { sha3_256 } from '@noble/hashes/sha3';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { blake2AsU8a, ed25519PairFromSeed, ed25519Sign, encodeAddress } from '@polkadot/util-crypto';
import { stringToU8a, u8aConcat, u8aToHex } from '@polkadot/util';

const derive = (domain, seed) => sha3_256(u8aConcat(stringToU8a(domain), seed));

export function fromSeed(seed) {
  const classic = ed25519PairFromSeed(derive('murimaru-account-ed25519-v1', seed));
  const pq = ml_dsa44.keygen(derive('murimaru-account-ml-dsa-v1', seed));
  const id = sha3_256(u8aConcat(stringToU8a('murimaru-account-v1'), classic.publicKey, pq.publicKey));
  return {
    id,
    // Polkadot.js needs the account in SS58 to ask for its transaction number.
    address: encodeAddress(id, 42),
    // The signature as the chain expects it: scheme 0, Ed25519 key, ML-DSA key, Ed25519 signature and
    // ML-DSA signature, in a single list of bytes.
    sign: (msg) => u8aConcat(new Uint8Array([0]), classic.publicKey, pq.publicKey, ed25519Sign(msg, classic),
      ml_dsa44.sign(msg, pq.secretKey)),
  };
}

/** Development account (`Alice`, `Bob`…), the same as `Keypair::dev` in Rust. */
export const dev = (name) => fromSeed(derive('murimaru-dev-account-v1', stringToU8a(name)));

/** Signer for `tx.signAndSend(account.address, { signer })`. */
export const signerFor = (api, account) => ({
  signPayload: async (payload) => {
    let msg = api.registry.createType('ExtrinsicPayload', payload, { version: payload.version }).toU8a({ method: true });
    if (msg.length > 256) msg = blake2AsU8a(msg); // like Substrate: long messages are signed by their hash
    // Polkadot.js adds the length to the list of bytes.
    return { id: 1, signature: u8aToHex(account.sign(msg)) };
  },
});
