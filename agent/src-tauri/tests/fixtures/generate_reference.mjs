// One-shot fixture generator. Run with `node generate_reference.mjs > uak_derive_reference.json`
// from this directory. Captures the WebCrypto-computed (sk0, sk2, ss_bits)
// for a fixed UAK private + peer public + salts so the Rust derive_handler
// can assert byte-equality.
//
// Requires Node 19+ for crypto.subtle X25519 support.

import { webcrypto } from 'node:crypto';
const { subtle } = webcrypto;

const uakPrivateRaw = Buffer.from(
  '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
  'hex'
);
const peerPublicRaw = Buffer.from(
  'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
  'hex'
);
const salt0 = Buffer.alloc(32, 0x00);
const salt1 = Buffer.alloc(32, 0x01);

// PKCS#8 wrapping for raw X25519 private key (RFC 8410).
async function importX25519Private(raw) {
  const pkcs8Header = Buffer.from('302e020100300506032b656e04220420', 'hex');
  const pkcs8 = Buffer.concat([pkcs8Header, raw]);
  return subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, false, ['deriveBits']);
}
// SPKI wrapping for raw X25519 public key (RFC 8410).
async function importX25519Public(raw) {
  const spkiHeader = Buffer.from('302a300506032b656e032100', 'hex');
  const spki = Buffer.concat([spkiHeader, raw]);
  return subtle.importKey('spki', spki, { name: 'X25519' }, false, []);
}

const priv = await importX25519Private(uakPrivateRaw);
const pub = await importX25519Public(peerPublicRaw);
const ss = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));

async function hkdfSha256(ikm, salt, info, len) {
  const ikmKey = await subtle.importKey('raw', ikm, { name: 'HKDF' }, false, ['deriveBits']);
  return new Uint8Array(
    await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info: Buffer.from(info, 'utf8') },
      ikmKey,
      len * 8
    )
  );
}

const sk0 = await hkdfSha256(ss, salt0, 'Symmetrickey0', 32);
const sk2 = await hkdfSha256(ss, salt1, 'Symmetrickey2', 32);

console.log(
  JSON.stringify(
    {
      uak_private_hex: uakPrivateRaw.toString('hex'),
      peer_public_hex: peerPublicRaw.toString('hex'),
      salt0_hex: salt0.toString('hex'),
      salt1_hex: salt1.toString('hex'),
      ss_bits_hex: Buffer.from(ss).toString('hex'),
      sk0_hex: Buffer.from(sk0).toString('hex'),
      sk2_hex: Buffer.from(sk2).toString('hex'),
    },
    null,
    2
  )
);
