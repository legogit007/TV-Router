// HPKE base-mode sender (RFC 9180) for the Send-from-phone page, matching the
// TV's Go crypto/hpke suite: X-Wing KEM, HKDF-SHA256, ChaCha20-Poly1305. The
// primitives come from noble; only the key schedule is written here, and the
// RFC's own test vectors check it (hpke.test.js).
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { concatBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';

const KEM_XWING = 0x647a;
const KDF_HKDF_SHA256 = 0x0001;
const AEAD_CHACHA20POLY1305 = 0x0003;
const MODE_BASE = 0x00;
const NK = 32;
const NN = 12;
const ENC_LEN = 1120;
const PUBLIC_KEY_LEN = 1216;

const HPKE_V1 = utf8ToBytes('HPKE-v1');
const EMPTY = new Uint8Array(0);

function i2osp2(n) {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}

// The kem id is a parameter so the RFC's DHKEM vectors can exercise the same
// code the X-Wing suite uses.
export function keySchedule(sharedSecret, info, kemId = KEM_XWING) {
  const suiteId = concatBytes(
    utf8ToBytes('HPKE'),
    i2osp2(kemId),
    i2osp2(KDF_HKDF_SHA256),
    i2osp2(AEAD_CHACHA20POLY1305)
  );
  const labeledExtract = (salt, label, ikm) =>
    extract(sha256, concatBytes(HPKE_V1, suiteId, utf8ToBytes(label), ikm), salt);
  const labeledExpand = (prk, label, ctx, len) =>
    expand(sha256, prk, concatBytes(i2osp2(len), HPKE_V1, suiteId, utf8ToBytes(label), ctx), len);

  // Base mode: no PSK, so psk and psk_id are both empty.
  const pskIdHash = labeledExtract(EMPTY, 'psk_id_hash', EMPTY);
  const infoHash = labeledExtract(EMPTY, 'info_hash', info);
  const context = concatBytes(new Uint8Array([MODE_BASE]), pskIdHash, infoHash);
  const secret = labeledExtract(sharedSecret, 'secret', EMPTY);
  return {
    key: labeledExpand(secret, 'key', context, NK),
    baseNonce: labeledExpand(secret, 'base_nonce', context, NN)
  };
}

// One message per context, so the nonce is base_nonce (sequence 0) and the
// AAD is empty, as the TV's single-shot Open expects. Returns enc || ciphertext.
export function seal(publicKey, info, msg) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_LEN) {
    throw new Error('wrong public key length');
  }
  const { cipherText: enc, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey);
  if (enc.length !== ENC_LEN) throw new Error('unexpected enc length');
  const { key, baseNonce } = keySchedule(sharedSecret, info, KEM_XWING);
  return concatBytes(enc, chacha20poly1305(key, baseNonce).encrypt(msg));
}

const api = Object.freeze({
  seal,
  sha256: (b) => sha256(b),
  sha512: (b) => sha512(b),
  randomBytes: (n) => randomBytes(n)
});

if (typeof window !== 'undefined') window.phoneCrypto = api;
