import assert from 'node:assert/strict';
import test from 'node:test';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hexToBytes, bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { keySchedule, seal } from './entry.js';

// RFC 9180 Appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
// ChaCha20Poly1305, base mode. The KEM differs from ours, but the key schedule
// is the same code with a different kem id, so this pins it to the RFC.
test('key schedule matches RFC 9180 A.2.1', () => {
  const sharedSecret = hexToBytes('0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7');
  const info = hexToBytes('4f6465206f6e2061204772656369616e2055726e');
  const { key, baseNonce } = keySchedule(sharedSecret, info, 0x0020);
  assert.equal(bytesToHex(key), 'ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91');
  assert.equal(bytesToHex(baseNonce), '5c4d98150661b848853b547f');

  // Sequence 0 of A.2.1.1: the nonce is base_nonce, so the AEAD step lines up too.
  const pt = hexToBytes('4265617574792069732074727574682c20747275746820626561757479');
  const aad = hexToBytes('436f756e742d30');
  assert.equal(
    bytesToHex(chacha20poly1305(key, baseNonce, aad).encrypt(pt)),
    '1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28'
  );
});

// Opens the way the TV does: decapsulate enc, same key schedule with the X-Wing
// kem id, single-shot ChaCha20-Poly1305 with empty AAD.
test('seal produces enc || ciphertext that the private key opens', () => {
  const { publicKey, secretKey } = ml_kem768_x25519.keygen();
  assert.equal(publicKey.length, 1216);
  const info = utf8ToBytes('tv-router phonesend v2');
  const msg = utf8ToBytes('[Interface]\nPrivateKey = test\n');
  const sealed = seal(publicKey, info, msg);
  assert.equal(sealed.length, 1120 + msg.length + 16);

  const enc = sealed.subarray(0, 1120);
  const sharedSecret = ml_kem768_x25519.decapsulate(enc, secretKey);
  const { key, baseNonce } = keySchedule(sharedSecret, info, 0x647a);
  assert.deepEqual(chacha20poly1305(key, baseNonce).decrypt(sealed.subarray(1120)), msg);
});

test('seal uses a fresh encapsulation every time', () => {
  const { publicKey } = ml_kem768_x25519.keygen();
  const info = utf8ToBytes('tv-router phonesend v2');
  const a = seal(publicKey, info, new Uint8Array(1));
  const b = seal(publicKey, info, new Uint8Array(1));
  assert.notDeepEqual(a.subarray(0, 1120), b.subarray(0, 1120));
});

test('seal rejects a public key of the wrong length', () => {
  assert.throws(() => seal(new Uint8Array(32), new Uint8Array(0), new Uint8Array(1)));
});
