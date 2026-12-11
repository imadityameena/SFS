// Run with:  npm test   (from the client folder)
// Uses Node's built-in test runner and Node's Web Crypto, which is the
// same API the browser uses, so this tests the real client code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createKeyBundle,
  unlockKeyBundle,
  recoverWithCode,
  regenerateRecoveryCodes,
  normalizeRecoveryCode,
  encryptFile,
  decryptFile,
  decryptMetadata,
  rewrapFileKey,
  importPublicKey,
  keyFingerprint,
  randomBytes,
  fromBase64,
  toBase64,
  wrapFileKey,
  unwrapFileKey,
} from '../src/crypto/cryptoService.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

const PASS = 'correct horse battery staple';
const alice = await createKeyBundle(PASS); // ECDH P-256 + ML-KEM-768, the default
const bob = await createKeyBundle('bob-pass-123');
const ecc = await createKeyBundle('ecc-pass-123', { algorithm: 'ECDH-P256' });
const legacy = await createKeyBundle('legacy-pass-1', { algorithm: 'RSA-OAEP-3072' });

test('new vaults use the post-quantum hybrid', () => {
  assert.equal(alice.bundle.algorithm, 'ECDH-P256+MLKEM768');
  assert.equal(alice.publicKey.algorithm.name, 'ECDH-P256+MLKEM768');
});

test('file round-trip: decrypt(encrypt(x)) === x', async () => {
  const original = randomBytes(256 * 1024);
  const enc = await encryptFile(original, { name: 'a.bin', type: 'x' }, alice.publicKey);
  const dec = await decryptFile(enc, enc.blob, alice.privateKey);
  assert.deepEqual(new Uint8Array(dec), original);
});

test('legacy RSA vaults still encrypt and decrypt', async () => {
  const original = randomBytes(4096);
  const enc = await encryptFile(original, { name: 'r.bin', type: '' }, legacy.publicKey);
  const { privateKey } = await unlockKeyBundle(legacy.bundle, 'legacy-pass-1');
  assert.deepEqual(new Uint8Array(await decryptFile(enc, enc.blob, privateKey)), original);
});

test('a bundle without "algorithm" is read as RSA (saved before ECC support)', async () => {
  const { algorithm, ...old } = legacy.bundle;
  const keys = await unlockKeyBundle(old, 'legacy-pass-1');
  assert.equal(keys.algorithm, 'RSA-OAEP-3072');
});

test('key and wrapped-key sizes for each key type', async () => {
  const data = new Uint8Array(10);
  const pq = await encryptFile(data, { name: 'x', type: '' }, alice.publicKey);
  const ec = await encryptFile(data, { name: 'x', type: '' }, ecc.publicKey);
  const rsa = await encryptFile(data, { name: 'x', type: '' }, legacy.publicKey);
  assert.equal(fromBase64(pq.wrappedKey).length, 65 + 1088 + 40);
  assert.equal(fromBase64(ec.wrappedKey).length, 105);
  assert.equal(fromBase64(rsa.wrappedKey).length, 384);
  assert.equal(fromBase64(alice.bundle.publicKey).length, 91 + 1184);
  assert.ok(fromBase64(ecc.bundle.publicKey).length < 100);
  assert.ok(fromBase64(legacy.bundle.publicKey).length > 400);
  // Fits the server's limits (wrappedKey 2048, publicKey 4096 base64 chars).
  assert.ok(pq.wrappedKey.length <= 2048 && alice.bundle.publicKey.length <= 4096);
});

test('ECDH-only vaults (before post-quantum support) still work', async () => {
  const original = randomBytes(4096);
  const enc = await encryptFile(original, { name: 'e.bin', type: '' }, ecc.publicKey);
  const { privateKey } = await unlockKeyBundle(ecc.bundle, 'ecc-pass-123');
  assert.deepEqual(new Uint8Array(await decryptFile(enc, enc.blob, privateKey)), original);
});

test('hybrid wrap really depends on ML-KEM, not only on ECDH', async () => {
  // Swap in a different ML-KEM public key while keeping Alice's ECDH half:
  // Alice's private key must no longer open the result.
  const pub = fromBase64(alice.bundle.publicKey);
  const { publicKey: otherKem } = ml_kem768.keygen(randomBytes(64));
  pub.set(otherKem, 91);
  const mixed = await importPublicKey(toBase64(pub), 'ECDH-P256+MLKEM768');
  const wrapped = await wrapFileKey(randomBytes(32), mixed);
  await assert.rejects(unwrapFileKey(wrapped, alice.privateKey));
});

test('hybrid wrap rejects a tampered ECDH part or ML-KEM ciphertext', async () => {
  const wrapped = fromBase64(await wrapFileKey(randomBytes(32), alice.publicKey));
  for (const index of [64, 65 + 500]) {
    const bad = wrapped.slice();
    bad[index] ^= 1;
    await assert.rejects(unwrapFileKey(toBase64(bad), alice.privateKey));
  }
});

test('a key type mismatch is reported clearly', async () => {
  const forEcc = await wrapFileKey(randomBytes(32), ecc.publicKey);
  await assert.rejects(unwrapFileKey(forEcc, alice.privateKey), /does not match your key type/);
});

test('ciphertext does not contain the plaintext', async () => {
  const text = new TextEncoder().encode('TOP SECRET exam answers '.repeat(50));
  const enc = await encryptFile(text, { name: 's.txt', type: 'text/plain' }, alice.publicKey);
  const asString = new TextDecoder('latin1').decode(enc.blob);
  assert.ok(!asString.includes('TOP SECRET'));
});

test('file name is encrypted and recoverable', async () => {
  const enc = await encryptFile(new Uint8Array([1]), { name: 'salary.pdf', type: 'application/pdf' }, alice.publicKey);
  assert.ok(!atob(enc.encryptedMeta).includes('salary'));
  assert.deepEqual(await decryptMetadata(enc, alice.privateKey), {
    name: 'salary.pdf',
    type: 'application/pdf',
  });
});

test('every upload uses a fresh key and IV', async () => {
  const data = new Uint8Array(100);
  const a = await encryptFile(data, { name: 'x', type: '' }, alice.publicKey);
  const b = await encryptFile(data, { name: 'x', type: '' }, alice.publicKey);
  assert.notEqual(a.wrappedKey, b.wrappedKey);
  assert.notEqual(a.iv, b.iv);
  assert.notDeepEqual(a.blob, b.blob);
});

test('tampered ciphertext is rejected (AES-GCM integrity)', async () => {
  const enc = await encryptFile(randomBytes(1024), { name: 'x', type: '' }, alice.publicKey);
  const tampered = enc.blob.slice();
  tampered[10] ^= 0xff; // flip bits in one byte
  await assert.rejects(decryptFile(enc, tampered, alice.privateKey), /Integrity check failed/);
});

test('tampered wrapped key is rejected', async () => {
  const enc = await encryptFile(randomBytes(64), { name: 'x', type: '' }, alice.publicKey);
  const bytes = fromBase64(enc.wrappedKey);
  bytes[bytes.length - 1] ^= 1;
  const bad = { ...enc, wrappedKey: btoa(String.fromCharCode(...bytes)) };
  await assert.rejects(decryptFile(bad, enc.blob, alice.privateKey));
});

test('key bundle unlocks with the right passphrase', async () => {
  const { privateKey } = await unlockKeyBundle(alice.bundle, PASS);
  const enc = await encryptFile(new Uint8Array([7, 7, 7]), { name: 'x', type: '' }, alice.publicKey);
  const dec = await decryptFile(enc, enc.blob, privateKey);
  assert.deepEqual(new Uint8Array(dec), new Uint8Array([7, 7, 7]));
});

test('key bundle does NOT unlock with a wrong passphrase', async () => {
  await assert.rejects(unlockKeyBundle(alice.bundle, 'wrong passphrase'), /Wrong passphrase/);
});

test("another user's private key cannot decrypt Alice's file", async () => {
  const enc = await encryptFile(randomBytes(64), { name: 'x', type: '' }, alice.publicKey);
  await assert.rejects(decryptFile(enc, enc.blob, bob.privateKey));
});

test('unlocked private key is not extractable', async () => {
  assert.equal(alice.privateKey.extractable, false);
  assert.equal((await unlockKeyBundle(alice.bundle, PASS)).privateKey.extractable, false);
});

// ---------- sharing ----------

test('sharing: Bob can decrypt a file key re-wrapped for him', async () => {
  const original = randomBytes(2048);
  const enc = await encryptFile(original, { name: 'shared.txt', type: 'text/plain' }, alice.publicKey);
  const bobPublic = await importPublicKey(bob.bundle.publicKey, bob.bundle.algorithm);
  const forBob = { ...enc, wrappedKey: await rewrapFileKey(enc.wrappedKey, alice.privateKey, bobPublic) };

  assert.deepEqual(new Uint8Array(await decryptFile(forBob, enc.blob, bob.privateKey)), original);
  assert.equal((await decryptMetadata(forBob, bob.privateKey)).name, 'shared.txt');
  // ...and the share is useless to anyone else, including Alice's key.
  await assert.rejects(decryptFile(forBob, enc.blob, alice.privateKey));
});

test('sharing works between every pair of key types', async () => {
  const users = [alice, ecc, legacy];
  for (const from of users) {
    const original = randomBytes(512);
    const enc = await encryptFile(original, { name: 'x', type: '' }, from.publicKey);
    for (const to of users) {
      if (to === from) continue;
      const theirKey = await importPublicKey(to.bundle.publicKey, to.bundle.algorithm);
      const shared = { ...enc, wrappedKey: await rewrapFileKey(enc.wrappedKey, from.privateKey, theirKey) };
      assert.deepEqual(
        new Uint8Array(await decryptFile(shared, enc.blob, to.privateKey)),
        original,
        `${from.bundle.algorithm} -> ${to.bundle.algorithm}`,
      );
    }
  }
});

test('fingerprints are stable and differ between users', async () => {
  const a1 = await keyFingerprint(alice.bundle.publicKey);
  assert.equal(a1, await keyFingerprint(alice.bundle.publicKey));
  assert.notEqual(a1, await keyFingerprint(bob.bundle.publicKey));
  assert.match(a1, /^([0-9a-f]{4} ){7}[0-9a-f]{4}$/);
});

// ---------- recovery codes ----------

test('vault creation makes 8 distinct recovery codes', () => {
  assert.equal(alice.recoveryCodes.length, 8);
  assert.equal(alice.bundle.recovery.length, 8);
  assert.equal(new Set(alice.recoveryCodes).size, 8);
  for (const c of alice.recoveryCodes) assert.match(c, /^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}$/);
});

test('a recovery code unlocks the vault and sets a new passphrase', async () => {
  const code = alice.recoveryCodes[3];
  const r = await recoverWithCode(alice.bundle, code, 'brand new passphrase');
  assert.equal(r.usedRecoveryId, alice.bundle.recovery[3].id);

  // The new passphrase opens the same private key.
  const updated = { ...alice.bundle, ...r.passphraseUpdate };
  const { privateKey } = await unlockKeyBundle(updated, 'brand new passphrase');
  const enc = await encryptFile(new Uint8Array([4, 2]), { name: 'x', type: '' }, alice.publicKey);
  assert.deepEqual(new Uint8Array(await decryptFile(enc, enc.blob, privateKey)), new Uint8Array([4, 2]));
  assert.deepEqual(new Uint8Array(await decryptFile(enc, enc.blob, r.keys.privateKey)), new Uint8Array([4, 2]));
});

test('recovery codes are forgiving about case, spaces and look-alike letters', async () => {
  const code = alice.recoveryCodes[0];
  const typed = code.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o').replace(/1/g, 'l');
  assert.equal(normalizeRecoveryCode(typed), code.replace(/-/g, ''));
  await recoverWithCode(alice.bundle, typed, 'another passphrase');
});

test('a wrong or used recovery code is rejected', async () => {
  await assert.rejects(recoverWithCode(alice.bundle, 'AAAAA-AAAAA-AAAAA-AAAAA', 'x'), /not valid/);
  await assert.rejects(recoverWithCode(alice.bundle, 'too-short', 'x'), /20 letters/);
  await assert.rejects(recoverWithCode(alice.bundle, bob.recoveryCodes[0], 'x'), /not valid/);
  const remaining = { ...alice.bundle, recovery: alice.bundle.recovery.filter((_, i) => i !== 5) };
  await assert.rejects(recoverWithCode(remaining, alice.recoveryCodes[5], 'x'), /not valid/);
});

test('regenerating recovery codes replaces the old ones', async () => {
  const { recoveryCodes, recovery } = await regenerateRecoveryCodes(alice.bundle, PASS);
  const updated = { ...alice.bundle, recovery };
  await recoverWithCode(updated, recoveryCodes[0], 'new-pass-123');
  await assert.rejects(recoverWithCode(updated, alice.recoveryCodes[0], 'x'), /not valid/);
  await assert.rejects(regenerateRecoveryCodes(alice.bundle, 'wrong'), /Wrong passphrase/);
});
