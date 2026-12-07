// =====================================================================
//  Client-side cryptography (Web Crypto API)
// =====================================================================
//  Everything in this file runs in the user's browser. The server only
//  ever receives the OUTPUTS of these functions, which are encrypted.
//
//  Algorithms used:
//   - AES-256-GCM  : encrypts file contents (fast, and detects tampering)
//   - ECDH P-256 + HKDF-SHA256 + AES-KW : wraps each file's AES key for a
//     user's public key (default for new vaults)
//   - RSA-OAEP 3072 with SHA-256 : the older way to wrap file keys, still
//     supported for vaults created before ECC support
//   - PBKDF2-SHA256 (600,000 rounds) : turns the user's vault passphrase
//     into an AES key that protects the private key
//   - Recovery codes : 100-bit random codes, each one (via HKDF) protects
//     its own copy of the private key
//
//  Hybrid encryption in one picture:
//
//     file ──AES-256-GCM(fileKey)──▶ ciphertext            (stored in S3/B2)
//     fileKey ──wrap(publicKey)──▶ wrappedKey              (stored in DB)
//     privateKey ──AES-GCM(PBKDF2(passphrase))──▶ encryptedPrivateKey (DB)
//     privateKey ──AES-GCM(HKDF(recovery code))──▶ recovery slot      (DB)
//
//  Sharing re-wraps the same fileKey for another user's public key, so the
//  file itself is never re-encrypted and the server never sees the key.
// =====================================================================

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

export const RSA_PARAMS = {
  name: 'RSA-OAEP',
  modulusLength: 3072,
  publicExponent: new Uint8Array([1, 0, 1]), // 65537
  hash: 'SHA-256',
};
const ECDH_PARAMS = { name: 'ECDH', namedCurve: 'P-256' };

// The two supported key types. New vaults use ECDH-P256.
export const ALGORITHMS = {
  'ECDH-P256': {
    label: 'ECDH P-256',
    generate: ECDH_PARAMS,
    import: ECDH_PARAMS,
    pairUsages: ['deriveBits'],
    publicUsages: [],
    privateUsages: ['deriveBits'],
  },
  'RSA-OAEP-3072': {
    label: 'RSA-OAEP 3072',
    generate: RSA_PARAMS,
    import: { name: 'RSA-OAEP', hash: 'SHA-256' },
    pairUsages: ['encrypt', 'decrypt'],
    publicUsages: ['encrypt'],
    privateUsages: ['decrypt'],
  },
};
export const DEFAULT_ALGORITHM = 'ECDH-P256';
const LEGACY_ALGORITHM = 'RSA-OAEP-3072'; // bundles saved before ECC support have no "algorithm"

export const PBKDF2_ITERATIONS = 600_000;
export const RECOVERY_CODE_COUNT = 8;
const AES_KEY_BITS = 256;
const IV_BYTES = 12; // 96-bit IV, the recommended size for GCM
const EC_POINT_BYTES = 65; // uncompressed P-256 public key
const ECDH_WRAP_INFO = enc.encode('sfs/ecdh-p256/file-key-wrap/v1');
const RECOVERY_INFO = enc.encode('sfs/recovery-code/v1');

// ---------- small helpers ----------

export function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  // Process in chunks so large buffers don't overflow the call stack.
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function fromBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// getRandomValues can only fill 65,536 bytes per call, so fill in chunks.
export function randomBytes(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) {
    globalThis.crypto.getRandomValues(out.subarray(i, Math.min(i + 65536, n)));
  }
  return out;
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(new Uint8Array(p), offset);
    offset += p.byteLength;
  }
  return out;
}

function algorithmOf(bundle) {
  const name = bundle.algorithm || LEGACY_ALGORITHM;
  if (!ALGORITHMS[name]) throw new Error(`Unsupported key algorithm: ${name}`);
  return name;
}

// ---------- key pairs ----------

/** Generates a key pair of the given type (extractable, so it can be saved). */
export function generateKeyPair(algorithm = DEFAULT_ALGORITHM) {
  const a = ALGORITHMS[algorithm];
  return subtle.generateKey(a.generate, true, a.pairUsages);
}

/** Imports a user's public key from its base64 SPKI form. */
export function importPublicKey(publicKeyB64, algorithm = LEGACY_ALGORITHM) {
  const a = ALGORITHMS[algorithm];
  return subtle.importKey('spki', fromBase64(publicKeyB64), a.import, true, a.publicUsages);
}

// Re-import as NON-extractable: once unlocked, page scripts can use the
// key but cannot export its raw bytes.
function importPrivateKey(der, algorithm) {
  const a = ALGORITHMS[algorithm];
  return subtle.importKey('pkcs8', der, a.import, false, a.privateUsages);
}

/**
 * A short, human-comparable fingerprint of a public key: the first 16 bytes
 * of SHA-256(SPKI), as 8 groups of 4 hex digits. Two users can read these to
 * each other to make sure the server did not swap a key.
 */
export async function keyFingerprint(publicKeyB64) {
  const hash = new Uint8Array(await subtle.digest('SHA-256', fromBase64(publicKeyB64)));
  const hex = [...hash.slice(0, 16)].map((b) => b.toString(16).padStart(2, '0')).join('');
  return hex.match(/.{4}/g).join(' ');
}

// ---------- passphrase protection of the private key ----------

// Derives an AES key from the passphrase. Same passphrase + same salt
// always gives the same key, so we can unlock again later.
async function deriveKeyFromPassphrase(passphrase, salt, iterations) {
  const baseKey = await subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function protectWithPassphrase(privateKeyDer, passphrase) {
  const salt = randomBytes(16);
  const iv = randomBytes(IV_BYTES);
  const passKey = await deriveKeyFromPassphrase(passphrase, salt, PBKDF2_ITERATIONS);
  const encryptedPrivateKey = await subtle.encrypt({ name: 'AES-GCM', iv }, passKey, privateKeyDer);
  return {
    encryptedPrivateKey: toBase64(encryptedPrivateKey),
    salt: toBase64(salt),
    iv: toBase64(iv),
    iterations: PBKDF2_ITERATIONS,
  };
}

// Returns the private key's PKCS#8 bytes, or throws on a wrong passphrase.
async function openWithPassphrase(bundle, passphrase) {
  const passKey = await deriveKeyFromPassphrase(passphrase, fromBase64(bundle.salt), bundle.iterations);
  try {
    return await subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64(bundle.iv) },
      passKey,
      fromBase64(bundle.encryptedPrivateKey),
    );
  } catch {
    throw new Error('Wrong passphrase');
  }
}

async function liveKeys(bundle, privateKeyDer) {
  const algorithm = algorithmOf(bundle);
  return {
    algorithm,
    publicKeyB64: bundle.publicKey,
    publicKey: await importPublicKey(bundle.publicKey, algorithm),
    privateKey: await importPrivateKey(privateKeyDer, algorithm),
  };
}

// ---------- recovery codes ----------
// A code is 20 characters of Crockford base32 (100 random bits), shown as
// XXXXX-XXXXX-XXXXX-XXXXX. Codes are random, not chosen by people, so a
// fast KDF (HKDF) is enough; PBKDF2's slowness only helps weak secrets.

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const CODE_CHARS = 20;

function newRecoveryCode() {
  // 256 is a multiple of 32, so "byte & 31" is unbiased.
  const chars = [...randomBytes(CODE_CHARS)].map((b) => CROCKFORD[b & 31]).join('');
  return chars.match(/.{5}/g).join('-');
}

/** Normalizes typed input: case, spaces, dashes, and look-alike letters. */
export function normalizeRecoveryCode(input) {
  const s = String(input)
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1');
  if (s.length !== CODE_CHARS || [...s].some((c) => !CROCKFORD.includes(c))) return null;
  return s;
}

async function recoveryKey(code, salt) {
  const base = await subtle.importKey('raw', enc.encode(code), 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: RECOVERY_INFO },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function makeRecoverySlots(privateKeyDer, count) {
  const codes = [];
  const slots = [];
  for (let i = 0; i < count; i++) {
    const code = newRecoveryCode();
    const salt = randomBytes(16);
    const iv = randomBytes(IV_BYTES);
    const key = await recoveryKey(normalizeRecoveryCode(code), salt);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, privateKeyDer);
    codes.push(code);
    slots.push({
      id: toBase64(randomBytes(9)),
      salt: toBase64(salt),
      iv: toBase64(iv),
      encryptedPrivateKey: toBase64(ct),
    });
  }
  return { codes, slots };
}

// ---------- vault setup, unlock and recovery ----------

/**
 * Creates a new key pair, protects the private key with the passphrase and
 * with a set of one-time recovery codes. Returns the bundle to send to the
 * server, the recovery codes to show the user ONCE, and the live keys.
 */
export async function createKeyBundle(
  passphrase,
  { algorithm = DEFAULT_ALGORITHM, recoveryCodes = RECOVERY_CODE_COUNT } = {},
) {
  const keyPair = await generateKeyPair(algorithm);
  const publicKeyDer = await subtle.exportKey('spki', keyPair.publicKey);
  const privateKeyDer = await subtle.exportKey('pkcs8', keyPair.privateKey);

  const { codes, slots } = await makeRecoverySlots(privateKeyDer, recoveryCodes);
  const bundle = {
    algorithm,
    publicKey: toBase64(publicKeyDer),
    ...(await protectWithPassphrase(privateKeyDer, passphrase)),
    recovery: slots,
  };
  return { bundle, recoveryCodes: codes, ...(await liveKeys(bundle, privateKeyDer)) };
}

/**
 * Recovers the private key from the server's bundle using the passphrase.
 * A wrong passphrase makes AES-GCM decryption fail, so we throw.
 */
export async function unlockKeyBundle(bundle, passphrase) {
  return liveKeys(bundle, await openWithPassphrase(bundle, passphrase));
}

/**
 * Unlocks the vault with a recovery code and sets a new passphrase.
 * Returns the live keys, the new passphrase fields to save, and the id of
 * the recovery slot that was used (the server deletes it: one use only).
 */
export async function recoverWithCode(bundle, code, newPassphrase) {
  const normalized = normalizeRecoveryCode(code);
  if (!normalized) throw new Error('A recovery code has 20 letters and digits');
  for (const slot of bundle.recovery || []) {
    let der;
    try {
      const key = await recoveryKey(normalized, fromBase64(slot.salt));
      der = await subtle.decrypt(
        { name: 'AES-GCM', iv: fromBase64(slot.iv) },
        key,
        fromBase64(slot.encryptedPrivateKey),
      );
    } catch {
      continue; // not this slot
    }
    return {
      keys: await liveKeys(bundle, der),
      passphraseUpdate: await protectWithPassphrase(der, newPassphrase),
      usedRecoveryId: slot.id,
    };
  }
  throw new Error('That recovery code is not valid or has already been used');
}

/** Replaces all recovery codes. Needs the passphrase to reach the private key. */
export async function regenerateRecoveryCodes(bundle, passphrase, count = RECOVERY_CODE_COUNT) {
  const der = await openWithPassphrase(bundle, passphrase);
  const { codes, slots } = await makeRecoverySlots(der, count);
  return { recoveryCodes: codes, recovery: slots };
}

// ---------- wrapping file keys for a public key ----------

// ECDH-ES: a fresh ephemeral key pair per wrap. The shared secret goes
// through HKDF (salted with the ephemeral public key) to give an AES-KW key.
async function ecdhKek(privateKey, publicKey, ephemeralRaw, usage) {
  const secret = await subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: ephemeralRaw, info: ECDH_WRAP_INFO },
    base,
    { name: 'AES-KW', length: 256 },
    false,
    [usage],
  );
}

/**
 * Encrypts raw AES key bytes so only the holder of publicKey's private key
 * can read them. ECDH output: ephemeral public key (65 B) || AES-KW (40 B).
 */
export async function wrapFileKey(rawFileKey, publicKey) {
  if (publicKey.algorithm.name === 'RSA-OAEP') {
    return toBase64(await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, rawFileKey));
  }
  const eph = await subtle.generateKey(ECDH_PARAMS, true, ['deriveBits']);
  const ephRaw = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const kek = await ecdhKek(eph.privateKey, publicKey, ephRaw, 'wrapKey');
  const fileKey = await subtle.importKey('raw', rawFileKey, 'AES-GCM', true, ['encrypt']);
  const wrapped = await subtle.wrapKey('raw', fileKey, kek, 'AES-KW');
  return toBase64(concat(ephRaw, wrapped));
}

/** Reverses wrapFileKey. Returns the raw AES key bytes. */
export async function unwrapFileKey(wrappedKeyB64, privateKey) {
  const data = fromBase64(wrappedKeyB64);
  if (privateKey.algorithm.name === 'RSA-OAEP') {
    return new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, data));
  }
  if (data.length !== EC_POINT_BYTES + 40) throw new Error('Wrapped key does not match your key type');
  const ephRaw = data.slice(0, EC_POINT_BYTES);
  const ephPublic = await subtle.importKey('raw', ephRaw, ECDH_PARAMS, false, []);
  const kek = await ecdhKek(privateKey, ephPublic, ephRaw, 'unwrapKey');
  const key = await subtle.unwrapKey(
    'raw',
    data.slice(EC_POINT_BYTES),
    kek,
    'AES-KW',
    'AES-GCM',
    true,
    ['decrypt'],
  );
  return new Uint8Array(await subtle.exportKey('raw', key));
}

async function fileKeyFor(wrappedKeyB64, privateKey) {
  const raw = await unwrapFileKey(wrappedKeyB64, privateKey);
  return subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
}

/**
 * Sharing: opens a file key with the owner's private key and wraps it again
 * for the recipient's public key. The file and its name stay as they are.
 */
export async function rewrapFileKey(wrappedKeyB64, ownPrivateKey, recipientPublicKey) {
  const raw = await unwrapFileKey(wrappedKeyB64, ownPrivateKey);
  return wrapFileKey(raw, recipientPublicKey);
}

// ---------- per-file encryption ----------

async function aesEncrypt(key, data) {
  const iv = randomBytes(IV_BYTES);
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
  return { iv, ciphertext: new Uint8Array(ciphertext) };
}

/**
 * Encrypts one file for upload.
 * @param {ArrayBuffer} fileBytes  the plaintext file contents
 * @param {{name: string, type: string}} meta  file name and MIME type
 * @param {CryptoKey} publicKey  the owner's public key (ECDH or RSA)
 */
export async function encryptFile(fileBytes, meta, publicKey) {
  // 1. Fresh random AES-256 key for this file only.
  const fileKey = await subtle.generateKey({ name: 'AES-GCM', length: AES_KEY_BITS }, true, [
    'encrypt',
    'decrypt',
  ]);

  // 2. Encrypt the contents, and separately the file name/type.
  const content = await aesEncrypt(fileKey, fileBytes);
  const encMeta = await aesEncrypt(fileKey, enc.encode(JSON.stringify(meta)));

  // 3. Wrap the AES key so only the private key can open it.
  const wrappedKey = await wrapFileKey(await subtle.exportKey('raw', fileKey), publicKey);

  return {
    blob: content.ciphertext, // goes to S3
    iv: toBase64(content.iv),
    wrappedKey,
    encryptedMeta: toBase64(encMeta.ciphertext),
    metaIv: toBase64(encMeta.iv),
  };
}

/** Decrypts the file name and type (used to show the file list). */
export async function decryptMetadata(record, privateKey) {
  const fileKey = await fileKeyFor(record.wrappedKey, privateKey);
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(record.metaIv) },
    fileKey,
    fromBase64(record.encryptedMeta),
  );
  return JSON.parse(new TextDecoder().decode(plain));
}

/**
 * Decrypts downloaded ciphertext. Throws if the data was modified in any
 * way, because AES-GCM checks an authentication tag.
 */
export async function decryptFile(record, ciphertext, privateKey) {
  const fileKey = await fileKeyFor(record.wrappedKey, privateKey);
  try {
    return await subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(record.iv) }, fileKey, ciphertext);
  } catch {
    throw new Error('Integrity check failed: the file was modified or corrupted');
  }
}
