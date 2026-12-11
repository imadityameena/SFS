// Stores each user's key pair. The private key arrives already encrypted
// (wrapped) by the browser, once with a key derived from the user's vault
// passphrase and once per recovery code, so the server can store it but
// never use it. Neither the passphrase nor the recovery codes reach the server.
import express from 'express';
import { db } from '../db.js';
import { requireAuth } from '../middleware/auth.js';

export const keysRouter = express.Router();
keysRouter.use(requireAuth);

const ALGORITHMS = ['ECDH-P256+MLKEM768', 'ECDH-P256', 'RSA-OAEP-3072'];
const MAX_RECOVERY_CODES = 16;

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
function isB64(value, maxLen) {
  return typeof value === 'string' && value.length <= maxLen && BASE64.test(value);
}

// The passphrase-protected copy of the private key.
function passphraseFields(body) {
  const { encryptedPrivateKey, salt, iv, iterations } = body || {};
  if (
    !isB64(encryptedPrivateKey, 8192) ||
    !isB64(salt, 64) ||
    !isB64(iv, 64) ||
    !Number.isInteger(iterations) ||
    iterations < 100000
  ) {
    return null;
  }
  return { encryptedPrivateKey, salt, iv, iterations };
}

// One copy of the private key per recovery code.
function recoverySlots(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_RECOVERY_CODES) return null;
  const slots = value.map(({ id, salt, iv, encryptedPrivateKey } = {}) =>
    isB64(id, 24) && isB64(salt, 64) && isB64(iv, 64) && isB64(encryptedPrivateKey, 8192)
      ? { id, salt, iv, encryptedPrivateKey }
      : null,
  );
  if (slots.includes(null) || new Set(slots.map((s) => s.id)).size !== slots.length) return null;
  return slots;
}

async function currentKeys(req, res) {
  const user = await db.getUser(req.userId);
  if (!user?.keys) {
    res.status(404).json({ error: 'No keys yet' });
    return null;
  }
  return user.keys;
}

keysRouter.get('/', async (req, res, next) => {
  try {
    const keys = await currentKeys(req, res);
    if (keys) res.json({ algorithm: 'RSA-OAEP-3072', recovery: [], ...keys });
  } catch (err) {
    next(err);
  }
});

keysRouter.post('/', express.json({ limit: '128kb' }), async (req, res, next) => {
  try {
    const user = await db.getUser(req.userId);
    if (!user) return res.status(404).json({ error: 'User not found' });
    if (user.keys) {
      // Replacing keys would make every existing file unreadable.
      return res.status(409).json({ error: 'Keys already exist for this user' });
    }

    const { publicKey, algorithm = 'RSA-OAEP-3072' } = req.body || {};
    const passphrase = passphraseFields(req.body);
    const recovery = recoverySlots(req.body?.recovery);
    if (!isB64(publicKey, 4096) || !ALGORITHMS.includes(algorithm) || !passphrase || !recovery) {
      return res.status(400).json({ error: 'Invalid key bundle' });
    }

    await db.upsertUser({
      id: user.id,
      keys: { algorithm, publicKey, ...passphrase, recovery },
    });
    res.status(201).json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// Sets a new passphrase-protected copy of the SAME private key, after the
// browser unlocked it with a recovery code. That code's slot is deleted, so
// each code works once. The public key cannot change here.
keysRouter.put('/passphrase', express.json({ limit: '64kb' }), async (req, res, next) => {
  try {
    const keys = await currentKeys(req, res);
    if (!keys) return;
    const passphrase = passphraseFields(req.body);
    const { usedRecoveryId } = req.body || {};
    if (!passphrase || (usedRecoveryId !== undefined && !isB64(usedRecoveryId, 24))) {
      return res.status(400).json({ error: 'Invalid passphrase update' });
    }
    const recovery = (keys.recovery || []).filter((s) => s.id !== usedRecoveryId);
    await db.upsertUser({ id: req.userId, keys: { ...keys, ...passphrase, recovery } });
    res.json({ ok: true, recoveryCodesLeft: recovery.length });
  } catch (err) {
    next(err);
  }
});

// Replaces all recovery codes with a new set.
keysRouter.put('/recovery', express.json({ limit: '128kb' }), async (req, res, next) => {
  try {
    const keys = await currentKeys(req, res);
    if (!keys) return;
    const recovery = recoverySlots(req.body?.recovery);
    if (!recovery || recovery.length === 0) {
      return res.status(400).json({ error: 'Invalid recovery codes' });
    }
    await db.upsertUser({ id: req.userId, keys: { ...keys, recovery } });
    res.json({ ok: true, recoveryCodesLeft: recovery.length });
  } catch (err) {
    next(err);
  }
});
