// Upload / list / download / delete / share of ENCRYPTED files.
// Everything the server receives here is already encrypted by the browser:
//   blob          -> file bytes encrypted with AES-256-GCM
//   wrappedKey    -> the AES key, wrapped for the owner's public key
//   encryptedMeta -> file name + type, encrypted with the same AES key
//
// Sharing: the owner's browser unwraps the AES key and wraps it again for
// the recipient's public key. The server stores that as a "share" and gives
// the recipient their own wrappedKey. The blob is not copied or re-encrypted.
import crypto from 'node:crypto';
import express from 'express';
import multer from 'multer';
import { config } from '../config.js';
import { db } from '../db.js';
import { storage } from '../storage/index.js';
import { requireAuth } from '../middleware/auth.js';

export const filesRouter = express.Router();
filesRouter.use(requireAuth);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: config.maxFileBytes, files: 1 },
});

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
function isB64(value, maxLen) {
  return typeof value === 'string' && value.length <= maxLen && BASE64.test(value);
}

function notFound(res) {
  res.status(404).json({ error: 'File not found' });
  return null;
}

// Only the owner may change, share or delete a file.
async function findOwnFile(req, res) {
  const file = await db.getFile(req.params.id);
  if (!file || file.ownerId !== req.userId) return notFound(res);
  return file;
}

// The owner, or a user the file was shared with, may download it.
async function findReadableFile(req, res) {
  const file = await db.getFile(req.params.id);
  if (!file) return notFound(res);
  if (file.ownerId === req.userId) return file;
  if (await db.getShare(file.id, req.userId)) return file;
  return notFound(res);
}

function publicView(file) {
  const { storageKey, ownerId, ...rest } = file;
  return rest;
}

const person = (u, id) => ({ id, name: u?.name || id, login: u?.login || null, avatar: u?.avatar || null });

filesRouter.get('/', async (req, res, next) => {
  try {
    const [own, sharedOut, sharedIn] = await Promise.all([
      db.listFiles(req.userId),
      db.listSharesByOwner(req.userId),
      db.listSharesForRecipient(req.userId),
    ]);

    const shareCount = {};
    for (const s of sharedOut) shareCount[s.fileId] = (shareCount[s.fileId] || 0) + 1;
    const mine = own.map((f) => ({ ...publicView(f), owned: true, shareCount: shareCount[f.id] || 0 }));

    // Files shared with me: same record, but with MY wrapped copy of the key.
    const owners = {};
    const theirs = [];
    for (const s of sharedIn) {
      const file = await db.getFile(s.fileId);
      if (!file) continue;
      owners[file.ownerId] ??= await db.getUser(file.ownerId);
      theirs.push({
        ...publicView(file),
        wrappedKey: s.wrappedKey,
        owned: false,
        sharedBy: person(owners[file.ownerId], file.ownerId),
        sharedAt: s.createdAt,
      });
    }
    res.json([...mine, ...theirs]);
  } catch (err) {
    next(err);
  }
});

filesRouter.post('/', upload.single('blob'), async (req, res, next) => {
  try {
    const { wrappedKey, iv, encryptedMeta, metaIv } = req.body;
    if (!req.file) return res.status(400).json({ error: 'Missing encrypted blob' });
    if (
      !isB64(wrappedKey, 2048) ||
      !isB64(iv, 32) ||
      !isB64(encryptedMeta, 4096) ||
      !isB64(metaIv, 32)
    ) {
      return res.status(400).json({ error: 'Invalid encryption fields' });
    }

    const id = crypto.randomUUID();
    // Server-generated object key, e.g. users/github_123/<uuid>.bin
    const storageKey = `users/${req.userId.replace(/[^a-zA-Z0-9]/g, '_')}/${id}.bin`;
    await storage.put(storageKey, req.file.buffer);

    const record = await db.addFile({
      id,
      ownerId: req.userId,
      storageKey,
      size: req.file.size, // ciphertext size (plaintext + 16-byte GCM tag)
      wrappedKey,
      iv,
      encryptedMeta,
      metaIv,
      createdAt: new Date().toISOString(),
    });
    res.status(201).json({ ...publicView(record), owned: true, shareCount: 0 });
  } catch (err) {
    next(err);
  }
});

// Returns the raw ciphertext. The browser decrypts it.
filesRouter.get('/:id/blob', async (req, res, next) => {
  try {
    const file = await findReadableFile(req, res);
    if (!file) return;
    const buffer = await storage.get(file.storageKey);
    res.set('Content-Type', 'application/octet-stream');
    res.send(buffer);
  } catch (err) {
    next(err);
  }
});

filesRouter.delete('/:id', async (req, res, next) => {
  try {
    const file = await findOwnFile(req, res);
    if (!file) return;
    await storage.remove(file.storageKey);
    await db.deleteSharesForFile(file.id);
    await db.deleteFile(file.id);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ---------- sharing ----------

// Who the owner has shared this file with.
filesRouter.get('/:id/shares', async (req, res, next) => {
  try {
    const file = await findOwnFile(req, res);
    if (!file) return;
    const shares = await db.listSharesForFile(file.id);
    const out = [];
    for (const s of shares) {
      out.push({ ...person(await db.getUser(s.recipientId), s.recipientId), sharedAt: s.createdAt });
    }
    res.json(out);
  } catch (err) {
    next(err);
  }
});

// Share a file: body { recipientId, wrappedKey } where wrappedKey is the
// file key wrapped (in the owner's browser) for the recipient's public key.
filesRouter.post('/:id/shares', express.json({ limit: '16kb' }), async (req, res, next) => {
  try {
    const file = await findOwnFile(req, res);
    if (!file) return;
    const { recipientId, wrappedKey } = req.body || {};
    if (typeof recipientId !== 'string' || !isB64(wrappedKey, 2048)) {
      return res.status(400).json({ error: 'Invalid share' });
    }
    if (recipientId === req.userId) {
      return res.status(400).json({ error: 'You already own this file' });
    }
    const recipient = await db.getUser(recipientId);
    if (!recipient?.keys) {
      return res.status(404).json({ error: 'That user has not set up a vault yet' });
    }
    const share = await db.putShare({
      fileId: file.id,
      ownerId: req.userId,
      recipientId,
      wrappedKey,
      createdAt: new Date().toISOString(),
    });
    res.status(201).json({ ...person(recipient, recipientId), sharedAt: share.createdAt });
  } catch (err) {
    next(err);
  }
});

// Revoke a share (owner), or remove a file shared with me (recipient).
filesRouter.delete('/:id/shares/:recipientId', async (req, res, next) => {
  try {
    const file = await db.getFile(req.params.id);
    const { recipientId } = req.params;
    const allowed = file && (file.ownerId === req.userId || recipientId === req.userId);
    if (!allowed || !(await db.getShare(file.id, recipientId))) return notFound(res);
    await db.deleteShare(file.id, recipientId);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});
