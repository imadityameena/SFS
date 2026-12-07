// Database layer with two interchangeable drivers:
//   json  – a small JSON file on local disk (development)
//   mongo – MongoDB, e.g. a free MongoDB Atlas cluster (deployment)
//
// Note what is stored: only public keys, *encrypted* private keys, *encrypted*
// AES keys (one per owner, plus one per share) and *encrypted* file names.
// Nothing here can be used to read a file.
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';

function jsonDb() {
  const DB_FILE = path.join(config.dataDir, 'db.json');
  fs.mkdirSync(config.dataDir, { recursive: true });

  let state = { users: {}, files: {}, shares: {} };
  if (fs.existsSync(DB_FILE)) {
    state = { ...state, ...JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) };
  }
  const shareId = (fileId, recipientId) => `${fileId}|${recipientId}`;

  function save() {
    // Write to a temp file then rename, so a crash can't leave half a file.
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
    fs.renameSync(tmp, DB_FILE);
  }

  return {
    async getUser(id) {
      return state.users[id] || null;
    },
    async upsertUser(user) {
      state.users[user.id] = { ...state.users[user.id], ...user };
      save();
      return state.users[user.id];
    },
    async listFiles(ownerId) {
      return Object.values(state.files)
        .filter((f) => f.ownerId === ownerId)
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    },
    async getFile(id) {
      return state.files[id] || null;
    },
    async addFile(file) {
      state.files[file.id] = file;
      save();
      return file;
    },
    async deleteFile(id) {
      delete state.files[id];
      save();
    },

    async findUsersByLogin(login) {
      const key = login.toLowerCase();
      return Object.values(state.users).filter((u) => u.loginKey === key);
    },

    // A share gives one recipient their own wrapped copy of a file's key.
    async putShare(share) {
      state.shares[shareId(share.fileId, share.recipientId)] = share;
      save();
      return share;
    },
    async getShare(fileId, recipientId) {
      return state.shares[shareId(fileId, recipientId)] || null;
    },
    async listSharesForFile(fileId) {
      return Object.values(state.shares).filter((s) => s.fileId === fileId);
    },
    async listSharesByOwner(ownerId) {
      return Object.values(state.shares).filter((s) => s.ownerId === ownerId);
    },
    async listSharesForRecipient(recipientId) {
      return Object.values(state.shares).filter((s) => s.recipientId === recipientId);
    },
    async deleteShare(fileId, recipientId) {
      delete state.shares[shareId(fileId, recipientId)];
      save();
    },
    async deleteSharesForFile(fileId) {
      for (const [id, s] of Object.entries(state.shares)) {
        if (s.fileId === fileId) delete state.shares[id];
      }
      save();
    },
  };
}

async function mongoDb() {
  const { getMongoDb } = await import('./mongo.js');
  const database = await getMongoDb();
  const users = database.collection('users');
  const files = database.collection('files');
  const shares = database.collection('shares');
  await files.createIndex({ ownerId: 1, createdAt: -1 });
  await users.createIndex({ loginKey: 1 });
  await shares.createIndex({ fileId: 1 });
  await shares.createIndex({ ownerId: 1 });
  await shares.createIndex({ recipientId: 1 });
  const shareId = (fileId, recipientId) => `${fileId}|${recipientId}`;

  // Our records use "id"; MongoDB uses "_id". Store both, return only "id".
  const clean = (doc) => {
    if (!doc) return null;
    const { _id, ...rest } = doc;
    return rest;
  };

  return {
    async getUser(id) {
      return clean(await users.findOne({ _id: id }));
    },
    async upsertUser(user) {
      const doc = await users.findOneAndUpdate(
        { _id: user.id },
        { $set: user },
        { upsert: true, returnDocument: 'after' },
      );
      return clean(doc);
    },
    async listFiles(ownerId) {
      const docs = await files.find({ ownerId }).sort({ createdAt: -1 }).toArray();
      return docs.map(clean);
    },
    async getFile(id) {
      return clean(await files.findOne({ _id: id }));
    },
    async addFile(file) {
      await files.insertOne({ _id: file.id, ...file });
      return file;
    },
    async deleteFile(id) {
      await files.deleteOne({ _id: id });
    },

    async findUsersByLogin(login) {
      const docs = await users.find({ loginKey: login.toLowerCase() }).toArray();
      return docs.map(clean);
    },

    async putShare(share) {
      const _id = shareId(share.fileId, share.recipientId);
      await shares.replaceOne({ _id }, { _id, ...share }, { upsert: true });
      return share;
    },
    async getShare(fileId, recipientId) {
      return clean(await shares.findOne({ _id: shareId(fileId, recipientId) }));
    },
    async listSharesForFile(fileId) {
      return (await shares.find({ fileId }).toArray()).map(clean);
    },
    async listSharesByOwner(ownerId) {
      return (await shares.find({ ownerId }).toArray()).map(clean);
    },
    async listSharesForRecipient(recipientId) {
      return (await shares.find({ recipientId }).toArray()).map(clean);
    },
    async deleteShare(fileId, recipientId) {
      await shares.deleteOne({ _id: shareId(fileId, recipientId) });
    },
    async deleteSharesForFile(fileId) {
      await shares.deleteMany({ fileId });
    },
  };
}

export const db = config.dbDriver === 'mongo' ? await mongoDb() : jsonDb();

console.log(`Database driver: ${config.dbDriver}`);
