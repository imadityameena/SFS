// Finding another user to share a file with. Returns only public data:
// name, login, avatar and PUBLIC key. The browser wraps the file key for
// that public key itself.
import express from 'express';
import { db } from '../db.js';
import { requireAuth } from '../middleware/auth.js';

export const usersRouter = express.Router();
usersRouter.use(requireAuth);

// GET /api/users/lookup?login=octocat  (exact match, case-insensitive)
usersRouter.get('/lookup', async (req, res, next) => {
  try {
    const login = String(req.query.login || '').trim().replace(/^@/, '');
    if (!/^[a-zA-Z0-9_-]{1,39}$/.test(login)) {
      return res.status(400).json({ error: 'Enter a GitHub username or dev login name' });
    }
    const users = await db.findUsersByLogin(login);
    res.json(
      users
        .filter((u) => u.id !== req.userId && u.keys)
        .map((u) => ({
          id: u.id,
          name: u.name,
          login: u.login,
          provider: u.id.split(':')[0], // "github" or "dev"
          avatar: u.avatar,
          algorithm: u.keys.algorithm || 'RSA-OAEP-3072',
          publicKey: u.keys.publicKey,
        })),
    );
  } catch (err) {
    next(err);
  }
});
