# SFS — Secure File Storage with End-to-End Encryption

A cloud storage app where files are encrypted **in the browser** before upload.
The server (and AWS S3) only ever store ciphertext, so not even the server
operator can read your files (zero-knowledge design).

- **File encryption:** AES-256-GCM, a fresh random key per file
- **Key exchange (post-quantum hybrid):** each file key is wrapped for the user's ECDH P-256 + ML-KEM-768 public key.
  An ephemeral ECDH secret and an ML-KEM-768 (NIST FIPS 203) shared secret both go into HKDF-SHA256, which gives
  the AES-KW key, so a file key stays safe unless both ECDH and ML-KEM are broken. ML-KEM comes from the audited
  [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) library.
  Older vaults keep using ECDH P-256 alone or RSA-OAEP 3072, and all three kinds can share with each other.
- **Private key protection:** encrypted with a key derived from the user's vault passphrase (PBKDF2-SHA256, 600,000 rounds)
- **Recovery codes:** 8 one-time codes made in the browser; each protects its own copy of the private key, so a
  forgotten passphrase can be reset without the server ever being able to do it
- **Sharing:** the owner's browser unwraps a file key and wraps it again for the recipient's public key.
  The file is not copied or re-encrypted, and the server never sees the key. Key fingerprints let users check
  that the server did not swap a public key.
- **Login:** OAuth2 (GitHub) → server issues a JWT for API calls
- **Storage:** Backblaze B2 (or AWS S3 / any S3-compatible service, or MongoDB GridFS), or local disk for testing
- **Database:** MongoDB Atlas when deployed, a JSON file for local testing
- **Hosting:** Render (free), one service for the website and the API
- **Stack:** React + Vite (frontend), Node.js + Express (backend), Web Crypto API

## Project structure

```
secure-file-storage/
├── client/                      React frontend
│   ├── src/crypto/cryptoService.js   ← all encryption/decryption logic
│   ├── src/api/client.js             fetch wrapper (adds the JWT)
│   ├── src/pages/Login.jsx           OAuth / dev login
│   ├── src/pages/Vault.jsx           create, unlock or recover the key pair
│   ├── src/pages/Files.jsx           upload, list, download, share, delete
│   ├── src/pages/Security.jsx        key fingerprint, new recovery codes
│   ├── src/pages/Benchmark.jsx       encryption performance test, RSA vs ECC vs post-quantum
│   ├── src/components/ShareDialog.jsx share a file / revoke access
│   ├── src/components/RecoveryCodes.jsx shows recovery codes once
│   ├── src/components/ServerView.jsx shows what the server stores
│   └── tests/crypto.test.js          unit tests for the crypto module
├── server/                      Express backend
│   ├── src/index.js                  app entry
│   ├── src/routes/auth.js            OAuth2 (GitHub) + JWT issuing
│   ├── src/routes/keys.js            store/fetch the encrypted key bundle, recovery slots
│   ├── src/routes/files.js           upload/download encrypted blobs, shares
│   ├── src/routes/users.js           look up a user's public key to share with
│   ├── src/middleware/auth.js        JWT verification
│   ├── src/storage/                  local disk, MongoDB GridFS or S3 driver
│   └── src/db.js                     JSON file (local) or MongoDB (deployed)
├── scripts/zero-knowledge-check.mjs  end-to-end test + zero-knowledge check
└── render.yaml                       Render deployment settings
```

## Running it

You need Node.js 18 or newer.

**1. Install**

```bash
cd server && npm install
cd ../client && npm install
```

**2. Configure** — copy `server/.env.example` to `server/.env` and set `JWT_SECRET`
to a long random string (already done if you received this project set up).
With the defaults, it uses dev login and local disk storage, so it runs with no
accounts or cloud setup.

**3. Start** (two terminals)

```bash
# terminal 1
cd server && npm run dev        # API on http://localhost:4000

# terminal 2
cd client && npm run dev        # app on http://localhost:5173
```

Open http://localhost:5173.

## Deploying online

Files go to Backblaze B2, the database to MongoDB Atlas, and the app runs on Render
(all free tiers). `render.yaml` holds the Render settings.

1. **Backblaze B2:** create a private bucket (keep only the last version of each file) and an
   application key for it. Note the endpoint, e.g. `s3.eu-central-003.backblazeb2.com`.
2. **MongoDB Atlas:** create a free M0 cluster, a database user, and allow access from
   `0.0.0.0/0`. Copy the connection string.
3. **Render:** New → Blueprint → pick this repository. Fill in:
   - `MONGODB_URI`: the Atlas connection string
   - `S3_ENDPOINT`: `https://` + the B2 endpoint
   - `AWS_REGION`: the B2 region, e.g. `eu-central-003`
   - `AWS_S3_BUCKET`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`: bucket name, keyID, applicationKey
   - `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`: a GitHub OAuth app whose callback URL is
     `https://<your-app>.onrender.com/api/auth/github/callback`

   Paste each value on one line with no spaces or line breaks around it.

## Turning on GitHub login (OAuth2)

1. Go to https://github.com/settings/developers → **New OAuth App**
2. Homepage URL: `http://localhost:5173`
   Authorization callback URL: `http://localhost:4000/api/auth/github/callback`
3. Copy the Client ID and generate a Client Secret into `server/.env`:
   ```
   GITHUB_CLIENT_ID=...
   GITHUB_CLIENT_SECRET=...
   ```
4. Set `ALLOW_DEV_LOGIN=false` for the final demo, and restart the server.

## Turning on AWS S3

1. Create an S3 bucket (keep **Block all public access** on).
2. Create an IAM user with a policy that allows `s3:PutObject`, `s3:GetObject`,
   `s3:DeleteObject` on `arn:aws:s3:::YOUR-BUCKET/*`, and create an access key.
3. In `server/.env`:
   ```
   STORAGE_DRIVER=s3
   AWS_REGION=ap-south-1
   AWS_S3_BUCKET=your-bucket-name
   AWS_ACCESS_KEY_ID=...
   AWS_SECRET_ACCESS_KEY=...
   ```
4. Restart the server. Uploaded objects appear under `users/<user-id>/` in the bucket.
   Download one from the S3 console — it is unreadable ciphertext.

## Testing

```bash
# Unit tests for the crypto module (22 tests)
cd client && npm test

# End-to-end + zero-knowledge check (server must be running with ALLOW_DEV_LOGIN=true)
node scripts/zero-knowledge-check.mjs

# Same check against a server that uses MongoDB
MONGODB_URI=mongodb://... node scripts/zero-knowledge-check.mjs
```

The in-app **Benchmark** tab measures encryption/decryption time for 1–50 MB
files and can export the results as CSV. It also compares RSA-3072, ECDH P-256 and the ECDH + ML-KEM-768 hybrid:
key generation, wrapping and unwrapping a file key, and key sizes.

## Known limitations

- Forgetting the vault passphrase AND losing every recovery code means the files are lost forever (by design: there is no server-side recovery).
- Revoking a share stops future downloads, but cannot take back a copy or file key the recipient already has.
- Users are found by GitHub username (or dev login name). The server could hand out a fake public key;
  comparing fingerprints (Security tab) out of band detects this.
- Existing RSA and ECDH-only vaults are not converted to the post-quantum hybrid (that would mean re-wrapping every file key).
- Browsers have no built-in ML-KEM yet, so the ML-KEM half of an unlocked private key is held in JavaScript memory
  (inside a closure) rather than as a non-extractable CryptoKey. The ECDH half still is non-extractable.
- Files are encrypted in memory in one go, so very large files (hundreds of MB) are not supported; the limit is 50 MB by default.
- File sizes and upload times are visible to the server (only contents and names are hidden).
