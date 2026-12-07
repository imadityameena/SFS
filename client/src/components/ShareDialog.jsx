import { useEffect, useRef, useState } from 'react';
import { api } from '../api/client.js';
import {
  ALGORITHMS,
  importPublicKey,
  keyFingerprint,
  rewrapFileKey,
} from '../crypto/cryptoService.js';
import { Icon, Spinner } from './icons.jsx';

function Avatar({ person }) {
  return person.avatar ? (
    <img src={person.avatar} alt="" />
  ) : (
    <span className="avatar-fallback">{(person.name || '?')[0].toUpperCase()}</span>
  );
}

const handle = (p) => (p.login ? `@${p.login}` : p.id);

// Share one file with other users. The file key is unwrapped with YOUR
// private key and wrapped again for THEIR public key, all in this browser.
export default function ShareDialog({ item, keys, onClose, onChanged }) {
  const { record, meta } = item;
  const [shares, setShares] = useState(null);
  const [login, setLogin] = useState('');
  const [matches, setMatches] = useState(null); // null = not searched yet
  const [busy, setBusy] = useState(null); // 'find' | recipient id
  const [error, setError] = useState('');
  const [myPrint, setMyPrint] = useState('');
  const inputRef = useRef();

  useEffect(() => {
    api.listShares(record.id).then(setShares, (err) => setError(err.message));
    keyFingerprint(keys.publicKeyB64).then(setMyPrint);
    inputRef.current?.focus();
  }, [record.id, keys.publicKeyB64]);

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  async function find(e) {
    e.preventDefault();
    if (!login.trim()) return;
    setError('');
    setBusy('find');
    try {
      const found = await api.lookupUser(login.trim());
      // Fingerprints let both people check, outside this app, that the server
      // returned the real public key and not one it controls.
      setMatches(
        await Promise.all(found.map(async (u) => ({ ...u, fingerprint: await keyFingerprint(u.publicKey) }))),
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  }

  async function share(user) {
    setError('');
    setBusy(user.id);
    try {
      const theirKey = await importPublicKey(user.publicKey, user.algorithm);
      const wrappedKey = await rewrapFileKey(record.wrappedKey, keys.privateKey, theirKey);
      const added = await api.shareFile(record.id, user.id, wrappedKey);
      setShares((prev) => [...prev.filter((s) => s.id !== added.id), added]);
      setMatches(null);
      setLogin('');
      onChanged();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  }

  async function revoke(person) {
    setError('');
    setBusy(person.id);
    try {
      await api.removeShare(record.id, person.id);
      setShares((prev) => prev.filter((s) => s.id !== person.id));
      onChanged();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  }

  const sharedIds = new Set((shares || []).map((s) => s.id));

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="share-title"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="modal-head">
          <div>
            <h2 id="share-title">Share “{meta.name}”</h2>
            <p className="muted">
              The file's key is encrypted again for the other person's public key in this browser.
              The server never sees it, and the file is not copied.
            </p>
          </div>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close">
            <Icon name="x" size={18} />
          </button>
        </div>

        <form className="share-form" onSubmit={find}>
          <input
            ref={inputRef}
            className="input"
            placeholder="GitHub username"
            aria-label="Username to share with"
            value={login}
            onChange={(e) => setLogin(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
          <button className="btn btn-secondary" disabled={!login.trim() || busy === 'find'}>
            {busy === 'find' ? <Spinner size={14} /> : <Icon name="search" size={15} />}
            Find
          </button>
        </form>

        {matches &&
          (matches.length === 0 ? (
            <p className="notice">
              No one called "{login.trim()}" has a vault yet. They need to sign in and create one
              first.
            </p>
          ) : (
            <ul className="people" aria-label="Search results">
              {matches.map((u) => (
                <li key={u.id}>
                  <Avatar person={u} />
                  <div className="who">
                    <strong>{u.name}</strong>
                    <span>
                      {handle(u)} · {u.provider === 'dev' ? 'dev login' : 'GitHub'} ·{' '}
                      {ALGORITHMS[u.algorithm]?.label || u.algorithm}
                    </span>
                    <span className="fingerprint" title="Public key fingerprint">
                      {u.fingerprint}
                    </span>
                  </div>
                  <button
                    className="btn btn-primary btn-sm"
                    onClick={() => share(u)}
                    disabled={busy !== null || sharedIds.has(u.id)}
                  >
                    {busy === u.id ? <Spinner size={13} /> : <Icon name="share" size={14} />}
                    {sharedIds.has(u.id) ? 'Shared' : 'Share'}
                  </button>
                </li>
              ))}
            </ul>
          ))}

        {error && (
          <p className="notice notice-error" role="alert">
            {error}
          </p>
        )}

        <div>
          <h3 className="sub-head">People with access</h3>
          {shares === null ? (
            <p className="row muted">
              <Spinner size={13} /> Loading
            </p>
          ) : shares.length === 0 ? (
            <p className="muted">Only you.</p>
          ) : (
            <ul className="people">
              {shares.map((s) => (
                <li key={s.id}>
                  <Avatar person={s} />
                  <div className="who">
                    <strong>{s.name}</strong>
                    <span>{handle(s)}</span>
                  </div>
                  <button
                    className="btn btn-ghost btn-sm btn-danger"
                    onClick={() => revoke(s)}
                    disabled={busy !== null}
                  >
                    {busy === s.id && <Spinner size={13} />}
                    Revoke
                  </button>
                </li>
              ))}
            </ul>
          )}
          <p className="hint" style={{ marginTop: 8 }}>
            Revoking stops future downloads. It cannot take back a copy the person already
            downloaded.
          </p>
        </div>

        <p className="hint">
          Before sharing something sensitive, compare the fingerprint above with the one the other
          person sees on their Security tab. Yours is <span className="fingerprint">{myPrint}</span>.
        </p>
      </div>
    </div>
  );
}
