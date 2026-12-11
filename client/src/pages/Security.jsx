import { useEffect, useState } from 'react';
import { api } from '../api/client.js';
import {
  ALGORITHMS,
  DEFAULT_ALGORITHM,
  keyFingerprint,
  regenerateRecoveryCodes,
} from '../crypto/cryptoService.js';
import { Spinner } from '../components/icons.jsx';
import RecoveryCodes from '../components/RecoveryCodes.jsx';
import { PasswordInput } from './Vault.jsx';

// Your key pair at a glance, and a new set of recovery codes when needed.
export default function Security({ keys }) {
  const [bundle, setBundle] = useState(null);
  const [fingerprint, setFingerprint] = useState('');
  const [pass, setPass] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [newCodes, setNewCodes] = useState(null);

  useEffect(() => {
    api.getKeys().then(setBundle, (err) => setError(err.message));
    keyFingerprint(keys.publicKeyB64).then(setFingerprint);
  }, [keys.publicKeyB64]);

  async function regenerate(e) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const { recoveryCodes, recovery } = await regenerateRecoveryCodes(bundle, pass);
      await api.replaceRecovery(recovery);
      setBundle({ ...bundle, recovery });
      setNewCodes(recoveryCodes);
      setPass('');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const left = bundle?.recovery?.length ?? 0;
  const legacy = keys.algorithm !== DEFAULT_ALGORITHM;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Security</h1>
          <p className="muted">Your key pair and recovery codes.</p>
        </div>
      </div>

      <section className="card stack">
        <h2>Your key</h2>
        <dl className="facts">
          <dt>Key type</dt>
          <dd>{ALGORITHMS[keys.algorithm].label}</dd>
          <dt>Fingerprint</dt>
          <dd className="fingerprint">{fingerprint || '…'}</dd>
          <dt>Passphrase</dt>
          <dd>PBKDF2-SHA256, {bundle ? bundle.iterations.toLocaleString() : '…'} iterations</dd>
        </dl>
        <p className="hint">
          When someone shares a file with you, they see this fingerprint. If you both read it out
          and it matches, the server did not swap your key for another one.
        </p>
        {legacy && (
          <p className="notice">
            {keys.algorithm === 'RSA-OAEP-3072'
              ? 'This vault was created with RSA-3072, before ECC support.'
              : 'This vault was created with ECDH P-256, before post-quantum support.'}{' '}
            It keeps working, including sharing with every other key type. New vaults add
            ML-KEM-768 (NIST FIPS 203) to ECDH, so file keys stay safe even against a future
            quantum computer.
          </p>
        )}
      </section>

      <section className="card stack">
        <h2>Recovery codes</h2>
        {newCodes ? (
          <RecoveryCodes codes={newCodes} onDone={() => setNewCodes(null)} doneLabel="Done" />
        ) : (
          <>
            <p className={`notice ${!bundle ? '' : left > 2 ? 'notice-ok' : 'notice-warn'}`}>
              {!bundle
                ? 'Loading'
                : left === 0
                  ? 'You have no recovery codes. If you forget your passphrase, your files are lost. Make a set now.'
                  : `You have ${left} unused recovery ${left === 1 ? 'code' : 'codes'}.`}
            </p>
            <form className="stack" onSubmit={regenerate} style={{ maxWidth: 440 }}>
              <div className="field">
                <label htmlFor="regen-pass">Passphrase</label>
                <PasswordInput id="regen-pass" value={pass} onChange={setPass} autoComplete="current-password" />
                <span className="hint">
                  Needed to reach your private key. All old codes stop working.
                </span>
              </div>
              {error && (
                <p className="notice notice-error" role="alert">
                  {error}
                </p>
              )}
              <button className="btn btn-primary" disabled={busy || !pass || !bundle}>
                {busy && <Spinner size={14} />}
                {busy ? 'Generating' : 'Generate new recovery codes'}
              </button>
            </form>
          </>
        )}
      </section>
    </div>
  );
}
