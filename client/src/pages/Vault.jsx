import { useState } from 'react';
import { api } from '../api/client.js';
import { createKeyBundle, unlockKeyBundle, recoverWithCode } from '../crypto/cryptoService.js';
import { Icon, Spinner } from '../components/icons.jsx';
import RecoveryCodes from '../components/RecoveryCodes.jsx';

const MIN_LENGTH = 10;
const STRENGTH = [
  { label: `At least ${MIN_LENGTH} characters`, tone: 'danger' },
  { label: 'Weak', tone: 'danger' },
  { label: 'Fair', tone: 'warn' },
  { label: 'Good', tone: 'ok' },
  { label: 'Strong', tone: 'ok' },
];

// A rough guide only: rewards length first, then a mix of character types.
function strength(p) {
  if (p.length < MIN_LENGTH) return 0;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length;
  let score = 1;
  if (p.length >= 14) score++;
  if (classes >= 3) score++;
  if (p.length >= 20 || (p.length >= 14 && classes === 4)) score++;
  return Math.min(score, 4);
}

export function PasswordInput({ id, value, onChange, autoFocus, autoComplete, describedBy }) {
  const [show, setShow] = useState(false);
  return (
    <div className="input-wrap">
      <input
        id={id}
        className="input"
        type={show ? 'text' : 'password'}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoFocus={autoFocus}
        autoComplete={autoComplete}
        aria-describedby={describedBy}
      />
      <button
        type="button"
        className="input-action"
        onClick={() => setShow((s) => !s)}
        aria-label={show ? 'Hide passphrase' : 'Show passphrase'}
        title={show ? 'Hide' : 'Show'}
      >
        <Icon name={show ? 'eyeOff' : 'eye'} size={16} />
      </button>
    </div>
  );
}

function StrengthMeter({ id, pass }) {
  if (!pass) return null;
  const level = strength(pass);
  return (
    <div id={id} className={`meter tone-${STRENGTH[level].tone}`} aria-live="polite">
      <div className="meter-track">
        <span style={{ width: `${(Math.max(level, 0.5) / 4) * 100}%` }} />
      </div>
      <span className="meter-label">{STRENGTH[level].label}</span>
    </div>
  );
}

// Screens:
//   create    first visit: make a key pair, protect it with a passphrase
//   codes     right after create: show the recovery codes once
//   unlock    later visits: download the encrypted key bundle and unlock it
//   recover   forgot passphrase: recovery code + new passphrase
//   recovered confirmation after a recovery
export default function Vault({ hasKeys, onUnlocked }) {
  const [mode, setMode] = useState(hasKeys ? 'unlock' : 'create');
  const [pass, setPass] = useState('');
  const [confirm, setConfirm] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [pending, setPending] = useState(null); // { keys, codes } or { keys, left }

  const choosing = mode === 'create' || mode === 'recover'; // a new passphrase is being set
  const mismatch = choosing && confirm.length > 0 && confirm !== pass;

  function go(next) {
    setMode(next);
    setPass('');
    setConfirm('');
    setCode('');
    setError('');
  }

  async function submit(e) {
    e.preventDefault();
    setError('');

    if (choosing) {
      if (pass.length < MIN_LENGTH) return setError(`Use at least ${MIN_LENGTH} characters.`);
      if (pass !== confirm) return setError('Passphrases do not match.');
    }

    setBusy(true);
    try {
      if (mode === 'unlock') {
        const bundle = await api.getKeys();
        onUnlocked(await unlockKeyBundle(bundle, pass));
      } else if (mode === 'create') {
        const { bundle, recoveryCodes, ...keys } = await createKeyBundle(pass);
        await api.saveKeys(bundle);
        setPending({ keys, codes: recoveryCodes });
        setMode('codes');
      } else if (mode === 'recover') {
        const bundle = await api.getKeys();
        const r = await recoverWithCode(bundle, code, pass);
        const { recoveryCodesLeft } = await api.resetPassphrase({
          ...r.passphraseUpdate,
          usedRecoveryId: r.usedRecoveryId,
        });
        setPending({ keys: r.keys, left: recoveryCodesLeft });
        setMode('recovered');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (mode === 'codes') {
    return (
      <div className="narrow-page">
        <div className="card form-card">
          <div>
            <h1>Save your recovery codes</h1>
            <p className="muted">Your vault is ready. These codes are your only way back in if you forget the passphrase.</p>
          </div>
          <RecoveryCodes codes={pending.codes} onDone={() => onUnlocked(pending.keys)} doneLabel="Open my files" />
        </div>
      </div>
    );
  }

  if (mode === 'recovered') {
    return (
      <div className="narrow-page">
        <div className="card form-card">
          <div>
            <h1>Passphrase reset</h1>
            <p className="muted">Use your new passphrase from now on.</p>
          </div>
          <p className={`notice ${pending.left > 2 ? 'notice-ok' : 'notice-warn'}`}>
            The code you used no longer works. You have {pending.left} recovery{' '}
            {pending.left === 1 ? 'code' : 'codes'} left
            {pending.left <= 2 ? '. Make a new set on the Security tab.' : '.'}
          </p>
          <button className="btn btn-primary btn-block" onClick={() => onUnlocked(pending.keys)}>
            Open my files
          </button>
        </div>
      </div>
    );
  }

  const title = {
    unlock: 'Unlock your files',
    create: 'Set a vault passphrase',
    recover: 'Reset your passphrase',
  }[mode];
  const intro = {
    unlock: 'Enter your vault passphrase. Your private key is decrypted in this tab only.',
    create: 'This passphrase encrypts your private key. You will need it each time you sign in.',
    recover: 'Enter one of your recovery codes and choose a new passphrase. Your files stay as they are.',
  }[mode];
  const action = {
    unlock: busy ? 'Unlocking' : 'Unlock',
    create: busy ? 'Generating keys' : 'Create vault',
    recover: busy ? 'Resetting' : 'Reset passphrase',
  }[mode];

  return (
    <div className="narrow-page">
      <form className="card form-card" onSubmit={submit}>
        <div>
          <h1>{title}</h1>
          <p className="muted">{intro}</p>
        </div>

        {mode === 'create' && (
          <p className="body-note">
            A post-quantum hybrid key pair (ECDH P-256 + ML-KEM-768) is generated in this browser.
            The private key is encrypted with
            your passphrase (PBKDF2-SHA256, 600,000 iterations) and with 8 one-time recovery codes
            before it is stored on the server.
          </p>
        )}

        {mode === 'recover' && (
          <div className="field">
            <label htmlFor="code">Recovery code</label>
            <input
              id="code"
              className="input mono"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="XXXXX-XXXXX-XXXXX-XXXXX"
              autoComplete="off"
              spellCheck={false}
              autoFocus
            />
          </div>
        )}

        <div className="field">
          <label htmlFor="pass">{mode === 'recover' ? 'New passphrase' : 'Passphrase'}</label>
          <PasswordInput
            id="pass"
            value={pass}
            onChange={setPass}
            autoFocus={mode !== 'recover'}
            autoComplete={mode === 'unlock' ? 'current-password' : 'new-password'}
            describedBy={choosing ? 'pass-strength' : undefined}
          />
          {choosing && <StrengthMeter id="pass-strength" pass={pass} />}
        </div>

        {choosing && (
          <div className="field">
            <label htmlFor="confirm">Confirm passphrase</label>
            <PasswordInput id="confirm" value={confirm} onChange={setConfirm} autoComplete="new-password" />
            {mismatch && <span className="field-error">Passphrases do not match.</span>}
          </div>
        )}

        {mode === 'create' && (
          <p className="notice notice-warn">
            The passphrase is never sent to the server. If you forget it and lose your recovery
            codes, your files cannot be recovered.
          </p>
        )}

        {error && (
          <p className="notice notice-error" role="alert">
            {error}
          </p>
        )}

        <button
          className="btn btn-primary btn-block"
          disabled={busy || !pass || (mode === 'recover' && !code)}
        >
          {busy && <Spinner size={14} />}
          {action}
        </button>

        {mode === 'unlock' && (
          <button type="button" className="link-btn" onClick={() => go('recover')}>
            Forgot your passphrase? Use a recovery code
          </button>
        )}
        {mode === 'recover' && (
          <button type="button" className="link-btn" onClick={() => go('unlock')}>
            Back to unlock
          </button>
        )}
      </form>
    </div>
  );
}
