import { useState } from 'react';
import { Icon } from './icons.jsx';

// Shows freshly made recovery codes ONCE. They are never sent to the
// server, so this is the only time the user can see them.
export default function RecoveryCodes({ codes, onDone, doneLabel = 'Continue' }) {
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);

  const text = [
    'SFS vault recovery codes',
    `Created ${new Date().toLocaleString()}`,
    'Each code can be used once to set a new vault passphrase.',
    '',
    ...codes,
    '',
  ].join('\n');

  async function copy() {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  function download() {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sfs-recovery-codes.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="stack">
      <p className="notice notice-warn">
        Save these codes somewhere safe, away from this device. If you forget your passphrase, one
        code lets you set a new one. Each code works once. They will not be shown again.
      </p>
      <ol className="codes" aria-label="Recovery codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ol>
      <div className="row">
        <button type="button" className="btn btn-secondary btn-sm" onClick={copy}>
          <Icon name={copied ? 'check' : 'copy'} size={15} />
          {copied ? 'Copied' : 'Copy'}
        </button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={download}>
          <Icon name="download" size={15} />
          Download .txt
        </button>
      </div>
      <label className="check-row">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        I have saved my recovery codes
      </label>
      <button type="button" className="btn btn-primary btn-block" disabled={!saved} onClick={onDone}>
        {doneLabel}
      </button>
    </div>
  );
}
