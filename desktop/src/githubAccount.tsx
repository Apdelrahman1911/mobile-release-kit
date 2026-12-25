import { invoke, isTauri } from '@tauri-apps/api/core';
import { useEffect, useRef, useState } from 'react';

type Account = { state: 'signedOut' } | { state: 'pending'; code: string; seconds: number }
  | { state: 'signedIn'; login: string; scopes: string[] | null };
type Props = { projectId?: string; repository: string; canConnect: boolean; refresh(): Promise<void> };

export const GITHUB_ACCOUNT_MESSAGES = new Set([
  'GitHub refused this credential. Sign in again.',
  'GitHub could not be reached.',
  'GitHub returned an invalid response.',
  'The OS credential vault is unavailable.',
  'GitHub authorization ended. Request a new code to sign in.',
  'The code expired. Request a new GitHub code.',
  'Request a new GitHub code.',
  'Request the current GitHub code.',
  'A GitHub account request is already running.',
  'GitHub refused the request. Check access and try again.',
  'Invalid account action.',
  'The installed window is unavailable.',
  'The GitHub account request did not complete.',
  'This repository connection is unavailable. Check the selected project and native connection status.',
  'Disconnect the repository session and try signing out again.',
]);

function formatCountdown(seconds: number): string {
  const clamped = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return mins > 0 ? `${mins}m ${String(secs).padStart(2, '0')}s` : `${secs}s`;
}

export function GitHubAccount({ projectId, repository, canConnect, refresh }: Props) {
  const token = useRef<HTMLInputElement>(null);
  const [view, setView] = useState<Account | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [remainingSeconds, setRemainingSeconds] = useState(0);
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'unavailable'>('idle');
  const native = isTauri();

  useEffect(() => {
    if (!native) return;
    let active = true;
    invoke<Account>('github_account_action', { action: 'status' })
      .then((account) => { if (active) setView(account); })
      .catch(() => { /* User can check status explicitly if startup probe fails */ });
    return () => { active = false; };
  }, [native]);

  useEffect(() => {
    if (view?.state !== 'pending') {
      setRemainingSeconds(0);
      setCopyStatus('idle');
      return;
    }
    setRemainingSeconds(Math.max(0, Math.floor(view.seconds)));
    setCopyStatus('idle');
    const timer = window.setInterval(() => {
      setRemainingSeconds((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [view]);

  if (!native) return null;
  async function act(action: string, input?: string) {
    setBusy(true);
    setError('');
    try {
      if (action === 'connect') {
        await invoke('github_account_connect', { projectId, repository });
        await refresh();
      } else {
        setView(await invoke<Account>('github_account_action', { action, input }));
        if (action === 'signOut') await refresh();
      }
    } catch (reason) {
      // Commands return fixed native messages. Ignore runtime diagnostics.
      setError(typeof reason === 'string' && GITHUB_ACCOUNT_MESSAGES.has(reason) ? reason : 'The GitHub account request could not be completed.');
    } finally { setBusy(false); }
  }
  async function copyCode(code: string) {
    try {
      if (!navigator.clipboard?.writeText) {
        setCopyStatus('unavailable');
        return;
      }
      await navigator.clipboard.writeText(code);
      setCopyStatus('copied');
    } catch {
      setCopyStatus('unavailable');
    }
  }
  return <section className="card native-panel" aria-label="GitHub account">
    <h2 className="native-panel-title">GitHub account</h2>
    <fieldset className="native-panel-fieldset" disabled={busy}>
      <legend className="sr-only">GitHub account</legend>
    {view?.state === 'signedIn' ? <>
      <p className="native-panel-copy">Signed in as <strong>{view.login}</strong>.</p>
      <p className="native-panel-copy">{view.scopes === null ? 'GitHub did not report OAuth scopes. Repository actions check access separately.'
        : 'Granted scopes: ' + (view.scopes.join(', ') || 'none') + '.'}</p>
      {view.scopes && !view.scopes.includes('repo') && <p className="native-panel-copy">Access to private repositories may be limited. Check the app or token permissions on GitHub.</p>}
      <div className="button-row">
        <button type="button" className="button primary small" disabled={!canConnect || !projectId || !repository} onClick={() => void act('connect')}>Connect selected repository</button>
        <button type="button" className="button danger small" onClick={() => void act('signOut')}>Sign out and remove saved credential</button>
      </div>
    </> : <>
      <div className="button-row">
        <button type="button" className="button primary small" onClick={() => void act('begin')}>Sign in with GitHub</button>
        <button type="button" className="button secondary small" onClick={() => void act('status')}>Check saved account</button>
        {view !== null && view.state !== 'signedOut' && <button type="button" className="button danger small" onClick={() => void act('signOut')}>Sign out and remove saved credential</button>}
      </div>
      {view?.state === 'pending' && <div role="status" className="native-panel-status">
        <p className="native-panel-copy">Visit <code>https://github.com/login/device</code> and enter <strong>{view.code}</strong>
          {' '}({remainingSeconds > 0 ? `expires in ${formatCountdown(remainingSeconds)}` : 'code expired — request a new code'}).</p>
        <div className="button-row">
          <button type="button" className="button secondary small" onClick={() => void copyCode(view.code)}>
            {copyStatus === 'copied' ? 'Code copied' : 'Copy code'}
          </button>
          <button type="button" className="button primary small" onClick={() => void act('check', view.code)}>Check authorization</button>
          <button type="button" className="button secondary small" onClick={() => void act('cancel')}>Cancel sign-in</button>
        </div>
        {copyStatus === 'unavailable' && <p className="save-note">Clipboard unavailable; copy the code shown above manually.</p>}
      </div>}
      <details className="native-panel-details"><summary>Use a personal access token</summary>
        <form className="native-panel-form" onSubmit={e => { e.preventDefault(); if (!token.current) return; const value = token.current.value; token.current.value = ''; void act('pat', value); }}>
          <label className="native-panel-confirm">
            <span>Personal access token</span>
            <input ref={token} type="password" autoComplete="off" spellCheck={false} required maxLength={4096} />
          </label>
          <div className="button-row">
            <button type="submit" className="button secondary small">Verify and save in OS vault</button>
          </div>
        </form>
      </details>
    </>}
    {view?.state === 'signedOut' && <p role="status" className="save-note">Signed out.</p>}
    {error && <p role="alert" className="review-caution">{error}</p>}
  </fieldset></section>;
}
