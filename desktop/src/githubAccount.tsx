import { invoke, isTauri } from '@tauri-apps/api/core';
import { useRef, useState } from 'react';

type Account = { state: 'signedOut' } | { state: 'pending'; code: string; seconds: number }
  | { state: 'signedIn'; login: string; scopes: string[] | null };
type Props = { projectId?: string; repository: string; canConnect: boolean; refresh(): Promise<void> };
export function GitHubAccount({ projectId, repository, canConnect, refresh }: Props) {
  const token = useRef<HTMLInputElement>(null);
  const [view, setView] = useState<Account | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  if (!isTauri()) return null;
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
      setError(typeof reason === 'string' && messages.has(reason) ? reason : 'The GitHub account request could not be completed.');
    } finally { setBusy(false); }
  }
  return <fieldset className="card native-panel" disabled={busy}><legend>GitHub account</legend>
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
        {view?.state !== 'signedOut' && <button type="button" className="button danger small" onClick={() => void act('signOut')}>Sign out and remove saved credential</button>}
      </div>
      {view?.state === 'pending' && <div role="status" className="native-panel-status">
        <p className="native-panel-copy">Visit <code>https://github.com/login/device</code> and enter <strong>{view.code}</strong>.</p>
        <div className="button-row">
          <button type="button" className="button primary small" onClick={() => void act('check', view.code)}>Check authorization</button>
          <button type="button" className="button secondary small" onClick={() => void act('cancel')}>Cancel sign-in</button>
        </div>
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
  </fieldset>;
}
const messages = new Set([
  'GitHub refused this credential. Sign in again.', 'GitHub could not be reached.',
  'The OS credential vault is unavailable.', 'The publisher has not configured the GitHub App client ID.',
  'GitHub authorization ended. Request a new code to sign in.', 'The code expired. Request a new GitHub code.',
  'A GitHub account request is already running.', 'GitHub refused the request. Check access and try again.',
  'This repository connection is unavailable. Check the selected project and native connection status.',
  'Disconnect the repository session and try signing out again.',
]);
