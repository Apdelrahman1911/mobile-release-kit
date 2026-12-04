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
  return <fieldset className="panel" disabled={busy}><legend>GitHub account</legend>
    {view?.state === 'signedIn' ? <>
      <p>Signed in as <strong>{view.login}</strong>.</p>
      <p>{view.scopes === null ? 'GitHub did not report OAuth scopes. Repository actions check access separately.'
        : 'Granted scopes: ' + (view.scopes.join(', ') || 'none') + '.'}</p>
      {view.scopes && !view.scopes.includes('repo') && <p>Access to private repositories may be limited. Check the app or token permissions on GitHub.</p>}
      <button type="button" disabled={!canConnect || !projectId || !repository} onClick={() => void act('connect')}>Connect selected repository</button>
    </> : <>
      <button type="button" onClick={() => void act('begin')}>Sign in with GitHub</button>
      {view?.state === 'pending' && <div role="status">
        <p>Visit <code>https://github.com/login/device</code> and enter <strong>{view.code}</strong>.</p>
        <button type="button" onClick={() => void act('check', view.code)}>Check authorization</button>
        <button type="button" onClick={() => void act('cancel')}>Cancel sign-in</button>
      </div>}
      <details><summary>Use a personal access token</summary>
        <form onSubmit={e => { e.preventDefault(); if (!token.current) return; const value = token.current.value; token.current.value = ''; void act('pat', value); }}>
          <label>Personal access token <input ref={token} type="password" autoComplete="off" spellCheck={false} required maxLength={4096} /></label>
          <button type="submit">Verify and save in OS vault</button>
        </form>
      </details>
      <button type="button" onClick={() => void act('status')}>Check saved account</button>
    </>}
    {view?.state === 'signedOut' && <p role="status">Signed out.</p>}
    {view?.state !== 'signedOut' && <button type="button" onClick={() => void act('signOut')}>Sign out and remove saved credential</button>}
    {error && <p role="alert">{error}</p>}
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
