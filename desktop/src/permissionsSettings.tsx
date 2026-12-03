import { invoke, isTauri } from '@tauri-apps/api/core';
import { useEffect, useState } from 'react';

const labels = {
  storeUploads: 'Store uploads',
  githubWrites: 'GitHub writes',
  signing: 'Signing',
  localBuilds: 'Local builds',
  cliAgent: 'CLI agent access',
};
type Capability = keyof typeof labels;
type Settings = Record<Capability, boolean>;

export function PermissionSettings() {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    if (!isTauri()) return;
    let current = true;
    invoke<Settings>('capability_settings').then(value => { if (current) setSettings(value); })
      .catch(() => { if (current) setError('Capability settings could not be loaded.'); });
    return () => { current = false; };
  }, []);
  if (!isTauri()) return null;
  async function change(capability: Capability, enabled: boolean) {
    setBusy(true);
    setError('');
    try { setSettings(await invoke<Settings>('set_capability', { capability, enabled })); }
    catch { setError('The change could not be confirmed. Reopen Settings to check.'); setSettings(null); }
    finally { setBusy(false); }
  }
  return <fieldset className="panel" disabled={!settings || busy}>
    <legend>Allowed capabilities</legend>
    <p>These settings apply to all projects on this computer. Each action still requires its usual permissions.</p>
    {(Object.keys(labels) as Capability[]).map(key => <label key={key}>
      <input type="checkbox" checked={settings?.[key] ?? false} onChange={e => void change(key, e.target.checked)} /> {labels[key]}
    </label>)}
    {error && <p role="alert">{error}</p>}
  </fieldset>;
}
