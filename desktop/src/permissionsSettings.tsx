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

const CONFIRM_TOKEN = 'DELETE-MY-MOBILE-RELEASE-KIT-DATA';

interface RetainedDataReport {
  mode: string;
  status: string;
  credentialStore: string;
  present: string[];
  removed: string[];
  credentialsChecked: boolean;
  error?: string;
}

export function PermissionSettings() {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [dataReport, setDataReport] = useState<RetainedDataReport | null>(null);
  const [confirmText, setConfirmText] = useState('');
  const [dataBusy, setDataBusy] = useState(false);
  const [dataError, setDataError] = useState('');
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
  async function previewData() {
    setDataBusy(true);
    setDataError('');
    try { setDataReport(await invoke<RetainedDataReport>('retained_data_preview')); }
    catch { setDataError('Retained data scope could not be inspected.'); }
    finally { setDataBusy(false); }
  }
  async function removeData() {
    setDataBusy(true);
    setDataError('');
    try {
      const report = await invoke<RetainedDataReport>('retained_data_remove', { confirmToken: confirmText.trim() });
      setDataReport(report);
      if (report.status === 'complete') setConfirmText('');
    } catch { setDataError('Retained data removal could not be completed.'); }
    finally { setDataBusy(false); }
  }
  return <>
    <section className="card native-panel" aria-label="Allowed capabilities">
      <h2 className="native-panel-title">Allowed capabilities</h2>
      <fieldset className="native-panel-fieldset" disabled={!settings || busy}>
        <legend className="sr-only">Allowed capabilities</legend>
        <p className="native-panel-copy">These settings apply to all projects on this computer. Each action still requires its usual permissions.</p>
        <div className="capability-grid">
          {(Object.keys(labels) as Capability[]).map(key => <label key={key} className="capability-option">
            <input type="checkbox" checked={settings?.[key] ?? false} onChange={e => void change(key, e.target.checked)} />
            <span>{labels[key]}</span>
          </label>)}
        </div>
        {error && <p role="alert" className="review-caution">{error}</p>}
      </fieldset>
    </section>
    <section className="card native-panel" aria-label="Retained application data">
      <h2 className="native-panel-title">Retained application data</h2>
      <fieldset className="native-panel-fieldset" disabled={dataBusy}>
        <legend className="sr-only">Retained application data</legend>
        <p className="native-panel-copy">Uninstalling keeps your local app settings and caches by default. Use this tool to inspect or permanently remove Mobile Release Kit&apos;s own app data and saved GitHub token without touching any project repository.</p>
        <div className="button-row">
          <button type="button" className="button secondary small" onClick={() => void previewData()}>Preview retained data</button>
        </div>
        {dataReport && <div role="status" className="native-panel-status">
          <p className="save-note">Mode: {dataReport.mode} · Status: {dataReport.status} · Credential store: {dataReport.credentialStore}</p>
          <p className="save-note">{dataReport.present.length ? `Present: ${dataReport.present.join(', ')}` : 'No retained app directories found.'}</p>
          {dataReport.removed.length > 0 && <p className="save-note">Removed: {dataReport.removed.join(', ')}</p>}
          {dataReport.error && <p role="alert" className="review-caution">{dataReport.error}</p>}
        </div>}
        <label className="native-panel-confirm">
          <span>Type <code>{CONFIRM_TOKEN}</code> to permanently remove retained app data:</span>
          <input type="text" value={confirmText} onChange={e => setConfirmText(e.target.value)} placeholder={CONFIRM_TOKEN} />
        </label>
        <div className="button-row native-panel-actions">
          <button type="button" className="button danger small" disabled={confirmText.trim() !== CONFIRM_TOKEN} onClick={() => void removeData()}>Remove retained app data</button>
        </div>
        {dataError && <p role="alert" className="review-caution">{dataError}</p>}
      </fieldset>
    </section>
  </>;
}
