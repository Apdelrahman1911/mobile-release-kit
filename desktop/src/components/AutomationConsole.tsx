import { useSyncExternalStore } from 'react';
import type { CliReadAccessController } from '../cliReadAccessController.ts';
import { CLI_READ_ACCESS_SCOPE } from '../cliReadAccess.ts';
import type { AgentLocalHistoryController } from '../agentLocalHistoryController.ts';
import { AgentLocalHistory } from './AgentLocalHistory.tsx';
import type { AgentStoreAccessController } from '../agentStoreAccessController.ts';
import { AgentStoreAccess } from './AgentStoreAccess.tsx';
import type { StorePreparationController } from '../agentStorePreparationController.ts';
import { AgentStorePreparation } from './AgentStorePreparation.tsx';
import { Badge, PageHeading, SectionHeading } from './Common.tsx';
import { Icon } from './Icon.tsx';
import type { IconName } from './Icon.tsx';
import type { Tone } from '../certainty.ts';

interface GrantAccess {
  readonly enabled: boolean;
  readonly consumed: boolean;
  readonly pending: boolean;
  readonly unknown: boolean;
  readonly remainingMs: number;
  readonly status: { readonly state?: string; readonly phase?: string; readonly settlement?: string } | null;
}

function grantState(access: GrantAccess | null, ownerReason: string | null, pending: boolean, revoking: boolean) {
  if (revoking) return { label: 'Revocation requested', tone: 'warning' as Tone };
  if (pending) return { label: 'Original caller running', tone: 'info' as Tone };
  if (!access) return ownerReason ? { label: 'Needs attention', tone: 'warning' as Tone } : { label: 'Not checked', tone: 'neutral' as Tone };
  if (access.unknown) return { label: 'Unconfirmed', tone: 'warning' as Tone };
  if (access.pending) return { label: 'Request pending', tone: 'warning' as Tone };
  if (access.enabled) return { label: 'Unused one-use grant', tone: 'warning' as Tone };
  if (ownerReason) return { label: 'Needs attention', tone: 'warning' as Tone };
  if (access.status) {
    const state = access.status.phase ?? access.status.state ?? 'Observed';
    const tone: Tone = state === 'final' || state === 'complete' ? 'neutral' : state === 'unknown' || state === 'failed' ? 'warning' : 'info';
    return { label: `${state}${access.status.settlement ? ` · ${access.status.settlement}` : ''}`, tone };
  }
  return { label: access.consumed ? 'Last grant consumed' : 'No unused grant', tone: 'neutral' as Tone };
}

function seconds(access: GrantAccess | null, remaining: number | null) {
  if (!access?.enabled) return '—';
  return remaining === null ? 'One use' : `${remaining}s left`;
}

function requestSummary(ids: readonly (string | null | undefined)[], empty: string) {
  const id = ids.find((value) => typeof value === 'string');
  return id ? `Request ${id.slice(0, 8)}…` : empty;
}

export function AutomationConsole({ storePreparation, storeAccess, localHistory, readAccess, onReviewReadAccess, onShowReleases }: {
  storePreparation: StorePreparationController;
  storeAccess: AgentStoreAccessController;
  localHistory: AgentLocalHistoryController;
  readAccess: CliReadAccessController;
  onReviewReadAccess: () => void;
  onShowReleases: () => void;
}) {
  const readState = readAccess.getSnapshot();
  const readSummary = readAccess.summary();
  const preparation = useSyncExternalStore(storePreparation.subscribe, storePreparation.getSnapshot, storePreparation.getSnapshot);
  const store = useSyncExternalStore(storeAccess.subscribe, storeAccess.getSnapshot, storeAccess.getSnapshot);
  const history = useSyncExternalStore(localHistory.subscribe, localHistory.getSnapshot, localHistory.getSnapshot);
  const preparationState = grantState(preparation.access, storePreparation.ownerReason(), preparation.pending !== null, preparation.revoking);
  const storeState = grantState(store.access, storeAccess.ownerReason(), store.pending !== null, store.revoking);
  const historyState = grantState(history.access, localHistory.ownerReason(), history.pending !== null, history.revoking);
  const grants = [preparation.access, store.access, history.access].filter((access) => access?.enabled).length;
  const pending = [preparation, store, history].filter((state) => state.pending !== null || state.revoking).length;
  const uncertain = [preparation, store, history].filter((state) => state.unknown || state.access?.unknown || state.issue).length;
  const rows: { key: string; icon: IconName; title: string; audience: string; capability: string; state: { label: string; tone: Tone }; inbox: string; expiry: string }[] = [
    {
      key: 'read', icon: 'eye', title: 'Saved project information', audience: 'Read-only access',
      capability: CLI_READ_ACCESS_SCOPE, state: { label: readSummary.title, tone: readSummary.tone },
      inbox: readState.issue ? 'Needs review' : readState.pendingCount ? 'Request in progress' : '—', expiry: 'Up to one hour',
    },
    {
      key: 'prepare', icon: 'rocket', title: 'Store preparation', audience: 'Google Play & App Store',
      capability: 'Read current Store inventories; prepare a native step; upload a reviewed candidate or execute one reviewed track or submission step.',
      state: preparationState, expiry: seconds(preparation.access, storePreparation.remainingSeconds()),
      inbox: requestSummary([preparation.access?.requestId], 'No pending preparation request'),
    },
    {
      key: 'store', icon: 'store', title: 'Reviewed Store step', audience: 'Exact reviewed mode',
      capability: 'Allow one Store access, candidate preparation, execute or reconcile step that was already reviewed in its original panel.',
      state: storeState, expiry: seconds(store.access, storeAccess.remainingSeconds()),
      inbox: store.review ? `${store.review.platform === 'ios' ? 'iOS' : 'Android'} · ${store.review.kind.replaceAll('-', ' ')}` : 'No reviewed Store request',
    },
    {
      key: 'history', icon: 'history', title: 'Release history', audience: 'Local journal & Keychain',
      capability: 'Enroll this project once, or read one reviewed local-history step. No Store credentials or network access.',
      state: historyState, expiry: seconds(history.access, localHistory.remainingSeconds()),
      inbox: history.preparation ? 'CLI preparation proposal' : history.review ? `${history.review.kind.replaceAll('-', ' ')}` : 'No pending history request',
    },
  ];
  return <div className="automation-page">
    <PageHeading eyebrow="AUTOMATION" title="Let a command-line tool help"
      description="Optional. A command-line tool on this computer can ask to run one release step you have reviewed. Project read access is time-limited. Each delegated release permission covers one reviewed step. Nothing here runs on its own.">
      <Badge tone={grants > 0 || pending > 0 ? 'warning' : 'neutral'} dot>{grants > 0 ? `${grants} unused ${grants === 1 ? 'grant' : 'grants'}` : pending > 0 ? 'Original caller running' : 'No unused grant observed'}</Badge>
    </PageHeading>

    <section className="card automation-security-card" aria-label="Security state">
      <SectionHeading title="Security state" description="These are local, one-use permissions for exact reviewed operations. They are not account sign-ins and they do not authorize a retry.">
        <span className={`automation-security-mark${uncertain > 0 ? ' is-warning' : ''}`}><Icon name={uncertain > 0 ? 'circleAlert' : 'shieldCheck'} size={17} />{uncertain > 0 ? 'Review needed' : 'No issue reported'}</span>
      </SectionHeading>
      <dl className="automation-security-grid">
        <div><dt><Icon name="clock" size={15} />Release grants</dt><dd>One use</dd><span>Unused release grants expire with the original permission window.</span></div>
        <div><dt><Icon name="terminal" size={15} />Original caller</dt><dd>{pending > 0 ? `${pending} running` : 'Idle'}</dd><span>A lost reply is checked or revoked, never submitted again.</span></div>
        <div><dt><Icon name="shield" size={15} />Uncertain results</dt><dd>{uncertain > 0 ? `${uncertain} to review` : 'None observed'}</dd><span>Keep the request IDs and original evidence; do not repeat work.</span></div>
        <div><dt><Icon name="lock" size={15} />Publishing</dt><dd>Manual only</dd><span>No automatic publishing, version reservation or Store retry.</span></div>
      </dl>
    </section>

    <section className="card automation-permissions-card" aria-label="CLI permissions">
      <SectionHeading title="CLI permissions" description="Review saved-project read access separately from one-use release grants."><button type="button" className="button small secondary" onClick={onReviewReadAccess}>Review read access</button></SectionHeading>
      <div className="automation-table-wrap">
        <table className="automation-table">
          <caption className="sr-only">Command-line permission areas, current grants, inbox state and expiry</caption>
          <thead><tr><th scope="col">Permission</th><th scope="col">What it can grant</th><th scope="col">Grant</th><th scope="col">Inbox</th><th scope="col">Expiry</th></tr></thead>
          <tbody>{rows.map((row) => <tr key={row.key}>
            <th scope="row"><span className="automation-scope"><span className="automation-scope-icon"><Icon name={row.icon} size={17} /></span><span><strong>{row.title}</strong><small>{row.audience}</small></span></span></th>
            <td><span className="automation-capability">{row.capability}</span></td>
            <td><Badge tone={row.state.tone}>{row.state.label}</Badge></td>
            <td><span className="automation-inbox"><Icon name="inbox" size={14} />{row.inbox}</span></td>
            <td><span className="automation-expiry"><Icon name="clock" size={14} />{row.expiry}</span></td>
          </tr>)}</tbody>
        </table>
      </div>
      <p className="automation-footnote"><Icon name="info" size={15} />The table summarizes the same controller state as the grant controls below. It cannot approve, revoke or retry anything by itself.</p>
    </section>

    <section className="automation-grants" aria-labelledby="automation-grants-heading">
      <div className="automation-grants-heading">
        <div><span className="eyebrow">GRANT CONTROLS &amp; INBOX</span><h2 id="automation-grants-heading">Review each original request</h2>
          <p>Every control below is the live owner. Run commands manually; a permission does not start work by itself.</p></div>
        <button type="button" className="button small secondary" onClick={onShowReleases}><Icon name="history" size={15} />Open Build &amp; release</button>
      </div>
      <div className="automation-grant-stack">
        <AgentStorePreparation controller={storePreparation} />
        <AgentStoreAccess controller={storeAccess} />
        <AgentLocalHistory controller={localHistory} onShow={onShowReleases} />
      </div>
    </section>
  </div>;
}
