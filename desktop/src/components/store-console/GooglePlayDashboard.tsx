import { useEffect, useId, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Badge, EmptyState, SectionHeading, openNativeDialog } from '../Common.tsx';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../../ui/tabs.tsx';
import { Icon } from '../Icon.tsx';
import type { Tone } from '../../certainty.ts';
import {
  DEFAULT_PLAY_REVIEW_FILTERS,
} from '../../storeConsole/playTypes.ts';
import type {
  PlayAuthMode, PlayConsoleArea, PlayConsoleLinks, PlayDashboardView, PlayNavigationTarget, PlayPackageView, PlayRelease,
  PlayReview, PlayReviewFilters, PlayReplyView,
} from '../../storeConsole/playTypes.ts';
import {
  filterPlayReviews, hasPlayReplyCapability, normalizePlayReviewFilters, PLAY_REPLY_MAX_LENGTH, playConsoleUrl,
  playReplyTextReason,
} from '../../storeConsole/playProtocol.ts';
import '../store-console/store-console.css';

export interface PlayDashboardActions {
  refresh: (packageName?: string, options?: { force?: boolean }) => void;
  selectPackage: (packageName: string) => void;
  setAuthMode: (packageName: string, authMode: PlayAuthMode) => void;
  acknowledgeReadEditRisk: (acknowledged: boolean) => void;
  startReply: (reviewId: string) => void;
  setReplyText: (text: string) => void;
  prepareReply: () => void;
  acknowledgeEditRisk: (acknowledged: boolean) => void;
  submitReply: () => void;
  cancelReply: () => void;
}

export interface GooglePlayDashboardProps {
  state: PlayDashboardView;
  actions?: Partial<PlayDashboardActions>;
  prepareReason?: string | null;
  submitReason?: string | null;
  onNavigate?: (target: PlayNavigationTarget) => void;
  onOpenConsole?: (url: string, area: PlayConsoleArea) => void;
}

function formatDate(value: string | number | null): string {
  if (value === null) return 'Not reported';
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? `${date.toISOString().replace('T', ' ').slice(0, 16)} UTC` : 'Not reported';
}

function releaseTone(status: PlayRelease['status']): Tone {
  if (status === 'completed') return 'info';
  if (status === 'halted' || status === 'paused') return 'danger';
  if (status === 'draft' || status === 'unknown') return 'neutral';
  return 'warning';
}

function statusLabel(status: string): string {
  return status.replace(/[-_]+/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function safeAssetUrl(value: string): string | null {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? url.toString() : null;
  } catch { return null; }
}

function ratingLabel(review: PlayReview): string {
  return review.rating === null ? 'No rating reported' : `${review.rating} of 5 stars`;
}

function PackageSummary({ entry, selected, actions, onNavigate, onInspectDetails }: {
  entry: PlayPackageView;
  selected: boolean;
  actions: Partial<PlayDashboardActions>;
  onNavigate?: (target: PlayNavigationTarget) => void;
  onInspectDetails?: (packageName: string) => void;
}) {
  const snapshot = entry.snapshot;
  const snapshotTitle = snapshot?.details.title && snapshot.details.title !== entry.label ? `${snapshot.details.title} · ` : '';
  return <div className={`play-package${selected ? ' selected' : ''}`}>
    <div className="play-package-heading">
      <button type="button" className="play-package-select" aria-pressed={selected}
        onClick={() => actions.selectPackage?.(entry.packageName)} disabled={!actions.selectPackage}>
        <span>{entry.label}</span><code>{entry.packageName}</code>
      </button>
      <div className="play-package-badges">
        <Badge tone={selected ? 'info' : 'neutral'}>{selected ? 'Selected' : entry.packageName === entry.label ? 'Package' : 'Configured'}</Badge>
        <Badge tone="neutral">{entry.authMode === 'vault' ? 'Saved credential' : 'Application default'}</Badge>
        {actions.setAuthMode && <button type="button" className="text-button" disabled={entry.loading}
          onClick={() => actions.setAuthMode?.(entry.packageName, entry.authMode === 'adc' ? 'vault' : 'adc')}>
          {entry.authMode === 'adc' ? 'Use saved credential' : 'Use application default'}
        </button>}
      </div>
    </div>
    <div className="play-package-footer">
      <p className="play-package-meta">
        {entry.loading ? 'Reading Play data…' : snapshot ? `${snapshotTitle}Read ${formatDate(entry.fetchedAt)}` : 'No snapshot read yet.'}
        {entry.stale && <span className="play-stale-label"> · stale after a failed refresh</span>}
        {entry.error && <span className="play-error-label"> · {entry.error.message}</span>}
      </p>
      {snapshot && (onInspectDetails || onNavigate) && <div className="play-package-actions">
        {onInspectDetails && <button type="button" className="text-button" onClick={() => onInspectDetails(entry.packageName)}>Details</button>}
        {onNavigate && <>
          <button type="button" className="text-button" onClick={() => onNavigate({ page: 'build', packageName: entry.packageName })}>Builds</button>
          <button type="button" className="text-button" onClick={() => onNavigate({ page: 'listing', packageName: entry.packageName })}>Listing</button>
          <button type="button" className="text-button" onClick={() => onNavigate({ page: 'accounts', packageName: entry.packageName })}>Accounts</button>
        </>}
      </div>}
    </div>
  </div>;
}

function ConsoleLink({ packageName, area, label, links = null, onOpenConsole }: {
  packageName: string;
  area: PlayConsoleArea;
  label: string;
  links?: PlayConsoleLinks | null;
  onOpenConsole?: (url: string, area: PlayConsoleArea) => void;
}) {
  const url = playConsoleUrl(packageName, area, links);
  if (url === null) return null;
  if (onOpenConsole) return <button type="button" className="text-button" onClick={() => onOpenConsole(url, area)}>{label} ↗</button>;
  return <a className="text-button" href={url} target="_blank" rel="noopener noreferrer">{label} ↗</a>;
}

function RatingCounts({ filters, onChange }: { filters: PlayReviewFilters; onChange: (filters: PlayReviewFilters) => void }) {
  return <div className="play-review-filters">
    <label>Rating
      <select value={filters.rating} onChange={(event) => onChange(normalizePlayReviewFilters({ ...filters, rating: event.target.value === 'all' ? 'all' : Number(event.target.value) }))}>
        <option value="all">All ratings</option>
        {[5, 4, 3, 2, 1].map((rating) => <option key={rating} value={rating}>{rating} star{rating === 1 ? '' : 's'}</option>)}
      </select>
    </label>
    <label>Reply state
      <select value={filters.reply} onChange={(event) => onChange(normalizePlayReviewFilters({ ...filters, reply: event.target.value }))}>
        <option value="all">All reviews</option>
        <option value="unanswered">Needs a reply</option>
        <option value="replied">Has a reply</option>
      </select>
    </label>
    <label className="play-review-search">Search
      <input type="search" value={filters.search} maxLength={200} placeholder="Author, review text or ID"
        onChange={(event) => onChange(normalizePlayReviewFilters({ ...filters, search: event.target.value }))} />
    </label>
    <button type="button" className="text-button" onClick={() => onChange({ ...DEFAULT_PLAY_REVIEW_FILTERS })}>Clear filters</button>
  </div>;
}

function ReviewRow({ review, disabledReason, onReply }: { review: PlayReview; disabledReason: string | null; onReply?: (trigger: HTMLButtonElement) => void }) {
  return <li className="play-review">
    <div className="play-review-heading">
      <div><strong>{review.authorName}</strong> <span className="play-review-rating">{ratingLabel(review)}</span></div>
      <Badge tone={review.reply ? 'info' : 'warning'}>{review.reply ? `Reply ${review.reply.state}` : 'Needs a reply'}</Badge>
    </div>
    <p className="play-review-text">{review.text || 'No review text was returned.'}</p>
    <p className="play-review-meta">
      {review.language || 'Language not reported'} · {review.device ?? 'Device not reported'}
      {review.appVersionName || review.appVersionCode !== null ? ` · ${review.appVersionName ?? `version code ${review.appVersionCode}`}` : ''}
      {` · submitted ${formatDate(review.submittedAt)}`}
      {review.updatedAt && review.updatedAt !== review.submittedAt ? ` · updated ${formatDate(review.updatedAt)}` : ''}
    </p>
    {review.reply && <div className="play-review-reply"><strong>Developer reply</strong><p>{review.reply.text}</p><span>{formatDate(review.reply.updatedAt)}</span></div>}
    {onReply && <button type="button" className="button small secondary" disabled={disabledReason !== null}
      aria-describedby={disabledReason ? `play-review-reply-reason-${review.reviewId}` : undefined}
      onClick={(event) => onReply(event.currentTarget)}>{review.reply ? 'Prepare an updated reply' : 'Prepare a reply'}</button>}
    {onReply && disabledReason && <p id={`play-review-reply-reason-${review.reviewId}`} className="play-inline-reason">{disabledReason}</p>}
    {!onReply && <p className="play-inline-reason">Reply in Play Console.</p>}
  </li>;
}

export function PlayReviewReplyApproval({ reply, onTextChange, onPrepare, onAcknowledge, onSubmit, onCancel, prepareReason = null, submitReason = null }: {
  reply: PlayReplyView;
  onTextChange: (text: string) => void;
  onPrepare: () => void;
  onAcknowledge: (acknowledged: boolean) => void;
  onSubmit: () => void;
  onCancel: () => void;
  prepareReason?: string | null;
  submitReason?: string | null;
}) {
  const titleId = useId();
  const busy = reply.phase === 'preparing' || reply.phase === 'submitting';
  const [touched, setTouched] = useState(false);
  const dialogRef = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    return openNativeDialog(dialog);
  }, []);
  const dismiss = () => {
    if (dialogRef.current?.open) dialogRef.current.close();
    onCancel();
  };
  const textReason = playReplyTextReason(reply.draftText);
  const showTextError = touched && textReason !== null;
  const canPrepare = !busy && reply.phase !== 'review' && reply.phase !== 'submitted' && textReason === null && prepareReason === null;
  const canSubmit = reply.phase === 'review' && reply.acknowledged && !busy && submitReason === null;
  return <div className="play-modal-backdrop">
    <dialog ref={dialogRef} onCancel={event => {
      event.preventDefault();
      if (!busy) dismiss();
    }} className="play-modal" role="dialog" aria-modal="true" aria-labelledby={titleId}>
      <div className="play-modal-heading">
        <div><span className="eyebrow">EXPLICIT REVIEW REPLY APPROVAL</span><h2 id={titleId}>{reply.phase === 'submitted' ? 'Reply submitted' : 'Reply to this Play review'}</h2></div>
        <button type="button" className="icon-button" aria-label="Close reply approval" disabled={busy} onClick={dismiss}><Icon name="close" /></button>
      </div>
      <div className="play-modal-review">
        <p><strong>{reply.authorName}</strong> · {reply.rating === null ? 'No rating reported' : `${reply.rating} of 5 stars`}</p>
        <p>{reply.originalText || 'No review text was returned.'}</p>
      </div>
      {reply.phase === 'submitted'
        ? <div className="play-modal-success" role="status">
            <Badge tone="info">Submitted</Badge>
            <p>Play confirmed the reply submission. Public visibility can lag and is not proven by this response. Refresh the snapshot to read the provider’s current reply state.</p>
            {reply.result?.warnings.map((warning, index) => <p className="play-inline-reason" key={index}>{warning}</p>)}
          </div>
        : <>
            <label className="play-reply-field">Reply text
              <textarea value={reply.draftText} maxLength={PLAY_REPLY_MAX_LENGTH} rows={6} disabled={busy || reply.phase === 'review'}
                placeholder="Write a clear, helpful reply to this customer…"
                aria-invalid={showTextError} aria-describedby={`${titleId}-text-reason`}
                onBlur={() => setTouched(true)}
                onChange={(event) => { setTouched(true); onTextChange(event.target.value); }} />
            </label>
            <p id={`${titleId}-text-reason`} className={showTextError ? 'play-inline-error' : 'save-note'}>
              {showTextError ? textReason : `${reply.draftText.length} of ${PLAY_REPLY_MAX_LENGTH} characters. Obtain any required customer consent outside this app before replying.`}
            </p>
            {reply.phase === 'review' && <div className="play-edit-warning">
              <Icon name="shield" size={19} />
              <div>
                <strong>Submitting publishes this reply as public Google Play content.</strong>
                <p>The snapshot used for review selection may have been read through a temporary Play read edit. That edit is never committed and is deleted separately; this reply submit does not commit it. Closing this dialog or changing packages does not undo a submitted reply.</p>
                {reply.editRisk === 'temporary-edit' && <p>The provider reported that additional temporary edit handling applies to this reply.</p>}
                {reply.warnings.map((warning, index) => <p key={index}>{warning}</p>)}
              </div>
            </div>}
            {reply.phase === 'review' && <label className="play-acknowledgement">
              <input type="checkbox" autoFocus checked={reply.acknowledged} disabled={busy}
                onChange={(event) => onAcknowledge(event.target.checked)} />
              <span>I understand the snapshot read used a temporary, never-committed Google Play edit and that submitting publishes this exact reply publicly. I have reviewed the text above.</span>
            </label>}
            {reply.error && <div className="notice notice-danger" role="alert"><Icon name="info" /><div><strong>Could not complete this reply</strong><code className="technical-only">{reply.error.code}</code><p>{reply.error.message}</p></div></div>}
            {prepareReason && reply.phase !== 'review' && <p className="play-inline-reason" role="status">{prepareReason}</p>}
            {submitReason && reply.phase === 'review' && <p className="play-inline-reason" role="status">{submitReason}</p>}
            <div className="play-modal-actions">
              <button type="button" className="button secondary" disabled={busy} onClick={dismiss}>Cancel</button>
              {reply.phase === 'review'
                ? <button type="button" className="button primary" disabled={!canSubmit} onClick={onSubmit}>{'Submit approved reply'}</button>
                : <button type="button" className="button primary" disabled={!canPrepare} onClick={onPrepare}>
                    {reply.phase === 'preparing' ? 'Preparing…' : reply.phase === 'submitting' ? 'Submitting…' : 'Prepare reply'}
                  </button>}
            </div>
          </>}
    </dialog>
  </div>;
}

function ReleaseRow({ release, packageName, onNavigate }: { release: PlayRelease; packageName: string; onNavigate?: (target: PlayNavigationTarget) => void }) {
  return <li className="play-release">
    <div className="play-release-heading">
      <div>
        <strong>{release.name || 'Unnamed Play release'}</strong>
        <span className="play-release-versions">{release.versionCodes.length > 0 ? `version code${release.versionCodes.length === 1 ? '' : 's'} ${release.versionCodes.join(', ')}` : 'No version codes reported'}</span>
      </div>
      <Badge tone={releaseTone(release.status)} dot>{statusLabel(release.status)}</Badge>
    </div>
    <div className="play-release-facts">
      <span>Rollout: {release.userFraction === null ? 'not reported' : `${Math.round(release.userFraction * 100)}%`}</span>
      <span>Countries: {release.countryTargeting.length > 0 ? release.countryTargeting.join(', ') : 'not reported'}</span>
      {release.inAppUpdatePriority !== null && <span>Update priority {release.inAppUpdatePriority}</span>}
      {release.haltedReason && <span className="play-error-label">Reason: {release.haltedReason}</span>}
    </div>
    {release.userFraction !== null && <div className="play-rollout" role="img" aria-label={`Rollout ${Math.round(release.userFraction * 100)} percent`}>
      <progress className="play-rollout-meter" max={100} value={Math.round(release.userFraction * 100)} aria-hidden="true" />
    </div>}
    {release.releaseNotes.length > 0 && <details className="play-release-notes">
      <summary>Release notes ({release.releaseNotes.length} language{release.releaseNotes.length === 1 ? '' : 's'})</summary>
      <ul>{release.releaseNotes.map((note, index) => <li key={`${note.language}-${index}`}><strong>{note.language || 'Language not reported'}</strong><p>{note.text}</p></li>)}</ul>
    </details>}
    {onNavigate && <button type="button" className="text-button" onClick={() => onNavigate({ page: 'build', packageName })}>Open build details</button>}
  </li>;
}

function formatVitalValue(metric: { readonly key: string; readonly value: number | null; readonly unit: string | null }): string {
  if (metric.value === null) return 'Not reported';
  if (!metric.unit && /rate$/i.test(metric.key) && metric.value >= 0 && metric.value <= 1) {
    return `${(metric.value * 100).toFixed(2)}%`;
  }
  return `${metric.value}${metric.unit ? ` ${metric.unit}` : ''}`;
}

function formatPurchaseType(value: string | null): string {
  if (!value) return 'Not reported';
  if (value === 'managedUser') return 'Managed product';
  if (value === 'subscription') return 'Subscription';
  return value.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/^./, (c) => c.toUpperCase());
}

function vitalStateLabel(state: string): string {
  if (state === 'ok') return 'Within threshold';
  if (state === 'warning') return 'Warning';
  if (state === 'critical') return 'Above threshold';
  return 'Threshold not reported';
}

function VitalsSection({ view }: { view: PlayPackageView }) {
  const snapshot = view.snapshot;
  if (!snapshot) return null;
  const section = (title: string, description: string, children: ReactNode) => <section className="store-console-section">
    <SectionHeading title={title} description={description} />
    {children}
  </section>;
  return <>
    {section('Vitals', 'Reported metrics only. A missing metric is not a zero or a pass.',
      snapshot.vitals.metrics.length === 0
        ? <EmptyState compact icon="info" title="No vital metrics were returned" description="Check Android vitals in Play Console for crash and performance data." />
        : <div className="play-vitals">
            {snapshot.vitals.period && <p className="play-section-note">Period: {snapshot.vitals.period}</p>}
            <div className="play-vital-grid">{snapshot.vitals.metrics.map((metric) => <div className="play-vital" key={metric.key}>
              <span className="play-vital-label">{metric.label}</span>
              <strong>{formatVitalValue(metric)}</strong>
              <Badge tone={metric.state === 'critical' ? 'danger' : metric.state === 'warning' ? 'warning' : metric.state === 'ok' ? 'info' : 'neutral'}>{vitalStateLabel(metric.state)}</Badge>
            </div>)}</div>
          </div>)}
    {section('Anomalies and error issues', 'Provider-reported records are separate from snapshot warnings.',
      snapshot.anomalies.length + snapshot.errorIssues.length === 0
        ? <EmptyState compact icon="check" title="No anomaly or error records were returned" description="An empty record list does not prove there are no crashes, policy issues or production problems." />
        : <ul className="play-issues">
            {[...snapshot.anomalies, ...snapshot.errorIssues].map((issue, index) => <li key={`${issue.id}-${index}`}>
              <Badge tone={issue.severity === 'critical' ? 'danger' : issue.severity === 'warning' ? 'warning' : 'neutral'}>{issue.kind} · {issue.severity}</Badge>
              <div><strong>{issue.title}</strong>{issue.description && <p>{issue.description}</p>}<span>{issue.status} · {formatDate(issue.detectedAt)}</span></div>
            </li>)}
          </ul>)}
    {snapshot.warnings.length > 0 && section('Snapshot warnings', 'These strings came with the selected Play response.', <ul className="play-warning-list">
      {snapshot.warnings.map((warning, index) => <li key={index}><Icon name="info" size={16} /><span>{warning}</span></li>)}
    </ul>)}
  </>;
}

function MonetizationSection({ view, onOpenConsole }: {
  view: PlayPackageView;
  onOpenConsole?: (url: string, area: PlayConsoleArea) => void;
}) {
  const snapshot = view.snapshot;
  if (!snapshot) return null;
  return <section className="store-console-section">
    <SectionHeading title="Monetization" description="Read-only products and subscriptions. Prices, offers, base plans and purchases are not changed here.">
      <ConsoleLink packageName={snapshot.packageName} area="monetization" label="Open monetization in Play Console" links={snapshot.capabilities.consoleLinksData} onOpenConsole={onOpenConsole} />
    </SectionHeading>
    <div className="play-monetization-grid">
      <div>
        <h3>One-time products</h3>
        {snapshot.products.length === 0 ? <EmptyState compact icon="box" title="No one-time products were returned" description="Check one-time products in Play Console for the current catalog." />
          : <div className="store-console-table-wrap"><table className="store-console-table">
              <thead><tr><th>Product</th><th>Status</th><th>Price</th><th>Type</th></tr></thead>
              <tbody>{snapshot.products.map((product) => <tr key={product.productId}>
                <td><strong>{product.title}</strong>{product.title !== product.productId && <code>{product.productId}</code>}</td>
                <td><Badge tone={product.status.toLowerCase() === 'active' ? 'info' : 'neutral'}>{statusLabel(product.status)}</Badge></td>
                <td>{product.price === null ? 'Not reported' : `${product.price}${product.currency ? ` ${product.currency}` : ''}`}</td>
                <td>{formatPurchaseType(product.purchaseType)}</td>
              </tr>)}</tbody>
            </table></div>}
      </div>
      <div>
        <h3>Subscriptions</h3>
        {snapshot.subscriptions.length === 0 ? <EmptyState compact icon="box" title="No subscriptions were returned" description="Check subscriptions in Play Console for the current catalog." />
          : <div className="store-console-table-wrap"><table className="store-console-table">
              <thead><tr><th>Subscription</th><th>Status</th><th>Base plans</th></tr></thead>
              <tbody>{snapshot.subscriptions.map((subscription) => <tr key={subscription.productId}>
                <td><strong>{subscription.title}</strong>{subscription.title !== subscription.productId && <code>{subscription.productId}</code>}</td>
                <td><Badge tone={subscription.status.toLowerCase() === 'active' ? 'info' : 'neutral'}>{statusLabel(subscription.status)}</Badge></td>
                <td>{subscription.basePlans.length > 0 ? subscription.basePlans.join(', ') : 'Not reported'}</td>
              </tr>)}</tbody>
            </table></div>}
      </div>
    </div>
  </section>;
}

export function GooglePlayDashboard({ state, actions = {}, prepareReason = null, submitReason = null, onNavigate, onOpenConsole }: GooglePlayDashboardProps) {
  const titleId = useId();
  const replyTrigger = useRef<HTMLButtonElement>(null);
  const overviewRef = useRef<HTMLElement>(null);
  const pendingOverviewPackageRef = useRef<string | null>(null);
  const readConsentId = `${titleId}-read-consent`;
  const [reviewFilters, setReviewFilters] = useState<PlayReviewFilters>({ ...DEFAULT_PLAY_REVIEW_FILTERS });
  const selected = state.packages.find((entry) => entry.packageName === state.selectedPackageName) ?? null;
  const snapshot = selected?.snapshot ?? null;
  useEffect(() => {
    if (!pendingOverviewPackageRef.current) return;
    if (state.selectedPackageName !== pendingOverviewPackageRef.current || !snapshot) return;
    pendingOverviewPackageRef.current = null;
    overviewRef.current?.scrollIntoView({ block: 'start' });
    overviewRef.current?.focus({ preventScroll: true });
  }, [state.selectedPackageName, snapshot]);
  const inspectPackageDetails = (packageName: string) => {
    if (packageName === state.selectedPackageName && overviewRef.current) {
      overviewRef.current.scrollIntoView({ block: 'start' });
      overviewRef.current.focus({ preventScroll: true });
      return;
    }
    pendingOverviewPackageRef.current = packageName;
    actions.selectPackage?.(packageName);
  };
  const canReply = snapshot !== null && hasPlayReplyCapability(snapshot);
  const replyBlocked = !actions.startReply ? 'Reply in Play Console.'
    : !snapshot ? 'Read a Play snapshot before replying.'
      : selected?.stale ? 'This snapshot is stale after a failed refresh. Refresh before replying.'
        : !canReply ? 'This Play response did not report reply preparation and submission as available.'
          : null;
  const reviews = snapshot ? filterPlayReviews(snapshot.reviews, reviewFilters) : [];
  const packageConsole = selected ? playConsoleUrl(selected.packageName, 'overview') : null;
  const latestRelease = snapshot?.tracks.flatMap((track) => track.releases).find((release) => release.status === 'in-progress' || release.status === 'in-review')
    ?? snapshot?.tracks.flatMap((track) => track.releases)[0] ?? null;

  return <section className="store-console play-dashboard" aria-labelledby={titleId}>
    <div className="store-console-heading">
      <div>
        <span className="eyebrow">GOOGLE PLAY</span>
        <h2 id={titleId}>{snapshot?.details.title ?? selected?.label ?? 'Play portfolio'}</h2>
        <p>See your release tracks, listings and customer reviews.</p>
      </div>
      <div className="store-console-heading-actions">
        <button type="button" className="button primary" disabled={!actions.refresh || state.refreshing || !state.readEditConsent}
          aria-describedby={!state.readEditConsent ? readConsentId : undefined}
          onClick={() => actions.refresh?.(undefined, { force: true })}>
          <Icon name="refresh" size={16} />{state.refreshing ? 'Refreshing…' : 'Refresh all packages'}
        </button>
        {selected && <button type="button" className="button secondary" disabled={!actions.refresh || selected.loading || !state.readEditConsent}
          aria-describedby={!state.readEditConsent ? readConsentId : undefined}
          onClick={() => actions.refresh?.(selected.packageName, { force: true })}>Refresh selected</button>}
      </div>
    </div>

    <div className={`play-read-consent${state.readEditConsent ? ' acknowledged' : ''}`}>
      <Icon name="shield" size={17} />
      <div>
        <label>
          <input type="checkbox" checked={state.readEditConsent} disabled={!actions.acknowledgeReadEditRisk}
            onChange={(event) => actions.acknowledgeReadEditRisk?.(event.target.checked)} />
          <span>{state.readEditConsent
            ? 'I understand that reading Play publisher data opens a temporary Google Play edit (never committed; deleted after read).'
            : 'I understand that reading Play publisher data opens a temporary Google Play edit. The dashboard never commits it; it asks Google Play to delete it when the read finishes.'}</span>
        </label>
        {!state.readEditConsent && <p id={readConsentId}>If Google Play cannot confirm deletion, check the edit in Play Console before refreshing again.</p>}
      </div>
    </div>

    <div className="play-account-bar">
      <div><span className="play-account-label">Account</span><strong>{state.account.label}</strong><code className="technical-only">{state.account.id}</code></div>
      <div><span className="play-account-label">Configured packages</span><strong>{state.packages.length}</strong></div>
      <div><span className="play-account-label">Last successful read</span><strong>{formatDate(selected?.fetchedAt ?? null)}</strong></div>
      {packageConsole && <ConsoleLink packageName={selected?.packageName ?? ''} area="overview" label="Play Console" links={snapshot?.capabilities.consoleLinksData ?? null} onOpenConsole={onOpenConsole} />}
    </div>

    {state.configurationIssues.length > 0 && <div className="notice notice-warning" role="status">
      <Icon name="info" />
      <div><strong>Some Play packages were not configured</strong>
        <ul>{state.configurationIssues.map((entry, index) => <li key={`${entry.packageName}-${index}`}>{entry.packageName ? <code>{entry.packageName}</code> : 'Package'} — {entry.message}</li>)}</ul>
      </div>
    </div>}

    {state.packages.length === 0
      ? <div className="card"><EmptyState icon="android" title="No Play packages are configured" description="Set the Android application ID in Project settings, then return here." /></div>
      : <>
        <div className="play-package-list" aria-label="Configured Play packages">
          {state.packages.map((entry) => <PackageSummary key={`${entry.packageName}:${entry.authMode}`} entry={entry}
            selected={entry.packageName === state.selectedPackageName} actions={actions} onNavigate={onNavigate} onInspectDetails={inspectPackageDetails} />)}
        </div>

        {selected?.error && !snapshot && <div className="notice notice-danger" role="alert">
          <Icon name="info" />
          <div><strong>The Play snapshot could not be read</strong><p>{selected.error.message}</p><p>No Dashboard data is shown for this package. Retry only after checking the account and package.</p></div>
        </div>}
        {selected?.stale && selected.error && <div className="notice notice-warning" role="status">
          <Icon name="info" />
          <div><strong>Showing the last successful Play snapshot</strong>
            <p>Refresh failed: {selected.error.message}</p>
            <p>Successful read {formatDate(selected.fetchedAt)}. Release, review and reply state may have changed since then.</p>
          </div>
        </div>}
        {selected?.loading && !snapshot && <div className="card" role="status"><EmptyState icon="clock" title="Reading the selected Play package" description="Getting release tracks, listings and reviews from Google Play." /></div>}
        {!selected && <div className="card"><EmptyState icon="android" title="Choose a Play package" description="Select a configured package to see its last snapshot. Reading is separated from every reply action." /></div>}
        {!selected?.loading && !selected?.error && !snapshot && selected && <div className="card"><EmptyState icon="refresh" title="No Play snapshot has been read" description={state.readEditConsent ? 'Choose Refresh selected to load this app from Google Play.' : 'Review the temporary edit notice above, then choose Refresh selected.'} /></div>}

        {snapshot && selected && <>
          <Tabs defaultValue="tracks">
            <TabsList aria-label="Google Play sections">
              <TabsTrigger value="tracks">Release tracks &amp; rollouts</TabsTrigger>
              <TabsTrigger value="listings">Listings &amp; assets</TabsTrigger>
              <TabsTrigger value="reviews">Reviews{snapshot.reviewSummary.unanswered > 0 && <span className="tab-count" aria-label={`${snapshot.reviewSummary.unanswered} unanswered`}>{snapshot.reviewSummary.unanswered}</span>}</TabsTrigger>
              <TabsTrigger value="vitals">Vitals</TabsTrigger>
              <TabsTrigger value="monetization">Monetization</TabsTrigger>
              <TabsTrigger value="capabilities">Capabilities</TabsTrigger>
            </TabsList>
            <TabsContent value="tracks">
              <section className="store-console-section">
                <SectionHeading title="Release tracks & rollouts" description="Staged rollout percentages and statuses come from the selected snapshot. Changing a rollout is not supported here.">
                  <ConsoleLink packageName={selected.packageName} area="tracks" label="Open release tracks" links={snapshot.capabilities.consoleLinksData} onOpenConsole={onOpenConsole} />
                </SectionHeading>
                {snapshot.tracks.length === 0
                  ? <EmptyState compact icon="rocket" title="No release tracks were returned" description="Open release tracks in Play Console to check the latest releases." />
                  : <div className="play-tracks">{snapshot.tracks.map((track) => <div className="play-track" key={track.track}>
                      <div className="play-track-heading"><div><h3>{track.title}</h3><code className="technical-only">{track.track}</code></div><Badge tone="neutral">{track.releases.length} release{track.releases.length === 1 ? '' : 's'}</Badge></div>
                      {track.releases.length === 0
                        ? <p className="play-section-note">No releases were returned for this track.</p>
                        : <ul className="play-release-list">{track.releases.map((release, index) => <ReleaseRow key={`${release.name}-${index}`} release={release} packageName={selected.packageName} onNavigate={onNavigate} />)}</ul>}
                    </div>)}</div>}
                {(snapshot.bundles.length > 0 || snapshot.apks.length > 0) && <div className="play-artifacts">
                  <h3>Retained build artifacts</h3>
                  <p className="play-section-note">Bundles and APKs are read from the temporary edit. A retained hash does not prove the build is current, signed for release, or uploaded publicly.</p>
                  <div className="store-console-table-wrap"><table className="store-console-table">
                    <thead><tr><th>Kind</th><th>Version code</th><th className="technical-only">SHA-1</th><th className="technical-only">SHA-256</th></tr></thead>
                    <tbody>{[...snapshot.bundles.map((item) => ['Bundle', item] as const), ...snapshot.apks.map((item) => ['APK', item] as const)].map(([kind, artifact]) =>
                      <tr key={`${kind}-${artifact.versionCode}`}><td>{kind}</td><td>{artifact.versionCode}</td><td className="technical-only"><code>{artifact.sha1 ?? 'Not reported'}</code></td><td className="technical-only"><code>{artifact.sha256 ?? 'Not reported'}</code></td></tr>)}</tbody>
                  </table></div>
                </div>}
              </section>
            </TabsContent>
            <TabsContent value="listings">
              <section className="store-console-section">
                <SectionHeading title="Listings & assets" description="Localized text and asset URLs are read-only. Text edits, image uploads and review submissions stay in Play Console.">
                  <ConsoleLink packageName={selected.packageName} area="listings" label="Open store listing" links={snapshot.capabilities.consoleLinksData} onOpenConsole={onOpenConsole} />
                </SectionHeading>
                {snapshot.listings.length === 0
                  ? <EmptyState compact icon="metadata" title="No localized listings were returned" description="Open the store listing in Play Console to check available languages." />
                  : <div className="play-listings">{snapshot.listings.map((listing) => <article className="play-listing" key={listing.language}>
                      <div className="play-listing-heading"><div><Badge tone="neutral">{listing.language}</Badge><h3>{listing.title || 'No title reported'}</h3></div>{listing.video && safeAssetUrl(listing.video) && <a className="text-button" href={safeAssetUrl(listing.video) ?? undefined} target="_blank" rel="noopener noreferrer">Open video ↗</a>}</div>
                      <p><strong>Short description</strong>{listing.shortDescription || 'Not reported'}</p>
                      <details><summary>Full description</summary><p>{listing.fullDescription || 'Not reported'}</p></details>
                    </article>)}</div>}
                <div className="play-assets-grid">
                  <div>
                    <h3>Image groups</h3>
                    {snapshot.images.length === 0 ? <p className="play-section-note">No image groups were returned.</p>
                      : <ul className="play-asset-list">{snapshot.images.map((group, index) => <li key={`${group.language}-${group.imageType}-${index}`}>
                          <div><strong>{group.imageType}</strong><span>{group.language || 'Language not reported'} · {group.urls.length} URL{group.urls.length === 1 ? '' : 's'}</span></div>
                          <div className="play-asset-links">{group.urls.map((url, offset) => {
                            const safe = safeAssetUrl(url);
                            return safe ? <a key={`${safe}-${offset}`} href={safe} target="_blank" rel="noopener noreferrer">Asset {offset + 1} ↗</a> : <span key={`${url}-${offset}`}>Unsupported URL</span>;
                          })}</div>
                        </li>)}</ul>}
                  </div>
                  <div>
                    <h3>Countries & testers</h3>
                    {snapshot.countries.length === 0
                      ? <p className="play-section-note">No country availability was returned.</p>
                      : <ul className="play-tester-list">{snapshot.countries.map((entry) => <li key={entry.track || 'countries'}>
                          <strong>{entry.track || 'Reported countries'}</strong>
                          <span>{entry.countries.length > 0 ? entry.countries.join(', ') : 'No country codes reported'}
                            {entry.restOfWorld === true ? ' · rest of world included' : ''}{entry.syncWithProduction === true ? ' · synced with production' : ''}</span>
                        </li>)}</ul>}
                    {snapshot.testers.length === 0 ? <p className="play-section-note">No tester groups were returned.</p>
                      : <ul className="play-tester-list">{snapshot.testers.map((tester) => <li key={tester.track}><strong>{tester.track}</strong><span>{tester.googleGroups.length} Google group{tester.googleGroups.length === 1 ? '' : 's'} · {tester.emailAddresses.length} email address{tester.emailAddresses.length === 1 ? '' : 'es'}</span></li>)}</ul>}
                  </div>
                </div>
              </section>
            </TabsContent>
            <TabsContent value="reviews">
              <section className="store-console-section">
                <SectionHeading title="Reviews" description={snapshot.reviewSummary.available
                  ? `${snapshot.reviewSummary.total.toLocaleString()} reported · ${snapshot.reviewSummary.unanswered.toLocaleString()} unanswered. Reply text is prepared locally and submitted only after the approval checkbox below.`
                  : 'The provider did not return a review summary. Filters and reply controls cannot be treated as complete review state.'}>
                  <ConsoleLink packageName={selected.packageName} area="reviews" label="Open reviews" links={snapshot.capabilities.consoleLinksData} onOpenConsole={onOpenConsole} />
                </SectionHeading>
                {!snapshot.reviewSummary.available && <div className="notice notice-warning" role="status">
                  <Icon name="info" /><div><strong>Reviews are unavailable in this snapshot</strong>
                    <p>{snapshot.reviewSummary.error?.message ?? 'No review summary was returned.'}</p>
                    <p>An unavailable summary is not zero reviews and does not prove there are no unanswered reviews.</p></div>
                </div>}
                {snapshot.reviewSummary.available && <div className="play-rating-summary">
                  <div><span>Average</span><strong>{snapshot.reviewSummary.averageRating === null ? 'Not reported' : `${snapshot.reviewSummary.averageRating} / 5`}</strong></div>
                  <div><span>Answered</span><strong>{snapshot.reviewSummary.answered.toLocaleString()}</strong></div>
                  <div><span>Unanswered</span><strong>{snapshot.reviewSummary.unanswered.toLocaleString()}</strong></div>
                  <div className="play-rating-bars">{[5, 4, 3, 2, 1].map((star) => {
                    const count = snapshot.reviewSummary.ratingCounts[star as 1 | 2 | 3 | 4 | 5];
                    const total = Object.values(snapshot.reviewSummary.ratingCounts).reduce((sum, value) => sum + value, 0);
                    return <div key={star}><span>{star} star</span><span className="play-rating-bar"><progress className="play-rating-meter" max={100} value={total === 0 ? 0 : Math.round((count / total) * 100)} aria-hidden="true" /></span><span>{count}</span></div>;
                  })}</div>
                </div>}
                <RatingCounts filters={reviewFilters} onChange={setReviewFilters} />
                <p className="play-section-note" role="status">Showing {reviews.length} of {snapshot.reviews.length} reviews.</p>
                {snapshot.reviews.length === 0
                  ? <EmptyState compact icon="list" title={snapshot.reviewSummary.available ? 'No reviews were returned' : 'Reviews could not be read'}
                      description={snapshot.reviewSummary.available
                        ? 'An empty review list is not evidence that the app has no reviews. Ratings and review availability can change in Play Console.'
                        : 'The provider did not return a review list. This unavailable state is not zero reviews.'} />
                  : reviews.length === 0
                    ? <EmptyState compact icon="search" title="No reviews match these filters" description="Clear the rating, reply or search filters to see the reviews returned in this snapshot." />
                    : <ul className="play-review-list">{reviews.map((review) => <ReviewRow key={review.reviewId} review={review}
                        disabledReason={replyBlocked} onReply={actions.startReply ? (trigger) => {
                          replyTrigger.current = trigger;
                          actions.startReply?.(review.reviewId);
                        } : undefined} />)}</ul>}
              </section>
            </TabsContent>
            <TabsContent value="vitals">
              <VitalsSection view={selected} />
            </TabsContent>
            <TabsContent value="monetization">
              <MonetizationSection view={selected} onOpenConsole={onOpenConsole} />
            </TabsContent>
            <TabsContent value="capabilities">
              <section className="store-console-section">
                <SectionHeading title="Limitations and console links" description="This dashboard is not the Play Console and does not add unreported capabilities." />
                <ul className="play-limitations">
                  <li><strong>Snapshot, not live state.</strong> A successful read is bounded in time. Release percentages, reviews and policy issues can change immediately after it returns.</li>
                  <li><strong>Temporary read edit.</strong> Publisher details, tracks, artifacts, listings, images, countries and testers are read through a temporary Play edit. Mobile Release Kit never commits it and deletes it in cleanup; a cleanup failure is shown instead of treated as success.</li>
                  <li><strong>No automatic write.</strong> A review reply is a separate prepare + exact confirmation step. It publishes Store content but does not commit the read edit. Nothing is submitted until the approval checkbox is checked.</li>
                  <li><strong>No credential display.</strong> Credential selection is handled by the local desktop service. Tokens, service-account JSON and stored credentials are never rendered here.</li>
                  <li><strong>Unsupported writes stay in Console.</strong> Uploads, release creation, rollout changes, listing/image edits, pricing, product configuration and review deletion have no controls in this dashboard.</li>
                  <li><strong>Capabilities are reported, not assumed.</strong> If a snapshot does not report reply preparation or submission, the reply control is disabled with an explicit reason.</li>
                  <li><strong>Error and empty states come from actual data.</strong> Missing lists, malformed records and failed refreshes are not filled with examples or treated as passes. A failed review read is unavailable, not zero reviews.</li>
                </ul>
                <div className="play-console-links">
                  {(['overview', 'tracks', 'listings', 'reviews', 'vitals', 'monetization', 'testers'] as const).map((area) =>
                    <ConsoleLink key={area} packageName={selected.packageName} area={area} links={snapshot.capabilities.consoleLinksData} label={area === 'overview' ? 'Overview' : statusLabel(area)} onOpenConsole={onOpenConsole} />)}
                </div>
                <p className="play-section-note">Console links open the provider in a separate page. They do not carry credentials, approve edits or prove that a Play action completed.</p>
              </section>
            </TabsContent>
          </Tabs>

          <section className="store-console-section play-overview" ref={overviewRef} tabIndex={-1}>
            <SectionHeading title="Overview" description="Details reported by the selected Play response. This is not a live or release-ready assessment.">
              <div className="store-console-heading-actions">
                {onNavigate && <button type="button" className="button small secondary" onClick={() => onNavigate({ page: 'listing', packageName: selected.packageName })}>Listing</button>}
                <ConsoleLink packageName={selected.packageName} area="overview" label="Open overview" links={snapshot.capabilities.consoleLinksData} onOpenConsole={onOpenConsole} />
              </div>
            </SectionHeading>
            <div className="play-overview-grid">
              <div className="play-overview-facts">
                <dl>
                  <div><dt>Package</dt><dd><code>{snapshot.packageName}</code></dd></div>
                  <div><dt>Details</dt><dd>{snapshot.details.available
                    ? <>{snapshot.details.developerName || 'Developer name not reported'}{(snapshot.details.developerEmail || snapshot.details.developerPhone) && <><br /><span>{[snapshot.details.developerEmail, snapshot.details.developerPhone].filter(Boolean).join(' · ')}</span></>}{snapshot.details.developerWebsite && <><br /><span>{snapshot.details.developerWebsite}</span></>}</>
                    : snapshot.details.error ? <span className="play-error-label">Unavailable: {snapshot.details.error.message}</span> : 'Not reported'}</dd></div>
                  <div><dt>Category</dt><dd>{snapshot.details.category || 'Not reported'}</dd></div>
                  <div><dt>Default language</dt><dd>{snapshot.details.defaultLanguage || 'Not reported'}</dd></div>
                  <div><dt>Provider status</dt><dd>{snapshot.details.status ? statusLabel(snapshot.details.status) : 'Not reported'}</dd></div>
                  <div><dt>Authentication</dt><dd>{selected.authMode === 'vault' ? 'Saved credential' : 'Application default credentials'}</dd></div>
                </dl>
              </div>
              <div className="play-overview-metrics">
                <div><span>Rating</span><strong>{snapshot.reviewSummary.averageRating === null ? 'Not reported' : `${snapshot.reviewSummary.averageRating} / 5`}</strong></div>
                <div><span>Reviews</span><strong>{snapshot.reviewSummary.available ? snapshot.reviewSummary.total.toLocaleString() : 'Unavailable'}</strong><small>{snapshot.reviewSummary.available ? `${snapshot.reviewSummary.unanswered.toLocaleString()} unanswered` : snapshot.reviewSummary.error?.message ?? 'No review summary was returned'}</small></div>
                <div><span>Release tracks</span><strong>{snapshot.tracks.length}</strong><small>{snapshot.bundles.length} bundle{snapshot.bundles.length === 1 ? '' : 's'} · {snapshot.apks.length} APK{snapshot.apks.length === 1 ? '' : 's'}</small></div>
                <div><span>Listings</span><strong>{snapshot.listings.length}</strong><small>{new Set(snapshot.countries.flatMap((entry) => entry.countries)).size} countr{new Set(snapshot.countries.flatMap((entry) => entry.countries)).size === 1 ? 'y' : 'ies'} across {snapshot.countries.length} track{snapshot.countries.length === 1 ? '' : 's'}</small></div>
              </div>
            </div>
            {latestRelease && <div className="play-latest-release">
              <span>Latest reported release</span>
              <strong>{latestRelease.name || latestRelease.versionCodes.join(', ') || 'Unnamed release'}</strong>
              <Badge tone={releaseTone(latestRelease.status)} dot>{statusLabel(latestRelease.status)}</Badge>
              <span>{latestRelease.userFraction === null ? 'Rollout not reported' : `${Math.round(latestRelease.userFraction * 100)}% rollout`}</span>
            </div>}
            <div className="play-capabilities technical-only">
              <Badge tone={snapshot.capabilities.snapshot ? 'info' : 'neutral'}>Snapshot {snapshot.capabilities.snapshot ? 'reported' : 'not reported'}</Badge>
              <Badge tone={snapshot.capabilities.prepareReply ? 'info' : 'neutral'}>Prepare reply {snapshot.capabilities.prepareReply ? 'available' : 'not reported'}</Badge>
              <Badge tone={snapshot.capabilities.submitReply ? 'info' : 'neutral'}>Submit reply {snapshot.capabilities.submitReply ? 'available' : 'not reported'}</Badge>
              <Badge tone={snapshot.capabilities.temporaryEdit.cleanupError ? 'danger' : snapshot.capabilities.temporaryEdit.deleted ? 'info' : 'warning'}>
                Temporary read edit {snapshot.capabilities.temporaryEdit.created
                  ? snapshot.capabilities.temporaryEdit.deleted ? 'deleted in cleanup' : 'cleanup not confirmed'
                  : 'not reported'}
              </Badge>
              {snapshot.capabilities.runtimePartial && <Badge tone="warning">Partial read</Badge>}
              {snapshot.capabilities.authModes.map((mode) => <Badge tone="neutral" key={mode}>{mode === 'vault' ? 'Vault' : 'ADC'} reported</Badge>)}
            </div>
            {snapshot.capabilities.temporaryEdit.cleanupError && <div className="notice notice-danger" role="alert">
              <Icon name="info" /><div><strong>Temporary Play edit cleanup needs attention</strong>
                <p>{snapshot.capabilities.temporaryEdit.cleanupError.message}</p>
                <p>Do not assume the read-only edit was deleted. Check Play Console before another refresh.</p></div>
            </div>}
          </section>
        </>}
      </>}

    {state.reply && <PlayReviewReplyApproval reply={state.reply} prepareReason={prepareReason} submitReason={submitReason}
      onTextChange={(text) => actions.setReplyText?.(text)} onPrepare={() => actions.prepareReply?.()}
      onAcknowledge={(checked) => actions.acknowledgeEditRisk?.(checked)} onSubmit={() => actions.submitReply?.()}
      onCancel={() => {
        actions.cancelReply?.();
        if (replyTrigger.current?.isConnected) replyTrigger.current.focus();
      }} />}
  </section>;
}

export type {
  PlayAuthMode, PlayConsoleArea, PlayConsoleLinks, PlayDashboardView, PlayNavigationTarget, PlayPackageView, PlayReplyView,
} from '../../storeConsole/playTypes.ts';
