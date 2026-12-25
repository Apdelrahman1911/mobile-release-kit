import { useId, useState } from 'react';
import { Badge, EmptyState, SectionHeading } from '../Common.tsx';
import { Dialog, DialogContent, DialogTitle } from '../../ui/dialog.tsx';
import { Icon } from '../Icon.tsx';
import type { Tone } from '../../certainty.ts';
import type {
  StorePlatform, StoreProvider, UnifiedAttentionItem, UnifiedStoreApp, UnifiedStoreFilters,
  UnifiedStoreKpis, UnifiedStoreReview, UnifiedStoreStatus, UnifiedStoreView,
} from '../../storeConsole/unifiedStore.ts';
import {
  UNIFIED_STORE_STATUS_LABELS, UNIFIED_STORE_STATUSES,
} from '../../storeConsole/unifiedStore.ts';
import { PLAY_REPLY_MAX_LENGTH, playReplyTextReason } from '../../storeConsole/playProtocol.ts';
import '../store-console/store-console.css';

export type UnifiedStoreRoute =
  | { page: 'details'; provider: StoreProvider; appId: string; appName: string }
  | { page: 'build'; provider: StoreProvider; appId: string; appName: string }
  | { page: 'listing'; provider: StoreProvider; appId: string; appName: string; language?: string }
  | { page: 'accounts'; provider: StoreProvider; appId?: string; appName?: string };

export interface UnifiedStoreNavigation {
  details: (app: UnifiedStoreApp) => void;
  build: (app: UnifiedStoreApp) => void;
  listing: (app: UnifiedStoreApp, language?: string) => void;
  accounts: (provider: StoreProvider, app?: UnifiedStoreApp) => void;
}

export interface UnifiedStorePortfolioActions {
  refresh: (options?: { force?: boolean }) => void;
  updateFilters: (patch: Partial<UnifiedStoreFilters>) => void;
  resetFilters: () => void;
}

export interface UnifiedStorePortfolioProps {
  state: UnifiedStoreView;
  actions?: Partial<UnifiedStorePortfolioActions>;
  onOpenDetails?: (app: UnifiedStoreApp) => void;
  onOpenBuild?: (app: UnifiedStoreApp) => void;
  onOpenListing?: (app: UnifiedStoreApp, language?: string) => void;
  onOpenAccounts?: (provider: StoreProvider, app?: UnifiedStoreApp) => void;
  onNavigate?: (route: UnifiedStoreRoute) => void;
  onSubmitReviewReply?: (review: UnifiedStoreReview, text: string, editConsent: boolean) => void;
  onOpenReview?: (review: UnifiedStoreReview) => void;
}

function formatDate(value: string | number | null): string {
  if (value === null) return 'Not reported';
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? `${date.toISOString().replace('T', ' ').slice(0, 16)} UTC` : 'Not reported';
}

function providerLabel(provider: StoreProvider): string {
  return provider === 'apple' ? 'App Store' : 'Google Play';
}

function platformLabel(platform: StorePlatform): string {
  return platform === 'ios' ? 'iOS' : 'Android';
}

function statusTone(status: UnifiedStoreStatus): Tone {
  if (status === 'live') return 'info';
  if (status === 'rejected') return 'danger';
  if (status === 'paused' || status === 'in-review' || status === 'processing') return 'warning';
  if (status === 'unknown') return 'neutral';
  return 'neutral';
}

function severityTone(severity: UnifiedAttentionItem['severity']): Tone {
  return severity === 'critical' ? 'danger' : severity === 'warning' ? 'warning' : 'neutral';
}

function Kpi({ label, value, detail }: { label: string; value: string | number; detail?: string }) {
  return <div className="unified-kpi"><span>{label}</span><strong>{value}</strong>{detail && <small>{detail}</small>}</div>;
}

function KpiGrid({ kpis }: { kpis: UnifiedStoreKpis }) {
  const attentionParts: string[] = [];
  if (kpis.unansweredReviews > 0) {
    attentionParts.push(`${kpis.unansweredReviews.toLocaleString()} unanswered ${kpis.unansweredReviews === 1 ? 'review' : 'reviews'}`);
  }
  if (kpis.warningCount > 0 || attentionParts.length === 0) {
    attentionParts.push(`${kpis.warningCount} ${kpis.warningCount === 1 ? 'warning' : 'warnings'}`);
  }
  if (kpis.taskCount > 0 || attentionParts.length < 2) {
    attentionParts.push(`${kpis.taskCount} ${kpis.taskCount === 1 ? 'task' : 'tasks'}`);
  }
  if (kpis.issueCount > 0 || attentionParts.length < 3) {
    attentionParts.push(`${kpis.issueCount} ${kpis.issueCount === 1 ? 'issue' : 'issues'}`);
  }
  return <div className="unified-kpis" aria-label="Store portfolio key figures">
    <Kpi label="Apps" value={kpis.totalApps} detail={`${kpis.appleApps} App Store · ${kpis.googleApps} Google Play`} />
    <Kpi label="Live" value={kpis.liveApps} detail={`${kpis.inReviewApps} in review · ${kpis.pendingReleaseApps} pending`} />
    <Kpi label="Reviews" value={kpis.totalReviews.toLocaleString()} detail={`${kpis.unansweredReviews.toLocaleString()} unanswered`} />
    <Kpi label="Average rating" value={kpis.averageRating === null ? 'Not reported' : `${kpis.averageRating} / 5`} detail={kpis.averageRating === null ? 'No rated app reported' : 'Weighted by reported review counts'} />
    <Kpi label="Attention" value={kpis.needsAttentionApps} detail={attentionParts.join(' · ')} />
  </div>;
}

function FilterBar({ filters, actions }: { filters: UnifiedStoreFilters; actions: Partial<UnifiedStorePortfolioActions> }) {
  const [more, setMore] = useState(false);
  const extraId = useId();
  const extraCount = [filters.platform !== 'all', !!filters.updatedFrom, !!filters.updatedTo].filter(Boolean).length;
  const disabled = !actions.updateFilters;
  const update = (patch: Partial<UnifiedStoreFilters>) => actions.updateFilters?.(patch);
  return <div className="unified-filters" role="group" aria-label="Portfolio filters">
    <label className="unified-search">Search
      <input type="search" value={filters.search} maxLength={200} disabled={disabled} placeholder="Name, ID or version"
        onChange={(event) => update({ search: event.target.value })} />
    </label>
    <label>Provider
      <select value={filters.provider} disabled={disabled} onChange={(event) => update({ provider: event.target.value as UnifiedStoreFilters['provider'] })}>
        <option value="all">Both providers</option><option value="apple">App Store</option><option value="google">Google Play</option>
      </select>
    </label>
    <label>Status
      <select value={filters.status} disabled={disabled} onChange={(event) => update({ status: event.target.value as UnifiedStoreFilters['status'] })}>
        <option value="all">All statuses</option>
        {UNIFIED_STORE_STATUSES.map((status) => <option key={status} value={status}>{UNIFIED_STORE_STATUS_LABELS[status]}</option>)}
      </select>
    </label>
    <button type="button" className="button small secondary" aria-controls={extraId} aria-expanded={more} onClick={() => setMore(!more)}>More filters{extraCount > 0 ? ` (${extraCount})` : ''}</button>
    <button type="button" className="text-button" disabled={!actions.resetFilters} onClick={actions.resetFilters}>Reset filters</button>
    <div className="portfolio-extra-filters" id={extraId} hidden={!more}>
      <label>Platform
        <select value={filters.platform} disabled={disabled} onChange={(event) => update({ platform: event.target.value as UnifiedStoreFilters['platform'] })}>
          <option value="all">All platforms</option><option value="ios">iOS</option><option value="android">Android</option>
        </select>
      </label>
      <label>Updated from
        <input type="date" value={filters.updatedFrom} disabled={disabled} onChange={(event) => update({ updatedFrom: event.target.value })} />
      </label>
      <label>Updated to
        <input type="date" value={filters.updatedTo} disabled={disabled} onChange={(event) => update({ updatedTo: event.target.value })} />
      </label>
    </div>
  </div>;
}

function AppActions({ app, nav }: { app: UnifiedStoreApp; nav: Partial<UnifiedStoreNavigation> }) {
  const identityId = useId();
  return <div className="unified-row-actions">
    <span hidden id={identityId}>{app.name} on {providerLabel(app.provider)}</span>
    <button type="button" className="text-button" aria-describedby={identityId} disabled={!nav.details} onClick={() => nav.details?.(app)}>Details</button>
    <details><summary>More actions</summary>
      <button type="button" className="text-button" disabled={!nav.build} onClick={() => nav.build?.(app)}>Build</button>
      <button type="button" className="text-button" disabled={!nav.listing} onClick={() => nav.listing?.(app)}>Listing</button>
      <button type="button" className="text-button" disabled={!nav.accounts} onClick={() => nav.accounts?.(app.provider, app)}>Accounts</button>
      {app.consoleUrl && <a className="text-button" href={app.consoleUrl} target="_blank" rel="noopener noreferrer">Console ↗</a>}
    </details>
  </div>;
}

function formatTestingStatus(raw: string): string {
  if (!/^[a-z0-9_-]+\s*\([a-z0-9_-]+\)/i.test(raw)) return raw;
  return raw.split(/\s*,\s*/).map((part) => {
    const match = /^([a-z0-9_-]+)\s*\(([^)]+)\)$/i.exec(part.trim());
    if (!match) return part;
    const [, rawTrack = '', rawStatus = ''] = match;
    const track = rawTrack.replace(/[_-]+/g, ' ').replace(/^./, (c) => c.toUpperCase());
    const status = rawStatus.replace(/[_-]+/g, ' ').replace(/^./, (c) => c.toUpperCase());
    return `${track} (${status})`;
  }).join(' · ');
}

function AppTable({ apps, nav }: { apps: UnifiedStoreApp[]; nav: Partial<UnifiedStoreNavigation> }) {
  return <div className="store-console-table-wrap"><table className="store-console-table unified-table">
    <thead><tr><th>App</th><th>Status</th><th>Live version</th><th>Reviews</th><th>Attention</th><th>Updated</th><th>Open</th></tr></thead>
    <tbody>{apps.map((app) => {
      return <tr key={app.key}>
        <td>
          <div className="unified-app-cell">
            <Badge tone={app.provider === 'apple' ? 'neutral' : 'info'} dot>{providerLabel(app.provider)}</Badge>
            <strong>{app.name}</strong>
            <code className="technical-only">{app.provider === 'google' ? app.packageName : app.bundleId}</code>
            <span className="technical-only">{platformLabel(app.platform)} · {app.accountLabel}</span>
          </div>
        </td>
        <td><Badge tone={statusTone(app.status)}>{UNIFIED_STORE_STATUS_LABELS[app.status]}</Badge>{app.testingStatus && <small>{formatTestingStatus(app.testingStatus)}</small>}</td>
        <td>{app.liveVersion ?? 'Not reported'}</td>
        <td>{app.rating === null ? 'No rating' : `${app.rating} / 5`}<small>{app.reviewCount.toLocaleString()} reviews · {app.unansweredReviews.toLocaleString()} unanswered</small></td>
        <td>{app.warningCount + app.taskCount + app.issueCount > 0
          ? <span>{app.warningCount} warning{app.warningCount === 1 ? '' : 's'} · {app.taskCount} task{app.taskCount === 1 ? '' : 's'} · {app.issueCount} issue{app.issueCount === 1 ? '' : 's'}</span>
          : app.unansweredReviews > 0 ? <span>{app.unansweredReviews} {app.unansweredReviews === 1 ? 'review needs' : 'reviews need'} a reply</span> : <span>None reported</span>}</td>
        <td>{formatDate(app.updatedAt)}</td>
        <td><AppActions app={app} nav={nav} /></td>
      </tr>;
    })}</tbody>
  </table></div>;
}

function AttentionList({ items, apps, nav }: { items: UnifiedAttentionItem[]; apps: UnifiedStoreApp[]; nav: Partial<UnifiedStoreNavigation> }) {
  if (items.length === 0) return <EmptyState compact icon="check" title="No items need attention in this view" description="No warnings, tasks, issues or unanswered reviews were returned for this selection." />;
  return <ul className="unified-attention">{items.map((item) => {
    const app = item.appId === null ? undefined : apps.find((entry) => entry.provider === item.provider && entry.appId === item.appId);
    return <li key={item.id}>
      <Badge tone={severityTone(item.severity)}>{item.kind}</Badge>
      <div>
        <strong>{item.title}</strong>
        <span>{item.provider === 'portfolio' ? 'Portfolio' : `${providerLabel(item.provider)} · ${item.appName}`}{item.platform ? ` · ${platformLabel(item.platform)}` : ''}</span>
        {item.detail && <p>{item.detail}</p>}
      </div>
      {app && nav.details && <button type="button" className="text-button" onClick={() => nav.details?.(app)}>Open app</button>}
    </li>;
  })}</ul>;
}

export function UnifiedReviewReplyApproval({ review, text, acknowledged, onTextChange, onAcknowledge, onSubmit, onCancel, submitReason = null }: {
  review: UnifiedStoreReview;
  text: string;
  acknowledged: boolean;
  onTextChange: (text: string) => void;
  onAcknowledge: (acknowledged: boolean) => void;
  onSubmit: () => void;
  onCancel: () => void;
  submitReason?: string | null;
}) {
  const titleId = useId();
  const textReason = playReplyTextReason(text);
  const google = review.provider === 'google';
  const canSubmit = textReason === null && acknowledged && submitReason === null;
  return <Dialog open onOpenChange={(open) => { if (!open) onCancel(); }}>
    <DialogContent size="lg" showClose={false} aria-describedby={undefined}>
      <div className="play-modal-heading">
        <div><span className="eyebrow">EXPLICIT STORE REVIEW REPLY APPROVAL</span><DialogTitle>Reply on {providerLabel(review.provider)}</DialogTitle></div>
        <button type="button" className="icon-button" aria-label="Close review reply approval" onClick={onCancel}><Icon name="close" /></button>
      </div>
      <div className="play-modal-review">
        <p><strong>{review.authorName}</strong> · {review.appName} · {review.rating === null ? 'No rating reported' : `${review.rating} of 5 stars`}</p>
        <p>{review.text || 'No review text was returned.'}</p>
        {review.reply && <p><strong>Existing reply:</strong> {review.reply.text}</p>}
      </div>
      <label className="play-reply-field">Reply text
        <textarea value={text} maxLength={PLAY_REPLY_MAX_LENGTH} rows={6} aria-invalid={textReason !== null}
          aria-describedby={`${titleId}-text-reason`} onChange={(event) => onTextChange(event.target.value)} />
      </label>
      <p id={`${titleId}-text-reason`} className="play-inline-reason">{textReason ?? `${text.length} of ${PLAY_REPLY_MAX_LENGTH} characters.`}</p>
      <div className="play-edit-warning">
        <Icon name="shield" size={19} />
        <div>
          <strong>{google ? 'Submitting publishes this reply as public Google Play content.' : 'Submitting publishes an App Store Connect response.'}</strong>
          <p>{google
            ? 'Check the review and your reply before publishing to Google Play.'
            : 'Check the review and your reply before publishing to the App Store.'}</p>
          <p>If publication is interrupted, check the store before submitting again.</p>
        </div>
      </div>
      <label className="play-acknowledgement">
        <input type="checkbox" checked={acknowledged} onChange={(event) => onAcknowledge(event.target.checked)} />
        <span>{google
          ? 'I understand the snapshot read used a temporary, never-committed Google Play edit and that submitting publishes this exact reply publicly. I have reviewed the text above.'
          : 'I understand that submitting publishes this exact reply publicly to the App Store. I have reviewed the text above.'}</span>
      </label>
      {submitReason && <p className="play-inline-reason" role="status">{submitReason}</p>}
      <div className="play-modal-actions">
        <button type="button" className="button secondary" onClick={onCancel}>Cancel</button>
        <button type="button" className="button primary" disabled={!canSubmit} onClick={onSubmit}>Submit approved reply</button>
      </div>
    </DialogContent>
  </Dialog>;
}

function ReviewList({ reviews, onSubmitReply, onOpenReview }: {
  reviews: UnifiedStoreReview[];
  onSubmitReply?: (review: UnifiedStoreReview, text: string, editConsent: boolean) => void;
  onOpenReview?: (review: UnifiedStoreReview) => void;
}) {
  const [draft, setDraft] = useState<{ review: UnifiedStoreReview; text: string; acknowledged: boolean } | null>(null);
  const close = () => setDraft(null);
  return <>
    {reviews.length === 0
      ? <EmptyState compact icon="list" title="No provider reviews match these filters" description="Check your filters or open the store dashboard for the latest reviews." />
      : <ul className="unified-review-list">{reviews.map((review) => <li key={review.key}>
          <div className="unified-review-heading">
            <div><Badge tone={review.provider === 'apple' ? 'neutral' : 'info'}>{providerLabel(review.provider)}</Badge><strong>{review.appName}</strong></div>
            <Badge tone={review.needsReply ? 'warning' : 'info'}>{review.needsReply ? 'Needs a reply' : `Reply ${review.reply?.state ?? 'unknown'}`}</Badge>
          </div>
          <p className="unified-review-meta">{review.authorName} · {review.rating === null ? 'No rating' : `${review.rating} of 5 stars`} · {platformLabel(review.platform)}
            {review.country ? ` · ${review.country}` : ''} · submitted {formatDate(review.submittedAt)}</p>
          <p className="unified-review-text">{review.text || 'No review text was returned.'}</p>
          {review.reply && <div className="play-review-reply"><strong>Existing reply</strong><p>{review.reply.text}</p><span>{formatDate(review.reply.updatedAt)}</span></div>}
          <div className="unified-review-actions">
            {onSubmitReply && <button type="button" className="button small secondary" aria-haspopup="dialog" onClick={() => setDraft({ review, text: review.reply?.text ?? '', acknowledged: false })}>
              {review.reply ? 'Approve updated reply' : 'Approve reply'}
            </button>}
            {onOpenReview && <button type="button" className="text-button" onClick={() => onOpenReview(review)}>Open review</button>}
          </div>
        </li>)}</ul>}
    {onSubmitReply && draft && reviews.some(review => review.key === draft.review.key) && <UnifiedReviewReplyApproval review={draft.review} text={draft.text} acknowledged={draft.acknowledged}
      onTextChange={(text) => setDraft((current) => current ? { ...current, text, acknowledged: false } : null)}
      onAcknowledge={(acknowledged) => setDraft((current) => current ? { ...current, acknowledged } : null)}
      onSubmit={() => {
        if (!draft || !draft.acknowledged || playReplyTextReason(draft.text) !== null || !onSubmitReply) return;
        onSubmitReply(draft.review, draft.text.trim(), true);
        setDraft(null);
      }}
      onCancel={close} />}
  </>;
}

export function UnifiedStorePortfolio({ state, actions = {}, onOpenDetails, onOpenBuild, onOpenListing, onOpenAccounts, onNavigate, onSubmitReviewReply, onOpenReview }: UnifiedStorePortfolioProps) {
  const titleId = useId();
  const nav: Partial<UnifiedStoreNavigation> = {
    details: onOpenDetails ?? (onNavigate ? (app) => onNavigate({ page: 'details', provider: app.provider, appId: app.appId, appName: app.name }) : undefined),
    build: onOpenBuild ?? (onNavigate ? (app) => onNavigate({ page: 'build', provider: app.provider, appId: app.appId, appName: app.name }) : undefined),
    listing: onOpenListing ?? (onNavigate ? (app, language) => onNavigate({ page: 'listing', provider: app.provider, appId: app.appId, appName: app.name, ...(language ? { language } : {}) }) : undefined),
    accounts: onOpenAccounts ?? (onNavigate ? (provider, app) => onNavigate({ page: 'accounts', provider, ...(app ? { appId: app.appId, appName: app.name } : {}) }) : undefined),
  };
  const filteredApps = state.apps;
  const reviews = state.reviews;
  const attention = state.attention;
  const title = 'Store portfolio';
  const hasFilters = state.filters.provider !== 'all' || state.filters.platform !== 'all' || state.filters.status !== 'all'
    || state.filters.search !== '' || state.filters.updatedFrom !== '' || state.filters.updatedTo !== '';

  return <section className="store-console unified-portfolio" aria-labelledby={titleId}>
    <div className="store-console-heading">
      <div>
        <span className="eyebrow technical-only">APP STORE + GOOGLE PLAY</span>
        <h2 id={titleId}>{title}</h2>
        <p className="technical-only">One normalized view of provider records. Provider status, versions, reviews and warnings remain separate facts; filtering never rewrites them.</p>
      </div>
      <div className="store-console-heading-actions">
        <button type="button" className="button primary" disabled={!actions.refresh || state.refreshing}
          onClick={() => actions.refresh?.({ force: true })}><Icon name="refresh" size={16} />{state.refreshing ? 'Refreshing…' : 'Refresh portfolio'}</button>
        {state.fetchedAt !== null && <span className="unified-read-time">Last successful read<br /><strong>{formatDate(state.fetchedAt)}</strong></span>}
      </div>
    </div>

    {state.configurationIssues.length > 0 && <div className="notice notice-warning" role="status">
      <Icon name="info" /><div><strong>Some account or package entries were not configured</strong>
        <ul>{state.configurationIssues.map((issue, index) => <li key={`${issue.key}-${index}`}>{issue.key ? <code>{issue.key}</code> : 'Configuration'} — {issue.message}</li>)}</ul>
      </div>
    </div>}
    {state.error && !state.stale && <div className="notice notice-danger" role="alert">
      <Icon name="info" /><div><strong>The Store portfolio could not be read</strong><p>{state.error.message}</p><p>Check your account and app settings, then refresh the portfolio.</p></div>
    </div>}
    {state.stale && state.error && <div className="notice notice-warning" role="status">
      <Icon name="info" /><div><strong>Showing the last successful portfolio</strong><p>Refresh failed: {state.error.message}</p>
        <p>Successful read {formatDate(state.fetchedAt)}. Statuses, versions and review replies may have changed since then.</p></div>
    </div>}
    {state.loading && <div className="card" role="status"><EmptyState icon="clock" title="Reading the Store portfolio" description="Getting apps, reviews and release information from your stores." /></div>}

    {!state.loading && !state.error && state.fetchedAt === null && <EmptyState icon="refresh" title="Load your store portfolio" description="Refresh the portfolio to see apps and reviews from your configured stores." />}
    {!state.loading && state.fetchedAt !== null && <>
      <KpiGrid kpis={state.kpis} />
      <FilterBar filters={state.filters} actions={actions} />
      <p className="unified-result-line" role="status">Showing {filteredApps.length} of {state.kpis.totalApps} apps · {reviews.length} reviews shown · {attention.length} attention item{attention.length === 1 ? '' : 's'}
        {hasFilters ? ' · filters active' : ''}</p>

      <section className="store-console-section">
        <SectionHeading title="Apps">
          <Badge tone="neutral">{filteredApps.length} shown</Badge>
        </SectionHeading>
        {state.kpis.totalApps === 0
          ? <EmptyState icon="box" title="No app records were returned" description="Select an account and configure its apps, then refresh the portfolio." />
          : filteredApps.length === 0
            ? <EmptyState icon="search" title="No apps match your current filters" description="Reset the filters to see all apps in this portfolio.">
                <button type="button" className="button secondary" disabled={!actions.resetFilters} onClick={actions.resetFilters}>Reset filters</button>
              </EmptyState>
            : <AppTable apps={filteredApps} nav={nav} />}
      </section>

      <section className="store-console-section">
        <SectionHeading title="Warnings & tasks" description="Items to check for the apps shown above.">
          <Badge tone={attention.some((item) => item.severity === 'critical') ? 'danger' : attention.length > 0 ? 'warning' : 'neutral'}>{attention.length} shown</Badge>
        </SectionHeading>
        <AttentionList items={attention} apps={state.apps} nav={nav} />
      </section>

      <section className="store-console-section">
        <SectionHeading title="Reviews from both providers" description={onSubmitReviewReply ? "Review each reply before publishing it." : "To reply, open the app’s store dashboard and choose Reviews."}>
          <Badge tone="neutral">{reviews.length} shown</Badge>
        </SectionHeading>
        {onSubmitReviewReply && <div className="unified-review-warning">
          <Icon name="shield" size={18} />
          <p>Replies become public Store content. Google Play reply submission requires an exact confirmation; a Play snapshot read may have used a temporary edit that is never committed and is deleted separately. App Store submissions depend on the linked account integration. An uncertain submit must be checked in the provider console, not repeated automatically.</p>
        </div>}
        <ReviewList key={JSON.stringify(state.configuration)} reviews={reviews} onSubmitReply={onSubmitReviewReply} onOpenReview={onOpenReview} />
      </section>

      <section className="store-console-section technical-only">
        <SectionHeading title="About this portfolio" />
        <ul className="play-limitations">
          <li><strong>No automatic refresh or retry.</strong> A TTL cache can reuse a successful read. A failed refresh leaves the previous records visible and marks them stale; it does not silently clear them.</li>
          <li><strong>No cross-provider status equivalence.</strong> “Live”, “in review” and review counts come from each provider’s own record. Apple and Google schemas are normalized for display only.</li>
          <li><strong>No automatic reply.</strong> Submit requires the approval checkbox and parent-provided provider action. This component never calls Play or App Store Connect directly.</li>
          <li><strong>No hidden writes.</strong> Builds, listings, accounts and reviews open through callbacks; this table does not upload, edit metadata, change rollout, price products or delete reviews.</li>
          <li><strong>Filters reflect actual fields.</strong> Missing dates, statuses and ratings are not replaced with synthetic values; date filters exclude records whose actual date was not reported.</li>
        </ul>
      </section>
    </>}
  </section>;
}

export type {
  NormalizedUnifiedStore, StorePlatform, StoreProvider, UnifiedAttentionItem, UnifiedStoreApp, UnifiedStoreFilters,
  UnifiedStoreKpis, UnifiedStoreReview, UnifiedStoreStatus, UnifiedStoreTask, UnifiedStoreView,
} from '../../storeConsole/unifiedStore.ts';
