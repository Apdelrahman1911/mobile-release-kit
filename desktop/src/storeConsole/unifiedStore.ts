// Provider-neutral portfolio projection. Apple records are supplied by the
// parent accounts layer; Google records are closed Play snapshots. This module
// normalizes DATA only and never replies, edits, retries or invents Store state.
import {
  TtlSnapshotCache, normalizePlayReviewFilters, parsePlayDashboardSnapshot, playPackageConfig,
} from './playProtocol.ts';
import { containsStoreCredential } from './ascProtocol.ts';
import type {
  PlayDashboardSnapshot, PlayFailure, PlayIssue, PlayPackageConfig, PlayReview, PlayReviewReply, PlaySeverity,
} from './playTypes.ts';

export const STORE_PROVIDERS = ['apple', 'google'] as const;
export type StoreProvider = typeof STORE_PROVIDERS[number];
export type StorePlatform = 'ios' | 'android';

export const UNIFIED_STORE_STATUSES = ['live', 'in-review', 'pending-release', 'processing', 'rejected', 'draft', 'paused', 'removed', 'testing', 'unknown'] as const;
export type UnifiedStoreStatus = typeof UNIFIED_STORE_STATUSES[number];

export const UNIFIED_STORE_STATUS_LABELS: Readonly<Record<UnifiedStoreStatus, string>> = Object.freeze({
  testing: 'Testing', live: 'Live', 'in-review': 'In review', 'pending-release': 'Pending release', processing: 'Processing',
  rejected: 'Rejected', draft: 'Draft', paused: 'Paused', removed: 'Removed', unknown: 'Not reported',
});

export interface UnifiedStoreTaskInput {
  id?: string;
  title?: string;
  detail?: string;
  description?: string;
  severity?: PlaySeverity | string;
  kind?: string;
}

export interface UnifiedStoreTask {
  id: string;
  title: string;
  detail: string;
  severity: PlaySeverity;
  kind: string;
}

export interface UnifiedStoreIssue {
  id: string;
  title: string;
  detail: string;
  severity: PlaySeverity;
  source: 'play-anomaly' | 'play-error' | 'apple';
}

export interface AppleStoreAppRecord {
  id?: string | number;
  appId?: string | number;
  bundleId?: string;
  name?: string;
  appName?: string;
  title?: string;
  subtitle?: string;
  version?: string;
  versionString?: string;
  build?: string | number;
  buildNumber?: string | number;
  status?: string;
  state?: string;
  appStoreState?: string;
  platform?: string;
  accountId?: string;
  accountLabel?: string;
  updatedAt?: string;
  lastModified?: string;
  rating?: number;
  averageRating?: number;
  reviewCount?: number;
  ratingCount?: number;
  unansweredReviews?: number;
  warnings?: string[];
  tasks?: UnifiedStoreTaskInput[];
  issues?: UnifiedStoreTaskInput[];
}

export interface AppleStoreReviewRecord {
  id?: string;
  reviewId?: string;
  appId?: string;
  bundleId?: string;
  appName?: string;
  author?: string;
  authorName?: string;
  reviewer?: string;
  rating?: number;
  title?: string;
  text?: string;
  body?: string;
  submittedAt?: string;
  createdDate?: string;
  updatedAt?: string;
  territory?: string;
  country?: string;
  response?: unknown;
  reply?: unknown;
}

export interface UnifiedStoreApp {
  liveVersion: string | null;
  testingStatus: string | null;
  avgRating: number | null;
  unreadReviews: number | null;
  healthStatus: 'attention' | 'unknown';
  consoleUrl: string;
  key: string;
  provider: StoreProvider;
  platform: StorePlatform;
  appId: string;
  packageName: string | null;
  bundleId: string | null;
  name: string;
  subtitle: string;
  version: string;
  build: string;
  status: UnifiedStoreStatus;
  accountId: string;
  accountLabel: string;
  updatedAt: string | null;
  rating: number | null;
  reviewCount: number;
  unansweredReviews: number;
  warnings: string[];
  tasks: UnifiedStoreTask[];
  issues: UnifiedStoreIssue[];
  warningCount: number;
  taskCount: number;
  issueCount: number;
}

export interface UnifiedStoreReview {
  key: string;
  provider: StoreProvider;
  platform: StorePlatform;
  appId: string;
  appName: string;
  reviewId: string;
  authorName: string;
  rating: number | null;
  text: string;
  submittedAt: string | null;
  updatedAt: string | null;
  country: string | null;
  reply: PlayReviewReply | null;
  needsReply: boolean;
}

export type UnifiedAttentionKind = 'warning' | 'task' | 'issue' | 'review';
export type UnifiedAttentionProvider = StoreProvider | 'portfolio';

export interface UnifiedAttentionItem {
  id: string;
  provider: UnifiedAttentionProvider;
  platform: StorePlatform | null;
  appId: string | null;
  appName: string;
  kind: UnifiedAttentionKind;
  severity: PlaySeverity;
  title: string;
  detail: string;
}

export interface UnifiedStoreKpis {
  totalApps: number;
  appleApps: number;
  googleApps: number;
  iosApps: number;
  androidApps: number;
  liveApps: number;
  inReviewApps: number;
  pendingReleaseApps: number;
  needsAttentionApps: number;
  totalReviews: number;
  unansweredReviews: number;
  averageRating: number | null;
  warningCount: number;
  taskCount: number;
  issueCount: number;
}

export interface UnifiedStoreFilters {
  provider: 'all' | StoreProvider;
  platform: 'all' | StorePlatform;
  status: 'all' | UnifiedStoreStatus;
  search: string;
  updatedFrom: string;
  updatedTo: string;
}

export const DEFAULT_UNIFIED_STORE_FILTERS: UnifiedStoreFilters = Object.freeze({
  provider: 'all', platform: 'all', status: 'all', search: '', updatedFrom: '', updatedTo: '',
});

export interface UnifiedStoreSource {
  appleApps?: readonly unknown[];
  appleReviews?: readonly unknown[];
  googleSnapshots?: readonly PlayDashboardSnapshot[];
  apple?: { accountId?: string; accountLabel?: string; apps?: readonly unknown[]; reviews?: readonly unknown[] };
  google?: { accountId?: string; accountLabel?: string; snapshots?: readonly PlayDashboardSnapshot[] };
  account?: { id?: string; label?: string };
  warnings?: readonly string[];
  tasks?: readonly unknown[];
}

export interface NormalizedUnifiedStore {
  apps: UnifiedStoreApp[];
  reviews: UnifiedStoreReview[];
  attention: UnifiedAttentionItem[];
  warnings: string[];
  tasks: UnifiedStoreTask[];
}

export interface UnifiedStoreTable {
  apps: UnifiedStoreApp[];
  reviews: UnifiedStoreReview[];
  attention: UnifiedAttentionItem[];
  kpis: UnifiedStoreKpis;
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function own(value: unknown, key: string): unknown {
  const object = record(value);
  if (!object) return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function stringValue(value: unknown): string | null {
  if (typeof value !== 'string' || containsStoreCredential(value) || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(value)) return null;
  return value.slice(0, 20_000);
}

function text(value: unknown): string | null {
  const parsed = stringValue(value);
  return parsed !== null && parsed.trim().length > 0 ? parsed : null;
}

function firstString(value: unknown, keys: readonly string[]): string | null {
  for (const key of keys) {
    const parsed = text(own(value, key));
    if (parsed !== null) return parsed;
  }
  return null;
}

function numberValue(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && !Object.is(value, -0) ? value : null;
}

function integerValue(value: unknown, minimum: number, maximum: number): number | null {
  const parsed = numberValue(value);
  return parsed !== null && Number.isSafeInteger(parsed) && parsed >= minimum && parsed <= maximum ? parsed : null;
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const result: string[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    const parsed = text(typeof item === 'string' ? item : firstString(item, ['title', 'name', 'message', 'value']));
    if (parsed !== null && !seen.has(parsed)) { seen.add(parsed); result.push(parsed); }
  }
  return result;
}

function dateValue(value: unknown): string | null {
  return typeof value === 'string' && value.length <= 64 && Number.isFinite(Date.parse(value)) ? value : null;
}

function firstDate(value: unknown, keys: readonly string[]): string | null {
  for (const key of keys) {
    const parsed = dateValue(own(value, key));
    if (parsed !== null) return parsed;
  }
  return null;
}

function severityValue(value: unknown, fallback: PlaySeverity = 'warning'): PlaySeverity {
  const parsed = typeof value === 'string' ? value.toLowerCase() : '';
  if (['critical', 'error', 'high', 'severe'].includes(parsed)) return 'critical';
  if (['warning', 'warn', 'medium', 'low'].includes(parsed)) return 'warning';
  if (['info', 'informational', 'notice'].includes(parsed)) return 'info';
  return fallback;
}

function normalizeStatus(value: unknown): UnifiedStoreStatus {
  const raw = typeof value === 'string' ? value.replace(/[\s_]+/g, '-').toLowerCase() : '';
  const aliases: Readonly<Record<string, UnifiedStoreStatus>> = {
    live: 'live', 'ready-for-sale': 'live', readyforsale: 'live', available: 'live', published: 'live',
    'in-review': 'in-review', inreview: 'in-review', 'waiting-for-review': 'in-review', waitingforreview: 'in-review',
    'pending-release': 'pending-release', 'pending-developer-release': 'pending-release', pendingrelease: 'pending-release',
    'pending-apple-release': 'pending-release', processing: 'processing', 'processing-for-app-store': 'processing',
    'in-progress': 'pending-release', inprogress: 'pending-release', rejected: 'rejected', 'metadata-rejected': 'rejected',
    draft: 'draft', 'prepare-for-submission': 'draft', 'not-published': 'draft', 'developer-rejected': 'draft',
    paused: 'paused', halted: 'paused', removed: 'removed', 'removed-from-sale': 'removed', 'developer-removed': 'removed',
  };
  if (Object.hasOwn(aliases, raw)) return aliases[raw]!;
  return ((UNIFIED_STORE_STATUSES as readonly string[]).includes(raw) ? raw as UnifiedStoreStatus : 'unknown');
}

function normalizeTask(value: unknown, index: number, provider: StoreProvider | 'portfolio', app?: UnifiedStoreApp): UnifiedStoreTask | null {
  if (typeof value === 'string') {
    const title = text(value);
    return title === null ? null : { id: `${provider}-task-${index + 1}`, title, detail: '', severity: 'warning', kind: 'task' };
  }
  if (!record(value)) return null;
  const title = firstString(value, ['title', 'name', 'message']);
  if (title === null) return null;
  return {
    id: firstString(value, ['id', 'key']) ?? `${app?.key ?? provider}-task-${index + 1}`,
    title,
    detail: firstString(value, ['detail', 'description', 'message']) ?? '',
    severity: severityValue(own(value, 'severity') ?? own(value, 'state'), 'warning'),
    kind: firstString(value, ['kind', 'type']) ?? 'task',
  };
}

function normalizeTasks(value: unknown, provider: StoreProvider, app?: UnifiedStoreApp): UnifiedStoreTask[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item, index) => {
    const task = normalizeTask(item, index, provider, app);
    return task === null ? [] : [task];
  });
}

function normalizeIssues(value: unknown, source: UnifiedStoreIssue['source'], provider: StoreProvider): UnifiedStoreIssue[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item, index) => {
    if (typeof item === 'string') {
      const title = text(item);
      return title === null ? [] : [{ id: `${provider}-${source}-${index + 1}`, title, detail: '', severity: 'warning' as const, source }];
    }
    if (!record(item)) return [];
    const title = firstString(item, ['title', 'name', 'message', 'type']);
    if (title === null) return [];
    return [{
      id: firstString(item, ['id', 'key']) ?? `${provider}-${source}-${index + 1}`,
      title,
      detail: firstString(item, ['detail', 'description', 'message']) ?? '',
      severity: severityValue(own(item, 'severity') ?? own(item, 'state'), 'warning'),
      source,
    }];
  });
}

function playIssues(snapshot: PlayDashboardSnapshot): UnifiedStoreIssue[] {
  return [
    ...snapshot.anomalies.map((issue: PlayIssue): UnifiedStoreIssue => ({
      id: issue.id, title: issue.title, detail: issue.description, severity: issue.severity, source: 'play-anomaly',
    })),
    ...snapshot.errorIssues.map((issue: PlayIssue): UnifiedStoreIssue => ({
      id: issue.id, title: issue.title, detail: issue.description, severity: issue.severity, source: 'play-error',
    })),
  ];
}

function playStatus(snapshot: PlayDashboardSnapshot): UnifiedStoreStatus {
  const explicit = normalizeStatus(snapshot.details.status);
  if (explicit !== 'unknown') return explicit;
  const production = snapshot.tracks.filter((track) => isProduction(track.track));
  const statuses = new Set(production.flatMap((track) => track.releases.map((release) => release.status)));
  if (statuses.has('halted') || statuses.has('paused')) return 'paused';
  if (statuses.has('in-review')) return 'in-review';
  if (statuses.has('in-progress')) return 'pending-release';
  if (statuses.has('completed')) return 'live';
  if (statuses.has('draft')) return 'draft';
  if (snapshot.tracks.some((track) => !isProduction(track.track) && track.releases.some((r) => r.status === 'completed' || r.status === 'in-progress'))) return 'testing';
  return 'unknown';
}

function isProduction(track: string): boolean {
  return track === 'production' || track.endsWith(':production');
}

function latestPlayVersion(snapshot: PlayDashboardSnapshot): { version: string; build: string } {
  const releases = snapshot.tracks.filter(track => isProduction(track.track)).flatMap(track => track.releases)
    .filter(release => release.status === 'completed' || release.status === 'in-progress');
  const codes = releases.flatMap(release => release.versionCodes).sort((left, right) => right - left);
  const code = codes[0];
  if (code === undefined) return { version: '', build: '' };
  const artifact = [...snapshot.bundles, ...snapshot.apks].find(item => item.versionCode === code);
  return { version: artifact?.versionName ?? '', build: String(code) };
}

export function normalizePlayApp(snapshot: PlayDashboardSnapshot, account: { id: string; label: string } = { id: 'default', label: 'Default account' }): UnifiedStoreApp {
  const latest = latestPlayVersion(snapshot);
  const issues = playIssues(snapshot);
  const warnings = [...snapshot.warnings];
  const app: UnifiedStoreApp = {
    liveVersion: latest.version || (latest.build ? `Build ${latest.build}` : null),
    testingStatus: snapshot.tracks.filter(track => !isProduction(track.track))
      .flatMap(track => track.releases.map(release => `${track.track} (${release.status})`)).join(', ') || null,
    avgRating: snapshot.reviewSummary.averageRating,
    unreadReviews: null,
    healthStatus: issues.length || warnings.length ? 'attention' : 'unknown',
    consoleUrl: 'https://play.google.com/console/developers',
    key: `google:${snapshot.packageName}`,
    provider: 'google',
    platform: 'android',
    appId: snapshot.packageName,
    packageName: snapshot.packageName,
    bundleId: null,
    name: snapshot.details.title,
    subtitle: snapshot.listings[0]?.shortDescription ?? '',
    version: latest.version,
    build: latest.build,
    status: playStatus(snapshot),
    accountId: account.id,
    accountLabel: account.label,
    updatedAt: null,
    rating: snapshot.reviewSummary.averageRating,
    reviewCount: snapshot.reviewSummary.total,
    unansweredReviews: snapshot.reviewSummary.unanswered,
    warnings,
    tasks: [],
    issues,
    warningCount: warnings.length,
    taskCount: 0,
    issueCount: issues.length,
  };
  return app;
}

export function normalizeAppleApp(value: unknown, account: { id: string; label: string } = { id: 'default', label: 'Default account' }): UnifiedStoreApp | null {
  try {
    if (!record(value)) return null;
    const bundleId = firstString(value, ['bundleId', 'bundleIdentifier']);
    const appId = firstString(value, ['appId', 'id', 'adamId']) ?? bundleId;
    if (appId === null) return null;
    const name = firstString(value, ['name', 'appName', 'title']) ?? appId;
    const warnings = stringArray(own(value, 'warnings'));
    const tasks = normalizeTasks(own(value, 'tasks'), 'apple');
    const issues = normalizeIssues(own(value, 'issues'), 'apple', 'apple');
    const rating = numberValue(own(value, 'rating') ?? own(value, 'averageRating'));
    const status = normalizeStatus(own(value, 'status') ?? own(value, 'state') ?? own(value, 'appStoreState'));
    const version = firstString(value, ['version', 'versionString']);
    return {
      liveVersion: firstString(value, ['liveVersion']) ?? (status === 'live' ? version : null),
      testingStatus: firstString(value, ['testingStatus']),
      avgRating: rating !== null && rating >= 0 && rating <= 5 ? rating : null,
      unreadReviews: integerValue(own(value, 'unreadReviews'), 0, Number.MAX_SAFE_INTEGER),
      healthStatus: warnings.length || issues.length || tasks.length ? 'attention' : 'unknown',
      consoleUrl: /^\d+$/.test(appId) ? `https://appstoreconnect.apple.com/apps/${appId}/appstore` : 'https://appstoreconnect.apple.com/apps',
      key: `apple:${appId}`,
      provider: 'apple',
      platform: 'ios',
      appId,
      packageName: null,
      bundleId: bundleId ?? appId,
      name,
      subtitle: firstString(value, ['subtitle', 'tagline']) ?? '',
      version: firstString(value, ['version', 'versionString']) ?? '',
      build: firstString(value, ['build', 'buildNumber']) ?? (integerValue(own(value, 'build'), 0, Number.MAX_SAFE_INTEGER)?.toString() ?? ''),
      status,
      accountId: firstString(value, ['accountId']) ?? account.id,
      accountLabel: firstString(value, ['accountLabel', 'accountName']) ?? account.label,
      updatedAt: firstDate(value, ['updatedAt', 'lastModified', 'versionUpdatedAt']),
      rating: rating !== null && rating >= 0 && rating <= 5 ? rating : null,
      reviewCount: integerValue(own(value, 'reviewCount') ?? own(value, 'ratingCount'), 0, Number.MAX_SAFE_INTEGER) ?? 0,
      unansweredReviews: integerValue(own(value, 'unansweredReviews'), 0, Number.MAX_SAFE_INTEGER) ?? 0,
      warnings,
      tasks,
      issues,
      warningCount: warnings.length,
      taskCount: tasks.length,
      issueCount: issues.length,
    };
  } catch { return null; }
}

function normalizeReply(value: unknown): PlayReviewReply | null {
  if (typeof value === 'string') {
    const replyText = text(value);
    return replyText === null ? null : { text: replyText, updatedAt: null, state: 'replied' };
  }
  if (!record(value)) return null;
  const replyText = firstString(value, ['text', 'body', 'replyText', 'response']);
  if (replyText === null) return null;
  const state = firstString(value, ['state', 'status']);
  return {
    text: replyText,
    updatedAt: firstDate(value, ['updatedAt', 'lastModified', 'modifiedAt', 'createdDate']),
    state: state === 'pending' || state === 'unknown' || state === 'replied' ? state : 'replied',
  };
}

function normalizeAppleReview(value: unknown, apps: readonly UnifiedStoreApp[]): UnifiedStoreReview | null {
  try {
    if (!record(value)) return null;
    const reviewId = firstString(value, ['reviewId', 'id']);
    if (reviewId === null) return null;
    const appId = firstString(value, ['appId', 'bundleId']);
    const app = appId === null ? (apps.length === 1 ? apps[0] : undefined)
      : apps.find((entry) => entry.appId === appId || entry.bundleId === appId);
    if (!app) return null;
    const rating = numberValue(own(value, 'rating') ?? own(value, 'starRating'));
    const reply = normalizeReply(own(value, 'response') ?? own(value, 'reply'));
    return {
      key: `apple:${app.appId}:${reviewId}`,
      provider: 'apple',
      platform: 'ios',
      appId: app.appId,
      appName: app.name,
      reviewId,
      authorName: firstString(value, ['authorName', 'author', 'reviewer']) ?? 'Unknown reviewer',
      rating: rating !== null && rating >= 1 && rating <= 5 ? Math.round(rating) : null,
      text: firstString(value, ['text', 'body', 'reviewText']) ?? '',
      submittedAt: firstDate(value, ['submittedAt', 'createdDate', 'createdAt']),
      updatedAt: firstDate(value, ['updatedAt', 'lastModified', 'modifiedAt']),
      country: firstString(value, ['territory', 'country', 'countryCode']),
      reply,
      needsReply: reply === null,
    };
  } catch { return null; }
}

export function normalizePlayReview(snapshot: PlayDashboardSnapshot, review: PlayReview): UnifiedStoreReview {
  return {
    key: `google:${snapshot.packageName}:${review.reviewId}`,
    provider: 'google',
    platform: 'android',
    appId: snapshot.packageName,
    appName: snapshot.details.title,
    reviewId: review.reviewId,
    authorName: review.authorName,
    rating: review.rating,
    text: review.text,
    submittedAt: review.submittedAt,
    updatedAt: review.updatedAt,
    country: null,
    reply: review.reply,
    needsReply: review.reply === null,
  };
}

function dedupeReviews(reviews: readonly UnifiedStoreReview[]): UnifiedStoreReview[] {
  const seen = new Set<string>();
  return reviews.filter((review) => {
    if (seen.has(review.key)) return false;
    seen.add(review.key);
    return true;
  });
}

function buildAttention(apps: readonly UnifiedStoreApp[], reviews: readonly UnifiedStoreReview[], warnings: readonly string[], tasks: readonly UnifiedStoreTask[]): UnifiedAttentionItem[] {
  const items: UnifiedAttentionItem[] = [];
  warnings.forEach((warning, index) => items.push({
    id: `portfolio-warning-${index + 1}`, provider: 'portfolio', platform: null, appId: null, appName: 'Portfolio',
    kind: 'warning', severity: 'warning', title: warning, detail: '',
  }));
  tasks.forEach((task) => items.push({
    id: `portfolio-task-${task.id}`, provider: 'portfolio', platform: null, appId: null, appName: 'Portfolio',
    kind: 'task', severity: task.severity, title: task.title, detail: task.detail,
  }));
  for (const app of apps) {
    app.warnings.forEach((warning, index) => items.push({
      id: `${app.key}:warning:${index + 1}`, provider: app.provider, platform: app.platform,
      appId: app.appId, appName: app.name, kind: 'warning', severity: 'warning', title: warning, detail: '',
    }));
    for (const task of app.tasks) items.push({
      id: `${app.key}:task:${task.id}`, provider: app.provider, platform: app.platform,
      appId: app.appId, appName: app.name, kind: 'task', severity: task.severity, title: task.title, detail: task.detail,
    });
    for (const issue of app.issues) items.push({
      id: `${app.key}:issue:${issue.id}`, provider: app.provider, platform: app.platform,
      appId: app.appId, appName: app.name, kind: 'issue', severity: issue.severity, title: issue.title, detail: issue.detail,
    });
    const unanswered = Math.max(app.unansweredReviews,
      reviews.filter((review) => review.appId === app.appId && review.provider === app.provider && review.needsReply).length);
    if (unanswered > 0) items.push({
      id: `${app.key}:review:unanswered`, provider: app.provider, platform: app.platform,
      appId: app.appId, appName: app.name, kind: 'review', severity: 'warning',
      title: `${unanswered} review${unanswered === 1 ? '' : 's'} need${unanswered === 1 ? 's' : ''} a reply`,
      detail: 'Any reply requires an explicit approval and becomes public Store content.',
    });
  }
  const rank: Record<PlaySeverity, number> = { critical: 0, warning: 1, info: 2 };
  return items.sort((left, right) => rank[left.severity] - rank[right.severity]);
}

export function normalizeUnifiedStore(source: UnifiedStoreSource | null | undefined): NormalizedUnifiedStore {
  try {
    if (!source || typeof source !== 'object') return { apps: [], reviews: [], attention: [], warnings: [], tasks: [] };
    const account = {
      id: text(own(source, 'account') === undefined ? undefined : own(own(source, 'account'), 'id')) ?? 'default',
      label: text(own(source, 'account') === undefined ? undefined : own(own(source, 'account'), 'label')) ?? 'Default account',
    };
    const apple = record(own(source, 'apple'));
    const google = record(own(source, 'google'));
    const appleAccount = {
      id: firstString(apple, ['accountId']) ?? account.id,
      label: firstString(apple, ['accountLabel']) ?? account.label,
    };
    const googleAccount = {
      id: firstString(google, ['accountId']) ?? account.id,
      label: firstString(google, ['accountLabel']) ?? account.label,
    };
    const appleAppsRaw = Array.isArray(own(source, 'appleApps')) ? own(source, 'appleApps') as unknown[]
      : (Array.isArray(own(apple, 'apps')) ? own(apple, 'apps') as unknown[] : []);
    const appleReviewsRaw = Array.isArray(own(source, 'appleReviews')) ? own(source, 'appleReviews') as unknown[]
      : (Array.isArray(own(apple, 'reviews')) ? own(apple, 'reviews') as unknown[] : []);
    const googleRaw = Array.isArray(own(source, 'googleSnapshots')) ? own(source, 'googleSnapshots') as unknown[]
      : (Array.isArray(own(google, 'snapshots')) ? own(google, 'snapshots') as unknown[] : []);
    const apps: UnifiedStoreApp[] = [];
    const seenApps = new Set<string>();
    for (const raw of appleAppsRaw) {
      const app = normalizeAppleApp(raw, appleAccount);
      if (app && !seenApps.has(app.key)) { seenApps.add(app.key); apps.push(app); }
    }
    const snapshots: PlayDashboardSnapshot[] = [];
    const seenPackages = new Set<string>();
    for (const raw of googleRaw) {
      const snapshot = parsePlayDashboardSnapshot(raw);
      if (snapshot && !seenPackages.has(snapshot.packageName)) {
        seenPackages.add(snapshot.packageName);
        snapshots.push(snapshot);
      }
    }
    for (const snapshot of snapshots) {
      const app = normalizePlayApp(snapshot, googleAccount);
      if (!seenApps.has(app.key)) { seenApps.add(app.key); apps.push(app); }
    }
    const reviews = dedupeReviews([
      ...appleReviewsRaw.flatMap((raw) => {
        const review = normalizeAppleReview(raw, apps.filter((app) => app.provider === 'apple'));
        return review === null ? [] : [review];
      }),
      ...snapshots.flatMap((snapshot) => snapshot.reviews.map((review) => normalizePlayReview(snapshot, review))),
    ]);
    const warnings = Array.isArray(own(source, 'warnings')) ? stringArray(own(source, 'warnings')) : [];
    const sourceTasks = Array.isArray(own(source, 'tasks')) ? own(source, 'tasks') as unknown[] : [];
    const tasks = sourceTasks.flatMap((item, index) => {
      const task = normalizeTask(item, index, 'portfolio');
      return task === null ? [] : [task];
    });
    return { apps, reviews, attention: buildAttention(apps, reviews, warnings, tasks), warnings, tasks };
  } catch {
    return { apps: [], reviews: [], attention: [], warnings: [], tasks: [] };
  }
}

const FILTER_DATE = /^\d{4}-\d{2}-\d{2}$/;

function validFilterDate(value: unknown): string {
  if (typeof value !== 'string' || !FILTER_DATE.test(value)) return '';
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().startsWith(value) ? value : '';
}

export function normalizeUnifiedStoreFilters(value: unknown): UnifiedStoreFilters {
  const provider = own(value, 'provider');
  const platform = own(value, 'platform');
  const status = own(value, 'status');
  const search = text(own(value, 'search')) ?? '';
  return {
    provider: provider === 'apple' || provider === 'google' ? provider : 'all',
    platform: platform === 'ios' || platform === 'android' ? platform : 'all',
    status: typeof status === 'string' && (UNIFIED_STORE_STATUSES as readonly string[]).includes(status) ? status as UnifiedStoreStatus : 'all',
    search: search.slice(0, 200),
    updatedFrom: validFilterDate(own(value, 'updatedFrom')),
    updatedTo: validFilterDate(own(value, 'updatedTo')),
  };
}

function inDateRange(value: string | null, from: string, to: string): boolean {
  if (from === '' && to === '') return true;
  if (value === null) return false;
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp)) return false;
  if (from !== '' && timestamp < Date.parse(`${from}T00:00:00.000Z`)) return false;
  if (to !== '' && timestamp > Date.parse(`${to}T23:59:59.999Z`)) return false;
  return true;
}

export function filterUnifiedApps(apps: readonly UnifiedStoreApp[], rawFilters: Partial<UnifiedStoreFilters> | UnifiedStoreFilters): UnifiedStoreApp[] {
  const filters = normalizeUnifiedStoreFilters(rawFilters);
  const search = filters.search.trim().toLowerCase();
  return apps.filter((app) => {
    if (filters.provider !== 'all' && app.provider !== filters.provider) return false;
    if (filters.platform !== 'all' && app.platform !== filters.platform) return false;
    if (filters.status !== 'all' && app.status !== filters.status) return false;
    if (!inDateRange(app.updatedAt, filters.updatedFrom, filters.updatedTo)) return false;
    if (search === '') return true;
    return [app.name, app.appId, app.packageName ?? '', app.bundleId ?? '', app.version, app.build, app.accountLabel, app.subtitle]
      .some((value) => value.toLowerCase().includes(search));
  });
}

export function filterUnifiedReviews(reviews: readonly UnifiedStoreReview[], rawFilters: Partial<UnifiedStoreFilters> | UnifiedStoreFilters, allowedAppKeys?: ReadonlySet<string>): UnifiedStoreReview[] {
  const filters = normalizeUnifiedStoreFilters(rawFilters);
  const search = filters.search.trim().toLowerCase();
  return reviews.filter((review) => {
    if (allowedAppKeys && !allowedAppKeys.has(`${review.provider}:${review.appId}`)) return false;
    if (filters.provider !== 'all' && review.provider !== filters.provider) return false;
    if (filters.platform !== 'all' && review.platform !== filters.platform) return false;
    if (!inDateRange(review.updatedAt ?? review.submittedAt, filters.updatedFrom, filters.updatedTo)) return false;
    if (search === '') return true;
    return [review.appName, review.appId, review.authorName, review.text, review.reviewId, review.country ?? '']
      .some((value) => value.toLowerCase().includes(search));
  });
}

export function filterUnifiedAttention(items: readonly UnifiedAttentionItem[], rawFilters: Partial<UnifiedStoreFilters> | UnifiedStoreFilters, allowedAppKeys?: ReadonlySet<string>): UnifiedAttentionItem[] {
  const filters = normalizeUnifiedStoreFilters(rawFilters);
  const search = filters.search.trim().toLowerCase();
  return items.filter((item) => {
    if (item.appId !== null) {
      if (allowedAppKeys && !allowedAppKeys.has(`${item.provider}:${item.appId}`)) return false;
      if (filters.provider !== 'all' && item.provider !== filters.provider) return false;
      if (filters.platform !== 'all' && item.platform !== filters.platform) return false;
    } else if (filters.provider !== 'all' || filters.platform !== 'all') {
      return false;
    }
    if (search === '') return true;
    return [item.title, item.detail, item.appName].some((value) => value.toLowerCase().includes(search));
  });
}

export function unifiedStoreKpis(apps: readonly UnifiedStoreApp[], reviews: readonly UnifiedStoreReview[]): UnifiedStoreKpis {
  let weightedRating = 0, ratingWeight = 0, ratingTotal = 0, ratingCount = 0;
  for (const app of apps) {
    if (app.rating !== null) {
      const weight = app.reviewCount > 0 ? app.reviewCount : 1;
      weightedRating += app.rating * weight;
      ratingWeight += weight;
      ratingTotal += app.rating;
      ratingCount += 1;
    }
  }
  const averageRating = ratingWeight > 0 ? Number((weightedRating / ratingWeight).toFixed(2))
    : ratingCount > 0 ? Number((ratingTotal / ratingCount).toFixed(2)) : null;
  return {
    totalApps: apps.length,
    appleApps: apps.filter((app) => app.provider === 'apple').length,
    googleApps: apps.filter((app) => app.provider === 'google').length,
    iosApps: apps.filter((app) => app.platform === 'ios').length,
    androidApps: apps.filter((app) => app.platform === 'android').length,
    liveApps: apps.filter((app) => app.status === 'live').length,
    inReviewApps: apps.filter((app) => app.status === 'in-review').length,
    pendingReleaseApps: apps.filter((app) => app.status === 'pending-release' || app.status === 'processing').length,
    needsAttentionApps: apps.filter((app) => app.warningCount + app.taskCount + app.issueCount > 0 || app.unansweredReviews > 0).length,
    totalReviews: apps.reduce((sum, app) => sum + app.reviewCount, 0),
    unansweredReviews: Math.max(apps.reduce((sum, app) => sum + app.unansweredReviews, 0), reviews.filter((review) => review.needsReply).length),
    averageRating,
    warningCount: apps.reduce((sum, app) => sum + app.warningCount, 0),
    taskCount: apps.reduce((sum, app) => sum + app.taskCount, 0),
    issueCount: apps.reduce((sum, app) => sum + app.issueCount, 0),
  };
}

export function buildUnifiedStoreView(normalized: NormalizedUnifiedStore, rawFilters: Partial<UnifiedStoreFilters> | UnifiedStoreFilters): UnifiedStoreTable {
  const filters = normalizeUnifiedStoreFilters(rawFilters);
  const apps = filterUnifiedApps(normalized.apps, filters);
  // Search applies independently to apps, reviews and attention records. Status,
  // provider, platform and date scope still gate which reviews can be shown.
  const scopedApps = filterUnifiedApps(normalized.apps, { ...filters, search: '', updatedFrom: '', updatedTo: '' });
  const allowed = new Set(scopedApps.map((app) => app.key));
  return {
    apps,
    reviews: filterUnifiedReviews(normalized.reviews, filters, allowed),
    attention: filterUnifiedAttention(normalized.attention, filters, allowed),
    kpis: unifiedStoreKpis(normalized.apps, normalized.reviews),
  };
}

export interface UnifiedStoreConfiguration {
  accountId: string;
  accountLabel?: string;
  appleAppIds?: readonly string[];
  googlePackages?: readonly PlayPackageConfig[];
}

export interface UnifiedStoreConfigurationIssue {
  key: string;
  message: string;
}

export interface UnifiedStoreLoadContext {
  account: { id: string; label: string };
  appleAppIds: readonly string[];
  googlePackages: readonly PlayPackageConfig[];
}

export type UnifiedStoreLoader = (context: UnifiedStoreLoadContext) => Promise<UnifiedStoreSource>;

export interface UnifiedStoreControllerOptions {
  load?: UnifiedStoreLoader;
  now?: () => number;
  ttlMs?: number;
  configuration?: UnifiedStoreConfiguration;
  filters?: Partial<UnifiedStoreFilters>;
}

export interface UnifiedStoreView extends NormalizedUnifiedStore, UnifiedStoreTable {
  filters: UnifiedStoreFilters;
  configuration: UnifiedStoreConfiguration | null;
  configurationIssues: UnifiedStoreConfigurationIssue[];
  loading: boolean;
  refreshing: boolean;
  stale: boolean;
  error: PlayFailure | null;
  fetchedAt: number | null;
}

const EMPTY_STORE: NormalizedUnifiedStore = Object.freeze({
  apps: Object.freeze([]) as unknown as UnifiedStoreApp[], reviews: Object.freeze([]) as unknown as UnifiedStoreReview[],
  attention: Object.freeze([]) as unknown as UnifiedAttentionItem[], warnings: Object.freeze([]) as unknown as string[],
  tasks: Object.freeze([]) as unknown as UnifiedStoreTask[],
});

function normalizeConfiguration(value: unknown): { configuration: UnifiedStoreConfiguration | null; issues: UnifiedStoreConfigurationIssue[] } {
  const issues: UnifiedStoreConfigurationIssue[] = [];
  if (!record(value)) return { configuration: null, issues: [{ key: '', message: 'Select a Store account before loading the portfolio.' }] };
  const accountId = own(value, 'accountId');
  if (typeof accountId !== 'string' || !accountId.trim() || accountId.length > 200 || containsStoreCredential(accountId) || /[\u0000-\u001f\u007f]/.test(accountId)) {
    return { configuration: null, issues: [{ key: '', message: 'Enter a non-empty Store account identifier without control characters.' }] };
  }
  const accountLabel = text(own(value, 'accountLabel')) ?? accountId;
  const appleIds: string[] = [];
  const appleRaw = own(value, 'appleAppIds');
  if (Array.isArray(appleRaw)) for (const item of appleRaw) {
    const id = text(item);
    if (id === null || id.length > 255 || /[\u0000-\u001f\u007f]/.test(id)) {
      issues.push({ key: 'apple', message: 'Each Apple app identifier must be non-empty and free of control characters.' });
      continue;
    }
    if (appleIds.includes(id)) { issues.push({ key: id, message: 'This Apple app identifier is already configured. The duplicate was ignored.' }); continue; }
    appleIds.push(id);
  }
  const packages: PlayPackageConfig[] = [];
  const packageRaw = own(value, 'googlePackages');
  if (Array.isArray(packageRaw)) for (const item of packageRaw) {
    const parsed = playPackageConfig(item);
    if (!parsed) { issues.push({ key: 'google', message: 'Use a valid Play package name and an auth mode of adc or vault.' }); continue; }
    if (packages.some((entry) => entry.packageName === parsed.packageName)) {
      issues.push({ key: parsed.packageName, message: 'This Play package is already configured. The duplicate was ignored.' });
      continue;
    }
    packages.push(parsed);
  }
  return { configuration: { accountId, accountLabel, appleAppIds: appleIds, googlePackages: packages }, issues };
}

function configurationKey(configuration: UnifiedStoreConfiguration | null): string {
  if (!configuration) return 'unconfigured';
  const packages = [...(configuration.googlePackages ?? [])]
    .map((entry) => `${entry.packageName}:${entry.authMode}:${entry.label ?? ''}`).sort();
  return JSON.stringify([configuration.accountId, [...(configuration.appleAppIds ?? [])].sort(), packages]);
}

export class UnifiedStoreController {
  private readonly load: UnifiedStoreLoader | null;
  private readonly cache: TtlSnapshotCache<NormalizedUnifiedStore>;
  private readonly listeners = new Set<() => void>();
  private configuration: UnifiedStoreConfiguration | null = null;
  private issues: UnifiedStoreConfigurationIssue[] = [];
  private filters: UnifiedStoreFilters = { ...DEFAULT_UNIFIED_STORE_FILTERS };
  private disposed = false;
  private state: UnifiedStoreView;

  constructor(options: UnifiedStoreControllerOptions = {}) {
    this.load = options.load ?? null;
    this.cache = new TtlSnapshotCache<NormalizedUnifiedStore>(options.ttlMs ?? 5 * 60_000, options.now ?? Date.now);
    if (options.configuration) {
      const normalized = normalizeConfiguration(options.configuration);
      this.configuration = normalized.configuration;
      this.issues = normalized.issues;
    }
    this.filters = normalizeUnifiedStoreFilters(options.filters ?? {});
    this.state = this.buildView();
  }

  getSnapshot = (): UnifiedStoreView => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  configure(configuration: UnifiedStoreConfiguration): UnifiedStoreConfigurationIssue[] {
    if (this.disposed) return [{ key: '', message: 'The portfolio controller has been disposed.' }];
    const normalized = normalizeConfiguration(configuration);
    if (!normalized.configuration) return normalized.issues;
    this.configuration = normalized.configuration;
    this.issues = normalized.issues;
    this.publish();
    return normalized.issues;
  }

  updateFilters(patch: Partial<UnifiedStoreFilters>): void {
    this.filters = normalizeUnifiedStoreFilters({ ...this.filters, ...(patch ?? {}) });
    this.publish();
  }

  resetFilters(): void {
    this.filters = { ...DEFAULT_UNIFIED_STORE_FILTERS };
    this.publish();
  }

  currentFilters(): UnifiedStoreFilters { return { ...this.filters }; }

  private key(): string { return configurationKey(this.configuration); }

  setSource(source: UnifiedStoreSource): void {
    if (this.disposed) return;
    this.cache.set(this.key(), normalizeUnifiedStore(source));
    this.publish();
  }

  async refresh(options: { force?: boolean } = {}): Promise<NormalizedUnifiedStore | null> {
    if (this.disposed) return null;
    const configuration = this.configuration;
    if (!configuration || !this.load) {
      this.publish();
      return this.cache.get(this.key()).value;
    }
    const context: UnifiedStoreLoadContext = {
      account: { id: configuration.accountId, label: configuration.accountLabel ?? configuration.accountId },
      appleAppIds: [...(configuration.appleAppIds ?? [])],
      googlePackages: [...(configuration.googlePackages ?? [])],
    };
    try {
      const promise = this.cache.load(this.key(), async () => normalizeUnifiedStore(await this.load!(context)), options.force === true);
      this.publish();
      const value = await promise;
      if (this.disposed || this.configuration !== configuration) return null;
      this.publish();
      return value;
    } catch {
      if (this.disposed || this.configuration !== configuration) return null;
      this.publish();
      return this.cache.get(this.key()).value;
    }
  }

  private buildView(): UnifiedStoreView {
    const key = this.key();
    const entry = this.cache.get(key);
    const normalized = entry.value ?? EMPTY_STORE;
    const table = buildUnifiedStoreView(normalized, this.filters);
    return {
      ...normalized,
      ...table,
      filters: { ...this.filters },
      configuration: this.configuration ? {
        ...this.configuration,
        appleAppIds: [...(this.configuration.appleAppIds ?? [])],
        googlePackages: (this.configuration.googlePackages ?? []).map((entry) => ({ ...entry })),
      } : null,
      configurationIssues: this.issues.map((entry) => ({ ...entry })),
      loading: entry.loading && entry.value === null,
      refreshing: entry.loading,
      stale: entry.stale,
      error: entry.error,
      fetchedAt: entry.fetchedAt,
    };
  }

  private publish(): void {
    if (this.disposed) return;
    this.state = this.buildView();
    for (const listener of [...this.listeners]) {
      try { listener(); } catch { /* A view cannot disown a native caller. */ }
    }
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.cache.clear();
    this.configuration = null;
    this.issues = [];
    this.state = this.buildView();
    this.listeners.clear();
  }
}

// Re-exported for callers that keep the existing Play filtering helper nearby.
export { normalizePlayReviewFilters };
