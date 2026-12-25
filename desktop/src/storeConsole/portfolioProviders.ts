// End-to-end provider loader for the unified Store portfolio.
//
// This module deliberately depends only on the Google Play contract already in
// this checkout and on narrow structural interfaces for the App Store Connect
// controller. It does not import the Apple worker's branch, so merging either
// side cannot create a file-level dependency between the two controllers.
//
// Reads are cached per account/provider/package, concurrent reads for one key
// are deduplicated, and Play snapshot reads are serialized because the native
// bridge may have a single temporary-edit slot. A failed refresh keeps the last
// successful part visible and reports it as stale instead of clearing it.
import { playPackageConfig, parsePlayDashboardSnapshot } from './playProtocol.ts';
import type { PlayDashboardSnapshot, PlayFailure, PlayPackageConfig, PlayReviewReply } from './playTypes.ts';
import type {
  AppleStoreAppRecord, AppleStoreReviewRecord, StoreProvider, UnifiedStoreLoadContext, UnifiedStoreLoader,
  UnifiedStoreSource, UnifiedStoreStatus, UnifiedStoreTaskInput,
} from './unifiedStore.ts';

export const PORTFOLIO_DEFAULT_TTL_MS = 5 * 60_000;
export const PORTFOLIO_DEFAULT_MAX_PAGES = 1;
export const PORTFOLIO_DEFAULT_MAX_TESTFLIGHT_GROUPS = 20;

const MAX_APPLE_APPS = 200;
const MAX_APPLE_REVIEWS_PER_APP = 2_000;
const CONTROL_TEXT = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;
const CONTROL_TEXT_TEST = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

type DataRecord = Record<string, unknown>;

function record(value: unknown): DataRecord | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as DataRecord : null;
}

// Read own data fields only. Provider objects are untrusted and must not be
// able to run an accessor while the portfolio assembles its view.
function own(value: unknown, key: string): unknown {
  const object = record(value);
  if (!object) return undefined;
  try {
    const descriptor = Object.getOwnPropertyDescriptor(object, key);
    return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
  } catch {
    return undefined;
  }
}

function cleanText(value: unknown, maximum = 20_000): string | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  const cleaned = value.replace(CONTROL_TEXT, '');
  return cleaned.length === 0 ? null : cleaned.slice(0, maximum);
}

function trimmedText(value: unknown, maximum = 20_000): string | null {
  const cleaned = cleanText(value, maximum);
  const trimmed = cleaned?.trim() ?? '';
  return trimmed.length === 0 ? null : trimmed;
}

function firstText(value: unknown, keys: readonly string[], maximum = 20_000): string | null {
  for (const key of keys) {
    const parsed = trimmedText(own(value, key), maximum);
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

function booleanValue(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

function dateValue(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0 || value.length > 64) return null;
  return Number.isFinite(Date.parse(value)) ? value : null;
}

function firstDate(value: unknown, keys: readonly string[]): string | null {
  for (const key of keys) {
    const parsed = dateValue(own(value, key));
    if (parsed !== null) return parsed;
  }
  return null;
}

function latestDate(values: readonly (string | null)[]): string | null {
  let latest: number | null = null;
  for (const value of values) {
    if (value === null) continue;
    const timestamp = Date.parse(value);
    if (Number.isFinite(timestamp) && (latest === null || timestamp > latest)) latest = timestamp;
  }
  return latest === null ? null : new Date(latest).toISOString();
}

function stringList(value: unknown, maximum = 50): string[] {
  if (!Array.isArray(value)) return [];
  const result: string[] = [];
  const seen = new Set<string>();
  for (const item of value.slice(0, maximum)) {
    const parsed = trimmedText(typeof item === 'string' ? item : firstText(item, ['message', 'title', 'name', 'value']));
    if (parsed !== null && !seen.has(parsed)) {
      seen.add(parsed);
      result.push(parsed);
    }
  }
  return result;
}

function textArray(value: unknown, maximum = 100): string[] {
  if (!Array.isArray(value)) return [];
  const result: string[] = [];
  const seen = new Set<string>();
  for (const item of value.slice(0, maximum)) {
    const parsed = trimmedText(item, 200);
    if (parsed !== null && !seen.has(parsed)) {
      seen.add(parsed);
      result.push(parsed);
    }
  }
  return result;
}

function uniqueWarnings(values: readonly string[]): string[] {
  const seen = new Set<string>();
  return values.filter((value) => {
    if (seen.has(value)) return false;
    seen.add(value);
    return true;
  });
}

const PROVIDER_FAILURE_MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  'account-changed': 'The provider account changed during the read.',
  'auth-changed': 'The provider authentication mode changed during the read.',
  'not-configured': 'The requested provider resource is not configured.',
  'network-unavailable': 'The provider could not be reached.',
  'rate-limited': 'The provider limited the request.',
  unauthorized: 'The provider refused authentication.',
  forbidden: 'The provider refused access to the requested resource.',
  'response-invalid': 'The provider returned an invalid response.',
  'provider-unavailable': 'The provider read did not complete.',
});

function normalizeFailure(value: unknown): PlayFailure {
  const candidate = firstText(value, ['code', 'kind'], 120)?.toLowerCase();
  const code = candidate && Object.hasOwn(PROVIDER_FAILURE_MESSAGES, candidate)
    ? candidate : 'provider-unavailable';
  return {
    code,
    message: PROVIDER_FAILURE_MESSAGES[code]!,
    retryable: booleanValue(own(value, 'retryable')) ?? false,
  };
}

export type ApplePortfolioOperation = 'apps' | 'versions' | 'builds' | 'betaGroups' | 'testers' | 'reviews';

export interface ApplePortfolioArgs {
  readonly appId?: string;
  readonly groupId?: string;
  readonly maxPages?: number;
}

export interface ApplePortfolioError {
  readonly code: string;
  readonly message: string;
  readonly retryAfter?: number;
}

export interface ApplePortfolioResource {
  readonly status: string;
  readonly items: readonly DataRecord[];
  readonly hasMore: boolean;
  readonly total?: number | null;
  readonly error: ApplePortfolioError | null;
  readonly updatedAt: number | null;
  readonly stale: boolean;
}

// The real AscController satisfies this surface. Only bounded reads and the
// selected-app accessor are exposed; mutation methods are not part of the port.
export interface ApplePortfolioController {
  load(
    operation: ApplePortfolioOperation,
    args?: ApplePortfolioArgs,
    options?: { readonly force?: boolean; readonly maxPages?: number },
  ): Promise<ApplePortfolioResource>;
  resource?(operation: ApplePortfolioOperation, args?: ApplePortfolioArgs): ApplePortfolioResource;
  selectedAppId?(): string | null;
  /** The real AscController requires its selected app to match an appId read. */
  selectApp?(appId: string | null): void;
}

export interface PlayPortfolioAccount {
  readonly id: string;
  readonly label?: string;
}

export interface PlayPortfolioPackageView {
  readonly packageName: string;
  readonly authMode: string;
  readonly snapshot: PlayDashboardSnapshot | null;
  readonly fetchedAt: number | null;
  readonly loading: boolean;
  readonly stale: boolean;
  readonly error: PlayFailure | null;
}

export interface PlayPortfolioView {
  readonly account: PlayPortfolioAccount;
  readonly packages: readonly PlayPortfolioPackageView[];
  readonly readEditConsent: boolean;
  readonly refreshing: boolean;
}

export interface PlayPortfolioRefreshResult {
  readonly packageName: string;
  readonly fromCache: boolean;
  readonly snapshot: PlayDashboardSnapshot | null;
  readonly error: PlayFailure | null;
}

// The real PlayDashboardController satisfies this surface. Consent setters are
// optional here because the loader only uses one after an explicit grant.
export interface PlayPortfolioController {
  getSnapshot(): PlayPortfolioView;
  refresh(packageName?: string, options?: { readonly force?: boolean }): Promise<readonly PlayPortfolioRefreshResult[]>;
  setReadEditConsent?(acknowledged: boolean): void;
  acknowledgeTemporaryEditRisk?(acknowledged: boolean): void;
}

export type PortfolioProviderResolver<T extends object> =
  | T
  | null
  | ((context: UnifiedStoreLoadContext) => T | null);

export interface PortfolioEditConsent {
  /**
   * True only while a visible flow is showing the temporary Play edit warning
   * and the person has acknowledged it. Evaluated at load time, never at
   * construction time.
   */
  granted(): boolean;
}

export interface PortfolioRefreshScope {
  readonly providers?: readonly StoreProvider[];
  readonly packageNames?: readonly string[];
  readonly appleAppIds?: readonly string[];
  /** A scope normally means "refresh these parts"; set false to keep ordinary TTL reuse. */
  readonly force?: boolean;
}

export interface PortfolioLoaderOptions {
  readonly apple?: PortfolioProviderResolver<ApplePortfolioController>;
  /** Explicitly binds a direct Apple controller to one account. Recommended when accounts switch. */
  readonly appleAccountId?: string;
  readonly play?: PortfolioProviderResolver<PlayPortfolioController>;
  /**
   * Consent is read only while loading Play snapshots. Supplying a controller
   * to the constructor never acknowledges or enables Play edits by itself.
   */
  readonly editConsent?: PortfolioEditConsent | (() => boolean);
  readonly now?: () => number;
  readonly ttlMs?: number;
  readonly appleTtlMs?: number;
  readonly playTtlMs?: number;
  readonly appleMaxPages?: number;
  readonly appleConcurrency?: number;
  readonly maxTestFlightGroups?: number;
}

export interface PortfolioProviderOutcome {
  reads: number;
  cacheHits: number;
  failures: number;
  stale: number;
}

export interface PortfolioLoadOutcome {
  accountId: string;
  startedAt: number;
  finishedAt: number;
  apple: PortfolioProviderOutcome;
  google: PortfolioProviderOutcome;
  apps: number;
  reviews: number;
  snapshots: number;
  warnings: number;
}

export interface PortfolioLoader extends UnifiedStoreLoader {
  /** Consumed by the next load; lets the parent force only one provider/app/package. */
  setRefreshScope(scope: PortfolioRefreshScope | null): void;
  clearCaches(): void;
  lastOutcome(): PortfolioLoadOutcome | null;
}

interface PortfolioCacheEntry<T> {
  value: T | null;
  fetchedAt: number | null;
  stale: boolean;
  error: PlayFailure | null;
}

interface PartResult<T> {
  value: T | null;
  fetchedAt: number | null;
  stale: boolean;
  error: PlayFailure | null;
  fromCache: boolean;
  skipped: boolean;
}

interface AppleReadValue {
  items: readonly DataRecord[];
  hasMore: boolean;
  total: number | null;
  providerStale: boolean;
}

interface AppleAppMeta {
  id: string;
  name: string;
  bundleId: string | null;
  versionString: string | null;
  build: string | null;
  state: string | null;
  updatedAt: string | null;
  liveVersionId: string | null;
}

interface PortfolioAppleAppRecord extends AppleStoreAppRecord {
  readonly testingStatus?: string;
  readonly liveVersion?: string;
  readonly testFlightGroupCount: number;
  readonly testFlightTesterCount: number;
}

interface AppleProviderResult {
  apps: PortfolioAppleAppRecord[];
  reviews: AppleStoreReviewRecord[];
  warnings: string[];
  tasks: UnifiedStoreTaskInput[];
}

interface GoogleProviderResult {
  snapshots: PlayDashboardSnapshot[];
  warnings: string[];
  tasks: UnifiedStoreTaskInput[];
}

interface LoadScopeState {
  readonly scope: PortfolioRefreshScope | null;
  readonly force: boolean;
  readonly apple: boolean;
  readonly google: boolean;
}

interface MutableOutcome {
  apple: PortfolioProviderOutcome;
  google: PortfolioProviderOutcome;
}

const APPLE_STATE_ALIASES: Readonly<Record<string, UnifiedStoreStatus>> = Object.freeze({
  READY_FOR_SALE: 'live',
  READY_FOR_DISTRIBUTION: 'live',
  AVAILABLE: 'live',
  PUBLISHED: 'live',
  WAITING_FOR_REVIEW: 'in-review',
  IN_REVIEW: 'in-review',
  WAITING_FOR_BETA_REVIEW: 'in-review',
  PENDING_DEVELOPER_RELEASE: 'pending-release',
  PENDING_APPLE_RELEASE: 'pending-release',
  PENDING_RELEASE: 'pending-release',
  PROCESSING: 'processing',
  PROCESSING_FOR_APP_STORE: 'processing',
  REJECTED: 'rejected',
  METADATA_REJECTED: 'rejected',
  INVALID_BINARY: 'rejected',
  PREPARE_FOR_SUBMISSION: 'draft',
  DRAFT: 'draft',
  DEVELOPER_REJECTED: 'draft',
  NOT_PUBLISHED: 'draft',
  PAUSED: 'paused',
  REMOVED_FROM_SALE: 'removed',
  DEVELOPER_REMOVED_FROM_SALE: 'removed',
  REMOVED: 'removed',
});

function stateKey(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const key = value.trim().toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
  return key.length === 0 ? null : key;
}

/** Maps real App Store version/build states into the closed portfolio statuses. */
export function appleStoreStatus(...states: readonly unknown[]): UnifiedStoreStatus {
  for (const state of states) {
    const key = stateKey(state);
    if (key === null) continue;
    const mapped = APPLE_STATE_ALIASES[key];
    if (mapped) return mapped;
  }
  return 'unknown';
}

/** Maps Apple's customerReviewResponse state into the closed reply states. */
export function appleReviewReplyState(value: unknown): PlayReviewReply['state'] {
  const key = stateKey(value);
  if (key === null) return 'unknown';
  if (key === 'PUBLISHED' || key === 'APPROVED' || key === 'ACTIVE' || key === 'REPLIED') return 'replied';
  if (key === 'PENDING_PUBLISH' || key === 'PENDING' || key === 'PREPARED' || key === 'WAITING_FOR_REVIEW') return 'pending';
  return 'unknown';
}

function isStoreProvider(value: unknown): value is StoreProvider {
  return value === 'apple' || value === 'google';
}

function normalizeScope(value: unknown): PortfolioRefreshScope | null {
  const object = record(value);
  if (!object) return null;
  const providers = Array.isArray(own(object, 'providers'))
    ? (own(object, 'providers') as unknown[]).filter(isStoreProvider)
    : [];
  const packageNames = textArray(own(object, 'packageNames'), 200);
  const appleAppIds = textArray(own(object, 'appleAppIds'), MAX_APPLE_APPS);
  return {
    providers,
    packageNames,
    appleAppIds,
    force: own(object, 'force') !== false,
  };
}

function resolveProvider<T extends object>(
  provider: PortfolioProviderResolver<T> | undefined,
  context: UnifiedStoreLoadContext,
): T | null {
  if (provider === undefined || provider === null) return null;
  if (typeof provider === 'function') {
    try {
      return provider(context);
    } catch {
      return null;
    }
  }
  return provider;
}

function makeScopeState(scope: PortfolioRefreshScope | null): LoadScopeState {
  const providers = scope?.providers ?? [];
  const apple = providers.length === 0 || providers.includes('apple');
  const google = providers.length === 0 || providers.includes('google');
  return { scope, force: scope?.force === true, apple, google };
}

function appleSelected(state: LoadScopeState, appId?: string): boolean {
  if (!state.apple) return false;
  const ids = state.scope?.appleAppIds ?? [];
  return ids.length === 0 || appId === undefined || ids.includes(appId);
}

function appleForced(state: LoadScopeState, appId?: string): boolean {
  if (!state.force) return false;
  const ids = state.scope?.appleAppIds ?? [];
  if (ids.length === 0) return true;
  return appId !== undefined && ids.includes(appId);
}

function googleSelected(state: LoadScopeState, packageName: string): boolean {
  if (!state.google) return false;
  const names = state.scope?.packageNames ?? [];
  return names.length === 0 || names.includes(packageName);
}

function googleForced(state: LoadScopeState, packageName: string): boolean {
  if (!state.force) return false;
  const names = state.scope?.packageNames ?? [];
  return names.length === 0 || names.includes(packageName);
}

function applePartKey(accountId: string, appId: string, part: string): string {
  return JSON.stringify(['apple', accountId, appId, part]);
}

function appleAppsKey(accountId: string): string {
  return JSON.stringify(['apple', accountId, '__apps__']);
}

function googlePartKey(accountId: string, packageName: string, authMode: string): string {
  return JSON.stringify(['google', accountId, packageName, authMode]);
}

function parseAppleAppMeta(value: unknown): AppleAppMeta | null {
  if (!record(value)) return null;
  const id = firstText(value, ['id'], 128);
  if (id === null) return null;
  return {
    id,
    name: firstText(value, ['name', 'appName', 'title'], 512) ?? id,
    bundleId: firstText(value, ['bundleId', 'bundleIdentifier'], 255),
    versionString: firstText(value, ['versionString', 'liveVersionString', 'version'], 128),
    build: firstText(value, ['latestBuildVersion', 'build', 'buildNumber'], 128),
    state: firstText(value, ['appStoreState', 'state', 'status', 'liveVersionState'], 128),
    updatedAt: firstDate(value, ['updatedAt', 'lastModifiedDate', 'createdDate']),
    liveVersionId: firstText(value, ['liveVersionId', 'latestVersionId'], 128),
  };
}

function compareDatesDescending(left: unknown, right: unknown): number {
  const leftTime = Date.parse(firstDate(left, ['createdDate', 'lastModifiedDate', 'uploadedDate']) ?? '');
  const rightTime = Date.parse(firstDate(right, ['createdDate', 'lastModifiedDate', 'uploadedDate']) ?? '');
  const a = Number.isFinite(leftTime) ? leftTime : 0;
  const b = Number.isFinite(rightTime) ? rightTime : 0;
  return b - a;
}

function compareVersionDescending(left: unknown, right: unknown): number {
  const parse = (value: unknown): number[] => (firstText(value, ['versionString', 'version'], 64) ?? '')
    .split(/[^0-9]+/).filter((part) => part.length > 0).map((part) => Number(part));
  const a = parse(left);
  const b = parse(right);
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    const difference = (b[index] ?? 0) - (a[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

function boundAppleItems(
  items: readonly DataRecord[],
  appId: string,
  label: string,
): { items: DataRecord[]; warnings: string[] } {
  const kept: DataRecord[] = [];
  let discarded = 0;
  for (const item of items) {
    const explicitAppId = firstText(item, ['appId'], 128);
    if (explicitAppId !== null && explicitAppId !== appId) {
      discarded += 1;
      continue;
    }
    kept.push(item);
  }
  return {
    items: kept,
    warnings: discarded === 0 ? [] : [
      `Apple ${label} rows for app ${appId} included ${discarded} row${discarded === 1 ? '' : 's'} for another app; those rows were discarded.`,
    ],
  };
}

function latestVersion(items: readonly DataRecord[], app: AppleAppMeta): DataRecord | null {
  if (items.length === 0) return null;
  if (app.liveVersionId !== null) {
    const live = items.find((item) => firstText(item, ['id'], 128) === app.liveVersionId);
    if (live) return live;
  }
  return [...items].sort((left, right) => compareDatesDescending(left, right)
    || compareVersionDescending(left, right))[0] ?? null;
}

function latestBuild(items: readonly DataRecord[]): DataRecord | null {
  if (items.length === 0) return null;
  return [...items].sort((left, right) => compareDatesDescending(left, right)
    || compareVersionDescending(left, right))[0] ?? null;
}

function buildNumber(value: unknown): string | null {
  return firstText(value, ['version', 'buildNumber', 'id'], 128);
}

function buildWarnings(value: unknown, build: string): string[] {
  const warnings: string[] = [];
  const processingState = firstText(value, ['processingState', 'state'], 128);
  if (processingState !== null && processingState !== 'VALID' && processingState !== 'PROCESSING') {
    warnings.push(`Apple build ${build}: processing state is ${processingState}.`);
  }
  if (booleanValue(own(value, 'expired')) === true) warnings.push(`Apple build ${build} has expired.`);
  const detail = record(own(value, 'betaDetail') ?? own(value, 'buildBetaDetail'));
  if (firstText(detail, ['internalBuildState'], 128) === 'MISSING_EXPORT_COMPLIANCE') {
    warnings.push(`Apple build ${build}: TestFlight is waiting for export compliance.`);
  }
  const review = record(own(value, 'review') ?? own(value, 'betaAppReviewSubmission'));
  const reviewState = firstText(review, ['betaReviewState', 'state'], 128);
  if (reviewState !== null && /REJECT|INVALID|FAILED/.test(reviewState)) {
    warnings.push(`Apple build ${build}: TestFlight review state is ${reviewState}.`);
  }
  for (const message of stringList(own(value, 'warnings'))) warnings.push(`Apple build ${build}: ${message}`);
  return warnings;
}

function buildIssues(value: unknown, build: string): UnifiedStoreTaskInput[] {
  const issues: UnifiedStoreTaskInput[] = [];
  const processingState = firstText(value, ['processingState', 'state'], 128);
  if (processingState !== null && processingState !== 'VALID' && processingState !== 'PROCESSING') {
    issues.push({
      id: `${build}:processing-state`,
      title: `Build ${build} is ${processingState}`,
      detail: 'Apple reported this build as not processable or invalid. It was not treated as a successful TestFlight build.',
      severity: 'critical',
    });
  }
  const detail = record(own(value, 'betaDetail') ?? own(value, 'buildBetaDetail'));
  const externalState = firstText(detail, ['externalBuildState'], 128);
  if (externalState !== null && /REJECT|INVALID|FAILED/.test(externalState)) {
    issues.push({
      id: `${build}:external-beta-state`,
      title: `TestFlight external state is ${externalState}`,
      detail: 'Apple reported a rejected or invalid external TestFlight state for this build.',
      severity: 'critical',
    });
  }
  const review = record(own(value, 'review') ?? own(value, 'betaAppReviewSubmission'));
  const reviewState = firstText(review, ['betaReviewState', 'state'], 128);
  if (reviewState !== null && /REJECT|INVALID|FAILED/.test(reviewState)) {
    issues.push({
      id: `${build}:beta-review-state`,
      title: `TestFlight review state is ${reviewState}`,
      detail: 'Apple reported this TestFlight submission as rejected or invalid.',
      severity: 'critical',
    });
  }
  return issues;
}

function appleReviewResponse(value: unknown): {
  reply: PlayReviewReply | null;
  hasResponse: boolean;
  warning: string | null;
} {
  const directResponse = record(own(value, 'response'));
  const explicitHasResponse = booleanValue(own(value, 'hasResponse'));
  const responseId = trimmedText(own(value, 'responseId'), 128)
    ?? firstText(directResponse, ['id'], 128);
  const body = trimmedText(own(value, 'responseBody'), 20_000)
    ?? firstText(directResponse, ['responseBody', 'body', 'text'], 20_000);
  const state = trimmedText(own(value, 'responseState'), 128)
    ?? firstText(directResponse, ['state'], 128);
  const hasResponse = explicitHasResponse ?? (responseId !== null || body !== null || directResponse !== null);
  if (!hasResponse) return { reply: null, hasResponse: false, warning: null };
  if (body === null) {
    return {
      reply: null,
      hasResponse: true,
      warning: 'Apple reported a review response but returned no response text; the review is not presented as an invented reply.',
    };
  }
  const replyState = state === null ? 'replied' : appleReviewReplyState(state);
  return {
    reply: {
      text: body,
      updatedAt: firstDate(directResponse, ['lastModifiedDate', 'lastModified', 'createdDate'])
        ?? firstDate(value, ['responseLastModifiedDate', 'responseUpdatedAt']),
      state: replyState,
    },
    hasResponse: true,
    warning: null,
  };
}

function takeTestFlightGroups(value: unknown, maximum: number): {
  groups: DataRecord[];
  total: number;
  truncated: boolean;
} {
  const groups = Array.isArray(value) ? value.filter(record) : [];
  return {
    groups: groups.slice(0, maximum),
    total: groups.length,
    truncated: groups.length > maximum,
  };
}

function groupTesterCount(value: unknown): number {
  return integerValue(own(value, 'testerCount'), 0, Number.MAX_SAFE_INTEGER) ?? 0;
}

function testerBelongsToGroup(value: unknown, appId: string, groupId: string): boolean {
  const appIds = own(value, 'appIds') ?? own(value, 'appsIds');
  if (Array.isArray(appIds) && appIds.length > 0 && !appIds.map((item) => trimmedText(item, 128)).includes(appId)) {
    return false;
  }
  const groupIds = own(value, 'groupIds');
  if (Array.isArray(groupIds) && groupIds.length > 0 && !groupIds.map((item) => trimmedText(item, 128)).includes(groupId)) {
    return false;
  }
  return true;
}

function testerIdentity(value: unknown): string | null {
  return firstText(value, ['id', 'email'], 255);
}

export function createPortfolioLoader(options: PortfolioLoaderOptions = {}): PortfolioLoader {
  const now = options.now ?? Date.now;
  const defaultTtl = Number.isFinite(options.ttlMs) && (options.ttlMs ?? -1) >= 0
    ? options.ttlMs as number : PORTFOLIO_DEFAULT_TTL_MS;
  const appleTtl = Number.isFinite(options.appleTtlMs) && (options.appleTtlMs ?? -1) >= 0
    ? options.appleTtlMs as number : defaultTtl;
  const playTtl = Number.isFinite(options.playTtlMs) && (options.playTtlMs ?? -1) >= 0
    ? options.playTtlMs as number : defaultTtl;
  const appleMaxPages = integerValue(options.appleMaxPages, 1, 10) ?? PORTFOLIO_DEFAULT_MAX_PAGES;
  const appleConcurrency = integerValue(options.appleConcurrency, 1, 8) ?? 2;
  const maxTestFlightGroups = integerValue(options.maxTestFlightGroups, 1, 100)
    ?? PORTFOLIO_DEFAULT_MAX_TESTFLIGHT_GROUPS;

  const cache = new Map<string, PortfolioCacheEntry<unknown>>();
  const inflight = new Map<string, Promise<unknown>>();
  let generation = 0;
  let pendingScope: PortfolioRefreshScope | null = null;
  let boundAppleAccount: string | null = options.appleAccountId ?? null;
  let appleTail: Promise<void> = Promise.resolve();
  let playTail: Promise<void> = Promise.resolve();
  let lastOutcomeValue: PortfolioLoadOutcome | null = null;

  function consentGranted(): boolean {
    const consent = options.editConsent;
    if (consent === undefined) return false;
    try {
      return (typeof consent === 'function' ? consent() : consent.granted()) === true;
    } catch {
      return false;
    }
  }

  function cachedFresh<T>(key: string, ttlMs: number): boolean {
    const entry = cache.get(key) as PortfolioCacheEntry<T> | undefined;
    return !!entry && entry.value !== null && entry.fetchedAt !== null
      && now() - entry.fetchedAt <= ttlMs;
  }

  function cachedValue<T>(key: string): PortfolioCacheEntry<T> | undefined {
    return cache.get(key) as PortfolioCacheEntry<T> | undefined;
  }

  function seedCache<T>(key: string, value: T, fetchedAt: number | null, stale: boolean, error: PlayFailure | null): void {
    const existing = cachedValue<T>(key);
    if (existing?.value != null) return;
    cache.set(key, { value, fetchedAt, stale, error: error ? normalizeFailure(error) : null });
  }

  async function readPart<T>(input: {
    key: string;
    ttlMs: number;
    force: boolean;
    selected: boolean;
    read: () => Promise<T>;
  }): Promise<PartResult<T>> {
    const prior = cachedValue<T>(input.key);
    if (!input.selected) {
      return {
        value: prior?.value ?? null,
        fetchedAt: prior?.fetchedAt ?? null,
        stale: prior?.stale ?? false,
        error: prior?.error ?? null,
        fromCache: prior?.value != null,
        skipped: true,
      };
    }
    if (!input.force && prior?.value != null && prior.fetchedAt !== null
      && now() - prior.fetchedAt <= input.ttlMs) {
      return {
        value: prior.value,
        fetchedAt: prior.fetchedAt,
        stale: prior.stale,
        error: prior.error,
        fromCache: true,
        skipped: false,
      };
    }
    const active = inflight.get(input.key) as Promise<PartResult<T>> | undefined;
    if (active) return active;
    const startGeneration = generation;
    const promise = (async (): Promise<PartResult<T>> => {
      try {
        const value = await input.read();
        if (generation === startGeneration) {
          cache.set(input.key, { value, fetchedAt: now(), stale: false, error: null });
        }
        return {
          value,
          fetchedAt: generation === startGeneration ? now() : null,
          stale: false,
          error: null,
          fromCache: false,
          skipped: false,
        };
      } catch (error) {
        const failure = normalizeFailure(error);
        if (generation === startGeneration) {
          cache.set(input.key, {
            value: prior?.value ?? null,
            fetchedAt: prior?.fetchedAt ?? null,
            stale: prior?.value != null,
            error: failure,
          });
        }
        return {
          value: prior?.value ?? null,
          fetchedAt: prior?.fetchedAt ?? null,
          stale: prior?.value != null,
          error: failure,
          fromCache: false,
          skipped: false,
        };
      }
    })();
    inflight.set(input.key, promise as Promise<unknown>);
    try {
      return await promise;
    } finally {
      if (inflight.get(input.key) === promise) inflight.delete(input.key);
    }
  }

  async function mapLimit<T, R>(items: readonly T[], limit: number, mapper: (item: T) => Promise<R>): Promise<R[]> {
    const results = new Array<R>(items.length);
    let next = 0;
    const workers = Array.from({ length: Math.min(Math.max(1, limit), items.length) }, async () => {
      while (next < items.length) {
        const index = next;
        next += 1;
        results[index] = await mapper(items[index]!);
      }
    });
    await Promise.all(workers);
    return results;
  }

  function enqueuePlay<T>(task: () => Promise<T>): Promise<T> {
    const run = playTail.then(task);
    playTail = run.then(() => undefined, () => undefined);
    return run;
  }

  function enqueueApple<T>(task: () => Promise<T>): Promise<T> {
    const run = appleTail.then(task);
    appleTail = run.then(() => undefined, () => undefined);
    return run;
  }

  async function readAppleResource(
    controller: ApplePortfolioController,
    operation: ApplePortfolioOperation,
    args: ApplePortfolioArgs,
    force: boolean,
    maxPages: number,
  ): Promise<AppleReadValue> {
    const resource = await controller.load(operation, args, { force, maxPages });
    if (resource.error !== null) throw resource.error;
    if (resource.status === 'error') {
      throw {
        code: 'asc-error',
        message: `The App Store Connect ${operation} read returned an error state without details.`,
      };
    }
    const items = Array.isArray(resource.items) ? resource.items.filter(record) : [];
    return {
      items: items.slice(0, operation === 'reviews' ? MAX_APPLE_REVIEWS_PER_APP : 2_000),
      hasMore: resource.hasMore === true,
      total: integerValue(resource.total, 0, Number.MAX_SAFE_INTEGER),
      providerStale: resource.stale === true,
    };
  }

  function resourceFailure(
    warnings: string[],
    tasks: UnifiedStoreTaskInput[],
    subject: string,
    result: { error: PlayFailure | null; stale: boolean; value: unknown },
  ): void {
    if (result.error === null) return;
    const stale = result.stale && result.value !== null;
    warnings.push(`${subject}: ${result.error.message}${stale ? ' Showing the last successful read.' : ''}`);
    tasks.push({
      id: `portfolio-${result.error.code}-${subject}`,
      title: stale ? `${subject} could not be refreshed` : `${subject} could not be read`,
      detail: result.error.message,
      severity: stale ? 'warning' : 'critical',
    });
  }

  function appleControllerFor(
    context: UnifiedStoreLoadContext,
    warnings: string[],
  ): ApplePortfolioController | null {
    const controller = resolveProvider(options.apple, context);
    if (!controller) return null;
    if (options.appleAccountId !== undefined) {
      if (options.appleAccountId !== context.account.id) {
        warnings.push(`Apple is bound to account ${options.appleAccountId}; this ${context.account.id} load did not read App Store Connect.`);
        return null;
      }
      return controller;
    }
    if (typeof options.apple === 'function') return controller;
    // A directly supplied AscController has no account identity. Bind it to the
    // first account so a later account switch cannot reuse its cached record.
    if (boundAppleAccount === null) boundAppleAccount = context.account.id;
    if (boundAppleAccount !== context.account.id) {
      warnings.push('The direct Apple controller is already bound to another account; supply a per-account controller resolver before switching accounts.');
      return null;
    }
    return controller;
  }

  async function loadApple(
    context: UnifiedStoreLoadContext,
    state: LoadScopeState,
    outcome: MutableOutcome,
  ): Promise<AppleProviderResult> {
    const localWarnings: string[] = [];
    const localTasks: UnifiedStoreTaskInput[] = [];
    const controller = appleControllerFor(context, localWarnings);
    if (!controller) return { apps: [], reviews: [], warnings: localWarnings, tasks: localTasks };

    const appsKey = appleAppsKey(context.account.id);
    const appsResult = await readPart<AppleReadValue>({
      key: appsKey,
      ttlMs: appleTtl,
      force: appleForced(state, undefined),
      selected: state.apple,
      read: () => readAppleResource(controller, 'apps', {}, true, appleMaxPages),
    });
    if (appsResult.fromCache) outcome.apple.cacheHits += 1;
    else if (!appsResult.skipped) outcome.apple.reads += 1;
    if (appsResult.stale) outcome.apple.stale += 1;
    if (appsResult.error) {
      outcome.apple.failures += 1;
      resourceFailure(localWarnings, localTasks, 'Apple app list', appsResult);
    }
    if (appsResult.value?.hasMore === true) {
      localWarnings.push(`Apple returned a paginated app list; only ${appleMaxPages} page(s) were read.`);
    }

    const metaList: AppleAppMeta[] = [];
    const seenApps = new Set<string>();
    for (const raw of appsResult.value?.items ?? []) {
      const meta = parseAppleAppMeta(raw);
      if (meta === null || seenApps.has(meta.id)) continue;
      seenApps.add(meta.id);
      metaList.push(meta);
    }

    const configuredIds = Array.isArray(context.appleAppIds)
      ? textArray(context.appleAppIds, MAX_APPLE_APPS) : [];
    let targets: AppleAppMeta[];
    if (configuredIds.length > 0) {
      const byId = new Map(metaList.map((meta) => [meta.id, meta]));
      const missing: string[] = [];
      targets = appsResult.value === null ? [] : configuredIds.slice(0, MAX_APPLE_APPS).map((id) => {
        const known = byId.get(id);
        if (known) return known;
        missing.push(id);
        return {
          id, name: id, bundleId: null, versionString: null, build: null,
          state: null, updatedAt: null, liveVersionId: null,
        };
      });
      if (missing.length > 0) {
        localWarnings.push(`Apple app list did not return configured app ${missing.join(', ')}. App-scoped reads were still attempted.`);
      }
    } else {
      targets = metaList.slice(0, MAX_APPLE_APPS);
    }
    if (metaList.length > MAX_APPLE_APPS) {
      localWarnings.push(`Apple returned more than ${MAX_APPLE_APPS} apps; only the first ${MAX_APPLE_APPS} were loaded.`);
    }

    const managesSelection = typeof controller.selectApp === 'function';
    const processApps = async (): Promise<Array<{ app: PortfolioAppleAppRecord; reviews: AppleStoreReviewRecord[] }>> => {
      const initialSelection = managesSelection ? controller.selectedAppId?.() ?? null : null;
      let selectionTouched = false;
      let lastLoaderSelection: string | null = null;
      const ensureSelection = (appId: string): void => {
        if (!managesSelection) return;
        const current = controller.selectedAppId?.() ?? null;
        if (current === appId) return;
        controller.selectApp!(appId);
        selectionTouched = true;
        lastLoaderSelection = appId;
      };
      try {
        return await mapLimit(targets, managesSelection ? 1 : appleConcurrency, async (app) => {
      const appWarnings: string[] = [];
      const appTasks: UnifiedStoreTaskInput[] = [];
      const appIssues: UnifiedStoreTaskInput[] = [];
      const selected = appleSelected(state, app.id);
      const force = appleForced(state, app.id);

      const readResource = async (
        part: ApplePortfolioOperation,
        args: ApplePortfolioArgs,
      ): Promise<PartResult<AppleReadValue>> => {
        const result = await readPart<AppleReadValue>({
          key: applePartKey(context.account.id, app.id, part),
          ttlMs: appleTtl,
          force,
          selected,
          read: () => {
            ensureSelection(app.id);
            return readAppleResource(controller, part, { appId: app.id, ...args }, true, appleMaxPages);
          },
        });
        if (result.fromCache) outcome.apple.cacheHits += 1;
        else if (!result.skipped) outcome.apple.reads += 1;
        if (result.stale) outcome.apple.stale += 1;
        if (result.error) {
          outcome.apple.failures += 1;
          resourceFailure(appWarnings, appTasks, `Apple ${part} for ${app.name} (${app.id})`, result);
        }
        return result;
      };

      const versionResult = await readResource('versions', {});
      const buildResult = await readResource('builds', {});
      const betaGroupResult = await readResource('betaGroups', {});
      const reviewResult = await readResource('reviews', {});

      const versionBinding = boundAppleItems(versionResult.value?.items ?? [], app.id, 'versions');
      const buildBinding = boundAppleItems(buildResult.value?.items ?? [], app.id, 'builds');
      const betaBinding = boundAppleItems(betaGroupResult.value?.items ?? [], app.id, 'betaGroups');
      const reviewBinding = boundAppleItems(reviewResult.value?.items ?? [], app.id, 'reviews');
      appWarnings.push(...versionBinding.warnings, ...buildBinding.warnings,
        ...betaBinding.warnings, ...reviewBinding.warnings);

      if (versionResult.value?.hasMore === true) {
        appWarnings.push(`Apple versions for ${app.name} (${app.id}) are paginated; only ${appleMaxPages} page(s) were read.`);
      }
      if (reviewResult.value?.hasMore === true) {
        appWarnings.push(`Apple reviews for ${app.name} (${app.id}) are paginated; rating and review counts reflect only ${appleMaxPages} page(s).`);
      }

      const version = latestVersion(versionBinding.items, app);
      const build = latestBuild(buildBinding.items);
      for (const candidate of buildBinding.items.slice(0, 50)) {
        const buildLabel = buildNumber(candidate);
        if (buildLabel === null) continue;
        appWarnings.push(...buildWarnings(candidate, buildLabel));
        appIssues.push(...buildIssues(candidate, buildLabel));
      }

      let loadedGroups = 0;
      let reportedTesterCount = 0;
      const uniqueTesters = new Set<string>();
      const testFlightGroups = takeTestFlightGroups(betaGroupResult.value?.items ?? [], maxTestFlightGroups);
      if (testFlightGroups.truncated) {
        appWarnings.push(`TestFlight for ${app.name} (${app.id}) has ${testFlightGroups.total} groups; only the first ${maxTestFlightGroups} were inspected.`);
      }
      for (const group of testFlightGroups.groups) {
        const groupId = firstText(group, ['id'], 128);
        if (groupId === null) continue;
        loadedGroups += 1;
        reportedTesterCount += groupTesterCount(group);
        const testersResult = await readPart<AppleReadValue>({
          key: applePartKey(context.account.id, app.id, `testers:${groupId}`),
          ttlMs: appleTtl,
          force,
          selected,
          read: () => {
            ensureSelection(app.id);
            return readAppleResource(controller, 'testers', { appId: app.id, groupId }, true, appleMaxPages);
          },
        });
        if (testersResult.fromCache) outcome.apple.cacheHits += 1;
        else if (!testersResult.skipped) outcome.apple.reads += 1;
        if (testersResult.stale) outcome.apple.stale += 1;
        if (testersResult.error) {
          outcome.apple.failures += 1;
          resourceFailure(appWarnings, appTasks, `Apple TestFlight testers for ${app.name} (${app.id}) group ${groupId}`, testersResult);
        }
        if (testersResult.value?.hasMore === true) {
          appWarnings.push(`TestFlight testers for ${app.name} (${app.id}) group ${groupId} are paginated; only the loaded page was counted.`);
        }
        for (const tester of testersResult.value?.items ?? []) {
          if (!testerBelongsToGroup(tester, app.id, groupId)) continue;
          const identity = testerIdentity(tester);
          if (identity !== null) uniqueTesters.add(identity);
        }
      }
      if (loadedGroups === 0 && betaGroupResult.value !== null
        && betaGroupResult.value.items.length > 0) {
        appWarnings.push(`TestFlight for ${app.name} (${app.id}) returned group rows without usable identifiers.`);
      }
      const testFlightTesterCount = uniqueTesters.size > 0 ? uniqueTesters.size : reportedTesterCount;

      const reviews: AppleStoreReviewRecord[] = [];
      let ratingTotal = 0;
      let ratingCount = 0;
      let unanswered = 0;
      for (const raw of reviewBinding.items.slice(0, MAX_APPLE_REVIEWS_PER_APP)) {
        const reviewId = firstText(raw, ['id', 'reviewId'], 128);
        if (reviewId === null) {
          appWarnings.push(`Apple returned a review row for ${app.name} (${app.id}) without an id; it was not included.`);
          continue;
        }
        const rating = integerValue(own(raw, 'rating'), 1, 5);
        const response = appleReviewResponse(raw);
        if (response.warning !== null) {
          appWarnings.push(`Apple review ${reviewId} for ${app.name}: ${response.warning}`);
        }
        if (rating !== null) {
          ratingTotal += rating;
          ratingCount += 1;
        }
        if (!response.hasResponse) unanswered += 1;
        reviews.push({
          id: reviewId,
          reviewId,
          appId: app.id,
          bundleId: app.bundleId ?? undefined,
          appName: app.name,
          authorName: firstText(raw, ['reviewerNickname', 'authorName', 'author', 'reviewer'], 200) ?? 'Unknown reviewer',
          rating: rating ?? undefined,
          title: firstText(raw, ['title'], 512) ?? undefined,
          text: firstText(raw, ['body', 'text', 'reviewText'], 20_000) ?? '',
          submittedAt: firstDate(raw, ['createdDate', 'submittedAt', 'createdAt']) ?? undefined,
          updatedAt: firstDate(raw, ['lastModifiedDate', 'updatedAt']) ?? undefined,
          territory: firstText(raw, ['territory', 'country', 'countryCode'], 64) ?? undefined,
          response: response.reply,
        });
      }

      const versionState = version === null ? null
        : firstText(version, ['appVersionState', 'appStoreState', 'state', 'status'], 128);
      const status = appleStoreStatus(versionState, app.state);
      const versionString = version === null ? app.versionString
        : firstText(version, ['versionString', 'version'], 128);
      const live = latestVersion(versionBinding.items.filter(item =>
        appleStoreStatus(firstText(item, ['appVersionState', 'appStoreState', 'state', 'status'], 128)) === 'live'
      ), app);
      const buildString = build === null ? app.build : buildNumber(build);
      const updatedAt = latestDate([
        app.updatedAt,
        version === null ? null : firstDate(version, ['lastModifiedDate', 'createdDate']),
        build === null ? null : firstDate(build, ['uploadedDate', 'expirationDate']),
        ...reviews.map((review) => review.submittedAt ?? null),
      ]);

      if (state.force && !selected && versionResult.skipped && versionResult.value === null) {
        appWarnings.push(`Apple app ${app.id} was outside the requested refresh scope and had no cached records.`);
      }

      const appRecord: PortfolioAppleAppRecord = {
        id: app.id,
        appId: app.id,
        bundleId: app.bundleId ?? undefined,
        name: app.name,
        version: versionString ?? '',
        liveVersion: firstText(live, ['versionString', 'version'], 128) ?? undefined,
        testingStatus: betaGroupResult.value
          ? `${loadedGroups} TestFlight group${loadedGroups === 1 ? '' : 's'} · ${testFlightTesterCount} observed tester${testFlightTesterCount === 1 ? '' : 's'}` : undefined,
        build: buildString ?? '',
        status,
        state: versionState ?? app.state ?? undefined,
        appStoreState: firstText(version, ['appStoreState', 'state'], 128) ?? app.state ?? undefined,
        platform: 'IOS',
        accountId: context.account.id,
        accountLabel: context.account.label,
        updatedAt: updatedAt ?? undefined,
        rating: ratingCount === 0 ? undefined : Number((ratingTotal / ratingCount).toFixed(2)),
        reviewCount: reviews.length,
        unansweredReviews: unanswered,
        warnings: uniqueWarnings(appWarnings),
        tasks: appTasks,
        issues: appIssues,
        testFlightGroupCount: loadedGroups,
        testFlightTesterCount,
      };
      return { app: appRecord, reviews };
        });
      } finally {
        if (managesSelection && selectionTouched) {
          try {
            const current = controller.selectedAppId?.() ?? null;
            if (current === lastLoaderSelection && current !== initialSelection) {
              controller.selectApp!(initialSelection);
            }
          } catch {
            // Restoring the visible selection is best effort; the reads already completed.
          }
        }
      }
    };
    const bundles = managesSelection ? await enqueueApple(processApps) : await processApps();

    return {
      apps: bundles.map((bundle) => bundle.app),
      reviews: bundles.flatMap((bundle) => bundle.reviews),
      warnings: localWarnings,
      tasks: localTasks,
    };
  }

  async function loadGoogle(
    context: UnifiedStoreLoadContext,
    state: LoadScopeState,
    outcome: MutableOutcome,
  ): Promise<GoogleProviderResult> {
    const localWarnings: string[] = [];
    const localTasks: UnifiedStoreTaskInput[] = [];
    const controller = resolveProvider(options.play, context);
    if (!controller) return { snapshots: [], warnings: localWarnings, tasks: localTasks };

    let view: PlayPortfolioView;
    try {
      view = controller.getSnapshot();
    } catch (error) {
      const failure = normalizeFailure(error);
      outcome.google.failures += 1;
      localWarnings.push(`Google Play controller state could not be read: ${failure.message}`);
      localTasks.push({
        id: `portfolio-${failure.code}-play-controller`, title: 'Google Play controller is unavailable',
        detail: failure.message, severity: 'critical',
      });
      return { snapshots: [], warnings: localWarnings, tasks: localTasks };
    }
    if (view.account.id !== context.account.id) {
      localWarnings.push(`Google Play is bound to account ${view.account.id}; this ${context.account.id} load did not read Play credentials or caches.`);
      return { snapshots: [], warnings: localWarnings, tasks: localTasks };
    }

    const packages: PlayPackageConfig[] = [];
    const seenPackages = new Set<string>();
    for (const raw of Array.isArray(context.googlePackages) ? context.googlePackages : []) {
      const parsed = playPackageConfig(raw);
      if (!parsed) {
        localWarnings.push('A Google Play package entry was invalid and was not read.');
        continue;
      }
      if (seenPackages.has(parsed.packageName)) continue;
      seenPackages.add(parsed.packageName);
      packages.push(parsed);
    }

    const snapshots: PlayDashboardSnapshot[] = [];
    const consent = consentGranted();

    for (const config of packages) {
      const key = googlePartKey(context.account.id, config.packageName, config.authMode);
      const selected = googleSelected(state, config.packageName);
      const force = googleForced(state, config.packageName);
      const cached = cachedValue<PlayDashboardSnapshot>(key);

      if (!selected) {
        if (cached?.value) {
          outcome.google.cacheHits += 1;
          if (cached.stale) outcome.google.stale += 1;
          snapshots.push(cached.value);
        }
        continue;
      }

      const currentView = controller.getSnapshot();
      if (currentView.account.id !== context.account.id) {
        localWarnings.push(`The Google Play account changed while loading ${config.packageName}; the remaining package reads were stopped.`);
        break;
      }
      const configured = currentView.packages.find((entry) => entry.packageName === config.packageName);
      if (!configured) {
        if (cached?.value) {
          outcome.google.cacheHits += 1;
          if (cached.stale) outcome.google.stale += 1;
          snapshots.push(cached.value);
        }
        localWarnings.push(`Google Play package ${config.packageName} is not configured in the controller; no new snapshot read was sent.`);
        continue;
      }
      if (configured.authMode !== config.authMode) {
        localWarnings.push(`Google Play package ${config.packageName} uses auth mode ${configured.authMode}, not ${config.authMode}; no credential was crossed and no read was sent.`);
        continue;
      }

      if (!consent) {
        if (cached?.value) {
          outcome.google.cacheHits += 1;
          if (cached.stale) outcome.google.stale += 1;
          snapshots.push(cached.value);
          localWarnings.push(`Google Play package ${config.packageName} was not refreshed because the visible temporary-edit acknowledgement is not active; a cached snapshot is shown.`);
        } else if (configured.snapshot && configured.snapshot.packageName === config.packageName) {
          seedCache(key, configured.snapshot, configured.fetchedAt, configured.stale, configured.error);
          outcome.google.cacheHits += 1;
          if (configured.stale) outcome.google.stale += 1;
          snapshots.push(configured.snapshot);
          localWarnings.push(`Google Play package ${config.packageName} was not refreshed because the visible temporary-edit acknowledgement is not active; the controller's existing snapshot is shown.`);
        } else if (configured.snapshot) {
          localWarnings.push(`Google Play package ${config.packageName} had a cached snapshot for another package; it was discarded.`);
        } else {
          localWarnings.push(`Google Play package ${config.packageName} was not read because the visible temporary-edit acknowledgement is not active.`);
        }
        continue;
      }

      const fresh = !force && cachedFresh<PlayDashboardSnapshot>(key, playTtl);
      if (!fresh && currentView.readEditConsent !== true) {
        try {
          if (controller.setReadEditConsent) controller.setReadEditConsent(true);
          else controller.acknowledgeTemporaryEditRisk?.(true);
        } catch {
          localWarnings.push(`The Google Play temporary-edit acknowledgement could not be forwarded for ${config.packageName}.`);
        }
      }

      const result = await readPart<PlayDashboardSnapshot>({
        key,
        ttlMs: playTtl,
        force,
        selected,
        read: () => enqueuePlay(async () => {
          const before = controller.getSnapshot();
          if (before.account.id !== context.account.id) {
            throw {
              code: 'account-changed',
              message: 'The Google Play account changed before this snapshot read started. Nothing was sent for the previous account.',
            };
          }
          const beforePackage = before.packages.find((entry) => entry.packageName === config.packageName);
          if (!beforePackage) throw { code: 'not-configured', message: 'The Play package is no longer configured. No snapshot was sent.' };
          if (beforePackage.authMode !== config.authMode) {
            throw { code: 'auth-changed', message: 'The Play authentication mode changed. No credential was crossed.' };
          }
          const results = await controller.refresh(config.packageName, { force: true });
          const settledView = controller.getSnapshot();
          if (settledView.account.id !== context.account.id) {
            throw { code: 'account-changed', message: 'The Google Play account changed while the snapshot was being read. The result was discarded.' };
          }
          const settled = results.find((entry) => entry.packageName === config.packageName);
          if (!settled) throw { code: 'response-invalid', message: 'Play did not return a result for the requested package.' };
          if (settled.error) throw settled.error;
          if (!settled.snapshot) throw { code: 'response-invalid', message: 'Play did not return a snapshot for the requested package.' };
          const parsed = parsePlayDashboardSnapshot(settled.snapshot);
          if (!parsed || parsed.packageName !== config.packageName) {
            throw { code: 'response-invalid', message: 'The Play snapshot did not name the requested package, so it was not accepted.' };
          }
          return parsed;
        }),
      });

      if (result.fromCache) outcome.google.cacheHits += 1;
      else if (!result.skipped) outcome.google.reads += 1;
      if (result.stale) outcome.google.stale += 1;
      if (result.error) {
        outcome.google.failures += 1;
        const stale = result.stale && result.value !== null;
        localWarnings.push(`Google Play package ${config.packageName}: ${result.error.message}${stale ? ' Showing the last successful snapshot.' : ''}`);
        localTasks.push({
          id: `portfolio-${result.error.code}-${config.packageName}`,
          title: stale ? `Google Play ${config.packageName} could not be refreshed` : `Google Play ${config.packageName} could not be read`,
          detail: result.error.message,
          severity: stale ? 'warning' : 'critical',
        });
      }
      if (result.value) snapshots.push(result.value);
    }

    return { snapshots, warnings: localWarnings, tasks: localTasks };
  }

  const load = (async (context: UnifiedStoreLoadContext): Promise<UnifiedStoreSource> => {
    const startedAt = now();
    const scope = normalizeScope(pendingScope);
    pendingScope = null;
    const state = makeScopeState(scope);
    const warnings: string[] = [];
    const tasks: UnifiedStoreTaskInput[] = [];
    const outcome: MutableOutcome = {
      apple: { reads: 0, cacheHits: 0, failures: 0, stale: 0 },
      google: { reads: 0, cacheHits: 0, failures: 0, stale: 0 },
    };

    const accountId = trimmedText(context?.account?.id, 200);
    if (accountId === null || CONTROL_TEXT_TEST.test(accountId)) {
      warnings.push('The Store account identifier is invalid, so no provider was read.');
      const finishedAt = now();
      lastOutcomeValue = {
        accountId: '', startedAt, finishedAt, apple: outcome.apple, google: outcome.google,
        apps: 0, reviews: 0, snapshots: 0, warnings: warnings.length,
      };
      return { account: { id: 'default', label: 'Default account' }, warnings, tasks };
    }
    const account = {
      id: accountId,
      label: trimmedText(context?.account?.label, 200) ?? accountId,
    };

    let appleResult: AppleProviderResult = { apps: [], reviews: [], warnings: [], tasks: [] };
    let googleResult: GoogleProviderResult = { snapshots: [], warnings: [], tasks: [] };
    try {
      appleResult = await loadApple({ ...context, account }, state, outcome);
    } catch (error) {
      const failure = normalizeFailure(error);
      outcome.apple.failures += 1;
      warnings.push(`Apple portfolio load failed: ${failure.message}`);
      tasks.push({
        id: `portfolio-${failure.code}-apple`, title: 'Apple portfolio load failed',
        detail: failure.message, severity: 'critical',
      });
    }
    try {
      googleResult = await loadGoogle({ ...context, account }, state, outcome);
    } catch (error) {
      const failure = normalizeFailure(error);
      outcome.google.failures += 1;
      warnings.push(`Google Play portfolio load failed: ${failure.message}`);
      tasks.push({
        id: `portfolio-${failure.code}-google`, title: 'Google Play portfolio load failed',
        detail: failure.message, severity: 'critical',
      });
    }

    const allWarnings = uniqueWarnings([...warnings, ...appleResult.warnings, ...googleResult.warnings]);
    const allTasks: UnifiedStoreTaskInput[] = [];
    const seenTasks = new Set<string>();
    for (const task of [...tasks, ...appleResult.tasks, ...googleResult.tasks]) {
      const id = task.id ?? `${task.title ?? 'task'}:${task.detail ?? ''}`;
      if (seenTasks.has(id)) continue;
      seenTasks.add(id);
      allTasks.push(task);
    }
    const finishedAt = now();
    lastOutcomeValue = {
      accountId: account.id,
      startedAt,
      finishedAt,
      apple: { ...outcome.apple },
      google: { ...outcome.google },
      apps: appleResult.apps.length,
      reviews: appleResult.reviews.length,
      snapshots: googleResult.snapshots.length,
      warnings: allWarnings.length,
    };
    return {
      account,
      apple: {
        accountId: account.id,
        accountLabel: account.label,
        apps: appleResult.apps,
        reviews: appleResult.reviews,
      },
      google: {
        accountId: account.id,
        accountLabel: account.label,
        snapshots: googleResult.snapshots,
      },
      warnings: allWarnings,
      tasks: allTasks,
    };
  }) as PortfolioLoader;

  load.setRefreshScope = (scope: PortfolioRefreshScope | null): void => {
    pendingScope = scope === null ? null : normalizeScope(scope);
  };
  load.clearCaches = (): void => {
    generation += 1;
    cache.clear();
    inflight.clear();
    pendingScope = null;
    lastOutcomeValue = null;
  };
  load.lastOutcome = (): PortfolioLoadOutcome | null => lastOutcomeValue === null ? null : {
    ...lastOutcomeValue,
    apple: { ...lastOutcomeValue.apple },
    google: { ...lastOutcomeValue.google },
  };
  return load;
}

export const createUnifiedStorePortfolioLoader = createPortfolioLoader;
