import { ASC_TABS } from './ascTypes.ts';
import type {
  AscArgs,
  AscControllerOptions,
  AscError,
  AscInvoker,
  AscLoadOptions,
  AscMutationOperation,
  AscMutationResult,
  AscMutationState,
  AscOperation,
  AscPreparedAction,
  AscPreparedResult,
  AscRequest,
  AscResource,
  AscTab,
  AscViewState,
} from './ascTypes.ts';
import {
  ASC_DEFAULT_MAX_PAGES,
  ASC_MAX_PAGES,
  SAFE_ASC_RUNTIME_ERROR,
  ascCacheKey,
  ascEmptyResource,
  ascError,
  ascErrorFrom,
  ascIsOperation,
  ascIsReadOperation,
  ascResponseId,
  encodeAscInvokeBody,
  normalizeAscArgs,
  parseAscDashboardResponse,
} from './ascProtocol.ts';

const APP_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u;
const NO_ARGS: AscArgs = Object.freeze({});
const DEFAULT_TTL_MS = 30_000;
const DEFAULT_MAX_CACHE_ENTRIES = 64;
const TTL_BY_OPERATION: Readonly<Partial<Record<AscOperation, number>>> = Object.freeze({
  apps: 60_000,
  capabilities: 300_000,
  diagnostics: 60_000,
  metrics: 60_000,
});
const ACCOUNT_OPERATIONS: ReadonlySet<AscOperation> = new Set<AscOperation>(['apps', 'capabilities', 'sales']);

interface Inflight {
  readonly promise: Promise<AscResource>;
  readonly generation: number;
}

const nativeInvoke: AscInvoker = async (command, payload) => {
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<unknown>(command, encodeAscInvokeBody(payload.request));
};

export const DEFAULT_ASC_INVOKER: AscInvoker = Object.assign(nativeInvoke, {
  async prepareDelete(responseId: string): Promise<unknown> {
    const { invoke } = await import('@tauri-apps/api/core');
    return invoke<unknown>('asc_dashboard', encodeAscInvokeBody({ operation: 'prepareDelete', args: { responseId } }));
  },
});

function isAppId(value: unknown): value is string {
  return typeof value === 'string' && APP_ID.test(value);
}

function freezeMutation(phase: AscMutationState['phase'], error: AscError | null, message: string | null): AscMutationState {
  return Object.freeze({ phase, error, message });
}

function freezeResource(resource: AscResource): AscResource {
  return Object.freeze({
    ...resource,
    args: Object.freeze({ ...resource.args }),
    items: Object.freeze([...resource.items]),
  });
}

function errorResource(operation: AscOperation, args: AscArgs, error: AscError): AscResource {
  return freezeResource({
    ...ascEmptyResource(operation, args),
    status: 'error',
    error,
  });
}

/**
 * Small external store for the dashboard. Reads are lazy, deduplicated and
 * TTL-cached; mutation approval is a separate, explicit second step.
 */
export class AscController {
  private state: AscViewState;
  private readonly listeners = new Set<() => void>();
  private readonly invoke: AscInvoker | null;
  private readonly now: () => number;
  private readonly ttlMs: number | null;
  private readonly maxCacheEntries: number;
  private readonly defaultMaxPages: number;
  private readonly appKey: string;
  private readonly inflight = new Map<string, Inflight>();
  private readonly sequences = new Map<string, number>();
  private generation = 0;
  private revision = 0;
  private tokenCounter = 0;
  private activeApproval: Promise<AscMutationResult> | null = null;
  private deletePreparation: Promise<boolean> | null = null;
  private disposed = false;

  constructor(options: AscControllerOptions = {}) {
    this.invoke = options.invoke === undefined ? DEFAULT_ASC_INVOKER : options.invoke;
    this.now = options.now ?? (() => Date.now());
    this.ttlMs = options.ttlMs !== undefined && Number.isFinite(options.ttlMs) && options.ttlMs >= 0
      ? options.ttlMs
      : null;
    this.maxCacheEntries = options.maxCacheEntries !== undefined && Number.isInteger(options.maxCacheEntries) &&
      options.maxCacheEntries >= 8 && options.maxCacheEntries <= 512
      ? options.maxCacheEntries
      : DEFAULT_MAX_CACHE_ENTRIES;
    this.defaultMaxPages = options.defaultMaxPages !== undefined && Number.isInteger(options.defaultMaxPages) &&
      options.defaultMaxPages >= 1 && options.defaultMaxPages <= ASC_MAX_PAGES
      ? options.defaultMaxPages
      : ASC_DEFAULT_MAX_PAGES;
    const apps = ascEmptyResource('apps', { maxPages: this.defaultMaxPages });
    this.appKey = apps.key;
    this.state = Object.freeze({
      schemaVersion: 1,
      revision: 0,
      appGeneration: 0,
      selectedAppId: null,
      tab: 'overview',
      resources: Object.freeze({}),
      apps,
      prepared: null,
      mutation: freezeMutation('idle', null, null),
      lastError: null,
    });
  }

  getSnapshot = (): AscViewState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  private notify(): void {
    for (const listener of [...this.listeners]) {
      try {
        listener();
      } catch {
        // A renderer failure must not disown a sent read or mutation.
      }
    }
  }

  private commit(patch: Partial<AscViewState>): void {
    if (this.disposed) return;
    this.revision += 1;
    this.state = Object.freeze({
      ...this.state,
      ...patch,
      schemaVersion: 1,
      revision: this.revision,
      resources: patch.resources ?? this.state.resources,
      apps: patch.apps ?? (patch.resources ? patch.resources[this.appKey] ?? ascEmptyResource('apps', NO_ARGS) : this.state.apps),
    });
    this.notify();
  }

  private ttlFor(operation: AscOperation): number {
    return this.ttlMs ?? TTL_BY_OPERATION[operation] ?? DEFAULT_TTL_MS;
  }

  private fresh(resource: AscResource | undefined): boolean {
    if (!resource || (resource.status !== 'success' && resource.status !== 'empty') || resource.updatedAt === null) return false;
    const ttl = this.ttlFor(resource.operation);
    return ttl > 0 && this.now() - resource.updatedAt < ttl;
  }

  isStale(operation: AscOperation, args: AscArgs = NO_ARGS): boolean {
    const normalized = normalizeAscArgs(operation, ascIsReadOperation(operation)
      ? { maxPages: this.defaultMaxPages, ...args } : args);
    if (!normalized) return true;
    const resource = this.state.resources[ascCacheKey(operation, normalized)];
    return !resource || !this.fresh(resource);
  }

  resource(operation: AscOperation, args: AscArgs = NO_ARGS): AscResource {
    if (!ascIsOperation(operation)) return ascEmptyResource('apps', NO_ARGS);
    const normalized = normalizeAscArgs(operation, ascIsReadOperation(operation)
      ? { maxPages: this.defaultMaxPages, ...args } : args);
    if (!normalized) return errorResource(operation, args, ascError('invalid-request', 'The read arguments were refused locally.'));
    return this.state.resources[ascCacheKey(operation, normalized)] ?? ascEmptyResource(operation, normalized);
  }

  selectedAppId(): string | null {
    return this.state.selectedAppId;
  }

  setTab(tab: AscTab): void {
    if (this.disposed || !ASC_TABS.includes(tab) || this.state.tab === tab) return;
    this.commit({ tab });
  }

  /** Changing app context invalidates stale replies and any pending approval. */
  selectApp(appId: string | null): void {
    if (this.disposed || appId !== null && !isAppId(appId)) return;
    if (this.state.selectedAppId === appId && this.state.prepared === null) return;
    this.generation += 1;
    this.commit({
      selectedAppId: appId,
      appGeneration: this.generation,
      prepared: null,
      mutation: freezeMutation('idle', null, null),
      lastError: null,
    });
  }

  private evict(resources: Record<string, AscResource>, keepKey: string): Record<string, AscResource> {
    const keys = Object.keys(resources);
    if (keys.length <= this.maxCacheEntries) return resources;
    const candidates = keys
      .filter((key) => key !== this.appKey && key !== keepKey && resources[key]?.updatedAt !== null)
      .sort((a, b) => (resources[a]?.updatedAt ?? 0) - (resources[b]?.updatedAt ?? 0));
    const next = { ...resources };
    for (const key of candidates) {
      if (Object.keys(next).length <= this.maxCacheEntries) break;
      delete next[key];
    }
    return next;
  }

  private writeResource(resource: AscResource, lastError?: AscError | null): AscResource {
    const frozen = freezeResource(resource);
    let resources: Record<string, AscResource> = { ...this.state.resources, [frozen.key]: frozen };
    if (frozen.status === 'success' || frozen.status === 'empty' || frozen.status === 'error') {
      resources = this.evict(resources, frozen.key);
    }
    this.commit({
      resources: Object.freeze(resources),
      apps: frozen.key === this.appKey ? frozen : resources[this.appKey] ?? ascEmptyResource('apps', NO_ARGS),
      lastError: lastError === undefined ? this.state.lastError : lastError,
    });
    return frozen;
  }

  private request(operation: AscOperation, args: AscArgs): Promise<unknown> {
    if (!this.invoke) return Promise.reject(SAFE_ASC_RUNTIME_ERROR);
    const request: AscRequest = Object.freeze({ operation, args });
    try {
      return this.invoke('asc_dashboard', { request });
    } catch (error) {
      return Promise.reject(error);
    }
  }

  /**
   * Starts one read unless a matching request is already in flight. A force
   * refresh never starts a second concurrent invoke for the same key.
   */
  load(operation: AscOperation, rawArgs: AscArgs = NO_ARGS, options: AscLoadOptions = {}): Promise<AscResource> {
    if (!ascIsOperation(operation) || !ascIsReadOperation(operation)) {
      return Promise.resolve(errorResource('apps', NO_ARGS,
        ascError('invalid-request', 'Only bounded dashboard reads can be loaded here.')));
    }
    if (this.disposed) {
      return Promise.resolve(errorResource(operation, rawArgs,
        ascError('runtime-unavailable', 'The dashboard controller is no longer active.')));
    }
    let effective = rawArgs;
    if (options.maxPages !== undefined) effective = { ...effective, maxPages: options.maxPages };
    else if (effective.maxPages === undefined) effective = { ...effective, maxPages: this.defaultMaxPages };
    const args = normalizeAscArgs(operation, effective);
    if (!args) {
      return Promise.resolve(errorResource(operation, effective,
        ascError('invalid-request', 'The read arguments were refused locally. Nothing was sent.')));
    }
    const key = ascCacheKey(operation, args);
    const expectedApp = args.appId ?? (ACCOUNT_OPERATIONS.has(operation) ? null : this.state.selectedAppId);
    if (!ACCOUNT_OPERATIONS.has(operation) && !expectedApp) {
      return Promise.resolve(errorResource(operation, args,
        ascError('wrong-app', 'Select an app before reading this section.')));
    }
    if (expectedApp && this.state.selectedAppId !== expectedApp) {
      return Promise.resolve(errorResource(operation, args,
        ascError('wrong-app', 'The selected app changed before this read could start.')));
    }
    const existing = this.state.resources[key];
    if (!options.force && this.fresh(existing)) return Promise.resolve(existing!);
    const active = this.inflight.get(key);
    if (active && active.generation === this.generation) return active.promise;
    if (!this.invoke) {
      return Promise.resolve(this.writeResource({
        ...ascEmptyResource(operation, args),
        status: 'error',
        error: SAFE_ASC_RUNTIME_ERROR,
      }, SAFE_ASC_RUNTIME_ERROR));
    }
    const sequence = (this.sequences.get(key) ?? 0) + 1;
    this.sequences.set(key, sequence);
    const generation = this.generation;
    const resource = this.runLoad(operation, args, key, sequence, generation, expectedApp);
    this.inflight.set(key, { promise: resource, generation });
    void resource.finally(() => {
      const current = this.inflight.get(key);
      if (current?.promise === resource) this.inflight.delete(key);
    });
    return resource;
  }

  ensure(operation: AscOperation, args: AscArgs = NO_ARGS, options: AscLoadOptions = {}): Promise<AscResource> {
    return this.load(operation, args, options);
  }

  refresh(operation: AscOperation, args: AscArgs = NO_ARGS): Promise<AscResource> {
    return this.load(operation, args, { force: true });
  }

  private async runLoad(
    operation: AscOperation,
    args: AscArgs,
    key: string,
    sequence: number,
    generation: number,
    expectedApp: string | null,
  ): Promise<AscResource> {
    const previous = this.state.resources[key];
    this.writeResource(freezeResource({
      ...(previous ?? ascEmptyResource(operation, args)),
      status: previous && previous.items.length > 0 ? 'refreshing' : 'loading',
      error: null,
      stale: false,
    }));
    const current = (): boolean => !this.disposed && generation === this.generation &&
      sequence === (this.sequences.get(key) ?? 0) &&
      (expectedApp === null || this.state.selectedAppId === expectedApp);
    let raw: unknown;
    try {
      raw = await this.request(operation, args);
    } catch (error) {
      if (!current()) return this.state.resources[key] ?? ascEmptyResource(operation, args);
      const failure = ascErrorFrom(error);
      return this.writeResource(freezeResource({
        ...(previous ?? ascEmptyResource(operation, args)),
        status: 'error',
        error: failure,
        stale: previous?.updatedAt !== null && previous?.updatedAt !== undefined,
      }), failure);
    }
    if (!current()) return this.state.resources[key] ?? ascEmptyResource(operation, args);
    const parsed = parseAscDashboardResponse(raw);
    if (!parsed) {
      const failure = ascError('invalid-response', 'The App Store Connect reply did not match the bounded protocol, so it was not trusted.');
      return this.writeResource(freezeResource({
        ...(previous ?? ascEmptyResource(operation, args)),
        status: 'error',
        error: failure,
        stale: previous?.updatedAt !== null && previous?.updatedAt !== undefined,
      }), failure);
    }
    if (!parsed.ok) {
      return this.writeResource(freezeResource({
        ...(previous ?? ascEmptyResource(operation, args)),
        status: 'error',
        error: parsed.error,
        stale: previous?.updatedAt !== null && previous?.updatedAt !== undefined,
      }), parsed.error);
    }
    if (expectedApp && parsed.data.items.some((item) => typeof item.appId === 'string' && item.appId !== expectedApp)) {
      const failure = ascError('wrong-app', 'Apple returned rows for a different app; they were discarded.');
      return this.writeResource(freezeResource({
        ...(previous ?? ascEmptyResource(operation, args)),
        status: 'error',
        error: failure,
      }), failure);
    }
    const seen = new Set<string>();
    const items = parsed.data.items.filter((item) => {
      if (seen.has(item.id)) return false;
      seen.add(item.id);
      return true;
    });
    const success = items.length > 0;
    return this.writeResource(freezeResource({
      ...ascEmptyResource(operation, args),
      status: success ? 'success' : 'empty',
      items,
      hasMore: parsed.data.hasMore,
      total: parsed.data.total ?? items.length,
      updatedAt: this.now(),
      stale: false,
    }), null);
  }

  /** Removes one exact cache entry, or every entry for an operation. */
  invalidate(operation?: AscOperation, args?: AscArgs): void {
    if (this.disposed) return;
    const resources: Record<string, AscResource> = { ...this.state.resources };
    if (operation === undefined) {
      this.sequences.clear();
      this.inflight.clear();
      this.commit({
        resources: Object.freeze({}),
        apps: ascEmptyResource('apps', NO_ARGS),
        lastError: null,
      });
      return;
    }
    if (args !== undefined) {
      const normalized = normalizeAscArgs(operation, ascIsReadOperation(operation)
      ? { maxPages: this.defaultMaxPages, ...args } : args);
      if (!normalized) return;
      const key = ascCacheKey(operation, normalized);
      this.sequences.set(key, (this.sequences.get(key) ?? 0) + 1);
      this.inflight.delete(key);
      delete resources[key];
    } else {
      const prefix = `${operation}{`;
      for (const key of Object.keys(resources)) {
        if (key.startsWith(prefix)) {
          this.sequences.set(key, (this.sequences.get(key) ?? 0) + 1);
          this.inflight.delete(key);
          delete resources[key];
        }
      }
    }
    this.commit({
      resources: Object.freeze(resources),
      apps: resources[this.appKey] ?? ascEmptyResource('apps', NO_ARGS),
    });
  }

  private mutationBusy(): AscError | null {
    const phase = this.state.mutation.phase;
    if (phase === 'preparing') return ascError('busy', 'A response is already being prepared. Wait for that original request.');
    if (phase === 'submitting') return ascError('busy', 'The approved change is still being submitted. Do not repeat it.');
    if (phase === 'review') return ascError('busy', 'Review or cancel the prepared change before preparing another.');
    if (phase === 'error' && this.state.prepared?.attempted) {
      return ascError('busy', 'Close the failed review and refresh before preparing another change; its remote outcome may be uncertain.');
    }
    return null;
  }

  private failPreparation(error: AscError, message: string): AscPreparedResult {
    this.commit({
      prepared: null,
      mutation: freezeMutation('error', error, message),
      lastError: error,
    });
    return { ok: false, prepared: null, error };
  }

  private nextToken(): string {
    this.tokenCounter += 1;
    return `asc-${this.now().toString(36)}-${this.tokenCounter}-${this.generation.toString(36)}`;
  }

  /** Loaded reviews can veto an action only when the complete page lacks it. */
  private cachedReview(appId: string, matches: (item: { readonly id: string; readonly [field: string]: unknown }) => boolean): boolean | null {
    const args = normalizeAscArgs('reviews', { appId, maxPages: this.defaultMaxPages });
    if (!args) return null;
    const resource = this.state.resources[ascCacheKey('reviews', args)];
    if (!resource || (resource.status !== 'success' && resource.status !== 'empty')) return null;
    // A match on the loaded first page is enough even when Apple reported more
    // pages. Only a complete page may veto an unknown review/response.
    if (resource.items.some((item) => matches(item))) return true;
    return resource.hasMore ? null : false;
  }

  private responseMismatch(items: readonly { readonly id: string; readonly [field: string]: unknown }[]): boolean {
    return items.some((item) => typeof item.appId === 'string' && item.appId !== this.state.selectedAppId);
  }

  /**
   * `prepareResponse` creates/reuses a response draft. It does not publish.
   * Publishing is only possible through `approve` after this review settles.
   */
  async preparePublish(reviewId: string, body: string): Promise<AscPreparedResult> {
    const args = normalizeAscArgs('prepareResponse', { reviewId, body });
    if (!args) {
      const error = ascError('invalid-request', 'Choose a review and enter a response within the character limit.');
      return this.failPreparation(error, error.message);
    }
    const busy = this.mutationBusy();
    if (busy) return { ok: false, prepared: null, error: busy };
    if (this.disposed) return { ok: false, prepared: null, error: ascError('runtime-unavailable', 'The dashboard controller is no longer active.') };
    const appId = this.state.selectedAppId;
    if (!appId) {
      const error = ascError('wrong-app', 'Select an app before preparing a review response.');
      return this.failPreparation(error, error.message);
    }
    const knownReview = this.cachedReview(appId, (item) => item.id === String(args.reviewId));
    if (knownReview === false) {
      const error = ascError('review-mismatch', 'The selected app’s loaded reviews do not contain this review. Refresh before preparing a response.');
      return this.failPreparation(error, error.message);
    }
    if (!this.invoke) {
      return { ok: false, prepared: null, error: SAFE_ASC_RUNTIME_ERROR };
    }
    const generation = this.generation;
    this.commit({
      prepared: null,
      mutation: freezeMutation('preparing', null, 'Preparing a response draft with Apple…'),
      lastError: null,
    });
    let raw: unknown;
    try {
      raw = await this.request('prepareResponse', args);
    } catch (error) {
      if (this.disposed) return { ok: false, prepared: null, error: ascErrorFrom(error) };
      return this.failPreparation(ascErrorFrom(error), 'The response draft could not be prepared. Nothing was published.');
    }
    if (this.disposed) return { ok: false, prepared: null, error: ascError('runtime-unavailable', 'The dashboard was closed.') };
    if (generation !== this.generation || appId !== this.state.selectedAppId) {
      const error = ascError('context-changed', 'The selected app changed while the response draft was being prepared. Nothing was published.');
      return this.failPreparation(error, error.message);
    }
    const parsed = parseAscDashboardResponse(raw);
    if (!parsed) {
      const error = ascError('invalid-response', 'Apple’s response draft reply did not match the bounded protocol. Nothing was published.');
      return this.failPreparation(error, error.message);
    }
    if (!parsed.ok) {
      return this.failPreparation(parsed.error, parsed.error.message);
    }
    const preview = parsed.data.items[0];
    const responseId = preview && typeof preview.responseId === 'string' ? preview.responseId : ascResponseId(parsed);
    if (!responseId) {
      const error = ascError('invalid-response', 'Apple did not return a response id, so no publish review was created.');
      return this.failPreparation(error, error.message);
    }
    const prepared: AscPreparedAction = Object.freeze({
      token: this.nextToken(),
      kind: 'publish-response',
      appId,
      appGeneration: generation,
      operation: 'submitResponse',
      responseId,
      reviewId: String(args.reviewId),
      body: typeof args.body === 'string' ? args.body : '',
      createdAt: this.now(),
      state: 'review',
      attempted: false,
    });
    this.commit({
      prepared,
      mutation: freezeMutation('review', null, 'Review the exact response, then explicitly approve publishing.'),
      lastError: null,
    });
    return { ok: true, prepared, error: null };
  }

  /** Reviewing a delete is local; the remote delete needs `approve`. */
  prepareDelete(responseId: string, reviewId: string | null = null): AscPreparedResult {
    const args = normalizeAscArgs('deleteResponse', { responseId, confirmed: true });
    if (!args) {
      const error = ascError('invalid-request', 'A numeric response id is required to review a delete.');
      return this.failPreparation(error, error.message);
    }
    const busy = this.mutationBusy();
    if (busy) return { ok: false, prepared: null, error: busy };
    if (this.disposed) return { ok: false, prepared: null, error: ascError('runtime-unavailable', 'The dashboard controller is no longer active.') };
    const appId = this.state.selectedAppId;
    if (!appId) {
      const error = ascError('wrong-app', 'Select an app before reviewing a response delete.');
      return this.failPreparation(error, error.message);
    }
    const knownResponse = this.cachedReview(appId, (item) => {
      const direct = item.responseId ?? item.customerReviewResponseId;
      const response = item.response;
      return String(direct ?? '') === String(args.responseId) ||
        (typeof response === 'string' || typeof response === 'number') && String(response) === String(args.responseId);
    });
    if (knownResponse === false) {
      const error = ascError('review-mismatch', 'The selected app’s loaded reviews do not contain this developer response. Refresh before reviewing a delete.');
      return this.failPreparation(error, error.message);
    }
    const prepared: AscPreparedAction = Object.freeze({
      token: this.nextToken(),
      kind: 'delete-response',
      appId,
      appGeneration: this.generation,
      operation: 'deleteResponse',
      responseId: String(args.responseId),
      reviewId: reviewId && APP_ID.test(reviewId) ? reviewId : null,
      body: null,
      createdAt: this.now(),
      state: 'review',
      attempted: false,
    });
    // Keep the review dialog synchronous. A native submission must wait for
    // admission of this exact selection, even if the user confirms immediately.
    this.deletePreparation = this.invoke?.prepareDelete?.(String(args.responseId)).then((raw) => {
      const result = parseAscDashboardResponse(raw);
      return !!result?.ok && result.data.items[0]?.id === prepared.responseId;
    }).catch(() => false) ?? null;
    this.commit({
      prepared,
      mutation: freezeMutation('review', null, 'Review the exact response to delete, then explicitly approve deletion.'),
      lastError: null,
    });
    return { ok: true, prepared, error: null };
  }

  private failApproval(prepared: AscPreparedAction | null, error: AscError, message: string): AscMutationResult {
    const failed = prepared ? Object.freeze({ ...prepared, state: 'error' as const, attempted: true }) : null;
    const retain = !!prepared && !!failed && this.state.selectedAppId === prepared.appId &&
      this.state.appGeneration === prepared.appGeneration &&
      (this.state.prepared === null || this.state.prepared.token === prepared.token);
    this.commit({
      prepared: retain ? failed : null,
      mutation: freezeMutation('error', error, message),
      lastError: error,
    });
    return { ok: false, prepared: retain ? failed : null, error, message };
  }

  /**
   * Sends the one approved mutation. Concurrent/duplicate calls share no second
   * invoke. A failed or context-changed attempt requires a fresh review.
   */
  approve(expected?: string | AscPreparedAction | null): Promise<AscMutationResult> {
    const prepared = this.state.prepared;
    if (!prepared) {
      const error = ascError('no-prepared', 'There is no reviewed change to approve.');
      return Promise.resolve({ ok: false, prepared: null, error, message: error.message });
    }
    const token = typeof expected === 'string' ? expected : expected?.token ?? null;
    if (token !== null && token !== prepared.token) {
      const error = ascError('stale-review', 'This approval belongs to a different review. Nothing was sent.');
      return Promise.resolve({ ok: false, prepared, error, message: error.message });
    }
    if (this.state.mutation.phase === 'submitting') {
      if (this.activeApproval) return this.activeApproval;
      const error = ascError('busy', 'The approved change is already being submitted.');
      return Promise.resolve({ ok: false, prepared, error, message: error.message });
    }
    if (prepared.state === 'success' || this.state.mutation.phase === 'success') {
      return Promise.resolve({
        ok: true,
        prepared,
        error: null,
        message: this.state.mutation.message ?? 'This change was already completed.',
      });
    }
    if (prepared.state === 'error' || prepared.attempted || this.state.mutation.phase === 'error') {
      const error = ascError('re-prepare-required', 'The previous submission is not safe to replay. Refresh the reviews and review a new change.');
      return Promise.resolve({ ok: false, prepared, error, message: error.message });
    }
    if (this.state.mutation.phase !== 'review') {
      const error = ascError('not-reviewable', 'The prepared change is not in a reviewable state.');
      return Promise.resolve({ ok: false, prepared, error, message: error.message });
    }
    if (this.disposed) {
      const error = ascError('runtime-unavailable', 'The dashboard controller is no longer active. Nothing was sent.');
      return Promise.resolve({ ok: false, prepared, error, message: error.message });
    }
    if (!this.invoke) {
      return Promise.resolve({ ok: false, prepared, error: SAFE_ASC_RUNTIME_ERROR, message: SAFE_ASC_RUNTIME_ERROR.message });
    }
    if (prepared.appId !== this.state.selectedAppId || prepared.appGeneration !== this.generation) {
      const error = ascError('stale-review', 'The app selection changed after this review. Nothing was sent; review the change again.');
      return Promise.resolve(this.failApproval(prepared, error, error.message));
    }
    const args = normalizeAscArgs(prepared.operation,
      prepared.kind === 'publish-response'
        ? { reviewId: prepared.reviewId, body: prepared.body, confirmed: true }
        : { responseId: prepared.responseId, confirmed: true });
    if (!args) {
      const error = ascError('invalid-request', 'The approved mutation arguments were refused locally. Nothing was sent.');
      return Promise.resolve(this.failApproval(prepared, error, error.message));
    }
    const submitting: AscPreparedAction = Object.freeze({ ...prepared, state: 'submitting', attempted: true });
    this.commit({
      prepared: submitting,
      mutation: freezeMutation('submitting', null,
        prepared.kind === 'publish-response' ? 'Publishing the reviewed response…' : 'Deleting the reviewed response…'),
      lastError: null,
    });
    const operation: Extract<AscMutationOperation, 'submitResponse' | 'deleteResponse'> = prepared.operation;
    const generation = this.generation;
    const appId = prepared.appId;
    const run = async (): Promise<AscMutationResult> => {
      let raw: unknown;
      try {
        if (operation === 'deleteResponse' && this.deletePreparation) {
          const ready = await this.deletePreparation;
          if (!ready || this.disposed || generation !== this.generation ||
              this.state.prepared?.token !== submitting.token) {
            const failure = ascError('re-prepare-required', 'Review this response again before deleting it.');
            return this.failApproval(submitting, failure, failure.message);
          }
        }
        raw = await this.request(operation, args);
      } catch (error) {
        if (this.disposed) return { ok: false, prepared: submitting, error: ascErrorFrom(error), message: 'The dashboard closed before the original reply returned.' };
        const failure = ascErrorFrom(error);
        const message = 'The mutation reply did not complete. Its remote outcome is uncertain; refresh before preparing a new change.';
        return this.failApproval(submitting, failure, message);
      }
      if (this.disposed) {
        return { ok: false, prepared: submitting, error: ascError('runtime-unavailable', 'The dashboard closed before the original reply returned.'), message: 'Outcome uncertain.' };
      }
      if (generation !== this.generation || appId !== this.state.selectedAppId) {
        const error = ascError('context-changed', 'The app selection changed after submission. The remote outcome is uncertain; refresh before another change.');
        return this.failApproval(submitting, error, error.message);
      }
      const parsed = parseAscDashboardResponse(raw);
      if (!parsed) {
        const error = ascError('invalid-response', 'Apple’s mutation reply did not match the bounded protocol. Its remote outcome is uncertain.');
        return this.failApproval(submitting, error, error.message);
      }
      if (!parsed.ok) return this.failApproval(submitting, parsed.error, parsed.error.message);
      if (this.responseMismatch(parsed.data.items)) {
        const error = ascError('wrong-app', 'The mutation reply named a different app. Its remote outcome is uncertain; refresh before another change.');
        return this.failApproval(submitting, error, error.message);
      }
      const message = prepared.kind === 'publish-response'
        ? `Response submitted for review ${prepared.reviewId ?? prepared.responseId}. Apple may still moderate it.`
        : `Response ${prepared.responseId} deleted from review ${prepared.reviewId ?? 'the selected app'}.`;
      const done = Object.freeze({ ...submitting, state: 'success' as const });
      // Existing review data is no longer trustworthy after a successful write.
      const resources: Record<string, AscResource> = { ...this.state.resources };
      for (const key of Object.keys(resources)) {
        if (key.startsWith('reviews{')) {
          this.sequences.set(key, (this.sequences.get(key) ?? 0) + 1);
          this.inflight.delete(key);
          delete resources[key];
        }
      }
      this.commit({
        prepared: done,
        mutation: freezeMutation('success', null, message),
        resources: Object.freeze(resources),
        apps: resources[this.appKey] ?? this.state.apps,
        lastError: null,
      });
      return { ok: true, prepared: done, error: null, message };
    };
    const approval = run();
    this.activeApproval = approval;
    void approval.finally(() => {
      if (this.activeApproval === approval) this.activeApproval = null;
    });
    return approval;
  }

  /** Dismisses review/success/error state. It never implies rollback. */
  discardPrepared(): boolean {
    if (this.disposed || this.state.mutation.phase === 'submitting') return false;
    if (this.state.prepared === null && this.state.mutation.phase === 'idle') return true;
    this.commit({
      prepared: null,
      mutation: freezeMutation('idle', null, null),
      lastError: null,
    });
    return true;
  }

  closeMutation = (): boolean => this.discardPrepared();

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.inflight.clear();
    this.sequences.clear();
    this.listeners.clear();
  }
}
