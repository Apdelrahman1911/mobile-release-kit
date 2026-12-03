// Presentation controller for Google Play. Native `play_dashboard` calls are
// still owned by the parent; this class only routes explicit reads and reply
// approvals, keeps a TTL cache scoped by account/package/auth mode and refuses
// stale or cross-package responses. It never retries or submits automatically.
import {
  PLAY_DASHBOARD_COMMAND, PLAY_SNAPSHOT_TTL_MS, TtlSnapshotCache, createPlayPrepareReplyRequest,
  createPlaySnapshotRequest, createPlaySubmitReplyRequest, normalizePlayReplyText,
  parsePlayDashboardSnapshot, parsePlayReplyResult, playFailure, playInvokeArgs, playPackageConfig,
  playReplyTextReason,
} from './playProtocol.ts';
import type {
  PlayAccount, PlayAuthMode, PlayConfigurationIssue, PlayDashboardSnapshot, PlayDashboardView, PlayFailure,
  PlayInvoke, PlayPackageConfig, PlayPackageView, PlayRefreshResult, PlayReplyResult, PlayReplyView,
} from './playTypes.ts';

export interface PlayControllerOptions {
  invoke: PlayInvoke;
  now?: () => number;
  ttlMs?: number;
  account?: PlayAccount | string;
  packages?: readonly (PlayPackageConfig | string)[];
  readEditConsent?: boolean;
}

function accountValue(value: unknown): PlayAccount | null {
  if (typeof value === 'string') {
    const id = value.trim();
    return id.length > 0 && id.length <= 200 && !/[\u0000-\u001f\u007f]/.test(id) ? { id, label: id } : null;
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  const id = typeof raw.id === 'string' ? raw.id.trim() : '';
  const label = typeof raw.label === 'string' && raw.label.trim().length > 0 ? raw.label.trim() : id;
  if (id.length === 0 || id.length > 200 || label.length > 200 || /[\u0000-\u001f\u007f]/.test(id + label)) return null;
  return { id, label };
}

function packageValue(value: unknown): PlayPackageConfig | null {
  return playPackageConfig(value);
}

function issue(packageName: string, message: string): PlayConfigurationIssue {
  return { packageName, message };
}

export class PlayDashboardController {
  private readonly invoke: PlayInvoke;
  private readonly cache: TtlSnapshotCache<PlayDashboardSnapshot>;
  private readonly now: () => number;
  private readonly listeners = new Set<() => void>();
  private account: PlayAccount;
  private packages: PlayPackageConfig[] = [];
  private selectedPackage: string | null = null;
  private issues: PlayConfigurationIssue[] = [];
  private readEditConsent: boolean;
  private reply: PlayReplyView | null = null;
  private readGeneration = 0;
  private replyEpoch: object = {};
  private disposed = false;
  private state: PlayDashboardView;

  constructor(options: PlayControllerOptions);
  constructor(invoke: PlayInvoke, options?: Omit<PlayControllerOptions, 'invoke'>);
  constructor(optionsOrInvoke: PlayControllerOptions | PlayInvoke, maybeOptions: Omit<PlayControllerOptions, 'invoke'> = {}) {
    const options = typeof optionsOrInvoke === 'function' ? { ...maybeOptions, invoke: optionsOrInvoke } : optionsOrInvoke;
    this.invoke = options.invoke;
    this.now = options.now ?? Date.now;
    this.cache = new TtlSnapshotCache<PlayDashboardSnapshot>(options.ttlMs ?? PLAY_SNAPSHOT_TTL_MS, this.now);
    const account = accountValue(options.account ?? { id: 'default', label: 'Default account' });
    this.account = account ?? { id: 'default', label: 'Default account' };
    this.readEditConsent = options.readEditConsent === true;
    if (options.packages) this.issues = this.applyPackages(options.packages);
    this.reconcileSelection();
    this.state = this.buildView();
  }

  getSnapshot = (): PlayDashboardView => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  configure(account: PlayAccount | string, packages: readonly (PlayPackageConfig | string)[]): PlayConfigurationIssue[] {
    if (this.disposed) return [issue('', 'The Play controller has been disposed.')];
    const nextAccount = accountValue(account);
    if (!nextAccount) return [issue('', 'Enter a non-empty Play account identifier without control characters.')];
    const issues = this.applyPackages(packages);
    if (nextAccount.id !== this.account.id) {
      this.invalidateReads();
      this.readEditConsent = false;
      this.retireReply();
    }
    this.account = nextAccount;
    this.issues = issues;
    this.reconcileSelection();
    this.publish();
    return issues;
  }

  setAccount(account: PlayAccount | string): PlayConfigurationIssue[] {
    const next = accountValue(account);
    if (!next) return [issue('', 'Enter a non-empty Play account identifier without control characters.')];
    if (next.id !== this.account.id) {
      this.invalidateReads();
      this.readEditConsent = false;
      this.retireReply();
    } else {
      this.cancelReply(false);
    }
    this.account = next;
    this.publish();
    return [];
  }

  setPackages(packages: readonly (PlayPackageConfig | string)[]): PlayConfigurationIssue[] {
    const issues = this.applyPackages(packages);
    this.issues = issues;
    this.reconcileSelection();
    this.publish();
    return issues;
  }

  setPackageAuthMode(packageName: string, authMode: PlayAuthMode): boolean {
    const index = this.packages.findIndex((entry) => entry.packageName === packageName);
    if (index < 0 || (authMode !== 'adc' && authMode !== 'vault')) return false;
    const prior = this.packages[index]!;
    if (prior.authMode === authMode) return true;
    this.invalidateReads();
    this.packages = this.packages.map((entry, offset) => offset === index ? { ...entry, authMode } : entry);
    if (this.reply?.packageName === packageName) this.retireReply();
    this.publish();
    return true;
  }

  selectPackage(packageName: string): boolean {
    if (!this.packages.some((entry) => entry.packageName === packageName)) return false;
    if (this.selectedPackage !== packageName) this.retireReply();
    this.selectedPackage = packageName;
    this.publish();
    return true;
  }

  acknowledgeTemporaryEditRisk(acknowledged: boolean): void {
    if (this.disposed) return;
    this.readEditConsent = acknowledged === true;
    this.publish();
  }

  setReadEditConsent(acknowledged: boolean): void {
    this.acknowledgeTemporaryEditRisk(acknowledged);
  }

  private applyPackages(packages: readonly (PlayPackageConfig | string)[]): PlayConfigurationIssue[] {
    const issues: PlayConfigurationIssue[] = [];
    const seen = new Set<string>();
    const accepted: PlayPackageConfig[] = [];
    for (const candidate of Array.isArray(packages) ? packages : []) {
      const parsed = packageValue(candidate);
      if (!parsed) {
        const rawName = typeof candidate === 'object' && candidate !== null && typeof (candidate as Record<string, unknown>).packageName === 'string'
          ? String((candidate as Record<string, unknown>).packageName) : '';
        issues.push(issue(rawName, 'Use a valid Play package name and an auth mode of adc or vault.'));
        continue;
      }
      if (seen.has(parsed.packageName)) {
        issues.push(issue(parsed.packageName, 'This package is already configured. The duplicate was ignored.'));
        continue;
      }
      seen.add(parsed.packageName);
      accepted.push(parsed);
    }
    const replyPackage = this.reply?.packageName;
    const priorMode = this.config(replyPackage)?.authMode;
    if (accepted.length !== this.packages.length || accepted.some((entry, i) =>
      entry.packageName !== this.packages[i]?.packageName || entry.authMode !== this.packages[i]?.authMode)) {
      this.invalidateReads();
    }
    this.packages = accepted;
    if (replyPackage && this.config(replyPackage)?.authMode !== priorMode) this.retireReply();
    return issues;
  }

  private invalidateReads(): void {
    this.readGeneration += 1;
    this.cache.invalidateAll();
  }

  private reconcileSelection(): void {
    const prior = this.selectedPackage;
    this.selectedPackage = prior && this.packages.some((entry) => entry.packageName === prior)
      ? prior : this.packages[0]?.packageName ?? null;
    if (prior !== this.selectedPackage) {
      this.retireReply();
    }
  }

  private key(config: PlayPackageConfig): string {
    return `${this.account.id}\u0000${config.packageName}\u0000${config.authMode}`;
  }

  private config(packageName: string | null = this.selectedPackage): PlayPackageConfig | null {
    return this.packages.find((entry) => entry.packageName === packageName) ?? null;
  }

  private cacheKey(packageName: string | null = this.selectedPackage): string | null {
    const config = this.config(packageName);
    return config ? this.key(config) : null;
  }

  private packageView(config: PlayPackageConfig): PlayPackageView {
    const entry = this.cache.get(this.key(config));
    return {
      packageName: config.packageName,
      authMode: config.authMode,
      label: config.label ?? config.packageName,
      snapshot: entry.value,
      fetchedAt: entry.fetchedAt,
      loading: entry.loading,
      stale: entry.stale,
      error: entry.error,
    };
  }

  selectedPackageView(): PlayPackageView | null {
    const config = this.config();
    return config ? this.packageView(config) : null;
  }

  currentSnapshot(): PlayDashboardSnapshot | null {
    const key = this.cacheKey();
    return key ? this.cache.get(key).value : null;
  }

  private buildView(): PlayDashboardView {
    const packages = this.packages.map((config) => this.packageView(config));
    return {
      account: { ...this.account },
      packages,
      selectedPackageName: this.selectedPackage,
      configurationIssues: this.issues.map((entry) => ({ ...entry })),
      readEditConsent: this.readEditConsent,
      loading: packages.some((entry) => entry.loading && entry.snapshot === null),
      refreshing: packages.some((entry) => entry.loading),
      reply: this.reply ? { ...this.reply, warnings: [...this.reply.warnings] } : null,
    };
  }

  private publish(): void {
    if (this.disposed) return;
    this.state = this.buildView();
    for (const listener of [...this.listeners]) {
      try { listener(); } catch { /* A view cannot disown a native caller. */ }
    }
  }

  async refresh(packageName?: string, options: { force?: boolean } = {}): Promise<PlayRefreshResult[]> {
    if (this.disposed) return [];
    const configs = packageName === undefined
      ? [...this.packages]
      : this.packages.filter((entry) => entry.packageName === packageName);
    if (packageName !== undefined && configs.length === 0) {
      return [{ packageName, fromCache: false, snapshot: null,
        error: playFailure({ code: 'invalid-input', message: 'This package is not part of the current Play configuration.' }) }];
    }
    if (!this.readEditConsent) {
      return configs.map((config) => ({
        packageName: config.packageName, fromCache: false, snapshot: this.cache.get(this.key(config)).value,
        error: playFailure({ code: 'edit-consent-required' }),
      }));
    }
    const generation = this.readGeneration;
    const results: PlayRefreshResult[] = [];
    for (const config of configs) {
      if (!this.readEditConsent) break;
      const result = await this.loadPackage(config, options.force === true, generation);
      if (this.disposed || this.readGeneration !== generation) return [];
      results.push(result);
    }
    return results;
  }

  refreshAll(options: { force?: boolean } = {}): Promise<PlayRefreshResult[]> {
    return this.refresh(undefined, options);
  }

  refreshSelected(options: { force?: boolean } = {}): Promise<PlayRefreshResult[]> {
    return this.selectedPackage === null ? Promise.resolve([]) : this.refresh(this.selectedPackage, options);
  }

  private async loadPackage(config: PlayPackageConfig, force: boolean, generation: number): Promise<PlayRefreshResult> {
    const key = this.key(config);
    const fromCache = !force && this.cache.isFresh(key);
    let promise: Promise<PlayDashboardSnapshot>;
    try {
      promise = this.cache.load(key, async () => {
        if (this.disposed || generation !== this.readGeneration || !this.readEditConsent) throw playFailure({ code: 'cancelled' });
        const args = playInvokeArgs(createPlaySnapshotRequest(config.packageName, config.authMode, true));
        if (!args) throw playFailure({ code: 'invalid-input', message: 'The Play snapshot request is invalid. Nothing was sent.' });
        const raw = await this.invoke(PLAY_DASHBOARD_COMMAND, args);
        const snapshot = parsePlayDashboardSnapshot(raw);
        if (!snapshot) throw playFailure({ code: 'response-invalid', message: 'The Play snapshot did not match the expected closed shape.' });
        if (snapshot.packageName !== config.packageName) {
          throw playFailure({ code: 'response-invalid', message: 'The Play response was for a different package. It was not accepted.' });
        }
        return snapshot;
      }, force);
      this.publish();
      const snapshot = await promise;
      this.publish();
      return { packageName: config.packageName, fromCache, snapshot, error: null };
    } catch (error) {
      this.publish();
      return {
        packageName: config.packageName,
        fromCache: false,
        snapshot: this.cache.get(key).value,
        error: playFailure(error),
      };
    }
  }

  startReply(reviewId: string): boolean {
    const config = this.config();
    const snapshot = this.currentSnapshot();
    if (!config || !snapshot || typeof reviewId !== 'string') return false;
    const review = snapshot.reviews.find((entry) => entry.reviewId === reviewId);
    if (!review) return false;
    this.replyEpoch = {};
    this.reply = {
      packageName: config.packageName,
      reviewId,
      authorName: review.authorName,
      rating: review.rating,
      originalText: review.text,
      draftText: review.reply?.text ?? '',
      preparedText: null,
      phase: 'editing',
      acknowledged: false,
      editRisk: 'unknown',
      warnings: [],
      error: null,
      result: null,
    };
    this.publish();
    return true;
  }

  setReplyText(text: string): boolean {
    if (!this.reply || this.reply.phase === 'preparing' || this.reply.phase === 'submitting') return false;
    const next = typeof text === 'string' ? text : '';
    if (next === this.reply.draftText) return true;
    this.reply = {
      ...this.reply, draftText: next, preparedText: null, acknowledged: false,
      phase: 'editing', editRisk: 'unknown', warnings: [], result: null, error: null,
    };
    this.publish();
    return true;
  }

  prepareReason(): string | null {
    const reply = this.reply;
    if (!reply) return 'Choose a Play review before preparing a reply.';
    if (reply.phase === 'preparing') return 'The original Play prepare request is still running.';
    if (reply.phase === 'submitting') return 'The original Play submit request is still running.';
    const config = this.config(reply.packageName);
    if (!config) return 'The review’s package is no longer configured. Choose it again before replying.';
    const key = this.key(config);
    const entry = this.cache.get(key);
    if (!entry.value) return 'Read a current Play snapshot before preparing a reply.';
    if (entry.stale) return 'This Play snapshot is stale after a failed refresh. Refresh it before preparing a reply.';
    if (!entry.value.capabilities.prepareReply) return 'This Play response did not report reply preparation as available.';
    const textReason = playReplyTextReason(reply.draftText);
    if (textReason !== null) return textReason;
    if (!entry.value.reviews.some((review) => review.reviewId === reply.reviewId)) return 'This review is not in the current snapshot. Refresh and choose it again.';
    return null;
  }

  submitReason(): string | null {
    const reply = this.reply;
    if (!reply) return 'Prepare a play review reply before submitting.';
    if (reply.phase === 'preparing') return 'Wait for the original Play prepare request to settle.';
    if (reply.phase === 'submitting') return 'The original Play submit request is still running.';
    if (reply.phase !== 'review' || reply.preparedText === null) return 'Prepare the reply and review its warnings before submitting.';
    if (reply.phase === 'review' && reply.draftText !== reply.preparedText) return 'The reply text changed after preparation. Prepare it again.';
    if (!reply.acknowledged) return 'Acknowledge the temporary Play edit risk before submitting.';
    const config = this.config(reply.packageName);
    if (!config) return 'The review’s package is no longer configured.';
    const entry = this.cache.get(this.key(config));
    if (!entry.value) return 'Read a current Play snapshot before submitting a reply.';
    if (entry.stale) return 'This Play snapshot is stale after a failed refresh. Refresh it before submitting a reply.';
    if (!entry.value.capabilities.submitReply) return 'This Play response did not report reply submission as available.';
    if (playReplyTextReason(reply.draftText) !== null) return playReplyTextReason(reply.draftText);
    return null;
  }

  async prepareReply(reviewId?: string, text?: string): Promise<PlayReplyResult | null> {
    if (reviewId !== undefined) {
      if (!this.reply || this.reply.reviewId !== reviewId || this.reply.packageName !== this.selectedPackage) {
        if (!this.startReply(reviewId)) return null;
      }
    }
    if (text !== undefined) this.setReplyText(text);
    if (this.prepareReason() !== null || !this.reply) return null;
    const config = this.config(this.reply.packageName);
    if (!config) return null;
    const epoch = {};
    this.replyEpoch = epoch;
    const reply = this.reply;
    reply.phase = 'preparing';
    reply.error = null;
    this.publish();
    try {
      const args = playInvokeArgs(createPlayPrepareReplyRequest(config.packageName, config.authMode, reply.reviewId, reply.draftText));
      if (!args) throw playFailure({ code: 'invalid-input', message: 'The Play reply draft is invalid. Nothing was sent.' });
      const raw = await this.invoke(PLAY_DASHBOARD_COMMAND, args);
      const result = parsePlayReplyResult(raw, 'prepareReply');
      if (!result || !result.prepared || result.reviewId !== reply.reviewId || result.text !== normalizePlayReplyText(reply.draftText)) {
        throw playFailure({ code: 'response-invalid', message: 'Play did not return a matching prepared reply. Nothing was submitted.' });
      }
      if (this.disposed || this.replyEpoch !== epoch || !this.reply || this.reply.reviewId !== reply.reviewId) return null;
      this.reply = {
        ...this.reply,
        draftText: result.text,
        preparedText: result.text,
        phase: 'review',
        acknowledged: false,
        editRisk: result.editRisk,
        warnings: [...result.warnings],
        error: null,
        result,
      };
      this.publish();
      return result;
    } catch (error) {
      if (this.disposed || this.replyEpoch !== epoch || !this.reply) return null;
      this.reply = { ...this.reply, phase: 'editing', acknowledged: false, preparedText: null, error: playFailure(error) };
      this.publish();
      return null;
    }
  }

  acknowledgeEditRisk(acknowledged: boolean): boolean {
    if (!this.reply || this.reply.phase !== 'review') return false;
    this.reply = { ...this.reply, acknowledged: acknowledged === true };
    this.publish();
    return true;
  }

  async submitReply(): Promise<PlayReplyResult | null> {
    if (this.submitReason() !== null || !this.reply) return null;
    const config = this.config(this.reply.packageName);
    if (!config) return null;
    const epoch = {};
    this.replyEpoch = epoch;
    const reply = this.reply;
    const text = normalizePlayReplyText(reply.draftText);
    reply.phase = 'submitting';
    reply.error = null;
    this.publish();
    try {
      const args = playInvokeArgs(createPlaySubmitReplyRequest(config.packageName, config.authMode, reply.reviewId, text));
      if (!args) throw playFailure({ code: 'invalid-input', message: 'The approved reply is invalid. Nothing was sent.' });
      const raw = await this.invoke(PLAY_DASHBOARD_COMMAND, args);
      const result = parsePlayReplyResult(raw, 'submitReply');
      if (!result || result.reviewId !== reply.reviewId || !result.submitted) {
        throw playFailure({ code: 'response-invalid', message: 'Play did not confirm a submitted reply. Check Play Console before retrying.' });
      }
      if (this.disposed || this.replyEpoch !== epoch || !this.reply) return null;
      this.reply = {
        ...this.reply,
        draftText: result.text || text,
        phase: 'submitted',
        acknowledged: false,
        error: null,
        result,
      };
      const key = this.key(config);
      this.cache.update(key, (snapshot) => ({
        ...snapshot,
        reviews: snapshot.reviews.map((review) => review.reviewId !== reply.reviewId ? review : {
          ...(result.review ?? review),
          reply: result.reply ?? result.review?.reply ?? { text: result.text || text, updatedAt: null, state: 'replied' },
        }),
      }));
      this.publish();
      return result;
    } catch (error) {
      if (this.disposed || this.replyEpoch !== epoch || !this.reply) return null;
      this.reply = { ...this.reply, phase: 'review', acknowledged: false, error: playFailure(error) };
      this.publish();
      return null;
    }
  }

  cancelReply(notify = true): boolean {
    if (this.reply?.phase === 'submitting') return false;
    const changed = this.reply !== null;
    this.retireReply();
    if (notify) this.publish();
    return changed;
  }

  // Detach the old context from an outstanding native result. A submitted
  // request still settles remotely and cannot be cancelled by closing the UI.
  private retireReply(): void {
    this.replyEpoch = {};
    this.reply = null;
  }

  replyFailure(): PlayFailure | null {
    return this.reply?.error ?? null;
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.retireReply();
    this.cache.clear();
    this.account = { id: 'default', label: 'Default account' };
    this.packages = [];
    this.selectedPackage = null;
    this.issues = [];
    this.readEditConsent = false;
    this.state = this.buildView();
    this.listeners.clear();
  }
}

export { PlayDashboardController as PlayController };
