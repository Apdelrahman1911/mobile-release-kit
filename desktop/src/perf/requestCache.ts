/**
 * A bounded, in-memory request cache with lazy TTL expiry and in-flight
 * de-duplication. It deliberately owns no timers: expiry is checked only when
 * an entry is read, pruned or evicted. That keeps idle caches free of polling
 * work and makes the clock injectable for deterministic tests.
 */

export interface RequestCacheOptions {
  /** Maximum number of settled values retained. Zero disables retention. */
  maxEntries?: number;
  /** Alias for maxEntries, kept for callers that describe the bound as a size. */
  maxSize?: number;
  /** Short alias for maxEntries. */
  max?: number;
  /** Default lifetime of a settled value, measured from completion. */
  ttlMs?: number;
  /** Alias for ttlMs. */
  ttl?: number;
  /** Maximum number of distinct in-flight requests retained for de-duplication. */
  maxPending?: number;
  /** Monotonic clock injection; defaults to Date.now. */
  now?: () => number;
  /** Alias for now. */
  clock?: () => number;
}

export interface RequestCacheGetOptions {
  /** Per-request override of the cache lifetime. */
  ttlMs?: number;
  /** Alias for ttlMs. */
  ttl?: number;
}

interface CacheEntry {
  readonly value: unknown;
  readonly expiresAt: number;
}

interface PendingEntry {
  active: boolean;
  promise: Promise<unknown>;
}

const DEFAULT_MAX_ENTRIES = 128;
const DEFAULT_TTL_MS = 30_000;
const DEFAULT_MAX_PENDING = 128;

function boundedCount(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.max(0, Math.min(Number.MAX_SAFE_INTEGER, Math.trunc(value)));
}

function normalizedKey(key: string | number): string {
  return typeof key === 'string' ? key : String(key);
}

function normalizedTtl(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.max(0, value);
}

export class RequestCache {
  readonly maxEntries: number;
  readonly ttlMs: number;
  readonly maxPending: number;
  private readonly readNow: () => number;
  private readonly entries = new Map<string, CacheEntry>();
  private readonly pending = new Map<string, PendingEntry>();

  constructor(options: RequestCacheOptions = {}) {
    this.maxEntries = boundedCount(options.maxEntries ?? options.maxSize ?? options.max, DEFAULT_MAX_ENTRIES);
    this.ttlMs = normalizedTtl(options.ttlMs ?? options.ttl, DEFAULT_TTL_MS);
    this.maxPending = boundedCount(options.maxPending, DEFAULT_MAX_PENDING);
    this.readNow = options.now ?? options.clock ?? Date.now;
  }

  /** Settled entries currently retained after removing expired values. */
  get size(): number {
    this.prune();
    return this.entries.size;
  }

  /** Distinct in-flight requests currently available for de-duplication. */
  get pendingCount(): number {
    return this.pending.size;
  }

  /**
   * Return a cached value or start one loader for this key. Concurrent callers
   * share the same promise. Rejections are never cached.
   */
  get<T>(key: string, load: () => T | Promise<T>, options: RequestCacheGetOptions = {}): Promise<T> {
    const cacheKey = normalizedKey(key);
    const cached = this.lookup(cacheKey);
    if (cached) return Promise.resolve(cached.value as T);

    const existing = this.pending.get(cacheKey);
    if (existing) return existing.promise as Promise<T>;

    // With de-duplication enabled, reject overload before starting a read that
    // concurrent callers would have no way to join.
    if (this.maxPending > 0 && this.pending.size >= this.maxPending) {
      return Promise.reject(new RangeError('Too many pending cache reads'));
    }
    const ttlMs = normalizedTtl(options.ttlMs ?? options.ttl, this.ttlMs);
    const entry: PendingEntry = { active: false, promise: Promise.resolve(undefined) };
    const track = this.pending.size < this.maxPending;
    if (track) {
      entry.active = true;
      this.pending.set(cacheKey, entry);
    }

    const promise = Promise.resolve()
      .then(load)
      .then((value) => {
        if (entry.active && this.pending.get(cacheKey) === entry) {
          this.pending.delete(cacheKey);
          this.store(cacheKey, value, ttlMs);
        }
        return value;
      }, (error: unknown) => {
        if (entry.active && this.pending.get(cacheKey) === entry) this.pending.delete(cacheKey);
        throw error;
      });
    entry.promise = promise;
    return promise;
  }

  /** Alias that reads naturally at call sites that distinguish loading. */
  getOrLoad<T>(key: string, load: () => T | Promise<T>, options: RequestCacheGetOptions = {}): Promise<T> {
    return this.get(key, load, options);
  }

  /** Read without starting a loader. Performs the same lazy TTL check as get. */
  peek<T>(key: string): T | undefined {
    return this.lookup(normalizedKey(key))?.value as T | undefined;
  }

  has(key: string): boolean {
    return this.lookup(normalizedKey(key)) !== undefined;
  }

  /** Drop one settled entry and make any matching in-flight completion stale. */
  invalidate(key: string): boolean {
    const cacheKey = normalizedKey(key);
    const hadEntry = this.entries.delete(cacheKey);
    const pending = this.pending.get(cacheKey);
    if (pending) {
      pending.active = false;
      this.pending.delete(cacheKey);
    }
    return hadEntry || pending !== undefined;
  }

  /**
   * Drop every settled key beginning with prefix and retire matching in-flight
   * requests. A retired loader may still resolve for its original callers, but
   * its late completion can never repopulate the cache.
   */
  invalidatePrefix(prefix: string): number {
    const cachePrefix = normalizedKey(prefix);
    let invalidated = 0;
    for (const key of this.entries.keys()) {
      if (key.startsWith(cachePrefix)) {
        this.entries.delete(key);
        invalidated += 1;
      }
    }
    for (const [key, pending] of this.pending) {
      if (key.startsWith(cachePrefix)) {
        pending.active = false;
        this.pending.delete(key);
        invalidated += 1;
      }
    }
    return invalidated;
  }

  /** Remove expired entries without waiting for another read. */
  prune(): number {
    const now = this.readNow();
    let removed = 0;
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt <= now) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  /** Retained keys in least-recently-used to most-recently-used order. */
  keys(): string[] {
    this.prune();
    return [...this.entries.keys()];
  }

  /** Drop all settled values and retire every in-flight completion. */
  clear(): void {
    this.entries.clear();
    for (const pending of this.pending.values()) pending.active = false;
    this.pending.clear();
  }

  private lookup(key: string): CacheEntry | undefined {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= this.readNow()) {
      this.entries.delete(key);
      return undefined;
    }
    // Refresh recency without changing the stored value or expiry.
    this.entries.delete(key);
    this.entries.set(key, entry);
    return entry;
  }

  private store(key: string, value: unknown, ttlMs: number): void {
    if (this.maxEntries === 0 || ttlMs === 0) return;
    this.entries.delete(key);
    this.entries.set(key, { value, expiresAt: this.readNow() + ttlMs });
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
  }
}

export function createRequestCache(options: RequestCacheOptions = {}): RequestCache {
  return new RequestCache(options);
}
