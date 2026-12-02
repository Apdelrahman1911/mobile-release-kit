// Closed data shapes for the read-mostly App Store Connect console.
// Apple identifiers remain strings so 64-bit identifiers never lose precision.
export const ASC_OPERATIONS = [
  'apps',
  'versions',
  'localizations',
  'appInfos',
  'availability',
  'pricing',
  'screenshots',
  'previews',
  'builds',
  'betaGroups',
  'testers',
  'reviews',
  'prepareResponse',
  'submitResponse',
  'deleteResponse',
  'purchases',
  'subscriptionGroups',
  'subscriptions',
  'sales',
  'analyticsRequests',
  'analyticsReports',
  'analyticsInstances',
  'analyticsSegments',
  'metrics',
  'diagnostics',
  'capabilities',
] as const;

export type AscOperation = (typeof ASC_OPERATIONS)[number];

export const ASC_READ_OPERATIONS = [
  'apps',
  'versions',
  'localizations',
  'appInfos',
  'availability',
  'pricing',
  'screenshots',
  'previews',
  'builds',
  'betaGroups',
  'testers',
  'reviews',
  'purchases',
  'subscriptionGroups',
  'subscriptions',
  'sales',
  'analyticsRequests',
  'analyticsReports',
  'analyticsInstances',
  'analyticsSegments',
  'metrics',
  'diagnostics',
  'capabilities',
] as const satisfies readonly AscOperation[];

export type AscReadOperation = (typeof ASC_READ_OPERATIONS)[number];

export const ASC_MUTATION_OPERATIONS = ['prepareResponse', 'submitResponse', 'deleteResponse'] as const;
export type AscMutationOperation = (typeof ASC_MUTATION_OPERATIONS)[number];

export const ASC_TABS = [
  'overview',
  'versions',
  'builds',
  'reviews',
  'monetization',
  'analytics',
  'capabilities',
] as const;

export type AscTab = (typeof ASC_TABS)[number];

export const ASC_TAB_LABELS: Readonly<Record<AscTab, string>> = Object.freeze({
  overview: 'Overview & Metadata',
  versions: 'Versions & Screenshots',
  builds: 'Builds & TestFlight',
  reviews: 'Ratings & Reviews',
  monetization: 'Monetization',
  analytics: 'Analytics & Quality',
  capabilities: 'API Capabilities & Console Links',
});

export interface AscArgs {
  readonly appId?: string;
  readonly versionId?: string;
  readonly localizationId?: string;
  readonly buildId?: string;
  readonly groupId?: string;
  readonly requestId?: string;
  readonly reportId?: string;
  readonly instanceId?: string;
  readonly reviewId?: string;
  readonly responseId?: string;
  readonly vendorNumber?: string;
  readonly body?: string | AscJsonObject;
  readonly confirmed?: boolean;
  readonly maxPages?: number;
}

export interface AscRequest {
  readonly operation: AscOperation;
  readonly args: AscArgs;
}

export type AscInvoker = ((
  command: 'asc_dashboard',
  payload: { readonly request: AscRequest },
) => Promise<unknown>) & {
  readonly prepareDelete?: (responseId: string) => Promise<unknown>;
};

export type AscScalar = string | number | boolean | null;

export interface AscJsonObject {
  readonly [key: string]: AscValue;
}

export type AscValue = AscScalar | readonly AscValue[] | AscJsonObject;

/**
 * Wire items are flattened Apple camelCase attributes plus a stable `id`.
 * Relationship values may be bounded nested camelCase objects/arrays; arbitrary
 * endpoint payloads are still not admitted.
 */
export interface AscItem {
  readonly id: string;
  readonly [field: string]: AscValue | undefined;
}

export interface AscData {
  readonly items: readonly AscItem[];
  readonly hasMore: boolean;
  readonly total?: number;
  readonly nextCursor?: string;
  readonly generatedAt?: string;
}

export interface AscError {
  readonly code: string;
  readonly message: string;
  readonly retryAfter?: number;
}

export type AscResponse =
  | { readonly ok: true; readonly data: AscData }
  | { readonly ok: false; readonly error: AscError };

export type AscResourceStatus = 'idle' | 'loading' | 'refreshing' | 'success' | 'empty' | 'error';

export interface AscResource {
  readonly key: string;
  readonly operation: AscOperation;
  readonly args: Readonly<AscArgs>;
  readonly status: AscResourceStatus;
  /** Data is retained during a refresh or a later error so the UI can explain it. */
  readonly items: readonly AscItem[];
  readonly hasMore: boolean;
  readonly total: number | null;
  readonly error: AscError | null;
  readonly updatedAt: number | null;
  readonly stale: boolean;
}

export type AscPreparedKind = 'publish-response' | 'delete-response';

/**
 * A reviewed, not-yet-approved mutation. The token is unique to this prepared
 * value; approving any other/stale token is refused before an invoke occurs.
 */
export interface AscPreparedAction {
  readonly token: string;
  readonly kind: AscPreparedKind;
  readonly appId: string;
  readonly appGeneration: number;
  readonly operation: Extract<AscMutationOperation, 'submitResponse' | 'deleteResponse'>;
  readonly responseId: string;
  readonly reviewId: string | null;
  readonly body: string | null;
  readonly createdAt: number;
  readonly state: 'review' | 'submitting' | 'success' | 'error';
  readonly attempted: boolean;
}

export type AscMutationPhase = 'idle' | 'preparing' | 'review' | 'submitting' | 'success' | 'error';

export interface AscMutationState {
  readonly phase: AscMutationPhase;
  readonly error: AscError | null;
  readonly message: string | null;
}

export interface AscViewState {
  readonly schemaVersion: 1;
  readonly revision: number;
  readonly appGeneration: number;
  readonly selectedAppId: string | null;
  readonly tab: AscTab;
  readonly resources: Readonly<Record<string, AscResource>>;
  readonly apps: AscResource;
  readonly prepared: AscPreparedAction | null;
  readonly mutation: AscMutationState;
  readonly lastError: AscError | null;
}

export interface AscControllerOptions {
  /** Omit for the default Tauri command. `null` makes the controller unavailable. */
  readonly invoke?: AscInvoker | null;
  readonly now?: () => number;
  readonly ttlMs?: number;
  readonly maxCacheEntries?: number;
  readonly defaultMaxPages?: number;
}

export interface AscPreparedResult {
  readonly ok: boolean;
  readonly prepared: AscPreparedAction | null;
  readonly error: AscError | null;
}

export interface AscMutationResult extends AscPreparedResult {
  readonly message: string | null;
}

export interface AscLoadOptions {
  readonly force?: boolean;
  readonly maxPages?: number;
}
