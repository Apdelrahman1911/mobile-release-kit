import {
  ASC_MUTATION_OPERATIONS,
  ASC_OPERATIONS,
  ASC_READ_OPERATIONS,
} from './ascTypes.ts';
import type {
  AscArgs,
  AscData,
  AscError,
  AscItem,
  AscJsonObject,
  AscOperation,
  AscRequest,
  AscResource,
  AscResponse,
  AscScalar,
  AscValue,
} from './ascTypes.ts';

const ASC_ARG_KEYS = [
  'appId',
  'versionId',
  'localizationId',
  'buildId',
  'groupId',
  'requestId',
  'reportId',
  'instanceId',
  'reviewId',
  'responseId',
  'vendorNumber',
  'body',
  'confirmed',
  'maxPages',
] as const;

type AscArgKey = (typeof ASC_ARG_KEYS)[number];

const ARG_KEY_SET: ReadonlySet<string> = new Set(ASC_ARG_KEYS);
const OPERATION_SET: ReadonlySet<string> = new Set(ASC_OPERATIONS);
const READ_OPERATION_SET: ReadonlySet<string> = new Set(ASC_READ_OPERATIONS);
const MUTATION_OPERATION_SET: ReadonlySet<string> = new Set(ASC_MUTATION_OPERATIONS);

export const ASC_OPERATION_ARGS: Readonly<Record<AscOperation, readonly AscArgKey[]>> = Object.freeze({
  apps: ['maxPages'],
  versions: ['appId', 'versionId', 'maxPages'],
  localizations: ['versionId', 'localizationId', 'maxPages'],
  appInfos: ['appId', 'maxPages'],
  availability: ['appId', 'maxPages'],
  pricing: ['appId', 'maxPages'],
  screenshots: ['appId', 'versionId', 'localizationId', 'maxPages'],
  previews: ['appId', 'versionId', 'localizationId', 'maxPages'],
  builds: ['appId', 'buildId', 'maxPages'],
  betaGroups: ['appId', 'groupId', 'maxPages'],
  testers: ['appId', 'groupId', 'maxPages'],
  reviews: ['appId', 'reviewId', 'maxPages'],
  prepareResponse: ['reviewId', 'body'],
  submitResponse: ['reviewId', 'responseId', 'body', 'confirmed'],
  deleteResponse: ['responseId', 'confirmed'],
  purchases: ['appId', 'maxPages'],
  subscriptionGroups: ['appId', 'maxPages'],
  subscriptions: ['appId', 'groupId', 'maxPages'],
  sales: ['vendorNumber', 'body', 'maxPages'],
  analyticsRequests: ['appId', 'requestId', 'maxPages'],
  analyticsReports: ['requestId', 'maxPages'],
  analyticsInstances: ['reportId', 'maxPages'],
  analyticsSegments: ['instanceId', 'maxPages'],
  metrics: ['appId', 'buildId', 'body', 'maxPages'],
  diagnostics: ['appId', 'buildId', 'maxPages'],
  capabilities: ['appId', 'maxPages'],
});

const REQUIRED_ARGS: Readonly<Partial<Record<AscOperation, readonly AscArgKey[]>>> = Object.freeze({
  apps: [],
  appInfos: ['appId'],
  availability: ['appId'],
  pricing: ['appId'],
  testers: ['groupId'],
  prepareResponse: ['reviewId', 'body'],
  submitResponse: ['confirmed'],
  deleteResponse: ['responseId', 'confirmed'],
  purchases: ['appId'],
  subscriptionGroups: ['appId'],
  subscriptions: ['groupId'],
  sales: ['vendorNumber'],
  analyticsReports: ['requestId'],
  analyticsInstances: ['reportId'],
  analyticsSegments: ['instanceId'],
  capabilities: [],
});

const ANY_REQUIRED_ARGS: Readonly<Partial<Record<AscOperation, readonly (readonly AscArgKey[])[]>>> = Object.freeze({
  versions: [['appId'], ['versionId']],
  localizations: [['versionId'], ['localizationId']],
  screenshots: [['localizationId'], ['versionId'], ['appId']],
  previews: [['localizationId'], ['versionId'], ['appId']],
  builds: [['appId'], ['buildId']],
  betaGroups: [['appId'], ['groupId']],
  reviews: [['appId'], ['reviewId']],
  subscriptions: [['groupId'], ['appId']],
  analyticsRequests: [['appId'], ['requestId']],
  metrics: [['appId'], ['buildId']],
  diagnostics: [['appId'], ['buildId']],
});

// Python's AscDashboard defaults every bounded read to one page and refuses
// maxPages above MAX_PAGES (10). The dashboard must not silently ask for more.
export const ASC_DEFAULT_MAX_PAGES = 1;
export const ASC_MAX_PAGES = 10;
export const ASC_MAX_RESPONSE_ITEMS = 2000;
export const ASC_MAX_BODY_LENGTH = 5970;

const SALES_OPTION_KEYS = new Set([
  'reportType', 'report_type', 'filter[reportType]', 'reportSubType', 'report_sub_type', 'filter[reportSubType]',
  'frequency', 'filter[frequency]', 'reportDate', 'report_date', 'filter[reportDate]', 'version', 'reportVersion',
  'report_version', 'filter[version]',
]);
const METRIC_OPTION_KEYS = new Set(['metricType', 'metric_type', 'deviceType', 'device_type', 'platform']);

const CONTROL_TEXT = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u;
const SAFE_CODE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u;
const SAFE_ITEM_ID = /^[^\s\u0000-\u001f\u007f]{1,128}$/u;
const RESOURCE_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u;
const VENDOR_NUMBER = /^[A-Za-z0-9-]{1,32}$/u;
const APPLE_NUMERIC_ID = /^[0-9]{1,20}$/u;
const CAMEL_FIELD = /^[a-z][A-Za-z0-9]{0,127}$/u;
const MAX_NESTED_DEPTH = 10;
const MAX_NESTED_NODES = 5000;
const MAX_COLLECTION_ITEMS = 200;

// These signatures also occur in embedded credential documents. Opaque tokens
// have no reliable signature; worker errors therefore use local messages.
export function containsStoreCredential(text: string): boolean {
  return /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\bBearer [A-Za-z0-9._~+/-]+|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|\bya29\.[A-Za-z0-9_-]+|"(?:private_key|refresh_token|access_token|client_secret)"\s*:/iu.test(text);
}

export function isStoreCredentialField(key: string): boolean {
  return /^(?:private_?key|access_?token|refresh_?token|client_?secret|authorization|jwt)$/iu.test(key);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  try {
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
  } catch {
    return false;
  }
}

/** Reads own data properties only; accessors and hostile keys are refused. */
function plainRecord(value: unknown, maximumFields = 128): Record<string, unknown> | null {
  if (!isPlainRecord(value)) return null;
  try {
    if (Object.getOwnPropertySymbols(value).length !== 0) return null;
    const descriptors = Object.getOwnPropertyDescriptors(value);
    const keys = Object.keys(descriptors);
    if (keys.length > maximumFields) return null;
    const output: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const key of keys) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype' || isStoreCredentialField(key)) return null;
      const descriptor = descriptors[key];
      if (!descriptor || !('value' in descriptor)) return null;
      output[key] = descriptor.value;
    }
    return output;
  } catch {
    return null;
  }
}

function boundedText(value: unknown, maximum: number, allowNewlines = true): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maximum) return false;
  return !containsStoreCredential(value) && !(allowNewlines ? CONTROL_TEXT.test(value) : CONTROL_TEXT.test(value) || /[\r\n\t]/u.test(value));
}

function safeTimestamp(value: unknown): value is string {
  return boundedText(value, 64, false);
}

function resourceId(value: unknown): value is string {
  return typeof value === 'string' && RESOURCE_ID.test(value);
}

function nonNegativeInteger(value: unknown, maximum: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= maximum;
}

function normalizeArg(operation: AscOperation, key: AscArgKey, value: unknown): AscScalar | AscJsonObject | undefined | false {
  if (value === undefined) return undefined;
  if (key === 'maxPages') {
    return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= ASC_MAX_PAGES
      ? value
      : false;
  }
  if (key === 'confirmed') return value === true ? true : false;
  if (key === 'body') {
    if (operation === 'sales' || operation === 'metrics') {
      const record = plainRecord(value, 32);
      if (!record) return false;
      const names = operation === 'sales' ? SALES_OPTION_KEYS : METRIC_OPTION_KEYS;
      const output: Record<string, string> = {};
      for (const [name, entry] of Object.entries(record)) {
        if (!names.has(name) || typeof entry !== 'string' || !/^[A-Za-z0-9_,.-]{1,128}$/u.test(entry)
            || containsStoreCredential(entry)) return false;
        output[name] = entry;
      }
      return Object.freeze(output);
    }
    if (typeof value !== 'string') return false;
    const body = value.trim();
    if (body.length === 0 || body.length > ASC_MAX_BODY_LENGTH || !boundedText(body, ASC_MAX_BODY_LENGTH)) return false;
    return body;
  }
  if (key === 'vendorNumber') return typeof value === 'string' && VENDOR_NUMBER.test(value) ? value : false;
  return resourceId(value) ? value : false;
}

export function ascIsReadOperation(value: unknown): value is AscOperation {
  return typeof value === 'string' && READ_OPERATION_SET.has(value);
}

export function ascIsMutationOperation(value: unknown): value is AscOperation {
  return typeof value === 'string' && MUTATION_OPERATION_SET.has(value);
}

export function ascIsOperation(value: unknown): value is AscOperation {
  return typeof value === 'string' && OPERATION_SET.has(value);
}

/**
 * Validates one operation and its exact bounded argument set. Unknown fields,
 * URLs, paths and arbitrary Apple query parameters are never forwarded.
 */
export function normalizeAscArgs(operation: AscOperation, raw: unknown): AscArgs | null {
  if (!ascIsOperation(operation)) return null;
  const record = plainRecord(raw ?? {}, 24);
  if (!record) return null;
  const allowed = new Set(ASC_OPERATION_ARGS[operation]);
  const output: Record<string, AscScalar | AscJsonObject> = {};
  for (const key of Object.keys(record)) {
    if (!ARG_KEY_SET.has(key) || !allowed.has(key as AscArgKey)) return null;
    const normalized = normalizeArg(operation, key as AscArgKey, record[key]);
    if (normalized === false) return null;
    if (normalized !== undefined) output[key] = normalized;
  }
  const required = REQUIRED_ARGS[operation] ?? [];
  if (required.some((key) => output[key] === undefined)) return null;
  const alternatives = ANY_REQUIRED_ARGS[operation];
  if (alternatives && !alternatives.some((group) => group.every((key) => output[key] !== undefined))) return null;
  if (operation === 'submitResponse' &&
      !((output.reviewId !== undefined && output.body !== undefined) || output.responseId !== undefined)) return null;
  // Match the Python dispatcher's default: a read without maxPages reads one
  // page. Making it explicit keeps cache keys and resource lookups identical.
  if (READ_OPERATION_SET.has(operation) && output.maxPages === undefined) {
    output.maxPages = ASC_DEFAULT_MAX_PAGES;
  }
  return Object.freeze(output) as AscArgs;
}

export function ascRequest(operation: unknown, rawArgs: unknown): AscRequest | null {
  if (!ascIsOperation(operation)) return null;
  const args = normalizeAscArgs(operation, rawArgs);
  return args ? Object.freeze({ operation, args }) : null;
}

/**
 * The Rust command reads the Tauri Raw invoke body, not a JSON object. Encode
 * the exact `{"request":{"operation","args"}}` frame as UTF-8 bytes; callers
 * can still inject their own invoker for tests or a preview runtime.
 */
export function encodeAscInvokeBody(request: AscRequest | { operation: 'prepareDelete', args: { responseId: string } }): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({
    request: { operation: request.operation, args: request.args },
  }));
}

export function ascCacheKey(operation: AscOperation, args: AscArgs): string {
  const keys = Object.keys(args).sort();
  const fields = keys.map((key) => `${key}=${JSON.stringify((args as Record<string, unknown>)[key])}`);
  return `${operation}{${fields.join(',')}}`;
}

export function ascEmptyResource(operation: AscOperation, args: AscArgs): AscResource {
  return Object.freeze({
    key: ascCacheKey(operation, args),
    operation,
    args,
    status: 'idle',
    items: Object.freeze([]),
    hasMore: false,
    total: null,
    error: null,
    updatedAt: null,
    stale: false,
  });
}

function itemId(value: unknown): value is string {
  return typeof value === 'string' && SAFE_ITEM_ID.test(value) && !containsStoreCredential(value);
}

function scalar(value: unknown): value is AscScalar {
  if (value === null || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER;
  if (typeof value !== 'string') return false;
  return value.length <= 40_000 && !CONTROL_TEXT.test(value) && !containsStoreCredential(value);
}

const INVALID_VALUE = Symbol('invalid-asc-value');

function dataArray(value: unknown, maximum: number): unknown[] | null {
  if (!Array.isArray(value) || value.length > maximum || Object.getPrototypeOf(value) !== Array.prototype ||
      Reflect.ownKeys(value).length !== value.length + 1) return null;
  const output: unknown[] = [];
  for (let index = 0; index < value.length; index++) {
    const field = Object.getOwnPropertyDescriptor(value, index);
    if (!field || !Object.hasOwn(field, 'value')) return null;
    output.push(field.value);
  }
  return output;
}

function parseValue(value: unknown, depth: number, budget: { nodes: number }): AscValue | typeof INVALID_VALUE {
  budget.nodes += 1;
  if (budget.nodes > MAX_NESTED_NODES || depth > MAX_NESTED_DEPTH) return INVALID_VALUE;
  if (scalar(value)) return value;
  if (Array.isArray(value)) {
    const entries = dataArray(value, MAX_COLLECTION_ITEMS);
    if (!entries) return INVALID_VALUE;
    const output: AscValue[] = [];
    for (const entry of entries) {
      const parsed = parseValue(entry, depth + 1, budget);
      if (parsed === INVALID_VALUE) return INVALID_VALUE;
      output.push(parsed);
    }
    return Object.freeze(output);
  }
  const record = plainRecord(value, MAX_COLLECTION_ITEMS);
  if (!record) return INVALID_VALUE;
  const output: Record<string, AscValue> = {};
  for (const [key, entry] of Object.entries(record)) {
    if (!CAMEL_FIELD.test(key)) return INVALID_VALUE;
    const parsed = parseValue(entry, depth + 1, budget);
    if (parsed === INVALID_VALUE) return INVALID_VALUE;
    output[key] = parsed;
  }
  return Object.freeze(output);
}

function parseItem(value: unknown): AscItem | null {
  const record = plainRecord(value, 192);
  if (!record || !itemId(record.id) || Object.keys(record).length > 192) return null;
  const budget = { nodes: 0 };
  const output: Record<string, AscValue> = {};
  for (const [key, field] of Object.entries(record)) {
    if (!CAMEL_FIELD.test(key)) return null;
    if (key === 'id') {
      output.id = field as string;
      continue;
    }
    const parsed = parseValue(field, 1, budget);
    if (parsed === INVALID_VALUE) return null;
    output[key] = parsed;
  }
  return Object.freeze(output) as AscItem;
}

function parseData(value: unknown, maximumItems: number): AscData | null {
  const record = plainRecord(value, 32);
  if (!record) return null;
  const rawItems = dataArray(record.items, maximumItems);
  if (!rawItems) return null;
  if (typeof record.hasMore !== 'boolean') return null;
  const items: AscItem[] = [];
  for (const rawItem of rawItems) {
    const item = parseItem(rawItem);
    if (!item) return null;
    items.push(item);
  }
  const total = record.total;
  if (total !== undefined && !nonNegativeInteger(total, 1_000_000_000)) return null;
  if (total !== undefined && total < items.length) return null;
  const nextCursor = record.nextCursor;
  if (nextCursor !== undefined && !boundedText(nextCursor, 512, false)) return null;
  const generatedAt = record.generatedAt;
  if (generatedAt !== undefined && !safeTimestamp(generatedAt)) return null;
  const data: {
    items: readonly AscItem[];
    hasMore: boolean;
    total?: number;
    nextCursor?: string;
    generatedAt?: string;
  } = { items: Object.freeze(items), hasMore: record.hasMore };
  if (total !== undefined) data.total = total;
  if (nextCursor !== undefined) data.nextCursor = nextCursor;
  if (generatedAt !== undefined) data.generatedAt = generatedAt;
  return Object.freeze(data);
}

// Worker errors may contain provider or credential text. Only local messages
// and known codes cross into renderer state.
const ASC_WIRE_MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  unauthorized: 'Sign in again to App Store Connect.',
  forbidden: 'App Store Connect denied access to this resource.',
  not_found: 'The requested App Store Connect resource was unavailable.',
  rate_limited: 'App Store Connect limited this request.',
  'rate-limited': 'App Store Connect limited this request.',
  'review-response-conflict': 'The review response changed. Refresh before preparing another response.',
  invalid_credentials: 'The selected App Store Connect credential was refused.',
  invalid_request: 'The App Store Connect request was refused.',
  invalid_response: 'App Store Connect returned an invalid response.',
  response_too_large: 'The App Store Connect response exceeded its size limit.',
  redirect_refused: 'App Store Connect redirected the request.',
  network_error: 'The App Store Connect request did not complete.',
  timeout: 'The App Store Connect request timed out.',
  asc_transport_error: 'The App Store Connect transport failed.',
  http_error: 'App Store Connect refused the request.',
  closed: 'The App Store Connect connection is closed.',
  clock_error: 'The App Store Connect signing clock is unavailable.',
  internal_error: 'The App Store Connect dashboard could not complete the request.',
  protocol_error: 'The dashboard returned an invalid response.',
  asc_dashboard_invalid: 'The App Store Connect dashboard request is invalid.',
  asc_dashboard_failed: 'The App Store Connect worker did not complete.',
  asc_dashboard_timeout: 'The App Store Connect worker timed out.',
  asc_dashboard_unavailable: 'The App Store Connect dashboard runtime or credential is unavailable.',
});

function parseError(value: unknown): AscError | null {
  const record = plainRecord(value, 16);
  if (!record || typeof record.code !== 'string' || !SAFE_CODE.test(record.code) ||
      typeof record.message !== 'string' || !record.message.length || record.message.length > 1000 || CONTROL_TEXT.test(record.message)) return null;
  const retryAfter = record.retryAfter;
  if (retryAfter !== undefined && !nonNegativeInteger(retryAfter, 86_400)) return null;
  const code = Object.hasOwn(ASC_WIRE_MESSAGES, record.code) ? record.code : 'asc-error';
  const error: { code: string; message: string; retryAfter?: number } = {
    code, message: ASC_WIRE_MESSAGES[code] ?? 'The App Store Connect request did not complete.',
  };
  if (retryAfter !== undefined) error.retryAfter = retryAfter;
  return Object.freeze(error);
}

/** Validates the exact `{ok:true,data}|{ok:false,error}` wire envelope. */
export function parseAscResponse(
  raw: unknown,
  maximumItems = ASC_MAX_RESPONSE_ITEMS,
): AscResponse | null {
  try {
    const limit = Number.isInteger(maximumItems) && maximumItems >= 1 && maximumItems <= 5000
      ? maximumItems
      : ASC_MAX_RESPONSE_ITEMS;
    const record = plainRecord(raw, 16);
    if (!record || typeof record.ok !== 'boolean') return null;
    if (record.ok === true) {
      if (record.error !== undefined || record.data === undefined) return null;
      const data = parseData(record.data, limit);
      return data ? Object.freeze({ ok: true, data }) : null;
    }
    if (record.data !== undefined || record.error === undefined) return null;
    const error = parseError(record.error);
    return error ? Object.freeze({ ok: false, error }) : null;
  } catch {
    return null;
  }
}

export function ascResponseId(response: AscResponse): string | null {
  if (!response.ok) return null;
  const first = response.data.items[0];
  if (!first) return null;
  return first.id;
}

/**
 * The documented Tauri envelope is preferred. A direct native page
 * `{items,hasMore}` (the retained Python facade) is also admitted only after
 * the same bounded validation, never as an unchecked pass-through.
 */
export function parseAscDashboardResponse(
  raw: unknown,
  maximumItems = ASC_MAX_RESPONSE_ITEMS,
): AscResponse | null {
  try {
    const envelope = parseAscResponse(raw, maximumItems);
    if (envelope) return envelope;
    const record = plainRecord(raw, 16);
    if (!record || record.ok !== undefined || !Array.isArray(record.items)) return null;
    const data = parseData(record, Number.isInteger(maximumItems) && maximumItems >= 1 && maximumItems <= 5000
      ? maximumItems
      : ASC_MAX_RESPONSE_ITEMS);
    return data ? Object.freeze({ ok: true, data }) : null;
  } catch {
    return null;
  }
}

const APPLE_URL_HOSTS = Object.freeze([
  'apple.com',
  'mzstatic.com',
  'appstore.com',
  'apple.co',
]);

export const SAFE_ASC_RUNTIME_ERROR: AscError = Object.freeze({
  code: 'runtime-unavailable',
  message: 'The App Store Connect request did not complete. No change is inferred from a missing reply.',
});

/** Validate the raw spelling before the browser URL parser normalizes it. */
export function storeHttpsUrl(value: unknown): URL | null {
  if (typeof value !== 'string' || value.length > 2048 || !/^https:\/\/[^/]/iu.test(value) || /[\\\u0000-\u0020\u007f-\u009f]/u.test(value)) {
    return null;
  }
  if (value.trim() !== value || containsStoreCredential(value)) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.username !== '' || url.password !== '') return null;
  return url;
}

export function safeAscUrl(value: unknown): string | null {
  const url = storeHttpsUrl(value);
  if (!url || url.port !== '') return null;
  const host = url.hostname.toLowerCase();
  if (!APPLE_URL_HOSTS.some((domain) => host === domain || host.endsWith(`.${domain}`))) return null;
  return url.href;
}

export interface AscConsoleLink {
  readonly id: string;
  readonly label: string;
  readonly href: string;
  readonly description: string;
}

function consoleLink(id: string, label: string, href: string, description: string): AscConsoleLink | null {
  const safe = safeAscUrl(href);
  return safe ? Object.freeze({ id, label, href: safe, description }) : null;
}

export function ascConsoleLinks(appId: string | null): readonly AscConsoleLink[] {
  const links: AscConsoleLink[] = [];
  if (appId && APPLE_NUMERIC_ID.test(appId)) {
    const app = `https://appstoreconnect.apple.com/apps/${appId}`;
    const candidates = [
      ['overview', 'App Store Connect overview', `${app}/appstore`, 'Open this app in App Store Connect.'],
      ['testflight', 'TestFlight builds', `${app}/testflight/ios`, 'Review build groups and testers.'],
      ['analytics', 'App Analytics', `${app}/analytics/app`, 'Open Apple’s Analytics workspace.'],
      ['sales', 'Sales and Trends', 'https://appstoreconnect.apple.com/sales', 'Open the account sales reports.'],
    ] as const;
    for (const [id, label, href, description] of candidates) {
      const link = consoleLink(id, label, href, description);
      if (link) links.push(link);
    }
    const publicStore = consoleLink('public-store', 'Public App Store page',
      `https://apps.apple.com/app/id${appId}`, 'Open the public App Store listing when one exists.');
    if (publicStore) links.push(publicStore);
  }
  const documentation = [
    consoleLink('app-store-connect-help', 'App Store Connect Help',
      'https://developer.apple.com/help/app-store-connect/', 'Apple’s official App Store Connect documentation.'),
    consoleLink('app-store-connect-api', 'App Store Connect API',
      'https://developer.apple.com/documentation/appstoreconnectapi', 'Apple’s official API reference.'),
  ];
  for (const link of documentation) if (link) links.push(link);
  return Object.freeze(links);
}

export function ascPublicAppStoreUrl(appId: string | null): string | null {
  return appId && APPLE_NUMERIC_ID.test(appId) ? safeAscUrl(`https://apps.apple.com/app/id${appId}`) : null;
}

export function ascError(code: string, message: string, retryAfter?: number): AscError {
  const safeCode = SAFE_CODE.test(code) ? code : 'asc-error';
  const safeMessage = boundedText(message, 1000) ? message : 'The App Store Connect request was refused.';
  const safeRetry = retryAfter !== undefined && nonNegativeInteger(retryAfter, 86_400) ? retryAfter : undefined;
  return Object.freeze(safeRetry === undefined
    ? { code: safeCode, message: safeMessage }
    : { code: safeCode, message: safeMessage, retryAfter: safeRetry });
}

/** Never exposes arbitrary thrown text. A thrown wire error is still decoded. */
export function ascErrorFrom(value: unknown): AscError {
  const wire = parseAscResponse(value);
  if (wire && !wire.ok) return wire.error;
  return parseError(value) ?? SAFE_ASC_RUNTIME_ERROR;
}

export function ascSafeError(value: unknown): AscError {
  return parseError(value) ?? SAFE_ASC_RUNTIME_ERROR;
}
