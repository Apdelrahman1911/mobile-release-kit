import type { AscItem, AscValue } from '../../storeConsole/ascTypes.ts';
import { safeAscUrl } from '../../storeConsole/ascProtocol.ts';

export const ASC_REVIEW_RATINGS = [5, 4, 3, 2, 1] as const;
export type AscReviewRating = 'all' | 1 | 2 | 3 | 4 | 5;
export type AscReviewStatus = 'all' | 'answered' | 'unanswered';
export type AscReviewSort = 'newest' | 'oldest' | 'highest' | 'lowest';

export interface AscReviewFilters {
  readonly query: string;
  readonly rating: AscReviewRating;
  readonly status: AscReviewStatus;
  readonly sort: AscReviewSort;
}

export const DEFAULT_ASC_REVIEW_FILTERS: AscReviewFilters = Object.freeze({
  query: '',
  rating: 'all',
  status: 'all',
  sort: 'newest',
});

export interface AscRatingBucket {
  readonly rating: 1 | 2 | 3 | 4 | 5;
  readonly count: number;
  readonly percent: number;
}

export interface AscReviewDistribution {
  readonly ratings: readonly AscRatingBucket[];
  readonly total: number;
  readonly average: number | null;
}

function scalarText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  return '';
}

function recordValue(value: AscValue | undefined): Readonly<Record<string, AscValue>> | null {
  if (value === null || value === undefined || typeof value !== 'object' || Array.isArray(value)) return null;
  return value as Readonly<Record<string, AscValue>>;
}

function recordText(value: AscValue | undefined, ...keys: readonly string[]): string {
  const record = recordValue(value);
  if (!record) return '';
  for (const key of keys) {
    const text = scalarText(record[key]);
    if (text !== '') return text;
  }
  return '';
}

export function stringList(value: AscValue | undefined): readonly string[] {
  if (!Array.isArray(value)) return Object.freeze([]);
  const output: string[] = [];
  for (const entry of value.slice(0, 100)) {
    const text = scalarText(entry) || recordText(entry, 'label', 'name', 'message');
    if (text !== '') output.push(text);
  }
  return Object.freeze(output);
}

export interface AscSafeLabeledLink {
  readonly label: string;
  readonly href: string;
}

/** Python capability rows expose consoleLinks as `{label,url}` objects. */
export function safeLinks(value: AscValue | undefined): readonly AscSafeLabeledLink[] {
  if (!Array.isArray(value)) return Object.freeze([]);
  const output: AscSafeLabeledLink[] = [];
  for (const entry of value.slice(0, 50)) {
    const href = safeAscUrl(recordText(entry, 'url', 'href'));
    if (!href) continue;
    output.push(Object.freeze({
      label: recordText(entry, 'label', 'name', 'title') || href,
      href,
    }));
  }
  return Object.freeze(output);
}

export function itemText(item: AscItem | null | undefined, ...keys: readonly string[]): string {
  if (!item) return '';
  for (const key of keys) {
    const text = scalarText(item[key]);
    if (text !== '') return text;
  }
  return '';
}

export function itemNumber(item: AscItem | null | undefined, ...keys: readonly string[]): number | null {
  if (!item) return null;
  for (const key of keys) {
    const value = item[key];
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value))) return Number(value);
  }
  return null;
}

export function itemBoolean(item: AscItem | null | undefined, ...keys: readonly string[]): boolean | null {
  if (!item) return null;
  for (const key of keys) {
    const value = item[key];
    if (typeof value === 'boolean') return value;
    if (typeof value === 'string') {
      if (value === 'true') return true;
      if (value === 'false') return false;
    }
  }
  return null;
}

export function humanizeField(key: string): string {
  const label = key
    .replace(/^URL/u, 'URL')
    .replace(/Id$/u, ' ID')
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .replace(/[_-]+/gu, ' ')
    .trim();
  return label.length === 0 ? key : label.charAt(0).toUpperCase() + label.slice(1);
}

export function truncateText(value: string, maximum = 420): string {
  return value.length <= maximum ? value : `${value.slice(0, maximum - 1)}…`;
}

export function appName(app: AscItem | null | undefined): string {
  return itemText(app, 'name', 'appName', 'bundleId', 'sku') || (app ? `App ${app.id}` : 'No app selected');
}

export function appBundleId(app: AscItem | null | undefined): string {
  return itemText(app, 'bundleId', 'bundleID', 'identifier');
}

export function appSku(app: AscItem | null | undefined): string {
  return itemText(app, 'sku', 'vendorSku');
}

export function appVersionLabel(app: AscItem | null | undefined): string {
  return itemText(app, 'versionString', 'version', 'latestVersion', 'appStoreVersion', 'versionDisplayString',
    'liveVersionString', 'latestBuildVersion');
}

export function appStoreState(app: AscItem | null | undefined): string {
  return itemText(app, 'appStoreState', 'state', 'status', 'versionState', 'appStatus', 'liveVersionState', 'appVersionState');
}

export function appPlatform(app: AscItem | null | undefined): string {
  return itemText(app, 'platform', 'platforms', 'primaryPlatform');
}

export function appIconUrl(app: AscItem | null | undefined): string | null {
  return safeAscUrl(itemText(app, 'iconUrl', 'artworkUrl', 'artworkUrl512', 'artworkUrl100', 'icon'));
}

export function appMonogram(app: AscItem | null | undefined): string {
  if (!app) return 'A';
  const name = appName(app).trim();
  const first = [...name][0];
  return first ? first.toUpperCase() : 'A';
}

export function versionLabel(version: AscItem | null | undefined): string {
  const label = itemText(version, 'versionString', 'version', 'name', 'versionDisplayString');
  return label || (version ? `Version ${version.id}` : 'No version');
}

export function versionState(version: AscItem | null | undefined): string {
  return itemText(version, 'appStoreState', 'state', 'status', 'versionState', 'releaseType');
}

export function buildLabel(build: AscItem | null | undefined): string {
  const version = itemText(build, 'version', 'buildVersion', 'buildNumber');
  return version ? `Build ${version}` : build ? `Build ${build.id}` : 'No build';
}

export function testerLabel(tester: AscItem | null | undefined): string {
  const name = [itemText(tester, 'firstName', 'givenName'), itemText(tester, 'lastName', 'familyName')]
    .filter(Boolean).join(' ');
  return name || itemText(tester, 'email', 'username') || (tester ? `Tester ${tester.id}` : 'Tester');
}

export function groupLabel(group: AscItem | null | undefined): string {
  return itemText(group, 'name', 'groupName', 'referenceName') || (group ? `Group ${group.id}` : 'No group');
}

export interface AscBuildWarning {
  readonly code: string;
  readonly message: string;
}

/** Python `_build_warnings` emits `{code,message}` rows for the selected build. */
export function buildWarnings(build: AscItem | null | undefined): readonly AscBuildWarning[] {
  if (!build || !Array.isArray(build.warnings)) return Object.freeze([]);
  const output: AscBuildWarning[] = [];
  for (const entry of build.warnings.slice(0, 50)) {
    const record = recordValue(entry);
    if (record) {
      const message = recordText(record, 'message') || recordText(record, 'code') || summarizeValue(entry);
      output.push(Object.freeze({
        code: recordText(record, 'code') || 'warning',
        message,
      }));
    } else {
      const message = scalarText(entry);
      if (message !== '') output.push(Object.freeze({ code: 'warning', message }));
    }
  }
  return Object.freeze(output);
}

export interface AscBetaReview {
  readonly state: string;
  readonly submittedDate: string;
}

/** Python aliases the included beta submission to `review`. */
export function buildBetaReview(build: AscItem | null | undefined): AscBetaReview | null {
  const review = recordValue(build?.review) ?? recordValue(build?.betaAppReviewSubmission);
  if (!review) return null;
  const state = recordText(review, 'betaReviewState', 'state');
  const submittedDate = recordText(review, 'submittedDate');
  return state !== '' || submittedDate !== ''
    ? Object.freeze({ state, submittedDate })
    : null;
}

export interface AscBetaDetail {
  readonly internalState: string;
  readonly externalState: string;
}

export function buildBetaDetail(build: AscItem | null | undefined): AscBetaDetail | null {
  const detail = recordValue(build?.betaDetail) ?? recordValue(build?.buildBetaDetail);
  if (!detail) return null;
  const internalState = recordText(detail, 'internalBuildState');
  const externalState = recordText(detail, 'externalBuildState');
  return internalState !== '' || externalState !== ''
    ? Object.freeze({ internalState, externalState })
    : null;
}

export interface AscBuildNote {
  readonly locale: string;
  readonly whatsNew: string;
}

/** Localization notes are a relationship array, so show every returned row. */
export function buildNotes(build: AscItem | null | undefined): readonly AscBuildNote[] {
  if (!build) return Object.freeze([]);
  const output: AscBuildNote[] = [];
  if (Array.isArray(build.notes)) {
    for (const entry of build.notes.slice(0, 50)) {
      const record = recordValue(entry);
      if (!record) continue;
      const whatsNew = recordText(record, 'whatsNew', 'description');
      if (whatsNew === '') continue;
      output.push(Object.freeze({ locale: recordText(record, 'locale') || '—', whatsNew }));
    }
  }
  if (output.length === 0 && itemText(build, 'whatsNew') !== '') {
    output.push(Object.freeze({ locale: itemText(build, 'locale') || '—', whatsNew: itemText(build, 'whatsNew') }));
  }
  return Object.freeze(output);
}

/** The relationship count can exceed the bounded notes returned in the page. */
export function buildNotesCount(build: AscItem | null | undefined): number {
  const declared = itemNumber(build, 'betaBuildLocalizationsCount', 'notesCount');
  const returned = buildNotes(build).length;
  return declared === null ? returned : Math.max(declared, returned);
}

export interface AscMediaItem {
  readonly id: string;
  readonly url: string;
  readonly label: string;
}

function assetImageUrl(value: AscValue | undefined): string | null {
  const record = recordValue(value);
  if (!record) return null;
  const template = recordText(record, 'templateUrl');
  if (template === '') return safeAscUrl(recordText(record, 'url'));
  const candidate = template.includes('{w}') || template.includes('{h}') || template.includes('{f}')
    ? template.replaceAll('{w}', '640').replaceAll('{h}', '640').replaceAll('{f}', 'png')
    : template;
  return safeAscUrl(candidate);
}

/** Every screenshot inside one screenshot set, not just the first image. */
export function mediaImages(set: AscItem): readonly AscMediaItem[] {
  const output: AscMediaItem[] = [];
  if (Array.isArray(set.screenshots)) {
    set.screenshots.slice(0, 50).forEach((entry, index) => {
      const record = recordValue(entry);
      if (!record) return;
      const url = assetImageUrl(record.imageAsset) ??
        safeAscUrl(recordText(record, 'fileUrl')) ??
        safeAscUrl(recordText(record, 'url'));
      if (!url) return;
      output.push(Object.freeze({
        id: recordText(record, 'id') || `${set.id}-${index}`,
        url,
        label: recordText(record, 'fileName', 'assetType') || `Image ${index + 1}`,
      }));
    });
  }
  if (output.length === 0) {
    const single = imageUrl(set);
    if (single) output.push(Object.freeze({ id: set.id, url: single, label: itemText(set, 'fileName') || 'Screenshot' }));
  }
  return Object.freeze(output);
}

/** Every preview inside one preview set. Only safe Apple HTTPS URLs survive. */
export function mediaPreviews(set: AscItem): readonly AscMediaItem[] {
  const output: AscMediaItem[] = [];
  if (Array.isArray(set.previews)) {
    set.previews.slice(0, 50).forEach((entry, index) => {
      const record = recordValue(entry);
      if (!record) return;
      const url = safeAscUrl(recordText(record, 'videoUrl')) ??
        safeAscUrl(recordText(record, 'fileUrl')) ??
        safeAscUrl(recordText(record, 'url'));
      if (!url) return;
      output.push(Object.freeze({
        id: recordText(record, 'id') || `${set.id}-${index}`,
        url,
        label: [recordText(record, 'fileName'), recordText(record, 'previewFrameTimeCode')]
          .filter((part) => part !== '').join(' · ') || `Preview ${index + 1}`,
      }));
    });
  }
  if (output.length === 0) {
    const single = previewUrl(set);
    if (single) output.push(Object.freeze({ id: set.id, url: single, label: itemText(set, 'fileName') || 'Preview' }));
  }
  return Object.freeze(output);
}

export interface AscTerritoryRow {
  readonly code: string;
  readonly available: boolean | null;
  readonly releaseDate: string;
}

export function territoryRows(item: AscItem | null | undefined): readonly AscTerritoryRow[] {
  if (!item || !Array.isArray(item.territoryAvailabilities)) return Object.freeze([]);
  const output: AscTerritoryRow[] = [];
  for (const entry of item.territoryAvailabilities.slice(0, 200)) {
    const record = recordValue(entry);
    if (!record) continue;
    const code = recordText(record, 'territoryCode', 'territoryId', 'code') ||
      recordText(record.territory, 'id', 'code');
    if (code === '') continue;
    const available = typeof record.available === 'boolean' ? record.available : null;
    output.push(Object.freeze({ code, available, releaseDate: recordText(record, 'releaseDate') }));
  }
  return Object.freeze(output);
}

export function availableTerritoryCodes(item: AscItem | null | undefined): readonly string[] {
  const listed = stringList(item?.availableTerritories);
  if (listed.length > 0) return listed;
  return Object.freeze(territoryRows(item)
    .filter((row) => row.available === true)
    .map((row) => row.code));
}

export interface AscAvailabilityCoverage {
  readonly available: number;
  readonly total: number;
  readonly newTerritories: boolean | null;
}

export function availabilityCoverage(item: AscItem | null | undefined): AscAvailabilityCoverage {
  const rows = territoryRows(item);
  const codes = availableTerritoryCodes(item);
  const declared = itemNumber(item, 'territoryCount');
  return Object.freeze({
    available: codes.length,
    total: Math.max(declared ?? 0, rows.length, codes.length),
    newTerritories: itemBoolean(item, 'availableInNewTerritories'),
  });
}

export interface AscPriceRow {
  readonly id: string;
  readonly startDate: string;
  readonly endDate: string;
  readonly territoryCode: string;
  readonly pricePointId: string;
  readonly customerPrice: string;
}

export function priceRows(item: AscItem | null | undefined): readonly AscPriceRow[] {
  if (!item || !Array.isArray(item.prices)) return Object.freeze([]);
  const output: AscPriceRow[] = [];
  for (const entry of item.prices.slice(0, 100)) {
    const record = recordValue(entry);
    if (!record) continue;
    output.push(Object.freeze({
      id: recordText(record, 'id') || `price-${output.length + 1}`,
      startDate: recordText(record, 'startDate'),
      endDate: recordText(record, 'endDate'),
      territoryCode: recordText(record, 'territoryCode', 'territoryId') || recordText(record.territory, 'id'),
      pricePointId: recordText(record, 'appPricePointId'),
      customerPrice: recordText(record, 'customerPrice') || recordText(record.appPricePoint, 'customerPrice'),
    }));
  }
  return Object.freeze(output);
}

export interface AscPricingCoverage {
  readonly priceCount: number;
  readonly pricePointCount: number;
  readonly baseTerritory: string;
  readonly currency: string;
  readonly customerPrice: string;
}

export function pricingCoverage(item: AscItem | null | undefined): AscPricingCoverage {
  const rows = priceRows(item);
  const points = Array.isArray(item?.pricePointIds) ? item.pricePointIds.length : 0;
  const declared = itemNumber(item, 'priceCount');
  const rowPrice = rows.find((row) => row.customerPrice !== '')?.customerPrice ?? '';
  return Object.freeze({
    priceCount: Math.max(declared ?? 0, rows.length),
    pricePointCount: points,
    baseTerritory: itemText(item, 'baseTerritoryCode', 'baseTerritoryId'),
    currency: itemText(item, 'baseTerritoryCurrency'),
    customerPrice: itemText(item, 'customerPrice') || rowPrice,
  });
}

export interface AscMetricRow {
  readonly label: string;
  readonly value: string;
  readonly unit: string;
}

function metricEntryRow(entry: AscValue, index: number): AscMetricRow {
  const record = recordValue(entry);
  if (!record) {
    return Object.freeze({ label: `Metric ${index + 1}`, value: scalarText(entry) || summarizeValue(entry), unit: '' });
  }
  const label = recordText(record, 'name', 'type', 'metric', 'identifier') || `Metric ${index + 1}`;
  const unitRecord = recordValue(record.unit);
  const unit = scalarText(record.unit) ||
    (unitRecord ? recordText(unitRecord, 'identifier', 'symbol', 'name') : '');
  let value = recordText(record, 'value', 'count', 'average', 'percentile', 'latestValue', 'p50');
  if (value === '' && Array.isArray(record.dataPoints)) {
    const latest = record.dataPoints.at(-1);
    value = recordText(latest, 'value', 'count', 'average', 'percentile');
  }
  return Object.freeze({ label, value: value || summarizeValue(entry), unit });
}

/** Python places Apple's metric array under `metrics` on each category row. */
export function metricRows(item: AscItem | null | undefined): readonly AscMetricRow[] {
  if (!item) return Object.freeze([]);
  const output: AscMetricRow[] = [];
  if (Array.isArray(item.metrics)) {
    for (const [index, entry] of item.metrics.slice(0, 20).entries()) {
      const base = metricEntryRow(entry, index);
      const metric = recordValue(entry);
      if (!Array.isArray(metric?.datasets) || metric.datasets.length === 0) {
        output.push(base);
        continue;
      }
      for (const dataset of metric.datasets) {
        const series = recordValue(dataset);
        if (!Array.isArray(series?.points)) continue;
        const point = recordValue(series.points.at(-1));
        if (!point) continue;
        const value = recordText(point, 'value');
        if (!value) continue;
        const criteria = recordValue(series.filterCriteria);
        const context = criteria ? Object.entries(criteria).map(([name, v]) =>
          scalarText(v) ? `${humanizeField(name)} ${scalarText(v)}` : '').filter(Boolean) : [];
        const version = recordText(point, 'version');
        if (version) context.push(version);
        output.push({ label: [base.label, ...context].join(' · '), value, unit: base.unit });
      }
    }
  }
  if (output.length === 0) {
    const direct = metricValue(item);
    if (direct !== '—') {
      output.push(Object.freeze({
        label: itemText(item, 'name', 'title', 'metric', 'metricCategory') || 'Value',
        value: direct,
        unit: itemText(item, 'unit', 'period', 'platform'),
      }));
    }
  }
  return Object.freeze(output);
}

export function formatPlatform(value: string): string {
  const normalized = value.trim().toUpperCase();
  if (normalized === 'IOS') return 'iOS';
  if (normalized === 'MAC_OS' || normalized === 'MACOS') return 'macOS';
  if (normalized === 'TV_OS' || normalized === 'TVOS') return 'tvOS';
  if (normalized === 'VISION_OS' || normalized === 'VISIONOS') return 'visionOS';
  return value;
}

export interface AscReviewTerritoryCount {
  readonly territory: string;
  readonly count: number;
}

export interface AscReviewStateCount {
  readonly state: string;
  readonly count: number;
}

export interface AscReviewStatistics {
  readonly total: number;
  readonly average: number | null;
  readonly responded: number;
  readonly unanswered: number;
  readonly territories: readonly AscReviewTerritoryCount[];
  readonly responseStates: readonly AscReviewStateCount[];
}

/** Mirrors Python `review_stats`, including responded and territory breakdown. */
export function reviewStatistics(reviews: readonly AscItem[]): AscReviewStatistics {
  const byTerritory = new Map<string, number>();
  const byState = new Map<string, number>();
  let responded = 0;
  let sum = 0;
  let rated = 0;
  for (const review of reviews) {
    const rating = reviewRating(review);
    if (rating >= 1 && rating <= 5) {
      sum += rating;
      rated += 1;
    }
    const territory = reviewTerritory(review);
    if (territory !== '') byTerritory.set(territory, (byTerritory.get(territory) ?? 0) + 1);
    if (reviewAnswered(review)) {
      responded += 1;
      const state = itemText(review, 'responseState', 'developerResponseState');
      if (state !== '') byState.set(state, (byState.get(state) ?? 0) + 1);
    }
  }
  const territories = [...byTerritory.entries()]
    .map(([territory, count]) => Object.freeze({ territory, count }))
    .sort((left, right) => right.count - left.count || left.territory.localeCompare(right.territory));
  const responseStates = [...byState.entries()]
    .map(([state, count]) => Object.freeze({ state, count }))
    .sort((left, right) => right.count - left.count || left.state.localeCompare(right.state));
  return Object.freeze({
    total: reviews.length,
    average: rated === 0 ? null : Math.round((sum / rated) * 10) / 10,
    responded,
    unanswered: reviews.length - responded,
    territories: Object.freeze(territories),
    responseStates: Object.freeze(responseStates),
  });
}

export function metricValue(item: AscItem | null | undefined): string {
  const value = itemNumber(item, 'value', 'metricValue', 'latestValue', 'count');
  if (value === null) return itemText(item, 'value', 'metricValue', 'latestValue', 'count') || '—';
  return formatNumber(value);
}

const SPECIAL_STATES: Readonly<Record<string, string>> = Object.freeze({
  FOUR_PLUS: '4+',
  NINE_PLUS: '9+',
  TWELVE_PLUS: '12+',
  SEVENTEEN_PLUS: '17+',
  NON_CONSUMABLE: 'Non-consumable',
  AUTO_RENEWABLE: 'Auto-renewable',
  NON_RENEWING_SUBSCRIPTION: 'Non-renewing subscription',
});

export function humanizeState(value: string): string {
  if (!value) return 'Unknown';
  const exact = SPECIAL_STATES[value.trim().toUpperCase()];
  if (exact) return exact;
  if (/^[A-Z0-9_. -]+$/u.test(value)) {
    const normalized = value.replace(/[._-]+/gu, ' ').trim().toLowerCase();
    return normalized ? normalized.charAt(0).toUpperCase() + normalized.slice(1) : 'Unknown';
  }
  return humanizeField(value.replace(/[.]/gu, ' '));
}

export type AscTone = 'positive' | 'warning' | 'danger' | 'info' | 'neutral';

export function statusTone(value: string): AscTone {
  const state = value.toLowerCase();
  if (state === 'no app selected' || state === 'not loaded') return 'neutral';
  if (/(reject|error|invalid|expired|removed|failed|blocked|delete|unavailable)/u.test(state)) return 'danger';
  if (/(review|wait|pending|processing|prepare|hold|missing)/u.test(state)) return 'warning';
  if (/(ready|approved|active|available|published|complete|success|valid)/u.test(state)) return 'positive';
  if (/(beta|testflight|internal|external|new)/u.test(state)) return 'info';
  return 'neutral';
}

export function reviewRating(review: AscItem | null | undefined): number {
  const rating = itemNumber(review, 'rating', 'starRating', 'stars');
  return rating === null ? 0 : Math.max(0, Math.min(5, Math.round(rating)));
}

export function reviewTitle(review: AscItem | null | undefined): string {
  return itemText(review, 'title', 'reviewTitle', 'subject');
}

export function reviewBody(review: AscItem | null | undefined): string {
  return itemText(review, 'body', 'review', 'content', 'text');
}

export function reviewAuthor(review: AscItem | null | undefined): string {
  return itemText(review, 'reviewerNickname', 'nickname', 'author', 'reviewer', 'displayName');
}

export function reviewTerritory(review: AscItem | null | undefined): string {
  return itemText(review, 'territory', 'country', 'storefront', 'locale');
}

export function reviewCreatedAt(review: AscItem | null | undefined): string {
  return itemText(review, 'createdDate', 'createdAt', 'submittedDate', 'date');
}

export function reviewCreatedMs(review: AscItem | null | undefined): number {
  const created = reviewCreatedAt(review);
  const parsed = Date.parse(created);
  return Number.isFinite(parsed) ? parsed : 0;
}

export function reviewResponseId(review: AscItem | null | undefined): string | null {
  if (!review) return null;
  const direct = itemText(review, 'responseId', 'customerReviewResponseId', 'responseID');
  if (/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u.test(direct)) return direct;
  const response = review.response;
  if (typeof response === 'number' && Number.isSafeInteger(response) && response >= 0) return String(response);
  if (typeof response === 'string' && /^[0-9]{1,20}$/u.test(response)) return response;
  if (response && typeof response === 'object' && !Array.isArray(response)) {
    const record = response as { readonly id?: AscValue };
    const id = record.id;
    if (typeof id === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u.test(id)) return id;
  }
  return null;
}

export function reviewResponseBody(review: AscItem | null | undefined): string {
  return itemText(review, 'responseBody', 'developerResponse', 'responseText');
}

export function reviewAnswered(review: AscItem | null | undefined): boolean {
  if (!review) return false;
  if (reviewResponseId(review) !== null || reviewResponseBody(review) !== '') return true;
  if (itemBoolean(review, 'hasResponse', 'responded') === true) return true;
  const state = itemText(review, 'responseState', 'developerResponseState');
  return /(answered|published|complete|pending)/iu.test(state);
}

export function reviewSearchText(review: AscItem): string {
  return [
    reviewTitle(review),
    reviewBody(review),
    reviewAuthor(review),
    reviewTerritory(review),
    itemText(review, 'responseBody', 'developerResponse'),
  ].join(' ').toLocaleLowerCase();
}

export function filterAndSortReviews(
  reviews: readonly AscItem[],
  filters: AscReviewFilters,
): readonly AscItem[] {
  const query = filters.query.trim().toLocaleLowerCase();
  const filtered = reviews.filter((review) => {
    if (filters.rating !== 'all' && reviewRating(review) !== filters.rating) return false;
    if (filters.status === 'answered' && !reviewAnswered(review)) return false;
    if (filters.status === 'unanswered' && reviewAnswered(review)) return false;
    if (query !== '' && !reviewSearchText(review).includes(query)) return false;
    return true;
  });
  const sorted = [...filtered];
  sorted.sort((left, right) => {
    if (filters.sort === 'highest' || filters.sort === 'lowest') {
      const difference = reviewRating(right) - reviewRating(left);
      if (difference !== 0) return filters.sort === 'highest' ? difference : -difference;
    } else {
      const difference = reviewCreatedMs(right) - reviewCreatedMs(left);
      if (difference !== 0) return filters.sort === 'newest' ? difference : -difference;
    }
    return left.id.localeCompare(right.id);
  });
  return Object.freeze(sorted);
}

export function reviewDistribution(reviews: readonly AscItem[]): AscReviewDistribution {
  const counts = new Map<number, number>();
  let sum = 0;
  let total = 0;
  for (const review of reviews) {
    const rating = reviewRating(review);
    if (rating < 1 || rating > 5) continue;
    counts.set(rating, (counts.get(rating) ?? 0) + 1);
    sum += rating;
    total += 1;
  }
  const ratings = ASC_REVIEW_RATINGS.map((rating) => {
    const count = counts.get(rating) ?? 0;
    return Object.freeze({
      rating,
      count,
      percent: total === 0 ? 0 : Math.round((count / total) * 1000) / 10,
    });
  });
  return Object.freeze({
    ratings: Object.freeze(ratings),
    total,
    average: total === 0 ? null : Math.round((sum / total) * 10) / 10,
  });
}

export function averageReviewRating(reviews: readonly AscItem[]): number | null {
  return reviewDistribution(reviews).average;
}

export function countReviewsMatching(reviews: readonly AscItem[], filters: AscReviewFilters): number {
  return filterAndSortReviews(reviews, filters).length;
}

export function formatNumber(value: number): string {
  return Number.isFinite(value) ? new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 }).format(value) : '—';
}

export function formatDate(value: string): string {
  if (!value) return '—';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'short', day: 'numeric' }).format(date);
}

export function formatDateTime(value: string): string {
  if (!value) return '—';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit',
  }).format(date);
}

export function summarizeValue(value: AscValue): string {
  if (value === null) return '—';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'number') return formatNumber(value);
  if (typeof value === 'string') return value;
  try {
    return truncateText(JSON.stringify(value), 1200);
  } catch {
    return 'Unreadable nested value';
  }
}

export function displayValue(value: AscItem[string]): string {
  if (value === undefined) return '—';
  return summarizeValue(value);
}

export interface AscFieldRow {
  readonly key: string;
  readonly label: string;
  readonly value: AscItem[string];
}

export function detailFields(item: AscItem, omit: readonly string[] = ['id']): readonly AscFieldRow[] {
  const omitted = new Set(omit);
  return Object.freeze(Object.keys(item)
    .filter((key) => !omitted.has(key))
    .sort((left, right) => left.localeCompare(right))
    .slice(0, 28)
    .map((key) => Object.freeze({ key, label: humanizeField(key), value: item[key] })));
}

export function imageUrl(item: AscItem | null | undefined): string | null {
  const direct = safeAscUrl(itemText(item, 'fileUrl', 'imageUrl', 'url', 'templateUrl', 'screenshotUrl', 'sourceUrl'));
  if (direct) return direct;
  const screenshots = item?.screenshots;
  const first = Array.isArray(screenshots) ? screenshots[0] : undefined;
  if (first && typeof first === 'object' && !Array.isArray(first)) {
    const asset = first.imageAsset;
    if (asset && typeof asset === 'object' && !Array.isArray(asset) && typeof asset.templateUrl === 'string') {
      return safeAscUrl(asset.templateUrl);
    }
  }
  return null;
}

export function previewUrl(item: AscItem | null | undefined): string | null {
  const direct = safeAscUrl(itemText(item, 'fileUrl', 'previewUrl', 'videoUrl', 'url', 'sourceUrl'));
  if (direct) return direct;
  const previews = item?.previews;
  const first = Array.isArray(previews) ? previews[0] : undefined;
  if (first && typeof first === 'object' && !Array.isArray(first) && typeof first.videoUrl === 'string') {
    return safeAscUrl(first.videoUrl);
  }
  return null;
}

export function safeLink(item: AscItem | null | undefined, keys: readonly string[]): string | null {
  return safeAscUrl(itemText(item, ...keys));
}

export function portfolioVersion(
  app: AscItem | null | undefined,
  versions: readonly AscItem[],
): string {
  const direct = appVersionLabel(app);
  if (direct) return direct;
  const current = versions[0];
  return current ? versionLabel(current) : 'Version not loaded';
}

export function portfolioStatus(
  app: AscItem | null | undefined,
  versions: readonly AscItem[],
): string {
  if (!app) return 'No app selected';
  const direct = appStoreState(app);
  if (direct) return humanizeState(direct);
  const current = versions[0];
  const state = current ? versionState(current) : '';
  return state ? humanizeState(state) : 'Not loaded';
}

export function findById(items: readonly AscItem[], id: string | null | undefined): AscItem | null {
  if (!id) return null;
  return items.find((item) => item.id === id) ?? null;
}
