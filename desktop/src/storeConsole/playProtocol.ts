// Transport, closed parsing and TTL cache for Google Play snapshots. The
// renderer only sends the exact `play_dashboard` request body; it never opens
// an edit, holds a credential, retries by itself or invents missing Store data.
import { containsStoreCredential, isStoreCredentialField, storeHttpsUrl } from './ascProtocol.ts';
import {
  PLAY_ACTIONS, PLAY_AUTH_MODES, PLAY_RELEASE_STATUSES, PLAY_REVIEW_REPLY_STATES,
} from './playTypes.ts';
import type {
  PlayAction, PlayAuthMode, PlayCapabilities, PlayCapabilityEntry, PlayConsoleArea, PlayConsoleLinks,
  PlayCountryAvailability, PlayDashboardRequest, PlayDashboardSnapshot, PlayFailure,
  PlayImageGroup, PlayIssue, PlayListing, PlayPackageConfig, PlayProduct, PlayRelease, PlayReleaseNote,
  PlayReplyResult, PlayReview, PlayReviewFilters, PlayReviewReply, PlayReviewSummary, PlaySubscription,
  PlayTesterGroup, PlayTrack, PlayVitalMetric, PlayVitals, PlayArtifact, PlayAppDetails, PlayRatingCounts,
} from './playTypes.ts';

export const PLAY_DASHBOARD_COMMAND = 'play_dashboard' as const;
export const PLAY_SNAPSHOT_TTL_MS = 5 * 60_000;
export const PLAY_REPLY_MAX_LENGTH = 350;
export const PLAY_SNAPSHOT_MAX_BYTES = 8 * 1024 * 1024;

type DataRecord = Record<string, unknown>;

function record(value: unknown): DataRecord | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as DataRecord : null;
}

// Read own data fields only. A provider value must never execute an accessor
// or inherit request/action fields from a prototype.
function own(value: unknown, key: string): unknown {
  const object = record(value);
  if (!object) return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function keysExactly(value: unknown, keys: readonly string[]): boolean {
  const object = record(value);
  return !!object && Object.keys(object).length === keys.length && keys.every((key) => Object.hasOwn(object, key));
}

function stringValue(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  // Keep ordinary text and line breaks, but never propagate terminal controls.
  return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, 20_000);
}

function nonEmpty(value: unknown): string | null {
  const text = stringValue(value);
  return text !== null && text.trim().length > 0 ? text : null;
}

function firstString(value: unknown, keys: readonly string[]): string | null {
  for (const key of keys) {
    const text = nonEmpty(own(value, key));
    if (text !== null) return text;
  }
  return null;
}

function firstArray(value: unknown, keys: readonly string[]): unknown[] {
  for (const key of keys) {
    const field = own(value, key);
    if (Array.isArray(field)) return field;
  }
  return [];
}

function numberValue(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && !Object.is(value, -0) ? value : null;
}

function numericValue(value: unknown): number | null {
  const direct = numberValue(value);
  if (direct !== null) return direct;
  if (typeof value !== 'string' || value.length === 0 || value.length > 100) return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) && !Object.is(parsed, -0) ? parsed : null;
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
    const text = nonEmpty(typeof item === 'string' ? item : firstString(item, ['value', 'id', 'name', 'url', 'code', 'countryCode', 'language', 'locale']));
    if (text !== null && !seen.has(text)) { seen.add(text); result.push(text); }
  }
  return result;
}

function dateValue(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 64) return null;
  return Number.isFinite(Date.parse(value)) ? value : null;
}

function timestampValue(value: unknown): string | null {
  const direct = dateValue(value);
  if (direct !== null) return direct;
  const raw = record(value);
  if (!raw) return null;
  const seconds = integerValue(own(raw, 'seconds'), 0, 253_402_300_799);
  if (seconds !== null) return new Date(seconds * 1000).toISOString();
  const year = integerValue(own(raw, 'year'), 1970, 9999);
  const month = integerValue(own(raw, 'month'), 1, 12);
  const day = integerValue(own(raw, 'day'), 1, 31);
  const hours = integerValue(own(raw, 'hours'), 0, 23) ?? 0;
  const minutes = integerValue(own(raw, 'minutes'), 0, 59) ?? 0;
  const secondsPart = integerValue(own(raw, 'seconds'), 0, 59) ?? 0;
  if (year === null || month === null || day === null) return null;
  const parsed = new Date(Date.UTC(year, month - 1, day, hours, minutes, secondsPart));
  return Number.isFinite(parsed.getTime()) ? parsed.toISOString() : null;
}

function firstTimestamp(value: unknown, keys: readonly string[]): string | null {
  for (const key of keys) {
    const parsed = timestampValue(own(value, key));
    if (parsed !== null) return parsed;
  }
  return null;
}

function firstDate(value: unknown, keys: readonly string[]): string | null {
  for (const key of keys) {
    const parsed = dateValue(own(value, key));
    if (parsed !== null) return parsed;
  }
  return null;
}

function firstBoolean(value: unknown, keys: readonly string[]): boolean | null {
  for (const key of keys) {
    const field = own(value, key);
    if (typeof field === 'boolean') return field;
  }
  return null;
}

export function isPlayAuthMode(value: unknown): value is PlayAuthMode {
  return typeof value === 'string' && (PLAY_AUTH_MODES as readonly string[]).includes(value);
}

export function isPlayAction(value: unknown): value is PlayAction {
  return typeof value === 'string' && (PLAY_ACTIONS as readonly string[]).includes(value);
}

export function isPlayPackageName(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 3 && value.length <= 255
    && /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/.test(value);
}

export function playPackageConfig(value: unknown): PlayPackageConfig | null {
  if (typeof value === 'string') return isPlayPackageName(value) ? { packageName: value, authMode: 'adc' } : null;
  const packageName = own(value, 'packageName');
  const authMode = own(value, 'authMode');
  if (!isPlayPackageName(packageName) || !isPlayAuthMode(authMode)) return null;
  const rawLabel = own(value, 'label');
  const label = typeof rawLabel === 'string' && !containsStoreCredential(rawLabel) ? nonEmpty(rawLabel) : null;
  return { packageName, authMode, ...(label === null ? {} : { label: label.slice(0, 120) }) };
}

export function playReplyTextReason(value: unknown): string | null {
  if (typeof value !== 'string') return 'Enter reply text.';
  const text = value.trim();
  if (text.length === 0) return 'Enter reply text.';
  if (containsStoreCredential(text)) return 'Remove credentials from the public reply.';
  if (text.length > 2 * PLAY_REPLY_MAX_LENGTH || [...text].length > PLAY_REPLY_MAX_LENGTH) return `Keep the reply within ${PLAY_REPLY_MAX_LENGTH.toLocaleString()} characters.`;
  if (new TextEncoder().encode(text).length > 4096) return 'Keep the UTF-8 reply within 4,096 bytes.';
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text)) return 'Remove unsupported control characters from the reply.';
  return null;
}

export function isPlayReviewId(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 512 && /^[A-Za-z0-9._:-]+$/.test(value);
}

export function normalizePlayReplyText(value: string): string {
  return value.replace(/\r\n?/g, '\n').trim();
}

export function createPlaySnapshotRequest(packageName: string, authMode: PlayAuthMode, editConsent = false): PlayDashboardRequest {
  return { action: 'snapshot', packageName, authMode, ...(editConsent ? { editConsent: true } : {}) };
}

export function createPlayPrepareReplyRequest(packageName: string, authMode: PlayAuthMode, reviewId: string, text: string): PlayDashboardRequest {
  return { action: 'prepareReply', packageName, authMode, reviewId, text: normalizePlayReplyText(text) };
}

export function createPlaySubmitReplyRequest(packageName: string, authMode: PlayAuthMode, reviewId: string, text: string): PlayDashboardRequest {
  return { action: 'submitReply', packageName, authMode, reviewId, text: normalizePlayReplyText(text), confirmed: true };
}

export function playRequestFits(value: unknown): value is PlayDashboardRequest {
  try {
    const action = own(value, 'action');
    const packageName = own(value, 'packageName');
    const authMode = own(value, 'authMode');
    if (!isPlayAction(action) || !isPlayPackageName(packageName) || !isPlayAuthMode(authMode)) return false;
    if (action === 'snapshot') {
      return keysExactly(value, ['action', 'packageName', 'authMode'])
        || (keysExactly(value, ['action', 'packageName', 'authMode', 'editConsent'])
          && own(value, 'editConsent') === true);
    }
    const reviewId = own(value, 'reviewId');
    const text = own(value, 'text');
    if (!isPlayReviewId(reviewId) || playReplyTextReason(text) !== null) return false;
    if (action === 'prepareReply') return keysExactly(value, ['action', 'packageName', 'authMode', 'reviewId', 'text']);
    return keysExactly(value, ['action', 'packageName', 'authMode', 'reviewId', 'text', 'confirmed'])
      && own(value, 'confirmed') === true;
  } catch { return false; }
}

export function playInvokeArgs(request: PlayDashboardRequest): { request: PlayDashboardRequest } | null {
  if (!playRequestFits(request)) return null;
  return { request: { ...request } };
}

const FAILURE_MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  'invalid-input': 'The Play request was not valid. Nothing was sent.',
  'not-configured': 'Google Play credentials are not configured for this account and authentication mode.',
  'credential-unavailable': 'The selected Play credential is unavailable. No secret was read into the dashboard.',
  unauthorized: 'Google Play refused authentication. Reconnect the selected account or credential explicitly.',
  forbidden: 'Google Play refused this read or reply. Review account access and Play Console permissions.',
  'not-found-or-inaccessible': 'The app or review was absent or inaccessible. This does not establish that it no longer exists.',
  'rate-limited': 'Google Play limited the request. There is no automatic retry or cooldown bypass.',
  'network-unavailable': 'The bounded Play request did not complete. Nothing was changed unless a submit returned success.',
  'tls-failed': 'TLS verification failed. Certificate and trust checks must not be disabled.',
  'response-invalid': 'The Play response did not match the expected closed shape. No result was accepted.',
  'response-limit': 'The Play response exceeded a finite resource limit. Truncated data is not accepted.',
  'runtime-unavailable': 'The installed native runtime is unavailable. Preview cannot read or reply to Play.',
  'provider-unavailable': 'The Play provider is unavailable. No browser or stock-tool fallback is used.',
  'auth-unavailable': 'The injected Play credential could not be used. No token or credential detail is shown.',
  'transport-unavailable': 'The bounded Play transport did not complete. Nothing was changed unless a submit returned success.',
  'invalid-response': 'The provider returned an invalid response. No result was accepted.',
  'response-too-large': 'The Play response exceeded its finite bound. Truncated data is not accepted.',
  'not-found': 'The provider object was absent or inaccessible. This does not establish that it no longer exists.',
  'approval-required': 'Exact boolean confirmation is required before this Play reply is submitted.',
  unavailable: 'The requested Play section was unavailable in this snapshot.',
  busy: 'Another Play read or reply is still running. Wait for the original request to settle.',
  cancelled: 'The original Play request was cancelled. A submit acknowledgement may still exist.',
  expired: 'The Play session or edit expired. Nothing is retried or extended automatically.',
  'edit-conflict': 'The Play review changed or another edit is open. Refresh before preparing a new reply.',
  'edit-consent-required': 'Acknowledge the temporary Play read edit risk before refreshing. The read edit is never committed and is deleted in cleanup.',
  'reply-not-prepared': 'Prepare the reply again before submitting it. No edit was opened.',
});

function failureCode(value: unknown): string | null {
  const raw = own(value, 'code') ?? own(value, 'kind');
  if (typeof raw !== 'string' || raw.length > 120) return null;
  const normalized = raw.toLowerCase().replace(/^(?:play_dashboard|play)_refused_/, '').replaceAll('_', '-');
  return /^[a-z0-9][a-z0-9.-]*$/.test(normalized) ? normalized : null;
}

export function playFailure(value: unknown, fallbackCode = 'play-unknown'): PlayFailure {
  const candidate = failureCode(value) ?? fallbackCode;
  const code = Object.hasOwn(FAILURE_MESSAGES, candidate) ? candidate : 'play-unknown';
  const message = FAILURE_MESSAGES[code]
    ?? 'No conclusive Play acknowledgement was received. Read the current snapshot before repeating any action.';
  const retryable = firstBoolean(value, ['retryable']) ?? ['rate-limited', 'network-unavailable', 'provider-unavailable', 'busy'].includes(code);
  return { code, message, retryable };
}

function parseFailure(value: unknown): PlayFailure | null {
  return record(value) ? playFailure(value) : null;
}

// Compatible alias used by callers that prefer the shorter name.
export const playError = playFailure;

function humanize(value: string): string {
  return value.replace(/[._-]+/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/\s+/g, ' ').trim().replace(/^./, (character) => character.toUpperCase());
}

function normalizeReleaseStatus(value: unknown): PlayRelease['status'] {
  const text = typeof value === 'string' ? value.replace(/[_\s]+/g, '-').toLowerCase() : '';
  const aliases: Readonly<Record<string, PlayRelease['status']>> = {
    completed: 'completed', complete: 'completed', draft: 'draft', halted: 'halted',
    'in-progress': 'in-progress', inprogress: 'in-progress', ongoing: 'in-progress',
    'in-review': 'in-review', inreview: 'in-review', paused: 'paused',
  };
  if (Object.hasOwn(aliases, text)) return aliases[text]!;
  return ((PLAY_RELEASE_STATUSES as readonly string[]).includes(text) ? text as PlayRelease['status'] : 'unknown');
}

function parseReleaseNotes(value: unknown): PlayReleaseNote[] {
  if (Array.isArray(value)) return value.flatMap((item) => {
    const text = nonEmpty(own(item, 'text')) ?? nonEmpty(item);
    if (text === null) return [];
    return [{ language: firstString(item, ['language', 'locale']) ?? '', text }];
  });
  const object = record(value);
  if (!object) return [];
  return Object.entries(object).flatMap(([language, text]) => {
    const body = nonEmpty(text);
    return body === null ? [] : [{ language, text: body }];
  });
}

function parseRelease(value: unknown): PlayRelease | null {
  if (!record(value)) return null;
  const versionCodes: number[] = [];
  for (const item of firstArray(value, ['versionCodes', 'versionCode', 'codes'])) {
    const code = integerValue(item, 1, 2_100_000_000);
    if (code !== null && !versionCodes.includes(code)) versionCodes.push(code);
  }
  const singleCode = integerValue(own(value, 'versionCode'), 1, 2_100_000_000);
  if (singleCode !== null && !versionCodes.includes(singleCode)) versionCodes.push(singleCode);
  const name = firstString(value, ['name', 'releaseName', 'versionName']) ?? '';
  const status = normalizeReleaseStatus(firstString(value, ['status', 'releaseStatus', 'state']));
  let fraction = numberValue(own(value, 'userFraction')) ?? numberValue(own(value, 'fraction')) ?? numberValue(own(value, 'rolloutFraction'));
  if (fraction !== null && fraction > 1 && fraction <= 100) fraction /= 100;
  if (fraction !== null) fraction = Math.min(1, Math.max(0, fraction));
  if (versionCodes.length === 0 && name === '' && status === 'unknown') return null;
  const targeting = own(value, 'countryTargeting');
  const targetingRecord = record(targeting);
  const countries = targetingRecord
    ? stringArray(own(targetingRecord, 'countries'))
    : stringArray(targeting ?? own(value, 'countries'));
  return {
    name, versionCodes, status, userFraction: fraction,
    inAppUpdatePriority: integerValue(own(value, 'inAppUpdatePriority'), 0, 5),
    releaseNotes: parseReleaseNotes(own(value, 'releaseNotes') ?? own(value, 'notes')),
    countryTargeting: countries,
    includeRestOfWorld: targetingRecord ? firstBoolean(targetingRecord, ['includeRestOfWorld']) : null,
    haltedReason: firstString(value, ['haltedReason', 'reason']),
  };
}

function parseTrack(value: unknown): PlayTrack | null {
  if (typeof value === 'string') return value.trim().length === 0 ? null : { track: value, title: humanize(value), releases: [] };
  if (!record(value)) return null;
  const track = firstString(value, ['track', 'trackName', 'id', 'name']) ?? '';
  const releases = firstArray(value, ['releases']).flatMap((item) => {
    const release = parseRelease(item);
    return release === null ? [] : [release];
  });
  if (track === '' && releases.length === 0) return null;
  return { track: track || 'unknown', title: firstString(value, ['title', 'displayName']) ?? humanize(track || 'unknown'), releases };
}

function parseArtifacts(value: unknown): PlayArtifact[] {
  const list = Array.isArray(value) ? value : (record(value) ? Object.values(record(value) as DataRecord) : []);
  return list.flatMap((item) => {
    if (!record(item)) return [];
    const versionCode = integerValue(own(item, 'versionCode') ?? own(item, 'version'), 1, 2_100_000_000);
    if (versionCode === null) return [];
    const sha = firstString(item, ['sha256', 'sha']);
    const sha1 = firstString(item, ['sha1']);
    return [{
      versionCode,
      versionName: firstString(item, ['versionName', 'name']),
      sizeBytes: integerValue(own(item, 'sizeBytes') ?? own(item, 'size') ?? own(item, 'byteSize'), 0, Number.MAX_SAFE_INTEGER),
      sha1: sha1 !== null && /^[0-9a-fA-F]{40}$/.test(sha1) ? sha1.toLowerCase() : null,
      sha256: sha !== null && /^[0-9a-fA-F]{64}$/.test(sha) ? sha.toLowerCase() : null,
      status: firstString(item, ['status', 'state']) ?? 'unknown',
    }];
  });
}

function parseListings(value: unknown): PlayListing[] {
  const entries: Array<[string, unknown]> = Array.isArray(value)
    ? value.map((item, index) => [String(index), item])
    : (record(value) ? Object.entries(record(value) as DataRecord) : []);
  return entries.flatMap(([key, item]) => {
    if (!record(item)) return [];
    const language = firstString(item, ['language', 'locale', 'languageCode']) ?? (/^[A-Za-z]{2,3}(?:[-_][A-Za-z0-9]{2,8})*$/.test(key) ? key : '');
    if (language === '') return [];
    return [{
      language,
      title: firstString(item, ['title', 'appName']) ?? '',
      shortDescription: firstString(item, ['shortDescription', 'short_description']) ?? '',
      fullDescription: firstString(item, ['fullDescription', 'full_description', 'description']) ?? '',
      video: storeHttpsUrl(own(item, 'video') ?? own(item, 'videoUrl'))?.href ?? null,
    }];
  });
}

function parseImages(value: unknown): PlayImageGroup[] {
  const entries: unknown[] = Array.isArray(value) ? value : (record(value) ? Object.values(record(value) as DataRecord) : []);
  const groups = new Map<string, PlayImageGroup>();
  for (const item of entries) {
    if (!record(item)) continue;
    const language = firstString(item, ['language', 'locale']) ?? '';
    const imageType = firstString(item, ['imageType', 'type', 'kind']) ?? '';
    const rawUrls = own(item, 'urls') ?? own(item, 'images');
    const urls: string[] = [];
    for (const candidate of Array.isArray(rawUrls) ? rawUrls : [own(item, 'url')]) {
      const url = storeHttpsUrl(typeof candidate === 'string' ? candidate : own(candidate, 'url'));
      if (url) urls.push(url.href);
    }
    if (urls.length === 0 && language === '' && imageType === '') continue;
    const key = `${language}\u0000${imageType || 'unspecified'}`;
    const existing = groups.get(key);
    if (existing) {
      for (const url of urls) if (!existing.urls.includes(url)) existing.urls.push(url);
    } else {
      groups.set(key, { language, imageType: imageType || 'unspecified', urls });
    }
  }
  return [...groups.values()];
}

function parseCountries(value: unknown): PlayCountryAvailability[] {
  if (!Array.isArray(value)) return [];
  const result: PlayCountryAvailability[] = [];
  const loose: string[] = [];
  for (const item of value) {
    if (typeof item === 'string') { loose.push(item); continue; }
    if (!record(item)) continue;
    const countries = stringArray(own(item, 'countries'));
    if (countries.length > 0 || own(item, 'track') !== undefined) {
      result.push({
        track: firstString(item, ['track', 'trackName']) ?? '',
        countries,
        restOfWorld: firstBoolean(item, ['restOfWorld']),
        syncWithProduction: firstBoolean(item, ['syncWithProduction']),
      });
    } else {
      const code = firstString(item, ['countryCode', 'code']);
      if (code !== null) loose.push(code);
    }
  }
  if (loose.length > 0) result.push({ track: '', countries: [...new Set(loose)], restOfWorld: null, syncWithProduction: null });
  return result;
}

function parseTesters(value: unknown): PlayTesterGroup[] {
  const entries: Array<[string, unknown]> = Array.isArray(value)
    ? value.map((item, index) => [String(index), item])
    : (record(value) ? Object.entries(record(value) as DataRecord) : []);
  return entries.flatMap(([key, item]) => {
    if (!record(item)) return [];
    const track = firstString(item, ['track', 'trackName']) ?? key;
    const googleGroups = stringArray(own(item, 'googleGroups') ?? own(item, 'groups'));
    const emailAddresses = stringArray(own(item, 'emailAddresses') ?? own(item, 'emails'));
    return googleGroups.length === 0 && emailAddresses.length === 0 ? [] : [{ track, googleGroups, emailAddresses }];
  });
}

function parseReply(value: unknown): PlayReviewReply | null {
  if (typeof value === 'string') {
    const text = nonEmpty(value);
    return text === null ? null : { text, updatedAt: null, state: 'replied' };
  }
  if (!record(value)) return null;
  const text = firstString(value, ['text', 'replyText', 'body']) ?? '';
  if (text === '') return null;
  const rawState = typeof own(value, 'state') === 'string' ? (own(value, 'state') as string).replace(/[_\s]+/g, '-').toLowerCase() : '';
  const state = (PLAY_REVIEW_REPLY_STATES as readonly string[]).includes(rawState) ? rawState as PlayReviewReply['state']
    : firstBoolean(value, ['pending']) === true ? 'pending' : 'replied';
  return { text, updatedAt: firstDate(value, ['updatedAt', 'lastModified', 'modifiedAt']), state };
}

function parseReview(value: unknown): PlayReview | null {
  if (!record(value)) return null;
  const comments = firstArray(value, ['comments']);
  const userComment = record(own(record(comments[0]), 'userComment')) ?? record(own(value, 'userComment'));
  const reviewId = own(value, 'reviewId') ?? own(value, 'id');
  if (!isPlayReviewId(reviewId)) return null;
  const ratingValue = own(value, 'rating') ?? own(userComment, 'starRating') ?? own(value, 'starRating');
  const rating = integerValue(ratingValue, 1, 5);
  const text = firstString(value, ['text', 'reviewText', 'body']) ?? firstString(userComment, ['text']);
  const reply = parseReply(own(value, 'reply') ?? own(value, 'developerReply') ?? own(userComment, 'developerReply'));
  return {
    reviewId,
    authorName: firstString(value, ['authorName', 'author', 'reviewer']) ?? 'Unknown reviewer',
    rating,
    text: text ?? '',
    language: firstString(value, ['language', 'reviewerLanguage', 'locale']) ?? firstString(userComment, ['reviewerLanguage']) ?? '',
    device: firstString(value, ['device', 'deviceName', 'deviceModel']) ?? firstString(userComment, ['device']),
    appVersionCode: integerValue(own(value, 'appVersionCode') ?? own(value, 'versionCode') ?? own(userComment, 'appVersionCode'), 0, 2_100_000_000),
    appVersionName: firstString(value, ['appVersionName', 'versionName']) ?? firstString(userComment, ['appVersionName']),
    submittedAt: firstDate(value, ['submittedAt', 'createdAt', 'reviewSubmittedAt']),
    updatedAt: firstDate(value, ['updatedAt', 'lastModified', 'modifiedAt']) ?? firstDate(userComment, ['lastModified']),
    reply,
  };
}

function parseReviews(value: unknown): PlayReview[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  return value.flatMap((item) => {
    const review = parseReview(item);
    if (review === null || seen.has(review.reviewId)) return [];
    seen.add(review.reviewId);
    return [review];
  });
}

function emptyRatingCounts(): PlayRatingCounts {
  return { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 };
}

function parseReviewSummary(value: unknown, reviews: PlayReview[]): PlayReviewSummary {
  const counts = emptyRatingCounts();
  let computedTotal = 0, computedSum = 0, computedAnswered = 0;
  for (const review of reviews) {
    computedTotal += 1;
    if (review.rating !== null) { counts[review.rating as 1 | 2 | 3 | 4 | 5] += 1; computedSum += review.rating; }
    if (review.reply !== null) computedAnswered += 1;
  }
  const raw = record(value);
  const suppliedCounts = record(own(raw, 'ratingCounts') ?? own(raw, 'starDistribution') ?? own(raw, 'stars'));
  if (suppliedCounts) {
    for (const star of [1, 2, 3, 4, 5] as const) {
      const parsed = integerValue(own(suppliedCounts, String(star)), 0, Number.MAX_SAFE_INTEGER);
      if (parsed !== null) counts[star] = parsed;
    }
  }
  const total = integerValue(own(raw, 'total') ?? own(raw, 'totalReviews') ?? own(raw, 'reviewCount'), 0, Number.MAX_SAFE_INTEGER) ?? computedTotal;
  const answered = integerValue(own(raw, 'answered') ?? own(raw, 'answeredReviews') ?? own(raw, 'replied'), 0, Number.MAX_SAFE_INTEGER) ?? computedAnswered;
  const suppliedUnanswered = integerValue(own(raw, 'unanswered') ?? own(raw, 'unansweredReviews') ?? own(raw, 'unreplied'), 0, Number.MAX_SAFE_INTEGER);
  const unanswered = suppliedUnanswered ?? Math.max(0, total - answered);
  let averageRating = numberValue(own(raw, 'averageRating') ?? own(raw, 'average') ?? own(raw, 'averageStars'));
  if (averageRating === null && computedSum > 0) {
    const rated = counts[1] + counts[2] + counts[3] + counts[4] + counts[5];
    averageRating = rated > 0 ? Number((computedSum / rated).toFixed(2)) : null;
  }
  return {
    available: firstBoolean(raw, ['available']) ?? raw !== null,
    error: parseFailure(own(raw, 'error')),
    total,
    answered: Math.min(total, answered),
    unanswered: Math.min(total, unanswered),
    averageRating: averageRating !== null && averageRating >= 0 && averageRating <= 5 ? averageRating : null,
    ratingCounts: counts,
  };
}

function parseVitalMetric(value: unknown, fallbackKey: string): PlayVitalMetric | null {
  if (record(value)) {
    const key = firstString(value, ['key', 'id', 'metric', 'name']) ?? fallbackKey;
    const rawValue = record(own(value, 'value')) ? own(own(value, 'value'), 'value') : own(value, 'value');
    const stateText = (firstString(value, ['state', 'status', 'severity']) ?? '').toLowerCase();
    return {
      key,
      label: firstString(value, ['label', 'title', 'displayName']) ?? humanize(key),
      value: numericValue(rawValue),
      unit: firstString(value, ['unit', 'suffix']) ?? '',
      state: ['ok', 'warning', 'critical'].includes(stateText) ? stateText as PlayVitalMetric['state'] : 'unknown',
    };
  }
  const parsed = numericValue(value);
  if (parsed === null) return null;
  return { key: fallbackKey, label: humanize(fallbackKey), value: parsed, unit: '', state: 'unknown' };
}

function parseMetricSetVitals(raw: DataRecord): PlayVitals | null {
  const entries = Object.entries(raw).filter(([key]) => !['metrics', 'values', 'period', 'window', 'dateRange', 'range'].includes(key));
  if (entries.length === 0 || !entries.some(([, item]) => record(item) && (own(item, 'available') !== undefined || own(item, 'rows') !== undefined))) return null;
  const metrics: PlayVitalMetric[] = [];
  let period: string | null = null;
  for (const [setName, item] of entries) {
    const set = record(item);
    if (!set) continue;
    const available = firstBoolean(set, ['available']) ?? false;
    const rows = firstArray(set, ['rows']);
    const rowsRecords = rows.filter((row) => record(row) !== null);
    const latest = record(rowsRecords[rowsRecords.length - 1]);
    const start = firstTimestamp(latest, ['startTime']);
    if (start !== null && period === null) period = start;
    const supplied = firstArray(latest, ['metrics']);
    if (!available || supplied.length === 0) {
      metrics.push({
        key: setName, label: humanize(setName), value: null, unit: '', state: 'unknown',
      });
      continue;
    }
    for (const metricRaw of supplied) {
      const metric = record(metricRaw);
      if (!metric) continue;
      const metricName = firstString(metric, ['metric', 'name']) ?? setName;
      metrics.push({
        key: `${setName}.${metricName}`,
        label: humanize(metricName),
        value: numericValue(own(metric, 'value') ?? own(metric, 'decimalValue')),
        unit: '',
        state: 'unknown',
      });
    }
  }
  return { period, metrics };
}

function parseVitals(value: unknown): PlayVitals {
  if (Array.isArray(value)) {
    return { period: null, metrics: value.flatMap((item, index) => {
      const metric = parseVitalMetric(item, `metric-${index + 1}`);
      return metric === null ? [] : [metric];
    }) };
  }
  const raw = record(value);
  if (!raw) return { period: null, metrics: [] };
  const metricSets = parseMetricSetVitals(raw);
  if (metricSets) return metricSets;
  const period = firstString(raw, ['period', 'window', 'dateRange', 'range']);
  const supplied = own(raw, 'metrics') ?? own(raw, 'values');
  if (Array.isArray(supplied)) {
    return { period, metrics: supplied.flatMap((item, index) => {
      const metric = parseVitalMetric(item, `metric-${index + 1}`);
      return metric === null ? [] : [metric];
    }) };
  }
  const metrics: PlayVitalMetric[] = [];
  for (const [key, item] of Object.entries(raw)) {
    if (['period', 'window', 'dateRange', 'range', 'metrics', 'values'].includes(key)) continue;
    if (typeof item === 'number') {
      metrics.push({ key, label: humanize(key), value: item, unit: '', state: 'unknown' });
      continue;
    }
    const metric = parseVitalMetric(item, key);
    if (metric !== null) metrics.push(metric);
  }
  return { period, metrics };
}

function parseIssues(value: unknown, kind: PlayIssue['kind']): PlayIssue[] {
  const list = Array.isArray(value) ? value : (record(value) ? (Array.isArray(own(value, 'items')) ? own(value, 'items') as unknown[] : Object.values(record(value) as DataRecord)) : []);
  return list.flatMap((item, index) => {
    if (typeof item === 'string') {
      const title = nonEmpty(item);
      return title === null ? [] : [{ id: `${kind}-${index + 1}`, kind, title, description: '', severity: kind === 'error' ? 'critical' : kind === 'warning' ? 'warning' : 'info', status: 'reported', detectedAt: null }];
    }
    if (!record(item)) return [];
    const metric = record(own(item, 'metric'));
    const metricName = firstString(metric, ['metric', 'name']);
    const metricValue = firstString(metric, ['value']);
    const type = firstString(item, ['type', 'issueType']);
    const title = firstString(item, ['title', 'cause', 'type', 'issue', 'message'])
      ?? (metricName ? humanize(metricName) : firstString(item, ['metricSet']) ?? '');
    if (title === '') return [];
    const name = firstString(item, ['name']);
    const description = firstString(item, ['description', 'detail', 'message', 'location'])
      ?? (metricName ? `${humanize(metricName)}${metricValue ? ` reported ${metricValue}` : ''}` : firstString(item, ['metricSet']) ?? '');
    const detectedAt = firstTimestamp(item, ['detectedAt', 'createdAt', 'startTime', 'lastErrorReportTime'])
      ?? firstTimestamp(record(own(item, 'timelineSpec')), ['startTime']);
    const rawSeverity = (firstString(item, ['severity', 'state', 'status']) ?? '').toLowerCase();
    const severity = ['critical', 'error', 'high', 'severe'].includes(rawSeverity) || (type !== null && ['CRASH', 'APPLICATION_NOT_RESPONDING'].includes(type))
      ? 'critical'
      : ['info', 'informational', 'notice'].includes(rawSeverity) ? 'info'
        : kind === 'anomaly' ? 'warning' : 'warning';
    return [{
      id: firstString(item, ['id', 'key']) ?? (name ? name.slice(name.lastIndexOf('/') + 1) : `${kind}-${index + 1}`),
      kind,
      title: name !== null && firstString(item, ['title', 'cause']) === null && metricName === null
        ? name.slice(name.lastIndexOf('/') + 1) : title,
      description,
      severity,
      status: firstString(item, ['status', 'state']) ?? 'reported',
      detectedAt,
    }];
  });
}

function listingTitle(value: unknown): string | null {
  if (Array.isArray(value)) {
    for (const item of value) {
      const title = firstString(item, ['title', 'name']);
      if (title !== null) return title;
    }
    return null;
  }
  const raw = record(value);
  if (!raw) return null;
  for (const item of Object.values(raw)) {
    const title = firstString(item, ['title', 'name']);
    if (title !== null) return title;
  }
  return null;
}

function parseProducts(value: unknown): PlayProduct[] {
  const entries: Array<[string, unknown]> = Array.isArray(value)
    ? value.map((item, index) => [String(index), item])
    : (record(value) ? Object.entries(record(value) as DataRecord) : []);
  return entries.flatMap(([key, item]) => {
    if (!record(item)) return [];
    const productId = firstString(item, ['productId', 'sku', 'id']) ?? (/^[A-Za-z0-9_.-]+$/.test(key) ? key : '');
    if (productId === '') return [];
    const priceRecord = record(own(item, 'defaultPrice')) ?? record(own(item, 'price'));
    const priceText = (typeof own(item, 'defaultPrice') === 'string' ? nonEmpty(own(item, 'defaultPrice')) : null)
      ?? (typeof own(item, 'price') === 'string' ? nonEmpty(own(item, 'price')) : null);
    const micros = firstString(priceRecord, ['priceMicros']) ?? null;
    const microsNumber = micros !== null && /^[0-9]+$/.test(micros) ? Number(micros) : null;
    const amount = microsNumber !== null && Number.isFinite(microsNumber)
      ? (microsNumber / 1_000_000).toFixed(2)
      : firstString(priceRecord, ['amount', 'formatted', 'displayPrice']) ?? priceText;
    const currency = firstString(priceRecord, ['currency', 'currencyCode']) ?? firstString(item, ['currency', 'currencyCode']);
    return [{
      productId,
      title: firstString(item, ['title', 'name']) ?? listingTitle(own(item, 'listings')) ?? productId,
      status: firstString(item, ['status', 'state']) ?? 'unknown',
      price: amount,
      currency,
      purchaseType: firstString(item, ['purchaseType', 'type']),
    }];
  });
}

function parseSubscriptions(value: unknown): PlaySubscription[] {
  const entries: Array<[string, unknown]> = Array.isArray(value)
    ? value.map((item, index) => [String(index), item])
    : (record(value) ? Object.entries(record(value) as DataRecord) : []);
  return entries.flatMap(([key, item]) => {
    if (!record(item)) return [];
    const productId = firstString(item, ['productId', 'subscriptionId', 'sku', 'id']) ?? (/^[A-Za-z0-9_.-]+$/.test(key) ? key : '');
    if (productId === '') return [];
    const plans = firstArray(item, ['basePlans', 'plans']);
    const basePlans: string[] = [];
    let planState: string | null = null;
    for (const plan of plans) {
      if (typeof plan === 'string') { basePlans.push(plan); continue; }
      const id = firstString(plan, ['basePlanId', 'id', 'name']);
      if (id !== null) basePlans.push(id);
      if (planState === null) planState = firstString(plan, ['state', 'status']);
    }
    return [{
      productId,
      title: firstString(item, ['title', 'name']) ?? listingTitle(own(item, 'listings')) ?? productId,
      status: firstString(item, ['status', 'state']) ?? planState ?? 'unknown',
      basePlans,
    }];
  });
}

function parseCapabilityEntries(value: unknown): PlayCapabilityEntry[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => {
    if (!record(item)) return [];
    const id = firstString(item, ['id', 'key']) ?? '';
    if (id === '') return [];
    return [{
      id,
      area: firstString(item, ['area', 'category']) ?? '',
      supported: firstBoolean(item, ['supported', 'available']) ?? false,
      reason: firstString(item, ['reason', 'description']) ?? '',
      consoleUrl: safeConsoleUrl(own(item, 'consoleUrl') ?? own(item, 'url')),
    }];
  });
}

function parseConsoleLinks(value: unknown): PlayConsoleLinks | null {
  const raw = record(value);
  if (!raw) return null;
  const links = {
    base: safeConsoleUrl(own(raw, 'base') ?? own(raw, 'root') ?? own(raw, 'developers')),
    app: safeConsoleUrl(own(raw, 'app')),
    reviews: safeConsoleUrl(own(raw, 'reviews')),
    releases: safeConsoleUrl(own(raw, 'releases') ?? own(raw, 'tracks')),
    statistics: safeConsoleUrl(own(raw, 'statistics') ?? own(raw, 'vitals')),
    note: firstString(raw, ['note']),
  };
  return Object.values(links).some((entry) => entry !== null) ? links : null;
}

function parseCapabilities(value: unknown): PlayCapabilities {
  const capabilities: PlayCapabilities = {
    snapshot: false, prepareReply: false, submitReply: false, replyRequiresEditConsent: true,
    consoleLinks: false, consoleLinksData: null, authModes: [], entries: [],
    runtimePartial: false, temporaryEdit: { created: false, deleted: false, cleanupError: null },
    commitUsed: false, cleanup: null,
  };
  if (Array.isArray(value)) {
    const names = new Set(value.filter((item): item is string => typeof item === 'string').map((item) => item.toLowerCase()));
    capabilities.snapshot = names.has('snapshot') || names.has('read');
    capabilities.prepareReply = names.has('preparereply') || names.has('reply');
    capabilities.submitReply = names.has('submitreply') || names.has('reply');
    capabilities.consoleLinks = names.has('consolelinks') || names.has('links');
    return capabilities;
  }
  const raw = record(value);
  if (!raw) return capabilities;
  const field = (names: readonly string[], fallback: boolean | null): boolean | null => {
    for (const name of names) {
      const candidate = own(raw, name);
      if (typeof candidate === 'boolean') return candidate;
    }
    return fallback;
  };
  const explicitSnapshot = field(['snapshot', 'readSnapshot', 'read'], null);
  const explicitPrepare = field(['prepareReply', 'reply', 'canReply'], null);
  const explicitSubmit = field(['submitReply'], null);
  capabilities.entries = parseCapabilityEntries(own(raw, 'entries'));
  const reviewEntry = capabilities.entries.find((entry) => entry.id === 'publisher.reviews');
  const editEntry = capabilities.entries.find((entry) => entry.id === 'publisher.edits.read');
  const consoleEntry = capabilities.entries.find((entry) => entry.id === 'console.links');
  const matrixPresent = capabilities.entries.length > 0;
  // The current native matrix documents review and read support with entry ids;
  // explicit booleans win when a compatible core supplies them.
  capabilities.snapshot = explicitSnapshot ?? (editEntry ? editEntry.supported : matrixPresent);
  capabilities.prepareReply = explicitPrepare ?? reviewEntry?.supported ?? false;
  capabilities.submitReply = explicitSubmit ?? field(['reply', 'canReply'], null) ?? reviewEntry?.supported ?? false;
  capabilities.replyRequiresEditConsent = field(['replyRequiresEditConsent', 'editConsent', 'requiresEditConsent'], true) ?? true;
  const linkObject = own(raw, 'consoleLinks');
  const parsedLinks = parseConsoleLinks(linkObject);
  capabilities.consoleLinksData = parsedLinks;
  capabilities.consoleLinks = field(['consoleLinks', 'links'], null)
    ?? (parsedLinks !== null || (consoleEntry?.supported ?? false));
  const modes = stringArray(own(raw, 'authModes') ?? own(raw, 'auth'));
  capabilities.authModes = modes.filter(isPlayAuthMode);
  if (capabilities.authModes.length === 0) {
    if (own(raw, 'adc') === true) capabilities.authModes.push('adc');
    if (own(raw, 'vault') === true) capabilities.authModes.push('vault');
  }
  const runtime = record(own(raw, 'runtime'));
  capabilityRuntime(runtime, capabilities);
  const safety = record(own(raw, 'editSafety'));
  capabilities.commitUsed = firstBoolean(safety, ['commitUsed']) ?? false;
  capabilities.cleanup = firstString(safety, ['cleanup']);
  if (firstBoolean(safety, ['readsRequireTemporaryEdit']) === true) capabilities.replyRequiresEditConsent = true;
  return capabilities;
}

function capabilityRuntime(runtime: DataRecord | null, capabilities: PlayCapabilities): void {
  if (!runtime) return;
  capabilities.runtimePartial = firstBoolean(runtime, ['partial']) ?? false;
  const publisher = record(own(runtime, 'publisher'));
  const temporary = record(own(publisher, 'temporaryEdit'));
  if (!temporary) return;
  capabilities.temporaryEdit = {
    created: firstBoolean(temporary, ['created']) ?? false,
    deleted: firstBoolean(temporary, ['deleted']) ?? false,
    cleanupError: parseFailure(own(temporary, 'cleanupError')),
  };
}

function parseDetails(value: unknown, packageName: string): PlayAppDetails {
  const raw = record(value);
  const available = firstBoolean(raw, ['available']) ?? (raw !== null && Object.keys(raw).some((key) => key !== 'error'));
  const website = firstString(raw, ['contactWebsite']) ?? firstString(raw, ['websiteUrl', 'website']);
  return {
    packageName,
    available,
    error: parseFailure(own(raw, 'error')),
    title: firstString(value, ['title', 'appName', 'name']) ?? packageName,
    developerName: firstString(value, ['developerName', 'developer']) ?? '',
    developerEmail: firstString(value, ['developerEmail', 'contactEmail', 'email']) ?? '',
    developerPhone: firstString(value, ['contactPhone', 'developerPhone', 'phone']) ?? '',
    developerWebsite: website ?? '',
    defaultLanguage: firstString(value, ['defaultLanguage', 'language', 'defaultLocale']) ?? '',
    category: firstString(value, ['category', 'categoryName']) ?? '',
    status: firstString(value, ['status', 'publishState', 'state']),
    iconUrl: firstString(value, ['iconUrl', 'icon']),
    websiteUrl: website,
    privacyPolicyUrl: firstString(value, ['privacyPolicyUrl', 'privacyPolicy']),
  };
}

// Mirror the native JSON depth and node ceilings for injected/preview IPC.
function boundedPlayPayload(value: unknown): boolean {
  let nodes = 0;
  let characters = 0;
  function visit(item: unknown, depth: number): boolean {
    if (++nodes > 200_000 || depth > 32) return false;
    if (item === null || typeof item === 'boolean') return true;
    if (typeof item === 'number') return Number.isFinite(item);
    if (typeof item === 'string') {
      characters += item.length;
      return characters <= PLAY_SNAPSHOT_MAX_BYTES && !containsStoreCredential(item);
    }
    if (typeof item !== 'object') return false;
    if (Array.isArray(item)) {
      if (item.length > 200_000 - nodes) return false;
      for (let index = 0; index < item.length; index++) {
        const field = Object.getOwnPropertyDescriptor(item, index);
        if (!field || !Object.hasOwn(field, 'value') || !visit(field.value, depth + 1)) return false;
      }
      return Object.getPrototypeOf(item) === Array.prototype && Reflect.ownKeys(item).length === item.length + 1;
    }
    const prototype = Object.getPrototypeOf(item);
    if (prototype !== null && prototype !== Object.prototype) return false;
    for (const key of Reflect.ownKeys(item)) {
      if (typeof key !== 'string' || key.length > 256 || /[\u0000-\u001f\u007f]/u.test(key)
          || ['constructor', 'prototype', '__proto__'].includes(key) || isStoreCredentialField(key)
          || containsStoreCredential(key)) return false;
      characters += key.length;
      const field = Object.getOwnPropertyDescriptor(item, key);
      if (characters > PLAY_SNAPSHOT_MAX_BYTES || !field || !Object.hasOwn(field, 'value')
          || !visit(field.value, depth + 1)) return false;
    }
    return true;
  }
  return visit(value, 0);
}

function snapshotRoot(value: unknown): unknown {
  const directPackage = own(value, 'packageName');
  if (typeof directPackage === 'string') return value;
  return own(value, 'snapshot') ?? own(value, 'data') ?? value;
}

export function parsePlayDashboardSnapshot(value: unknown): PlayDashboardSnapshot | null {
  try {
    if (!boundedPlayPayload(value) || own(value, 'ok') === false || own(value, 'error') != null) return null;
    const raw = snapshotRoot(value);
    const root = record(raw);
    if (!root || own(root, 'ok') === false || own(root, 'error') != null) return null;
    const detailsRaw = own(root, 'details');
    const packageName = own(root, 'packageName') ?? own(detailsRaw, 'packageName');
    if (!isPlayPackageName(packageName)) return null;
    const reviews = parseReviews(own(root, 'reviews'));
    const warnings = stringArray(own(root, 'warnings'));
    const listings = parseListings(own(root, 'listings'));
    const details = parseDetails(detailsRaw, packageName);
    if (details.title === packageName && listings[0]?.title) details.title = listings[0].title;
    return {
      packageName,
      details,
      tracks: firstArray(root, ['tracks']).flatMap((item) => {
        const track = parseTrack(item);
        return track === null ? [] : [track];
      }),
      bundles: parseArtifacts(own(root, 'bundles')),
      apks: parseArtifacts(own(root, 'apks')),
      listings,
      images: parseImages(own(root, 'images')),
      countries: parseCountries(own(root, 'countries')),
      testers: parseTesters(own(root, 'testers')),
      reviews,
      reviewSummary: parseReviewSummary(own(root, 'reviewSummary'), reviews),
      products: parseProducts(own(root, 'products')),
      subscriptions: parseSubscriptions(own(root, 'subscriptions')),
      vitals: parseVitals(own(root, 'vitals')),
      anomalies: parseIssues(own(root, 'anomalies'), 'anomaly'),
      errorIssues: parseIssues(own(root, 'errorIssues'), 'error'),
      warnings,
      capabilities: parseCapabilities(own(root, 'capabilities')),
    };
  } catch { return null; }
}

export function parsePlayReplyResult(value: unknown, expected?: 'prepareReply' | 'submitReply'): PlayReplyResult | null {
  try {
    if (!boundedPlayPayload(value) || own(value, 'ok') === false || own(value, 'error') != null) return null;
    const resultRoot = own(value, 'result');
    const root = typeof own(value, 'reviewId') === 'string' ? value : (record(resultRoot) ?? value);
    if (!record(root) || own(root, 'ok') === false || own(root, 'error') != null) return null;
    const candidate = record(own(root, 'review'));
    const review = parseReview(candidate);
    const replyText = firstString(root, ['replyText', 'text', 'reply']);
    const replyObject = parseReply(own(root, 'reply') ?? own(candidate, 'reply'));
    const reply = replyObject ?? (replyText !== null
      && (expected === 'submitReply' || firstString(root, ['endpoint', 'lastEdited']) !== null)
      ? { text: replyText, updatedAt: firstDate(root, ['lastEdited', 'updatedAt']), state: 'replied' as const }
      : null);
    const reviewId = own(root, 'reviewId') ?? review?.reviewId;
    if (!isPlayReviewId(reviewId)) return null;
    const rawAction = own(root, 'action');
    const action = rawAction === undefined ? expected : rawAction;
    if (action !== 'prepareReply' && action !== 'submitReply') return null;
    if (!action || (expected && expected !== action)) return null;
    const text = firstString(root, ['text', 'replyText']) ?? reply?.text ?? '';
    const explicitSubmitted = firstBoolean(root, ['submitted']);
    const explicitPrepared = firstBoolean(root, ['prepared']);
    const submitted = explicitSubmitted ?? (action === 'submitReply'
      && (firstBoolean(root, ['ok']) === true || reply !== null || review?.reply != null
        || firstString(root, ['replyText']) !== null));
    const prepared = explicitPrepared ?? (action === 'prepareReply'
      ? firstBoolean(root, ['ok']) !== false
      : submitted);
    const rawRisk = firstString(root, ['editRisk', 'consent']);
    const editRisk = rawRisk === 'temporary-edit' || rawRisk === 'none' ? rawRisk
      : firstBoolean(root, ['requiresEditConsent']) === true ? 'temporary-edit' : 'unknown';
    return {
      action,
      reviewId,
      text,
      prepared,
      submitted,
      editRisk,
      warnings: stringArray(own(root, 'warnings')),
      review,
      reply,
    };
  } catch { return null; }
}

export function hasPlayReplyCapability(snapshot: PlayDashboardSnapshot): boolean {
  return snapshot.capabilities.prepareReply && snapshot.capabilities.submitReply;
}

export function filterPlayReviews(reviews: readonly PlayReview[], filters: PlayReviewFilters): PlayReview[] {
  const search = filters.search.trim().toLowerCase();
  return reviews.filter((review) => {
    if (filters.rating !== 'all' && review.rating !== filters.rating) return false;
    if (filters.reply === 'unanswered' && review.reply !== null) return false;
    if (filters.reply === 'replied' && review.reply === null) return false;
    if (search === '') return true;
    return [review.authorName, review.text, review.reviewId, review.device ?? '', review.reply?.text ?? '']
      .some((value) => value.toLowerCase().includes(search));
  });
}

export function normalizePlayReviewFilters(value: unknown): PlayReviewFilters {
  const rating = own(value, 'rating');
  const reply = own(value, 'reply');
  return {
    rating: typeof rating === 'number' && [1, 2, 3, 4, 5].includes(rating) ? rating as 1 | 2 | 3 | 4 | 5 : 'all',
    reply: reply === 'unanswered' || reply === 'replied' ? reply : 'all',
    search: (nonEmpty(own(value, 'search')) ?? '').slice(0, 200),
  };
}

const CONSOLE_ROOT = 'https://play.google.com/console/developers';

function safeConsoleUrl(value: unknown): string | null {
  const url = storeHttpsUrl(value);
  return url?.origin === 'https://play.google.com' && /^\/console(?:\/|$)/.test(url.pathname) ? url.href : null;
}

export function playConsoleUrl(packageName: string, area: PlayConsoleArea = 'overview', links: PlayConsoleLinks | null = null): string | null {
  if (!isPlayPackageName(packageName)) return null;
  if (!links) return CONSOLE_ROOT;
  const selected = area === 'tracks' ? links.releases
    : area === 'reviews' ? links.reviews
      : area === 'vitals' ? links.statistics
        : links.app;
  return safeConsoleUrl(selected) ?? safeConsoleUrl(links.base) ?? CONSOLE_ROOT;
}

export interface CachedSnapshot<T> {
  value: T | null;
  fetchedAt: number | null;
  error: PlayFailure | null;
  stale: boolean;
  loading: boolean;
}

interface CacheRecord<T> { value: T | null; fetchedAt: number | null; error: PlayFailure | null; stale: boolean; loading: boolean }

// Shared TTL cache. It deduplicates concurrent loads for the same key, keeps a
// previous good value visible after a failed refresh, and uses an epoch token
// so a late response cannot overwrite a newer invalidation.
export class TtlSnapshotCache<T> {
  private readonly entries = new Map<string, CacheRecord<T>>();
  private readonly running = new Map<string, Promise<T>>();
  private readonly epochs = new Map<string, object>();
  private readonly ttlMs: number;
  private readonly now: () => number;

  constructor(ttlMs = 5 * 60_000, now: () => number = Date.now) {
    this.ttlMs = Number.isFinite(ttlMs) && ttlMs >= 0 ? ttlMs : 5 * 60_000;
    this.now = now;
  }

  get(key: string): CachedSnapshot<T> {
    const entry = this.entries.get(key);
    return entry ? { ...entry } : { value: null, fetchedAt: null, error: null, stale: false, loading: false };
  }

  isFresh(key: string): boolean {
    const entry = this.entries.get(key);
    return !!entry && entry.value !== null && entry.fetchedAt !== null && this.now() - entry.fetchedAt <= this.ttlMs;
  }

  isLoading(key: string): boolean {
    return this.running.has(key);
  }

  peekValue(key: string): T | null {
    return this.entries.get(key)?.value ?? null;
  }

  async load(key: string, load: () => Promise<T>, force = false): Promise<T> {
    const current = this.entries.get(key);
    if (!force && current && current.value !== null && current.fetchedAt !== null && this.now() - current.fetchedAt <= this.ttlMs) {
      return current.value;
    }
    const inFlight = this.running.get(key);
    if (inFlight) return inFlight;
    const epoch = {};
    this.epochs.set(key, epoch);
    this.entries.set(key, {
      value: current?.value ?? null, fetchedAt: current?.fetchedAt ?? null,
      error: current?.error ?? null, stale: current?.stale ?? false, loading: true,
    });
    let promise: Promise<T>;
    try {
      promise = Promise.resolve().then(load).then((value) => {
        if (this.epochs.get(key) === epoch) {
          this.entries.set(key, { value, fetchedAt: this.now(), error: null, stale: false, loading: false });
        }
        return value;
      }, (error: unknown) => {
        if (this.epochs.get(key) === epoch) {
          const prior = this.entries.get(key);
          this.entries.set(key, {
            value: prior?.value ?? null, fetchedAt: prior?.fetchedAt ?? null,
            error: playFailure(error), stale: (prior?.value ?? null) !== null, loading: false,
          });
        }
        throw error;
      });
    } catch (error) {
      this.entries.set(key, {
        value: current?.value ?? null, fetchedAt: current?.fetchedAt ?? null,
        error: playFailure(error), stale: (current?.value ?? null) !== null, loading: false,
      });
      throw error;
    }
    this.running.set(key, promise);
    void promise.finally(() => { if (this.running.get(key) === promise) this.running.delete(key); }).catch(() => { /* caller keeps the original rejection */ });
    return promise;
  }

  update(key: string, update: (value: T) => T): void {
    const entry = this.entries.get(key);
    if (!entry?.value) return;
    this.entries.set(key, { ...entry, value: update(entry.value), error: null, stale: false });
  }

  set(key: string, value: T): void {
    this.epochs.set(key, {});
    this.running.delete(key);
    this.entries.set(key, { value, fetchedAt: this.now(), error: null, stale: false, loading: false });
  }

  invalidate(key: string): void {
    this.epochs.set(key, {});
    this.running.delete(key);
    const entry = this.entries.get(key);
    if (entry) this.entries.set(key, { ...entry, loading: false });
  }

  invalidateAll(): void {
    for (const key of new Set([...this.entries.keys(), ...this.running.keys(), ...this.epochs.keys()])) this.invalidate(key);
  }

  clear(key?: string): void {
    if (key === undefined) {
      this.entries.clear(); this.running.clear(); this.epochs.clear();
      return;
    }
    this.invalidate(key);
    this.entries.delete(key);
    this.epochs.delete(key);
  }
}
