// Inert DTOs, deferred fake invocations and synthetic SSR only. No native
// registration, network request, Play edit, credential or actual Store data.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PlayController, PlayDashboardController } from '../src/storeConsole/playController.ts';
import {
  PLAY_DASHBOARD_COMMAND, PLAY_SNAPSHOT_TTL_MS, TtlSnapshotCache, createPlayPrepareReplyRequest,
  createPlaySnapshotRequest, createPlaySubmitReplyRequest, filterPlayReviews, normalizePlayReviewFilters,
  parsePlayDashboardSnapshot, parsePlayReplyResult, playConsoleUrl, playInvokeArgs, playRequestFits,
} from '../src/storeConsole/playProtocol.ts';
import {
  DEFAULT_UNIFIED_STORE_FILTERS, UnifiedStoreController, buildUnifiedStoreView, filterUnifiedApps,
  filterUnifiedReviews, normalizeUnifiedStore, normalizeUnifiedStoreFilters, unifiedStoreKpis,
} from '../src/storeConsole/unifiedStore.ts';

const APP = 'com.example.app', OTHER = 'com.example.other';
const SHA = 'a'.repeat(64);
const AT = '2026-11-20T12:00:00Z';

function reply(text = 'Thanks for the feedback.') {
  return { text, updatedAt: '2026-11-21T09:00:00Z', state: 'replied' };
}

function snapshot(packageName = APP, overrides = {}) {
  return {
    packageName,
    details: {
      packageName, title: 'Example App', developerName: 'Example Studio', developerEmail: 'dev@example.com',
      defaultLanguage: 'en-US', category: 'Productivity', status: 'published',
      iconUrl: 'https://example.com/icon.png', websiteUrl: 'https://example.com', privacyPolicyUrl: 'https://example.com/privacy',
    },
    tracks: [
      { track: 'production', title: 'Production', releases: [
        { name: '1.4.0', versionCodes: [14], status: 'inProgress', userFraction: 0.25,
          releaseNotes: [{ language: 'en-US', text: 'Fixes and improvements.' }], countryTargeting: ['US', 'CA'] },
      ] },
      { track: 'internal', title: 'Internal testing', releases: [
        { name: '1.5.0', versionCodes: [15], status: 'draft' },
      ] },
    ],
    bundles: [{ versionCode: 14, versionName: '1.4.0', sizeBytes: 1024, sha256: SHA, status: 'completed' }],
    apks: [{ versionCode: 13, versionName: '1.3.0', sizeBytes: 512, sha256: 'b'.repeat(64), status: 'completed' }],
    listings: [{ language: 'en-US', title: 'Example App', shortDescription: 'A short description', fullDescription: 'A full description', video: 'https://example.com/video' }],
    images: [{ language: 'en-US', imageType: 'phoneScreenshots', urls: ['https://example.com/shot.png', 'javascript:alert(1)'] }],
    countries: ['US', 'CA'],
    testers: [{ track: 'internal', googleGroups: ['testers@example.com'], emailAddresses: [] }],
    reviews: [
      { reviewId: 'r1', authorName: 'Ada', rating: 5, text: 'Great app', language: 'en-US', device: 'Pixel',
        appVersionCode: 14, appVersionName: '1.4.0', submittedAt: '2026-11-01T10:00:00Z', updatedAt: '2026-11-01T10:00:00Z', reply: null },
      { reviewId: 'r2', authorName: 'Grace', rating: 2, text: 'Needs work', language: 'en-US', device: 'Pixel',
        submittedAt: '2026-10-01T10:00:00Z', reply: reply('We are looking into this.') },
    ],
    reviewSummary: { total: 2, answered: 1, unanswered: 1, averageRating: 3.5, ratingCounts: { 1: 0, 2: 1, 3: 0, 4: 0, 5: 1 } },
    products: [{ productId: 'premium', title: 'Premium', status: 'active', price: '$1.99', currency: 'USD', purchaseType: 'one-time' }],
    subscriptions: [{ productId: 'monthly', title: 'Monthly', status: 'active', basePlans: ['month'] }],
    vitals: { period: 'last 7 days', metrics: [
      { key: 'crashRate', label: 'Crash rate', value: 0.4, unit: '%', state: 'ok' },
      { key: 'anrRate', label: 'ANR rate', value: 0.2, unit: '%', state: 'warning' },
    ] },
    anomalies: [{ id: 'a1', title: 'Crash spike', description: 'A crash cluster was reported.', severity: 'warning', status: 'open', detectedAt: AT }],
    errorIssues: [{ id: 'e1', title: 'Policy warning', description: 'One policy issue was returned.', severity: 'critical', status: 'open' }],
    warnings: ['Play data may be delayed.'],
    capabilities: { snapshot: true, prepareReply: true, submitReply: true, replyRequiresEditConsent: true, authModes: ['adc', 'vault'], consoleLinks: true },
    ...overrides,
  };
}

function actualSnapshot() {
  return {
    packageName: APP,
    details: { available: true, defaultLanguage: 'en-US', contactEmail: 'support@example.com', contactPhone: '+1-555-0100', contactWebsite: 'https://example.com' },
    tracks: [{ track: 'production', releases: [{
      name: '1.2.0', versionCodes: [120, 119], status: 'inProgress', userFraction: 0.25,
      releaseNotes: [{ language: 'en-US', text: 'Staged' }],
      countryTargeting: { countries: ['US', 'DE'], includeRestOfWorld: true },
    }] }],
    bundles: [{ versionCode: 120, sha1: 'a'.repeat(40), sha256: 'b'.repeat(64) }],
    apks: [{ versionCode: 118, sha1: 'e'.repeat(40), sha256: 'f'.repeat(64) }],
    listings: [{ language: 'en-US', title: 'Actual Example', shortDescription: 'Short', fullDescription: 'Full', video: null }],
    images: [{ language: 'en-US', imageType: 'icon', id: 'image-1', url: 'https://play.google.com/image/icon', sha1: null, sha256: null }],
    countries: [{ track: 'production', countries: ['US', 'DE'], restOfWorld: true, syncWithProduction: false }],
    testers: [{ track: 'internal', googleGroups: ['testers@example.com'] }],
    reviews: [{
      reviewId: 'review-1', authorName: 'Alice', starRating: 5, rating: 5, text: 'Great app',
      language: 'en-US', reviewerLanguage: 'en-US', device: 'Pixel 8', appVersionCode: 120,
      appVersionName: '1.2.0', lastModified: '2026-12-01T00:00:00Z', updatedAt: '2026-12-01T00:00:00Z',
      reply: { text: 'Thanks Alice', lastModified: '2026-12-02T00:00:00Z' },
      developerComment: { text: 'Thanks Alice', lastModified: '2026-12-02T00:00:00Z' }, replied: true,
    }],
    reviewSummary: { available: true, total: 1, replied: 1, answered: 1, unreplied: 0, unanswered: 0, averageRating: 5,
      starDistribution: { 1: 0, 2: 0, 3: 0, 4: 0, 5: 1 }, ratingCounts: { 1: 0, 2: 0, 3: 0, 4: 0, 5: 1 } },
    products: [{ sku: 'coins_100', packageName: APP, status: 'active', purchaseType: 'managedUser',
      defaultPrice: { priceMicros: '990000', currency: 'USD' },
      listings: { 'en-US': { title: '100 coins', description: 'A coin pack' } } }],
    subscriptions: [{ productId: 'premium', packageName: APP,
      listings: [{ languageCode: 'en-US', title: 'Premium', description: 'Premium plan' }],
      basePlans: [{ basePlanId: 'monthly', state: 'ACTIVE' }] }],
    vitals: {
      crashRate: { available: true, rows: [{ startTime: { year: 2026, month: 12, day: 1 },
        metrics: [{ metric: 'crashRate', value: '0.0123' }, { metric: 'distinctUsers', value: '12345' }] }] },
      anrRate: { available: false, rows: [], error: { kind: 'forbidden' } },
    },
    anomalies: [{ name: 'apps/' + APP + '/anomalies/anomaly-1', metricSet: 'apps/' + APP + '/crashRateMetricSet',
      metric: { metric: 'crashRate', value: '0.2123' }, timelineSpec: { startTime: { year: 2026, month: 11, day: 30 } } }],
    errorIssues: [{ name: 'apps/' + APP + '/issues/issue-1', type: 'APPLICATION_NOT_RESPONDING',
      cause: 'Input dispatching timed out', location: 'MainActivity', errorReportCount: 400,
      lastErrorReportTime: '2026-12-02T09:00:00Z' }],
    warnings: ['vitals: forbidden'],
    capabilities: {
      packageName: APP,
      entries: [{ id: 'account.apps.publisher', supported: false }, { id: 'publisher.reviews', supported: true }],
      accountEnumeration: { publisher: { supported: false }, reportingAppsSearch: { supported: true } },
      runtime: { partial: true, publisher: { temporaryEdit: { created: true, deleted: true } } },
      editSafety: { commitUsed: false, cleanup: 'delete-in-finally' },
    },
  };
}

function appleSource() {
  return {
    account: { id: 'account-1', label: 'Acme Stores' },
    appleApps: [{
      id: '123456789', bundleId: 'com.example.ios', name: 'Example iOS', subtitle: 'Companion app',
      version: '2.1.0', build: '210', status: 'READY_FOR_SALE', updatedAt: '2026-11-01T00:00:00Z',
      averageRating: 4.5, reviewCount: 10, unansweredReviews: 1,
      warnings: ['App Store privacy answers need review.'], tasks: [{ id: 't1', title: 'Confirm export compliance', severity: 'warning' }],
    }],
    appleReviews: [{
      id: 'ar1', appId: '123456789', author: 'Linus', rating: 4, text: 'A useful companion.',
      createdDate: '2026-11-10T08:00:00Z', territory: 'USA', response: null,
    }],
    googleSnapshots: [snapshot()],
    warnings: ['Portfolio rollup may lag provider data.'],
    tasks: [{ id: 'pt1', title: 'Review account access', severity: 'info' }],
  };
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

async function flush() { for (let index = 0; index < 20; index += 1) await Promise.resolve(); }

function controlledInvoke() {
  const calls = [];
  const pending = [];
  const invoke = (command, args) => {
    const d = deferred();
    Object.assign(d, { command, args: structuredClone(args) });
    calls.push(d);
    pending.push(d);
    return d.promise;
  };
  return { invoke, calls, pending };
}

function immediateInvoke(responder = (args) => snapshot(args.request.packageName)) {
  const calls = [];
  const invoke = async (command, args) => {
    calls.push({ command, args: structuredClone(args) });
    return responder(args.request);
  };
  return { invoke, calls };
}

test('closed Play request contract accepts only the exact native action bodies', () => {
  assert.equal(PLAY_DASHBOARD_COMMAND, 'play_dashboard');
  const snapshotRequest = createPlaySnapshotRequest(APP, 'vault', true);
  assert.deepEqual(playInvokeArgs(snapshotRequest), { request: { action: 'snapshot', packageName: APP, authMode: 'vault', editConsent: true } });
  assert.equal(playRequestFits(createPlaySnapshotRequest(APP, 'vault')), true);
  assert.deepEqual(playInvokeArgs(createPlaySnapshotRequest(APP, 'vault')), { request: { action: 'snapshot', packageName: APP, authMode: 'vault' } });
  const prepare = createPlayPrepareReplyRequest(APP, 'adc', 'r1', '  Thanks  ');
  assert.deepEqual(prepare, { action: 'prepareReply', packageName: APP, authMode: 'adc', reviewId: 'r1', text: 'Thanks' });
  assert.equal(playRequestFits(prepare), true);
  assert.equal(playRequestFits({ ...prepare, confirmed: true }), false);
  assert.equal(playRequestFits({ ...prepare, editConsent: true }), false);
  const submit = createPlaySubmitReplyRequest(APP, 'adc', 'r1', 'Thanks');
  assert.deepEqual(submit, { action: 'submitReply', packageName: APP, authMode: 'adc', reviewId: 'r1', text: 'Thanks', confirmed: true });
  assert.equal(playRequestFits(submit), true);
  for (const change of [
    (value) => { value.confirmed = false; }, (value) => { value.editConsent = true; },
    (value) => { value.packageName = 'invalid'; }, (value) => { value.authMode = 'token'; },
    (value) => { value.text = ''; }, (value) => { value.reviewId = ''; }, (value) => { value.extra = true; },
    (value) => { value.text = 'x'.repeat(351); }, (value) => { value.text = 'bad\u0000text'; },
  ]) { const value = structuredClone(submit); change(value); assert.equal(playRequestFits(value), false); }
  assert.equal(playInvokeArgs({ ...submit, editConsent: true }), null);
  assert.equal(playRequestFits({ action: 'snapshot', packageName: APP, authMode: 'adc', confirmed: true }), false);
  assert.equal(playRequestFits({ action: 'delete', packageName: APP, authMode: 'adc' }), false);
});

test('snapshot parsing normalizes actual sections, preserves empty records and rejects cross-shape roots', () => {
  const parsed = parsePlayDashboardSnapshot(snapshot());
  assert.ok(parsed);
  assert.equal(parsed.packageName, APP);
  assert.equal(parsed.details.title, 'Example App');
  assert.equal(parsed.tracks[0].releases[0].status, 'in-progress');
  assert.equal(parsed.tracks[0].releases[0].userFraction, 0.25);
  assert.equal(parsed.tracks[1].releases[0].status, 'draft');
  assert.equal(parsed.bundles[0].versionCode, 14);
  assert.equal(parsed.apks[0].versionCode, 13);
  assert.equal(parsed.reviews.length, 2);
  assert.equal(parsed.reviews[1].reply.text, 'We are looking into this.');
  assert.equal(parsed.reviewSummary.unanswered, 1);
  assert.equal(parsed.reviewSummary.ratingCounts[5], 1);
  assert.equal(parsed.vitals.metrics[0].state, 'ok');
  assert.equal(parsed.errorIssues[0].severity, 'critical');
  assert.equal(parsed.capabilities.prepareReply, true);
  assert.deepEqual(parsed.warnings, ['Play data may be delayed.']);

  assert.ok(parsePlayDashboardSnapshot({ snapshot: snapshot() }));
  assert.ok(parsePlayDashboardSnapshot({ data: snapshot() }));
  assert.equal(parsePlayDashboardSnapshot({ packageName: 'not a package' }), null);
  assert.equal(parsePlayDashboardSnapshot({ packageName: APP, tracks: 'not-an-array', reviews: [] }).tracks.length, 0);
  assert.equal(parsePlayDashboardSnapshot(null), null);
  assert.equal(parsePlayDashboardSnapshot([]), null);

  const malformed = parsePlayDashboardSnapshot({ packageName: APP, tracks: [{ track: 'production', releases: 'bad' }], reviews: [{ authorName: 'No ID' }] });
  assert.equal(malformed.tracks[0].releases.length, 0);
  assert.equal(malformed.reviews.length, 0);
  assert.equal(malformed.reviewSummary.total, 0);
  assert.equal(malformed.capabilities.prepareReply, false);
});

test('actual native core snapshot and reply shapes normalize without inventing missing provider fields', () => {
  const parsed = parsePlayDashboardSnapshot(actualSnapshot());
  assert.ok(parsed);
  assert.equal(parsed.details.available, true);
  assert.equal(parsed.details.title, 'Actual Example', 'the listing title is used when details has no title');
  assert.equal(parsed.details.developerEmail, 'support@example.com');
  assert.equal(parsed.details.developerPhone, '+1-555-0100');
  assert.equal(parsed.details.developerWebsite, 'https://example.com');
  assert.equal(parsed.tracks[0].releases[0].countryTargeting.length, 2);
  assert.equal(parsed.tracks[0].releases[0].includeRestOfWorld, true);
  assert.deepEqual(parsed.countries[0], { track: 'production', countries: ['US', 'DE'], restOfWorld: true, syncWithProduction: false });
  assert.equal(parsed.images[0].urls[0], 'https://play.google.com/image/icon');
  assert.equal(parsed.products[0].title, '100 coins');
  assert.equal(parsed.products[0].price, '0.99');
  assert.equal(parsed.products[0].currency, 'USD');
  assert.equal(parsed.subscriptions[0].title, 'Premium');
  assert.deepEqual(parsed.subscriptions[0].basePlans, ['monthly']);
  assert.equal(parsed.subscriptions[0].status, 'ACTIVE');
  assert.equal(parsed.vitals.metrics.find((metric) => metric.key === 'crashRate.crashRate').value, 0.0123);
  assert.equal(parsed.vitals.metrics.find((metric) => metric.key === 'anrRate').value, null);
  assert.equal(parsed.anomalies[0].title, 'Crash Rate');
  assert.equal(parsed.errorIssues[0].title, 'Input dispatching timed out');
  assert.equal(parsed.errorIssues[0].severity, 'critical');
  assert.equal(parsed.errorIssues[0].detectedAt, '2026-12-02T09:00:00Z');
  assert.equal(parsed.capabilities.prepareReply, true);
  assert.equal(parsed.capabilities.snapshot, true);
  assert.equal(parsed.capabilities.temporaryEdit.created, true);
  assert.equal(parsed.capabilities.temporaryEdit.deleted, true);
  assert.equal(parsed.capabilities.runtimePartial, true);
  assert.equal(parsed.capabilities.commitUsed, false);

  const prepared = parsePlayReplyResult({ packageName: APP, reviewId: 'review-1', text: 'Thanks' }, 'prepareReply');
  assert.ok(prepared);
  assert.equal(prepared.prepared, true);
  assert.equal(prepared.submitted, false);
  assert.equal(prepared.text, 'Thanks');
  const submitted = parsePlayReplyResult({ packageName: APP, reviewId: 'review-1', replyText: 'Thanks',
    lastEdited: '2026-12-02T10:00:00Z', endpoint: `applications/${APP}/reviews/review-1:reply` }, 'submitReply');
  assert.ok(submitted);
  assert.equal(submitted.submitted, true);
  assert.equal(submitted.reply.text, 'Thanks');
  assert.equal(submitted.reply.updatedAt, '2026-12-02T10:00:00Z');
});

test('Play reads require an explicit temporary-edit acknowledgement and reset it when the account changes', async () => {
  const { invoke, calls } = immediateInvoke(() => actualSnapshot());
  const controller = new PlayController(invoke, { account: 'account-a', packages: [APP] });
  const blocked = await controller.refreshAll();
  assert.equal(calls.length, 0);
  assert.equal(blocked[0].error.code, 'edit-consent-required');
  assert.equal(controller.getSnapshot().readEditConsent, false);
  controller.acknowledgeTemporaryEditRisk(true);
  assert.equal(controller.getSnapshot().readEditConsent, true);
  await controller.refreshAll();
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].args.request, { action: 'snapshot', packageName: APP, authMode: 'adc', editConsent: true });
  controller.configure('account-b', [APP]);
  assert.equal(controller.getSnapshot().readEditConsent, false);
  const afterChange = await controller.refreshAll();
  assert.equal(afterChange[0].error.code, 'edit-consent-required');
  assert.equal(calls.length, 1);
  controller.dispose();
});

test('review filters are pure and console links never carry unsupported values', () => {
  const parsed = parsePlayDashboardSnapshot(snapshot());
  assert.equal(filterPlayReviews(parsed.reviews, normalizePlayReviewFilters({ rating: 5 })).length, 1);
  assert.equal(filterPlayReviews(parsed.reviews, normalizePlayReviewFilters({ reply: 'unanswered' })).length, 1);
  assert.equal(filterPlayReviews(parsed.reviews, normalizePlayReviewFilters({ reply: 'replied' })).length, 1);
  assert.equal(filterPlayReviews(parsed.reviews, normalizePlayReviewFilters({ search: 'grace' })).length, 1);
  assert.equal(filterPlayReviews(parsed.reviews, normalizePlayReviewFilters({ rating: 2, search: 'ada' })).length, 0);
  assert.equal(playConsoleUrl(APP, 'reviews'), 'https://play.google.com/console/developers');
  const consoleLinks = { base: 'https://play.google.com/console/developers', app: null, reviews: null, releases: null, statistics: null, note: null };
  assert.equal(playConsoleUrl(APP, 'reviews', consoleLinks), 'https://play.google.com/console/developers');
  assert.equal(playConsoleUrl('not a package'), null);
  const prepared = parsePlayReplyResult({ action: 'prepareReply', reviewId: 'r1', prepared: true, text: 'Hello', editRisk: 'temporary-edit', warnings: ['Public'] });
  assert.equal(prepared.prepared, true);
  assert.equal(prepared.submitted, false);
  assert.equal(prepared.editRisk, 'temporary-edit');
  const submitted = parsePlayReplyResult({ action: 'submitReply', reviewId: 'r1', submitted: true, text: 'Hello', reply: reply('Hello') }, 'submitReply');
  assert.equal(submitted.submitted, true);
  assert.equal(submitted.reviewId, 'r1');
  assert.equal(parsePlayReplyResult({ reply: reply() }), null);
});

test('Play controller uses the exact native call, TTL reuse and forced incremental refresh', async () => {
  let now = 1_000;
  const { invoke, calls } = immediateInvoke((request) => snapshot(request.packageName));
  const controller = new PlayController(invoke, {
    now: () => now, ttlMs: 5_000, account: 'account-1', readEditConsent: true,
    packages: [{ packageName: APP, authMode: 'adc' }, { packageName: OTHER, authMode: 'vault' }],
  });
  assert.equal(controller.getSnapshot().packages.length, 2);
  assert.equal(controller.getSnapshot().selectedPackageName, APP);
  const first = await controller.refreshAll();
  assert.equal(first.length, 2);
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[0], { command: 'play_dashboard', args: { request: { action: 'snapshot', packageName: APP, authMode: 'adc', editConsent: true } } });
  assert.deepEqual(calls[1].args.request, { action: 'snapshot', packageName: OTHER, authMode: 'vault', editConsent: true });
  assert.equal(controller.getSnapshot().packages[0].snapshot.details.title, 'Example App');

  const cached = await controller.refreshAll();
  assert.equal(calls.length, 2);
  assert.ok(cached.every((entry) => entry.fromCache));
  now += 5_001;
  const incremental = await controller.refreshAll();
  assert.equal(calls.length, 4);
  assert.ok(incremental.every((entry) => !entry.fromCache));
  now += 1;
  await controller.refreshAll({ force: true });
  assert.equal(calls.length, 6);
  controller.dispose();
});

test('a Play bulk refresh discards earlier results after switching accounts and back', async () => {
  const fake = controlledInvoke();
  const controller = new PlayController(fake.invoke, {
    account: 'account-a', packages: [APP, OTHER], readEditConsent: true,
  });
  const reading = controller.refreshAll();
  await flush();
  fake.pending[0].resolve(snapshot(APP));
  await flush();
  assert.equal(fake.calls.length, 2);
  controller.setAccount('account-b');
  controller.setAccount('account-a');
  fake.pending[1].resolve(snapshot(OTHER));
  assert.deepEqual(await reading, []);
  assert.equal(controller.getSnapshot().packages[1].snapshot, null);
  controller.dispose();
});

test('disposing Play clears the snapshot and reply and discards a pending refresh', async () => {
  const fake = controlledInvoke();
  const controller = new PlayController(fake.invoke, {
    account: 'account-a', packages: [APP], readEditConsent: true,
  });
  const initial = controller.refreshSelected();
  await flush();
  fake.pending[0].resolve(snapshot());
  await initial;
  assert.ok(controller.startReply(controller.currentSnapshot().reviews[0].reviewId));
  const pending = controller.refreshSelected({ force: true });
  await flush();
  controller.dispose();
  const cleared = controller.getSnapshot();
  assert.deepEqual(cleared.packages, []);
  assert.equal(cleared.reply, null);
  assert.equal(cleared.selectedPackageName, null);
  assert.equal(cleared.readEditConsent, false);
  assert.equal(controller.currentSnapshot(), null);
  fake.pending[1].reject(new Error('offline'));
  assert.deepEqual(await pending, []);
  assert.equal(controller.getSnapshot(), cleared);
});

test('Play refresh deduplicates in-flight reads and ignores a late response after auth/account changes', async () => {
  let now = 10_000;
  const fake = controlledInvoke();
  const controller = new PlayController(fake.invoke, {
    now: () => now, ttlMs: 60_000, account: 'account-a', packages: [{ packageName: APP, authMode: 'adc' }], readEditConsent: true,
  });
  const one = controller.refresh();
  const two = controller.refresh();
  await flush();
  assert.equal(fake.pending.length, 1);
  fake.pending[0].resolve(snapshot());
  await Promise.all([one, two]);
  assert.equal(fake.calls.length, 1);
  assert.equal(controller.getSnapshot().packages[0].snapshot.packageName, APP);

  now += 60_001;
  const staleRead = controller.refresh();
  await flush();
  assert.equal(fake.pending.length, 2);
  controller.setPackageAuthMode(APP, 'vault');
  fake.pending[1].resolve(snapshot());
  assert.deepEqual(await staleRead, []);
  assert.equal(controller.getSnapshot().packages[0].authMode, 'vault');
  assert.equal(controller.getSnapshot().packages[0].snapshot, null, 'the old ADC response is never shown for the vault scope');
  assert.equal(fake.calls[1].args.request.authMode, 'adc');

  const vaultRead = controller.refreshSelected();
  await flush();
  assert.equal(fake.pending.length, 3);
  assert.equal(fake.calls[2].args.request.authMode, 'vault');
  fake.pending[2].resolve(snapshot());
  await vaultRead;
  assert.equal(controller.getSnapshot().packages[0].snapshot.packageName, APP);

  controller.configure('account-b', [{ packageName: APP, authMode: 'vault' }]);
  assert.equal(controller.getSnapshot().packages[0].snapshot, null, 'the previous account scope is not reused');
  controller.dispose();
});

test('Play stale failures stay visible with the prior snapshot and clear only after a success', async () => {
  let now = 20_000;
  let fail = false;
  const { invoke, calls } = immediateInvoke(() => {
    if (fail) throw { code: 'play_dashboard_refused_network_unavailable', message: 'offline' };
    return snapshot();
  });
  const controller = new PlayController(invoke, { now: () => now, ttlMs: 100, account: 'account-a', packages: [APP], readEditConsent: true });
  await controller.refreshAll();
  assert.equal(controller.getSnapshot().packages[0].snapshot.details.title, 'Example App');
  const successfulRead = controller.getSnapshot().packages[0].fetchedAt;
  now += 101; fail = true;
  const failed = await controller.refreshAll();
  const state = controller.getSnapshot().packages[0];
  assert.equal(failed[0].error.code, 'network-unavailable');
  assert.equal(state.snapshot.details.title, 'Example App');
  assert.equal(state.stale, true);
  assert.equal(state.error.code, 'network-unavailable');
  assert.equal(state.fetchedAt, successfulRead);
  assert.match(state.error.message, /bounded Play request/);
  now += 1; fail = false;
  await controller.refreshAll();
  assert.equal(controller.getSnapshot().packages[0].stale, false);
  assert.equal(controller.getSnapshot().packages[0].error, null);
  assert.ok(calls.length >= 3);
  controller.dispose();
});

test('Play replies require preparation and an explicit temporary-edit acknowledgement before submit', async () => {
  const { invoke, calls } = immediateInvoke((request) => {
    if (request.action === 'snapshot') return snapshot();
    if (request.action === 'prepareReply') return {
      packageName: APP, reviewId: request.reviewId, text: request.text,
    };
    return {
      packageName: APP, reviewId: request.reviewId, replyText: request.text,
      lastEdited: '2026-11-22T10:00:00Z', endpoint: `applications/${APP}/reviews/${request.reviewId}:reply`,
    };
  });
  const controller = new PlayDashboardController({
    invoke, now: () => 30_000, account: 'account-a', packages: [{ packageName: APP, authMode: 'adc' }], readEditConsent: true,
  });
  await controller.refreshAll();
  const baseline = calls.length;
  assert.equal(controller.startReply('r1'), true);
  assert.equal(calls.length, baseline, 'choice of a review sends nothing');
  assert.equal(controller.replyFailure(), null);
  assert.match(controller.prepareReason(), /Enter reply text/);
  const prepared = await controller.prepareReply(undefined, '  Thank you for the feedback.\n');
  assert.ok(prepared);
  assert.equal(calls.length, baseline + 1);
  assert.deepEqual(calls.at(-1).args.request, {
    action: 'prepareReply', packageName: APP, authMode: 'adc', reviewId: 'r1', text: 'Thank you for the feedback.',
  });
  assert.equal('confirmed' in calls.at(-1).args.request, false);
  assert.equal('editConsent' in calls.at(-1).args.request, false);
  assert.equal(controller.getSnapshot().reply.phase, 'review');
  assert.equal(controller.getSnapshot().reply.acknowledged, false);
  assert.match(controller.submitReason(), /Acknowledge/);
  assert.equal(await controller.submitReply(), null);
  assert.equal(calls.length, baseline + 1, 'unacknowledged submit never invokes native work');

  assert.equal(controller.acknowledgeEditRisk(true), true);
  assert.equal(controller.submitReason(), null);
  const submitted = await controller.submitReply();
  assert.ok(submitted);
  assert.deepEqual(calls.at(-1).args.request, {
    action: 'submitReply', packageName: APP, authMode: 'adc', reviewId: 'r1', text: 'Thank you for the feedback.',
    confirmed: true,
  });
  assert.equal(controller.getSnapshot().reply.phase, 'submitted');
  assert.equal(controller.currentSnapshot().reviews.find((review) => review.reviewId === 'r1').reply.text, 'Thank you for the feedback.');

  controller.startReply('r2');
  await controller.prepareReply(undefined, 'Draft reply');
  controller.setReplyText('Edited after preparation');
  assert.equal(controller.getSnapshot().reply.phase, 'editing');
  assert.equal(controller.getSnapshot().reply.acknowledged, false);
  assert.match(controller.submitReason(), /Prepare/);
  const before = calls.length;
  assert.equal(await controller.submitReply(), null);
  assert.equal(calls.length, before);
  controller.dispose();
});

test('a late Play reply cannot appear in another account with the same package and review ID', async () => {
  const submission = deferred();
  const { invoke, calls } = immediateInvoke((request) => {
    if (request.action === 'snapshot') return snapshot();
    if (request.action === 'prepareReply') return { reviewId: request.reviewId, text: request.text };
    return submission.promise;
  });
  const controller = new PlayController(invoke, { account: 'original', packages: [APP], readEditConsent: true });
  await controller.refreshAll();
  assert.ok(await controller.prepareReply('r1', 'Original account reply'));
  controller.acknowledgeEditRisk(true);
  const pending = controller.submitReply();
  assert.equal(controller.cancelReply(), false);

  controller.setAccount('another');
  controller.setReadEditConsent(true);
  await controller.refreshAll();
  submission.resolve({ reviewId: 'r1', replyText: 'Original account reply' });
  await pending;

  assert.equal(controller.getSnapshot().reply, null);
  assert.equal(controller.currentSnapshot().reviews.find((review) => review.reviewId === 'r1').reply, null);
  assert.equal(calls.filter(({ args }) => args.request.action === 'submitReply').length, 1);
  controller.dispose();
});

test('changing the package credential through configuration retires a prepared Play approval', async () => {
  const { invoke, calls } = immediateInvoke((request) => request.action === 'snapshot' ? snapshot()
    : { reviewId: request.reviewId, text: request.text });
  const controller = new PlayController(invoke, {
    account: 'account', packages: [{ packageName: APP, authMode: 'adc' }], readEditConsent: true,
  });
  await controller.refreshAll();
  assert.ok(await controller.prepareReply('r1', 'Thanks'));
  controller.acknowledgeEditRisk(true);
  controller.configure('account', [{ packageName: APP, authMode: 'vault' }]);
  await controller.refreshAll();

  assert.equal(controller.getSnapshot().reply, null);
  assert.equal(await controller.submitReply(), null);
  assert.deepEqual(calls.map(({ args }) => args.request.action), ['snapshot', 'prepareReply', 'snapshot']);
  controller.dispose();
});

test('Play reply preparation is blocked for stale snapshots and unsupported capabilities', async () => {
  let now = 40_000;
  let fail = false;
  const { invoke, calls } = immediateInvoke((request) => {
    if (request.action === 'snapshot') {
      if (fail) throw { code: 'network-unavailable' };
      return snapshot();
    }
    return { action: request.action, reviewId: request.reviewId, prepared: true, submitted: request.action === 'submitReply', text: request.text };
  });
  const controller = new PlayController(invoke, { now: () => now, ttlMs: 50, account: 'account-a', packages: [APP], readEditConsent: true });
  await controller.refreshAll();
  controller.startReply('r1');
  now += 51; fail = true;
  await controller.refreshAll();
  const baseline = calls.length;
  assert.match(controller.prepareReason(), /stale/);
  assert.equal(await controller.prepareReply(undefined, 'Reply'), null);
  assert.equal(calls.length, baseline);

  const unsupported = new PlayController(async (command, args) => snapshot(APP, {
    capabilities: { snapshot: true, prepareReply: false, submitReply: false, replyRequiresEditConsent: true, authModes: ['adc'], consoleLinks: false },
  }), { now: () => now, account: 'account-a', packages: [APP], readEditConsent: true });
  await unsupported.refreshAll();
  assert.equal(unsupported.startReply('r1'), true);
  assert.match(unsupported.prepareReason(), /did not report/);
  unsupported.dispose();
  controller.dispose();
});

test('Play multi-package configuration rejects invalid/duplicate entries without inventing packages', () => {
  const controller = new PlayController({ invoke: async () => snapshot(), account: 'account-a' });
  const issues = controller.configure('account-a', [
    APP,
    { packageName: APP, authMode: 'vault' },
    'not a package',
    { packageName: OTHER, authMode: 'token' },
    OTHER,
  ]);
  assert.equal(controller.getSnapshot().packages.length, 2);
  assert.deepEqual(controller.getSnapshot().packages.map((entry) => [entry.packageName, entry.authMode]), [[APP, 'adc'], [OTHER, 'adc']]);
  assert.equal(issues.length, 3);
  assert.equal(controller.configure('', []).length, 1);
  assert.equal(controller.getSnapshot().packages.length, 2, 'invalid account changes nothing');
  assert.equal(controller.selectPackage(OTHER), true);
  assert.equal(controller.getSnapshot().selectedPackageName, OTHER);
  assert.equal(controller.selectPackage('com.missing.app'), false);
  controller.dispose();
  assert.equal(PLAY_SNAPSHOT_TTL_MS, 300_000);
});

test('TTL cache keeps a good value after failure and cannot resurrect an invalidated late result', async () => {
  let now = 1;
  const cache = new TtlSnapshotCache(10, () => now);
  assert.equal(await cache.load('key', async () => 'first'), 'first');
  assert.equal(await cache.load('key', async () => 'second'), 'first');
  now = 12;
  await assert.rejects(cache.load('key', async () => { throw { code: 'network-unavailable' }; }));
  assert.equal(cache.get('key').value, 'first');
  assert.equal(cache.get('key').stale, true);
  assert.equal(cache.get('key').error.code, 'network-unavailable');
  const pending = deferred();
  const late = cache.load('key', () => pending.promise, true);
  now = 20;
  cache.invalidate('key');
  pending.resolve('late');
  assert.equal(await late, 'late');
  assert.equal(cache.get('key').value, 'first', 'the invalidated response was not committed');
  now = 30;
  assert.equal(await cache.load('key', async () => 'fresh'), 'fresh');
  assert.equal(cache.get('key').stale, false);
});

test('unified normalization combines Apple and Google records, reviews, KPIs and attention without cross-provider rewriting', () => {
  const normalized = normalizeUnifiedStore(appleSource());
  assert.equal(normalized.apps.length, 2);
  assert.deepEqual(normalized.apps.map((app) => app.provider).sort(), ['apple', 'google']);
  const apple = normalized.apps.find((app) => app.provider === 'apple');
  const google = normalized.apps.find((app) => app.provider === 'google');
  assert.equal(apple.status, 'live');
  assert.equal(apple.bundleId, 'com.example.ios');
  assert.equal(apple.version, '2.1.0');
  assert.equal(apple.accountLabel, 'Acme Stores');
  assert.equal(google.status, 'live');
  assert.equal(google.packageName, APP);
  assert.equal(google.rating, 3.5);
  assert.equal(google.reviewCount, 2);
  assert.equal(normalized.reviews.length, 3);
  assert.equal(normalized.reviews.find((review) => review.provider === 'apple').needsReply, true);
  assert.equal(normalized.reviews.find((review) => review.reviewId === 'r2').needsReply, false);
  assert.ok(normalized.attention.some((item) => item.title === 'Portfolio rollup may lag provider data.'));
  assert.ok(normalized.attention.some((item) => item.title === 'Review account access'));
  assert.ok(normalized.attention.some((item) => item.title === 'Crash spike' && item.severity === 'warning'));
  assert.ok(normalized.attention.some((item) => item.kind === 'review' && item.appId === APP));

  const kpis = unifiedStoreKpis(normalized.apps, normalized.reviews);
  assert.equal(kpis.totalApps, 2);
  assert.equal(kpis.appleApps, 1);
  assert.equal(kpis.googleApps, 1);
  assert.equal(kpis.liveApps, 2);
  assert.equal(kpis.totalReviews, 12);
  assert.equal(kpis.unansweredReviews, 2);
  assert.equal(kpis.averageRating, 4.33);
  assert.equal(kpis.warningCount, 2);
  assert.equal(kpis.taskCount, 1);
  assert.equal(kpis.issueCount, 2);
});

test('a completed internal release does not supply the live release version', () => {
  const data = snapshot(APP, {
    details: { packageName: APP },
    tracks: [{ track: 'internal', releases: [{ status: 'completed', versionCodes: [14] }] }],
  });
  const [app] = normalizeUnifiedStore({ googleSnapshots: [data] }).apps;
  assert.equal(app.status, 'testing');
  assert.equal(app.liveVersion, null);
  assert.equal(app.testingStatus, 'internal (completed)');
  assert.equal(app.unreadReviews, null);
});

test('unified filters honor provider, platform, status, search and inclusive actual dates', () => {
  const normalized = normalizeUnifiedStore(appleSource());
  assert.equal(filterUnifiedApps(normalized.apps, { provider: 'apple' }).length, 1);
  assert.equal(filterUnifiedApps(normalized.apps, { platform: 'android' }).length, 1);
  assert.equal(filterUnifiedApps(normalized.apps, { search: 'com.example.ios' }).length, 1);
  assert.equal(filterUnifiedApps(normalized.apps, { search: 'acme stores' }).length, 2);
  assert.equal(filterUnifiedApps(normalized.apps, { status: 'live' }).length, 2);
  assert.equal(filterUnifiedApps(normalized.apps, { status: 'draft' }).length, 0);
  assert.equal(filterUnifiedApps(normalized.apps, { updatedFrom: '2026-11-01', updatedTo: '2026-11-01' }).length, 1);
  assert.equal(filterUnifiedApps(normalized.apps, { updatedFrom: '2026-11-02' }).length, 0, 'Google updatedAt was not reported');

  const google = buildUnifiedStoreView(normalized, { provider: 'google' });
  assert.equal(google.apps.length, 1);
  assert.equal(google.reviews.length, 2);
  assert.equal(google.attention.some((item) => item.provider === 'portfolio'), false);
  const recent = buildUnifiedStoreView(normalized, { provider: 'apple', updatedFrom: '2026-11-05' });
  assert.equal(recent.apps.length, 0, 'app date, not review date, gates the app table');
  assert.equal(filterUnifiedReviews(normalized.reviews, { provider: 'google', search: 'ada' }).length, 1);
  const reviewSearch = buildUnifiedStoreView(normalized, { search: 'ada' });
  assert.equal(reviewSearch.apps.length, 0);
  assert.equal(reviewSearch.reviews.length, 1, 'review search is not gated by the app-name search');
  assert.deepEqual(normalizeUnifiedStoreFilters({ provider: 'bad', platform: 'bad', status: 'bad', updatedFrom: '2026-02-31' }), DEFAULT_UNIFIED_STORE_FILTERS);
  assert.equal(normalizeUnifiedStore(null).apps.length, 0);
});

test('unified controller scopes its TTL cache by account/packages, deduplicates and shows stale failures', async () => {
  let now = 1_000;
  let loadCount = 0, fail = false;
  const controller = new UnifiedStoreController({
    now: () => now, ttlMs: 1_000,
    load: async (context) => {
      loadCount += 1;
      if (fail) throw { code: 'network-unavailable' };
      return {
        ...appleSource(),
        account: { id: context.account.id, label: context.account.label },
        googleSnapshots: [snapshot(context.googlePackages[0]?.packageName ?? APP)],
      };
    },
  });
  const issues = controller.configure({ accountId: 'account-1', accountLabel: 'Acme Stores', appleAppIds: ['123456789'], googlePackages: [{ packageName: APP, authMode: 'adc' }] });
  assert.deepEqual(issues, []);
  await controller.refresh();
  assert.equal(loadCount, 1);
  assert.equal(controller.getSnapshot().apps.length, 2);
  await controller.refresh();
  assert.equal(loadCount, 1, 'fresh TTL cache is reused');
  now += 1_001; fail = true;
  await controller.refresh();
  const stale = controller.getSnapshot();
  assert.equal(loadCount, 2);
  assert.equal(stale.stale, true);
  assert.equal(stale.error.code, 'network-unavailable');
  assert.equal(stale.apps.length, 2);
  assert.equal(stale.fetchedAt, 1_000);
  now += 1; fail = false;
  await controller.refresh();
  assert.equal(controller.getSnapshot().stale, false);

  controller.configure({ accountId: 'account-2', accountLabel: 'Other', appleAppIds: ['123456789'], googlePackages: [{ packageName: OTHER, authMode: 'vault' }] });
  assert.equal(controller.getSnapshot().apps.length, 0, 'new account/package scope starts empty');
  await controller.refresh();
  assert.equal(loadCount, 4);
  assert.equal(controller.getSnapshot().configuration.accountId, 'account-2');
  controller.dispose();
});

test('unified controller deduplicates concurrent loads and ignores a late response for a replaced configuration', async () => {
  const pending = [];
  let calls = 0;
  const controller = new UnifiedStoreController({
    now: () => 1_000,
    load: () => { calls += 1; const entry = deferred(); pending.push(entry); return entry.promise; },
  });
  controller.configure({ accountId: 'account-a', appleAppIds: ['1'], googlePackages: [APP] });
  const first = controller.refresh();
  const second = controller.refresh();
  await flush();
  assert.equal(calls, 1);
  pending[0].resolve(appleSource());
  await Promise.all([first, second]);
  assert.equal(controller.getSnapshot().apps.length, 2);

  controller.configure({ accountId: 'account-b', appleAppIds: ['2'], googlePackages: [OTHER] });
  const oldConfigRead = controller.refresh();
  await flush();
  controller.configure({ accountId: 'account-c', appleAppIds: ['3'], googlePackages: [APP] });
  pending[1].resolve(appleSource());
  await oldConfigRead;
  assert.equal(controller.getSnapshot().configuration.accountId, 'account-c');
  assert.equal(controller.getSnapshot().apps.length, 0, 'late account-b data is not shown under account-c');
  controller.dispose();
});

test('unified controller applies filters over actual normalized source and preserves overall KPIs', () => {
  const controller = new UnifiedStoreController();
  controller.configure({ accountId: 'account-1', accountLabel: 'Acme Stores', appleAppIds: ['123456789'], googlePackages: [APP] });
  controller.setSource(appleSource());
  assert.equal(controller.getSnapshot().apps.length, 2);
  controller.updateFilters({ provider: 'google', search: 'example app' });
  const view = controller.getSnapshot();
  assert.equal(view.apps.length, 1);
  assert.equal(view.reviews.length, 2);
  assert.equal(view.kpis.totalApps, 2, 'headline KPIs remain portfolio-wide');
  assert.equal(view.filters.provider, 'google');
  controller.resetFilters();
  assert.equal(controller.getSnapshot().filters.provider, 'all');
  controller.dispose();
});

test('components render real empty/error/stale data and approval UI without performing actions', async () => {
  const fake = controlledInvoke();
  const controller = new PlayController(fake.invoke, { now: () => 50_000, account: 'account-1', packages: [{ packageName: APP, authMode: 'adc' }], readEditConsent: true });
  const load = controller.refreshAll();
  await flush();
  fake.pending[0].reject({ code: 'rate-limited' });
  await load;
  const failedState = controller.getSnapshot();
  const retry = controller.refreshAll();
  await flush();
  fake.pending[1].resolve(snapshot());
  await retry;
  controller.startReply('r1');
  const prepare = controller.prepareReply(undefined, 'Thank you for the feedback.');
  await flush();
  fake.pending[2].resolve({ action: 'prepareReply', reviewId: 'r1', prepared: true, text: 'Thank you for the feedback.', editRisk: 'temporary-edit', warnings: ['The reply becomes public Store content.'] });
  await prepare;
  const playState = controller.getSnapshot();
  const refresh = controller.refreshAll({ force: true });
  await flush();
  fake.pending[3].reject({ code: 'network-unavailable' });
  await refresh;
  const staleState = controller.getSnapshot();

  const unifiedController = new UnifiedStoreController();
  unifiedController.configure({ accountId: 'account-1', accountLabel: 'Acme Stores', appleAppIds: ['123456789'], googlePackages: [APP] });
  unifiedController.setSource(appleSource());
  const unifiedState = unifiedController.getSnapshot();
  unifiedController.updateFilters({ search: 'no_matching_app' });
  const filtered = unifiedController.getSnapshot();
  unifiedController.setSource({});
  const empty = unifiedController.getSnapshot();

  const fixture = fileURLToPath(new URL('./helpers/workspace-jsx-loader.mjs', import.meta.url));
  const script = `
    import { readFileSync } from 'node:fs';
    import { createElement } from 'react';
    import { renderToStaticMarkup } from 'react-dom/server';
    import { GooglePlayDashboard } from './src/components/store-console/GooglePlayDashboard.tsx';
    import { UnifiedStorePortfolio, UnifiedReviewReplyApproval } from './src/components/store-console/UnifiedStorePortfolio.tsx';
    const payload = JSON.parse(readFileSync(0, 'utf8'));
    let calls = 0;
    const actions = {
      refresh: () => { calls += 1; }, selectPackage: () => { calls += 1; }, setAuthMode: () => { calls += 1; }, acknowledgeReadEditRisk: () => { calls += 1; },
      startReply: () => { calls += 1; }, setReplyText: () => { calls += 1; }, prepareReply: () => { calls += 1; },
      acknowledgeEditRisk: () => { calls += 1; }, submitReply: () => { calls += 1; }, cancelReply: () => { calls += 1; },
      updateFilters: () => { calls += 1; }, resetFilters: () => { calls += 1; },
    };
    const play = renderToStaticMarkup(createElement(GooglePlayDashboard, { state: payload.playState, actions,
      onNavigate: () => { calls += 1; }, onOpenConsole: () => { calls += 1; } }));
    const renderPlay = (state) => renderToStaticMarkup(createElement(GooglePlayDashboard, { state, actions }));
    const failed = renderPlay(payload.failedState);
    const stale = renderPlay(payload.staleState);
    const unified = renderToStaticMarkup(createElement(UnifiedStorePortfolio, { state: payload.unifiedState, actions,
      onOpenDetails: () => { calls += 1; }, onOpenBuild: () => { calls += 1; }, onOpenListing: () => { calls += 1; },
      onOpenAccounts: () => { calls += 1; }, onSubmitReviewReply: () => { calls += 1; } }));
    const renderPortfolio = (state) => renderToStaticMarkup(createElement(UnifiedStorePortfolio, { state, actions }));
    const filtered = renderPortfolio(payload.filtered);
    const empty = renderPortfolio(payload.empty);
    const googleReview = payload.unifiedState.reviews.find((review) => review.provider === 'google');
    const appleReview = payload.unifiedState.reviews.find((review) => review.provider === 'apple');
    const googleModal = renderToStaticMarkup(createElement(UnifiedReviewReplyApproval, {
      review: googleReview, text: 'Thanks', acknowledged: false, onTextChange: () => { calls += 1; },
      onAcknowledge: () => { calls += 1; }, onSubmit: () => { calls += 1; }, onCancel: () => { calls += 1; },
    }));
    const appleModal = renderToStaticMarkup(createElement(UnifiedReviewReplyApproval, {
      review: appleReview, text: 'Thanks', acknowledged: false, onTextChange: () => { calls += 1; },
      onAcknowledge: () => { calls += 1; }, onSubmit: () => { calls += 1; }, onCancel: () => { calls += 1; },
    }));
    process.stdout.write(JSON.stringify({ play, failed, stale, unified, filtered, empty, googleModal, appleModal, calls }));
  `;
  const result = spawnSync(process.execPath, ['--import', fixture, '--input-type=module', '--eval', script], {
    cwd: fileURLToPath(new URL('../', import.meta.url)), input: JSON.stringify({ playState, failedState, staleState, unifiedState, filtered, empty }), encoding: 'utf8', timeout: 20_000, maxBuffer: 4 * 1024 * 1024,
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
  const rendered = JSON.parse(result.stdout.trim());
  assert.equal(rendered.calls, 0, 'SSR must not click or invoke any action');

  assert.match(rendered.play, /Release tracks/);
  assert.match(rendered.play, /25% rollout/);
  assert.match(rendered.play, /Listings/);
  assert.match(rendered.play, /Vitals/);
  assert.match(rendered.play, /Monetization/);
  assert.match(rendered.play, /Limitations and console links/);
  assert.match(rendered.play, /EXPLICIT REVIEW REPLY APPROVAL/);
  assert.match(rendered.play, /I understand that reading Play publisher data opens a temporary Google Play edit/);
  assert.match(rendered.play, /I understand the snapshot read used a temporary, never-committed Google Play edit/);
  assert.match(rendered.play, /Submit approved reply/);
  assert.match(rendered.failed, /role="alert"/);
  assert.match(rendered.failed, /The Play snapshot could not be read/);
  assert.match(rendered.failed, /Google Play limited the request/);
  assert.match(rendered.stale, /stale after a failed refresh/);
  assert.match(rendered.stale, /25% rollout/);
  assert.match(rendered.play, /com\.example\.app/);

  assert.match(rendered.filtered, /Showing 0 of 2 apps/);
  assert.match(rendered.filtered, /No apps match your current filters/);
  assert.doesNotMatch(rendered.filtered, /No app records were returned|configure its apps/);
  assert.match(rendered.empty, /Showing 0 of 0 apps/);
  assert.match(rendered.empty, /No app records were returned/);
  assert.doesNotMatch(rendered.empty, /No apps match your current filters/);
  assert.match(rendered.unified, /APP STORE \+ GOOGLE PLAY/);
  assert.match(rendered.unified, /App Store/);
  assert.match(rendered.unified, /Google Play/);
  assert.match(rendered.unified, /Warnings &amp; tasks/);
  assert.match(rendered.unified, /Reviews from both providers/);
  assert.match(rendered.unified, /Approve reply/);
  assert.match(rendered.unified, /Details/);
  assert.match(rendered.unified, /Build/);
  assert.match(rendered.unified, /Listing/);
  assert.match(rendered.unified, /Accounts/);
  assert.match(rendered.unified, /Android/);
  assert.match(rendered.unified, /iOS/);

  assert.match(rendered.googleModal, /temporary, never-committed Google Play edit/);
  assert.match(rendered.googleModal, /I understand the snapshot read used a temporary, never-committed Google Play edit/);
  assert.match(rendered.googleModal, /Submit approved reply/);
  assert.match(rendered.appleModal, /App Store Connect response/);
  assert.match(rendered.appleModal, /I understand that submitting publishes this exact reply publicly to the App Store/);
  assert.match(rendered.appleModal, /Submit approved reply/);

  controller.dispose();
  unifiedController.dispose();
});

test('Play validates unmodified links and identifiers before snapshot projection', () => {
  const valid = 'https://example.com/image';
  const invalid = ['https:example.com', '//example.com', 'file:///a', 'data:text/plain,x',
    'javascript:void(0)', 'https://example.com/a\0b', 'https://example.com/a\nb',
    'https://user@example.com/image'];
  const parsed = parsePlayDashboardSnapshot({
    packageName: APP, listings: [{ language: 'en', video: invalid[0] }],
    images: [{ language: 'en', urls: [...invalid, valid] }],
  });
  assert.equal(parsed.listings[0].video, null);
  assert.deepEqual(parsed.images[0].urls, [valid]);
  assert.equal(playConsoleUrl(APP, 'overview', { app: 'https://play.google.com/console/a\rb' }),
    'https://play.google.com/console/developers');
  assert.equal(parsePlayDashboardSnapshot({ packageName: 'com.ex\0ample.app' }), null);
  assert.equal(parsePlayReplyResult({ reviewId: 'r1', action: 'snapshot' }, 'submitReply'), null);
  assert.equal(parsePlayReplyResult({ ok: false, reviewId: 'r1', replyText: 'sample' }, 'submitReply'), null);
});

test('Play bounds injected DTOs and rejects non-data fields before reading them', () => {
  let reads = 0;
  const listings = { get en() { reads++; return {}; } };
  for (const field of [listings, JSON.parse('{"__proto__":{}}'), { constructor: 'field' },
    { accessToken: 'sample' }, '-----BEGIN PRIVATE KEY-----', Infinity, NaN,
    Array(200001), 'x'.repeat(8 * 1024 * 1024 + 1)]) {
    assert.equal(parsePlayDashboardSnapshot({ packageName: APP, listings: field }), null);
  }
  assert.equal(reads, 0);
});

test('unrecognized status, failure and capability values cannot supply UI state or mutation capability', () => {
  const data = parsePlayDashboardSnapshot(snapshot(APP, {
    tracks: [{ track: 'internal', releases: [{ name: '1.0', status: 'constructor' }] }],
    capabilities: { entries: [{ id: 'console.links', supported: true }] },
    details: { error: { code: 'constructor', message: 'opaque-diagnostic-marker' } },
  }));
  assert.equal(data.tracks[0].releases[0].status, 'unknown');
  assert.equal(data.details.error.code, 'play-unknown');
  assert.doesNotMatch(data.details.error.message, /opaque-diagnostic-marker/);
  assert.equal(data.capabilities.submitReply, false);
  assert.equal(data.capabilities.prepareReply, false);
  assert.equal(normalizeUnifiedStore({ appleApps: [{ id: '42', status: 'constructor' }] }).apps[0].status, 'unknown');
});

test('late portfolio refresh cannot return another account’s data to its caller', async () => {
  const { promise, resolve } = Promise.withResolvers();
  const controller = new UnifiedStoreController({ configuration: { accountId: 'first' }, load: () => promise });
  const pending = controller.refresh();
  controller.configure({ accountId: 'second' });
  resolve({ appleApps: [{ id: '42' }] });
  assert.equal(await pending, null);
  assert.deepEqual(controller.getSnapshot().apps, []);
  controller.setSource({ appleApps: [{ id: '123' }] });
  controller.dispose();
  assert.deepEqual(controller.getSnapshot().apps, []);
  assert.equal(controller.getSnapshot().configuration, null);
});
