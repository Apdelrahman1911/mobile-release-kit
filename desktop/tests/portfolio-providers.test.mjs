// End-to-end portfolio loader contracts with wire-shaped App Store Connect
// records and the real Google Play controller. No native command, network
// request, credential or Store mutation is used by these tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PORTFOLIO_DEFAULT_TTL_MS, appleReviewReplyState, appleStoreStatus, createPortfolioLoader,
  createUnifiedStorePortfolioLoader,
} from '../src/storeConsole/portfolioProviders.ts';
import { PlayDashboardController } from '../src/storeConsole/playController.ts';
import { UnifiedStoreController } from '../src/storeConsole/unifiedStore.ts';
import { portfolioStatus, statusTone } from '../src/components/store-console/appleStoreDashboardHelpers.ts';

const APPLE_A = '111';
const APPLE_B = '222';
const PACKAGE_ONE = 'com.example.one';
const PACKAGE_TWO = 'com.example.two';

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

function context(accountId = 'acme', appleAppIds = [], googlePackages = []) {
  return {
    account: { id: accountId, label: accountId === 'acme' ? 'Acme Stores' : accountId },
    appleAppIds,
    googlePackages,
  };
}

function appleSuccess(items, extra = {}) {
  return {
    status: items.length > 0 ? 'success' : 'empty',
    items,
    hasMore: false,
    total: items.length,
    error: null,
    updatedAt: 1_000,
    stale: false,
    ...extra,
  };
}

function appleFailure(code, message) {
  return {
    status: 'error', items: [], hasMore: false, total: 0,
    error: { code, message }, updatedAt: null, stale: false,
  };
}

function appleHarness(handler) {
  let current = handler;
  const calls = [];
  const controller = {
    async load(operation, args = {}, options = {}) {
      calls.push({ operation, args: { ...args }, options: { ...options } });
      const result = await current(operation, args, options);
      if (result instanceof Error) throw result;
      return result;
    },
  };
  return {
    controller,
    calls,
    setHandler(next) { current = next; },
  };
}

// These rows mirror the flat App Store Connect dashboard output the Apple
// worker validates: relationships are already flattened and states stay Apple's
// own strings until this loader maps them into the portfolio statuses.
const APPS = [
  {
    id: APPLE_A, name: 'Northwind', bundleId: 'com.example.northwind', sku: 'NW-1',
    versionString: '3.2.0', latestBuildVersion: '42', appStoreState: 'READY_FOR_SALE',
    liveVersionId: '9001', iconUrl: 'https://is1-ssl.mzstatic.com/image/thumb/icon.png/128x128.png',
  },
  {
    id: APPLE_B, name: 'Southwind', bundleId: 'com.example.southwind', sku: 'SW-1',
    versionString: '1.0.0', latestBuildVersion: '7', appStoreState: 'PROCESSING_FOR_APP_STORE',
  },
];

const VERSIONS = {
  [APPLE_A]: [{
    id: '9001', versionString: '3.2.0', appVersionState: 'READY_FOR_SALE',
    platform: 'IOS', appId: APPLE_A, createdDate: '2026-01-02T10:00:00Z',
  }],
  [APPLE_B]: [{
    id: '9002', versionString: '1.0.0', appVersionState: 'WAITING_FOR_REVIEW',
    platform: 'IOS', appId: APPLE_B, createdDate: '2026-02-02T10:00:00Z',
  }],
};

const BUILDS = {
  [APPLE_A]: [{
    id: 'build-1', version: '42', processingState: 'VALID', expired: false,
    uploadedDate: '2026-01-04T10:00:00Z', preReleaseVersionString: '3.2.0',
    betaDetail: { internalBuildState: 'IN_BETA_TESTING', externalBuildState: 'READY_FOR_BETA_SUBMISSION' },
    review: { id: 'review-1', betaReviewState: 'WAITING_FOR_REVIEW', submittedDate: '2026-01-05T10:00:00Z' },
    warnings: [],
  }],
  [APPLE_B]: [{
    id: 'build-7', version: '7', processingState: 'INVALID', expired: true,
    uploadedDate: '2026-02-04T10:00:00Z', preReleaseVersionString: '1.0.0',
    betaDetail: { internalBuildState: 'MISSING_EXPORT_COMPLIANCE', externalBuildState: 'BETA_REJECTED' },
    review: { id: 'review-7', betaReviewState: 'REJECTED' },
    warnings: [{ code: 'processingState', message: 'INVALID' }],
  }],
};

const BETA_GROUPS = {
  [APPLE_A]: [{ id: 'group-1', name: 'Internal Testers', testerCount: 2, appId: APPLE_A }],
  [APPLE_B]: [{ id: 'group-2', name: 'External Testers', testerCount: 4, appId: APPLE_B }],
};

const TESTERS = {
  'group-1': [
    { id: 'tester-1', email: 'ada@example.com', state: 'ACCEPTED', appIds: [APPLE_A], groupIds: ['group-1'] },
    { id: 'tester-2', email: 'grace@example.com', state: 'ACCEPTED', appIds: [APPLE_A], groupIds: ['group-1'] },
  ],
  'group-2': [
    { id: 'tester-3', email: 'linus@example.com', state: 'INVITED', appIds: [APPLE_B], groupIds: ['group-2'] },
  ],
};

const REVIEWS = {
  [APPLE_A]: [
    {
      id: '5001', rating: 5, title: 'Great app', body: 'Love the clean flow',
      reviewerNickname: 'ada', createdDate: '2026-01-03T10:00:00Z', territory: 'USA',
      responseId: '7001', responseBody: 'Thank you', responseState: 'PUBLISHED',
    },
    {
      id: '5002', rating: 2, title: 'Needs work', body: 'It crashed once',
      reviewerNickname: 'grace', createdDate: '2026-01-05T10:00:00Z', territory: 'GBR',
    },
    {
      id: '5003', rating: 3, title: 'Pending response', body: 'Almost there',
      reviewerNickname: 'linus', createdDate: '2026-01-04T10:00:00Z', territory: 'DEU',
      responseId: '7003', responseBody: 'We are looking into it', responseState: 'PENDING_PUBLISH',
    },
    {
      id: '5004', rating: 1, title: 'Other app', body: 'Not this app',
      reviewerNickname: 'wrong', createdDate: '2026-01-06T10:00:00Z', appId: '999',
    },
  ],
  [APPLE_B]: [{
    id: '5005', rating: 4, title: 'Solid', body: 'Works well',
    reviewerNickname: 'south', createdDate: '2026-02-06T10:00:00Z', territory: 'USA',
  }],
};

function appleHandler(operation, args) {
  switch (operation) {
    case 'apps': return appleSuccess(APPS);
    case 'versions': return appleSuccess(VERSIONS[args.appId] ?? []);
    case 'builds': return appleSuccess(BUILDS[args.appId] ?? []);
    case 'betaGroups': return appleSuccess(BETA_GROUPS[args.appId] ?? []);
    case 'testers': return appleSuccess(TESTERS[args.groupId] ?? []);
    case 'reviews': return appleSuccess(REVIEWS[args.appId] ?? [], { hasMore: args.appId === APPLE_A });
    default: return appleSuccess([]);
  }
}

function playSnapshot(packageName, overrides = {}) {
  return {
    packageName,
    details: {
      packageName, available: true, title: overrides.title ?? 'Example Play App',
      developerName: 'Example Studio', defaultLanguage: 'en-US', category: 'Productivity',
      status: 'published', iconUrl: null, websiteUrl: null, privacyPolicyUrl: null,
    },
    tracks: [{ track: 'production', title: 'Production', releases: [{
      name: '1.4.0', versionCodes: [14], status: 'completed', userFraction: null,
      releaseNotes: [], countryTargeting: [], includeRestOfWorld: null, haltedReason: null,
    }] }],
    bundles: [{ versionCode: 14, versionName: '1.4.0', sizeBytes: 1024, sha256: null, status: 'completed' }],
    apks: [],
    listings: [{ language: 'en-US', title: overrides.title ?? 'Example Play App', shortDescription: 'Short', fullDescription: 'Full', video: null }],
    images: [], countries: [], testers: [],
    reviews: [{
      reviewId: `${packageName}-review`, authorName: 'Ada', rating: 5, text: 'Great app',
      language: 'en-US', device: 'Pixel', appVersionCode: 14, appVersionName: '1.4.0',
      submittedAt: '2026-11-01T10:00:00Z', updatedAt: '2026-11-01T10:00:00Z', reply: null,
    }],
    reviewSummary: {
      available: true, error: null, total: 1, answered: 0, unanswered: 1,
      averageRating: 5, ratingCounts: { 1: 0, 2: 0, 3: 0, 4: 0, 5: 1 },
    },
    products: [], subscriptions: [],
    vitals: { period: null, metrics: [] },
    anomalies: [], errorIssues: [], warnings: [],
    capabilities: { snapshot: true, prepareReply: false, submitReply: false },
    ...overrides,
  };
}

function playHarness({
  accountId = 'acme',
  packageNames = [PACKAGE_ONE],
  readEditConsent = false,
  handler = async (packageName) => ({
    packageName, fromCache: false, snapshot: playSnapshot(packageName), error: null,
  }),
} = {}) {
  const calls = [];
  const state = {
    account: { id: accountId, label: accountId },
    packages: packageNames.map((packageName) => ({
      packageName, authMode: 'adc', label: packageName, snapshot: null, fetchedAt: null,
      loading: false, stale: false, error: null,
    })),
    readEditConsent,
  };
  let currentHandler = handler;
  const controller = {
    getSnapshot() {
      return {
        account: { ...state.account },
        packages: state.packages.map((entry) => ({ ...entry })),
        readEditConsent: state.readEditConsent,
        refreshing: false,
        selectedPackageName: state.packages[0]?.packageName ?? null,
        configurationIssues: [], loading: false, reply: null,
      };
    },
    async refresh(packageName, options = {}) {
      calls.push({ packageName, options: { ...options } });
      const result = await currentHandler(packageName, options);
      return Array.isArray(result) ? result : [result];
    },
    setReadEditConsent(acknowledged) {
      state.readEditConsent = acknowledged === true;
    },
  };
  return {
    controller,
    calls,
    state,
    setHandler(next) { currentHandler = next; },
  };
}

test('portfolio factory exports a callable UnifiedStoreLoader with scoped refresh controls', async () => {
  assert.equal(typeof createPortfolioLoader, 'function');
  assert.equal(createUnifiedStorePortfolioLoader, createPortfolioLoader);
  assert.equal(PORTFOLIO_DEFAULT_TTL_MS, 5 * 60_000);
  const loader = createPortfolioLoader();
  assert.equal(typeof loader, 'function');
  assert.equal(typeof loader.setRefreshScope, 'function');
  assert.equal(typeof loader.clearCaches, 'function');
  assert.equal(typeof loader.lastOutcome, 'function');
  const source = await loader(context());
  assert.deepEqual(source.account, { id: 'acme', label: 'Acme Stores' });
  assert.equal(loader.lastOutcome()?.accountId, 'acme');
});

test('Apple reads apps, versions, builds, TestFlight groups/testers and reviews with real wire states', async () => {
  const apple = appleHarness(appleHandler);
  const loader = createPortfolioLoader({ apple: apple.controller, now: () => 10_000 });
  const source = await loader(context('acme', [APPLE_A, APPLE_B]));

  const apps = new Map(source.apple.apps.map((app) => [app.appId, app]));
  assert.equal(apps.size, 2);
  assert.equal(apps.get(APPLE_A).status, 'live');
  assert.equal(apps.get(APPLE_A).version, '3.2.0');
  assert.equal(apps.get(APPLE_A).build, '42');
  assert.equal(apps.get(APPLE_A).reviewCount, 3);
  assert.equal(apps.get(APPLE_A).unansweredReviews, 1);
  assert.equal(apps.get(APPLE_A).rating, 3.33);
  assert.equal(apps.get(APPLE_A).testFlightGroupCount, 1);
  assert.equal(apps.get(APPLE_A).testFlightTesterCount, 2);
  assert.ok(apps.get(APPLE_A).warnings.some((warning) => /paginated/.test(warning)));

  assert.equal(apps.get(APPLE_B).status, 'in-review');
  assert.equal(apps.get(APPLE_B).version, '1.0.0');
  assert.ok(apps.get(APPLE_B).warnings.some((warning) => /INVALID|expired|REJECTED|export compliance/i.test(warning)));
  assert.ok(apps.get(APPLE_B).issues.some((issue) => issue.severity === 'critical'));

  assert.equal(source.apple.reviews.length, 4);
  assert.ok(source.apple.reviews.every((review) => review.appId === APPLE_A || review.appId === APPLE_B));
  assert.equal(source.apple.reviews.some((review) => review.reviewId === '5004'), false);
  const published = source.apple.reviews.find((review) => review.reviewId === '5001');
  const pending = source.apple.reviews.find((review) => review.reviewId === '5003');
  assert.equal(published.appId, APPLE_A);
  assert.equal(published.response.state, 'replied');
  assert.equal(pending.response.state, 'pending');

  const operations = apple.calls.map((call) => call.operation);
  for (const operation of ['apps', 'versions', 'builds', 'betaGroups', 'testers', 'reviews']) {
    assert.ok(operations.includes(operation), `expected a ${operation} read`);
  }
  const testerCall = apple.calls.find((call) => call.operation === 'testers');
  assert.deepEqual(testerCall.args, { appId: APPLE_A, groupId: 'group-1' });
  assert.equal(testerCall.options.maxPages, 1);
});

test('an AscController-shaped selection is managed and restored around app-scoped reads', async () => {
  let selected = APPLE_B;
  const selections = [];
  const calls = [];
  const controller = {
    async load(operation, args = {}, options = {}) {
      calls.push({ operation, args, options });
      if (operation !== 'apps' && args.appId !== selected) {
        throw { code: 'wrong-app', message: 'The selected app changed before this read could start.' };
      }
      return appleHandler(operation, args);
    },
    selectedAppId() { return selected; },
    selectApp(appId) {
      selections.push(appId);
      selected = appId;
    },
  };
  const loader = createPortfolioLoader({ apple: controller, now: () => 15_000 });
  const source = await loader(context('acme', [APPLE_A, APPLE_B]));
  assert.equal(source.apple.apps.length, 2);
  assert.ok(selections.includes(APPLE_A));
  assert.ok(selections.includes(APPLE_B));
  assert.equal(selected, APPLE_B, 'the visible selection is restored when the loader changed it');
  assert.equal(calls.some((call) => call.operation === 'reviews' && call.args.appId === APPLE_A), true);
  assert.equal(calls.some((call) => call.operation === 'reviews' && call.args.appId === APPLE_B), true);
});

test('Apple state mapping covers real version and response states', () => {
  assert.equal(appleStoreStatus('READY_FOR_SALE'), 'live');
  assert.equal(appleStoreStatus('WAITING_FOR_REVIEW'), 'in-review');
  assert.equal(appleStoreStatus('PENDING_DEVELOPER_RELEASE'), 'pending-release');
  assert.equal(appleStoreStatus('PROCESSING_FOR_APP_STORE'), 'processing');
  assert.equal(appleStoreStatus('METADATA_REJECTED'), 'rejected');
  assert.equal(appleStoreStatus('PREPARE_FOR_SUBMISSION'), 'draft');
  assert.equal(appleStoreStatus('SOMETHING_NEW'), 'unknown');
  assert.equal(appleReviewReplyState('PUBLISHED'), 'replied');
  assert.equal(appleReviewReplyState('PENDING_PUBLISH'), 'pending');
  assert.equal(appleReviewReplyState('SOMETHING_ELSE'), 'unknown');
});

test('constructor and a false grant never enable Play edits; a later visible grant does', async () => {
  let clock = 5_000;
  const invocations = [];
  const controller = new PlayDashboardController({
    invoke: async (command, payload) => {
      invocations.push({ command, payload });
      return playSnapshot(payload.request.packageName);
    },
    now: () => clock,
    account: { id: 'acme', label: 'Acme Stores' },
    packages: [{ packageName: PACKAGE_ONE, authMode: 'adc' }],
  });

  const never = createPortfolioLoader({ play: controller, now: () => clock });
  await never(context('acme', [], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]));
  assert.equal(invocations.length, 0);
  assert.equal(controller.getSnapshot().readEditConsent, false);

  let granted = false;
  const gated = createPortfolioLoader({
    play: controller,
    now: () => clock,
    playTtlMs: 60_000,
    editConsent: { granted: () => granted },
  });
  assert.equal(controller.getSnapshot().readEditConsent, false, 'constructing the loader must not grant consent');

  const before = await gated(context('acme', [], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]));
  assert.equal(invocations.length, 0);
  assert.equal(before.google.snapshots.length, 0);
  assert.match(before.warnings.join(' '), /temporary-edit acknowledgement/);

  granted = true;
  const after = await gated(context('acme', [], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]));
  assert.equal(controller.getSnapshot().readEditConsent, true);
  assert.equal(invocations.length, 1);
  assert.equal(invocations[0].command, 'play_dashboard');
  assert.equal(after.google.snapshots.length, 1);
  assert.equal(after.google.snapshots[0].packageName, PACKAGE_ONE);

  clock += 1_000;
  await gated(context('acme', [], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]));
  assert.equal(invocations.length, 1, 'TTL reuse does not send another Play read');
});

test('TTL is scoped per account/provider/package and a scoped force refreshes only the selected package', async () => {
  let clock = 20_000;
  const play = playHarness({ packageNames: [PACKAGE_ONE, PACKAGE_TWO] });
  const loader = createPortfolioLoader({
    play: play.controller,
    now: () => clock,
    playTtlMs: 1_000,
    editConsent: { granted: () => true },
  });
  const ctx = context('acme', [], [
    { packageName: PACKAGE_ONE, authMode: 'adc' },
    { packageName: PACKAGE_TWO, authMode: 'adc' },
  ]);

  const first = await loader(ctx);
  assert.equal(first.google.snapshots.length, 2);
  assert.equal(play.calls.length, 2, 'two configured packages are read once');

  clock += 500;
  await loader(ctx);
  assert.equal(play.calls.length, 2, 'fresh package snapshots are reused');

  clock += 600;
  await loader(ctx);
  assert.equal(play.calls.length, 4, 'both package entries refresh after their own TTL');

  loader.setRefreshScope({ providers: ['google'], packageNames: [PACKAGE_TWO], force: true });
  const scoped = await loader(ctx);
  assert.equal(play.calls.length, 5, 'only the scoped package was forced');
  assert.equal(play.calls.at(-1).packageName, PACKAGE_TWO);
  assert.equal(scoped.google.snapshots.length, 2, 'unscoped cached data remains visible');
  assert.equal(loader.lastOutcome().google.reads, 1, 'the scoped load sent one package read');
  assert.equal(loader.lastOutcome().google.cacheHits, 1, 'the unscoped package came from cache');
});

test('concurrent loads share one in-flight package read and Play snapshots never overlap', async () => {
  let active = 0;
  let maxActive = 0;
  let releaseFirst;
  let firstStarted;
  const firstEntered = new Promise((resolve) => { firstStarted = resolve; });
  const firstGate = new Promise((resolve) => { releaseFirst = resolve; });
  const play = playHarness({
    packageNames: [PACKAGE_ONE, PACKAGE_TWO],
    handler: async (packageName) => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      if (packageName === PACKAGE_ONE) {
        firstStarted();
        await firstGate;
      } else {
        await Promise.resolve();
      }
      active -= 1;
      return { packageName, fromCache: false, snapshot: playSnapshot(packageName), error: null };
    },
  });
  const loader = createPortfolioLoader({
    play: play.controller,
    now: () => 30_000,
    editConsent: { granted: () => true },
  });
  const ctx = context('acme', [], [
    { packageName: PACKAGE_ONE, authMode: 'adc' },
    { packageName: PACKAGE_TWO, authMode: 'adc' },
  ]);
  const leftPromise = loader(ctx);
  await firstEntered;
  const rightPromise = loader(ctx);
  releaseFirst();
  const [left, right] = await Promise.all([leftPromise, rightPromise]);
  assert.equal(left.google.snapshots.length, 2);
  assert.equal(right.google.snapshots.length, 2);
  assert.equal(play.calls.length, 2, 'deduplicated across concurrent loads');
  assert.equal(maxActive, 1, 'serialized for a bridge with one temporary-edit slot');
});

test('portfolio warnings and task identifiers expose only local provider diagnostics', async () => {
  const marker = 'xg783yvb2';
  const apple = appleHarness(() => { throw Object.assign(new Error(marker), { code: marker }); });
  const play = playHarness({ handler: () => { throw { code: 'network-unavailable', message: marker }; } });
  const loader = createPortfolioLoader({ apple: apple.controller, play: play.controller, editConsent: () => true });
  const source = await loader(context('acme', [APPLE_A], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]));
  assert.equal(source.tasks.length, 2);
  assert.ok(source.tasks.some(task => task.detail === 'The provider read did not complete.'));
  assert.ok(source.tasks.some(task => task.detail === 'The provider could not be reached.'));
  assert.equal(JSON.stringify(source).includes(marker), false);
});

test('first-load partial failure returns the healthy provider and an explicit critical task', async () => {
  const apple = appleHarness(() => appleFailure('network-unavailable', 'App Store Connect is offline.'));
  const play = playHarness();
  const loader = createPortfolioLoader({
    apple: apple.controller,
    play: play.controller,
    now: () => 40_000,
    editConsent: { granted: () => true },
  });
  const source = await loader(context('acme', [APPLE_A], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]));
  assert.equal(source.apple.apps.length, 0);
  assert.equal(source.google.snapshots.length, 1);
  assert.match(source.warnings.join(' '), /Apple app list/);
  assert.ok(source.tasks.some((task) => task.severity === 'critical' && /Apple app list/.test(task.title)));
});

test('a failed Apple refresh keeps the previous version and marks it stale', async () => {
  let clock = 50_000;
  let failVersions = false;
  const apple = appleHarness((operation, args) => {
    if (operation === 'versions' && failVersions && args.appId === APPLE_A) {
      return appleFailure('network-unavailable', 'The version read failed.');
    }
    return appleHandler(operation, args);
  });
  const loader = createPortfolioLoader({ apple: apple.controller, now: () => clock, appleTtlMs: 1_000 });
  const ctx = context('acme', [APPLE_A]);
  const first = await loader(ctx);
  assert.equal(first.apple.apps[0].version, '3.2.0');

  clock += 2_000;
  failVersions = true;
  loader.setRefreshScope({ providers: ['apple'], appleAppIds: [APPLE_A], force: true });
  const second = await loader(ctx);
  assert.equal(second.apple.apps[0].version, '3.2.0', 'the last successful version remains visible');
  assert.ok(second.apple.apps[0].warnings.some((warning) => /Showing the last successful read/.test(warning)));
  assert.ok(second.apple.apps[0].tasks.some((task) => task.severity === 'warning' && /versions/.test(task.title)));
});

test('a failed Play refresh keeps the previous snapshot and marks it stale', async () => {
  let clock = 60_000;
  const play = playHarness();
  const loader = createPortfolioLoader({
    play: play.controller,
    now: () => clock,
    playTtlMs: 1_000,
    editConsent: { granted: () => true },
  });
  const ctx = context('acme', [], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]);
  const first = await loader(ctx);
  assert.equal(first.google.snapshots.length, 1);

  clock += 2_000;
  play.setHandler(async () => {
    throw { code: 'network-unavailable', message: 'The Play read failed.', retryable: true };
  });
  loader.setRefreshScope({ providers: ['google'], packageNames: [PACKAGE_ONE], force: true });
  const second = await loader(ctx);
  assert.equal(second.google.snapshots.length, 1);
  assert.equal(second.google.snapshots[0].packageName, PACKAGE_ONE);
  assert.match(second.warnings.join(' '), /Showing the last successful snapshot/);
  assert.ok(second.tasks.some((task) => task.severity === 'warning' && /could not be refreshed/.test(task.title)));
});

test('account switches keep credentials and caches isolated', async () => {
  const appleA = appleHarness(appleHandler);
  const appleB = appleHarness((operation, args) => {
    if (operation === 'apps') {
      return appleSuccess([{
        id: APPLE_B, name: 'Southwind', bundleId: 'com.example.southwind',
        versionString: '1.0.0', appStoreState: 'IN_REVIEW', liveVersionId: '9002',
      }]);
    }
    return appleHandler(operation, args);
  });
  const playA = playHarness({ accountId: 'acct-a', packageNames: [PACKAGE_ONE] });
  const playB = playHarness({ accountId: 'acct-b', packageNames: [PACKAGE_TWO] });
  const loader = createPortfolioLoader({
    apple: (ctx) => ctx.account.id === 'acct-a' ? appleA.controller : appleB.controller,
    play: (ctx) => ctx.account.id === 'acct-a' ? playA.controller : playB.controller,
    now: () => 70_000,
    editConsent: { granted: () => true },
  });
  const ctxA = context('acct-a', [APPLE_A], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]);
  const ctxB = context('acct-b', [APPLE_B], [{ packageName: PACKAGE_TWO, authMode: 'adc' }]);

  const a = await loader(ctxA);
  const b = await loader(ctxB);
  assert.deepEqual(a.apple.apps.map((app) => app.appId), [APPLE_A]);
  assert.deepEqual(b.apple.apps.map((app) => app.appId), [APPLE_B]);
  assert.deepEqual(a.google.snapshots.map((snapshot) => snapshot.packageName), [PACKAGE_ONE]);
  assert.deepEqual(b.google.snapshots.map((snapshot) => snapshot.packageName), [PACKAGE_TWO]);
  assert.equal(appleA.calls.some((call) => call.args.appId === APPLE_B), false);
  assert.equal(appleB.calls.some((call) => call.args.appId === APPLE_A), false);

  const callsA = appleA.calls.length;
  const callsB = appleB.calls.length;
  const playCallsA = playA.calls.length;
  const playCallsB = playB.calls.length;
  await loader(ctxA);
  await loader(ctxB);
  assert.equal(appleA.calls.length, callsA, 'account A cache is reused');
  assert.equal(appleB.calls.length, callsB, 'account B cache is reused');
  assert.equal(playA.calls.length, playCallsA);
  assert.equal(playB.calls.length, playCallsB);
});

test('a direct Play controller for another account is refused without crossing data', async () => {
  const play = playHarness({ accountId: 'acct-a', packageNames: [PACKAGE_ONE] });
  const loader = createPortfolioLoader({
    play: play.controller,
    now: () => 80_000,
    editConsent: { granted: () => true },
  });
  const source = await loader(context('acct-b', [], [{ packageName: PACKAGE_ONE, authMode: 'adc' }]));
  assert.equal(source.google.snapshots.length, 0);
  assert.equal(play.calls.length, 0);
  assert.match(source.warnings.join(' '), /bound to account acct-a/);
});

test('a direct Apple controller binds to the first account instead of crossing caches', async () => {
  const apple = appleHarness(appleHandler);
  const loader = createPortfolioLoader({ apple: apple.controller, now: () => 90_000 });
  const first = await loader(context('acct-a', [APPLE_A]));
  assert.equal(first.apple.apps.length, 1);
  const second = await loader(context('acct-b', [APPLE_B]));
  assert.equal(second.apple.apps.length, 0);
  assert.match(second.warnings.join(' '), /bound to another account/);
});

test('the factory plugs into UnifiedStoreController and normalizes actual provider records', async () => {
  const apple = appleHarness(appleHandler);
  const play = playHarness();
  const loader = createPortfolioLoader({
    apple: apple.controller,
    play: play.controller,
    now: () => 100_000,
    editConsent: { granted: () => true },
  });
  const controller = new UnifiedStoreController({ load: loader, now: () => 100_000 });
  controller.configure({
    accountId: 'acme',
    accountLabel: 'Acme Stores',
    appleAppIds: [APPLE_A],
    googlePackages: [{ packageName: PACKAGE_ONE, authMode: 'adc' }],
  });
  const normalized = await controller.refresh();
  const view = controller.getSnapshot();
  assert.ok(normalized);
  assert.equal(view.apps.length, 2);
  assert.deepEqual(view.apps.map((app) => app.key).sort(), [`apple:${APPLE_A}`, `google:${PACKAGE_ONE}`].sort());
  assert.equal(view.apps.find((app) => app.provider === 'apple').status, 'live');
  assert.equal(view.apps.find((app) => app.provider === 'google').status, 'live');
  assert.equal(view.reviews.length, 4);
  assert.equal(view.loading, false);
  assert.equal(view.stale, false);
});

test('invalid or unscoped package entries are skipped without inventing records', async () => {
  const play = playHarness({ packageNames: [PACKAGE_ONE] });
  const loader = createPortfolioLoader({
    play: play.controller,
    now: () => 110_000,
    editConsent: { granted: () => true },
  });
  const source = await loader(context('acme', [], [
    { packageName: 'not a package', authMode: 'adc' },
    { packageName: PACKAGE_TWO, authMode: 'adc' },
  ]));
  assert.equal(source.google.snapshots.length, 0);
  assert.match(source.warnings.join(' '), /invalid/);
  assert.match(source.warnings.join(' '), /not configured/);
  assert.equal(play.calls.length, 0);
});

test('Apple portfolio status helper stays neutral when no app or version is loaded', () => {
  assert.equal(portfolioStatus(null, []), 'No app selected');
  assert.equal(statusTone(portfolioStatus(null, [])), 'neutral');
  assert.equal(portfolioStatus({ id: '1' }, []), 'Not loaded');
  assert.equal(statusTone(portfolioStatus({ id: '1' }, [])), 'neutral');
  assert.equal(portfolioStatus({ id: '1', appStoreState: 'READY_FOR_SALE' }, []), 'Ready for sale');
  assert.equal(statusTone(portfolioStatus({ id: '1', appStoreState: 'READY_FOR_SALE' }, [])), 'positive');
});
