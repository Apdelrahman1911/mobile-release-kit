// Bounded DTO/controller/helper tests plus a server-rendered JSX smoke test.
// No Tauri runtime, real account, network, filesystem Store read or mutation.
import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { fileURLToPath } from 'node:url';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';
import { AscController } from '../src/storeConsole/ascController.ts';
import {
  ASC_DEFAULT_MAX_PAGES,
  ASC_MAX_BODY_LENGTH,
  ASC_MAX_PAGES,
  ASC_MAX_RESPONSE_ITEMS,
  ascCacheKey,
  ascConsoleLinks,
  ascError,
  ascErrorFrom,
  ascPublicAppStoreUrl,
  ascRequest,
  encodeAscInvokeBody,
  normalizeAscArgs,
  parseAscResponse,
  parseAscDashboardResponse,
  safeAscUrl,
} from '../src/storeConsole/ascProtocol.ts';
import { ASC_OPERATIONS, ASC_TABS, ASC_TAB_LABELS } from '../src/storeConsole/ascTypes.ts';
import {
  DEFAULT_ASC_REVIEW_FILTERS,
  appName,
  availabilityCoverage,
  availableTerritoryCodes,
  buildBetaReview,
  buildNotes,
  buildNotesCount,
  buildWarnings,
  detailFields,
  filterAndSortReviews,
  humanizeField,
  humanizeState,
  statusTone,
  mediaImages,
  mediaPreviews,
  metricRows,
  portfolioStatus,
  priceRows,
  pricingCoverage,
  reviewAnswered,
  reviewDistribution,
  reviewResponseId,
  reviewStatistics,
  safeLinks,
  stringList,
  territoryRows,
  versionLabel,
} from '../src/components/store-console/appleStoreDashboardHelpers.ts';

// JSX is outside the plain TypeScript stripper. This test-only hook transpiles
// the dashboard and stubs its scoped CSS import; React Native/Tauri stays out.
registerHooks({
  load(url, context, next) {
    if (url.endsWith('.css')) {
      return { format: 'module', source: 'export default {};', shortCircuit: true };
    }
    if (url.endsWith('.tsx')) {
      const filename = fileURLToPath(url);
      const source = ts.transpileModule(readFileSync(filename, 'utf8'), {
        fileName: filename,
        compilerOptions: {
          target: ts.ScriptTarget.ES2022,
          module: ts.ModuleKind.ESNext,
          jsx: ts.JsxEmit.ReactJSX,
          verbatimModuleSyntax: true,
        },
      }).outputText;
      return { format: 'module', source, shortCircuit: true };
    }
    return next(url, context);
  },
});

const { AppleStoreDashboard } = await import('../src/components/store-console/AppleStoreDashboard.tsx');

const apps = [
  { id: '111', name: 'Northwind', bundleId: 'com.example.northwind', sku: 'NW-1',
    versionString: '3.2.0', appStoreState: 'READY_FOR_SALE',
    iconUrl: 'https://is1-ssl.mzstatic.com/image/thumb/icon.png/128x128.png' },
  { id: '222', name: 'Southwind', bundleId: 'com.example.southwind', sku: 'SW-1',
    versionString: '1.0.0', appStoreState: 'IN_REVIEW' },
];

const version = { id: '9001', versionString: '3.2.0', appStoreState: 'IN_REVIEW', platform: 'IOS', appId: '111' };
const localization = { id: '8001', locale: 'en-US', name: 'Northwind', subtitle: 'Small business helper', appId: '111' };
const reviews = [
  { id: '5001', rating: 5, title: 'Great app', body: 'Love the clean flow', reviewerNickname: 'ada',
    createdDate: '2026-01-03T10:00:00Z', territory: 'USA', responseId: '7001',
    responseBody: 'Thank you', responseState: 'PUBLISHED' },
  { id: '5002', rating: 2, title: 'Needs work', body: 'It crashed once', reviewerNickname: 'grace',
    createdDate: '2026-01-05T10:00:00Z', territory: 'GBR' },
  { id: '5003', rating: 5, title: 'Simple', body: 'Very useful', reviewerNickname: 'linus',
    createdDate: '2026-01-01T10:00:00Z', territory: 'DEU' },
];

// Backend-shaped rows: these mirror the flat Python AscDashboard output
// (relationships already included and summarized), not raw Apple resources.
const backendBuild = {
  id: 'build-1', version: '42', processingState: 'INVALID', expired: true,
  uploadedDate: '2026-01-04T10:00:00Z', preReleaseVersionString: '3.2.0',
  whatsNew: 'Try offline mode.',
  betaDetail: { internalBuildState: 'IN_BETA_TESTING', externalBuildState: 'READY_FOR_BETA_SUBMISSION' },
  review: { id: 'review-1', betaReviewState: 'IN_REVIEW', submittedDate: '2026-01-05T10:00:00Z' },
  notes: [
    { id: 'note-1', locale: 'en-US', whatsNew: 'Try offline mode.' },
    { id: 'note-2', locale: 'de-DE', whatsNew: 'Offline-Modus testen.' },
  ],
  betaBuildLocalizationsCount: 5,
  warnings: [
    { code: 'processingState', message: 'INVALID' },
    { code: 'expired', message: 'Build has expired' },
  ],
  iconUrl: 'https://is1-ssl.mzstatic.com/image/thumb/icon.png/128x128.png',
};

const backendAvailability = {
  id: 'availability-1', appId: '111', availableInNewTerritories: true,
  territoryCount: 2, availableTerritories: ['USA', 'GBR'],
  territoryAvailabilities: [
    { id: 'USA', territoryCode: 'USA', available: true, releaseDate: '2026-01-01' },
    { id: 'GBR', territoryCode: 'GBR', available: false, releaseDate: '2026-02-01' },
  ],
};

const backendPricing = {
  id: 'schedule-1', appId: '111', baseTerritoryId: 'USA', baseTerritoryCode: 'USA',
  baseTerritoryCurrency: 'USD', priceCount: 2, pricePointIds: ['pp-1', 'pp-2'],
  customerPrice: '4.99',
  prices: [
    { id: 'price-1', startDate: '2026-01-01', territoryCode: 'USA', appPricePointId: 'pp-1', customerPrice: '4.99' },
    { id: 'price-2', startDate: '2026-02-01', territoryCode: 'GBR', appPricePointId: 'pp-2', customerPrice: '5.99' },
  ],
};

const backendScreenshotSet = {
  id: 'set-1', localizationId: '8001', screenshotDisplayType: 'APP_IPHONE_67',
  screenshotCount: 2, appScreenshotsCount: 3,
  screenshots: [
    { id: 'shot-1', fileName: 'home.png',
      imageAsset: { templateUrl: 'https://is1-ssl.mzstatic.com/image/thumb/home/{w}x{h}bb.{f}' } },
    { id: 'shot-2', fileName: 'settings.png',
      imageAsset: { templateUrl: 'https://is1-ssl.mzstatic.com/image/thumb/settings/{w}x{h}bb.{f}' } },
  ],
};

const backendPreviewSet = {
  id: 'set-2', localizationId: '8001', previewType: 'APP_IPHONE_67',
  previewCount: 2, appPreviewsCount: 2,
  previews: [
    { id: 'preview-1', fileName: 'demo.mov', previewFrameTimeCode: '00:00:05',
      videoUrl: 'https://is1-ssl.mzstatic.com/preview/demo.mov' },
    { id: 'preview-2', fileName: 'tour.mov',
      videoUrl: 'https://is1-ssl.mzstatic.com/preview/tour.mov' },
  ],
};

const backendMetrics = [{
  id: 'metric-0-0', platform: 'IOS', metricCategory: 'LAUNCH', version: '1',
  metrics: [
    { name: 'launchTime', unit: { identifier: 'ms' }, dataPoints: [{ value: 380 }, { value: 420 }] },
    { name: 'hangRate', unit: '%', value: 0.5 },
  ],
  insights: [],
}];

const backendSegments = [
  { id: 'segment-1', checksum: 'abc123', sizeInBytes: 12,
    url: 'https://iosapps.itunes.apple.com/itunes-assets/segment.gz' },
  { id: 'segment-2', checksum: 'unsafe', sizeInBytes: 5, url: 'javascript:alert(1)' },
];

const backendCapabilities = [
  { id: 'sales', name: 'Sales and Trends gzip TSV', operation: 'sales', label: 'Sales and Trends gzip TSV',
    description: 'read operation. Roles are guidance, not an account grant.', kind: 'read',
    roles: ['Account Holder', 'Admin', 'Sales and Reports', 'Finance'],
    roleSource: 'Apple publishes feature-level role guidance, not a per-endpoint guarantee.',
    consoleLinks: [{ label: 'Sales and Trends', url: 'https://appstoreconnect.apple.com/sales-and-trends' }],
    limitations: ['Only SALES or SUBSCRIPTION reports with SUMMARY or DETAILED subtype are accepted.',
      'Report availability is controlled by Apple.'],
    requiresConfirmation: false, supported: true,
    consoleUrl: 'https://appstoreconnect.apple.com/sales-and-trends' },
  { id: 'submitResponse', name: 'Publish or replace a review response', operation: 'submitResponse',
    label: 'Publish or replace a review response',
    description: 'mutation operation. Roles are guidance, not an account grant.', kind: 'mutation',
    roles: ['Account Holder', 'Admin', 'Customer Support'],
    roleSource: 'Apple publishes feature-level role guidance, not a per-endpoint guarantee.',
    consoleLinks: [{ label: 'Ratings and reviews', url: 'https://appstoreconnect.apple.com/apps/111/appstore/reviews' }],
    limitations: ['Requires literal confirmed=True. Apple may publish after a delay.'],
    requiresConfirmation: true, supported: true,
    consoleUrl: 'https://appstoreconnect.apple.com/apps/111/appstore/reviews' },
];

const success = (items, extra = {}) => ({ ok: true, data: { items, hasMore: false, total: items.length, ...extra } });
const failure = (code, message, retryAfter) => ({ ok: false, error: { code, message, ...(retryAfter === undefined ? {} : { retryAfter }) } });
const deferred = () => {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
};

function harness(handler, options = {}) {
  let current = handler;
  let clock = 1_000;
  const calls = [];
  const invoke = async (command, payload) => {
    calls.push({ command, payload: structuredClone(payload) });
    return current(payload.request, calls.length);
  };
  const controller = new AscController({
    invoke,
    now: () => clock,
    ttlMs: options.ttlMs ?? 1_000,
    ...options.controller,
  });
  return {
    controller,
    calls,
    advance(ms) { clock += ms; },
    setHandler(next) { current = next; },
  };
}

function seededHarness() {
  return harness((request) => {
    switch (request.operation) {
      case 'apps': return success(apps, { hasMore: true });
      case 'versions': return success([version]);
      case 'appInfos': return success([{ id: '6001', appId: '111', name: 'Northwind', bundleId: 'com.example.northwind' }]);
      case 'availability': return success([{ id: '6101', appId: '111', availableInNewTerritories: true, territories: 'US,GB,DE' }]);
      case 'pricing': return success([{ id: '6201', appId: '111', baseTerritory: 'USA', customerPrice: '0.00' }]);
      case 'localizations': return success([localization]);
      case 'screenshots': return success([{ id: '8101', localizationId: '8001', deviceType: 'IPHONE_69', imageUrl: 'https://is1-ssl.mzstatic.com/image/thumb/shot.png' }]);
      case 'previews': return success([]);
      case 'reviews': return success(reviews);
      case 'prepareResponse': return success([{ id: '7999', reviewId: String(request.args.reviewId), state: 'PREPARED' }]);
      case 'submitResponse': return success([{ id: String(request.args.responseId), state: 'PUBLISHED' }]);
      case 'deleteResponse': return success([]);
      default: return success([]);
    }
  });
}

function backendHarness() {
  return harness((request) => {
    switch (request.operation) {
      case 'apps': return success(apps);
      case 'versions': return success([version]);
      case 'appInfos': return success([{ id: '6001', appId: '111', name: 'Northwind', bundleId: 'com.example.northwind' }]);
      case 'availability': return success([backendAvailability]);
      case 'pricing': return success([backendPricing]);
      case 'localizations': return success([localization]);
      case 'screenshots': return success([backendScreenshotSet]);
      case 'previews': return success([backendPreviewSet]);
      case 'builds': return success([backendBuild]);
      case 'betaGroups': return success([]);
      case 'reviews': return success(reviews, { hasMore: true });
      case 'metrics': return success(backendMetrics);
      case 'diagnostics': return success([{ id: 'sig-1', diagnosticType: 'LAUNCHES', weight: 0.85 }]);
      case 'analyticsRequests': return success([{ id: 'request-1', accessType: 'ONGOING' }]);
      case 'analyticsReports': return success([{ id: 'report-1', name: 'App Store Discovery', category: 'APP_STORE_ENGAGEMENT' }]);
      case 'analyticsInstances': return success([{ id: 'instance-1', granularity: 'DAILY', processingDate: '2026-11-30' }]);
      case 'analyticsSegments': return success(backendSegments);
      case 'capabilities': return success(backendCapabilities);
      case 'sales': return success([{ id: 'sales-1', rowNumber: 1,
        reportType: request.args.body?.reportType ?? 'SALES', sku: 'com.example.northwind', units: '10' }]);
      default: return success([]);
    }
  });
}

function render(controller) {
  return renderToStaticMarkup(React.createElement(AppleStoreDashboard, { controller }));
}

test('operation catalogue, request normalization and exact wire envelope', () => {
  assert.equal(ASC_OPERATIONS.length, 26);
  assert.equal(ASC_TABS.length, 7);
  assert.deepEqual(Object.keys(ASC_TAB_LABELS), [...ASC_TABS]);
  assert.equal(ASC_TAB_LABELS.overview, 'Overview & Metadata');
  assert.equal(ASC_TAB_LABELS.capabilities, 'API Capabilities & Console Links');

  assert.deepEqual(normalizeAscArgs('versions', { appId: '123', maxPages: 2 }), { appId: '123', maxPages: 2 });
  assert.deepEqual(normalizeAscArgs('prepareResponse', { reviewId: '42', body: '  Thanks  ' }), { reviewId: '42', body: 'Thanks' });
  assert.deepEqual(normalizeAscArgs('submitResponse', { reviewId: '42', body: 'Thanks', confirmed: true }),
    { reviewId: '42', body: 'Thanks', confirmed: true });
  assert.deepEqual(normalizeAscArgs('submitResponse', { responseId: '9', confirmed: true }), { responseId: '9', confirmed: true });
  assert.deepEqual(normalizeAscArgs('screenshots', { versionId: '7' }), { versionId: '7', maxPages: 1 });
  assert.deepEqual(normalizeAscArgs('capabilities', {}), { maxPages: 1 });
  assert.deepEqual(normalizeAscArgs('versions', { versionId: 'version-1' }), { versionId: 'version-1', maxPages: 1 });
  assert.deepEqual(normalizeAscArgs('sales', { vendorNumber: 'ABC-12', body: { reportType: 'SALES' } }),
    { vendorNumber: 'ABC-12', body: { reportType: 'SALES' }, maxPages: 1 });
  assert.deepEqual(normalizeAscArgs('sales', { vendorNumber: 'ABC-12', body: { reportType: 'SUBSCRIPTION' } }),
    { vendorNumber: 'ABC-12', body: { reportType: 'SUBSCRIPTION' }, maxPages: 1 });

  assert.equal(normalizeAscArgs('versions', { appId: 'not a valid id' }), null);
  assert.equal(normalizeAscArgs('versions', { appId: '1', url: 'https://example.com' }), null);
  assert.equal(normalizeAscArgs('versions', { appId: '1', maxPages: 0 }), null);
  assert.equal(normalizeAscArgs('versions', { appId: '1', maxPages: 11 }), null);
  assert.deepEqual(normalizeAscArgs('versions', { appId: '1', maxPages: 10 }), { appId: '1', maxPages: 10 });
  assert.equal(normalizeAscArgs('prepareResponse', { reviewId: '1', body: '   ' }), null);
  assert.ok(normalizeAscArgs('prepareResponse', { reviewId: '1', body: 'x'.repeat(ASC_MAX_BODY_LENGTH) }));
  assert.equal(normalizeAscArgs('prepareResponse', { reviewId: '1', body: 'x'.repeat(ASC_MAX_BODY_LENGTH + 1) }), null);
  assert.equal(normalizeAscArgs('submitResponse', { responseId: '1', confirmed: false }), null);
  assert.equal(normalizeAscArgs('submitResponse', { responseId: '1' }), null);
  assert.equal(normalizeAscArgs('sales', { vendorNumber: 'bad!' }), null);
  assert.equal(normalizeAscArgs('sales', { vendorNumber: '1', body: { nested: { value: true } } }), null);
  assert.equal(ascRequest('unknown-operation', {}), null);
  assert.deepEqual(ascRequest('reviews', { appId: '1' }), { operation: 'reviews', args: { appId: '1', maxPages: 1 } });
  assert.equal(ascCacheKey('reviews', { appId: '1', maxPages: 2 }), 'reviews{appId="1",maxPages=2}');
});

test('raw invoke frame is UTF-8 JSON with Python page and response-body bounds', () => {
  assert.equal(ASC_DEFAULT_MAX_PAGES, 1);
  assert.equal(ASC_MAX_PAGES, 10);
  assert.equal(ASC_MAX_BODY_LENGTH, 5970);

  const request = ascRequest('prepareResponse', { reviewId: '42', body: 'Thank you — ✓' });
  assert.ok(request);
  const bytes = encodeAscInvokeBody(request);
  assert.ok(bytes instanceof Uint8Array);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(bytes)), {
    request: { operation: 'prepareResponse', args: { reviewId: '42', body: 'Thank you — ✓' } },
  });
  assert.ok(new TextDecoder().decode(bytes).includes('✓'), 'the frame is encoded as UTF-8, not ASCII escapes');

  const dispatch = encodeAscInvokeBody(ascRequest('apps', { maxPages: 10 }));
  assert.deepEqual(JSON.parse(new TextDecoder().decode(dispatch)),
    { request: { operation: 'apps', args: { maxPages: 10 } } });
  assert.equal(new TextDecoder().decode(dispatch).includes('path'), false);
});

test('wire parser accepts flat Apple fields and bounded relationships while refusing hostile data', () => {
  const parsed = parseAscResponse(success([{ id: '1', name: 'Northwind', rating: 5, available: true, note: null }], {
    hasMore: true, nextCursor: 'next', generatedAt: '2026-01-01T00:00:00Z',
  }));
  assert.ok(parsed && parsed.ok);
  assert.equal(parsed.data.items[0].name, 'Northwind');
  assert.equal(parsed.data.hasMore, true);
  assert.equal(parsed.data.nextCursor, 'next');

  const nested = parseAscResponse(success([{
    id: '1',
    latestBuild: { id: 'b1', preReleaseVersionString: '2.0.0' },
    screenshots: [{ id: 's1', imageAsset: { templateUrl: 'https://is1-ssl.mzstatic.com/a.png' } }],
  }]));
  assert.ok(nested && nested.ok);
  assert.equal(nested.data.items[0].latestBuild.preReleaseVersionString, '2.0.0');

  const backendShaped = parseAscResponse(success([
    backendBuild, backendAvailability, backendPricing, backendScreenshotSet, backendPreviewSet,
    backendMetrics[0], backendSegments[0], backendCapabilities[0],
  ]));
  assert.ok(backendShaped?.ok, 'flat Python dashboard rows pass the bounded wire parser');
  assert.equal(backendShaped.data.items[0].warnings.length, 2);
  assert.equal(backendShaped.data.items[3].screenshots.length, 2);
  assert.equal(backendShaped.data.items[7].roles.length, 4);
  assert.equal(backendShaped.data.items[7].consoleLinks.length, 1);
  assert.equal(parseAscResponse({ ok: true, data: { items: [{ id: '1', snake_field: 'x' }], hasMore: false } }), null);
  assert.equal(parseAscResponse({ ok: true, data: { items: [{ name: 'missing id' }], hasMore: false } }), null);
  assert.equal(parseAscResponse({ ok: true, data: { items: [], hasMore: 'no' } }), null);
  assert.equal(parseAscResponse({ ok: true, data: { items: [], hasMore: false, total: -1 } }), null);
  const withMeta = parseAscResponse({ ok: true, data: { items: [], hasMore: false, url: 'javascript:alert(1)' } });
  assert.ok(withMeta?.ok, 'unknown page metadata is ignored, never rendered');
  assert.equal(parseAscResponse({ ok: true, data: { items: [], hasMore: false } }).ok, true);
  const hostile = JSON.parse('{"ok":true,"data":{"items":[{"id":"1","__proto__":{"polluted":true}}],"hasMore":false}}');
  assert.equal(parseAscResponse(hostile), null);
  const hostileNested = JSON.parse('{"ok":true,"data":{"items":[{"id":"1","latestBuild":{"__proto__":{"polluted":true}}}],"hasMore":false}}');
  assert.equal(parseAscResponse(hostileNested), null);
  assert.equal(parseAscResponse({ ok: true, data: { items: Array.from({ length: ASC_MAX_RESPONSE_ITEMS + 1 }, (_, index) => ({ id: String(index) })), hasMore: false } }), null);

  const error = parseAscResponse(failure('rate-limited', 'Wait before retrying.', 30));
  assert.ok(error && !error.ok);
  assert.equal(error.error.code, 'rate-limited');
  assert.equal(error.error.retryAfter, 30);
  assert.equal(parseAscResponse({ ok: false, error: { code: 'bad code!', message: 'x' } }), null);
  assert.equal(parseAscResponse({ ok: false, error: { code: 'x', message: 'x', retryAfter: -1 } }), null);
});

test('safe URLs and console links stay on credential-free Apple HTTPS origins', () => {
  assert.equal(safeAscUrl('javascript:alert(1)'), null);
  assert.equal(safeAscUrl('data:text/html,hello'), null);
  assert.equal(safeAscUrl('http://apps.apple.com/app/id1'), null);
  assert.equal(safeAscUrl('https://user:pass@apps.apple.com/app/id1'), null);
  assert.equal(safeAscUrl('https://apps.apple.com.evil.example/app/id1'), null);
  assert.equal(safeAscUrl('https://example.com/icon.png'), null);
  assert.equal(safeAscUrl(' https://apps.apple.com/app/id1'), null);
  assert.match(safeAscUrl('https://apps.apple.com/app/id111'), /^https:\/\/apps\.apple\.com\//);
  assert.match(safeAscUrl('https://is1-ssl.mzstatic.com/image/thumb/a.png'), /^https:\/\/is1-ssl\.mzstatic\.com\//);
  assert.equal(ascPublicAppStoreUrl('abc'), null);
  assert.match(ascPublicAppStoreUrl('111'), /id111$/);
  const links = ascConsoleLinks('111');
  assert.ok(links.some((link) => link.label === 'TestFlight builds'));
  assert.ok(links.some((link) => link.label === 'App Store Connect API'));
  assert.ok(links.every((link) => safeAscUrl(link.href) !== null));
  assert.equal(ascConsoleLinks('not-an-id').every((link) => link.id === 'app-store-connect-help' || link.id === 'app-store-connect-api'), true);
  const fallback = parseAscDashboardResponse({ items: [{ id: '1', name: 'Direct native page' }], hasMore: false });
  assert.ok(fallback?.ok);
  assert.equal(fallback.data.items[0].name, 'Direct native page');
  assert.equal(parseAscDashboardResponse({ items: [{ id: '1' }], hasMore: 'no' }), null);
  assert.equal(ascErrorFrom({ code: 'unauthorized', message: 'Sign in.' }).code, 'unauthorized');
  assert.equal(ascErrorFrom(new Error('secret token text')).code, 'runtime-unavailable');
  assert.equal(ascError('bad code!', 'message').code, 'asc-error');
});

test('reads are lazy, deduplicated, TTL-cached and refreshable', async () => {
  const h = harness(() => success(apps));
  assert.equal(h.calls.length, 0);
  const first = h.controller.load('apps');
  const second = h.controller.load('apps');
  assert.equal(first, second);
  const resource = await first;
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0].command, 'asc_dashboard');
  assert.deepEqual(h.calls[0].payload, { request: { operation: 'apps', args: { maxPages: 1 } } });
  assert.equal(resource.status, 'success');
  assert.equal(resource.items.length, 2);
  assert.equal(h.controller.getSnapshot().apps.items[0].name, 'Northwind');

  await h.controller.load('apps');
  assert.equal(h.calls.length, 1, 'fresh cache prevents a duplicate invoke');
  h.advance(1_001);
  await h.controller.load('apps');
  assert.equal(h.calls.length, 2, 'TTL expiry starts one fresh read');
  await h.controller.refresh('apps');
  assert.equal(h.calls.length, 3);
  assert.equal(h.controller.resource('apps').status, 'success');
});

test('stale replies, wrong apps and malformed payloads never replace the selected app view', async () => {
  const pending = deferred();
  const h = harness((request) => request.args.appId === '111' ? pending.promise : success(reviews.filter((item) => item.id !== '5002')));
  h.controller.selectApp('111');
  const oldRead = h.controller.load('reviews', { appId: '111' });
  h.controller.selectApp('222');
  pending.resolve(success(reviews.map((item) => ({ ...item, appId: '111' }))));
  await oldRead;
  assert.equal(h.controller.getSnapshot().selectedAppId, '222');
  assert.notEqual(h.controller.resource('reviews', { appId: '111' }).status, 'success',
    'a reply for the previous app generation is discarded');
  const current = await h.controller.load('reviews', { appId: '222' });
  assert.equal(current.status, 'success');

  const wrong = harness(() => success([{ id: '1', appId: '111', rating: 5 }]));
  wrong.controller.selectApp('222');
  const wrongResource = await wrong.controller.load('reviews', { appId: '222' });
  assert.equal(wrongResource.status, 'error');
  assert.equal(wrongResource.error.code, 'wrong-app');
  assert.equal(wrongResource.items.length, 0);
});

test('invalid responses preserve only explicitly marked previous data', async () => {
  let reply = success(reviews);
  const h = harness(() => reply);
  h.controller.selectApp('111');
  const first = await h.controller.load('reviews', { appId: '111' });
  assert.equal(first.status, 'success');
  h.advance(2_000);
  reply = { ok: true, data: { items: [{ id: '1', snake_field: 'secret' }], hasMore: false } };
  const second = await h.controller.refresh('reviews', { appId: '111' });
  assert.equal(second.status, 'error');
  assert.equal(second.error.code, 'invalid-response');
  assert.equal(second.items.length, 3, 'previous bounded rows stay visible but are marked stale');
  assert.equal(second.stale, true);
});

test('empty, wire-error and thrown runtime errors have distinct resource states', async () => {
  const empty = harness(() => success([]));
  assert.equal((await empty.controller.load('apps')).status, 'empty');

  const limited = harness(() => failure('rate-limited', 'Wait.', 15));
  const error = await limited.controller.load('apps');
  assert.equal(error.status, 'error');
  assert.equal(error.error.retryAfter, 15);

  const unavailable = harness(() => { throw new Error('raw secret text must not escape'); });
  const runtime = await unavailable.controller.load('apps');
  assert.equal(runtime.status, 'error');
  assert.equal(runtime.error.code, 'runtime-unavailable');
  assert.doesNotMatch(runtime.error.message, /secret text/);

  const invalid = harness(() => success([{ id: '1', bad_field: 'x' }]));
  assert.equal((await invalid.controller.load('apps')).status, 'error');
  assert.equal(invalid.calls.length, 1);
});

test('review helpers filter, sort, search, count and distribute without mutating rows', () => {
  const source = structuredClone(reviews);
  const newest = filterAndSortReviews(source, DEFAULT_ASC_REVIEW_FILTERS);
  assert.deepEqual(newest.map((item) => item.id), ['5002', '5001', '5003']);
  assert.deepEqual(source.map((item) => item.id), ['5001', '5002', '5003']);
  assert.deepEqual(filterAndSortReviews(source, { ...DEFAULT_ASC_REVIEW_FILTERS, sort: 'oldest' }).map((item) => item.id),
    ['5003', '5001', '5002']);
  assert.deepEqual(filterAndSortReviews(source, { ...DEFAULT_ASC_REVIEW_FILTERS, rating: 5 }).map((item) => item.id),
    ['5001', '5003']);
  assert.deepEqual(filterAndSortReviews(source, { ...DEFAULT_ASC_REVIEW_FILTERS, status: 'unanswered' }).map((item) => item.id),
    ['5002', '5003']);
  assert.deepEqual(filterAndSortReviews(source, { ...DEFAULT_ASC_REVIEW_FILTERS, query: 'LOVE' }).map((item) => item.id),
    ['5001']);
  assert.deepEqual(filterAndSortReviews(source, { ...DEFAULT_ASC_REVIEW_FILTERS, query: 'Grace' }).map((item) => item.id),
    ['5002']);
  const highest = filterAndSortReviews(source, { ...DEFAULT_ASC_REVIEW_FILTERS, sort: 'highest' });
  assert.deepEqual(highest.map((item) => item.rating), [5, 5, 2]);

  const distribution = reviewDistribution(source);
  assert.equal(distribution.total, 3);
  assert.equal(distribution.average, 4);
  assert.deepEqual(distribution.ratings.map((bucket) => [bucket.rating, bucket.count, bucket.percent]), [
    [5, 2, 66.7], [4, 0, 0], [3, 0, 0], [2, 1, 33.3], [1, 0, 0],
  ]);
  assert.equal(reviewAnswered(source[0]), true);
  assert.equal(reviewAnswered(source[1]), false);
  assert.equal(reviewResponseId(source[0]), '7001');
  assert.equal(reviewResponseId({ id: '1', response: '77' }), '77');
  assert.equal(reviewResponseId({ id: '1', response: 'not an id' }), null);

  assert.equal(humanizeField('appStoreVersionState'), 'App Store Version State');
  assert.equal(humanizeState('READY_FOR_SALE'), 'Ready for sale');
  assert.equal(humanizeState('inProgress'), 'In Progress');
  assert.equal(statusTone('INVALID'), 'danger');
  const metric = { id: 'launch', metrics: [{ identifier: 'launchTime', unit: { identifier: 'ms' },
    datasets: [{ filterCriteria: { device: 'iPhone' }, points: [{ version: '2.0', value: 420 }] }] }] };
  assert.ok(parseAscResponse({ ok: true, data: { items: [metric], hasMore: false } }));
  assert.deepEqual(metricRows(metric).map(row => [row.value, row.unit]), [['420', 'ms']]);
  assert.equal(appName({ id: '1', bundleId: 'com.example' }), 'com.example');
  assert.equal(versionLabel({ id: '1', versionString: '2.0' }), '2.0');
  assert.deepEqual(detailFields({ id: '1', name: 'A', zeta: true }).map((row) => row.key), ['name', 'zeta']);
});

test('backend-shaped helpers expose build warnings, notes, coverage, media, metrics and safe links', () => {
  assert.deepEqual(buildWarnings(backendBuild).map((warning) => warning.code), ['processingState', 'expired']);
  assert.equal(buildBetaReview(backendBuild).state, 'IN_REVIEW');
  assert.equal(buildBetaReview(backendBuild).submittedDate, '2026-01-05T10:00:00Z');
  assert.equal(buildNotes(backendBuild).length, 2);
  assert.equal(buildNotes(backendBuild)[1].locale, 'de-DE');
  assert.equal(buildNotesCount(backendBuild), 5);

  const coverage = availabilityCoverage(backendAvailability);
  assert.deepEqual([coverage.available, coverage.total, coverage.newTerritories], [2, 2, true]);
  assert.deepEqual([...availableTerritoryCodes(backendAvailability)], ['USA', 'GBR']);
  assert.deepEqual(territoryRows(backendAvailability).map((row) => [row.code, row.available]),
    [['USA', true], ['GBR', false]]);

  const prices = pricingCoverage(backendPricing);
  assert.deepEqual([prices.priceCount, prices.pricePointCount, prices.baseTerritory, prices.currency, prices.customerPrice],
    [2, 2, 'USA', 'USD', '4.99']);
  assert.equal(priceRows(backendPricing).length, 2);
  assert.equal(priceRows(backendPricing)[1].pricePointId, 'pp-2');

  const images = mediaImages(backendScreenshotSet);
  assert.equal(images.length, 2);
  assert.match(images[0].url, /home\/640x640bb\.png$/u);
  assert.equal(images[1].label, 'settings.png');
  const previews = mediaPreviews(backendPreviewSet);
  assert.equal(previews.length, 2);
  assert.match(previews[0].url, /demo\.mov$/u);

  assert.deepEqual(metricRows(backendMetrics[0]).map((row) => [row.label, row.value, row.unit]), [
    ['launchTime', '420', 'ms'], ['hangRate', '0.5', '%'],
  ]);

  assert.ok(stringList(backendCapabilities[0].roles).includes('Sales and Reports'));
  assert.deepEqual(safeLinks(backendCapabilities[0].consoleLinks).map((link) => link.href),
    ['https://appstoreconnect.apple.com/sales-and-trends']);
  assert.equal(safeLinks([{ label: 'unsafe', url: 'javascript:alert(1)' }]).length, 0);
});

test('review statistics mirror Python responded counts and follow the response-state filter', () => {
  const all = reviewStatistics(reviews);
  assert.equal(all.total, 3);
  assert.equal(all.average, 4);
  assert.equal(all.responded, 1);
  assert.equal(all.unanswered, 2);
  assert.deepEqual(all.territories.map((territory) => [territory.territory, territory.count]),
    [['DEU', 1], ['GBR', 1], ['USA', 1]]);
  assert.deepEqual(all.responseStates.map((state) => [state.state, state.count]), [['PUBLISHED', 1]]);

  const answered = reviewStatistics(filterAndSortReviews(reviews,
    { ...DEFAULT_ASC_REVIEW_FILTERS, status: 'answered' }));
  assert.deepEqual([answered.total, answered.responded, answered.unanswered], [1, 1, 0]);
  assert.deepEqual(answered.territories.map((territory) => territory.territory), ['USA']);

  const unanswered = reviewStatistics(filterAndSortReviews(reviews,
    { ...DEFAULT_ASC_REVIEW_FILTERS, status: 'unanswered' }));
  assert.deepEqual([unanswered.total, unanswered.responded, unanswered.unanswered], [2, 0, 2]);
});

test('changing the app during submission never resurrects an approval for the new app', async () => {
  const pending = deferred();
  const h = harness((request) => {
    if (request.operation === 'prepareResponse') return success([{ id: 'preview-1', reviewId: 'review-1' }]);
    if (request.operation === 'submitResponse') return pending.promise;
    return success([]);
  });
  h.controller.selectApp('app-1');
  const prepared = await h.controller.preparePublish('review-1', 'Thanks!');
  assert.equal(prepared.ok, true);
  const approval = h.controller.approve(prepared.prepared);
  h.controller.selectApp('app-2');
  pending.resolve(success([{ id: 'response-1' }]));
  const settled = await approval;
  assert.equal(settled.ok, false);
  assert.equal(settled.error.code, 'context-changed');
  assert.equal(h.controller.getSnapshot().prepared, null);
  assert.equal(h.controller.getSnapshot().selectedAppId, 'app-2');
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'submitResponse').length, 1);
});

test('publish and delete mutations require a reviewed token and never duplicate an invoke', async () => {
  const h = seededHarness();
  h.controller.selectApp('111');
  await h.controller.load('reviews', { appId: '111' });

  const prepared = await h.controller.preparePublish('5002', '  Thanks for the feedback.  ');
  assert.equal(prepared.ok, true);
  assert.equal(h.calls.at(-1).payload.request.operation, 'prepareResponse');
  assert.deepEqual(h.calls.at(-1).payload.request.args, { reviewId: '5002', body: 'Thanks for the feedback.' });
  assert.equal(h.controller.getSnapshot().mutation.phase, 'review');
  const token = prepared.prepared.token;

  const again = await h.controller.preparePublish('5002', 'Another response');
  assert.equal(again.ok, false);
  assert.equal(again.error.code, 'busy');
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'prepareResponse').length, 1);

  const first = h.controller.approve(token);
  const duplicate = h.controller.approve(token);
  const [firstResult, duplicateResult] = await Promise.all([first, duplicate]);
  assert.equal(firstResult.ok, true);
  assert.equal(duplicateResult.ok, true);
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'submitResponse').length, 1);
  assert.deepEqual(h.calls.at(-1).payload.request.args,
    { reviewId: '5002', body: 'Thanks for the feedback.', confirmed: true });
  assert.equal(h.controller.getSnapshot().prepared.state, 'success');
  assert.equal(h.controller.resource('reviews', { appId: '111' }).status, 'idle',
    'a successful write invalidates the reviews cache');

  const completed = await h.controller.approve(token);
  assert.equal(completed.ok, true);
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'submitResponse').length, 1);

  assert.equal(h.controller.discardPrepared(), true);
  const deletion = h.controller.prepareDelete('7001', '5001');
  assert.equal(deletion.ok, true);
  const deleteResult = await h.controller.approve(deletion.prepared);
  assert.equal(deleteResult.ok, true);
  assert.deepEqual(h.calls.at(-1).payload.request.args, { responseId: '7001', confirmed: true });
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'deleteResponse').length, 1);
});

test('app changes, failed approvals and stale tokens block a second mutation', async () => {
  const h = seededHarness();
  h.controller.selectApp('111');
  const deletion = h.controller.prepareDelete('7001', '5001');
  h.controller.selectApp('222');
  assert.equal(h.controller.getSnapshot().prepared, null);
  const blocked = await h.controller.approve(deletion.prepared);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.error.code, 'no-prepared');
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'deleteResponse').length, 0);

  h.setHandler((request) => {
    if (request.operation === 'prepareResponse') return success([{ id: '7100' }]);
    if (request.operation === 'submitResponse') return failure('review-response-conflict', 'Conflict');
    return success([]);
  });
  h.controller.selectApp('111');
  const prepared = await h.controller.preparePublish('5002', 'One attempt');
  const failed = await h.controller.approve(prepared.prepared);
  assert.equal(failed.ok, false);
  assert.equal(failed.error.code, 'review-response-conflict');
  assert.equal(h.controller.getSnapshot().prepared.state, 'error');
  const replay = await h.controller.approve(prepared.prepared);
  assert.equal(replay.ok, false);
  assert.equal(replay.error.code, 're-prepare-required');
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'submitResponse').length, 1);

  const staleToken = await h.controller.approve('not-the-token');
  assert.equal(staleToken.ok, false);
  assert.equal(h.controller.discardPrepared(), true);
  assert.equal(h.controller.getSnapshot().mutation.phase, 'idle');
});

test('backend-shaped nested previews and hyphenated IDs use reviewId/body submission', async () => {
  const h = harness((request) => {
    switch (request.operation) {
      case 'apps': return success([{ id: 'app-1', name: 'Backend app', status: 'READY_FOR_SALE',
        liveVersionString: '4.0.0', iconUrl: 'https://is1-ssl.mzstatic.com/a.png' }]);
      case 'reviews': return success([{ id: 'review-1', rating: 5, title: 'Great', body: 'Nice',
        responseId: 'response-1', hasResponse: true,
        response: { id: 'response-1', responseBody: 'Old reply', state: 'PUBLISHED' } }]);
      case 'prepareResponse': return success([{ id: 'review-1', reviewId: 'review-1', preview: true,
        method: 'POST', path: '/v1/customerReviewResponses', requiresConfirmation: true,
        body: { data: { type: 'customerReviewResponses', attributes: { responseBody: 'Thanks!' } } } }]);
      case 'submitResponse': return success([{ id: 'response-2', reviewId: 'review-1', submitted: true }]);
      case 'deleteResponse': return success([{ id: 'response-1', responseId: 'response-1', deleted: true }]);
      default: return success([]);
    }
  });
  h.controller.selectApp('app-1');
  const reviewPage = await h.controller.load('reviews', { appId: 'app-1' });
  assert.equal(reviewPage.status, 'success');
  assert.equal(reviewAnswered(reviewPage.items[0]), true);
  assert.equal(reviewResponseId(reviewPage.items[0]), 'response-1');

  const prepared = await h.controller.preparePublish('review-1', 'Thanks!');
  assert.equal(prepared.ok, true);
  assert.equal(prepared.prepared.reviewId, 'review-1');
  const approved = await h.controller.approve(prepared.prepared);
  assert.equal(approved.ok, true);
  assert.deepEqual(h.calls.at(-1).payload.request.args, { reviewId: 'review-1', body: 'Thanks!', confirmed: true });
  h.controller.discardPrepared();

  const deletion = h.controller.prepareDelete('response-1', 'review-1');
  assert.equal(deletion.ok, true);
  const deleted = await h.controller.approve(deletion.prepared);
  assert.equal(deleted.ok, true);
  assert.deepEqual(h.calls.at(-1).payload.request.args, { responseId: 'response-1', confirmed: true });
});

test('first-page review matches can mutate with hasMore only after explicit approval', async () => {
  const h = harness((request) => {
    switch (request.operation) {
      case 'reviews': return success(reviews, { hasMore: true });
      case 'prepareResponse': return success([{ id: 'draft-1', reviewId: request.args.reviewId,
        preview: true, requiresConfirmation: true }]);
      case 'submitResponse': return success([{ id: 'response-1', reviewId: request.args.reviewId, submitted: true }]);
      case 'deleteResponse': return success([{ id: request.args.responseId, responseId: request.args.responseId, deleted: true }]);
      default: return success([]);
    }
  });
  h.controller.selectApp('111');
  const page = await h.controller.load('reviews', { appId: '111' });
  assert.equal(page.hasMore, true);
  assert.equal(page.items.some((item) => item.id === '5002'), true);

  const prepared = await h.controller.preparePublish('5002', 'Thanks for the report.');
  assert.equal(prepared.ok, true);
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'submitResponse').length, 0,
    'preparing a draft is not approval');
  assert.equal(h.controller.getSnapshot().mutation.phase, 'review');
  const approved = await h.controller.approve(prepared.prepared);
  assert.equal(approved.ok, true);
  assert.deepEqual(h.calls.at(-1).payload.request.args,
    { reviewId: '5002', body: 'Thanks for the report.', confirmed: true });
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'submitResponse').length, 1);
  h.controller.discardPrepared();

  const deletion = h.controller.prepareDelete('7001', '5001');
  assert.equal(deletion.ok, true);
  const deleted = await h.controller.approve(deletion.prepared);
  assert.equal(deleted.ok, true);
  assert.deepEqual(h.calls.at(-1).payload.request.args, { responseId: '7001', confirmed: true });
  h.controller.discardPrepared();

  const unloaded = await h.controller.preparePublish('9999', 'Not on the first page.');
  assert.equal(unloaded.ok, true, 'an incomplete page cannot veto a review it did not return');

  const complete = harness((request) => request.operation === 'reviews' ? success(reviews) : success([]));
  complete.controller.selectApp('111');
  await complete.controller.load('reviews', { appId: '111' });
  const missing = await complete.controller.preparePublish('9999', 'Missing review.');
  assert.equal(missing.ok, false);
  assert.equal(missing.error.code, 'review-mismatch');
  assert.equal(complete.calls.filter((call) => call.payload.request.operation === 'prepareResponse').length, 0);
});

test('dashboard SSR renders the portfolio selector, seven tabs, review controls and explicit approval dialog', async () => {
  const h = seededHarness();
  h.controller.selectApp('111');
  await Promise.all([
    h.controller.load('apps'),
    h.controller.load('versions', { appId: '111' }),
    h.controller.load('reviews', { appId: '111' }),
    h.controller.load('appInfos', { appId: '111' }),
  ]);
  const callsBeforeRender = h.calls.length;
  const overview = render(h.controller);
  assert.equal(h.calls.length, callsBeforeRender, 'server rendering performs no read itself');
  assert.match(overview, /Northwind/);
  assert.match(overview, /3\.2\.0/);
  assert.match(overview, /Ready for sale/);
  assert.match(overview, /com\.example\.northwind/);
  assert.match(overview, /role="tablist"/);
  assert.equal((overview.match(/role="tab"/g) ?? []).length, 7);
  assert.equal((overview.match(/aria-selected="true"/g) ?? []).length, 1);
  for (const label of Object.values(ASC_TAB_LABELS)) {
    assert.ok(overview.includes(label.replaceAll('&', '&amp;')), label);
  }

  h.controller.setTab('reviews');
  const reviewView = render(h.controller);
  assert.match(reviewView, /Rating distribution/);
  assert.match(reviewView, /Average rating/);
  assert.match(reviewView, /Search reviews/);
  assert.match(reviewView, /Response state/);
  assert.match(reviewView, /Newest first/);
  assert.match(reviewView, /Love the clean flow/);
  assert.match(reviewView, /Review delete/);
  assert.match(reviewView, /Showing/);
  assert.match(reviewView, /Response and territory coverage/);
  assert.match(reviewView, /Responded/);
  assert.match(reviewView, /Territories/);
  assert.match(reviewView, />USA</);
  assert.match(reviewView, /Published/);

  const prepared = await h.controller.preparePublish('5002', 'Thank you for the detailed report.');
  assert.equal(prepared.ok, true);
  const dialog = render(h.controller);
  assert.match(dialog, /role="dialog"/);
  assert.match(dialog, /aria-modal="true"/);
  assert.match(dialog, /aria-label="Close review approval"[^>]*><svg\b/);
  assert.doesNotMatch(dialog, /aria-label="Close review approval"[^>]*>×/);
  assert.match(dialog, /Review response before publishing/);
  assert.match(dialog, /Approve publish/);
  assert.match(dialog, /type="checkbox"/);
  assert.match(dialog, /I reviewed the app, review and exact public response/);
  assert.equal(h.calls.filter((call) => call.payload.request.operation === 'submitResponse').length, 0,
    'rendering the review does not approve the mutation');

  h.controller.discardPrepared();
  h.controller.prepareDelete('7001', '5001');
  const deleteDialog = render(h.controller);
  assert.match(deleteDialog, /Review response before deleting/);
  assert.match(deleteDialog, /Approve delete/);
  assert.match(deleteDialog, /I reviewed the app and the exact response to delete/);
});

test('overview renders availability coverage and pricing amounts from backend rows', async () => {
  const h = backendHarness();
  h.controller.selectApp('111');
  await Promise.all([
    h.controller.load('apps'),
    h.controller.load('appInfos', { appId: '111' }),
    h.controller.load('availability', { appId: '111' }),
    h.controller.load('pricing', { appId: '111' }),
  ]);
  h.controller.setTab('overview');
  const view = render(h.controller);
  assert.match(view, /Available territories/);
  assert.match(view, /of 2 returned/);
  assert.match(view, />USA</);
  assert.match(view, />GBR</);
  assert.match(view, /Base territory/);
  assert.match(view, /USD/);
  assert.match(view, /4\.99/);
  assert.match(view, /Point pp-1/);
});

test('builds render actionable warnings and beta review/notes against their counts', async () => {
  const h = backendHarness();
  h.controller.selectApp('111');
  await Promise.all([
    h.controller.load('apps'),
    h.controller.load('builds', { appId: '111' }),
    h.controller.load('betaGroups', { appId: '111' }),
  ]);
  h.controller.setTab('builds');
  const view = render(h.controller);
  assert.match(view, /Actionable warnings · 2/);
  assert.match(view, /Build has expired/);
  assert.match(view, /processingState/);
  assert.match(view, /In review/);
  assert.match(view, /Submitted/);
  assert.match(view, /IN_BETA_TESTING/);
  assert.match(view, /2 of 5 localization notes returned/);
  assert.match(view, /Try offline mode\./);
  assert.match(view, /de-DE/);
});

test('version media renders every screenshot and preview inside each backend set', async () => {
  const h = backendHarness();
  h.controller.selectApp('111');
  await Promise.all([
    h.controller.load('apps'),
    h.controller.load('versions', { appId: '111' }),
    h.controller.load('localizations', { versionId: '9001' }),
    h.controller.load('screenshots', { localizationId: '8001' }),
    h.controller.load('previews', { localizationId: '8001' }),
  ]);
  h.controller.setTab('versions');
  const view = render(h.controller);
  assert.equal((view.match(/<img src="https:\/\/is1-ssl\.mzstatic\.com\/image\/thumb\/(?:home|settings)\//g) ?? []).length, 2);
  assert.match(view, /home\/640x640bb\.png/);
  assert.match(view, /settings\/640x640bb\.png/);
  assert.match(view, /2 of 3/);
  assert.match(view, /demo\.mov/);
  assert.match(view, /tour\.mov/);
  assert.equal((view.match(/Open preview/g) ?? []).length, 2);
});

test('capabilities render roles, endpoint links and limitations safely', async () => {
  const h = backendHarness();
  h.controller.selectApp('111');
  await Promise.all([h.controller.load('apps'), h.controller.load('capabilities', { appId: '111' })]);
  h.controller.setTab('capabilities');
  const view = render(h.controller);
  assert.match(view, /Sales and Reports/);
  assert.match(view, /Account Holder/);
  assert.match(view, /not a per-endpoint guarantee/);
  assert.match(view, /https:\/\/appstoreconnect\.apple\.com\/sales-and-trends/);
  assert.match(view, /Only SALES or SUBSCRIPTION reports/);
  assert.match(view, /requires explicit confirmation/);
  assert.match(view, /mutation operation/);
});

test('analytics renders real metric values, safe segment links and sales report choices', async () => {
  const h = backendHarness();
  h.controller.selectApp('111');
  await Promise.all([
    h.controller.load('apps'),
    h.controller.load('metrics', { appId: '111' }),
    h.controller.load('diagnostics', { appId: '111' }),
    h.controller.load('analyticsRequests', { appId: '111' }),
    h.controller.load('analyticsReports', { requestId: 'request-1' }),
    h.controller.load('analyticsInstances', { reportId: 'report-1' }),
    h.controller.load('analyticsSegments', { instanceId: 'instance-1' }),
  ]);
  h.controller.setTab('analytics');
  const view = render(h.controller);
  assert.match(view, /launchTime/);
  assert.match(view, />420</);
  assert.match(view, /ms/);
  assert.match(view, /hangRate/);
  assert.match(view, /0\.5 %/);
  assert.doesNotMatch(view, /dataPoints/);
  assert.match(view, /https:\/\/iosapps\.itunes\.apple\.com\/itunes-assets\/segment\.gz/);
  assert.doesNotMatch(view, /javascript:alert/);
  assert.match(view, /No safe download URL returned\./);
  assert.match(view, /SALES · Sales/);
  assert.match(view, /SUBSCRIPTION · Subscriptions/);
});

test('sales report selection sends the supported Python body object', async () => {
  const h = backendHarness();
  const subscription = await h.controller.load('sales',
    { vendorNumber: '12345678', body: { reportType: 'SUBSCRIPTION' } });
  assert.equal(subscription.status, 'success');
  assert.deepEqual(h.calls.at(-1).payload.request.args,
    { vendorNumber: '12345678', body: { reportType: 'SUBSCRIPTION' }, maxPages: 1 });
  assert.equal(subscription.items[0].reportType, 'SUBSCRIPTION');

  const sales = await h.controller.load('sales',
    { vendorNumber: '12345678', body: { reportType: 'SALES' } });
  assert.equal(sales.items[0].reportType, 'SALES');
});

test('dashboard SSR covers skeleton, empty and error states without invoking Tauri', async () => {
  const idle = new AscController({ invoke: null });
  const skeleton = render(idle);
  assert.match(skeleton, /aria-busy="true"/);
  assert.match(skeleton, /Loading App Store Connect data/);
  idle.dispose();

  const emptyHarness = harness(() => success([]));
  await emptyHarness.controller.load('apps');
  const empty = render(emptyHarness.controller);
  assert.match(empty, /No App Store Connect app selected/);

  const errorHarness = harness(() => failure('unauthorized', 'Sign in again.'));
  await errorHarness.controller.load('apps');
  const error = render(errorHarness.controller);
  assert.equal((error.match(/role="alert"/g) ?? []).length, 1, 'only one alert renders when no app is selected');
  assert.match(error, /Sign in again/);
  assert.match(error, /unauthorized/);
  assert.match(error, /Retry/);
  assert.match(error, /asc-badge--neutral">No app selected<\/span>/);
  assert.doesNotMatch(error, /Status unavailable/);
  assert.doesNotMatch(error, /asc-badge--danger/);
});

test('cold-mount ASC unavailable state shows one calm setup status and neutral badge without alerts', async () => {
  assert.equal(portfolioStatus(null, []), 'No app selected');
  assert.equal(statusTone(portfolioStatus(null, [])), 'neutral');
  assert.equal(portfolioStatus({ id: '1' }, []), 'Not loaded');
  assert.equal(statusTone(portfolioStatus({ id: '1' }, [])), 'neutral');

  for (const [label, responder] of [
    ['asc_dashboard_unavailable', () => failure('asc_dashboard_unavailable', 'The App Store Connect dashboard runtime or credential is unavailable.')],
    ['runtime-unavailable', () => Promise.reject(new Error('runtime unavailable'))],
  ]) {
    const coldHarness = harness(responder);
    await coldHarness.controller.load('apps');
    const html = render(coldHarness.controller);
    assert.equal((html.match(/role="alert"/g) ?? []).length, 0, `${label} must not render role="alert" on cold mount`);
    assert.match(html, /role="status"/);
    assert.match(html, /Signing &amp; accounts/);
    assert.match(html, /\.p8/);
    assert.match(html, /Key ID/);
    assert.match(html, /Issuer ID/);
    assert.match(html, /Retry/);
    assert.match(html, /asc-badge--neutral">No app selected<\/span>/);
    assert.doesNotMatch(html, /Status unavailable/);
    assert.doesNotMatch(html, /asc-badge--danger/);
  }
});

test('scoped dashboard CSS uses semantic variables and avoids global theme selectors', () => {
  const css = readFileSync(fileURLToPath(new URL('../src/components/store-console/AppleStoreDashboard.css', import.meta.url)), 'utf8');
  assert.match(css, /\.asc-dashboard\s*\{/);
  assert.match(css, /--asc-surface:/);
  assert.match(css, /--asc-text:/);
  assert.match(css, /--asc-accent:/);
  assert.match(css, /--asc-danger:/);
  assert.match(css, /var\(--asc-surface\)/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  assert.doesNotMatch(css, /(^|\n)(html|body|:root|button|select|input|\.card|\.button)\s*\{/m);
  assert.doesNotMatch(css, /@import/u);
});

test('ASC links require an explicit HTTPS authority and control-free raw input', () => {
  for (const url of ['https:apps.apple.com', 'https:///apps.apple.com', '//apps.apple.com',
    'file:///apps.apple.com', 'https://apps.apple.com/a\nb', 'https://apps.apple.com/a\tb',
    'https://apps.apple.com/a\0b', 'https://apps.apple.com/a\u0085b']) {
    assert.equal(safeAscUrl(url), null);
  }
});

test('worker diagnostics and credential fields stay outside Apple state and query keys', () => {
  const marker = 'opaque-diagnostic-marker';
  for (const code of ['unauthorized', marker, 'constructor']) {
    const result = parseAscResponse({ ok: false, error: { code, message: marker } });
    assert.equal(result.ok, false);
    assert.ok(!JSON.stringify(result).includes(marker));
    assert.ok(!JSON.stringify(ascErrorFrom({ code, message: marker })).includes(marker));
  }
  assert.equal(ascRequest('metrics', { appId: '1', body: { accessToken: marker } }), null);
  for (const entry of [{ id: '1', privateKey: marker }, { id: '1', value: 'Bearer synthetic-test-value' },
    { id: '1', value: Infinity }, { id: '1', value: NaN }]) {
    assert.equal(parseAscResponse({ ok: true, data: { items: [entry], hasMore: false } }), null);
  }
});

test('native deletion waits for preparation of the selected response', async () => {
  for (const returnedId of ['7001', '7002']) {
    const pending = deferred();
    const writes = [];
    const invoke = Object.assign(async (_command, { request }) => {
      writes.push(request.operation);
      return success([]);
    }, {
      prepareDelete(id) {
        assert.equal(id, '7001');
        return pending.promise;
      },
    });
    const controller = new AscController({ invoke });
    controller.selectApp('111');
    const selection = controller.prepareDelete('7001', '5001');
    const approval = controller.approve(selection.prepared);
    assert.deepEqual(writes, []);
    pending.resolve(success([{ id: returnedId }]));
    assert.equal((await approval).ok, returnedId === '7001');
    assert.deepEqual(writes, returnedId === '7001' ? ['deleteResponse'] : []);
    controller.dispose();
  }
});
