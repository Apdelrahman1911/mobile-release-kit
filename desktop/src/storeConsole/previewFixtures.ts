// Browser-preview-only synthetic fixtures for the Store Console.
// Never imported or used in native Tauri mode; strictly gated on `preview === true`.
import type { AscInvoker } from './ascTypes.ts';
import type { PlayInvoke } from './playTypes.ts';

function normalizeId(value: string, fallback: string): string {
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : fallback;
}

export function createPreviewAscInvoker(bundleIdInput: string, appNameInput: string): AscInvoker {
  const bundleId = normalizeId(bundleIdInput, 'com.example.northstar');
  const appName = normalizeId(appNameInput, 'Northstar Notes');
  const appId = '6449012345';
  const versionId = 'ver-210';
  const localizationId = 'loc-en-us';
  const buildId = 'bld-2104';

  return async (_command, payload) => {
    const { operation, args } = payload.request;
    const itemEnvelope = (items: unknown[], extra: Record<string, unknown> = {}) => ({
      ok: true,
      data: { items, total: items.length, hasMore: false, ...extra },
    });

    switch (operation) {
      case 'apps':
        return itemEnvelope([
          {
            id: appId,
            name: appName,
            bundleId,
            sku: 'NORTHSTAR-IOS-01',
            primaryLocale: 'en-US',
            versionString: '2.1.0',
            latestBuildVersion: '2104',
            appStoreState: 'READY_FOR_SALE',
            liveVersionId: versionId,
            contentRightsDeclaration: 'DOES_NOT_USE_THIRD_PARTY_CONTENT',
          },
        ]);
      case 'versions':
        return itemEnvelope([
          {
            id: versionId,
            appId,
            platform: 'IOS',
            versionString: '2.1.0',
            appStoreState: 'READY_FOR_SALE',
            releaseType: 'MANUAL',
            createdDate: '2026-11-18T14:20:00Z',
            copyright: '2026 Example Studio',
            downloadable: true,
          },
          {
            id: 'ver-211',
            appId,
            platform: 'IOS',
            versionString: '2.1.1',
            appStoreState: 'PREPARE_FOR_SUBMISSION',
            releaseType: 'MANUAL',
            createdDate: '2026-12-01T09:15:00Z',
            copyright: '2026 Example Studio',
            downloadable: false,
          },
        ]);
      case 'localizations':
        return itemEnvelope([
          {
            id: localizationId,
            locale: 'en-US',
            description: 'Fast offline notes with local-first sync and encrypted backups.',
            keywords: 'notes,offline,markdown,privacy',
            marketingUrl: 'https://example.com/northstar',
            supportUrl: 'https://example.com/northstar/support',
            promotionalText: 'Instant offline search and dark mode.',
            whatsNew: 'Improved offline search indexing and faster startup.',
          },
        ]);
      case 'appInfos':
        return itemEnvelope([
          {
            id: 'info-210',
            appStoreState: 'READY_FOR_SALE',
            appStoreAgeRating: 'FOUR_PLUS',
            primaryCategory: 'PRODUCTIVITY',
            secondaryCategory: 'UTILITIES',
            localizations: [{ locale: 'en-US', name: appName, subtitle: 'Offline-first markdown notes' }],
          },
        ]);
      case 'availability':
        return itemEnvelope([
          { id: 'avail-1', availableInNewTerritories: true, territoryCount: 175, territories: ['USA', 'GBR', 'DEU', 'CAN', 'JPN'] },
        ]);
      case 'pricing':
        return itemEnvelope([
          { id: 'price-1', baseTerritory: 'USA', customerPrice: '0.00', currency: 'USD', tier: 'Free' },
        ]);
      case 'screenshots':
        return itemEnvelope([
          { id: 'shot-1', screenshotDisplayType: 'APP_IPHONE_67', fileName: '01-overview.png', width: 1290, height: 2796, assetDeliveryState: 'COMPLETE' },
          { id: 'shot-2', screenshotDisplayType: 'APP_IPHONE_67', fileName: '02-search.png', width: 1290, height: 2796, assetDeliveryState: 'COMPLETE' },
        ]);
      case 'previews':
        return itemEnvelope([]);
      case 'builds':
        return itemEnvelope([
          {
            id: buildId,
            version: '2104',
            preReleaseVersion: '2.1.1',
            uploadedDate: '2026-12-01T10:12:00Z',
            expirationDate: '2027-03-01T10:12:00Z',
            expired: false,
            processingState: 'VALID',
            minOsVersion: '16.0',
            usesNonExemptEncryption: false,
            internalBuildState: 'IN_BETA_TESTING',
            externalBuildState: 'READY_FOR_BETA_SUBMISSION',
          },
          {
            id: 'bld-2100',
            version: '2100',
            preReleaseVersion: '2.1.0',
            uploadedDate: '2026-11-15T16:40:00Z',
            expirationDate: '2027-02-13T16:40:00Z',
            expired: false,
            processingState: 'VALID',
            minOsVersion: '16.0',
            usesNonExemptEncryption: false,
            internalBuildState: 'IN_BETA_TESTING',
            externalBuildState: 'IN_BETA_TESTING',
          },
        ]);
      case 'betaGroups':
        return itemEnvelope([
          { id: 'bg-internal', name: 'Core QA Team', isInternalGroup: true, publicLinkEnabled: false, feedbackEnabled: true, testerCount: 8, createdDate: '2026-06-01T00:00:00Z' },
          { id: 'bg-external', name: 'Early Access Beta', isInternalGroup: false, publicLinkEnabled: true, feedbackEnabled: true, testerCount: 142, createdDate: '2026-08-12T00:00:00Z' },
        ]);
      case 'testers':
        return itemEnvelope([
          { id: 'bt-1', email: 'qa@example.com', firstName: 'Example', lastName: 'Tester', inviteType: 'EMAIL', state: 'INSTALLED' },
        ]);
      case 'reviews':
        return itemEnvelope([
          {
            id: 'asc-rev-1',
            rating: 5,
            title: 'Fast offline search',
            body: 'Works reliably on flights without losing edits.',
            reviewerNickname: 'FieldWriter',
            createdDate: '2026-11-29T18:10:00Z',
            territory: 'USA',
            response: null,
          },
          {
            id: 'asc-rev-2',
            rating: 4,
            title: 'Great dark mode, would love tablet shortcuts',
            body: 'Clean layout and fast startup. Please add Cmd+K quick switch on iPad.',
            reviewerNickname: 'DeskUser',
            createdDate: '2026-11-25T11:30:00Z',
            territory: 'DEU',
            response: {
              id: 'asc-resp-2',
              responseBody: 'Thanks for the feedback — keyboard quick-switch is planned for 2.2.',
              lastModifiedDate: '2026-11-26T08:45:00Z',
              state: 'PUBLISHED',
            },
          },
        ]);
      case 'purchases':
        return itemEnvelope([
          { id: 'iap-1', name: 'Sync Vault Lifetime', productId: `${bundleId}.lifetime`, inAppPurchaseType: 'NON_CONSUMABLE', state: 'APPROVED' },
        ]);
      case 'subscriptionGroups':
        return itemEnvelope([
          { id: 'sg-1', referenceName: 'Northstar Pro' },
        ]);
      case 'subscriptions':
        return itemEnvelope([
          { id: 'sub-1', groupName: 'Northstar Pro', name: 'Pro Monthly', productId: `${bundleId}.pro.monthly`, state: 'APPROVED', subscriptionPeriod: 'ONE_MONTH', familySharable: true },
        ]);
      case 'metrics':
        return itemEnvelope([
          { id: 'perf-launch', category: 'LAUNCH', metric: 'launchTime', unit: 'ms', latestValue: 410, platform: 'IOS' },
          { id: 'perf-hang', category: 'HANG', metric: 'hangRate', unit: 'ms/hr', latestValue: 18, platform: 'IOS' },
        ]);
      case 'diagnostics':
        return itemEnvelope([
          { id: 'diag-1', diagnosticType: 'HANGS', signature: 'MarkdownIndex.rebuild', weight: 12.4 },
        ]);
      case 'sales':
        return itemEnvelope([
          { id: 'sales-1', period: '2026-11', units: 1280, proceeds: '420.50', currency: 'USD', note: 'Example preview data only' },
        ]);
      case 'analyticsRequests':
        return itemEnvelope([
          { id: 'an-1', accessType: 'ONGOING', state: 'ACTIVE', reportCount: 4 },
        ]);
      case 'analyticsReports':
      case 'analyticsInstances':
      case 'analyticsSegments':
        return itemEnvelope([]);
      case 'capabilities':
        return itemEnvelope([
          { id: 'apps', area: 'Applications', supported: true, access: 'read', roles: ['Admin', 'App Manager', 'Developer'], summary: 'List accessible apps and bundle identifiers.' },
          { id: 'builds', area: 'TestFlight', supported: true, access: 'read', roles: ['Admin', 'App Manager', 'Developer'], summary: 'Inspect uploaded builds, beta groups, and expiration status.' },
          { id: 'reviews', area: 'Ratings & Reviews', supported: true, access: 'read-write-approved', roles: ['Admin', 'App Manager', 'Customer Support'], summary: 'Read customer reviews and prepare approval-gated developer responses.' },
          { id: 'tax-banking', area: 'Agreements, Tax & Banking', supported: false, access: 'console-only', roles: ['Account Holder', 'Finance'], summary: 'Not exposed by App Store Connect public API; open in App Store Connect web console.' },
        ]);
      case 'prepareResponse': {
        const responseId = `preview-response-${args.reviewId}`;
        return itemEnvelope([{
          id: responseId,
          responseId,
          reviewId: args.reviewId,
          responseBody: args.body,
          previewOnly: true,
          requiresExplicitApproval: true,
        }]);
      }
      default:
        return {
          ok: false,
          error: {
            code: 'preview_only',
            message: 'Browser preview uses example data only and never sends live App Store Connect mutations.',
          },
        };
    }
  };
}

export function createPreviewPlayInvoke(packageNameInput: string, appNameInput: string): PlayInvoke {
  const packageName = normalizeId(packageNameInput, 'com.example.northstar');
  const appName = normalizeId(appNameInput, 'Northstar Notes');

  return async (_command, { request }) => {
    if (request.action === 'prepareReply') {
      return {
        action: 'prepareReply',
        reviewId: request.reviewId ?? '',
        text: request.text ?? '',
        prepared: true,
        submitted: false,
        editRisk: 'none',
        warnings: ['Browser preview uses example data only; nothing will be sent to Google Play.'],
        review: null,
        reply: null,
      };
    }
    if (request.action === 'submitReply') {
      throw new Error('Browser preview uses example data only and never submits live Google Play replies.');
    }
    return {
      packageName,
      fetchedAt: '2026-12-02T16:00:00Z',
      authMode: request.authMode ?? 'adc',
      editDisposed: true,
      details: {
        packageName,
        title: appName,
        developerName: 'Example Studio',
        defaultLanguage: 'en-US',
        contactEmail: 'support@example.com',
        contactWebsite: 'https://example.com/northstar',
      },
      tracks: [
        {
          track: 'production',
          releases: [
            {
              name: '2.1.0 (2100)',
              versionCodes: [2100],
              status: 'completed',
              userFraction: 1,
              releaseNotes: [{ language: 'en-US', text: 'Faster offline search and dark theme polish.' }],
            },
          ],
        },
        {
          track: 'beta',
          releases: [
            {
              name: '2.1.1-beta.1 (2104)',
              versionCodes: [2104],
              status: 'inProgress',
              userFraction: 0.25,
              releaseNotes: [{ language: 'en-US', text: 'Testing incremental sync improvements.' }],
            },
          ],
        },
        {
          track: 'internal',
          releases: [
            {
              name: '2.1.1-rc.2 (2105)',
              versionCodes: [2105],
              status: 'completed',
              userFraction: null,
              releaseNotes: [{ language: 'en-US', text: 'Internal QA build.' }],
            },
          ],
        },
      ],
      bundles: [
        { versionCode: 2105, sha256: 'a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192' },
        { versionCode: 2100, sha256: '1f2e3d4c5b6a79801f2e3d4c5b6a79801f2e3d4c5b6a79801f2e3d4c5b6a7980' },
      ],
      apks: [],
      listings: [
        {
          language: 'en-US',
          title: appName,
          shortDescription: 'Fast, private offline-first markdown notes.',
          fullDescription: 'Organize notes offline with instant full-text search and encrypted backups.',
        },
      ],
      images: [],
      countries: { track: 'production', restOfWorld: true, countries: ['US', 'GB', 'DE', 'CA', 'JP'] },
      testers: [{ track: 'internal', googleGroups: ['qa-testers@example.com'] }],
      reviews: [
        {
          reviewId: 'gp-rev-1',
          authorName: 'Alex M.',
          rating: 5,
          language: 'en-US',
          device: 'Pixel 9',
          androidOsVersion: '15',
          appVersionCode: 2100,
          appVersionName: '2.1.0',
          text: 'Zero lag and completely usable offline on the train.',
          submittedAt: '2026-11-30T15:00:00Z',
          reply: null,
        },
        {
          reviewId: 'gp-rev-2',
          authorName: 'Sora K.',
          rating: 4,
          language: 'en-US',
          device: 'Galaxy S25',
          androidOsVersion: '15',
          appVersionCode: 2100,
          appVersionName: '2.1.0',
          text: 'Solid update. Widget font size could be slightly larger.',
          submittedAt: '2026-11-24T09:12:00Z',
          reply: {
            text: 'Thanks Sora! Larger widget typography is queued for the next release.',
            lastModified: '2026-11-25T10:00:00Z',
          },
        },
      ],
      reviewSummary: { total: 2, averageRating: 4.5, answered: 1, unanswered: 1, counts: { 1: 0, 2: 0, 3: 0, 4: 1, 5: 1 } },
      products: [{ sku: `${packageName}.lifetime`, title: 'Sync Vault Lifetime', status: 'active', purchaseType: 'managedUser', defaultPrice: '19.99 USD' }],
      subscriptions: [{ productId: `${packageName}.pro`, title: 'Northstar Pro', state: 'ACTIVE', basePlans: ['monthly', 'yearly'] }],
      vitals: {
        available: true,
        crashRate: { value: 0.0018, threshold: 0.0109, label: 'User-perceived crash rate' },
        anrRate: { value: 0.0004, threshold: 0.0047, label: 'User-perceived ANR rate' },
        anomalies: [],
        errorIssues: [
          { id: 'err-1', type: 'CRASH', location: 'com.example.northstar.SearchIndex.query', errorCount: 14, distinctUsers: 9 },
        ],
      },
      capabilities: {
        prepareReply: true,
        submitReply: true,
        entries: [
          { id: 'publisher.edits.read', area: 'Tracks & Releases', supported: true, reason: 'Read releases through a temporary edit.' },
          { id: 'publisher.reviews', area: 'Ratings & Reviews', supported: true, reason: 'Prepare replies and review them before submission.' },
          { id: 'reporting.vitals', area: 'Android Vitals & Error Issues', supported: true, reason: 'Inspect crash and ANR rates, anomalies, and error groups.' },
          { id: 'discovery', area: 'Account-wide App Discovery', supported: false, reason: 'Configure each package to read its records.', consoleUrl: 'https://play.google.com/console/developers' },
          { id: 'policy', area: 'Policy Center & Data Safety', supported: false, reason: 'Available in Play Console.', consoleUrl: 'https://play.google.com/console/developers' },
        ],
      },
      consoleLinks: {
        overview: 'https://play.google.com/console/developers',
        releases: 'https://play.google.com/console/developers',
        reviews: 'https://play.google.com/console/developers',
        vitals: 'https://play.google.com/console/developers',
      },
      warnings: [],
    };
  };
}
