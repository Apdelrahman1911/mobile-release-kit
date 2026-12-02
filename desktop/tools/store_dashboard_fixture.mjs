// Serialized only into the verifier's isolated browser context. Keep this
// function self-contained and expose only known read operations.
export function storeDashboardFixture(command, request) {
  const bundleId = 'com.example.northstar';
  const name = 'Northstar Notes';
  const appId = '11001';
  if (command === 'play_dashboard' && request?.action === 'snapshot' && request.packageName === bundleId) {
    return {
      packageName: bundleId,
      details: { packageName: bundleId, title: name, developerName: 'Example Studio', defaultLanguage: 'en-US' },
      listings: [{ language: 'en-US', title: name, shortDescription: 'Organize notes offline.' }],
      tracks: [{ track: 'internal', releases: [{ name: '1.2.3', versionCodes: [42], status: 'completed' }] }],
      reviews: [{ reviewId: 'review-001', authorName: 'Example tester', rating: 4, language: 'en-US',
        text: 'Offline search worked during the trip.', submittedAt: '2026-01-01T12:00:00Z', reply: null }],
    };
  }
  if (command !== 'asc_dashboard' || !request) return undefined;
  let items;
  if (request.operation === 'apps') {
    items = [{ id: appId, bundleId, name, sku: 'NS-001', versionString: '1.2.3', appStoreState: 'IN_REVIEW' }];
  } else if (request.args?.appId === appId && request.operation === 'versions') {
    items = [{ id: '12001', appId, versionString: '1.2.3', appStoreState: 'IN_REVIEW', platform: 'IOS' }];
  } else if (request.args?.appId === appId && request.operation === 'reviews') {
    items = [{ id: '13001', rating: 5, title: 'Easy to search', body: 'Found my note while offline.',
      reviewerNickname: 'Example reader', createdDate: '2026-01-02T12:00:00Z', territory: 'USA' }];
  } else {
    return undefined;
  }
  return { ok: true, data: { items, total: items.length, hasMore: false } };
}
