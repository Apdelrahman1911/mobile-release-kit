import assert from 'node:assert/strict';
import test from 'node:test';
import { createElement as h } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { Dialog, DialogContent, DialogTitle } from '../src/ui/dialog.tsx';
import { orderGroupedCommands } from '../src/ui/command-palette.tsx';
import { formatCountdown, GITHUB_ACCOUNT_MESSAGES, GitHubAccountPanel } from '../src/githubAccount.tsx';
import {
  BLOCKER_LABELS,
  DeliveryReceiptCard,
  DirectDeliveryPanel,
  ReconcileReportCard,
  evaluatePreviewDelivery,
  exampleArtifactPath,
  humanizeDeliveryCode,
  parsePositiveVersionCode,
  sanitizeDirectDeliveryError,
} from '../src/components/store-console/DirectDeliveryPanel.tsx';
import { appMonogram } from '../src/components/store-console/appleStoreDashboardHelpers.ts';
import { readFileSync } from 'node:fs';

test('DirectDeliveryPanel does not fabricate 1234567890 app ID and sanitizes errors', () => {
  const html = render(h(DirectDeliveryPanel, {
    androidApplicationId: 'com.example.real',
    iosBundleId: 'com.example.real',
    preview: true,
    onOpenAccounts: () => {},
  }));
  assert.doesNotMatch(html, /value="1234567890"/);
  assert.equal(sanitizeDirectDeliveryError({}), 'Direct Store delivery request did not complete.');
  assert.equal(
    sanitizeDirectDeliveryError(new Error('Authorization: Bearer super_secret_token_12345 failed')),
    'Authorization: Bearer [REDACTED] failed',
  );
  assert.equal(
    sanitizeDirectDeliveryError('-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----'),
    '[REDACTED]',
  );
  assert.equal(
    sanitizeDirectDeliveryError('Key leak: -----BEGIN EC PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49'),
    'Key leak: [REDACTED]',
  );
  assert.equal(
    sanitizeDirectDeliveryError('Authorization: Basic dXNlcjpwYXNz failed'),
    'Authorization: Basic [REDACTED] failed',
  );
  assert.equal(
    sanitizeDirectDeliveryError('Token eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiIxMjM0NTY3OCJ9.c2lnbmF0dXJlMTIz rejected'),
    'Token [REDACTED] rejected',
  );
  assert.ok(sanitizeDirectDeliveryError('x'.repeat(500)).length <= 300);
  assert.match(html, /aria-pressed="true"/);
  assert.match(html, /aria-pressed="false"/);
});

test('GitHubAccount allowlist includes all native messages and removes dead client-ID error', () => {
  for (const expected of [
    'GitHub returned an invalid response.',
    'Request a new GitHub code.',
    'Request the current GitHub code.',
    'Invalid account action.',
    'The installed window is unavailable.',
    'The GitHub account request did not complete.',
  ]) {
    assert.ok(GITHUB_ACCOUNT_MESSAGES.has(expected), `missing ${expected}`);
  }
  assert.equal(GITHUB_ACCOUNT_MESSAGES.has('The publisher has not configured the GitHub App client ID.'), false);
});

test('GitHubAccountPanel hides Sign out during signedOut/pending and renders pending countdown & Cancel sign-in (#218)', () => {
  assert.equal(formatCountdown(900), '15m 00s');
  assert.equal(formatCountdown(895), '14m 55s');
  assert.equal(formatCountdown(59), '59s');
  assert.equal(formatCountdown(0), '0s');
  assert.equal(formatCountdown(-5), '0s');

  const baseProps = {
    busy: false,
    error: '',
    copyStatus: 'idle',
    projectId: 'project-1',
    repository: 'owner/app',
    canConnect: true,
    onAction: () => {},
    onCopyCode: () => {},
  };

  for (const view of [null, { state: 'signedOut' }]) {
    const html = render(h(GitHubAccountPanel, { ...baseProps, view, remainingSeconds: 0 }));
    assert.match(html, /Sign in with GitHub/);
    assert.doesNotMatch(html, /Sign out and remove saved credential/);
    assert.doesNotMatch(html, /Cancel sign-in/);
  }

  const pendingHtml = render(h(GitHubAccountPanel, {
    ...baseProps,
    view: { state: 'pending', code: 'ABCD-1234', seconds: 900 },
    remainingSeconds: 895,
  }));
  assert.match(pendingHtml, /ABCD-1234/);
  assert.match(pendingHtml, /expires in 14m 55s/);
  assert.match(pendingHtml, /Check authorization/);
  assert.match(pendingHtml, /Cancel sign-in/);
  assert.doesNotMatch(pendingHtml, /Sign out and remove saved credential/);

  const expiredHtml = render(h(GitHubAccountPanel, {
    ...baseProps,
    view: { state: 'pending', code: 'ABCD-1234', seconds: 0 },
    remainingSeconds: 0,
  }));
  assert.match(expiredHtml, /code expired — request a new code/);
  assert.match(expiredHtml, /Cancel sign-in/);
  assert.doesNotMatch(expiredHtml, /Sign out and remove saved credential/);

  const signedInHtml = render(h(GitHubAccountPanel, {
    ...baseProps,
    view: { state: 'signedIn', login: 'octocat', scopes: ['repo'] },
    remainingSeconds: 0,
  }));
  assert.match(signedInHtml, /Signed in as <strong>octocat<\/strong>/);
  assert.match(signedInHtml, /Sign out and remove saved credential/);

  const src = readFileSync(new URL('../src/githubAccount.tsx', import.meta.url), 'utf8');
  assert.equal((src.match(/Sign out and remove saved credential/g) ?? []).length, 1);
});

test('CommandPalette orderGroupedCommands aligns keyboard index order with rendered visual groups', () => {
  const interleaved = [
    { id: 'theme-dark', group: 'Appearance & View', label: 'Dark', terms: '', icon: 'moon', select: () => {} },
    { id: 'dashboard', group: 'Pages', label: 'Overview', terms: '', icon: 'dashboard', select: () => {} },
    { id: 'toggle-sidebar', group: 'Appearance & View', label: 'Sidebar', terms: '', icon: 'panelLeftClose', select: () => {} },
    { id: 'settings', group: 'Pages', label: 'Settings', terms: '', icon: 'settings', select: () => {} },
  ];
  assert.deepEqual(
    orderGroupedCommands(interleaved).map((c) => c.id),
    ['dashboard', 'settings', 'theme-dark', 'toggle-sidebar'],
  );
});

test('ModalContent omits dangling aria-describedby when no DialogDescription is rendered', () => {
  const html = render(h(Dialog, { open: true }, h(DialogContent, null, h(DialogTitle, null, 'Only title'))));
  assert.match(html, /aria-labelledby="/);
  assert.doesNotMatch(html, /aria-describedby="/);
});

test('StoreConsole does not include playAuthMode in controller useMemo dependencies', () => {
  const src = readFileSync(new URL('../src/pages/StoreConsole.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\[accountId,\s*effectiveAndroidId,\s*effectiveIosBundleId,\s*playAuthMode/);
  assert.match(src, /playAuthModeRef/);
});

test('App.tsx does not mount duplicate GitHubDeviceConnection UI', () => {
  const src = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /<GitHubDeviceConnection\b/);
  assert.match(src, /iosAppStoreAppId=\{configuredIosAppStoreAppId\}/);
});

test('DirectDeliveryPanel gates unverified_until_live_64 behind technical-only and resets input font weight', () => {
  const tsx = readFileSync(new URL('../src/components/store-console/DirectDeliveryPanel.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(tsx, /Acknowledge <code>unverified_until_live_64<\/code>/);
  assert.match(tsx, /className="technical-only">\s*\(unverified_until_live_64/);
  assert.match(tsx, /build-upload:\$\{platformName\}:\$\{versionString\}/);
  assert.match(tsx, /className="direct-delivery-form"/);
  assert.doesNotMatch(tsx, /direct-delivery-field--full/);
  const css = readFileSync(new URL('../src/components/store-console/store-console.css', import.meta.url), 'utf8');
  assert.match(css, /\.direct-delivery-field > input,\s*\.direct-delivery-field > select\s*\{[^}]*font-weight:\s*400;/);
  assert.match(css, /\.direct-delivery-check > input\[type="checkbox"\]\s*\{\s*margin:\s*2px 0 0;\s*flex-shrink:\s*0;\s*\}/);
  const styles = readFileSync(new URL('../src/styles.css', import.meta.url), 'utf8');
  assert.match(styles, /:where\(main input\[type="checkbox"\]:not\(\[class\]\)\)/);
});

test('DirectDeliveryPanel path placeholder adapts to Windows vs POSIX and appMonogram guards null app (#192)', () => {
  assert.equal(exampleArtifactPath('app-release.aab', 'Win32'), 'C:\\path\\to\\app-release.aab');
  assert.equal(exampleArtifactPath('App.ipa', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'), 'C:\\path\\to\\App.ipa');
  assert.equal(exampleArtifactPath('App.ipa', 'MacIntel'), '/absolute/path/to/App.ipa');
  assert.equal(exampleArtifactPath('app-release.aab', 'Linux x86_64'), '/absolute/path/to/app-release.aab');
  assert.equal(appMonogram(null), 'A');
  assert.equal(appMonogram(undefined), 'A');
  assert.equal(appMonogram({ id: '1', name: 'Demo App' }), 'D');
});

test('DirectDeliveryPanel maps all Rust/Python blocker and warning codes, uses ref-tracked prop sync, and enforces preview parity (#194)', () => {
  const realCodes = [
    'capability-disabled:storeUploads',
    'invalid-package-name',
    'invalid-track',
    'invalid-release-status',
    'invalid-user-fraction',
    'production-requires-draft-only',
    'forbidden-changes-in-review-behavior',
    'invalid-artifact-kind',
    'production-track-draft-only:requires-separate-production-confirmation',
    'invalid-operation',
    'invalid-app-id',
    'asc-numeric-app-id-required',
    'automatic-release-refused:manual-only',
    'unverified-build-uploads-api-opt-in-required',
    'asc-build-uploads-api-4.1-unverified-until-live-64:use-macos-transporter-or-github-workflow-for-production',
    'invalid-platform',
    'invalid-version-string',
    'invalid-build-version',
    'invalid-beta-localization-id',
    'invalid-beta-group-id',
  ];
  for (const code of realCodes) {
    assert.ok(Object.hasOwn(BLOCKER_LABELS, code), `missing BLOCKER_LABELS entry for ${code}`);
    const label = humanizeDeliveryCode(code);
    assert.doesNotMatch(label, /unverified until live 64/i);
    assert.match(label, /^[A-Z]/, `label for ${code} should be a humanized sentence`);
  }

  // Preview preflight validates packageName and preview prepare refuses when blockers exist
  const badPkg = evaluatePreviewDelivery({
    provider: 'google-play',
    packageName: 'not-a-package',
    track: 'internal',
    releaseStatus: 'draft',
    userFraction: '0.1',
    appId: '',
    ascOperation: 'testflight-beta-notes',
    versionString: '1.0.0',
    betaLocalizationId: '',
    betaGroupId: '',
    allowUnverifiedIpa: false,
  }, 'prepare');
  assert.equal(badPkg.preflight.ready, false);
  assert.ok(badPkg.preflight.blockers.includes('invalid-package-name'));
  assert.equal(badPkg.prepared, null);

  // Uppercase PRODUCTION is treated as production track
  const upperProd = evaluatePreviewDelivery({
    provider: 'google-play',
    packageName: 'com.example.app',
    track: 'PRODUCTION',
    releaseStatus: 'completed',
    userFraction: '0.1',
    appId: '',
    ascOperation: 'testflight-beta-notes',
    versionString: '1.0.0',
    betaLocalizationId: '',
    betaGroupId: '',
    allowUnverifiedIpa: false,
  }, 'prepare');
  assert.equal(upperProd.preflight.ready, false);
  assert.ok(upperProd.preflight.blockers.includes('production-requires-draft-only'));
  assert.equal(upperProd.prepared, null);

  // Preview prepare enforces required TestFlight fields (matching Rust & Python fail-closed parity)
  const tfNotesMissing = evaluatePreviewDelivery({
    provider: 'app-store-connect',
    packageName: '',
    track: 'internal',
    releaseStatus: 'draft',
    userFraction: '0.1',
    appId: '1234567890',
    ascOperation: 'testflight-beta-notes',
    versionString: '1.0.0',
    betaLocalizationId: '',
    whatsNew: '',
    betaGroupId: '',
    allowUnverifiedIpa: false,
  }, 'prepare');
  assert.equal(tfNotesMissing.preflight.ready, false);
  assert.ok(tfNotesMissing.preflight.blockers.includes('invalid-beta-localization-id'));
  assert.ok(tfNotesMissing.preflight.blockers.includes('invalid-whats-new'));
  assert.equal(tfNotesMissing.prepared, null);

  const tfNotesValid = evaluatePreviewDelivery({
    provider: 'app-store-connect',
    packageName: '',
    track: 'internal',
    releaseStatus: 'draft',
    userFraction: '0.1',
    appId: '1234567890',
    ascOperation: 'testflight-beta-notes',
    versionString: '1.0.0',
    betaLocalizationId: 'loc-42',
    whatsNew: 'Bug fixes for beta testers',
    betaGroupId: '',
    allowUnverifiedIpa: false,
  }, 'prepare');
  assert.equal(tfNotesValid.prepared?.target, 'testflight-localization:loc-42');

  const tfGroupMissingBuild = evaluatePreviewDelivery({
    provider: 'app-store-connect',
    packageName: '',
    track: 'internal',
    releaseStatus: 'draft',
    userFraction: '0.1',
    appId: '1234567890',
    ascOperation: 'testflight-group-assign',
    versionString: '1.0.0',
    betaLocalizationId: '',
    betaGroupId: 'grp-42',
    buildId: '',
    allowUnverifiedIpa: false,
  }, 'prepare');
  assert.equal(tfGroupMissingBuild.preflight.ready, false);
  assert.ok(tfGroupMissingBuild.preflight.blockers.includes('invalid-build-id'));
  assert.equal(tfGroupMissingBuild.prepared, null);

  const tfGroup = evaluatePreviewDelivery({
    provider: 'app-store-connect',
    packageName: '',
    track: 'internal',
    releaseStatus: 'draft',
    userFraction: '0.1',
    appId: '1234567890',
    ascOperation: 'testflight-group-assign',
    versionString: '1.0.0',
    betaLocalizationId: '',
    betaGroupId: 'grp-42',
    buildId: 'bld-99',
    allowUnverifiedIpa: false,
  }, 'prepare');
  assert.equal(tfGroup.prepared?.target, 'testflight-group:grp-42');

  const playApkPrep = evaluatePreviewDelivery({
    provider: 'google-play',
    packageName: 'com.example.app',
    playAuthMode: 'adc',
    track: 'production',
    releaseStatus: 'draft',
    userFraction: '0.1',
    artifactKind: 'apk',
    allowReplaceProductionDraft: true,
    appId: '',
    ascOperation: 'testflight-beta-notes',
    versionString: '1.0.0',
    betaLocalizationId: '',
    betaGroupId: '',
    allowUnverifiedIpa: false,
  }, 'prepare');
  assert.equal(playApkPrep.prepared?.operation, 'play-apk-upload');
  assert.equal(playApkPrep.prepared?.requiresProductionConfirm, true);

  const ascIpaMac = evaluatePreviewDelivery({
    provider: 'app-store-connect',
    packageName: '',
    track: 'internal',
    releaseStatus: 'draft',
    userFraction: '0.1',
    appId: '1234567890',
    ascOperation: 'ipa-build-upload',
    platformName: 'MAC_OS',
    versionString: '2.0.0',
    buildVersion: '205',
    betaLocalizationId: '',
    betaGroupId: '',
    allowUnverifiedIpa: true,
  }, 'prepare');
  assert.equal(ascIpaMac.prepared?.target, 'build-upload:MAC_OS:2.0.0');

  const tsx = readFileSync(new URL('../src/components/store-console/DirectDeliveryPanel.tsx', import.meta.url), 'utf8');
  assert.match(tsx, /prevAndroidIdRef/);
  assert.match(tsx, /prevIosAppIdRef/);
  assert.match(tsx, /prevPlayAuthModeRef/);
  assert.doesNotMatch(tsx, /\[androidApplicationId,\s*packageName\]/);
  assert.doesNotMatch(tsx, /\[iosAppStoreAppId,\s*appId\]/);
  assert.match(tsx, /function resetReview\(\)\s*\{\s*setPreflight\(null\);/);
  assert.match(tsx, /\{!isProductionTrack && <option value="halted">halted<\/option>\}/);
  assert.match(tsx, /playArtifactPath/);
  assert.match(tsx, /ascArtifactPath/);
  assert.match(tsx, /allowReplaceProductionDraft/);
  assert.match(tsx, /authMode:\s*playAuthMode/);
  assert.doesNotMatch(tsx, /style=\{\{/);
});

test('DirectDeliveryPanel renders Play authMode, Reconcile section, DeliveryReceiptCard, and ReconcileReportCard (#217)', () => {
  const panelHtml = render(h(DirectDeliveryPanel, {
    androidApplicationId: 'com.example.live',
    iosBundleId: 'com.example.live',
    iosAppStoreAppId: '9876543210',
    initialPlayAuthMode: 'adc',
    preview: true,
    onOpenAccounts: () => {},
  }));
  assert.match(panelHtml, /Authentication source/);
  assert.match(panelHtml, /Application Default Credentials \(ADC\)/);
  assert.match(panelHtml, /Reconcile live Store state/);
  assert.match(panelHtml, /Expected version code/);
  assert.match(panelHtml, /Live Store reconciliation requires the installed desktop app/);
  assert.equal(parsePositiveVersionCode('108'), 108);
  assert.equal(parsePositiveVersionCode('0'), null);
  assert.equal(parsePositiveVersionCode('-5'), null);
  assert.equal(parsePositiveVersionCode('12.5'), null);

  const receiptHtml = render(h(DeliveryReceiptCard, {
    receipt: {
      provider: 'google-play',
      operation: 'play-aab-upload',
      appIdentifier: 'com.example.live',
      target: 'track:internal',
      releaseMode: 'draft',
      confirmationDigest: 'a'.repeat(64),
      verificationStatus: 'cross-platform-rest-ready-awaiting-live-64',
      outcome: { versionCode: 108, editId: 'edit-9', committed: true, preservedReleases: 1 },
    },
  }));
  assert.match(receiptHtml, /Delivery receipt/);
  assert.match(receiptHtml, /play-aab-upload/);
  assert.match(receiptHtml, /108/);
  assert.match(receiptHtml, /edit-9/);

  const matchedHtml = render(h(ReconcileReportCard, {
    report: {
      provider: 'app-store-connect',
      appIdentifier: 'bu-101',
      target: 'build-upload:bu-101',
      matched: true,
      observed: { id: 'bu-101', state: 'COMPLETE', cfBundleVersion: '108', platform: 'IOS' },
    },
  }));
  assert.match(matchedHtml, /Matched/);
  assert.match(matchedHtml, /COMPLETE/);
  assert.match(matchedHtml, /bu-101/);

  const unmatchedHtml = render(h(ReconcileReportCard, {
    report: {
      provider: 'google-play',
      appIdentifier: 'com.example.live',
      target: 'track:internal',
      matched: false,
      observed: { track: 'internal', releases: [{ status: 'draft', versionCodes: ['107'] }] },
    },
  }));
  assert.match(unmatchedHtml, /Not yet matched/);
  assert.match(unmatchedHtml, /107/);

  const consoleSrc = readFileSync(new URL('../src/pages/StoreConsole.tsx', import.meta.url), 'utf8');
  assert.match(consoleSrc, /initialPlayAuthMode=\{activePlayAuthMode\}/);
});
