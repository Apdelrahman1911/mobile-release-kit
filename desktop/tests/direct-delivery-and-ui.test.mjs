import assert from 'node:assert/strict';
import test from 'node:test';
import { createElement as h } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { Dialog, DialogContent, DialogTitle } from '../src/ui/dialog.tsx';
import { orderGroupedCommands } from '../src/ui/command-palette.tsx';
import { GITHUB_ACCOUNT_MESSAGES } from '../src/githubAccount.tsx';
import { DirectDeliveryPanel, exampleArtifactPath, sanitizeDirectDeliveryError } from '../src/components/store-console/DirectDeliveryPanel.tsx';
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
  assert.ok(sanitizeDirectDeliveryError('x'.repeat(500)).length <= 300);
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
  assert.match(tsx, /build-upload:IOS:\$\{versionString\}/);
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
