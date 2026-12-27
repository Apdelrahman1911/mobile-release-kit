import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createElement as h } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { Alert, ApprovalGuard, Badge, Button, DataTable, Dialog, DialogContent, DialogTitle } from '../src/ui/index.ts';

const columns = [
  { accessorKey: 'name', header: 'Build', sortable: false },
  { accessorKey: 'version', header: 'Version', align: 'right' },
];

test('DataTable renders a named native table with scoped headers and aligned cells', () => {
  const html = render(h(DataTable, { columns, ariaLabel: 'Builds', rows: [{ name: 'iOS', version: 7 }] }));
  assert.match(html, /<table[^>]*class="ui-table"[^>]*aria-label="Builds"/);
  assert.match(html, /<th\b[^>]*scope="col"[^>]*>Build<\/th>/);
  assert.match(html, /<th\b[^>]*aria-sort="none"[^>]*><button[^>]*><span>Version<\/span>/);
  assert.match(html, /<tbody[^>]*><tr[^>]*><td[^>]*>iOS<\/td><td[^>]*data-align="right"[^>]*>7<\/td>/);
});

test('DataTable announces its empty state in a single cell spanning the columns', () => {
  const html = render(h(DataTable, { columns, rows: [], emptyTitle: 'No builds yet' }));
  assert.match(html, /<td[^>]*colSpan="2"[^>]*><div[^>]*role="status"><strong>No builds yet<\/strong>/i);
  assert.match(html, /aria-live="polite">No rows</);
});

test('a positive page size smaller than one cannot hide all available rows', () => {
  const html = render(h(DataTable, {
    columns, rows: [{ name: 'Android', version: 2 }], pageSize: 0.5, pageSizeOptions: [0.5, 10],
  }));
  assert.match(html, /<td[^>]*>Android<\/td>/);
  assert.match(html, /Showing 1–1 of 1 · Page 1 of 1/);
  assert.doesNotMatch(html, /<option value="0"/);
});

test('Alert and Badge expose semantic tones, announce severity and hide decorative icons', () => {
  for (const [variant, resolved, role] of [
    ['danger', 'destructive', 'alert'], ['warning', 'warning', 'alert'], ['info', 'info', 'status'],
  ]) {
    const alert = render(h(Alert, { variant, icon: '!', title: 'Release' }, 'Details'));
    assert.match(alert, new RegExp('role="' + role + '"'));
    assert.ok(alert.includes('class="ui-alert" data-variant="' + resolved + '"'));
    assert.match(alert, /<span[^>]*aria-hidden="true">!<\/span>/);
  }
  const badge = render(h(Badge, { tone: 'danger', dot: true }, 'Failed'));
  assert.match(badge, /\bui-badge--destructive\b/);
  assert.match(badge, /aria-hidden="true"><\/span>Failed/);
});

test('Dialog close button renders a crisp SVG icon instead of raw × text', () => {
  const html = render(h(Dialog, { defaultOpen: true },
    h(DialogContent, null, h(DialogTitle, null, 'Confirm release'))));
  assert.match(html, /aria-label="Close"[^>]*><svg\b/);
  assert.doesNotMatch(html, /aria-label="Close"[^>]*>(?:<span[^>]*>)?×/);
});

test('ApprovalGuard keeps protected controls disabled while approval is required or unavailable', () => {
  for (const status of ['requires-approval', 'blocked', 'unavailable']) {
    const html = render(h(ApprovalGuard, { status, onRequestApproval: assert.fail }, h(Button, null, 'Release')));
    assert.match(html, /<fieldset[^>]*disabled=""[^>]*><button[^>]*>Release<\/button>/);
    if (status === 'requires-approval') {
      assert.match(html, /<button[^>]*disabled=""[^>]*>Request approval<\/button>/);
    } else {
      assert.doesNotMatch(html, /Request approval<\/button>/);
    }
  }
});

// Run interaction cases against mounted React components in the same isolated
// WKWebView host as the workspace regression suite. Native focus, disabled
// fieldsets, click bubbling and dialog cancel events all matter here.
function tabs({ ui, h, mount, dispatch, check }) {
  const values = ['overview', 'locked', 'history'];
  const changes = [];
  mount(h(ui.Tabs, { defaultValue: values[0], onValueChange: value => changes.push(value) },
    h(ui.TabsList, { 'aria-label': 'Release' }, values.map(value =>
      h(ui.TabsTrigger, { key: value, value, disabled: value === 'locked' }, value))),
    values.map(value => h(ui.TabsContent, { key: value, value }, value))));
  const list = document.querySelector('[role="tablist"][aria-label="Release"]');
  const triggers = [...list.querySelectorAll('[role="tab"]')];
  check(triggers.length === 3 && triggers[1].disabled, 'three tabs, including the disabled middle tab');
  function selection(index) {
    for (const [i, trigger] of triggers.entries()) {
      const selected = i === index;
      const panel = document.getElementById(trigger.getAttribute('aria-controls'));
      check(panel.role === 'tabpanel' && panel.getAttribute('aria-labelledby') === trigger.id, 'panel association');
      check(trigger.getAttribute('aria-selected') === String(selected), 'selected tab');
      check(trigger.tabIndex === (selected ? 0 : -1) && panel.hidden === !selected, 'tab stop and panel visibility');
    }
  }
  selection(0);
  triggers[0].focus();
  for (const [key, index] of [['ArrowRight', 2], ['ArrowRight', 0], ['ArrowLeft', 2], ['Home', 0], ['End', 2]]) {
    dispatch(() => document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true })));
    check(document.activeElement === triggers[index], key + ' focus');
    selection(index);
  }
  check(changes.join() === 'history,overview,history,overview,history', 'one change per navigation');
}

function modal({ ui, h, mount, dispatch, check }, kind) {
  const changes = [];
  const initialFocusRef = { current: null };
  mount(h(ui[kind], { onOpenChange: open => changes.push(open) },
    h(ui[kind + 'Trigger'], null, 'Review'),
    h(ui[kind + 'Content'], { initialFocusRef },
      h(ui[kind + 'Title'], null, 'Confirm release'),
      h(ui[kind + 'Description'], null, 'Inspect changes'),
      h('button', { ref: initialFocusRef }, 'Inspect'))));
  const trigger = document.querySelector('[aria-haspopup="dialog"]');
  trigger.focus();
  for (const close of ['escape', 'backdrop', 'close button']) {
    dispatch(() => trigger.click());
    const dialog = document.querySelector('dialog[role="dialog"][open]');
    check(dialog.getAttribute('aria-modal') === 'true', 'modal semantics');
    check(dialog.dataset.variant === (kind === 'Sheet' ? 'sheet' : 'dialog'), 'presentation');
    check(document.getElementById(dialog.getAttribute('aria-labelledby')).textContent === 'Confirm release', 'dialog name');
    check(document.activeElement === initialFocusRef.current, 'initial focus');
    dispatch(() => initialFocusRef.current.click());
    check(dialog.open, 'clicking inside keeps the dialog open');
    dispatch(() => {
      // Browser Escape requests dismissal through the native cancel event.
      if (close === 'escape') dialog.dispatchEvent(new Event('cancel', { cancelable: true }));
      else if (close === 'backdrop') dialog.click();
      else dialog.querySelector('[aria-label="Close"]').click();
    });
    check(!dialog.isConnected && document.activeElement === trigger, close + ' restores focus');
  }
  check(changes.join() === 'true,false,true,false,true,false', 'one callback per transition');
}

function approval({ ui, h, mount, dispatch, check }) {
  let requests = 0;
  let releases = 0;
  mount(h(ui.ApprovalGuard, { onRequestApproval: () => requests++ },
    h(ui.Button, { onClick: () => releases++ }, 'Release')));
  const checkbox = document.querySelector('input[type="checkbox"]');
  const [request, release] = document.querySelectorAll('button');
  check(checkbox.labels.length > 0 && !checkbox.checked && request.disabled, 'initial acknowledgment');
  dispatch(() => request.click());
  for (const checked of [true, false, true]) {
    dispatch(() => checkbox.click());
    check(checkbox.checked === checked && request.disabled === !checked, 'checkbox gates the request');
    dispatch(() => release.click());
    if (!checked) dispatch(() => request.click());
    check(requests === 0 && releases === 0, 'no automatic confirmation or release');
  }
  dispatch(() => request.click());
  dispatch(() => request.click());
  check(requests === 1 && releases === 0 && request.disabled, 'one explicit request per acknowledgment');
}

function button({ ui, h, mount, dispatch, check }) {
  let calls = 0;
  for (const state of [{}, { loading: true }, { disabled: true }]) {
    mount(h(ui.Button, { ...state, variant: 'danger', onClick: () => calls++ }, 'Publish'));
    const action = document.querySelector('button');
    check(action.classList.contains('ui-button--destructive'), 'danger alias');
    check(action.disabled === Boolean(state.disabled || state.loading), 'native disabled state');
    check(action.getAttribute('aria-busy') === (state.loading ? 'true' : null), 'accessible busy state');
    dispatch(() => action.click());
    check(calls === 1, 'only the enabled click runs');
  }
}

describe('mounted UI interactions', { skip: process.platform !== 'darwin' }, () => {
  let dir;
  before(async () => {
    const { build } = await import('esbuild');
    dir = await mkdtemp(join(tmpdir(), 'mrk-ui-primitives-'));
    const desktop = fileURLToPath(new URL('../', import.meta.url));
    const entry = `
      import { createElement as h } from 'react';
      import { createRoot } from 'react-dom/client';
      import { flushSync as dispatch } from 'react-dom';
      import * as primitives from './src/ui/index.ts';
      import * as modalExports from './src/ui/modal.tsx';
      const warnings = [];
      for (const method of ['warn', 'error']) {
        const log = console[method].bind(console);
        console[method] = (...args) => {
          warnings.push(args.map(String).join(' '));
          log(...args);
        };
      }
      const root = createRoot(document.getElementById('root'));
      const context = { ui: {...primitives, ...modalExports}, h, dispatch,
        mount: tree => dispatch(() => root.render(tree)),
        check: (ok, message) => { if (!ok) throw Error(message); } };
      const cases = { tabs: ${tabs}, modal: ${modal}, approval: ${approval}, button: ${button} };
      cases[document.body.dataset.test](context, document.body.dataset.kind);
      root.unmount();
      window.webkit.messageHandlers.probe.postMessage({ok: true, warnings});
    `;
    await build({ stdin: { contents: entry, resolveDir: desktop }, bundle: true, jsx: 'automatic',
      define: { 'process.env.NODE_ENV': '"development"' }, outfile: join(dir, 'entry.js') });
    execFileSync('xcrun', ['swiftc', '-o', join(dir, 'probe'), join(desktop, 'tests/helpers/WorkspaceNativeProbe.swift')], { timeout: 60_000 });
  });
  after(async () => { if (dir) await rm(dir, { recursive: true, force: true }); });

  for (const [name, scenario] of [
    ['Tabs', 'tabs'], ['Dialog', 'modal'], ['Sheet', 'modal'], ['Modal', 'modal'],
    ['ApprovalGuard', 'approval'], ['Button', 'button'],
  ]) {
    test(name, async () => {
      await writeFile(join(dir, 'index.html'), `<!doctype html><body data-test="${scenario}" data-kind="${name}"><div id="root"></div><script src="/entry.js"></script></body>`);
      const result = spawnSync(join(dir, 'probe'), [dir], { encoding: 'utf8', timeout: 25_000 });
      assert.ifError(result.error);
      assert.equal(result.status, 0, result.stdout + result.stderr);
      assert.deepEqual(JSON.parse(result.stdout), { ok: true, warnings: [] });
    });
  }
});
