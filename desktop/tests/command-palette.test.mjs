import assert from 'node:assert/strict';
import test from 'node:test';
import { createElement as h } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { Dialog } from '../src/ui/dialog.tsx';
import { CommandPalette, CommandResults, filterCommands, handlePaletteShortcut, moveCommandIndex, paletteCommands, selectPaletteCommand } from '../src/ui/command-palette.tsx';

function fixture(collapsed = false, modifier = '⌘') {
  const calls = [];
  const actions = {
    onNavigate: page => calls.push(['page', page]),
    onTheme: theme => calls.push(['theme', theme]),
    onToggleSidebar: () => calls.push(['sidebar']),
    onToggleDetails: () => calls.push(['details']),
  };
  return { actions, calls, commands: paletteCommands(actions, collapsed, modifier) };
}

test('quick jump matches labels, hints and aliases without executing a command', () => {
  const { commands, calls } = fixture();
  for (const [query, label] of [
    ['TESTFLIGHT', 'Store Console'], ['reviews', 'Store Console'], ['  google   play ', 'Store Console'],
    ['vault', 'Signing & accounts'], ['key', 'Signing & accounts'], ['aab', 'Build files'],
    ['ipa', 'Build files'], ['computer', 'Build tools'], ['dark theme', 'Dark theme'],
  ]) {
    assert.deepEqual(filterCommands(commands, query).map(item => item.label), [label], query);
  }
  assert.deepEqual(filterCommands(commands, ' '), commands);
  assert.deepEqual(filterCommands(commands, 'zebra'), []);
  assert.deepEqual(calls, []);
});

test('keyboard selection wraps within the filtered list, including zero or one result', () => {
  assert.equal(moveCommandIndex(0, -1, 3), 2);
  assert.equal(moveCommandIndex(2, 1, 3), 0);
  assert.equal(moveCommandIndex(0, 1, 3), 1);
  assert.equal(moveCommandIndex(0, 1, 0), 0);
  assert.equal(moveCommandIndex(0, -1, 1), 0);
});

test('aliases ignore case and leading or trailing whitespace', () => {
  const { calls, commands } = fixture();
  const aliases = [
    ['TestFlight', 'store-console'], ['VaUlT', 'credentials'], ['AAB', 'artifacts'],
    ['IpA', 'artifacts'], ['Xcode', 'environment'], ['PLAY', 'store-console'],
    ['Dark', 'theme-dark'], ['LIGHT', 'store-console', 'theme-light'], // Also matches TestFlight.
    ['TECHNICAL', 'toggle-details'], ['SideBar', 'toggle-sidebar'],
  ];
  for (const [alias, ...ids] of aliases) {
    assert.deepEqual(filterCommands(commands, ' \t' + alias + '\n ').map(item => item.id), ids, alias);
  }
  assert.deepEqual(calls, []);
});

test('metacharacters, embedded NULs and long queries match only literal substrings', () => {
  const { commands } = fixture();
  for (const query of ['[.*+?^${}()|[\\]\\]', '.*', 'vault\0key', 'x'.repeat(65_536)]) {
    assert.deepEqual(filterCommands(commands, query), []);
    const literal = { ...commands[0], terms: 'before' + query + 'after' };
    assert.deepEqual(filterCommands([...commands, literal], query), [literal]);
  }
});

function renderResults(commands, modifier) {
  return renderToStaticMarkup(h(Dialog, { open: true }, h(CommandResults, { commands, modifier, close: assert.fail })));
}

test('an unmatched query renders an empty listbox and announces the empty state', () => {
  const matches = filterCommands(fixture().commands, 'no-such-command');
  assert.deepEqual(matches, []);
  const html = renderResults(matches, 'Ctrl+');
  assert.match(html, /role="listbox"[^>]*><\/div>/);
  assert.match(html, /role="status"[^>]*>No matching pages or preferences\.<\/p>/);
  assert.doesNotMatch(html, /role="option"|aria-activedescendant=/);
});

for (const [platform, modifier] of [['MacIntel', '⌘'], ['Win32', 'Ctrl+'], ['Linux x86_64', 'Ctrl+']]) {
  test('quick jump keyboard hints for ' + platform, t => {
    t.mock.getter(globalThis, 'navigator', () => ({ platform }));
    const { actions, commands } = fixture(false, modifier);
    const trigger = renderToStaticMarkup(h(CommandPalette, { ...actions, collapsed: false }));
    assert.ok(trigger.includes('<kbd>' + modifier + 'K</kbd>'));
    const footer = renderResults(commands, modifier).match(/<footer\b[^>]*>(.*?)<\/footer>/s)?.[1];
    assert.ok(footer, 'visible hints footer');
    const hints = Array.from(footer.matchAll(/<kbd>(.*?)<\/kbd> ([^<]+)/gs), ([, key, action]) =>
      [key.replace(/<[^>]+>/g, ''), action]);
    assert.deepEqual(hints, [
      ['↑↓Up and down arrows', 'Navigate'], ['↵Enter', 'Select'],
      ['Esc', 'Close'], [modifier + 'B', 'Toggle sidebar after close'],
    ]);
    assert.equal(commands.find(command => command.id === 'toggle-sidebar').shortcut, modifier + 'B');
  });
}

test('commands have unique IDs and labels and dispatch exactly one designated callback', () => {
  const pages = ['dashboard', 'releases', 'store-console', 'metadata', 'credentials', 'github',
    'environment', 'settings', 'artifacts', 'recovery', 'automation'];
  const expected = new Map([
    ...pages.map(page => [page, ['page', page]]),
    ...['light', 'dark', 'system'].map(theme => ['theme-' + theme, ['theme', theme]]),
    ['toggle-sidebar', ['sidebar']], ['toggle-details', ['details']],
  ]);
  for (const collapsed of [false, true]) {
    const { commands, calls } = fixture(collapsed);
    assert.equal(commands.length, expected.size);
    assert.deepEqual(new Set(commands.map(item => item.id)), new Set(expected.keys()));
    const labels = commands.map(item => item.label.trim());
    assert.ok(labels.every(Boolean));
    assert.equal(new Set(labels).size, commands.length);
    for (const command of commands) {
      const action = expected.get(command.id);
      assert.equal(command.group, action[0] === 'page' ? 'Pages' : 'Appearance & View', command.id);
      command.select();
      assert.deepEqual(calls.splice(0), [action], command.label);
    }
    assert.equal(commands.find(item => item.id === 'toggle-sidebar').label, collapsed ? 'Expand sidebar' : 'Collapse sidebar');
  }
});

test('the combobox references the selected option and each option has its own ID', () => {
  const { commands } = fixture();
  const html = renderResults(commands, 'Ctrl+');
  const options = Array.from(html.matchAll(/<div\b[^>]*role="option"[^>]*>/g), ([option]) => ({
    id: option.match(/ id="([^"]+)"/)?.[1],
    selected: option.includes('aria-selected="true"'),
  }));
  assert.equal(options.length, commands.length);
  assert.ok(options.every(option => option.id));
  assert.equal(new Set(options.map(option => option.id)).size, commands.length);
  const activeId = html.match(/aria-activedescendant="([^"]+)"/)?.[1];
  assert.ok(activeId);
  assert.deepEqual(options.filter(option => option.selected).map(option => option.id), [activeId]);
});

function replaceGlobal(t, name, value) {
  const previous = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { configurable: true, value });
  t.after(() => {
    if (previous) Object.defineProperty(globalThis, name, previous);
    else delete globalThis[name];
  });
}

test('the persisted technical-details preference controls the disclosure and its toggle', async t => {
  const storage = new Map([['mrk.showTechnicalDetails', '1']]);
  replaceGlobal(t, 'localStorage', {
    getItem: key => storage.get(key) ?? null,
    setItem: (key, value) => storage.set(key, value),
  });
  const { technicalDetailsPreference, TechnicalDetails, TechnicalDetailsToggle } =
    await import('../src/components/TechnicalDetails.tsx');

  assert.equal(technicalDetailsPreference.get(), true);
  for (const shown of [false, true]) {
    technicalDetailsPreference.set(shown);
    assert.equal(storage.get('mrk.showTechnicalDetails'), shown ? '1' : '0');
    assert.equal(renderToStaticMarkup(h(TechnicalDetails)).includes(' open=""'), shown);
    assert.equal(renderToStaticMarkup(h(TechnicalDetailsToggle)).includes(' checked=""'), shown);
  }
});

test('a competing modal blocks the shortcut and command selection until it closes', t => {
  let modal;
  replaceGlobal(t, 'document', { querySelector: () => modal });
  const calls = [];
  const command = { select: () => calls.push('select') };
  const close = () => calls.push('close');
  const toggle = () => calls.push('toggle');
  for (const modifier of ['ctrlKey', 'metaKey']) {
    const event = { key: 'k', [modifier]: true, preventDefault: () => calls.push('preventDefault') };
    modal = {};
    handlePaletteShortcut(event, toggle);
    selectPaletteCommand(command, close);
    assert.deepEqual(calls, [], modifier);
    modal = null;
    handlePaletteShortcut(event, toggle);
    selectPaletteCommand(command, close);
    assert.deepEqual(calls.splice(0), ['preventDefault', 'toggle', 'close', 'select'], modifier);
  }
});

test('shell startup honors valid preferences and falls back to viewport width and system appearance', async t => {
  replaceGlobal(t, 'innerWidth', 900);
  let stored = '__proto__';
  const storage = { getItem: () => stored };
  replaceGlobal(t, 'localStorage', storage);
  const { App, nextThemeForKey } = await import('../src/App.tsx');
  function check(collapsed, appearance) {
    const html = renderToStaticMarkup(h(App));
    assert.equal(html.includes('class="app-shell shell-frame is-collapsed"'), collapsed);
    assert.ok(html.includes('role="radiogroup" aria-label="Appearance"'));
    assert.ok(html.includes('role="radio" aria-checked="true" aria-label="' + appearance + '"'));
    const radios = Array.from(html.matchAll(/<button\b[^>]*role="radio"[^>]*>/g), ([tag]) => ({
      checked: tag.includes('aria-checked="true"'),
      tabIndex: tag.match(/tabindex="([^"]+)"/)?.[1],
      label: tag.match(/aria-label="([^"]+)"/)?.[1],
    }));
    assert.equal(radios.length, 3);
    assert.deepEqual(radios.filter(radio => radio.checked).map(radio => [radio.label, radio.tabIndex]), [[appearance, '0']]);
    assert.ok(radios.filter(radio => !radio.checked).every(radio => radio.tabIndex === '-1'));
  }
  for (stored of ['__proto__', 'invalid', '', 'x'.repeat(65_536), null]) {
    check(true, 'Follow system appearance');
  }
  storage.getItem = () => { throw new DOMException('denied', 'SecurityError'); };
  check(true, 'Follow system appearance');
  Object.defineProperty(globalThis, 'localStorage', { value: undefined });
  check(true, 'Follow system appearance');
  Object.defineProperty(globalThis, 'innerWidth', { value: 1280 });
  check(false, 'Follow system appearance');
  Object.defineProperty(globalThis, 'localStorage', { value: storage });
  for (const [sidebar, theme, label] of [
    ['1', 'light', 'Use light appearance'], ['0', 'dark', 'Use dark appearance'],
    ['1', 'system', 'Follow system appearance'],
  ]) {
    storage.getItem = key => ({ 'mrk.theme': theme, 'mrk.sidebar.collapsed': sidebar })[key] ?? null;
    check(sidebar === '1', label);
  }
  assert.equal(nextThemeForKey('light', 'ArrowRight'), 'dark');
  assert.equal(nextThemeForKey('dark', 'ArrowDown'), 'system');
  assert.equal(nextThemeForKey('system', 'ArrowRight'), 'light');
  assert.equal(nextThemeForKey('light', 'ArrowLeft'), 'system');
  assert.equal(nextThemeForKey('dark', 'ArrowUp'), 'light');
  assert.equal(nextThemeForKey('system', 'Home'), 'light');
  assert.equal(nextThemeForKey('light', 'End'), 'system');
  assert.equal(nextThemeForKey('dark', 'Tab'), null);
});

test('setWindowTheme invokes native set_window_theme best-effort and stays absent in preview', async () => {
  const { createNativeApi } = await import('../src/bridge.ts');
  const { previewApi } = await import('../src/preview.ts');
  assert.equal(previewApi.setWindowTheme, undefined);
  const calls = [];
  const nativeApi = createNativeApi('native', async (command, args) => {
    calls.push([command, args]);
    if (args?.theme === 'dark') throw new Error('platform unsupported');
    return undefined;
  });
  await nativeApi.setWindowTheme?.('light');
  await nativeApi.setWindowTheme?.('dark');
  await nativeApi.setWindowTheme?.('system');
  assert.deepEqual(calls, [
    ['set_window_theme', { theme: 'light' }],
    ['set_window_theme', { theme: 'dark' }],
    ['set_window_theme', { theme: 'system' }],
  ]);
  const unavailableCalls = [];
  const unavailableApi = createNativeApi('unavailable', async (command, args) => {
    unavailableCalls.push([command, args]);
    return undefined;
  });
  await unavailableApi.setWindowTheme?.('dark');
  assert.deepEqual(unavailableCalls, []);
});
