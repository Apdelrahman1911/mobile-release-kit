import assert from 'node:assert/strict';
import test from 'node:test';
import { paletteCommands, filterCommands, moveCommandIndex } from '../src/ui/command-palette.tsx';

function fixture(collapsed = false) {
  const calls = [];
  const commands = paletteCommands({
    onNavigate: page => calls.push(['page', page]),
    onTheme: theme => calls.push(['theme', theme]),
    onToggleSidebar: () => calls.push(['sidebar']),
    onToggleDetails: () => calls.push(['details']),
  }, collapsed, '⌘');
  return { calls, commands };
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

test('each command invokes only its designated navigation or local display callback', () => {
  const { commands, calls } = fixture();
  for (const command of commands) command.select();
  assert.deepEqual(calls, [
    ...['dashboard', 'releases', 'store-console', 'metadata', 'credentials', 'github', 'environment',
      'settings', 'artifacts', 'recovery', 'automation'].map(page => ['page', page]),
    ['theme', 'light'], ['theme', 'dark'], ['theme', 'system'], ['sidebar'], ['details'],
  ]);
  assert.equal(filterCommands(commands, 'collapse sidebar')[0].shortcut, '⌘B');
  assert.equal(filterCommands(fixture(true).commands, 'expand sidebar')[0].label, 'Expand sidebar');
});
