import { useEffect, useId, useRef, useState } from 'react';
import { Icon, type IconName } from '../components/Icon.tsx';
import { workspacePages } from '../components/WorkspaceNavigation.tsx';
import type { Page } from '../types.ts';
import { Dialog, DialogContent, DialogTitle } from './dialog.tsx';

type Theme = 'light' | 'dark' | 'system';
interface PaletteActions {
  onNavigate: (page: Page) => void;
  onTheme: (theme: Theme) => void;
  onToggleSidebar: () => void;
  onToggleDetails: () => void;
}

const keywords: Record<Page, string> = {
  dashboard: 'home dashboard', releases: 'build release checks', 'store-console': 'testflight play apple google',
  metadata: 'metadata screenshots description', credentials: 'vault key credentials certificates',
  github: 'git branches history', environment: 'environment toolchain sdk xcode', settings: 'configuration project',
  artifacts: 'ipa aab apk artifacts archive', recovery: 'recovery resume', automation: 'cli agent',
};

type Command = { id: string; group: 'Pages' | 'Appearance & View'; label: string; terms: string; icon: IconName; select: () => void; shortcut?: string };

export function paletteCommands(actions: PaletteActions, collapsed: boolean, modifier: string): Command[] {
  const pages: Command[] = (Object.keys(workspacePages) as Page[]).map(page => ({
    ...workspacePages[page], id: page, group: 'Pages', terms: workspacePages[page].hint + ' ' + keywords[page],
    select: () => actions.onNavigate(page),
  }));
  const themes = { light: 'sun', dark: 'moon', system: 'monitor' } as const;
  const preferences: Command[] = (Object.keys(themes) as Theme[]).map(theme => ({
    id: 'theme-' + theme, group: 'Appearance & View', label: theme.charAt(0).toUpperCase() + theme.slice(1) + ' theme',
    icon: themes[theme], terms: 'appearance color scheme', select: () => actions.onTheme(theme),
  }));
  return [...pages, ...preferences,
    { id: 'toggle-sidebar', group: 'Appearance & View', label: collapsed ? 'Expand sidebar' : 'Collapse sidebar',
      icon: collapsed ? 'panelLeftOpen' : 'panelLeftClose', terms: 'toggle navigation', shortcut: modifier + 'B', select: actions.onToggleSidebar },
    { id: 'toggle-details', group: 'Appearance & View', label: 'Toggle technical details', icon: 'list', terms: 'show hide advanced', select: actions.onToggleDetails },
  ];
}

export function filterCommands(commands: Command[], query: string) {
  const tokens = query.trim().toLowerCase().split(/\s+/);
  return commands.filter(command => {
    const searchable = (command.label + ' ' + command.terms).toLowerCase();
    return tokens.every(token => searchable.includes(token));
  });
}

export function moveCommandIndex(index: number, direction: 1 | -1, count: number) {
  return count ? (index + direction + count) % count : 0;
}

function anotherModalOpen() {
  return document.querySelector('dialog[open]:not(.command-palette), :not(dialog)[role="dialog"], [role="alertdialog"]') !== null;
}

function closePaletteDialog() {
  if (typeof document === 'undefined' || typeof document.querySelector !== 'function') return;
  const dialog = document.querySelector('dialog.command-palette[open]');
  if (!dialog) return;
  if (typeof (dialog as HTMLDialogElement).close === 'function') {
    (dialog as HTMLDialogElement).close();
  } else {
    dialog.removeAttribute?.('open');
  }
}

export function selectPaletteCommand(command: Command, close: () => void) {
  if (anotherModalOpen()) return;
  closePaletteDialog();
  close();
  command.select();
}

const COMMAND_GROUPS = ['Pages', 'Appearance & View'] as const;

export function orderGroupedCommands(commands: Command[]): Command[] {
  return COMMAND_GROUPS.flatMap(group => commands.filter(command => command.group === group));
}

export function CommandResults({ commands, modifier, close }: { commands: Command[]; modifier: string; close: () => void }) {
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const restoreFocusRef = useRef(true);
  const list = useId();
  const matches = orderGroupedCommands(filterCommands(commands, query));
  const grouped = COMMAND_GROUPS.map(group => ({
    group,
    items: matches.filter(command => command.group === group),
  })).filter(section => section.items.length > 0);
  const active = matches[index];
  const optionId = (command: Command) => list + '-' + command.id;
  const activeId = active && optionId(active);
  const runPaletteCommand = (command: Command) => {
    selectPaletteCommand(command, () => {
      restoreFocusRef.current = command.group !== 'Pages';
      close();
    });
  };
  useEffect(() => {
    if (activeId) document.getElementById(activeId)?.scrollIntoView({ block: 'nearest' });
  }, [activeId]);

  return <DialogContent className="command-palette" showClose={false} initialFocusRef={input} restoreFocusRef={restoreFocusRef} aria-describedby={undefined}>
    <DialogTitle className="ui-sr-only">Quick jump</DialogTitle>
    <div className="command-search">
      <Icon name="search" size={18} />
      <input ref={input} role="combobox" aria-label="Search pages and preferences" aria-autocomplete="list"
        aria-expanded="true" aria-controls={list} aria-activedescendant={activeId}
        placeholder="Search pages and preferences…" value={query}
        onChange={event => { setQuery(event.target.value); setIndex(0); }}
        onKeyDown={event => {
          if (event.nativeEvent.isComposing) return;
          if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            setIndex(moveCommandIndex(index, event.key === 'ArrowDown' ? 1 : -1, matches.length));
          } else if (event.key === 'Enter') {
            event.preventDefault();
            if (active && !event.repeat) runPaletteCommand(active);
          }
        }} />
      <button type="button" className="command-dismiss" aria-label="Esc, close quick jump" onClick={close}><kbd>Esc</kbd></button>
    </div>
    <div className="command-list" id={list} role="listbox" aria-label="Matching commands">
      {grouped.map(({ group, items }) => (
        <div key={group} role="group" aria-label={group}>
          <div className="command-group-title" aria-hidden="true">{group}</div>
          {items.map(command => <div key={command.id} id={optionId(command)} role="option"
            aria-selected={command === active} onMouseDown={event => event.preventDefault()}
            onClick={() => runPaletteCommand(command)} className="command-option">
            <Icon name={command.icon} size={16} /><span>{command.label}</span>
            {command.shortcut && <kbd>{command.shortcut}</kbd>}
          </div>)}
        </div>
      ))}
    </div>
    {!matches.length && <p role="status" className="command-empty">No matching pages or preferences.</p>}
    <footer className="command-hints">
      <span><kbd><span aria-hidden="true">↑↓</span><span className="ui-sr-only">Up and down arrows</span></kbd> Navigate</span>
      <span><kbd><span aria-hidden="true">↵</span><span className="ui-sr-only">Enter</span></kbd> Select</span>
      <span><kbd>Esc</kbd> Close</span>
      <span><kbd>{modifier}B</kbd> Toggle sidebar after close</span>
    </footer>
  </DialogContent>;
}

export function handlePaletteShortcut(event: KeyboardEvent, toggle: () => void) {
  if (event.defaultPrevented || event.isComposing || event.shiftKey || event.altKey ||
      !(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== 'k' || anotherModalOpen()) return;
  event.preventDefault();
  if (!event.repeat) toggle();
}

export function CommandPalette({ collapsed, ...actions }: PaletteActions & { collapsed: boolean }) {
  const [open, setOpen] = useState(false);
  const triggerId = useId();
  const nav = globalThis.navigator as (Navigator & { userAgentData?: { platform?: string } }) | undefined;
  const platform = nav?.userAgentData?.platform || nav?.platform || nav?.userAgent || '';
  const modifier = /Mac|iPhone|iPad|macOS/i.test(platform) ? '⌘' : 'Ctrl+';
  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => handlePaletteShortcut(event, () => setOpen(current => !current));
    window.addEventListener('keydown', shortcut);
    return () => window.removeEventListener('keydown', shortcut);
  }, []);

  return <Dialog open={open} onOpenChange={setOpen}>
    <button type="button" className="command-trigger" id={triggerId} aria-label="Quick jump"
      aria-labelledby={`${triggerId} ${triggerId}-shortcut`} aria-haspopup="dialog"
      aria-expanded={open} aria-keyshortcuts="Meta+K Control+K" title={'Quick jump (' + modifier + 'K)'}
      onClick={() => { if (!anotherModalOpen()) setOpen(true); }}>
      <Icon name="search" size={15} /><span>Quick jump…</span>{' '}<bdi id={`${triggerId}-shortcut`} className="command-shortcut-bdi"><kbd>{modifier}K</kbd></bdi>
    </button>
    {open && <CommandResults modifier={modifier} commands={paletteCommands(actions, collapsed, modifier)} close={() => setOpen(false)} />}
  </Dialog>;
}
