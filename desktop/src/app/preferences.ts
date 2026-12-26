export type ThemePreference = 'light' | 'dark' | 'system';

export const THEME_KEY = 'mrk.theme';
export const SIDEBAR_KEY = 'mrk.sidebar.collapsed';
export const SIDEBAR_COLLAPSE_WIDTH = 1120;

export const THEME_OPTIONS = [
  { value: 'light', label: 'Light', ariaLabel: 'Use light appearance', icon: 'sun' },
  { value: 'dark', label: 'Dark', ariaLabel: 'Use dark appearance', icon: 'moon' },
  { value: 'system', label: 'System', ariaLabel: 'Follow system appearance', icon: 'monitor' },
] as const;

export function nextThemeForKey(current: ThemePreference, key: string): ThemePreference | null {
  const index = THEME_OPTIONS.findIndex((option) => option.value === current);
  const safeIndex = index >= 0 ? index : 0;
  if (key === 'ArrowRight' || key === 'ArrowDown') {
    return THEME_OPTIONS[(safeIndex + 1) % THEME_OPTIONS.length]?.value ?? null;
  }
  if (key === 'ArrowLeft' || key === 'ArrowUp') {
    return THEME_OPTIONS[(safeIndex - 1 + THEME_OPTIONS.length) % THEME_OPTIONS.length]?.value ?? null;
  }
  if (key === 'Home') return 'light';
  if (key === 'End') return 'system';
  return null;
}

export function collapsedOnLoad(): boolean {
  try {
    const stored = globalThis.localStorage?.getItem(SIDEBAR_KEY);
    if (stored === '1' || stored === '0') return stored === '1';
  } catch { /* use width preference */ }
  return typeof globalThis.innerWidth === 'number' && globalThis.innerWidth < SIDEBAR_COLLAPSE_WIDTH;
}

export function themeOnLoad(): ThemePreference {
  try {
    const stored = globalThis.localStorage?.getItem(THEME_KEY);
    return stored === 'light' || stored === 'dark' || stored === 'system' ? stored : 'system';
  } catch { return 'system'; }
}

export function saveThemePreference(theme: ThemePreference): void {
  try { globalThis.localStorage?.setItem(THEME_KEY, theme); } catch { /* appearance stays for this session */ }
}

export function saveSidebarCollapsed(collapsed: boolean): void {
  try { globalThis.localStorage?.setItem(SIDEBAR_KEY, collapsed ? '1' : '0'); } catch { /* preference stays for this session */ }
}
