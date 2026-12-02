import type { CSSProperties } from 'react';

/**
 * Lucide-style outline icons on a 24×24 grid with a 1.75 stroke. Every shell
 * navigation item, action, status, platform and appearance control has one
 * named glyph so the interface never mixes icon families.
 */
const paths = {
  dashboard: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  settings: 'M4 7h16 M4 17h16 M8 4v6 M16 14v6',
  settings2: 'M20 7h-9 M14 17H5 M17 3a2 2 0 1 0 0 4 2 2 0 0 0 0-4Z M7 13a2 2 0 1 0 0 4 2 2 0 0 0 0-4Z',
  environment: 'M4 4h16v12H4z M8 20h8 M12 16v4 M8 8l-2 2 2 2 M14 12h3',
  key: 'M14.5 9.5a5 5 0 1 1-9-3 5 5 0 0 1 9 3Z M13 13l7 7 M17 17l3-3 M19 19l2-2',
  keyRound: 'M15 7a4 4 0 1 0-3.2 6.4L4 21l3 3 2-2 2 2 2-2 2 2 3-3-6.6-6.6A4 4 0 0 0 15 7Z M16 7h.01',
  metadata: 'M5 3h10l4 4v14H5z M14 3v5h5 M8 12h8 M8 16h6',
  store: 'M3 9l1.6-5h14.8L21 9 M4 9v11h16V9 M9 20v-6h6v6 M3 9h18 M6 6h.01 M10 6h.01',
  github: 'M8 21v-4c-4 1-4-2-6-2 M16 21v-4c0-1-.4-2-1-2 4-.5 6-2 6-6a5 5 0 0 0-1-3c0-1 0-3-.5-3-2 0-3 1-3 1a13 13 0 0 0-9 0S6.5 3 4.5 3C4 4 4 5 4 6a5 5 0 0 0-1 3c0 4 2 5.5 6 6-.6 0-1 1-1 2',
  rocket: 'M14 5c3-3 7-2 7-2s1 4-2 7l-7 7-5-5Z M7 12H3l2-5h7 M12 17v4l5-2v-7 M5 16c-2 0-2 4-2 5 1 0 5 0 5-2 M15 8h.01',
  package: 'M3 7l9-4 9 4v10l-9 4-9-4Z M3 7l9 4 9-4 M12 11v10 M7.5 5l9 4 M15 12.5v3',
  box: 'M3 7l9-4 9 4v10l-9 4-9-4Z M3 7l9 4 9-4 M12 11v10 M7.5 5l9 4',
  recovery: 'M3 11a9 9 0 1 1 2.6 7.3 M3 4v7h7 M12 7v5l3 2',
  history: 'M3 12a9 9 0 1 0 3-6.7L3 8 M3 3v5h5 M12 7v5l4 2',
  folder: 'M3 6h6l2 2h10v12H3z M3 6V4h6l2 2h8v2',
  folderPlus: 'M3 6h6l2 2h10v12H3z M12 12v5 M9.5 14.5h5',
  chevron: 'M9 5l7 7-7 7',
  chevronDown: 'M6 9l6 6 6-6',
  chevronsUpDown: 'M7 9l5-5 5 5 M7 15l5 5 5-5',
  arrow: 'M4 12h16 M14 6l6 6-6 6',
  arrowUpRight: 'M7 17 17 7 M8 7h9v9',
  plus: 'M12 5v14 M5 12h14',
  close: 'M6 6l12 12 M18 6 6 18',
  refresh: 'M20 7a9 9 0 0 0-15-2L2 8 M2 3v5h5 M4 17a9 9 0 0 0 15 2l3-3 M22 21v-5h-5',
  refreshCw: 'M21 12a9 9 0 0 0-15.5-6.2L3 8 M3 3v5h5 M3 12a9 9 0 0 0 15.5 6.2L21 16 M21 21v-5h-5',
  search: 'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14Z M15 15l6 6',
  info: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z M12 11v6 M12 7h.01',
  circleHelp: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z M9.5 9a2.6 2.6 0 1 1 4.2 2.2c-1.1.7-1.7 1.4-1.7 2.8 M12 17h.01',
  shield: 'M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6Z M12 8v5 M12 16h.01',
  shieldCheck: 'M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6Z M8.8 12l2.2 2.2 4.2-4.4',
  lock: 'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3',
  clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z M12 7v5l3 2',
  branch: 'M6 6a2 2 0 1 0 0-4 2 2 0 0 0 0 4Z M6 22a2 2 0 1 0 0-4 2 2 0 0 0 0 4Z M18 10a2 2 0 1 0 0-4 2 2 0 0 0 0 4Z M6 6v12 M6 15c0-5 12-1 12-5',
  android: 'M5 9h14v9H5z M7 9a5 5 0 0 1 10 0 M8 4 6 2 M16 4l2-2 M2 10v6 M22 10v6 M8 18v4 M16 18v4 M9 6h.01 M15 6h.01',
  apple: 'M15 2c0 2-1 4-3 4 0-2 1-4 3-4Z M17 7c-2-1-3 0-5 0s-3-1-5 0c-5 3-2 12 1 14 2 1 2-1 4-1s2 2 4 1c2-1 3-4 4-6-4-2-4-6-1-7l-2-1Z',
  play: 'M8 5v14l11-7Z',
  globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z M3 12h18 M12 3c3 3 3 15 0 18 M12 3c-3 3-3 15 0 18',
  check: 'M5 12l4 4L19 6',
  circleCheck: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z M8 12l2.5 2.5L16 9',
  circleAlert: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z M12 8v5 M12 16h.01',
  circleDashed: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z M12 7v2 M12 15v2 M7 12h2 M15 12h2',
  list: 'M8 6h13 M8 12h13 M8 18h13 M3 6h.01 M3 12h.01 M3 18h.01',
  listFilter: 'M4 6h16 M7 12h10 M10 18h4 M3 3v18',
  inbox: 'M22 12h-6l-2 3h-4l-2-3H2 M5.4 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.4-6.9A2 2 0 0 0 16.8 4H7.2a2 2 0 0 0-1.8 1.1Z',
  help: 'M9 9a3 3 0 1 1 5 2c-2 1-2 2-2 3 M12 17h.01',
  terminal: 'M4 5h16v14H4z M7.5 9.5l3 2.5-3 2.5 M12.5 15h4',
  terminalSquare: 'M3 4h18v16H3z M7 9l2.5 2L7 13 M12 13h4',
  command: 'M9 6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3Z',
  panelLeftClose: 'M3 4h18v16H3z M9 4v16 M16 9l-3 3 3 3',
  panelLeftOpen: 'M3 4h18v16H3z M9 4v16 M13 9l3 3-3 3',
  sun: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z M12 2v2 M12 20v2 M4.9 4.9l1.4 1.4 M17.7 17.7l1.4 1.4 M2 12h2 M20 12h2 M4.9 19.1l1.4-1.4 M17.7 6.3l1.4-1.4',
  moon: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z',
  monitor: 'M3 4h18v12H3z M8 20h8 M12 16v4',
  cpu: 'M9 3h6 M9 21h6 M3 9v6 M21 9v6 M6 6h12v12H6z M9 9h6v6H9z',
  server: 'M4 3h16v6H4z M4 15h16v6H4z M7 6h.01 M7 18h.01 M11 6h4 M11 18h4',
  wrench: 'M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.8-3.8a6 6 0 0 1-7.9 7.9l-6.9 6.9a2.1 2.1 0 0 1-3-3l6.9-6.9a6 6 0 0 1 7.9-7.9Z',
  hammer: 'M14 5l5 5 M12 7l5 5 M3 21l8-8 M14 4l2-2 6 6-2 2Z',
  externalLink: 'M14 3h7v7 M21 3l-9 9 M10 5H5v14h14v-5',
  moreHorizontal: 'M5 12h.01 M12 12h.01 M19 12h.01',
  users: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M9 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z M22 21v-2a4 4 0 0 0-3-3.9 M16 3.1a4 4 0 0 1 0 7.8',
  user: 'M12 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z M4 21c0-4 4-6 8-6s8 2 8 6',
  building: 'M4 21V4h10v17 M14 9h6v12 M8 8h2 M8 12h2 M8 16h2 M17 13h.01 M17 17h.01 M2 21h20',
  layers: 'M12 3 3 8l9 5 9-5Z M3 12l9 5 9-5 M3 16l9 5 9-5',
  tag: 'M3 4h8l10 10-8 8L3 12Z M7.5 8.5h.01',
  spark: 'M12 3l2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5Z',
  eye: 'M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12Z M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z',
  bell: 'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9 M10 21h4',
} as const;

export type IconName = keyof typeof paths;
export function Icon({ name, size = 20, className = '', style, strokeWidth = 1.75 }: {
  name: IconName; size?: number; className?: string; style?: CSSProperties; strokeWidth?: number;
}) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={strokeWidth}
    strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false" className={className} style={style}>
    <path d={paths[name]} />
  </svg>;
}
