import type { Page } from '../types.ts';
import { Icon } from './Icon.tsx';
import type { IconName } from './Icon.tsx';

export const workspacePages: Record<Page, { label: string; icon: IconName; hint: string }> = {
  dashboard: { label: 'Overview', icon: 'dashboard', hint: 'Where your app stands and what to do next' },
  releases: { label: 'Build & release', icon: 'rocket', hint: 'Build, check and deliver a release' },
  'store-console': { label: 'Store Console', icon: 'store', hint: 'Read-only Store integration slots' },
  metadata: { label: 'Store listing', icon: 'metadata', hint: 'Store text and images' },
  credentials: { label: 'Signing & accounts', icon: 'key', hint: 'Signing keys and Store accounts' },
  github: { label: 'GitHub', icon: 'github', hint: 'Repository, workflows and history' },
  environment: { label: 'Build tools', icon: 'environment', hint: 'Check the tools on this computer' },
  settings: { label: 'Project settings', icon: 'settings', hint: 'App name, IDs and release settings' },
  artifacts: { label: 'Build files', icon: 'package', hint: 'Inspect a built app package' },
  recovery: { label: 'Recover work', icon: 'recovery', hint: 'Check interrupted tasks safely' },
  automation: { label: 'Automation', icon: 'terminal', hint: 'Let a command-line tool run approved steps' },
};

const sections: { label: string; pages: Page[] }[] = [
  { label: 'Workspace', pages: ['dashboard', 'releases', 'store-console', 'metadata'] },
  { label: 'Platform & Accounts', pages: ['credentials', 'github', 'environment'] },
  { label: 'Project & Maintenance', pages: ['settings', 'artifacts', 'recovery', 'automation'] },
];

/** Navigation only: choosing a page never starts an operation or changes a draft. */
export function WorkspaceNavigation({ page, onNavigate, attention = {}, collapsed = false }:
  { page: Page; onNavigate: (page: Page) => void; attention?: Partial<Record<Page, boolean>>; collapsed?: boolean }) {
  return <nav className="shell-nav" aria-label="Workspace navigation" data-collapsed={collapsed ? 'true' : undefined}>
    {sections.map((section) => <div className="shell-nav-group" key={section.label}>
      <span className="shell-nav-group-label">
        {section.label}
      </span>
      <ul className="shell-nav-list">
        {section.pages.map((target) => {
          const item = workspacePages[target];
          const current = target === page;
          return <li key={target}>
            <button type="button" title={item.hint} aria-label={item.label} aria-current={current ? 'page' : undefined}
              data-label={item.label} className={`shell-nav-item${current ? ' is-active' : ''}`} onClick={() => onNavigate(target)}>
              <Icon name={item.icon} size={18} />
              <span className="shell-nav-label">{item.label}</span>
              {attention[target] && <span className="shell-nav-attention" role="img" aria-label="Needs attention" />}
            </button>
          </li>;
        })}
      </ul>
    </div>)}
  </nav>;
}
