import { useRef } from 'react';
import type { ReactNode, RefObject } from 'react';
import { Badge } from '../components/Common.tsx';
import { Icon } from '../components/Icon.tsx';
import { technicalDetailsPreference, TechnicalDetailsToggle } from '../components/TechnicalDetails.tsx';
import { WorkspaceNavigation } from '../components/WorkspaceNavigation.tsx';
import { isDirty } from '../drafts.ts';
import type { ProjectSession } from '../drafts.ts';
import { metadataProjectDirty } from '../metadataText.ts';
import { versionProjectDirty } from '../releaseVersionEditController.ts';
import type { Page } from '../types.ts';
import { CommandPalette } from '../ui/command-palette.tsx';
import { nextThemeForKey, THEME_OPTIONS } from './preferences.ts';
import type { ThemePreference } from './preferences.ts';
import type { DesktopControllers } from './useDesktopControllers.ts';

export interface AppShellChromeProps {
  showTechnicalDetails: boolean;
  sidebarCollapsed: boolean;
  onToggleSidebar: () => void;
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  page: Page;
  currentNavigationLabel: string;
  projects: Record<string, ProjectSession>;
  selectedId: string | null;
  session: ProjectSession | null;
  choosing: boolean;
  chooseDisabled: boolean;
  preview: boolean;
  onSwitchProject: (projectId: string) => void;
  onChooseProject: () => void;
  onNavigate: (page: Page) => void;
  automationAttention: string | null;
  localEditingLabel: string;
  appVersion: string | undefined;
  engineState: string;
  engineLabel: string;
  engineDetail: string;
  loading: boolean;
  refreshReason: string | null;
  onRefresh: () => void;
  runtimeAvailable: boolean;
  sessionBadgeTone: 'warning' | 'neutral';
  sessionBadgeLabel: string;
  mainRef: RefObject<HTMLElement | null>;
  metadataEntries: DesktopControllers['metadataState']['entries'];
  versionEditState: DesktopControllers['versionEditState'];
  children: ReactNode;
  overlays?: ReactNode;
}

export function AppShellChrome({
  showTechnicalDetails,
  sidebarCollapsed,
  onToggleSidebar,
  theme,
  onThemeChange,
  page,
  currentNavigationLabel,
  projects,
  selectedId,
  session,
  choosing,
  chooseDisabled,
  preview,
  onSwitchProject,
  onChooseProject,
  onNavigate,
  automationAttention,
  localEditingLabel,
  appVersion,
  engineState,
  engineLabel,
  engineDetail,
  loading,
  refreshReason,
  onRefresh,
  runtimeAvailable,
  sessionBadgeTone,
  sessionBadgeLabel,
  mainRef,
  metadataEntries,
  versionEditState,
  children,
  overlays,
}: AppShellChromeProps) {
  const themeButtonRefs = useRef<Record<ThemePreference, HTMLButtonElement | null>>({
    light: null,
    dark: null,
    system: null,
  });
  const projectCount = Object.keys(projects).length;

  return <div data-technical={showTechnicalDetails} className={`app-shell shell-frame${sidebarCollapsed ? ' is-collapsed' : ''}`}>
    <a className="skip-link" href="#main-content">Skip to workspace</a>
    <aside className="app-sidebar" aria-label="Application sidebar">
      <div className="shell-sidebar-head">
        <button type="button" className="shell-brand" onClick={() => onNavigate('dashboard')} title="Open Overview">
          <span className="brand-mark"><Icon name="box" size={20} /></span>
          <span className="shell-brand-copy"><strong>Mobile Release Kit</strong></span>
        </button>
      </div>
      <div className="shell-switcher">
        <div className="shell-switcher-head"><span className="shell-switcher-label">Project</span><span className="shell-switcher-count">{projectCount || 'No'} {projectCount === 1 ? 'project' : 'projects'}</span></div>
        <div className="shell-switcher-control">
          <span className="shell-switcher-icon"><Icon name="folder" size={16} /></span>
          <label className="sr-only" htmlFor="project-switch">Current project</label>
          <div className="shell-switcher-select-wrap">
            <select id="project-switch" aria-label="Switch project; unsaved configuration, text and version drafts are retained" value={selectedId ?? ''} onChange={(event) => onSwitchProject(event.target.value)}><option value="" disabled>{choosing ? 'Opening project…' : 'Choose project'}</option>{Object.values(projects).map((entry) => <option key={entry.project.id} value={entry.project.id}>{entry.project.name}{isDirty(entry) ? ' • unsaved config' : ''}{metadataProjectDirty(metadataEntries, entry.project.id) ? ' • unsaved text' : ''}{versionProjectDirty(versionEditState, entry.project.id) ? ' • unsaved version' : ''}</option>)}</select>
            <span className="shell-switcher-chevron" aria-hidden="true"><Icon name="chevronsUpDown" size={13} /></span>
          </div>
          <button type="button" className="shell-switcher-add" disabled={chooseDisabled} aria-label={preview ? 'Load example project' : 'Open another project folder'} title={preview ? 'Load example project' : 'Open another project folder'} onClick={onChooseProject}><Icon name="folderPlus" size={15} /></button>
        </div>
        <p className="shell-switcher-path technical-only" title={session?.project.path ?? undefined}>{session?.project.path ?? (preview ? 'Example folder · no files read' : 'No folder selected')}</p>
      </div>
      <WorkspaceNavigation page={page} onNavigate={onNavigate} attention={{ automation: !!automationAttention }} collapsed={sidebarCollapsed} />
      <div className="shell-sidebar-footer">
        <div className="shell-theme" role="radiogroup" aria-label="Appearance">
          {THEME_OPTIONS.map((option) => {
            const checked = theme === option.value;
            return (
              <button
                key={option.value}
                ref={(element) => { themeButtonRefs.current[option.value] = element; }}
                type="button"
                role="radio"
                aria-checked={checked}
                aria-label={option.ariaLabel}
                title={option.ariaLabel}
                tabIndex={checked ? 0 : -1}
                onClick={() => onThemeChange(option.value)}
                onKeyDown={(event) => {
                  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
                  const next = nextThemeForKey(option.value, event.key);
                  if (!next) return;
                  event.preventDefault();
                  onThemeChange(next);
                  themeButtonRefs.current[next]?.focus();
                }}
              >
                <Icon name={option.icon} size={14} /><span>{option.label}</span>
              </button>
            );
          })}
        </div>
        <div className="shell-footer-meta technical-only">
          <span className="shell-footer-mode" title={localEditingLabel}>{localEditingLabel}</span>
          <span className="shell-footer-version">Desktop {appVersion ?? 'Not loaded'}</span>
        </div>
      </div>
    </aside>
    <div className="app-workspace">
      <header className="app-topbar">
        <div className="shell-topbar-leading">
          <button type="button" className="shell-icon-button shell-collapse-button" aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'} aria-expanded={!sidebarCollapsed} aria-keyshortcuts="Meta+B Control+B" title={`${sidebarCollapsed ? 'Expand' : 'Collapse'} sidebar (⌘B / Ctrl+B)`} onClick={onToggleSidebar}>
            <Icon name={sidebarCollapsed ? 'panelLeftOpen' : 'panelLeftClose'} size={18} />
          </button>
          <nav className="shell-breadcrumbs" aria-label="Breadcrumb">
            <span className="shell-crumb-project" title={session?.project.path ?? 'No project selected'}><Icon name="folder" size={14} /><span>{session?.project.name ?? 'Workspace'}</span></span>
            <Icon name="chevron" size={12} className="shell-crumb-separator" />
            <strong aria-current="page">{currentNavigationLabel}</strong>
          </nav>
        </div>
        <div className="shell-topbar-actions">
          <CommandPalette collapsed={sidebarCollapsed} onNavigate={onNavigate} onTheme={onThemeChange}
            onToggleSidebar={onToggleSidebar}
            onToggleDetails={() => technicalDetailsPreference.set(!technicalDetailsPreference.get())} />
          <span role="status" className="shell-runtime" data-state={engineState} title={engineDetail}><span className="shell-runtime-dot" aria-hidden="true" />{engineLabel}</span>
          <button type="button" className="shell-refresh-button" disabled={!session || loading || session.snapshotRequest !== null || refreshReason !== null}
            aria-label="Refresh saved project files" title={!session ? 'Choose a project first.' : refreshReason ?? 'Read saved project files again. Your draft is kept.'}
            onClick={onRefresh}>
            <Icon name="refresh" size={15} className={session?.snapshotRequest ? 'spin' : ''} /><span>Refresh</span>
          </button>
          <TechnicalDetailsToggle />
          {!preview && runtimeAvailable && <span className="shell-activity-status" title={sessionBadgeLabel}><Badge tone={sessionBadgeTone} dot>{sessionBadgeLabel}</Badge></span>}
        </div>
      </header>
      <main id="main-content" tabIndex={-1} ref={mainRef} className="shell-main">
        {children}
        <footer className="workspace-footer technical-only"><span><Icon name="shield" size={14} />Configuration is not verification.</span><span>{preview ? 'Illustration only · no engine connected' : `Mobile Release Kit ${appVersion ?? ''}`.trim()}</span></footer>
      </main>
    </div>
    {overlays}
  </div>;
}
