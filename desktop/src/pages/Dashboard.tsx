import { useState } from 'react';
import type { ReactNode } from 'react';
import { getValue, textValue } from '../catalog.ts';
import { configurationStatus } from '../certainty.ts';
import type { ConfigEditState } from '../configEdit.ts';
import { isDirty } from '../drafts.ts';
import type { ProjectSession } from '../drafts.ts';
import type { ProjectInitializationState } from '../projectInitialization.ts';
import { releaseVersionHelp } from '../releaseVersion.ts';
import type { ReleaseVersionState } from '../releaseVersion.ts';
import type { VersionEditState } from '../releaseVersionEditController.ts';
import { setupOverview } from '../setupOverview.ts';
import type { SetupAction, SetupActivity, SetupCheckObservation } from '../setupOverview.ts';
import { setupResume } from '../setupResume.ts';
import type { SetupResumeSource } from '../setupResume.ts';
import type { AppInfo, HelpContent, Page } from '../types.ts';
import { Badge, EmptyState, ErrorNotice, HelpButton, Issues, PageHeading, SectionHeading } from '../components/Common.tsx';
import { Icon } from '../components/Icon.tsx';
import type { IconName } from '../components/Icon.tsx';
import { ProgressiveDisclosure } from '../components/ProgressiveDisclosure.tsx';
import { SetupWizard } from '../components/SetupWizard.tsx';
import { TaskOverview } from '../components/TaskOverview.tsx';
import { LocalSetupReadiness } from '../components/LocalSetupReadiness.tsx';
import '../components/setupOverview.css';
import '../release-pages.css';

const projectHelp: HelpContent = {
  label: 'Choose your app folder', requiredness: 'required',
  requiredWhen: 'Before reading or preparing your project.',
  what: 'The local folder containing the Android, iOS or Kotlin app you want to work on.',
  why: 'It keeps this project’s settings and drafts separate from other apps.',
  where: 'Use Choose project folder and select the root of your app with the native folder picker.',
  format: 'An explicitly selected local directory. Some linked, unreadable or unsupported files may not be included.',
  failure: 'An incomplete read is not proof that files are missing. Reading a project never builds it, checks signing, contacts a Store, or changes your draft.',
};

const laterTasks: readonly { page: Page; icon: IconName; title: string; description: string }[] = [
  { page: 'metadata', icon: 'metadata', title: 'Prepare Store text & images', description: 'Edit your listing locally. Review each save; nothing is sent to a Store.' },
  { page: 'github', icon: 'github', title: 'Connect GitHub automation', description: 'Optional: connect your repository, review workflows and see release history.' },
  { page: 'releases', icon: 'rocket', title: 'Prepare Store delivery', description: 'Review build and delivery requirements. Uploads require their own approval.' },
  { page: 'artifacts', icon: 'box', title: 'Inspect a build', description: 'Check a selected app package and its saved release evidence.' },
];

const activityStateLabel: Record<SetupActivity['state'], string> = {
  prepared: 'Waiting for review',
  running: 'In progress',
  'cancellation-requested': 'Stopping',
  failed: 'Failed',
  'recovery-required': 'Recovery required',
  unknown: 'Result unconfirmed',
  retained: 'Needs attention',
};

function activityTone(state: SetupActivity['state']): 'neutral' | 'info' | 'warning' {
  return state === 'unknown' || state === 'recovery-required' || state === 'failed' ? 'warning'
    : state === 'running' || state === 'prepared' || state === 'cancellation-requested' ? 'info' : 'neutral';
}

function projectForActivity(activity: SetupActivity, session: ProjectSession | null): string {
  if (activity.projectId === null) return 'Computer-wide';
  return activity.projectId === session?.project.id ? session.project.name : 'Another project';
}

function QuickAction({ icon, title, description, onClick, disabled, reasonId }: {
  icon: IconName; title: string; description: string; onClick: () => void; disabled?: boolean; reasonId?: string;
}) {
  return <button type="button" className="rp-action" disabled={disabled} aria-describedby={disabled ? reasonId : undefined} onClick={onClick}>
    <span className="rp-action-icon"><Icon name={icon} size={18} /></span>
    <span><strong>{title}</strong><span className="technical-only">{description}</span></span>
    <Icon name="chevron" size={15} />
  </button>;
}

export function Dashboard({ session, preview, chooseDisabled, chooseReason, refreshReason, setupReadinessReason, releaseVersionState, releaseVersionReason,
  versionEditor, versionEditState, initializationPanel, initializationState, appleProvisioningPanel, appleProvisioningNeedsAttention, configSaveState, checks, activities, resume,
  onReadVersion, onChoose, onRefresh, onNavigate, onOpenBuildTools, onShowOriginalControls, onHelp }: {
  session: ProjectSession | null; info: AppInfo | null; preview: boolean;
  chooseDisabled: boolean; chooseReason: string | null; refreshReason: string | null;
  setupReadinessReason: string | null;
  versionEditor: ReactNode; versionEditState: VersionEditState;
  initializationPanel: ReactNode; initializationState: ProjectInitializationState;
  appleProvisioningPanel?: ReactNode; appleProvisioningNeedsAttention?: boolean;
  configSaveState: ConfigEditState;
  releaseVersionState: ReleaseVersionState; releaseVersionReason: string | null;
  checks?: readonly SetupCheckObservation[]; activities?: readonly SetupActivity[]; resume: SetupResumeSource;
  onOpenBuildTools: (platform: 'android' | 'ios') => void; onShowOriginalControls: () => void;
  onReadVersion: () => void; onChoose: () => void; onRefresh: () => void;
  onNavigate: (page: Page) => void; onHelp: (help: HelpContent) => void;
}) {
  const [versionReveal, setVersionReveal] = useState(0);
  const [initializationReveal, setInitializationReveal] = useState(0);
  const overview = setupOverview({ session, preview, configSaveState, releaseVersionState, initializationState, versionEditState,
    chooseReason: chooseDisabled ? chooseReason ?? 'Finish the current task before choosing a project.' : null,
    refreshReason, setupReadinessReason, releaseVersionReason, checks, activities, resume });
  const act = (action: SetupAction) => {
    switch (action.kind) {
      case 'choose-project': if (!chooseDisabled) onChoose(); break;
      case 'refresh-project': if (session && !refreshReason && session.snapshotRequest === null) onRefresh(); break;
      case 'read-version': if (!releaseVersionReason) onReadVersion(); break;
      case 'open-version': setVersionReveal((revision) => revision + 1); break;
      case 'open-initialization': setInitializationReveal((revision) => revision + 1); break;
      case 'navigate': onNavigate(action.page); break;
      case 'open-build-tools': onOpenBuildTools(action.platform); break;
      case 'show-original-controls': onShowOriginalControls(); break;
    }
  };
  const config = session?.snapshot?.config.data ?? null;
  const status = configurationStatus(session, preview);
  const versionResult = session && releaseVersionState.resultBinding?.projectId === session.project.id ? releaseVersionState.result : null;
  const versionError = session && releaseVersionState.project?.projectId === session.project.id ? releaseVersionState.error : null;
  const observedAt = session?.snapshot?.observedAt ? new Date(session.snapshot.observedAt) : null;
  const observedLabel = observedAt && Number.isFinite(observedAt.valueOf()) ? observedAt.toLocaleString() : null;
  const androidEnabled = getValue(config, 'android.enabled') === true;
  const iosEnabled = getValue(config, 'ios.enabled') === true;
  const configuredPlatforms = [androidEnabled && 'Android', iosEnabled && 'iOS'].filter(Boolean).join(' + ');
  const platformsLabel = !session ? 'No project' : !config ? 'Not read' : configuredPlatforms || 'Not enabled';
  const platformDetail = preview ? 'Example settings are not a project read.'
    : !config ? 'Saved project settings have not been read.'
      : `Android ${androidEnabled ? 'enabled' : 'not enabled'} · iOS ${iosEnabled ? 'enabled' : 'not enabled'}`;
  const observedSteps = overview.stages.filter((stage) => stage.state === 'observed').length;
  const currentStage = overview.stages.find((stage) => stage.id === overview.currentStage) ?? overview.stages[0];
  const resumeActivities = session ? setupResume(session, preview, setupReadinessReason, resume).activities : [];
  const activityRows = [...(activities ?? []), ...resumeActivities].filter((activity, index, rows) =>
    rows.findIndex((row) => row.task === activity.task && row.state === activity.state && row.projectId === activity.projectId) === index);
  const attention = overview.attentionActivity;
  return <div className="release-pages rp-overview">
    <PageHeading eyebrow={preview ? 'EXAMPLE PROJECT' : 'OVERVIEW'} title={session?.project.name ?? 'Get your app ready.'}
      description="Your next step and progress toward a release.">
      <div className="heading-badges technical-only"><Badge tone={status.tone}>{status.label}</Badge><Badge>No automatic publishing</Badge></div>
      {session && overview.next.action.kind !== 'choose-project' && <button type="button" className="button secondary" disabled={chooseDisabled}
        aria-describedby={chooseReason ? 'guided-project-choose-reason' : undefined} onClick={onChoose}>
        <Icon name="folder" size={17} />{preview ? 'Load example project' : 'Choose another project'}
      </button>}
      <HelpButton content={projectHelp} onHelp={onHelp} />
    </PageHeading>
    {chooseReason && <p id="guided-project-choose-reason" className="toolbar-reason">{chooseReason}</p>}

    {session?.snapshotError && <div className="notice notice-danger guided-notice" role="alert"><Icon name="info" />
      <div><strong>Project settings could not be read</strong><p>{session.snapshotError.message}</p><p>Your draft is kept. Check the problem before reading again.</p></div>
    </div>}
    {versionError && <div className="notice notice-warning guided-notice" role="alert"><Icon name="info" />
      <div><strong>Saved version could not be read</strong><p>{versionError.message}</p></div>
    </div>}
    {session?.snapshot?.discovery.partial && <div className="notice notice-warning guided-notice"><Icon name="info" />
      <div><strong>Some project files could not be checked</strong><p>This read is incomplete. Missing files and release readiness cannot be assumed; see Project details below.</p></div>
    </div>}
    {session && (session.snapshotPredatesSave || session.sourceChanged) && <div className="notice notice-info guided-notice"><Icon name="info" />
      <div><strong>Saved settings need another look</strong><p>Files have changed since the earlier read. Read them again when the current task finishes; your unsaved draft will stay intact.</p></div>
    </div>}
    {overview.otherProjectActivities.length > 0 && <div className="notice notice-warning guided-notice" role="status"><Icon name="info" />
      <div><strong>An original task still needs attention</strong><p>This may be a computer-wide task or work from another project. Use its original controls shown on this page; changing projects does not stop it or make its result current here.</p></div>
    </div>}
    {session && isDirty(session) && <p className="guided-blocker">Unsaved release settings are kept in this window. They are not applied to the saved version or a build.</p>}

    <TaskOverview overview={overview} preview={preview} onAction={act} />
    <section className="rp-kpi-grid" aria-label="Project overview indicators">
      <article className="rp-kpi">
        <div className="rp-kpi-label"><span>Project</span><Icon name="folder" size={17} /></div>
        <strong className="rp-kpi-value">{session?.project.name ?? 'No project selected'}</strong>
        <p>{session?.project.path ?? 'Choose the app folder you want to prepare.'}</p>
        <Badge tone={status.tone}>{preview ? 'Example only' : session ? 'Folder selected' : 'Needs a folder'}</Badge>
      </article>
      <article className="rp-kpi">
        <div className="rp-kpi-label"><span>Platforms</span><Icon name="android" size={17} /></div>
        <strong className="rp-kpi-value">{platformsLabel}</strong>
        <p>{platformDetail}</p>
        <Badge tone={config ? 'info' : 'neutral'}>{preview ? 'Example only' : config ? 'From saved settings' : 'Not observed'}</Badge>
      </article>
      <article className="rp-kpi">
        <div className="rp-kpi-label"><h2>Current release</h2><Icon name="rocket" size={17} /></div>
        <strong className="rp-kpi-value">{overview.version?.name ?? (preview ? 'Not read' : overview.versionLabel)}</strong>
        {overview.version && <small>Build {overview.version.build} · saved in project</small>}
        {!overview.version && <p>Read the saved version before choosing a change.</p>}
        <button type="button" className="text-button" onClick={() => act({ kind: 'open-version' })}>Review version &amp; build number</button>
        <Badge tone={overview.version ? 'info' : 'neutral'}>{overview.version ? 'Saved version read' : 'Not read'}</Badge>
      </article>
      <article className="rp-kpi">
        <div className="rp-kpi-label"><span>Readiness</span><Icon name="check" size={17} /></div>
        <strong className="rp-kpi-value">{observedSteps} / {overview.stages.length}</strong>
        <p>{currentStage ? `Next: ${currentStage.title}` : 'No setup steps are available.'}</p>
        <Badge tone={attention ? 'warning' : 'info'}>{attention ? 'Attention needed' : 'Setup steps observed'}</Badge>
      </article>
    </section>

    <div className="rp-split">
      <SetupWizard overview={overview} onAction={act} onHelp={onHelp} />
      <aside className="card rp-quick-card" aria-label="Quick actions">
        <SectionHeading title="Quick actions" />
        <div className="rp-action-list">
          <QuickAction icon="settings" title="Review project settings" description="Open saved fields and the current draft." onClick={() => onNavigate('settings')} />
          <QuickAction icon="environment" title="Check this computer" description="Review build tools for the selected platform." onClick={() => onNavigate('environment')} />
          <QuickAction icon="key" title="Signing & accounts" description="Open the private vault and signing guidance." onClick={() => onNavigate('credentials')} />
          <QuickAction icon="rocket" title="Build & release" description="Review local builds, Store delivery and history." onClick={() => onNavigate('releases')} />
          <QuickAction icon="github" title="GitHub automation" description="Connect a repository and review workflows." onClick={() => onNavigate('github')} />
          <QuickAction icon="recovery" title="Recover interrupted work" description="Check the original task before retrying." onClick={() => onNavigate('recovery')} />
        </div>
        <div className={preview ? 'technical-only' : undefined}><button type="button" className="button secondary rp-wide-button" disabled={releaseVersionReason !== null}
          aria-describedby={releaseVersionReason ? 'rp-version-read-reason' : undefined} onClick={onReadVersion}>
          <Icon name="refresh" size={15} />Read saved version
        </button>
        {releaseVersionReason && <p id="rp-version-read-reason" className="guided-blocker">{releaseVersionReason}</p>}</div>
      </aside>
    </div>

    <section className="card rp-activity-card" aria-label="Recent project activity">
      <SectionHeading title="Recent activity" description="Only unresolved work and recovery needs from this app session are listed here. Completed history is separate.">
        <Badge tone={activityRows.length ? 'warning' : 'neutral'}>{activityRows.length} open</Badge>
      </SectionHeading>
      {activityRows.length === 0
        ? <EmptyState compact icon="check" title="No unresolved activity in this session" description="Completed builds, Store checks and release history stay in their original pages." />
        : <div className="rp-table-wrap"><table className="rp-table">
          <thead><tr><th scope="col">Activity</th><th scope="col">State</th><th scope="col">Project</th><th scope="col"><span className="sr-only">Action</span></th></tr></thead>
          <tbody>{activityRows.map((activity) => <tr key={`${activity.task}:${activity.state}:${activity.projectId ?? 'computer'}`}>
            <td><strong>{activity.task}</strong></td>
            <td><Badge tone={activityTone(activity.state)}>{activityStateLabel[activity.state]}</Badge></td>
            <td>{projectForActivity(activity, session)}</td>
            <td className="rp-table-action"><button type="button" className="button small secondary" onClick={() => act(activity.action)}>Open original task</button></td>
          </tr>)}</tbody>
        </table></div>}
    </section>

    <ProgressiveDisclosure title="Local setup checklist" description="See what can be prepared now, and what can wait until Store delivery.">
      <LocalSetupReadiness session={session} preview={preview} refreshReason={setupReadinessReason} onNavigate={onNavigate} />
    </ProgressiveDisclosure>

    <ProgressiveDisclosure title="Edit version & build number" needsAttention={overview.versionEditorNeedsAttention} reveal={versionReveal}
      description="Manual by default. Open the saved values, choose a change and review it before saving. This does not build or release the app.">
      {versionEditor}
    </ProgressiveDisclosure>

    {appleProvisioningPanel && <ProgressiveDisclosure title="Apple setup · Bundle ID and signing"
      needsAttention={appleProvisioningNeedsAttention}
      description="A separate optional Store task. Review an existing ID first; a new registration needs its own approval. This does not make signing or release ready.">
      {appleProvisioningPanel}
    </ProgressiveDisclosure>}

    <section className="card" aria-label="Later release tasks">
      <SectionHeading title="When you’re ready for the next stage" description="GitHub and Store delivery are separate tasks, not prerequisites for exploring local setup." />
      <div className="guided-later-tasks">{laterTasks.map((task) => <button type="button" key={task.title} className="guided-task-link" onClick={() => onNavigate(task.page)}>
        <Icon name={task.icon} size={20} /><div><strong>{task.title}</strong><span>{task.description}</span></div>
      </button>)}</div>
      <div className="guided-inline-actions"><button type="button" className="text-button" onClick={() => onNavigate('recovery')}>
        <Icon name="recovery" size={17} />Recover interrupted work
      </button><span className="guided-safety">Keep original files and check what happened before repeating an action.</span></div>
    </section>

    <ProgressiveDisclosure title="Advanced: prepare release files together" needsAttention={overview.initializationNeedsAttention} reveal={initializationReveal}
      description="Optional: review the local configuration, GitHub workflow and empty metadata files as one setup. Existing files are checked; nothing is approved by opening this section.">
      {initializationPanel}
    </ProgressiveDisclosure>

    <ProgressiveDisclosure title="Project details & saved observations">
      <div className="guided-inline-actions"><Badge tone={status.tone}>{status.label}</Badge><HelpButton content={projectHelp} onHelp={onHelp} /></div>
      <dl className="guided-details-facts">
        <div><dt>Selected project folder</dt><dd>{session?.project.path ?? 'No folder selected'}</dd></div>
        <div><dt>Saved configuration path</dt><dd><code>{session?.snapshot?.config.path ?? 'release/mobile-release.json'}</code></dd></div>
        {config && <>
          <div><dt>Configured Android application ID</dt><dd>{textValue(getValue(config, 'android.applicationId'))}<br />Identity policy: {textValue(getValue(config, 'android.identityStatus'), 'not configured')} · not checked against the app or Store</dd></div>
          <div><dt>Configured iOS bundle ID</dt><dd>{textValue(getValue(config, 'ios.bundleId'))}<br />Identity policy: {textValue(getValue(config, 'ios.identityStatus'), 'not configured')} · not checked against the app or Store</dd></div>
        </>}
        <div><dt>Last file read</dt><dd>{preview ? 'Example data. No files read.' : observedLabel ?? 'No file read recorded'}</dd></div>
      </dl>
      <p>Independent file reads can become out of date. This view does not check Git, tools, credentials or Store state.</p>
      <div className="guided-inline-actions"><button type="button" className="button small secondary" disabled={!session || Boolean(refreshReason) || session.snapshotRequest !== null}
        aria-describedby={refreshReason ? 'guided-refresh-reason' : undefined} onClick={onRefresh}>
        <Icon name="refresh" size={15} className={session?.snapshotRequest ? 'spin' : ''} />{session?.snapshotRequest ? 'Reading…' : 'Read project settings again'}
      </button><button type="button" className="text-button" onClick={() => onNavigate('settings')}>Open all project settings</button></div>
      {refreshReason && <p id="guided-refresh-reason" className="guided-blocker">{refreshReason}</p>}
      {session?.snapshotError && <ErrorNotice error={session.snapshotError} title="Project read details" />}
      {session?.snapshot ? <Issues issues={[...session.snapshot.config.issues, ...session.snapshot.issues]} /> :
        <EmptyState compact icon="folder" title="No project files have been read" description="Choosing a folder does not verify its configuration, tools or release readiness." />}
    </ProgressiveDisclosure>

    <ProgressiveDisclosure title="Saved version details">
      <HelpButton content={releaseVersionHelp} onHelp={onHelp} />
      {versionResult && <p>{overview.version ? 'Saved values read for these settings' : 'Earlier read — not current for these settings'}: <strong>{versionResult.version.name} · Build {versionResult.version.build}</strong><br />Source: <code>{versionResult.source}</code></p>}
      {versionError && <ErrorNotice error={versionError} />}
      <p>This reads saved files, not the draft or Store state. Reads happen only when requested and are not continuously monitored.</p>
      <div className="guided-inline-actions"><button type="button" className="button small secondary" disabled={releaseVersionReason !== null}
        aria-describedby={releaseVersionReason ? 'guided-version-reason' : undefined} onClick={onReadVersion}>
        <Icon name="refresh" size={15} />Read saved version again
      </button></div>
      {releaseVersionReason && <p id="guided-version-reason" className="guided-blocker">{releaseVersionReason}</p>}
    </ProgressiveDisclosure>
  </div>;
}
