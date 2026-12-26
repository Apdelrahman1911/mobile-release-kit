import type { ReactNode } from 'react';
import { AgentApplePreparationAccess } from '../components/AgentApplePreparationAccess.tsx';
import { AgentAppleProvisioningAccess } from '../components/AgentAppleProvisioningAccess.tsx';
import { AndroidBuild } from '../components/AndroidBuild.tsx';
import { AppleBundleRegistration } from '../components/AppleBundleRegistration.tsx';
import { ArtifactInspection } from '../components/ArtifactInspection.tsx';
import { ErrorNotice } from '../components/Common.tsx';
import { EnvironmentDiagnostics } from '../components/EnvironmentDiagnostics.tsx';
import { GitHubActionsRetry } from '../components/GitHubActionsRetry.tsx';
import { GitHubActivity } from '../components/GitHubActivity.tsx';
import { GitHubGhEntry } from '../components/GitHubGhEntry.tsx';
import { GitHubHistory } from '../components/GitHubHistory.tsx';
import { GitHubPlayCleanup } from '../components/GitHubPlayCleanup.tsx';
import { GitHubPreflight } from '../components/GitHubPreflight.tsx';
import { GitHubPublication } from '../components/GitHubPublication.tsx';
import { GitHubPullRequest } from '../components/GitHubPullRequest.tsx';
import { GitHubRelease } from '../components/GitHubRelease.tsx';
import { GitHubRemoteSetup } from '../components/GitHubRemoteSetup.tsx';
import { GitHubRepositoryCreate } from '../components/GitHubRepositoryCreate.tsx';
import { GitLocalControls } from '../components/GitLocalChanges.tsx';
import { Icon } from '../components/Icon.tsx';
import { IOSArchive } from '../components/IOSArchive.tsx';
import { LocalGitReadControls } from '../components/LocalGitRead.tsx';
import { LocalReleaseHistory } from '../components/LocalReleaseHistory.tsx';
import { LocalStoreExecute } from '../components/LocalStoreExecute.tsx';
import { LocalStorePreflight } from '../components/LocalStorePreflight.tsx';
import { LocalStorePrepare } from '../components/LocalStorePrepare.tsx';
import { LocalStoreReconcile } from '../components/LocalStoreReconcile.tsx';
import { MetadataImagesOperation } from '../components/MetadataImagesEditor.tsx';
import { MetadataTextSave } from '../components/MetadataTextEditor.tsx';
import { OfflinePreflight } from '../components/OfflinePreflight.tsx';
import { PrepareBuildEnvironment } from '../components/PrepareBuildEnvironment.tsx';
import type { PrepareBuildEnvironmentProps } from '../components/PrepareBuildEnvironment.tsx';
import { ProjectInitialization } from '../components/ProjectInitialization.tsx';
import { ProjectRecovery } from '../components/ProjectRecovery.tsx';
import { ReleaseVersionSave } from '../components/ReleaseVersionEditor.tsx';
import { ServiceConfigurationAccess } from '../components/ServiceConfigurationAccess.tsx';
import { VersionEnrollmentPanel } from '../components/VersionEnrollmentPanel.tsx';
import { VersionReservePanel } from '../components/VersionReservePanel.tsx';
import { projectPathOwnerReason } from '../projectPaths.ts';
import type { HelpContent, Page } from '../types.ts';
import type { DesktopControllers } from './useDesktopControllers.ts';

export interface ActivityBannerRegionProps {
  desktop: DesktopControllers;
  page: Page;
  capabilityRefused: boolean;
  onDismissCapabilityRefusal: () => void;
  onReviewCapabilities: () => void;
  onShowCliAccess: () => void;
  onOpenProjectIdentity: () => void;
  onHelp: (content: HelpContent | null) => void;
  configurationSave: ReactNode;
  workflowPanel: (detailed: boolean) => ReactNode;
  toolPreparationView: PrepareBuildEnvironmentProps;
}

export function ActivityBannerRegion({
  desktop,
  page,
  capabilityRefused,
  onDismissCapabilityRefusal,
  onReviewCapabilities,
  onShowCliAccess,
  onOpenProjectIdentity,
  onHelp,
  configurationSave,
  workflowPanel,
  toolPreparationView,
}: ActivityBannerRegionProps) {
  const {
    automationAttention,
    navigate,
    loading,
    bootError,
    savedCommandBusy,
    bootstrap,
    identityBinding,
    identityState,
    identityBusy,
    workspace,
    showIdentity,
    gitRead,
    gitReadState,
    gitLocal,
    gitLocalProjectName,
    catalogError,
    chooseError,
    cliReadNeedsAttention,
    cliReadState,
    externalObservation,
    session,
    releaseVersion,
    readUpdatedVersionFromNotice,
    refreshReason,
    loadSnapshot,
    externalObserver,
    agentRequests,
    identityAdmission,
    openAgentIdentityProposal,
    agentRequestPending,
    agentRequestAction,
    pathPicker,
    info,
    preview,
    artifactInspectionState,
    artifactInspection,
    appleProvisioning,
    appleProvisioningState,
    agentApplePreparation,
    agentAppleProvisioning,
    localHistoryState,
    localHistory,
    agentStoreReason,
    localStoreState,
    localStore,
    localStorePrepareState,
    localStorePrepare,
    localStoreExecuteState,
    localStoreExecute,
    localStoreReconcileState,
    localStoreReconcile,
    offlinePreflightState,
    offlinePreflight,
    androidBuildState,
    androidBuild,
    projectRecoveryState,
    projectRecovery,
    iosArchiveState,
    iosArchive,
    diagnosticsState,
    diagnostics,
    environmentState,
    githubGhEntry,
    githubGhState,
    connectionState,
    originalConnection,
    githubConnection,
    repositoryCreate,
    repositoryCreateState,
    githubActivity,
    activityState,
    githubPullRequest,
    pullRequestState,
    githubActionsRetry,
    actionsRetryState,
    githubPlayCleanup,
    playCleanupState,
    versionEnrollment,
    versionReserve,
    githubPublicationState,
    githubPublication,
    githubRemoteSetupState,
    githubRemoteSetup,
    githubPreflightState,
    githubPreflight,
    githubHistoryState,
    githubHistory,
    githubReleaseState,
    githubRelease,
    configEdit,
    initializationState,
    initialization,
    githubSetup,
    githubState,
    metadataState,
    metadataText,
    showMetadataProject,
    metadataImagesState,
    metadataImages,
    versionEditState,
    versionEdit,
    showVersionProject,
  } = desktop;

  return <>
    {capabilityRefused && <div role="alert" className="notice notice-warning">
      <Icon name="circleAlert" size={18} />
      <div>
        <strong>This action is restricted on this computer.</strong>
        <div className="button-row">
          <button type="button" className="button small secondary" onClick={onReviewCapabilities}>Review allowed capabilities</button>
          <button type="button" className="button small secondary" onClick={onDismissCapabilityRefusal}>Dismiss</button>
        </div>
      </div>
    </div>}
    <section className="activity-region" aria-label="Activity and alerts">
    {page !== 'automation' && automationAttention && <div className="notice notice-warning" role="status">
      <Icon name="terminal" /><div><strong>A command-line request needs your attention</strong>
        <p>{automationAttention}</p>
        <div className="button-row"><button type="button" className="button small secondary" onClick={() => navigate('automation')}>Open Automation</button></div>
      </div></div>}
    {loading && <div className="notice notice-info" role="status"><Icon name="refresh" className="spin" size={19} /><span>Connecting to the app and loading project settings…</span></div>}
    {bootError && <><ErrorNotice error={bootError} title="The native service is unavailable" /><div className="bridge-retry"><button className="button small secondary" disabled={loading || savedCommandBusy() !== null} onClick={() => void bootstrap()}><Icon name="refresh" size={15} />Retry connection</button><span>No browser fallback or mock engine has been enabled.</span></div></>}
    {identityBinding && identityState && identityBusy() && <div className={`notice ${identityBinding.rebindFailed || identityState.issue ? 'notice-warning' : 'notice-info'}`} role={identityBinding.rebindFailed || identityState.issue ? 'alert' : 'status'}>
      <Icon name="info" /><div><strong>App ID task · {identityState.projectId ? workspace.projects[identityState.projectId]?.project.name ?? 'a previously selected project' : 'original project'}</strong>
        <p>{identityBusy()}</p>
        {identityBinding.rebindFailed && <p>The previous connection’s controls are no longer available. No replacement connection was opened for this task, and your local drafts are kept.</p>}
        {identityState.issue && <p>Keep the app open and preserve its project files. Your drafts are kept; reconnecting or repeating the change cannot clear an unconfirmed result.</p>}
        <div className="button-row">
          <button type="button" className="button small secondary" disabled={identityBinding.rebindFailed || identityState.reading} onClick={() => identityBinding.native.checkStatus()}>Check status</button>
          <button type="button" className="button small secondary" disabled={identityBinding.rebindFailed || !identityBinding.native.canRequestClose() || identityState.issue === 'generation-changed' || identityState.issue === 'cleanup-unknown'}
            onClick={() => identityBinding.native.requestClose()}>{identityState.closeRequested ? 'Close requested — wait for status' : 'Request close'}</button>
          <button type="button" className="button small secondary" onClick={showIdentity}>Show app ID review</button>
        </div>
      </div></div>}
    {page !== 'github' && <LocalGitReadControls controller={gitRead} compact
      originalProjectName={gitReadState.original ? workspace.projects[gitReadState.original.context.projectId]?.project.name : undefined}
      onShow={() => navigate('github')} />}
    {page !== 'github' && <GitLocalControls controller={gitLocal} compact
      originalProjectName={gitLocalProjectName} onShow={() => navigate('github')} />}
    {catalogError && <ErrorNotice error={catalogError} title="The field catalogue could not be loaded" />}
    {chooseError && <ErrorNotice error={chooseError} title="The project could not be selected" />}
    {page !== 'settings' && cliReadNeedsAttention && <div className={`notice ${cliReadState.issue ? 'notice-warning' : 'notice-info'}`} role={cliReadState.issue ? 'alert' : 'status'}>
      <Icon name="info" /><div><strong>{cliReadState.issue ? 'CLI access needs attention' : 'CLI access request is finishing'}</strong>
        <p>{cliReadState.issue === 'revoke-unconfirmed' ? 'Turning off access was not confirmed. Review access before continuing.' : cliReadState.issue ? 'The last access request could not be confirmed. Your saved files have not been changed by this read-only feature.' : 'Other tasks will be available when this request finishes. You can still turn off access.'}</p>
        <button type="button" className="button small secondary" onClick={onShowCliAccess}>Show CLI access</button>
      </div></div>}
    {externalObservation.recovery && <div className="notice notice-warning" role="alert"><Icon name="info" />
      <div><strong>A saved-file check needs attention</strong>
        <p>The earlier check for {workspace.projects[externalObservation.recovery.projectId]?.project.name ?? 'a previously selected project'} could not confirm cleanup.
          Your drafts are preserved. New checks and tasks are paused. Keep the app open and preserve the project files; do not repeat the check or reconnect to dismiss this warning.</p>
      </div></div>}
    {!externalObservation.recovery && externalObservation.projectId === session?.project.id && externalObservation.notice &&
      <div className={`notice ${externalObservation.notice.kind === 'unavailable' ? 'notice-warning' : 'notice-info'}`} role="status">
        <Icon name="info" /><span>{externalObservation.notice.message}</span>
        <div className="button-row">
          {externalObservation.notice.next === 'review-settings' && <button type="button" className="button small secondary" onClick={() => navigate('settings')}>Review project settings</button>}
          {externalObservation.notice.next === 'read-saved-version' && <button type="button" className="button small secondary" disabled={releaseVersion.startReason() !== null}
            onClick={readUpdatedVersionFromNotice}>Read updated version</button>}
          {externalObservation.notice.next === 'refresh-project' && <button type="button" className="button small secondary" disabled={loading || refreshReason !== null}
            onClick={() => { if (session) void loadSnapshot(session.project.id); }}>Check saved files again</button>}
          <button type="button" className="button small secondary" onClick={() => externalObserver.dismissNotice()}>Dismiss</button>
        </div>
      </div>}
    {agentRequests?.pending && <div className="notice notice-info" role="status"><div>
      <strong>CLI app ID proposal awaiting your review</strong><p><code>{agentRequests.pending.request.change.desiredIdentity}</code> · registered project {agentRequests.pending.runtimeId}</p>
      <p>No edit has been approved. Your settings and local app ID draft are kept.</p>
      <div className="button-row"><button type="button" className="button small secondary"
        disabled={identityBusy() !== null || session?.project.id !== agentRequests.pending.runtimeId || identityAdmission.current() !== null}
        onClick={() => { if (agentRequests.pending) openAgentIdentityProposal(agentRequests.pending); }}>Open request review</button>
        <button type="button" className="button small secondary" disabled={agentRequestPending}
          onClick={() => void agentRequestAction('decline', agentRequests.pending!.request.intentId)}>Decline proposal</button></div>
    </div></div>}
    {(pathPicker.pending || pathPicker.unverified || pathPicker.message) && <div className={`notice ${pathPicker.unverified ? 'notice-warning' : 'notice-info'}`} role={pathPicker.unverified ? 'alert' : 'status'}>
      <Icon name="info" /><span>{projectPathOwnerReason(pathPicker) ?? pathPicker.message}{pathPicker.pending ? ' If the original picker is still open, its Cancel button leaves the draft unchanged.' : ''}</span></div>}
    {info?.runtime.state !== 'available' && info && !preview && <div className="notice notice-warning"><Icon name="info" /><div><strong>{info.runtime.state === 'disabled' ? 'The engine is disabled' : 'Bundled engine unavailable'}</strong><p>{info.runtime.reason ?? 'A trusted packaged runtime has not been supplied. The app will not select an ambient Python or a mock engine.'} Folder selection does not establish a project observation.</p></div></div>}
    {page !== 'artifacts' && <ArtifactInspection state={artifactInspectionState} controller={artifactInspection} compact
      projectName={session?.project.name ?? null} onHelp={onHelp} onShow={() => navigate('artifacts')} />}
    {page !== 'dashboard' && <AppleBundleRegistration controller={appleProvisioning} state={appleProvisioningState} compact
      cliPanel={<><AgentApplePreparationAccess controller={agentApplePreparation} /><AgentAppleProvisioningAccess controller={agentAppleProvisioning} /></>} cliRetained={!!agentAppleProvisioning.ownerReason() || !!agentApplePreparation.ownerReason()}
      onCredentials={() => navigate('credentials')} onProjectIdentity={onOpenProjectIdentity}
      onShow={() => navigate('dashboard')} />}
    {page !== 'releases' && <>
      <LocalReleaseHistory state={localHistoryState} controller={localHistory} compact onShow={() => navigate('releases')} />
      <LocalStorePreflight agentReason={agentStoreReason} state={localStoreState} controller={localStore} compact onCredentials={() => navigate('credentials')} onShow={() => navigate('releases')} />
      <LocalStorePrepare agentReason={agentStoreReason} state={localStorePrepareState} controller={localStorePrepare} compact onCredentials={() => navigate('credentials')} onShow={() => navigate('releases')} />
      <LocalStoreExecute agentReason={agentStoreReason} state={localStoreExecuteState} controller={localStoreExecute} compact onCredentials={() => navigate('credentials')} onShow={() => navigate('releases')} />
      <LocalStoreReconcile agentReason={agentStoreReason} state={localStoreReconcileState} controller={localStoreReconcile} compact onCredentials={() => navigate('credentials')} onShow={() => navigate('releases')} />
    </>}
    {page !== 'releases' && <OfflinePreflight state={offlinePreflightState} controller={offlinePreflight} compact
      projectName={session?.project.name ?? null} operationProjectName={offlinePreflightState.status?.operation ? workspace.projects[offlinePreflightState.status.operation.context.projectId]?.project.name ?? null : null}
      onShow={() => navigate('releases')} />}
    {page !== 'releases' && <AndroidBuild state={androidBuildState} controller={androidBuild} compact
      projectName={session?.project.name ?? null} operationProjectName={androidBuildState.status?.operation ? workspace.projects[androidBuildState.status.operation.context.projectId]?.project.name ?? null : null}
      onShow={() => navigate('releases')} onHelp={onHelp} />}
    {page !== 'recovery' && <ProjectRecovery state={projectRecoveryState} controller={projectRecovery} compact
      projectName={session?.project.name ?? null} operationProjectName={projectRecoveryState.status?.operation ? workspace.projects[projectRecoveryState.status.operation.context.projectId]?.project.name ?? null : null}
      onShow={() => navigate('recovery')} onHelp={onHelp} />}
    {page !== 'releases' && <IOSArchive state={iosArchiveState} controller={iosArchive} compact
      projectName={session?.project.name ?? null} operationProjectName={iosArchiveState.status?.operation ? workspace.projects[iosArchiveState.status.operation.context.projectId]?.project.name ?? null : null}
      onShow={() => navigate(iosArchiveState.status?.operation?.context.operation === 'ios-local-recovery' ? 'recovery' : 'releases')} onHelp={onHelp} />}
    {page !== 'environment' && <EnvironmentDiagnostics state={diagnosticsState} controller={diagnostics} compact onShow={() => navigate('environment')} />}
    {(page !== 'environment' || environmentState.platform !== 'android' || environmentState.operation !== 'build') &&
      <PrepareBuildEnvironment {...toolPreparationView} compact />}
    {page !== 'github' && <GitHubGhEntry controller={githubGhEntry} compact
      originalProjectName={githubGhState.originalProjectId ? workspace.projects[githubGhState.originalProjectId]?.project.name : undefined}
      onShow={() => navigate('github')} />}
    {page !== 'github' && (connectionState.busy || connectionState.uncertain || connectionState.blocked || connectionState.retirementPending) &&
      <div className={`notice ${connectionState.uncertain || connectionState.blocked ? 'notice-warning' : 'notice-info'}`} role="status">
        <Icon name="github" /><div><strong>GitHub connection · {originalConnection?.session?.projectId ? workspace.projects[originalConnection.session.projectId]?.project.name ?? 'a previously selected project' : 'selected app'}</strong>
          <p>{connectionState.uncertain || connectionState.blocked ? 'The original result needs attention. Do not connect again or switch accounts to bypass it.' : 'The original connection task is still finishing.'}</p>
          <div className="button-row">
            <button type="button" className="button small secondary" disabled={!githubConnection.canCheckStatus() || connectionState.observing} onClick={() => void githubConnection.checkStatus()}>Check connection status</button>
            <button type="button" className="button small secondary" disabled={!githubConnection.canDisconnect()} onClick={() => githubConnection.disconnect()}>Disconnect original connection</button>
            <button type="button" className="button small secondary" onClick={() => navigate('github')}>Show GitHub connection</button>
          </div>
        </div></div>}
    {page !== 'github' && <GitHubRepositoryCreate controller={repositoryCreate} state={repositoryCreateState} compact onShow={() => navigate('github')} />}
    {page !== 'github' && <GitHubActivity controller={githubActivity} state={activityState} compact onShow={() => navigate('github')} />}
    {page !== 'github' && <GitHubPullRequest controller={githubPullRequest} state={pullRequestState} compact onShow={() => navigate('github')} />}
    {page !== 'github' && <GitHubActionsRetry controller={githubActionsRetry} state={actionsRetryState} compact onShow={() => navigate('github')} />}
    {page !== 'github' && <GitHubPlayCleanup controller={githubPlayCleanup} state={playCleanupState} compact onShow={() => navigate('github')} />}
    {page !== 'github' && <VersionEnrollmentPanel controller={versionEnrollment} compact />}
    <VersionReservePanel controller={versionReserve} compact />
    {page !== 'github' && <GitHubPublication state={githubPublicationState} controller={githubPublication} compact onShow={() => navigate('github')} />}
    {page !== 'github' && <GitHubRemoteSetup state={githubRemoteSetupState} controller={githubRemoteSetup} compact onShow={() => navigate('github')} onHelp={onHelp} />}
    {page !== 'github' && <GitHubPreflight state={githubPreflightState} controller={githubPreflight} compact onShow={() => navigate('github')} onHelp={onHelp} />}
    {page !== 'github' && <GitHubHistory state={githubHistoryState} controller={githubHistory} compact onShow={() => navigate('github')} onHelp={onHelp} />}
    {page !== 'releases' && <GitHubRelease state={githubReleaseState} controller={githubRelease} compact onShow={() => navigate('releases')} onHelp={onHelp} />}
    </section>
    <ServiceConfigurationAccess controller={configEdit.agent} detailed={false} onShow={() => navigate('settings')} />
    {page !== 'settings' && configurationSave}
    {page !== 'dashboard' && (initializationState.attempt || initializationState.nativeBlocked || initialization.agent.busyReason()) && <ProjectInitialization controller={initialization} state={initializationState} setup={githubSetup} setupState={githubState} compact />}
    {page !== 'github' && workflowPanel(false)}
    {page !== 'metadata' && <MetadataTextSave state={metadataState} controller={metadataText} detailed={false} onShowProject={showMetadataProject} onHelp={onHelp} />}
    {page !== 'metadata' && <MetadataImagesOperation state={metadataImagesState} controller={metadataImages} detailed={false} onShowProject={showMetadataProject} onHelp={onHelp} />}
    {page !== 'dashboard' && <ReleaseVersionSave state={versionEditState} controller={versionEdit} onShowProject={showVersionProject} />}
  </>;
}
