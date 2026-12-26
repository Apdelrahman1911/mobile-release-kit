import type { ReactNode } from 'react';
import { AgentGithubActionAccess } from '../components/AgentGithubActionAccess.tsx';
import { GitBranches } from '../components/GitBranches.tsx';
import { GitFetch } from '../components/GitFetch.tsx';
import { GitHubActionsRetry } from '../components/GitHubActionsRetry.tsx';
import { GitHubActivity } from '../components/GitHubActivity.tsx';
import { GitHubConnection } from '../components/GitHubConnection.tsx';
import { GitHubGhEntry } from '../components/GitHubGhEntry.tsx';
import { GitHubHistory } from '../components/GitHubHistory.tsx';
import { GitHubPlayCleanup } from '../components/GitHubPlayCleanup.tsx';
import { GitHubPreflight } from '../components/GitHubPreflight.tsx';
import { GitHubPublication } from '../components/GitHubPublication.tsx';
import { GitHubPublicationAccess } from '../components/GitHubPublicationAccess.tsx';
import { GitHubPullRequest } from '../components/GitHubPullRequest.tsx';
import { GitHubRemoteSetup } from '../components/GitHubRemoteSetup.tsx';
import { GitHubRepositoryCreate } from '../components/GitHubRepositoryCreate.tsx';
import { GitInitialization } from '../components/GitInitialization.tsx';
import { GitLocalChanges, GitLocalControls } from '../components/GitLocalChanges.tsx';
import { GitPush } from '../components/GitPush.tsx';
import { GitPushNewBranch } from '../components/GitPushNewBranch.tsx';
import { GitUpstreamSetup } from '../components/GitUpstreamSetup.tsx';
import { LocalGitRead } from '../components/LocalGitRead.tsx';
import { ProgressiveDisclosure } from '../components/ProgressiveDisclosure.tsx';
import { PullRequestFollowup } from '../components/PullRequestManagement.tsx';
import { ServiceGitCommitAccess } from '../components/ServiceGitCommitAccess.tsx';
import { ServiceGitIndexAccess } from '../components/ServiceGitIndexAccess.tsx';
import { ServiceGitRemoteAccess } from '../components/ServiceGitRemoteAccess.tsx';
import { ServiceGitRepositoryAccess } from '../components/ServiceGitRepositoryAccess.tsx';
import { VersionCounterSetup } from '../components/VersionCounterSetup.tsx';
import { VersionEnrollmentPanel } from '../components/VersionEnrollmentPanel.tsx';
import { GitHubAccount } from '../githubAccount.tsx';
import { githubHistoryOwnerReason } from '../githubHistoryController.ts';
import { githubPreflightOwnerReason } from '../githubPreflightController.ts';
import { githubPublicationOwnerReason } from '../githubPublicationController.ts';
import { githubRemoteSetupOwnerReason } from '../GitHubRemoteSetupController.ts';
import { GitHub } from '../pages/GitHub.tsx';
import type { HelpContent } from '../types.ts';
import { COUNTER_PURPOSE } from '../versionCounterSetup.ts';
import type { DesktopControllers } from './useDesktopControllers.ts';

export interface GitHubPageViewProps {
  desktop: DesktopControllers;
  nativeReview: ReactNode;
  onHelp: (content: HelpContent | null) => void;
}

export function GitHubPageView({ desktop, nativeReview, onHelp }: GitHubPageViewProps) {
  const {
    info,
    session,
    githubState,
    githubSetup,
    loading,
    bootstrap,
    navigate,
    catalog,
    applicationRepository,
    githubConnection,
    connectionState,
    savedCommandBusy,
    changeApplicationRepository,
    choosing,
    connectionHandoff,
    githubGhEntry,
    githubGhState,
    workspace,
    repositoryCreate,
    repositoryCreateState,
    agentGithubAction,
    gitRead,
    gitRepository,
    gitLocal,
    gitLocalProjectName,
    githubActivity,
    agentGitIndex,
    agentGitCommit,
    gitReadState,
    agentGitRemote,
    agentGitRepository,
    gitRepositoryLimitReached,
    activityState,
    githubActionsRetry,
    actionsRetryState,
    githubPullRequest,
    pullRequestState,
    playCleanupBusy,
    playCleanupState,
    githubPlayCleanup,
    githubPublicationState,
    githubPublication,
    githubRemoteSetupState,
    githubRemoteSetup,
    assetState,
    githubPreflightState,
    githubPreflight,
    githubHistoryState,
    githubHistory,
    versionEnrollmentBusy,
    versionEnrollmentState,
    releaseVersion,
    readReleaseVersion,
    versionEnrollment,
  } = desktop;

  return <GitHub info={info} session={session} state={githubState} controller={githubSetup} loading={loading} onReload={() => void bootstrap()} onNavigate={navigate} credentialHelp={catalog?.credentials ?? null} onHelp={onHelp} nativeReview={nativeReview}
    applicationRepository={applicationRepository}
    connectionView={<>
      <GitHubAccount projectId={session?.project.id} repository={applicationRepository} canConnect={githubConnection.canConnect()} refresh={() => githubConnection.checkStatus()} />
      <GitHubConnection state={connectionState} controller={githubConnection} onHelp={onHelp} nativeBusyReason={savedCommandBusy()}
        repositoryInput={applicationRepository} onRepository={changeApplicationRepository} projectSelected={session !== null && !choosing}
        handoff={connectionHandoff}
        ghEntry={<GitHubGhEntry controller={githubGhEntry}
          originalProjectName={githubGhState.originalProjectId ? workspace.projects[githubGhState.originalProjectId]?.project.name : undefined} />} />
      {connectionState.helpState !== 'current' && <div className="button-row"><button type="button" className="button small secondary" disabled={loading} onClick={() => void bootstrap()}>Reload service and connection guidance</button></div>}
      <GitHubRepositoryCreate controller={repositoryCreate} state={repositoryCreateState} />
      <ProgressiveDisclosure title="Let a command-line tool do this" description="Optional. Give a command-line tool on this computer one-time permission for one GitHub action." needsAttention={!!agentGithubAction.ownerReason()}><AgentGithubActionAccess controller={agentGithubAction} /></ProgressiveDisclosure>
    </>}
    localGitView={<>
      <LocalGitRead controller={gitRead} repository={gitRepository} projectName={session?.project.name ?? 'No project selected'}
        localActions={gitRepository ? <>
          <GitInitialization controller={gitLocal} repository={gitRepository} projectName={session?.project.name ?? 'No project selected'}
            originalProjectName={gitLocalProjectName} />
          <GitLocalChanges controller={gitLocal} repository={gitRepository} originalProjectName={gitLocalProjectName} />
          <GitUpstreamSetup controller={gitLocal} repository={gitRepository} originalProjectName={gitLocalProjectName} />
          <GitBranches reader={gitRead} controller={gitLocal} repository={gitRepository} originalProjectName={gitLocalProjectName} />
          <GitFetch controller={gitLocal} repository={gitRepository} connection={connectionState} originalProjectName={gitLocalProjectName} />
          <GitPush controller={gitLocal} repository={gitRepository} connection={connectionState} activity={githubActivity} originalProjectName={gitLocalProjectName} />
          <GitPushNewBranch controller={gitLocal} repository={gitRepository} connection={connectionState} activity={githubActivity} originalProjectName={gitLocalProjectName} />
          <ServiceGitIndexAccess controller={agentGitIndex} />
          <ServiceGitCommitAccess controller={agentGitCommit} repository={gitRepository} /></> : undefined}
        originalProjectName={gitReadState.original ? workspace.projects[gitReadState.original.context.projectId]?.project.name : undefined} />
      {!gitRepository && <GitLocalControls controller={gitLocal} compact={false} originalProjectName={gitLocalProjectName} onShow={() => navigate('github')} />}
      <ServiceGitRemoteAccess controller={agentGitRemote} repository={gitRepository} reader={gitRead} local={gitLocal}
        connection={githubConnection} projectName={session?.project.name ?? 'No project selected'} />
      <ServiceGitRepositoryAccess controller={agentGitRepository} repository={gitRepository} reader={gitRead} local={gitLocal}
        projectName={session?.project.name ?? 'No project selected'} />
      {gitRepositoryLimitReached && <p className="review-caution">The local draft limit has been reached. Earlier drafts are kept; use your Git client for additional projects or service sessions.</p>}
    </>}
    activityView={<><GitHubActivity controller={githubActivity} state={activityState}
      branchSuggestion={!gitReadState.stale && gitReadState.observationProject === session?.project.id
        ? gitReadState.observation?.observation.branch ?? null : null} />
      <GitHubActionsRetry controller={githubActionsRetry} state={actionsRetryState} /></>}
    pullRequestView={<GitHubPullRequest controller={githubPullRequest} state={pullRequestState}
      management={<PullRequestFollowup controller={githubPullRequest} state={pullRequestState} activity={githubActivity} />}
      repository={connectionState.context?.repository ?? null}
      baseSuggestion={connectionState.status?.repository.state === 'observed' ? connectionState.status.repository.value?.defaultBranch ?? null : null}
      headSuggestion={!gitReadState.stale && gitReadState.observationProject === session?.project.id
        ? gitReadState.observation?.observation.branch ?? null : null} />}
    remoteTasks={[
      { id: 'play-cleanup', title: 'Hosted Play cleanup or future version tag',
        description: 'Explicitly review a retained Play draft cleanup or bind one reserved future tag to its version-only commit. Neither action builds or publishes a Store release.',
        needsAttention: playCleanupBusy() !== null || playCleanupState.error !== null || playCleanupState.uncertain ||
          !!playCleanupState.status?.pending.length || !!playCleanupState.status?.operation &&
            ['potentially-applied', 'acknowledged-unconfirmed', 'unresolved', 'observed-unconfirmed'].includes(playCleanupState.status.operation.effect),
        content: <GitHubPlayCleanup controller={githubPlayCleanup} state={playCleanupState} /> },
      { id: 'publication', title: 'Publish setup as a draft pull request',
        description: 'Review the five supported setup files before publishing them. This does not upload your application source.',
        needsAttention: githubPublicationOwnerReason(githubPublicationState) !== null || githubPublicationState.observing || githubPublicationState.error !== null ||
          !!githubPublicationState.status?.pending.length || !!githubPublicationState.status?.operation && (githubPublicationState.status.operation.reason !== 'none' ||
            ['potentially-applied', 'unresolved', 'branch-observed'].includes(githubPublicationState.status.operation.effect)),
        content: <><GitHubPublication state={githubPublicationState} controller={githubPublication} />
          <GitHubPublicationAccess state={githubPublicationState} controller={githubPublication}
            blockedReason={agentGithubAction.ownerReason()} onChoose={(kind) => { agentGithubAction.choose(kind); }} /></> },
      { id: 'settings', title: 'Configure repository settings and required inputs',
        description: 'Review Actions settings, environment protections, or one assigned secret or variable. Every change needs its own approval.',
        needsAttention: githubRemoteSetupOwnerReason(githubRemoteSetupState) !== null || githubRemoteSetupState.observing || githubRemoteSetupState.error !== null ||
          !!githubRemoteSetupState.status?.operation && (githubRemoteSetupState.status.operation.reason !== 'none' || githubRemoteSetupState.status.operation.effect === 'unknown'),
        content: <GitHubRemoteSetup state={githubRemoteSetupState} controller={githubRemoteSetup} assets={assetState} projectId={workspace.selectedId ?? null} onCredentials={() => navigate('credentials')} onHelp={onHelp} onDelegate={(kind) => agentGithubAction.choose(kind)} /> },
      { id: 'checks', title: 'Run a nonpublishing check on GitHub',
        description: 'Choose an existing branch and platform, review the workflow, then explicitly request one run. No Store release is requested.',
        needsAttention: githubPreflightOwnerReason(githubPreflightState) !== null || githubPreflightState.observing || githubPreflightState.error !== null ||
          githubPreflightState.status?.prepared != null || !!githubPreflightState.status?.pending.length ||
          !!githubPreflightState.status?.operation && (githubPreflightState.status.operation.reason !== 'none' || githubPreflightState.status.operation.effect === 'potentially-applied') ||
          !!githubPreflightState.status?.run && (githubPreflightState.status.run.status !== 'completed' || githubPreflightState.status.run.conclusion !== 'success'),
        content: <GitHubPreflight state={githubPreflightState} controller={githubPreflight} onHelp={onHelp} /> },
      { id: 'history', title: 'Read release history from a GitHub run',
        description: 'Check retained evidence for one exact run and attempt. This does not run a workflow or check current Store state.',
        needsAttention: githubHistoryOwnerReason(githubHistoryState) !== null || githubHistoryState.observing || githubHistoryState.error !== null ||
          !!githubHistoryState.status?.operation && githubHistoryState.status.operation.reason !== 'none' ||
          !!githubHistoryState.status?.result && githubHistoryState.status.result.verification !== 'verified',
        content: <GitHubHistory state={githubHistoryState} controller={githubHistory} onHelp={onHelp} /> },
      { id: 'counter', title: 'Advanced: create or connect a shared version counter',
        description: 'Optional. Create a first counter or connect an existing protected one. Manual versions remain the default; neither step allocates or edits a version.',
        needsAttention: githubPublicationState.purpose === COUNTER_PURPOSE || !!githubPublicationState.status?.counter || githubPublicationState.status?.pending.some((p) => p.summary.protocol === 'mrk-version-counter-setup/1') || versionEnrollmentBusy() !== null || versionEnrollmentState.issue !== null ||
          versionEnrollmentState.status?.phase === 'reviewed' || versionEnrollmentState.status?.phase === 'refused',
        content: <><VersionCounterSetup state={githubPublicationState} controller={githubPublication} readReason={releaseVersion.startReason()}
          onReadSaved={() => { void readReleaseVersion(); }} />
          <VersionEnrollmentPanel controller={versionEnrollment} /></> },
    ]} />;
}
