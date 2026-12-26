import type { RefObject } from 'react';
import { AgentAndroidBuildAccess } from '../components/AgentAndroidBuildAccess.tsx';
import { AgentIOSArchiveAccess } from '../components/AgentIOSArchiveAccess.tsx';
import { AndroidBuild } from '../components/AndroidBuild.tsx';
import { GitHubRelease } from '../components/GitHubRelease.tsx';
import { IOSArchive } from '../components/IOSArchive.tsx';
import { LocalReleaseHistory } from '../components/LocalReleaseHistory.tsx';
import { LocalStoreExecute } from '../components/LocalStoreExecute.tsx';
import { LocalStorePreflight } from '../components/LocalStorePreflight.tsx';
import { LocalStorePrepare } from '../components/LocalStorePrepare.tsx';
import { LocalStoreReconcile } from '../components/LocalStoreReconcile.tsx';
import { OfflinePreflight } from '../components/OfflinePreflight.tsx';
import { ReleaseEvidence } from '../components/ReleaseEvidence.tsx';
import { ReleaseRehearsal } from '../components/ReleaseRehearsal.tsx';
import { githubReleaseOwnerReason } from '../githubReleaseController.ts';
import { Releases } from '../pages/Future.tsx';
import type { HelpContent } from '../types.ts';
import type { DesktopControllers } from './useDesktopControllers.ts';

export interface ReleasesPageViewProps {
  desktop: DesktopControllers;
  offlineCheckSection: RefObject<HTMLDivElement | null>;
  androidSigningSection: RefObject<HTMLDivElement | null>;
  storeAccessSection: RefObject<HTMLElement | null>;
  onHelp: (content: HelpContent | null) => void;
}

export function ReleasesPageView({
  desktop,
  offlineCheckSection,
  androidSigningSection,
  storeAccessSection,
  onHelp,
}: ReleasesPageViewProps) {
  const {
    navigate,
    preflightBusy,
    androidBusy,
    iosBusy,
    localHistoryBusy,
    storeBusy,
    showIOS,
    showAndroid,
    showAndroidSigning,
    rehearsalContext,
    rehearsalAction,
    localHistoryState,
    localStoreState,
    localStorePrepareState,
    localStoreExecuteState,
    localStoreReconcileState,
    githubReleaseState,
    githubRelease,
    agentStoreReason,
    localStore,
    localStorePrepare,
    localStoreExecute,
    localStoreReconcile,
    localHistory,
    evidenceState,
    releaseEvidence,
    session,
    offlinePreflightState,
    offlinePreflight,
    workspace,
    loadSnapshot,
    loading,
    refreshReason,
    androidBuildState,
    androidBuild,
    readReleaseVersionForBuild,
    releaseVersion,
    agentAndroidBuild,
    info,
    iosArchiveState,
    iosArchive,
    agentIOSArchive,
  } = desktop;

  return <Releases onOpenGitHub={() => navigate('github')}
    running={{ check: !!preflightBusy(), android: !!androidBusy(), ios: !!iosBusy(), store: !!(localHistoryBusy() ?? storeBusy()) }}
    rehearsal={<ReleaseRehearsal showIOS={showIOS} showAndroid={showAndroid} context={rehearsalContext()} onAction={rehearsalAction} />}
    historyNeedsAttention={!!localHistoryBusy() || localHistoryState.error !== null || localHistoryState.status?.operation?.phase === 'terminal' && localHistoryState.status.operation.outcome !== 'complete'}
    storeNeedsAttention={!!storeBusy() || [localStoreState, localStorePrepareState, localStoreExecuteState, localStoreReconcileState].some((state) => state.error !== null || state.status?.operation?.phase === 'terminal' && state.status.operation.outcome !== 'complete')}
    workflowNeedsAttention={githubReleaseOwnerReason(githubReleaseState) !== null || githubReleaseState.error !== null || githubRelease.currentPrepared() !== null}
    storeOperations={<>
      <section id="release-store-access" ref={storeAccessSection} tabIndex={-1} aria-label="Store access check controls"><LocalStorePreflight agentReason={agentStoreReason} state={localStoreState} controller={localStore} onCredentials={() => navigate('credentials')} onShow={() => navigate('releases')} /></section>
      <LocalStorePrepare agentReason={agentStoreReason} state={localStorePrepareState} controller={localStorePrepare} onCredentials={() => navigate('credentials')} onShow={() => navigate('releases')} />
      <LocalStoreExecute agentReason={agentStoreReason} state={localStoreExecuteState} controller={localStoreExecute} onCredentials={() => navigate('credentials')} onShow={() => navigate('releases')} />
      <LocalStoreReconcile agentReason={agentStoreReason} state={localStoreReconcileState} controller={localStoreReconcile} onCredentials={() => navigate('credentials')} onShow={() => navigate('releases')} />
    </>}
    protectedWorkflows={<GitHubRelease state={githubReleaseState} controller={githubRelease} onHelp={onHelp} onGitHub={() => navigate('github')} />}
    evidence={<>
      <section id="release-local-history" tabIndex={-1} aria-label="Local release history controls"><LocalReleaseHistory state={localHistoryState} controller={localHistory} onShow={() => navigate('releases')} /></section>
      <ReleaseEvidence state={evidenceState} controller={releaseEvidence} projectName={session?.project.name ?? null} onHelp={onHelp} />
    </>}
    offlineChecks={<div id="release-local-checks" ref={offlineCheckSection} tabIndex={-1} aria-label="Saved offline checks review"><OfflinePreflight state={offlinePreflightState} controller={offlinePreflight}
      projectName={session?.project.name ?? null} operationProjectName={offlinePreflightState.status?.operation ? workspace.projects[offlinePreflightState.status.operation.context.projectId]?.project.name ?? null : null}
      onRefresh={() => { if (session) void loadSnapshot(session.project.id); }} refreshReason={loading ? 'Capabilities are loading.' : refreshReason} /></div>}
    androidBuild={showAndroid && <div id="release-android-build" ref={androidSigningSection} tabIndex={-1} aria-label="Android build and signing review"><AndroidBuild showSigning={showAndroidSigning} state={androidBuildState} controller={androidBuild}
      projectName={session?.project.name ?? null} operationProjectName={androidBuildState.status?.operation ? workspace.projects[androidBuildState.status.operation.context.projectId]?.project.name ?? null : null}
      onRefresh={() => { if (session) void loadSnapshot(session.project.id); }} refreshReason={loading ? 'Capabilities are loading.' : refreshReason}
      onReadVersion={readReleaseVersionForBuild} versionReason={releaseVersion.startReason()} onHelp={onHelp}
      onCredentials={() => navigate('credentials')} onSettings={() => navigate('settings')} onRecovery={() => navigate('recovery')} />
      <AgentAndroidBuildAccess controller={agentAndroidBuild} /></div>}
    iosArchive={showIOS && <section id="release-ios-build" tabIndex={-1} aria-label="IOS archive controls">
      {info?.xcodeSetup && <p className="save-note">{info.xcodeSetup.guidance}</p>}
      <IOSArchive xcodeReason={info?.xcodeSetup && !['detected', 'check-installation'].includes(info.xcodeSetup.state) ? info.xcodeSetup.guidance : null} state={iosArchiveState} controller={iosArchive}
        projectName={session?.project.name ?? null} operationProjectName={iosArchiveState.status?.operation ? workspace.projects[iosArchiveState.status.operation.context.projectId]?.project.name ?? null : null}
        onRefresh={() => { if (session) void loadSnapshot(session.project.id); }} refreshReason={loading ? 'Capabilities are loading.' : refreshReason}
        onReadVersion={readReleaseVersionForBuild} versionReason={releaseVersion.startReason()} onHelp={onHelp}
        onCredentials={() => navigate('credentials')} onSettings={() => navigate('settings')} onRecovery={() => navigate('recovery')} /><AgentIOSArchiveAccess controller={agentIOSArchive} archive={iosArchiveState} /></section>} />;
}
