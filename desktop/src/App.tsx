import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react';
import { appleP12FingerprintView } from './appleP12Fingerprint.ts';
import { emptyDraft, getValue, textValue } from './catalog.ts';
import { editStartReason } from './configEdit.ts';
import { retainedEditAttention } from './drafts.ts';
import { diagnosticsOwnerReason } from './environmentDiagnosticsController.ts';
import { metadataOwnerReason } from './metadataTextEditController.ts';
import { capabilityRefusalEvent } from './permissionsFeedback.ts';
import { applyProjectScriptEdit } from './projectScripts.ts';
import type { HelpContent, Page } from './types.ts';
import { AgentApplePreparationAccess } from './components/AgentApplePreparationAccess.tsx';
import { AgentAppleProvisioningAccess } from './components/AgentAppleProvisioningAccess.tsx';
import { AgentIOSRecoveryAccess } from './components/AgentIOSRecoveryAccess.tsx';
import { AgentToolSetup } from './components/AgentToolSetup.tsx';
import { AgentUploadKeyAccess } from './components/AgentUploadKeyAccess.tsx';
import { AndroidBuildResultView } from './components/AndroidBuild.tsx';
import { AppleBundleRegistration } from './components/AppleBundleRegistration.tsx';
import { AutomationConsole } from './components/AutomationConsole.tsx';
import { ConfirmDialog, HelpDialog } from './components/Common.tsx';
import { ConfigSave } from './components/ConfigSave.tsx';
import { DraftEditor } from './components/DraftEditor.tsx';
import { GitHubWorkflowApply } from './components/GitHubWorkflowApply.tsx';
import { IOSArchiveResultView, IOSRecovery } from './components/IOSArchive.tsx';
import { MetadataImagesEditor } from './components/MetadataImagesEditor.tsx';
import { MetadataTextEditor } from './components/MetadataTextEditor.tsx';
import type { PrepareBuildEnvironmentProps } from './components/PrepareBuildEnvironment.tsx';
import { ProgressiveDisclosure } from './components/ProgressiveDisclosure.tsx';
import { ProjectInitialization } from './components/ProjectInitialization.tsx';
import { ProjectRecovery } from './components/ProjectRecovery.tsx';
import { ProjectScripts } from './components/ProjectScripts.tsx';
import { ReleaseEvidenceGuidance } from './components/ReleaseEvidence.tsx';
import { ReleaseVersionEditor } from './components/ReleaseVersionEditor.tsx';
import { useShowTechnicalDetails } from './components/TechnicalDetails.tsx';
import { VersionReservePanel } from './components/VersionReservePanel.tsx';
import { workspacePages } from './components/WorkspaceNavigation.tsx';
import { Artifacts } from './pages/Artifacts.tsx';
import { Credentials } from './pages/Credentials.tsx';
import { Dashboard } from './pages/Dashboard.tsx';
import { Environment } from './pages/Environment.tsx';
import { Recovery, revealReleaseSection } from './pages/Future.tsx';
import { Metadata } from './pages/Metadata.tsx';
import { ActivityBannerRegion } from './app/ActivityBannerRegion.tsx';
import { AppShellChrome } from './app/AppShellChrome.tsx';
import { GitHubPageView } from './app/GitHubPageView.tsx';
import { collapsedOnLoad, saveSidebarCollapsed, saveThemePreference, themeOnLoad } from './app/preferences.ts';
import type { ThemePreference } from './app/preferences.ts';
import { ReleasesPageView } from './app/ReleasesPageView.tsx';
import { SettingsPageView } from './app/SettingsPageView.tsx';
import { useDesktopControllers } from './app/useDesktopControllers.ts';

export { nextThemeForKey, THEME_OPTIONS } from './app/preferences.ts';
export type { ThemePreference } from './app/preferences.ts';

const LazyStoreConsole = lazy(() => import('./pages/StoreConsole.tsx'));

export function App() {
  const [capabilityRefused, setCapabilityRefused] = useState(false);
  useEffect(() => {
    const refused = () => setCapabilityRefused(true);
    window.addEventListener(capabilityRefusalEvent, refused);
    return () => window.removeEventListener(capabilityRefusalEvent, refused);
  }, []);

  const showTechnicalDetails = useShowTechnicalDetails();
  const [page, setPage] = useState<Page>('dashboard');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(collapsedOnLoad);
  const [theme, setTheme] = useState<ThemePreference>(themeOnLoad);
  const initialThemeSyncRef = useRef(true);
  const [cliAccessReveal, setCliAccessReveal] = useState(0);
  const [identityReveal, setIdentityReveal] = useState(0);
  const [toolSetupReveal, setToolSetupReveal] = useState(0);
  const [releaseCheckFocus, setReleaseCheckFocus] = useState<'offline' | 'android-signing' | 'store-access' | null>(null);
  const [help, setHelp] = useState<HelpContent | null>(null);
  const [discardProject, setDiscardProject] = useState<string | null>(null);

  const main = useRef<HTMLElement>(null);
  const offlineCheckSection = useRef<HTMLDivElement>(null);
  const androidSigningSection = useRef<HTMLDivElement>(null);
  const storeAccessSection = useRef<HTMLElement>(null);
  const androidToolSetupSection = useRef<HTMLElement | null>(null);
  const pendingToolSetupFocusRef = useRef(false);
  const setAndroidToolSetupSection = useCallback((node: HTMLElement | null) => {
    androidToolSetupSection.current = node;
    if (node && pendingToolSetupFocusRef.current) {
      pendingToolSetupFocusRef.current = false;
      node.focus({ preventScroll: true });
      node.scrollIntoView({ block: 'start' });
    }
  }, []);

  const desktop = useDesktopControllers({
    page,
    setPage,
    setHelp,
    setCliAccessReveal,
    setIdentityReveal,
    setToolSetupReveal,
    setReleaseCheckFocus,
    mainRef: main,
  });

  const {
    api,
    installationPreparation,
    info,
    catalog,
    loading,
    choosing,
    workspace,
    dispatch,
    preview,
    showIOS,
    showAndroidSigning,
    session,
    localEditingLabel,
    configEdit,
    saveState,
    githubSetup,
    githubState,
    environment,
    environmentState,
    releaseVersion,
    releaseVersionState,
    releaseInputs,
    releaseInputState,
    diagnostics,
    diagnosticsState,
    workflowEdit,
    workflowState,
    initialization,
    initializationState,
    metadataText,
    metadataState,
    metadataImages,
    metadataImagesState,
    versionEdit,
    versionEditState,
    versionReserve,
    assetSession,
    assetState,
    agentUploadKey,
    releaseEvidence,
    evidenceState,
    artifactInspection,
    artifactInspectionState,
    offlinePreflight,
    offlinePreflightState,
    androidBuild,
    androidBuildState,
    toolAcquisition,
    toolAcquisitionState,
    projectRecovery,
    projectRecoveryState,
    iosArchive,
    iosArchiveState,
    appleProvisioning,
    appleProvisioningState,
    agentAppleProvisioning,
    agentApplePreparation,
    agentLocalHistory,
    agentStoreAccess,
    storePreparationAccess,
    agentToolSetup,
    cliReadAccess,
    agentIOSArchive,
    pathPicker,
    bootstrap,
    navigate,
    reviewCredentialChecks,
    refreshReason,
    validateReason,
    reviewReason,
    suggestReason,
    chooseReason,
    chooseDisabled,
    loadSnapshot,
    chooseProject,
    validate,
    review,
    suggest,
    edit,
    projectPathStartReason,
    chooseProjectPath,
    draftRetained,
    projectScriptsContext,
    p12FingerprintContext,
    useP12Fingerprint,
    showMetadataProject,
    showVersionProject,
    showRetainedEditProject,
    automationAttention,
    sessionBadgeTone,
    sessionBadgeLabel,
    engineState,
    engineLabel,
    engineDetail,
    configuredAndroidId,
    configuredIosId,
    configuredIosAppStoreAppId,
    savedCommandBusy,
    versionEnrollmentBusy,
    setupReadinessReason,
    prepareConfigSave,
    applyConfigSave,
    reloadConfigRecovery,
    readReleaseVersion,
    openAppleSigningCredentials,
    appleProvisioningNeedsAttention,
  } = desktop;

  const currentNavigation = workspacePages[page];

  useEffect(() => {
    if (page !== 'releases' || releaseCheckFocus === null) return;
    const section = releaseCheckFocus === 'offline' ? offlineCheckSection.current
      : releaseCheckFocus === 'android-signing' ? androidSigningSection.current : storeAccessSection.current;
    revealReleaseSection(section);
    setReleaseCheckFocus(null);
  }, [page, releaseCheckFocus]);

  useEffect(() => {
    if (page !== 'environment') {
      pendingToolSetupFocusRef.current = false;
      return;
    }
    if (toolSetupReveal === 0) return;
    const section = androidToolSetupSection.current;
    if (!section) return;
    pendingToolSetupFocusRef.current = false;
    section.focus({ preventScroll: true });
    section.scrollIntoView({ block: 'start' });
  }, [page, toolSetupReveal]);

  useEffect(() => {
    document.title = `${currentNavigation.label} · Mobile Release Kit${preview ? ' · Browser preview' : ''}`;
  }, [currentNavigation, preview]);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'system') root.removeAttribute('data-theme');
    else root.dataset.theme = theme;
    saveThemePreference(theme);
  }, [theme]);

  useEffect(() => {
    if (!api?.setWindowTheme) return;
    if (initialThemeSyncRef.current) {
      initialThemeSyncRef.current = false;
      if (theme === 'system') return;
    }
    void api.setWindowTheme(theme);
  }, [api, theme]);

  useEffect(() => {
    saveSidebarCollapsed(sidebarCollapsed);
  }, [sidebarCollapsed]);

  useEffect(() => {
    const toggleSidebar = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.repeat) return;
      if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey || event.key.toLowerCase() !== 'b') return;
      const target = event.target;
      if (target instanceof HTMLElement && target.closest('input, textarea, select, [contenteditable="true"], [contenteditable=""]')) return;
      if (document.querySelector('dialog[open], [role="dialog"][aria-modal="true"], [role="alertdialog"]')) return;
      event.preventDefault();
      setSidebarCollapsed((collapsed) => !collapsed);
    };
    window.addEventListener('keydown', toggleSidebar);
    return () => window.removeEventListener('keydown', toggleSidebar);
  }, []);

  const editor = (metadataOnly = false) => <DraftEditor
    key={`${session?.project.id ?? 'none'}-${metadataOnly ? 'metadata' : 'settings'}`}
    catalog={catalog} session={session} metadataOnly={metadataOnly} preview={preview}
    onProjectIdentity={() => setIdentityReveal((value) => value + 1)}
    projectScripts={metadataOnly ? null : <ProjectScripts context={projectScriptsContext()}
      onAdd={(intent) => applyProjectScriptEdit(intent, projectScriptsContext, (action) => dispatch(action))} onHelp={setHelp} />}
    chooseReason={chooseReason}
    pathPicker={{ reason: projectPathStartReason(), pendingField: pathPicker.eligible?.field ?? null, onBrowse: (field) => void chooseProjectPath(field) }}
    validateReason={loading ? 'Engine capabilities are being loaded.' : validateReason}
    reviewReason={loading ? 'Engine capabilities are being loaded.' : reviewReason}
    suggestReason={loading ? 'Engine capabilities are being loaded.' : suggestReason}
    saveReason={loading ? 'Application capabilities are being loaded.' : savedCommandBusy() ?? diagnosticsOwnerReason(diagnosticsState) ?? (session ? workflowEdit.ownerReason(session.project.id) ?? metadataOwnerReason(metadataState, session.project.id) : null) ?? editStartReason(saveState, session)}
    discardReason={versionEnrollmentBusy() ?? (session && draftRetained(session.project.id) ? 'Keep this draft until the original native file-edit session has settled. Closing a review is separate from discarding draft data.' : null)}
    onChoose={() => void chooseProject()} onEdit={edit} onValidate={() => void validate()}
    onReview={() => void review()} onSuggest={() => void suggest()}
    onPrepareSave={prepareConfigSave}
    onAdoptSuggestion={(requestId) => { if (session) dispatch({ type: 'adopt-suggestion', projectId: session.project.id, requestId }); }}
    onRemoveForbidden={(reviewId, paths) => { if (session) dispatch({ type: 'remove-forbidden', projectId: session.project.id, reviewId, paths }); }}
    onUndoRemoval={(removalId) => { if (session) dispatch({ type: 'undo-removal', projectId: session.project.id, removalId }); }}
    onForgetRemoval={(removalId) => { if (session) dispatch({ type: 'forget-removal', projectId: session.project.id, removalId }); }}
    onNewDraft={() => { if (session && catalog) dispatch({ type: 'new-draft', projectId: session.project.id, draft: emptyDraft(catalog.schema) }); }}
    onDiscard={() => { if (session && !draftRetained(session.project.id)) setDiscardProject(session.project.id); }} onHelp={setHelp}
  />;

  const workflowPanel = (detailed: boolean) => <GitHubWorkflowApply state={workflowState} controller={workflowEdit} setup={githubState} projects={workspace.projects} selectedId={workspace.selectedId} detailed={detailed}
    onShowProject={(projectId) => { dispatch({ type: 'switch', projectId }); navigate('github'); }} onHelp={setHelp} />;

  const configurationSave = <ConfigSave state={saveState} projects={workspace.projects} catalog={catalog} selectedId={workspace.selectedId} detailed={page === 'settings'} onReviewVersion={showVersionProject}
    onInspectRecovery={(projectId) => configEdit.inspectRecovery(projectId)} onRecoveryApply={(binding) => configEdit.applyRecovery(binding)}
    recoveryReason={workspace.selectedId ? configEdit.inspectRecoveryReason(workspace.selectedId) : 'Select an original registered project first.'}
    recoveryApplyBinding={configEdit.currentRecoveryApplyBinding()} onRecoveryClose={() => configEdit.requestRecoveryClose()}
    onRecoveryReload={reloadConfigRecovery}
    onCheck={() => void configEdit.checkStatus()} onClose={() => configEdit.requestClose()} onApply={applyConfigSave}
    onShowProject={(projectId) => { dispatch({ type: 'switch', projectId }); navigate('settings'); }} onHelp={setHelp} />;

  const toolPreparationView: PrepareBuildEnvironmentProps = {
    state: toolAcquisitionState,
    controller: toolAcquisition,
    toolsBusy: loading || choosing || savedCommandBusy() !== null || diagnosticsOwnerReason(diagnosticsState) !== null,
    chooseSource: (role) => { toolAcquisition.toolInputsIntent(); return androidBuild.chooseToolSource(role); },
    choosePreparedSource: (role) => toolAcquisition.choosePreparedSource(role, (selected, original) => androidBuild.chooseToolSource(selected, original)),
    refreshCatalog: () => { toolAcquisition.toolInputsIntent(); return androidBuild.refreshCatalog(); },
    readSavedInputs: readReleaseVersion,
    readSavedInputsReason: releaseVersion.startReason(),
    openRegistration: () => {
      pendingToolSetupFocusRef.current = true;
      setToolSetupReveal((value) => value + 1);
    },
  };

  return (
    <AppShellChrome
      showTechnicalDetails={showTechnicalDetails}
      sidebarCollapsed={sidebarCollapsed}
      onToggleSidebar={() => setSidebarCollapsed((collapsed) => !collapsed)}
      theme={theme}
      onThemeChange={setTheme}
      page={page}
      currentNavigationLabel={currentNavigation.label}
      projects={workspace.projects}
      selectedId={workspace.selectedId}
      session={session}
      choosing={choosing}
      chooseDisabled={chooseDisabled}
      preview={preview}
      onSwitchProject={(projectId) => dispatch({ type: 'switch', projectId })}
      onChooseProject={() => void chooseProject()}
      onNavigate={navigate}
      automationAttention={automationAttention}
      localEditingLabel={localEditingLabel}
      appVersion={info?.appVersion}
      engineState={engineState}
      engineLabel={engineLabel}
      engineDetail={engineDetail}
      loading={loading}
      refreshReason={refreshReason}
      onRefresh={() => { if (session) void loadSnapshot(session.project.id); }}
      runtimeAvailable={info?.runtime.state === 'available'}
      sessionBadgeTone={sessionBadgeTone}
      sessionBadgeLabel={sessionBadgeLabel}
      mainRef={main}
      metadataEntries={metadataState.entries}
      versionEditState={versionEditState}
      overlays={<>
        <HelpDialog content={help} onClose={() => setHelp(null)} />
        {discardProject && <ConfirmDialog onCancel={() => setDiscardProject(null)}
          blockedReason={versionEnrollmentBusy() ?? (draftRetained(discardProject) ? 'An original native file-edit session is still active or unverified. Keep this draft; closing a review is not draft deletion.' : null)}
          observationPredatesSave={workspace.projects[discardProject]?.snapshotPredatesSave ?? false}
          onConfirm={() => { if (!versionEnrollmentBusy() && !draftRetained(discardProject)) dispatch({ type: 'reset', projectId: discardProject }); setDiscardProject(null); }} />}
      </>}
    >
      <ActivityBannerRegion
        desktop={desktop}
        page={page}
        capabilityRefused={capabilityRefused}
        onDismissCapabilityRefusal={() => setCapabilityRefused(false)}
        onReviewCapabilities={() => { setCapabilityRefused(false); navigate('settings'); }}
        onShowCliAccess={() => { setCliAccessReveal((value) => value + 1); navigate('settings'); }}
        onOpenProjectIdentity={() => { navigate('settings'); setIdentityReveal((n) => n + 1); }}
        onHelp={setHelp}
        configurationSave={configurationSave}
        workflowPanel={workflowPanel}
        toolPreparationView={toolPreparationView}
      />
      {page === 'dashboard' && <Dashboard resume={{ platform: environmentState.platform,
        android: androidBuildState, ios: iosArchiveState, toolPreparation: toolAcquisitionState,
        diagnostics: diagnosticsState, credentials: assetState, localChecks: offlinePreflightState,
        androidSubmissionPending: androidBuild.hasPendingGuiSubmission(), iosSubmissionPending: iosArchive.hasPendingGuiSubmission(),
        localChecksSubmissionPending: offlinePreflight.hasPendingGuiSubmission(), otherOwnerReason: savedCommandBusy() }}
        onOpenBuildTools={(platform) => { environment.setContext(platform, 'build'); diagnostics.setContext(platform, 'build'); navigate('environment'); }}
        onShowOriginalControls={() => { main.current?.focus({ preventScroll: true }); main.current?.scrollTo({ top: 0 }); }}
        session={session} info={info} preview={preview} configSaveState={saveState} chooseDisabled={chooseDisabled} chooseReason={chooseReason} refreshReason={loading ? 'Capabilities are loading.' : refreshReason}
        setupReadinessReason={setupReadinessReason}
        appleProvisioningPanel={showIOS && <AppleBundleRegistration controller={appleProvisioning} state={appleProvisioningState}
          cliPanel={<><AgentApplePreparationAccess controller={agentApplePreparation} /><AgentAppleProvisioningAccess controller={agentAppleProvisioning} /></>}
          p12Fingerprint={appleP12FingerprintView(p12FingerprintContext())} onUseP12Fingerprint={useP12Fingerprint}
          savedBundleId={textValue(getValue(session?.snapshot?.config.data ?? null, 'ios.bundleId'))}
          configuredTeamId={textValue(getValue(session?.snapshot?.config.data ?? null, 'ios.teamId'))}
          onSigningCredentials={openAppleSigningCredentials}
          onCredentials={() => navigate('credentials')} onProjectIdentity={() => { navigate('settings'); setIdentityReveal((n) => n + 1); }} />}
        appleProvisioningNeedsAttention={appleProvisioningNeedsAttention}
        initializationState={initializationState} versionEditState={versionEditState}
        initializationPanel={<ProjectInitialization controller={initialization} state={initializationState} setup={githubSetup} setupState={githubState} />}
        versionEditor={<><VersionReservePanel controller={versionReserve} /><ReleaseVersionEditor state={versionEditState} controller={versionEdit} session={session} onSettings={() => navigate('settings')} onHelp={setHelp} onShowProject={showVersionProject} onGit={() => navigate('github')} /></>}
        releaseVersionState={releaseVersionState} releaseVersionReason={releaseVersion.startReason()} onReadVersion={() => { void readReleaseVersion(); }}
        onChoose={() => void chooseProject()} onRefresh={() => { if (session) void loadSnapshot(session.project.id); }} onNavigate={navigate} onHelp={setHelp} />}
      {page === 'settings' && <SettingsPageView desktop={desktop} identityReveal={identityReveal} cliAccessReveal={cliAccessReveal} editor={editor()} configurationSave={configurationSave} />}
      {page === 'environment' && <Environment info={info} api={api} preparationController={installationPreparation.current(api)} preview={preview} session={session} state={environmentState} controller={environment}
        diagnosticsState={diagnosticsState} diagnosticsController={diagnostics} toolDelegation={<ProgressiveDisclosure title="Let a command-line tool do this" description="Optional. Give a command-line tool on this computer one-time permission for this step." needsAttention={!!agentToolSetup.ownerReason()}><AgentToolSetup controller={agentToolSetup} /></ProgressiveDisclosure>} toolPreparation={toolPreparationView} toolSetup={{ state: androidBuildState, controller: androidBuild, onHelp: setHelp, sectionRef: setAndroidToolSetupSection }} toolSetupReveal={toolSetupReveal} onRetry={() => void bootstrap()} onSettings={() => navigate('settings')} onHelp={setHelp} loading={loading} />}
      {page === 'credentials' && <Credentials showAndroidSigning={showAndroidSigning} catalog={catalog} state={assetState} controller={assetSession} project={session} inputState={releaseInputState} inputController={releaseInputs} onSettings={() => navigate('settings')} onHelp={setHelp}
        onOfflineChecks={() => reviewCredentialChecks('offline')} onAndroidSigning={() => reviewCredentialChecks('android-signing')}
        onStoreAccess={() => reviewCredentialChecks('store-access')}
        nativeBusyReason={savedCommandBusy() ?? diagnosticsOwnerReason(diagnosticsState) ?? agentUploadKey.ownerReason()}
        delegation={<ProgressiveDisclosure title="Let a command-line tool do this" description="Optional. Give a command-line tool on this computer one-time permission for this step." needsAttention={!!agentUploadKey.ownerReason()}><AgentUploadKeyAccess controller={agentUploadKey} /></ProgressiveDisclosure>} />}
      {page === 'metadata' && <Metadata catalog={catalog} textEditor={<MetadataTextEditor state={metadataState} controller={metadataText} session={session} onShowProject={showMetadataProject} onHelp={setHelp} />}
        imageEditor={<MetadataImagesEditor state={metadataImagesState} controller={metadataImages} session={session} onShowProject={showMetadataProject} onHelp={setHelp} />}>{editor(true)}</Metadata>}
      {page === 'github' && <GitHubPageView desktop={desktop} nativeReview={workflowPanel(true)} onHelp={setHelp} />}
      {page === 'releases' && <ReleasesPageView desktop={desktop} offlineCheckSection={offlineCheckSection} androidSigningSection={androidSigningSection} storeAccessSection={storeAccessSection} onHelp={setHelp} />}
      {page === 'store-console' && (
        <Suspense fallback={<section className="card" aria-busy="true"><p>Loading Store Console…</p></section>}>
          <LazyStoreConsole projectId={session?.project.id ?? null} projectName={session?.project.name ?? null} androidApplicationId={configuredAndroidId} iosBundleId={configuredIosId} iosAppStoreAppId={configuredIosAppStoreAppId} preview={preview} onNavigate={navigate} />
        </Suspense>
      )}
      {page === 'artifacts' && <><Artifacts state={evidenceState} controller={releaseEvidence} inspectionState={artifactInspectionState} inspectionController={artifactInspection} projectName={session?.project.name ?? null} onHelp={setHelp} />
        <AndroidBuildResultView state={androidBuildState} operationProjectName={androidBuildState.status?.operation ? workspace.projects[androidBuildState.status.operation.context.projectId]?.project.name ?? null : null} />
        <IOSArchiveResultView state={iosArchiveState} operationProjectName={iosArchiveState.status?.operation ? workspace.projects[iosArchiveState.status.operation.context.projectId]?.project.name ?? null : null} /></>}
      {page === 'automation' && <AutomationConsole readAccess={cliReadAccess} onReviewReadAccess={() => { setCliAccessReveal((value) => value + 1); navigate('settings'); }} storePreparation={storePreparationAccess} storeAccess={agentStoreAccess}
        localHistory={agentLocalHistory} onShowReleases={() => navigate('releases')} />}
      {page === 'recovery' && <><Recovery onOpenReleases={() => navigate('releases')} evidenceGuidance={<ReleaseEvidenceGuidance state={evidenceState} onOpenEvidence={() => navigate('releases')} />}
        projectRecovery={<ProjectRecovery state={projectRecoveryState} controller={projectRecovery}
        projectName={session?.project.name ?? null} operationProjectName={projectRecoveryState.status?.operation ? workspace.projects[projectRecoveryState.status.operation.context.projectId]?.project.name ?? null : null}
        onHelp={setHelp} />}
        attention={retainedEditAttention(workspace.projects, saveState.recoveryProjects, workflowState.recoveryProjects, metadataState.edit.recoveryProjects, versionEditState.edit.recoveryProjects, initializationState.recoveryProjects)}
        choosingProject={choosing} onOpenProject={showRetainedEditProject} onHelp={setHelp} />
        {showIOS && <><IOSRecovery state={iosArchiveState} controller={iosArchive} projectName={session?.project.name ?? null}
          operationProjectName={iosArchiveState.status?.operation ? workspace.projects[iosArchiveState.status.operation.context.projectId]?.project.name ?? null : null} onHelp={setHelp} />
        <AgentIOSRecoveryAccess state={iosArchiveState} controller={iosArchive} permission={agentIOSArchive} /></>}</>}
    </AppShellChrome>
  );
}
