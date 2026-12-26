import { showsLocalBuild } from '../capabilities.ts';
import { AgentLocalHistoryController } from '../agentLocalHistoryController.ts';
import { StorePreparationController } from '../agentStorePreparationController.ts';
import { storePreparationInput, storePreparationPeerReason, storePreparationNativeOperation, storePreparationRelease } from '../agentStorePreparation.ts';
import { captureCounterSaved } from '../versionCounterSetup.ts';
import { AgentGithubActionAccessController } from '../agentGithubActionAccessController.ts';
import type { GithubActionSelection } from '../agentGithubActionAccess.ts';
import { isEnrollmentActionKind } from '../agentVersionEnrollment.ts';
import { AgentToolSetupController } from '../agentToolSetupController.ts';
import { AgentUploadKeyAccessController } from '../agentUploadKeyAccessController.ts';
import { LocalStoreReconcileController, localStoreReconcileOwnerReason } from '../localStoreReconcile.ts';
import { LocalStoreExecuteController, localStoreExecuteOwnerReason } from '../localStoreExecute.ts';
import { LocalStorePrepareController, localStorePrepareOwnerReason } from '../localStorePrepare.ts';
import { AgentStoreAccessController } from '../agentStoreAccessController.ts';
import { storeReviewFromState } from '../agentStoreAccess.ts';
import { storeSelectedPeerReason } from '../agentStoreRelease.ts';
import { LocalReleaseHistoryController, localHistoryOwnerReason } from '../localReleaseHistory.ts';
import { selectRehearsalCandidate } from '../releaseRehearsal.ts';
import type { RehearsalAction, RehearsalContext, RehearsalTarget } from '../releaseRehearsal.ts';
import { LocalStorePreflightController, localStoreOwnerReason, localStoreProjectObservation } from '../localStorePreflight.ts';
import { AgentApplePreparationController } from '../agentApplePreparationController.ts';
import { AgentAppleProvisioningController } from '../agentAppleProvisioningController.ts';
import { AppleProvisioningController } from '../appleProvisioningController.ts';
import { applyAppleP12Fingerprint } from '../appleP12Fingerprint.ts';
import type { AppleP12FingerprintContext, AppleP12FingerprintEdit } from '../appleP12Fingerprint.ts';
import { GitHubPublicationController, githubPublicationOwnerReason } from '../githubPublicationController.ts';
import { GitHubRepositoryCreateController } from '../githubRepositoryCreateController.ts';
import { GitHubActivityController } from '../githubActivityController.ts';
import type { ActivitySelection } from '../githubActivityProtocol.ts';
import { GitHubPullRequestController } from '../githubPullRequestController.ts';
import { GitHubActionsRetryController } from '../githubActionsRetryController.ts';
import { GitHubPlayCleanupController } from '../githubPlayCleanupController.ts';
import { ArtifactInspectionController, artifactInspectionOwnerReason } from '../artifactInspection.ts';
import { artifactInspectionError } from '../artifactInspectionProtocol.ts';
import { ProjectInitializationController } from '../projectInitializationController.ts';
import { useCallback, useEffect, useId, useRef, useState, useSyncExternalStore } from 'react';
import type { Dispatch, RefObject, SetStateAction } from 'react';
import { desktopApi } from '../api.ts';
import { metadataImagesApi } from '../metadataImagesApi.ts';
import { apiError } from '../bridge.ts';
import { getValue, textValue } from '../catalog.ts';
import { methodReason, projectSelectionReason } from '../certainty.ts';
import { initialWorkspace, isDirty, workspaceReducer } from '../drafts.ts';
import type { RetainedEditAttention, WorkspaceAction } from '../drafts.ts';
import { configurationOwnerReason, editRetainsDraft } from '../configEdit.ts';
import { ConfigEditController } from '../configEditController.ts';
import { GitHubSetupController } from '../githubSetupController.ts';
import { EnvironmentController } from '../environment.ts';
import { InstallationPreparationConnection } from '../installationController.ts';
import { workspaceDiagnostics } from '../workspaceDiagnostics.ts';
import { ReleaseVersionController } from '../releaseVersion.ts';
import { ExternalProjectObservationController } from '../externalProjectObservationController.ts';
import { CliReadAccessController } from '../cliReadAccessController.ts';
import { AgentLocalCheckPermission } from '../agentLocalChecks.ts';
import { AgentAndroidBuildPermission } from '../agentAndroidBuild.ts';
import { GitIndexPermission } from '../service_git_permission.ts';
import { GitCommitPermission } from '../service_git_commit_permission.ts';
import { GitRepositoryPermission } from '../service_git_repository_permission.ts';
import { gitRepositoryPermissionContext } from '../gitRepositoryPermissionSelection.ts';
import { GitRemotePermission, gitRemotePermissionContext } from '../service_git_remote_permission.ts';
import { gitReadPathOrder } from '../gitReadProtocol.ts';
import { AgentIOSArchivePermission } from '../agentIOSArchive.ts';
import { VersionEnrollmentController } from '../versionEnrollmentController.ts';
import { VersionReserveController } from '../versionReserveController.ts';
import { versionReserveProjectIssue } from '../versionReserve.ts';
import { ProjectIdentityNativeController, bindAgentIdentityApi, parseAgentIdentityGuiStatus, parseAgentIdentityCheck } from '../projectIdentityNative.ts';
import { emptyIdentityPermission, observedIdentityPermission, acknowledgeIdentityPermission, consumeIdentityPermission,
  identityPermissionChecked, identityPermissionAcknowledged } from '../agentIdentityPermission.ts';
import type { IdentityPermission, IdentityPermissionContext } from '../agentIdentityPermission.ts';
import { AgentIdentityActionController } from '../agentIdentityActions.ts';
import type { AgentIdentityActionView } from '../agentIdentityActions.ts';
import type { ProjectIdentityNativeState, AgentIdentityProposal, AgentIdentityGuiStatus } from '../projectIdentityNative.ts';
import { ProjectIdentityController } from '../projectIdentityController.ts';
import type { ProjectIdentityUiState } from '../projectIdentityController.ts';
import type { IdentityUiContext } from '../projectIdentity.ts';
import { copyIosAppTarget, iosAppTargetHints } from '../iosAppTargetHints.ts';
import type { IosTargetChoiceContext } from '../iosAppTargetHints.ts';
import { ReleaseVersionEditController, versionOwnerReason, versionProjectDirty, versionRetainsDraft } from '../releaseVersionEditController.ts';
import { versionEditError } from '../releaseVersionEdit.ts';
import { ReleaseInputGuidanceController } from '../releaseInputGuidance.ts';
import { LifecycleEvidenceController } from '../lifecycleEvidence.ts';
import { EnvironmentDiagnosticsController, diagnosticsOwnerReason } from '../environmentDiagnosticsController.ts';
import { OfflinePreflightController, offlinePreflightOwnerReason } from '../offlinePreflight.ts';
import { ToolAcquisitionController } from '../toolAcquisitionController.ts';
import { offlinePreflightError } from '../offlinePreflightProtocol.ts';
import { AndroidBuildController, androidBuildOwnerReason } from '../androidBuild.ts';
import { androidBuildError } from '../androidBuildProtocol.ts';
import { ProjectRecoveryController, projectRecoveryOwnerReason } from '../projectRecoveryController.ts';
import { projectRecoveryError } from '../projectRecoveryProtocol.ts';
import { IOSArchiveController, iosArchiveOwnerReason } from '../iosArchive.ts';
import { iosArchiveError } from '../iosArchiveProtocol.ts';
import { GitHubRemoteSetupController, githubRemoteSetupOwnerReason } from '../GitHubRemoteSetupController.ts';
import { GitReadController } from '../gitReadController.ts';
import { GitLocalController } from '../gitLocalController.ts';
import type { GitLocalAdmissionScope } from '../gitLocalController.ts';
import { gitConnectionBlocksSavedWork } from '../gitPushSelection.ts';
import type { GitConnectedAdmission } from '../gitPushSelection.ts';
import { GitRepositoryController } from '../gitRepositoryController.ts';
import { GitHubConnectionController } from '../githubConnectionController.ts';
import { GitHubDeviceConnectionController } from '../githubDeviceConnectionController.ts';
import type { GitHubDeviceApi } from '../githubDeviceConnectionProtocol.ts';
import { GitHubGhEntryController } from '../githubGhEntryController.ts';
import type { GitHubGhApi } from '../githubGhEntryProtocol.ts';
import { GitHubPreflightController, githubPreflightOwnerReason } from '../githubPreflightController.ts';
import { GitHubReleaseController, githubReleaseOwnerReason } from '../githubReleaseController.ts';
import { GitHubHistoryController, githubHistoryOwnerReason } from '../githubHistoryController.ts';
import { connectionRepository } from '../githubConnectionProtocol.ts';
import type { GitHubConnectionObservationPort, GitHubConnectionTokenHandoff } from '../githubConnectionTypes.ts';
import { GitHubWorkflowEditController } from '../githubWorkflowEditController.ts';
import { AssetSessionController } from '../assetSessionController.ts';
import { metadataProjectDirty } from '../metadataText.ts';
import { MetadataTextEditController, metadataOwnerReason, metadataRetainsDraft } from '../metadataTextEditController.ts';
import { MetadataImagesController, metadataImagesAssetSessionReason, metadataImagesOwnerReason } from '../metadataImagesController.ts';
import { metadataImagesError } from '../metadataImagesProtocol.ts';
import { githubSetupError } from '../githubSetupProtocol.ts';
import { suggestionHints } from '../preparation.ts';
import { beginProjectPath, finishProjectPath, initialProjectPathState, projectPathAvailabilityReason, projectPathOwnerReason, retireProjectPath } from '../projectPaths.ts';
import type { ProjectPathState } from '../projectPaths.ts';
import type { ApiError, AppInfo, Catalog, DesktopApi, HelpContent, JsonValue, Page, ProjectPathField } from '../types.ts';
import type { ProjectScriptContext } from '../projectScripts.ts';
import { revealReleaseSection } from '../pages/Future.tsx';
import { emptyIdentitySnapshot, emptyIdentitySubscribe, savedIdentityInput } from './savedIdentityInput.ts';
import type { IdentityBinding, IdentityInput, IdentityPermissionOrigin, IdentityPermissionWork } from './savedIdentityInput.ts';

export interface DesktopControllersOptions {
  page: Page;
  setPage: Dispatch<SetStateAction<Page>>;
  setHelp: Dispatch<SetStateAction<HelpContent | null>>;
  setCliAccessReveal: Dispatch<SetStateAction<number>>;
  setIdentityReveal: Dispatch<SetStateAction<number>>;
  setToolSetupReveal?: Dispatch<SetStateAction<number>>;
  setReleaseCheckFocus: Dispatch<SetStateAction<'offline' | 'android-signing' | 'store-access' | null>>;
  mainRef: RefObject<HTMLElement | null>;
}

export function useDesktopControllers({
  page,
  setPage,
  setHelp,
  setCliAccessReveal,
  setIdentityReveal,
  setToolSetupReveal,
  setReleaseCheckFocus,
  mainRef,
}: DesktopControllersOptions) {
  const main = mainRef;
  const [api, setApi] = useState<DesktopApi | null>(null);
  const [installationPreparation] = useState(() => new InstallationPreparationConnection());
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [loading, setLoading] = useState(true);
  const [bootError, setBootError] = useState<ApiError | null>(null);
  const [catalogError, setCatalogError] = useState<ApiError | null>(null);
  const [choosing, setChoosing] = useState(false);
  const [chooseError, setChooseError] = useState<ApiError | null>(null);
  const [workspace, setWorkspace] = useState(initialWorkspace);
  // Explicit application coordinates, never the toolkit inputs or a guessed Git
  // remote. This nonsecret field is in-memory and cleared on project switches.
  const [applicationRepository, setApplicationRepository] = useState('');
  const applicationRepositoryRef = useRef('');
  const connectionDocumentId = useId().replace(/[^A-Za-z0-9_-]/g, '-');
  const connectionProjectGeneration = useRef(1);
  const connectionGenerationLost = useRef(false);
  const connectionPicking = useRef(false);
  const connectionPortRef = useRef<GitHubConnectionObservationPort | null>(null);
  const connectionHandoffRef = useRef<GitHubConnectionTokenHandoff | null>(null);
  const workspaceRef = useRef(workspace);
  const editControllerRef = useRef<ConfigEditController | null>(null);
  const githubControllerRef = useRef<GitHubSetupController | null>(null);
  const environmentControllerRef = useRef<EnvironmentController | null>(null);
  const releaseVersionControllerRef = useRef<ReleaseVersionController | null>(null);
  const versionEditControllerRef = useRef<ReleaseVersionEditController | null>(null);
  const releaseInputControllerRef = useRef<ReleaseInputGuidanceController | null>(null);
  const diagnosticsControllerRef = useRef<EnvironmentDiagnosticsController | null>(null);
  const artifactInspectionControllerRef = useRef<ArtifactInspectionController | null>(null);
  const localHistoryControllerRef = useRef<LocalReleaseHistoryController | null>(null);
  const localStoreControllerRef = useRef<LocalStorePreflightController | null>(null);
  const localStorePrepareControllerRef = useRef<LocalStorePrepareController | null>(null);
  const agentLocalHistoryRef=useRef<AgentLocalHistoryController|null>(null);
  const agentStoreControllerRef=useRef<AgentStoreAccessController|null>(null);
  const storePreparationControllerRef=useRef<StorePreparationController|null>(null);
  const agentToolSetupRef=useRef<AgentToolSetupController|null>(null);
  const localStoreExecuteControllerRef = useRef<LocalStoreExecuteController | null>(null);
  const localStoreReconcileControllerRef = useRef<LocalStoreReconcileController | null>(null);
  const agentApplePrepareRef = useRef<AgentApplePreparationController|null>(null);
  const agentAppleControllerRef = useRef<AgentAppleProvisioningController | null>(null);
  const appleProvisioningControllerRef = useRef<AppleProvisioningController | null>(null);
  const offlinePreflightControllerRef = useRef<OfflinePreflightController | null>(null);
  const toolAcquisitionControllerRef = useRef<ToolAcquisitionController | null>(null);
  const androidBuildControllerRef = useRef<AndroidBuildController | null>(null);
  const projectRecoveryControllerRef = useRef<ProjectRecoveryController | null>(null);
  const iosArchiveControllerRef = useRef<IOSArchiveController | null>(null);
  const bootstrapPending = useRef(true);
  // Original passive promises outlive retired display request bindings.
  const passivePending = useRef(0);
  const [, setPassivePending] = useState(0);
  const externalObserverRef = useRef<ExternalProjectObservationController | null>(null);
  const cliReadAccessControllerRef = useRef<CliReadAccessController | null>(null);
  const versionEnrollmentRef = useRef<VersionEnrollmentController | null>(null);
  const versionEnrollmentAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const versionReserveRef = useRef<VersionReserveController | null>(null);
  const versionReserveAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  // Both counter owners participate in every existing admission. Each one's
  // own callback below excludes only itself, never its peer or the editor.
  const versionEnrollmentBusy = useCallback(() => versionEnrollmentRef.current?.ownerReason() ?? versionReserveRef.current?.ownerReason() ?? null, []);
  const agentGithubActionRef=useRef<AgentGithubActionAccessController|null>(null);
  const agentGithubActionAdmission=useRef<()=>string|null>(()=>'Wait for the native service.');
  const agentGithubActionBusy=useCallback(()=>agentGithubActionRef.current?.ownerReason()??null,[]);
  const repositoryCreateRef = useRef<GitHubRepositoryCreateController | null>(null);
  const repositoryCreateAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const repositoryCreateBusy = useCallback(() => repositoryCreateRef.current?.ownerReason() ?? null, []);
  const activityRef = useRef<GitHubActivityController | null>(null);
  const activityAdmission = useRef<(selection?: ActivitySelection) => string | null>(() => 'Wait for the native service.');
  const activityBusy = useCallback(() => activityRef.current?.ownerReason() ?? null, []);
  const pullRequestRef = useRef<GitHubPullRequestController | null>(null);
  const pullRequestAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const pullRequestBusy = useCallback(() => pullRequestRef.current?.ownerReason() ?? null, []);
  const actionsRetryRef = useRef<GitHubActionsRetryController | null>(null);
  const actionsRetryAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const actionsRetryBusy = useCallback(() => actionsRetryRef.current?.ownerReason() ?? null, []);
  const playCleanupRef = useRef<GitHubPlayCleanupController | null>(null);
  const playCleanupAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const playCleanupBusy = useCallback(() => playCleanupRef.current?.ownerReason() ?? null, []);
  // One read coordinator owns the original promises across all pages. Local
  // commit drafts belong to immutable native-service/project ports, not rows.
  const gitLocalRef = useRef<GitLocalController | null>(null);
  const gitLocalAdmission = useRef<(scope?: GitLocalAdmissionScope) => string | null>(() => 'Wait for the native service.');
  const gitReadRef = useRef<GitReadController | null>(null);
  const gitReadAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const gitReadEpoch = useRef(0);
  const gitReadGenerationLost = useRef(false);
  const gitRepositories = useRef<{ service: object; projectId: string; controller: GitRepositoryController }[]>([]);
  const [gitRepository, setGitRepository] = useState<GitRepositoryController | null>(null);
  const selectedGitRepository = useRef<GitRepositoryController | null>(null);
  const syncGitReadRef = useRef<() => void>(() => {});
  // All peers/reconnection include BOTH Git owners. Their own admission below
  // excludes only themselves, never the other original or a retained review.
  const gitBusy = useCallback(() => gitLocalRef.current?.ownerReason() ?? gitReadRef.current?.ownerReason() ?? null, []);
  const retireGitRead = useCallback(() => {
    if (gitReadEpoch.current === Number.MAX_SAFE_INTEGER) gitReadGenerationLost.current = true;
    else gitReadEpoch.current += 1;
    gitLocalRef.current?.beforeContextIntent();
    gitReadRef.current?.beforeContextIntent();
    for (const entry of gitRepositories.current) entry.controller.invalidate();
  }, []);
  const identityRef = useRef<IdentityBinding | null>(null);
  const [identityBinding, setIdentityBinding] = useState<IdentityBinding | null>(null);
  const identityEpoch = useRef(0);
  const [agentObserved, setAgentObserved] = useState<{ service: object; value: AgentIdentityGuiStatus } | null>(null);
  const [agentMessage, setAgentMessage] = useState<{ service: object; text: string } | null>(null);
  const [agentRequestPending, setAgentRequestPending] = useState(false);
  const [agentProposalAcknowledged, setAgentProposalAcknowledged] = useState(false);
  const agentRequestWork = useRef<{ normal: IdentityPermissionWork | null; revoke: IdentityPermissionWork | null; epoch: number;
    original: IdentityPermissionOrigin | null; permission: IdentityPermission; uncertain: boolean }>(
    { normal: null, revoke: null, epoch: 0, original: null, permission: emptyIdentityPermission, uncertain: false });
  const identityInputs = useRef(new Map<string, IdentityInput>());
  const identityTexts = useRef(new Map<string, string>());
  const [, updateIdentityInputs] = useState(0);
  const identityAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const identityInvalidation = useRef<(projectId: string) => void>(() => {});
  const identityBusy = useCallback(() => identityRef.current?.rebindFailed
    ? 'The original app ID connection could not be closed reliably. Other tasks remain paused; keep the app open and preserve its project files.'
    : identityRef.current?.actions?.pendingReason() ?? identityRef.current?.native.ownerReason() ?? null, []);
  const retireIdentity = useCallback(() => {
    agentRequestWork.current.permission = emptyIdentityPermission;
    setAgentProposalAcknowledged(false);
    versionEnrollmentRef.current?.beforeContextIntent();
    versionReserveRef.current?.beforeContextIntent();
    repositoryCreateRef.current?.beforeWorkspaceAction();
    activityRef.current?.beforeWorkspaceAction();
    pullRequestRef.current?.beforeWorkspaceAction();
    actionsRetryRef.current?.beforeWorkspaceAction();
    playCleanupRef.current?.beforeWorkspaceAction();
    retireGitRead();
    identityRef.current?.actions?.beforeContextIntent();
    identityEpoch.current = Math.min(Number.MAX_SAFE_INTEGER, identityEpoch.current + 1);
    identityRef.current?.native.beforeContextIntent();
    identityRef.current?.ui.retire();
  }, [retireGitRead]);
  const externalBusy = useCallback(() => externalObserverRef.current?.passiveBusyReason() ?? null, []);
  const connectionControllerRef = useRef<GitHubConnectionController | null>(null);
  const githubGhEntryRef = useRef<GitHubGhEntryController | null>(null);
  const githubGhApiRef = useRef<GitHubGhApi | null>(null);
  const githubGhAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const githubDeviceRef = useRef<GitHubDeviceConnectionController | null>(null);
  const githubDeviceApiRef = useRef<GitHubDeviceApi | null>(null);
  const githubDeviceAdmission = useRef<() => string | null>(() => 'Wait for the native service.');
  const githubGhOnlyBusy = useCallback(() => githubGhEntryRef.current?.ownerReason() ?? null, []);
  const githubDeviceBusy = useCallback(() => githubDeviceRef.current?.ownerReason() ?? null, []);
  const githubGhBusy = useCallback(() => githubGhOnlyBusy() ?? githubDeviceBusy(), [githubGhOnlyBusy,githubDeviceBusy]);
  const githubPublicationControllerRef = useRef<GitHubPublicationController | null>(null);
  const githubRemoteSetupControllerRef = useRef<GitHubRemoteSetupController | null>(null);
  const githubPreflightControllerRef = useRef<GitHubPreflightController | null>(null);
  const githubReleaseControllerRef = useRef<GitHubReleaseController | null>(null);
  const githubHistoryControllerRef = useRef<GitHubHistoryController | null>(null);
  const connectionHelpGeneration = useRef<object>({});
  const initializationControllerRef = useRef<ProjectInitializationController | null>(null);
  const workflowControllerRef = useRef<GitHubWorkflowEditController | null>(null);
  const assetControllerRef = useRef<AssetSessionController | null>(null);
  const metadataControllerRef = useRef<MetadataTextEditController | null>(null);
  const imageControllerRef = useRef<MetadataImagesController | null>(null);
  const [pathPicker, setPathPicker] = useState(initialProjectPathState);
  const pathPickerRef = useRef(pathPicker);
  // Object identity is a service generation, including reconnect-away-and-back.
  const pathService = useRef<{ api: DesktopApi | null; info: AppInfo | null }>({ api: null, info: null });
  // Retain the original native port through a failed/rejected reconnect so
  // turning OFF an existing grant remains possible. Only a successful binding
  // replaces it; Allow also requires the current ordinary service binding.
  const cliService = useRef<{ api: DesktopApi | null; info: AppInfo | null }>({ api: null, info: null });
  // Never adopt an earlier Desktop instance's proposal/status after reconnect.
  const agentRequests = agentObserved?.service === pathService.current ? agentObserved.value : null;
  const agentRequestMessage = agentMessage?.service === pathService.current || agentMessage?.service === cliService.current ? agentMessage?.text ?? null : null;
  const publishPathPicker = useCallback((next: ProjectPathState) => { pathPickerRef.current = next; setPathPicker(next); }, []);
  const retirePathPicker = useCallback(() => {
    const next = retireProjectPath(pathPickerRef.current);
    if (next !== pathPickerRef.current) publishPathPicker(next);
  }, [publishPathPicker]);
  const artifactBusy = useCallback(() => artifactInspectionControllerRef.current ? artifactInspectionOwnerReason(artifactInspectionControllerRef.current.getSnapshot()) : null, []);
  const localHistoryBusy = useCallback(() => agentLocalHistoryRef.current?.ownerReason() ?? (localHistoryControllerRef.current ? localHistoryOwnerReason(localHistoryControllerRef.current.getSnapshot()) : null), []);
  const storePrepareBusy = useCallback(() => localStorePrepareControllerRef.current ? localStorePrepareOwnerReason(localStorePrepareControllerRef.current.getSnapshot()) : null, []);
  const storeExecuteBusy = useCallback(() => localStoreExecuteControllerRef.current ? localStoreExecuteOwnerReason(localStoreExecuteControllerRef.current.getSnapshot()) : null, []);
  const storeReconcileBusy = useCallback(() => localStoreReconcileControllerRef.current ? localStoreReconcileOwnerReason(localStoreReconcileControllerRef.current.getSnapshot()) : null, []);
  const agentStoreBusy=useCallback(()=>storePreparationControllerRef.current?.ownerReason()??agentStoreControllerRef.current?.ownerReason()??null,[]);
  const storeWithoutAppleBusy = useCallback(() => agentStoreBusy() ?? storeReconcileBusy() ?? storeExecuteBusy() ?? storePrepareBusy() ?? (localStoreControllerRef.current ? localStoreOwnerReason(localStoreControllerRef.current.getSnapshot()) : null), [storeReconcileBusy, storeExecuteBusy, storePrepareBusy, agentStoreBusy]);
  const appleProvisioningBusy = useCallback(() => appleProvisioningControllerRef.current?.ownerReason() ?? agentAppleControllerRef.current?.ownerReason() ?? agentApplePrepareRef.current?.ownerReason() ?? null, []);
  const storeBusy = useCallback(() => appleProvisioningBusy() ?? storeWithoutAppleBusy(), [appleProvisioningBusy, storeWithoutAppleBusy]);
  const toolPreparationBusy = useCallback(() => agentToolSetupRef.current?.ownerReason() ?? toolAcquisitionControllerRef.current?.ownerReason() ?? null, []);
  const preflightBusy = useCallback(() => offlinePreflightControllerRef.current ? offlinePreflightOwnerReason(offlinePreflightControllerRef.current.getSnapshot()) : null, []);
  const androidBusy = useCallback(() => androidBuildControllerRef.current ? androidBuildOwnerReason(androidBuildControllerRef.current.getSnapshot()) : null, []);
  const iosBusy = useCallback(() => iosArchiveControllerRef.current ? iosArchiveOwnerReason(iosArchiveControllerRef.current.getSnapshot()) : null, []);
  const recoveryBusy = useCallback(() => projectRecoveryControllerRef.current ? projectRecoveryOwnerReason(projectRecoveryControllerRef.current.getSnapshot()) : null, []);
  const historyBusy = useCallback(() => githubHistoryControllerRef.current ? githubHistoryOwnerReason(githubHistoryControllerRef.current.getSnapshot()) : null, []);
  // Existing reciprocal admission callbacks also retain the original path
  // picker, even after its display eligibility was retired by a local edit.
  const savedOwnersWithoutToolsBusy = useCallback((excludeVersion = false, excludeGitHubPreflight = false, excludeGitHubRelease = false, excludeImages = false, excludeInitialization = false, excludeRemoteSetup = false, excludeHistory = false, excludePublication = false, excludeRepositoryCreate = false, excludeActivity = false, excludePullRequest = false, excludeActionsRetry = false, excludePlayCleanup = false, excludeGithubAction = false, excludeToolRegistration = false) => (excludeGithubAction?null:agentGithubActionBusy()) ?? localHistoryBusy() ?? storeBusy() ?? artifactBusy() ?? preflightBusy() ?? (excludeToolRegistration ? null : androidBusy()) ?? iosBusy() ?? recoveryBusy() ??
    (excludeHistory ? null : historyBusy()) ??
    (excludeRepositoryCreate ? null : repositoryCreateBusy()) ??
    (excludeActivity ? null : activityBusy()) ??
    (excludePullRequest ? null : pullRequestBusy()) ??
    (excludeActionsRetry ? null : actionsRetryBusy()) ??
    (excludePlayCleanup ? null : playCleanupBusy()) ??
    (!excludePublication && githubPublicationControllerRef.current ? githubPublicationOwnerReason(githubPublicationControllerRef.current.getSnapshot()) : null) ??
    (!excludeRemoteSetup && githubRemoteSetupControllerRef.current ? githubRemoteSetupOwnerReason(githubRemoteSetupControllerRef.current.getSnapshot()) : null) ??
    (!excludeGitHubPreflight && githubPreflightControllerRef.current ? githubPreflightOwnerReason(githubPreflightControllerRef.current.getSnapshot()) : null) ??
    (!excludeGitHubRelease && githubReleaseControllerRef.current ? githubReleaseOwnerReason(githubReleaseControllerRef.current.getSnapshot()) : null) ?? projectPathOwnerReason(pathPickerRef.current) ??
    (!excludeInitialization && initializationControllerRef.current ? initializationControllerRef.current.ownerReason(workspaceRef.current.selectedId??'') : null) ??
    (!excludeVersion && versionEditControllerRef.current ? versionOwnerReason(versionEditControllerRef.current.getSnapshot(), workspaceRef.current.selectedId ?? '') : null) ??
    (!excludeImages && imageControllerRef.current ? metadataImagesOwnerReason(imageControllerRef.current.getSnapshot(), workspaceRef.current.selectedId ?? '') : null), [localHistoryBusy, storeBusy, artifactBusy, preflightBusy, androidBusy, recoveryBusy, iosBusy, historyBusy, repositoryCreateBusy, activityBusy, pullRequestBusy, actionsRetryBusy, playCleanupBusy, agentGithubActionBusy]);
  // Tools excludes only itself. Existing peers, passive observation and every
  // ordinary mutation admission include the original tool operation below.
  const savedOwnersBusy = useCallback((...args: Parameters<typeof savedOwnersWithoutToolsBusy>) =>
    toolPreparationBusy() ?? savedOwnersWithoutToolsBusy(...args), [toolPreparationBusy, savedOwnersWithoutToolsBusy]);
  // Every existing new-action/read admission includes the actual passive
  // original. Only the observer itself uses the underlying owner-only helper.
  const savedCommandBusy = useCallback((...args: Parameters<typeof savedOwnersBusy>) =>
    versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ?? savedOwnersBusy(...args) ?? externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason() ?? null, [versionEnrollmentBusy, gitBusy, githubGhBusy, identityBusy, savedOwnersBusy, externalBusy]);
  const syncConnectionContext = useCallback(() => {
    const selected = workspaceRef.current.selectedId;
    const project = selected && Object.hasOwn(workspaceRef.current.projects, selected) ? workspaceRef.current.projects[selected] : null;
    // Renderer IDs/generations correlate the view only. The native command gets
    // neither documentId nor projectGeneration and rechecks its actual owner.
    connectionControllerRef.current?.setContext(project && !connectionPicking.current && connectionPortRef.current?.mode === 'native' &&
      !connectionGenerationLost.current && connectionRepository(applicationRepositoryRef.current) ? {
        documentId: connectionDocumentId, projectId: project.project.id,
        projectGeneration: connectionProjectGeneration.current, repository: applicationRepositoryRef.current,
      } : null);
    githubGhEntryRef.current?.syncContext();
    githubDeviceRef.current?.syncContext();
    versionEnrollmentRef.current?.syncContext();
    versionReserveRef.current?.syncContext();
    repositoryCreateRef.current?.syncContext();
    activityRef.current?.syncContext();
    pullRequestRef.current?.syncContext();
    actionsRetryRef.current?.syncContext();
    playCleanupRef.current?.syncContext();
  }, [connectionDocumentId]);
  const advanceConnectionContext = () => {
    if (connectionProjectGeneration.current === 0xffff_ffff) connectionGenerationLost.current = true;
    else connectionProjectGeneration.current += 1;
  };
  // Keep the reducer's latest state synchronously visible to save admission.
  // A React render/effect delay must not let an older review authorize Apply.
  const dispatch = useCallback((action: WorkspaceAction) => {
    githubGhEntryRef.current?.beforeContextIntent(); githubDeviceRef.current?.beforeContextIntent();
    retireIdentity();
    externalObserverRef.current?.beforeWorkspaceAction();
    cliReadAccessControllerRef.current?.invalidateContext();
    // Intent/event retirement must precede even an unchanged reducer result:
    // failed refresh and unchanged/older saves need not advance generations.
    retirePathPicker();
    githubPublicationControllerRef.current?.beforeWorkspaceAction();
    githubRemoteSetupControllerRef.current?.beforeWorkspaceAction();
    githubHistoryControllerRef.current?.beforeWorkspaceAction();
    artifactInspectionControllerRef.current?.beforeWorkspaceAction(action);
    toolAcquisitionControllerRef.current?.beforeWorkspaceAction(action);
    offlinePreflightControllerRef.current?.beforeWorkspaceAction(action); localStoreControllerRef.current?.beforeWorkspaceAction(); localStorePrepareControllerRef.current?.beforeWorkspaceAction(); localStoreExecuteControllerRef.current?.beforeWorkspaceAction(); localStoreReconcileControllerRef.current?.beforeWorkspaceAction(); localHistoryControllerRef.current?.beforeWorkspaceAction(); appleProvisioningControllerRef.current?.beforeWorkspaceAction();
    androidBuildControllerRef.current?.beforeWorkspaceAction(action);
    projectRecoveryControllerRef.current?.beforeWorkspaceAction(action);
    iosArchiveControllerRef.current?.beforeWorkspaceAction(action);
    releaseVersionControllerRef.current?.beforeWorkspaceAction(action);
    versionEditControllerRef.current?.beforeWorkspaceAction(action);
    metadataControllerRef.current?.beforeWorkspaceAction(action);
    releaseInputControllerRef.current?.beforeWorkspaceAction(action);
    imageControllerRef.current?.beforeWorkspaceAction(action);
    editControllerRef.current?.beforeWorkspaceAction(action);
    initializationControllerRef.current?.beforeWorkspaceAction(action);
    workflowControllerRef.current?.beforeWorkspaceAction(action);
    const previous = workspaceRef.current;
    const next = workspaceReducer(previous, action);
    if (next === previous) return false;
    if (next.selectedId !== previous.selectedId) {
      // Retire before publishing the project change; even away-and-back cannot
      // adopt an older catalogue reply. No native document/session is invented.
      connectionHelpGeneration.current = {};
      connectionControllerRef.current?.setHelp(null);
      connectionControllerRef.current?.setContext(null);
      if (connectionProjectGeneration.current === 0xffff_ffff) connectionGenerationLost.current = true;
      else connectionProjectGeneration.current += 1;
      applicationRepositoryRef.current = ''; setApplicationRepository('');
    }
    workspaceRef.current = next;
    syncGitReadRef.current();
    identityRef.current?.ui.sync();
    cliReadAccessControllerRef.current?.syncContext();
    versionEnrollmentRef.current?.syncContext();
    versionReserveRef.current?.syncContext();
    externalObserverRef.current?.syncContext();
    environmentControllerRef.current?.syncProject();
    releaseVersionControllerRef.current?.syncProject();
    versionEditControllerRef.current?.syncProject();
    releaseInputControllerRef.current?.syncProject();
    diagnosticsControllerRef.current?.syncProject();
    artifactInspectionControllerRef.current?.syncProject();
    offlinePreflightControllerRef.current?.syncProject(); localStoreControllerRef.current?.syncProject(); localStorePrepareControllerRef.current?.syncProject(); localStoreExecuteControllerRef.current?.syncProject(); localStoreReconcileControllerRef.current?.syncProject(); localHistoryControllerRef.current?.syncProject(); appleProvisioningControllerRef.current?.syncProject();
    androidBuildControllerRef.current?.syncProject();
    toolAcquisitionControllerRef.current?.syncProject();
    projectRecoveryControllerRef.current?.syncProject();
    iosArchiveControllerRef.current?.syncProject();
    metadataControllerRef.current?.syncProject();
    imageControllerRef.current?.syncProject();
    assetControllerRef.current?.syncProject();
    setWorkspace(next);
    githubControllerRef.current?.syncProject();
    workflowControllerRef.current?.syncContext();
    initializationControllerRef.current?.syncContext();
    editControllerRef.current?.syncDraft();
    syncConnectionContext();
    githubHistoryControllerRef.current?.syncContext();
    return true; // Reports only this local reducer update, never a native save.
  }, [syncConnectionContext, retirePathPicker, retireIdentity]);
  const [configEdit] = useState(() => new ConfigEditController({
    project: (projectId) => Object.hasOwn(workspaceRef.current.projects, projectId) ? workspaceRef.current.projects[projectId] ?? null : null,
    otherEditReason: (projectId) => savedCommandBusy() ?? (diagnosticsControllerRef.current ? diagnosticsOwnerReason(diagnosticsControllerRef.current.getSnapshot()) : null) ??
      (workflowControllerRef.current ? workflowControllerRef.current.ownerReason(projectId) : null) ??
      (metadataControllerRef.current ? metadataOwnerReason(metadataControllerRef.current.getSnapshot(), projectId) : null),
    selectedProject: () => { const w = workspaceRef.current; return w.selectedId ? w.projects[w.selectedId] ?? null : null; },
    recoveryUnavailable: () => playCleanupBusy() ?? actionsRetryBusy() ?? pullRequestBusy() ?? activityBusy() ?? repositoryCreateBusy() ?? versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ?? externalBusy() ?? (passivePending.current > 0 || connectionPicking.current ? 'Finish the original observation or project selection first.' :
      !pathService.current.api || !pathService.current.info ? 'Wait for the current service capabilities.' : null),
    onRecovered: (completion) => dispatch({ type: 'config-recovery-final', projectId: completion.binding.projectId, completion }),
    onDelegatedSave: (receipt) => dispatch({ type: 'delegated-config-save-final', projectId: receipt.request.runtimeProjectId, receipt }),
    onConfirmedSave: (receipt) => dispatch({ type: 'config-save-final', projectId: receipt.binding.projectId, receipt }),
    onRecoveryRequired: (attention) => dispatch({ type: 'config-save-recovery', projectId: attention.projectId, attention }),
  }));
  editControllerRef.current = configEdit;
  const saveState = useSyncExternalStore(configEdit.subscribe, configEdit.getSnapshot, configEdit.getSnapshot);
  const [githubSetup] = useState(() => new GitHubSetupController(() => {
    const current = workspaceRef.current;
    return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
  }, () => { workflowControllerRef.current?.syncContext(); initializationControllerRef.current?.syncContext(); }, savedCommandBusy));
  githubControllerRef.current = githubSetup;
  const githubState = useSyncExternalStore(githubSetup.subscribe, githubSetup.getSnapshot, githubSetup.getSnapshot);
  const [environment] = useState(() => new EnvironmentController(() => {
    const current = workspaceRef.current;
    return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
  }, savedCommandBusy));
  environmentControllerRef.current = environment;
  const environmentState = useSyncExternalStore(environment.subscribe, environment.getSnapshot, environment.getSnapshot);
  const [releaseVersion] = useState(() => new ReleaseVersionController(() => {
    const current = workspaceRef.current;
    return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
  }, (projectId) => configurationOwnerReason(configEdit.getSnapshot(), projectId) !== null, savedCommandBusy));
  releaseVersionControllerRef.current = releaseVersion;
  const releaseVersionState = useSyncExternalStore(releaseVersion.subscribe, releaseVersion.getSnapshot, releaseVersion.getSnapshot);
  const [releaseInputs] = useState(() => new ReleaseInputGuidanceController(() => {
    const current = workspaceRef.current;
    return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
  }, (projectId) => configurationOwnerReason(configEdit.getSnapshot(), projectId) !== null, () => setHelp(null), savedCommandBusy));
  releaseInputControllerRef.current = releaseInputs;
  const releaseInputState = useSyncExternalStore(releaseInputs.subscribe, releaseInputs.getSnapshot, releaseInputs.getSnapshot);
  const [diagnostics] = useState(() => new EnvironmentDiagnosticsController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    otherOperationReason: () => {
      const saved = savedCommandBusy(); if (saved) return saved;
      const projectId = workspaceRef.current.selectedId ?? '';
      const edits = configurationOwnerReason(configEdit.getSnapshot(), projectId) ??
        (workflowControllerRef.current ? workflowControllerRef.current.ownerReason(projectId) : null) ??
        (metadataControllerRef.current ? metadataOwnerReason(metadataControllerRef.current.getSnapshot(), projectId) : null);
      if (edits) return edits;
      const assets = assetControllerRef.current?.getSnapshot();
      return assets && (assets.blocked || assets.observationFailed || assets.busy || assets.updatingContext ||
        assets.status?.operation && (assets.status.operation.phase !== 'idle' || assets.status.operation.settlement !== 'known'))
        ? 'A credential-session operation is active or unverified. Finish or cancel it before checking build tools.' : null;
    },
  }));
  diagnosticsControllerRef.current = diagnostics;
  const diagnosticsState = useSyncExternalStore(diagnostics.subscribe, diagnostics.getSnapshot, diagnostics.getSnapshot);
  // Safe observation is separate from the compiled-disabled token entry path.
  const [githubConnection] = useState(() => new GitHubConnectionController(savedCommandBusy));
  connectionControllerRef.current = githubConnection;
  const connectionState = useSyncExternalStore(githubConnection.subscribe, githubConnection.getSnapshot, githubConnection.getSnapshot);
  const [githubGhEntry] = useState(() => new GitHubGhEntryController(githubConnection, {
    current: () => ({ api: githubGhApiRef.current, port: connectionPortRef.current,
      context: connectionControllerRef.current?.getSnapshot().context ?? null, blocked: githubGhAdmission.current() }),
  }));
  githubGhEntryRef.current = githubGhEntry;
  const githubGhState = useSyncExternalStore(githubGhEntry.subscribe, githubGhEntry.getSnapshot, githubGhEntry.getSnapshot);
  const [githubDevice] = useState(() => new GitHubDeviceConnectionController(githubConnection, {
    current: () => ({api:githubDeviceApiRef.current,port:connectionPortRef.current,
      context:connectionControllerRef.current?.getSnapshot().context??null,blocked:githubDeviceAdmission.current()}),
  }));
  githubDeviceRef.current=githubDevice;
  useSyncExternalStore(githubDevice.subscribe,githubDevice.getSnapshot,githubDevice.getSnapshot);
  const originalConnection = connectionState.status ?? connectionState.retained;
  const [repositoryCreate] = useState(() => new GitHubRepositoryCreateController(
    githubConnection.getSnapshot, () => repositoryCreateAdmission.current()));
  repositoryCreateRef.current = repositoryCreate;
  const repositoryCreateState = useSyncExternalStore(repositoryCreate.subscribe, repositoryCreate.getSnapshot, repositoryCreate.getSnapshot);
  const [githubActivity] = useState(() => new GitHubActivityController(
    githubConnection.getSnapshot, (selection) => activityAdmission.current(selection)));
  activityRef.current = githubActivity;
  const activityState = useSyncExternalStore(githubActivity.subscribe, githubActivity.getSnapshot, githubActivity.getSnapshot);
  const [githubPullRequest] = useState(() => new GitHubPullRequestController(
    githubConnection.getSnapshot, () => pullRequestAdmission.current()));
  pullRequestRef.current = githubPullRequest;
  const pullRequestState = useSyncExternalStore(githubPullRequest.subscribe, githubPullRequest.getSnapshot, githubPullRequest.getSnapshot);
  const [githubActionsRetry] = useState(() => new GitHubActionsRetryController(
    githubConnection.getSnapshot, () => {
      const observation = githubActivity.currentResult(), status = githubActivity.getSnapshot().status;
      return observation && status ? { revision: status.revision, observation } : null;
    }, () => actionsRetryAdmission.current()));
  actionsRetryRef.current = githubActionsRetry;
  const actionsRetryState = useSyncExternalStore(githubActionsRetry.subscribe, githubActionsRetry.getSnapshot, githubActionsRetry.getSnapshot);
  const [agentGithubAction]=useState(()=>new AgentGithubActionAccessController({
    syncOriginal:()=>{activityRef.current?.syncContext();repositoryCreateRef.current?.syncContext();pullRequestRef.current?.syncContext();actionsRetryRef.current?.syncContext();githubPublicationControllerRef.current?.syncContext();githubPreflightControllerRef.current?.syncContext();githubReleaseControllerRef.current?.syncContext();githubPublicationControllerRef.current?.syncCounterSource();versionEnrollmentRef.current?.syncContext();githubRemoteSetupControllerRef.current?.syncContext();githubRemoteSetupControllerRef.current?.syncAssetSession();},
    delegate:(r)=>(r.kind==='remote-setup-prepare'||r.kind==='remote-setup-apply')?githubRemoteSetupControllerRef.current?.delegatePrepared(r)??null:isEnrollmentActionKind(r.kind)?versionEnrollmentRef.current?.agentDelegate(r)??null:r.kind==='activity-overview'?activityRef.current?.delegateOverview(r)??null:(r.kind==='repository-create'||['repository-prepare','repository-pending','repository-reconcile'].includes(r.kind))?repositoryCreateRef.current?.delegatePrepared(r)??null:(r.kind==='draft-pr-create'||r.kind==='pr-create'||['pr-prepare','pr-pending','pr-reconcile'].includes(r.kind))?pullRequestRef.current?.delegatePrepared(r)??null:(r.kind==='failed-jobs-retry'||['failed-jobs-prepare','failed-jobs-pending','failed-jobs-reconcile'].includes(r.kind))?actionsRetryRef.current?.delegatePrepared(r)??null:(r.kind==='setup-publish'||r.kind==='setup-reconcile'||r.kind==='setup-prepare'||r.kind==='counter-prepare'||r.kind==='counter-create'||r.kind==='publication-pending'||r.kind==='counter-reconcile')?githubPublicationControllerRef.current?.delegatePrepared(r)??null:r.kind.startsWith('preflight-')?githubPreflightControllerRef.current?.delegatePrepared(r)??null:r.kind.startsWith('release-')?githubReleaseControllerRef.current?.delegatePrepared(r)??null:null,
    current:()=>{const service=pathService.current;return {
      port:service.api?.mode==='native'?service.api.agentGithubAction??null:null,nativeSession:service.api?.mode==='native'?service:null,
      projectId:connectionPicking.current?null:workspaceRef.current.selectedId,epoch:connectionHelpGeneration.current,preview:service.api?.mode==='preview',
      reviews:[repositoryCreateRef.current?.agentSelection('repository-prepare'),repositoryCreateRef.current?.agentSelection('repository-pending'),repositoryCreateRef.current?.agentSelection('repository-reconcile'),pullRequestRef.current?.agentSelection('pr-prepare'),pullRequestRef.current?.agentSelection('pr-pending'),pullRequestRef.current?.agentSelection('pr-reconcile'),actionsRetryRef.current?.agentSelection('failed-jobs-prepare'),actionsRetryRef.current?.agentSelection('failed-jobs-pending'),actionsRetryRef.current?.agentSelection('failed-jobs-reconcile'),activityRef.current?.agentSelection(),repositoryCreateRef.current?.agentSelection(),pullRequestRef.current?.agentSelection(),actionsRetryRef.current?.agentSelection(),githubPublicationControllerRef.current?.agentSelection('setup-publish'),githubPublicationControllerRef.current?.agentSelection('setup-reconcile'),githubPreflightControllerRef.current?.agentSelection('preflight-prepare'),githubPreflightControllerRef.current?.agentSelection('preflight-dispatch'),githubPreflightControllerRef.current?.agentSelection('preflight-pending'),githubPreflightControllerRef.current?.agentSelection('preflight-observe'),githubReleaseControllerRef.current?.agentSelection('release-prepare'),githubReleaseControllerRef.current?.agentSelection('release-dispatch'),githubReleaseControllerRef.current?.agentSelection('release-pending'),githubReleaseControllerRef.current?.agentSelection('release-observe'),githubPublicationControllerRef.current?.dispatchSelection('setup-prepare'),githubPublicationControllerRef.current?.dispatchSelection('counter-prepare'),githubPublicationControllerRef.current?.dispatchSelection('counter-create'),githubPublicationControllerRef.current?.dispatchSelection('publication-pending'),githubPublicationControllerRef.current?.dispatchSelection('counter-reconcile'),versionEnrollmentRef.current?.agentSelection('counter-enrollment-review'),versionEnrollmentRef.current?.agentSelection('counter-enrollment-connect'),githubRemoteSetupControllerRef.current?.agentSelection('remote-setup-prepare'),githubRemoteSetupControllerRef.current?.agentSelection('remote-setup-apply')].filter((r):r is GithubActionSelection=>!!r),
      blockedReason:agentGithubActionAdmission.current(),
    };},
  }));
  agentGithubActionRef.current=agentGithubAction;
  useSyncExternalStore(agentGithubAction.subscribe,agentGithubAction.getSnapshot,agentGithubAction.getSnapshot);
  useEffect(()=>{agentGithubAction.syncContext();});
  useEffect(()=>()=>agentGithubAction.dispose(),[agentGithubAction]);
  const [githubPlayCleanup] = useState(() => new GitHubPlayCleanupController(
    githubConnection.getSnapshot, () => {
      const current = workspaceRef.current, id = current.selectedId;
      return id && Object.hasOwn(current.projects, id) ? current.projects[id] ?? null : null;
    }, () => playCleanupAdmission.current()));
  playCleanupRef.current = githubPlayCleanup;
  const playCleanupState = useSyncExternalStore(githubPlayCleanup.subscribe, githubPlayCleanup.getSnapshot, githubPlayCleanup.getSnapshot);
  const [versionEnrollment] = useState(() => new VersionEnrollmentController({ current: () => {
    const service = pathService.current, status = connectionControllerRef.current?.getSnapshot().status;
    return { port: service.api?.mode === 'native' ? service.api.versionEnrollment ?? null : null,
      agentPort: service.api?.mode === 'native' ? service.api.agentVersionEnrollment ?? null : null,
      connection: status?.session?.state === 'connected' ? { sessionId: status.session.id, revision: status.revision } : null,
      nativeSession: service.api?.mode === 'native' ? service : null,
      projectId: connectionPicking.current ? null : workspaceRef.current.selectedId,
      preview: service.api?.mode === 'preview', blockedReason: versionEnrollmentAdmission.current() };
  } }));
  versionEnrollmentRef.current = versionEnrollment;
  const versionEnrollmentState = useSyncExternalStore(versionEnrollment.subscribe, versionEnrollment.getSnapshot, versionEnrollment.getSnapshot);
  useEffect(() => { versionEnrollment.syncContext(); });
  const [githubPublication] = useState(() => new GitHubPublicationController(githubConnection.getSnapshot, () => {
    const projectId = workspaceRef.current.selectedId ?? '';
    const session = projectId ? workspaceRef.current.projects[projectId] : null;
    return savedCommandBusy(false, false, false, false, false, false, false, true) ?? diagnosticsOwnerReason(diagnostics.getSnapshot()) ?? configurationOwnerReason(configEdit.getSnapshot(), projectId) ??
      (workflowControllerRef.current ? workflowControllerRef.current.ownerReason(projectId) : null) ??
      (metadataControllerRef.current ? metadataOwnerReason(metadataControllerRef.current.getSnapshot(), projectId) : null) ??
      (!session ? 'Select the original project first.' : null);
  }, () => { const current = workspaceRef.current; return captureCounterSaved(current.selectedId ? current.projects[current.selectedId] ?? null : null, releaseVersion.getSnapshot()); }));
  githubPublicationControllerRef.current = githubPublication;
  const githubPublicationState = useSyncExternalStore(githubPublication.subscribe, githubPublication.getSnapshot, githubPublication.getSnapshot);
  const [githubRemoteSetup] = useState(() => new GitHubRemoteSetupController(githubConnection.getSnapshot, () => {
    const projectId = workspaceRef.current.selectedId ?? '';
    return savedCommandBusy(false, false, false, false, false, true) ?? diagnosticsOwnerReason(diagnostics.getSnapshot()) ?? configurationOwnerReason(configEdit.getSnapshot(), projectId) ??
      (workflowControllerRef.current ? workflowControllerRef.current.ownerReason(projectId) : null) ??
      (metadataControllerRef.current ? metadataOwnerReason(metadataControllerRef.current.getSnapshot(), projectId) : null);
  }, () => assetControllerRef.current?.getSnapshot() ?? null));
  githubRemoteSetupControllerRef.current = githubRemoteSetup;
  const githubRemoteSetupState = useSyncExternalStore(githubRemoteSetup.subscribe, githubRemoteSetup.getSnapshot, githubRemoteSetup.getSnapshot);
  const [githubPreflight] = useState(() => new GitHubPreflightController(githubConnection.getSnapshot, () => {
    const projectId = workspaceRef.current.selectedId ?? '';
    return savedCommandBusy(false, true) ?? diagnosticsOwnerReason(diagnostics.getSnapshot()) ?? configurationOwnerReason(configEdit.getSnapshot(), projectId) ??
      (workflowControllerRef.current ? workflowControllerRef.current.ownerReason(projectId) : null) ??
      (metadataControllerRef.current ? metadataOwnerReason(metadataControllerRef.current.getSnapshot(), projectId) : null);
  }));
  githubPreflightControllerRef.current = githubPreflight;
  const githubPreflightState = useSyncExternalStore(githubPreflight.subscribe, githubPreflight.getSnapshot, githubPreflight.getSnapshot);
  const [githubRelease] = useState(() => new GitHubReleaseController(githubConnection.getSnapshot, () => {
    const projectId = workspaceRef.current.selectedId ?? '';
    return savedCommandBusy(false, false, true) ?? diagnosticsOwnerReason(diagnostics.getSnapshot()) ?? configurationOwnerReason(configEdit.getSnapshot(), projectId) ??
      (workflowControllerRef.current ? workflowControllerRef.current.ownerReason(projectId) : null) ??
      (metadataControllerRef.current ? metadataOwnerReason(metadataControllerRef.current.getSnapshot(), projectId) : null);
  }));
  githubReleaseControllerRef.current = githubRelease;
  const githubReleaseState = useSyncExternalStore(githubRelease.subscribe, githubRelease.getSnapshot, githubRelease.getSnapshot);
  const [githubHistory] = useState(() => new GitHubHistoryController({
    connection: githubConnection.getSnapshot,
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    // Exclude only this owner and the idle connected session it requires.
    // The unchanged controller and native owner both admit that actual context.
    otherOperationReason: () => localHistoryBusy() ?? storeBusy() ?? savedCommandBusy(false, false, false, false, false, false, true) ??
      savedCommandPrerequisiteReason(false, false, undefined, false, true),
  }));
  githubHistoryControllerRef.current = githubHistory;
  const githubHistoryState = useSyncExternalStore(githubHistory.subscribe, githubHistory.getSnapshot, githubHistory.getSnapshot);
  const [workflowEdit] = useState(() => new GitHubWorkflowEditController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    setup: githubSetup.getSnapshot,
    otherEditReason: (projectId) => savedCommandBusy() ?? diagnosticsOwnerReason(diagnostics.getSnapshot()) ?? configurationOwnerReason(configEdit.getSnapshot(), projectId) ??
      (metadataControllerRef.current ? metadataOwnerReason(metadataControllerRef.current.getSnapshot(), projectId) : null),
  }));
  workflowControllerRef.current = workflowEdit;
  const workflowState = useSyncExternalStore(workflowEdit.subscribe, workflowEdit.getSnapshot, workflowEdit.getSnapshot);
  const [initialization] = useState(() => new ProjectInitializationController({
    selectedProject:()=>{const w=workspaceRef.current;return w.selectedId?w.projects[w.selectedId]??null:null;},
    setup:githubSetup.getSnapshot,
    otherEditReason:()=>savedCommandBusy(false,false,false,false,true)??savedCommandPrerequisiteReason(false,false,undefined,true),
    onApplyIntent:projectId=>{
      dispatch({type:'initialization-intent',projectId});
      retirePathPicker(); releaseVersionControllerRef.current?.saveIntent(); releaseInputControllerRef.current?.saveIntent();
      toolAcquisitionControllerRef.current?.versionIntent();
      androidBuildControllerRef.current?.versionIntent();offlinePreflightControllerRef.current?.versionIntent(); localStoreControllerRef.current?.versionIntent(); localStorePrepareControllerRef.current?.versionIntent(); localStoreExecuteControllerRef.current?.versionIntent(); localStoreReconcileControllerRef.current?.versionIntent(); localHistoryControllerRef.current?.versionIntent(); appleProvisioningControllerRef.current?.versionIntent(); artifactInspectionControllerRef.current?.versionIntent();projectRecoveryControllerRef.current?.versionIntent();iosArchiveControllerRef.current?.versionIntent();
    },
    onConfirmed:completion=>dispatch({type:'initialization-final',projectId:completion.binding.projectId,completion}),
  }));
  initializationControllerRef.current=initialization;
  const initializationState=useSyncExternalStore(initialization.subscribe,initialization.getSnapshot,initialization.getSnapshot);
  const [metadataText] = useState(() => new MetadataTextEditController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    otherEditReason: (projectId) => savedCommandBusy() ?? diagnosticsOwnerReason(diagnostics.getSnapshot()) ?? configurationOwnerReason(configEdit.getSnapshot(), projectId) ?? workflowEdit.ownerReason(projectId),
    otherOperationReason: savedCommandBusy,
    onRecoveryBoundary: () => {
      // Recovery changes persisted saved-file facts, never the retained draft.
      // Invalidate existing passive/build consent; no replacement Read is made.
      releaseVersion.saveIntent(); releaseInputs.saveIntent();
      toolAcquisitionControllerRef.current?.versionIntent();
      androidBuildControllerRef.current?.versionIntent(); offlinePreflightControllerRef.current?.versionIntent(); localStoreControllerRef.current?.versionIntent(); localStorePrepareControllerRef.current?.versionIntent(); localStoreExecuteControllerRef.current?.versionIntent(); localStoreReconcileControllerRef.current?.versionIntent(); localHistoryControllerRef.current?.versionIntent(); appleProvisioningControllerRef.current?.versionIntent(); artifactInspectionControllerRef.current?.versionIntent(); projectRecoveryControllerRef.current?.versionIntent(); iosArchiveControllerRef.current?.versionIntent();
    },
  }));
  metadataControllerRef.current = metadataText;
  const metadataState = useSyncExternalStore(metadataText.subscribe, metadataText.getSnapshot, metadataText.getSnapshot);
  const [metadataImages] = useState(() => new MetadataImagesController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    // Exclude only this retained image owner. All other domains include it, and
    // native registration independently enforces the same reciprocal admission.
    otherOperationReason: (step) => savedCommandBusy(false, false, false, true) ?? savedCommandPrerequisiteReason(false, true, step),
  }));
  imageControllerRef.current = metadataImages;
  const metadataImagesState = useSyncExternalStore(metadataImages.subscribe, metadataImages.getSnapshot, metadataImages.getSnapshot);
  const [versionEdit] = useState(() => new ReleaseVersionEditController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    project: (projectId) => Object.hasOwn(workspaceRef.current.projects, projectId) ? workspaceRef.current.projects[projectId] ?? null : null,
    // Excluding this controller avoids turning its own retained checkout into a
    // conflicting operation. All other consumers include the version owner.
    otherEditReason: (projectId) => savedCommandBusy(true) ?? diagnosticsOwnerReason(diagnostics.getSnapshot()) ??
      configurationOwnerReason(configEdit.getSnapshot(), projectId) ?? workflowEdit.ownerReason(projectId) ??
      metadataOwnerReason(metadataText.getSnapshot(), projectId),
    otherOperationReason: () => localHistoryBusy() ?? storeBusy() ?? savedCommandPrerequisiteReason(true),
    // Only the native-reserved branch may retain an idle connected account.
    // All other owners, connection uncertainty and history work still block;
    // native rematches its exact original pins at every publisher transition.
    reservedOperationReason: () => localHistoryBusy() ?? storeBusy() ?? historyBusy() ??
      savedCommandPrerequisiteReason(true, false, undefined, false, true),
    hostedGit: () => {
      const service = pathService.current, projectId = workspaceRef.current.selectedId;
      const entry = gitRepositories.current.find(value => value.service === service && value.projectId === projectId);
      return { session: service.api?.mode === 'native' && !gitReadGenerationLost.current ? service : null,
        projectId, epoch: gitReadEpoch.current, repository: entry?.controller ?? null, reader: gitReadRef.current };
    },
    onSaveBoundary: () => {
      retireGitRead();
      // Retire before the submitted intent/outcome can notify subscribers, even
      // for unchanged, failed or out-of-context saves. Never fabricate a Read.
      releaseVersion.saveIntent(); releaseInputs.saveIntent();
      toolAcquisitionControllerRef.current?.versionIntent();
      androidBuildControllerRef.current?.versionIntent(); offlinePreflightControllerRef.current?.versionIntent(); localStoreControllerRef.current?.versionIntent(); localStorePrepareControllerRef.current?.versionIntent(); localStoreExecuteControllerRef.current?.versionIntent(); localStoreReconcileControllerRef.current?.versionIntent(); localHistoryControllerRef.current?.versionIntent(); appleProvisioningControllerRef.current?.versionIntent(); artifactInspectionControllerRef.current?.versionIntent(); projectRecoveryControllerRef.current?.versionIntent(); iosArchiveControllerRef.current?.versionIntent();
    },
  }));
  versionEditControllerRef.current = versionEdit;
  const versionEditState = useSyncExternalStore(versionEdit.subscribe, versionEdit.getSnapshot, versionEdit.getSnapshot);
  const [versionReserve] = useState(() => new VersionReserveController({ current: () => {
    const service = pathService.current, selected = workspaceRef.current.selectedId;
    return { port: service.api?.mode === 'native' ? service.api.versionReserve ?? null : null,
      cliAccessPort: service.api?.mode === 'native' ? service.api.agentVersionReserveAccess ?? null : null,
      reviewPort:service.api?.mode==='native'?service.api.versionReserveReview??null:null,
      nativeSession: service.api?.mode === 'native' ? service : null,
      projectId: selected && !connectionPicking.current && Object.hasOwn(workspaceRef.current.projects, selected) ? selected : null,
      preview: service.api?.mode === 'preview', blockedReason: versionReserveAdmission.current(), editor: versionEditControllerRef.current };
  } }));
  versionReserveRef.current = versionReserve;
  useEffect(() => { versionReserve.syncContext(); });
  const [assetSession] = useState(() => new AssetSessionController(() => {
    const current = workspaceRef.current;
    return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
  }, undefined, savedCommandBusy));
  assetControllerRef.current = assetSession;
  const assetState = useSyncExternalStore(assetSession.subscribe, assetSession.getSnapshot, assetSession.getSnapshot);
  const [agentUploadKey] = useState(() => new AgentUploadKeyAccessController({ current: () => {
    const service = pathService.current, selected = workspaceRef.current.selectedId;
    const project = selected && !connectionPicking.current && Object.hasOwn(workspaceRef.current.projects, selected) ? workspaceRef.current.projects[selected] ?? null : null;
    const assets = assetSession.getSnapshot();
    return { port: service.api?.mode === 'native' ? service.api.agentUploadKeyAccess ?? null : null,
      nativeSession: service.api?.mode === 'native' ? service : null, projectId: project ? selected : null, project, assets,
      generateReady: assetSession.canConfirmUploadKey(assets), blockedReason: savedCommandBusy() ?? diagnosticsOwnerReason(diagnostics.getSnapshot()) };
  }, prepareExisting: (record) => assetSession.prepareExistingForCli(record),
    prepareCredential: (record, kind) => assetSession.prepareCredentialForCli(record, kind) }));
  useSyncExternalStore(agentUploadKey.subscribe, agentUploadKey.getSnapshot, agentUploadKey.getSnapshot);
  useEffect(() => { agentUploadKey.syncContext(); });
  // Evidence selection has deliberately no source-project or draft callback.
  const [releaseEvidence] = useState(() => new LifecycleEvidenceController(savedCommandBusy));
  const evidenceState = useSyncExternalStore(releaseEvidence.subscribe, releaseEvidence.getSnapshot, releaseEvidence.getSnapshot);
  const savedOwnersPrerequisiteReason = (excludeVersion = false, excludeImages = false, imageStep?: 'open-held-selection', excludeInitialization = false, forHistoryRead = false, forGhEntry = false, gitScope?: GitConnectedAdmission, excludeToolDoctor = false): string | null => {
    const pathOwner = projectPathOwnerReason(pathPickerRef.current); if (pathOwner) return pathOwner;
    if (bootstrapPending.current || connectionPicking.current) return 'Finish the original service or project-selection request before browsing or reviewing saved checks.';
    const projectId = workspaceRef.current.selectedId ?? '';
    const owned = (forHistoryRead ? null : historyBusy()) ?? (excludeInitialization?null:initialization.ownerReason(projectId)) ?? configurationOwnerReason(configEdit.getSnapshot(), projectId) ?? workflowEdit.ownerReason(projectId) ??
      metadataOwnerReason(metadataText.getSnapshot(), projectId) ?? (excludeToolDoctor ? null : diagnosticsOwnerReason(diagnostics.getSnapshot())) ??
      (excludeVersion ? null : versionOwnerReason(versionEdit.getSnapshot(), projectId)) ??
      (excludeImages ? null : metadataImagesOwnerReason(metadataImages.getSnapshot(), projectId));
    if (owned) return owned;
    const assets = assetSession.getSnapshot();
    const assetReason = metadataImagesAssetSessionReason(assets, imageStep);
    if (assetReason) return assetReason;
    const evidence = releaseEvidence.getSnapshot();
    if (evidence.integrityFailed || evidence.uncertain || evidence.pending || evidence.cancelling ||
        evidence.status && ['choosing', 'observing', 'stopping', 'unknown'].includes(evidence.status.phase))
      return 'An original evidence operation is active or unverified. Evidence selection is not source-project authority.';
    const publicationReason = githubPublicationOwnerReason(githubPublication.getSnapshot());
    if (publicationReason) return publicationReason;
    const remoteSetupReason = githubRemoteSetupOwnerReason(githubRemoteSetup.getSnapshot());
    if (remoteSetupReason) return remoteSetupReason;
    const connection = githubConnection.getSnapshot();
    // A fixed Git read/Fetch/Push may coexist with the same idle selected
    // connection; this is not a saved-code grant. In particular gitScope does
    // NOT set forHistoryRead or skip history/any other original peer above.
    if (!forGhEntry && gitConnectionBlocksSavedWork(connection, projectId, forHistoryRead ? 'history-read' : gitScope))
      return 'Finish or disconnect the original GitHub session before starting saved project code.';
    if (passivePending.current > 0 || Object.values(workspaceRef.current.projects).some((project) => project.snapshotRequest !== null || project.validationRequest || project.reviewRequest || project.suggestionRequest) ||
        environment.getSnapshot().pending || environment.passiveBusyReason() || releaseVersion.getSnapshot().pending || releaseVersion.passiveBusyReason() ||
        releaseInputs.getSnapshot().pending || releaseInputs.passiveBusyReason() || githubSetup.getSnapshot().pending || githubSetup.passiveBusyReason() || metadataText.passiveBusyReason() ||
        !excludeImages && metadataImages.passiveBusyReason())
      return 'An original passive project query is still pending. Wait for it to settle before reviewing saved checks.';
    return null;
  };
  // Empty repository creation uses this same verified ACCOUNT, even when the
  // intended repository is not found/inaccessible. A list or 404 is no grant.
  // Exclude only this coordinator; every other original/review remains a gate.
  repositoryCreateAdmission.current = () => {
    const blocked = savedCommandBusy(false, false, false, false, false, false, false, false, true) ??
      savedOwnersPrerequisiteReason(false, false, undefined, false, true);
    if (blocked) return blocked;
    if (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared)
      return 'Finish the prepared GitHub review before creating a repository.';
    const connection = githubConnection.getSnapshot(), selected = workspaceRef.current.selectedId;
    const current = connection.status;
    return current?.session?.state === 'connected' && current.session.projectId === selected &&
      connection.context?.projectId === selected && current.account.state === 'observed'
      ? null : 'Verify the intended GitHub account for this project first.';
  };
  // Read-only metadata borrows this same account/repository connection. It
  // excludes only itself; no code, publication or release consent is borrowed.
  activityAdmission.current = (selection) => {
    // Only an exact branch GET after this original Push really returned may
    // coexist with its retained recovery DATA. All other peers are unchanged;
    // native GitLocal::pending and Connection gates still decide admission.
    const blocked = versionEnrollmentBusy() ?? gitLocalRef.current?.pushActivityReason(selection) ?? gitReadRef.current?.ownerReason() ??
      githubGhBusy() ?? identityBusy() ?? savedOwnersBusy(false, false, false, false, false, false, false, false, false, true) ??
      externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason() ??
      savedOwnersPrerequisiteReason(false, false, undefined, false, true);
    if (blocked) return blocked;
    if (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared)
      return 'Finish the prepared GitHub review before reading activity.';
    const connection = githubConnection.getSnapshot(), selected = workspaceRef.current.selectedId;
    const current = connection.status;
    return current?.session?.state === 'connected' && current.session.projectId === selected &&
      connection.context?.projectId === selected && current.account.state === 'observed' && current.repository.state === 'observed'
      ? null : 'Connect and verify this repository and GitHub account first.';
  };
  // This one action borrows the current authenticated connection, not a
  // saved-code grant. Exclude only enrollment itself from reciprocal busy checks.
  versionEnrollmentAdmission.current = () => {
    const peer = agentGithubActionRef.current?.peerSelection() ?? versionEnrollmentRef.current?.agentPeerSelection() ?? null;
    const ownDelegation = !!peer && isEnrollmentActionKind(peer.kind) && versionEnrollmentRef.current?.agentSelected(peer) === true;
    const blocked = versionReserveRef.current?.ownerReason() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ??
      savedOwnersBusy(false, false, false, false, false, false, false, false, false, false, false, false, false, ownDelegation) ??
      savedOwnersPrerequisiteReason(false, false, undefined, false, true) ?? externalBusy() ??
      cliReadAccessControllerRef.current?.pendingReason();
    if (blocked) return blocked;
    if (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared)
      return 'Finish the prepared GitHub review before connecting a shared counter.';
    const connection = githubConnection.getSnapshot(), selected = workspaceRef.current.selectedId;
    const current = connection.status;
    return current?.session?.state === 'connected' && current.session.projectId === selected &&
      connection.context?.projectId === selected && current.account.state === 'observed' &&
      current.repository.state === 'observed' ? null : 'Connect the intended GitHub account and repository first.';
  };
  // Reserve reads the SAME connected account and retains a real native Store
  // receipt. UI data only explains prerequisites; it cannot supply a floor.
  versionReserveAdmission.current = () => {
    const blocked = playCleanupBusy() ?? actionsRetryBusy() ?? pullRequestBusy() ?? activityBusy() ?? repositoryCreateBusy() ?? versionEnrollmentRef.current?.ownerReason() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ?? savedOwnersBusy() ??
      savedOwnersPrerequisiteReason(false, false, undefined, false, true) ?? externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason();
    if (blocked) return blocked;
    if (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared)
      return 'Finish the prepared GitHub review before reserving a version.';
    const connection = githubConnection.getSnapshot(), selected = workspaceRef.current.selectedId, current = connection.status;
    const saved = selected && Object.hasOwn(workspaceRef.current.projects, selected) ? workspaceRef.current.projects[selected] : null;
    const platformIssue = versionReserveProjectIssue(saved ? localStoreProjectObservation(saved, releaseVersion.getSnapshot()) : null);
    if (platformIssue) return platformIssue;
    return current?.session?.state === 'connected' && current.session.projectId === selected &&
      connection.context?.projectId === selected && current.account.state === 'observed' && current.repository.state === 'observed'
      ? null : 'Connect the enrolled shared counter with the intended GitHub account first.';
  };
  // Draft PR creation has its own exact-text consent on the same connection.
  // It excludes only itself, not reads, other reviews or uncertain originals.
  pullRequestAdmission.current = () => {
    const blocked = savedCommandBusy(false, false, false, false, false, false, false, false, false, false, true) ??
      savedOwnersPrerequisiteReason(false, false, undefined, false, true);
    if (blocked) return blocked;
    if (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared)
      return 'Finish the prepared GitHub review before reviewing a pull request.';
    const connection = githubConnection.getSnapshot(), selected = workspaceRef.current.selectedId, current = connection.status;
    return selected && current?.session?.projectId === selected && connection.context?.projectId === selected &&
      current.account.state === 'observed' && current.repository.state === 'observed'
      ? null : 'Connect the intended existing GitHub repository and account first.';
  };
  // Exact run retry excludes only itself. It retains its review even when its
  // own native Prepare deliberately retires the preceding Activity result.
  actionsRetryAdmission.current = () => {
    const blocked = savedCommandBusy(false, false, false, false, false, false, false, false, false, false, false, true) ??
      savedOwnersPrerequisiteReason(false, false, undefined, false, true);
    if (blocked) return blocked;
    if (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared)
      return 'Finish the prepared GitHub release review before retrying a workflow.';
    const connection = githubConnection.getSnapshot(), selected = workspaceRef.current.selectedId, current = connection.status;
    return selected && current?.session?.projectId === selected && connection.context?.projectId === selected &&
      current.account.state === 'observed' && current.repository.state === 'observed'
      ? null : 'Connect the intended GitHub repository and account first.';
  };
  agentGithubActionAdmission.current=()=>{
    const selected=agentGithubActionRef.current?.peerSelection()??versionEnrollmentRef.current?.agentPeerSelection()??null;
    const enrollment=!!selected&&isEnrollmentActionKind(selected.kind)&&versionEnrollmentRef.current?.agentSelected(selected)===true;
    const repository=!!selected&&(selected.kind==='repository-create'||['repository-prepare','repository-pending','repository-reconcile'].includes(selected.kind))&&repositoryCreateRef.current?.agentSelected(selected)===true;
    const pr=!!selected&&(selected.kind==='draft-pr-create'||selected.kind==='pr-create'||['pr-prepare','pr-pending','pr-reconcile'].includes(selected.kind))&&pullRequestRef.current?.agentSelected(selected)===true;
    const retry=!!selected&&(selected.kind==='failed-jobs-retry'||['failed-jobs-prepare','failed-jobs-pending','failed-jobs-reconcile'].includes(selected.kind))&&actionsRetryRef.current?.agentSelected(selected)===true;
    const publication=!!selected&&githubPublicationControllerRef.current?.agentSelected(selected)===true;
    const preflight=!!selected&&githubPreflightControllerRef.current?.agentSelected(selected)===true;
    const release=!!selected&&githubReleaseControllerRef.current?.agentSelected(selected)===true;
    const remote=!!selected&&githubRemoteSetupControllerRef.current?.agentSelected(selected)===true;
    // Only the SAME private enrollment delegate can exclude itself here; all
    // other source/material/passive owners and the READ control stay gates.
    const busy=enrollment?(versionReserveRef.current?.ownerReason()??gitBusy()??githubGhBusy()??identityBusy()??
      savedOwnersBusy(false,false,false,false,false,false,false,false,false,false,false,false,false,true)??externalBusy()??cliReadAccessControllerRef.current?.pendingReason()??null):
      savedCommandBusy(false,preflight,release,false,false,remote,false,publication,repository,false,pr,retry,false,true);
    const blocked=busy??
      savedOwnersPrerequisiteReason(false,false,undefined,false,true);
    if(blocked)return blocked;
    if(!preflight&&githubPreflightControllerRef.current?.getSnapshot().status?.prepared||!release&&githubReleaseControllerRef.current?.getSnapshot().status?.prepared)return 'Finish the other prepared GitHub release review first.';
    const connection=githubConnection.getSnapshot(),project=workspaceRef.current.selectedId,current=connection.status;
    return current?.session?.state==='connected'&&current.session.projectId===project&&connection.context?.projectId===project&&current.account.state==='observed'&&
      (repository||current.repository.state==='observed')?null:'Connect the exact reviewed GitHub account and project first.';
  };
  // The fixed cleanup review shares this selected Connection and excludes
  // only its own original calls. No release/candidate/Store grant comes from UI.
  playCleanupAdmission.current = () => {
    const blocked = savedCommandBusy(false, false, false, false, false, false, false, false, false, false, false, false, true) ??
      savedOwnersPrerequisiteReason(false, false, undefined, false, true);
    if (blocked) return blocked;
    if (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared)
      return 'Finish the prepared GitHub release review before reviewing cleanup.';
    const connection = githubConnection.getSnapshot(), selected = workspaceRef.current.selectedId, current = connection.status;
    return selected && current?.session?.projectId === selected && connection.context?.projectId === selected &&
      current.account.state === 'observed' && current.repository.state === 'observed'
      ? null : 'Connect the intended GitHub repository and account first.';
  };
  // Identity excludes ONLY itself; all original passive/private/build owners
  // and retained GitHub reviews still block a new source edit.
  identityAdmission.current = () => versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? savedOwnersBusy() ?? savedOwnersPrerequisiteReason() ?? externalBusy() ??
    cliReadAccessControllerRef.current?.pendingReason() ??
    (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared
      ? 'Finish the prepared GitHub review before editing the app ID.' : null);
  // This coupled entry excludes only its own picker work and the existing
  // Connect latch. That controller independently checks its original idle
  // session before latching, then retains the exact handoff before native IPC.
  githubGhAdmission.current = () => githubDeviceBusy() ?? versionEnrollmentBusy() ?? gitBusy() ?? identityBusy() ?? savedOwnersBusy() ??
    savedOwnersPrerequisiteReason(false, false, undefined, false, false, true) ?? externalBusy() ??
    cliReadAccessControllerRef.current?.pendingReason() ??
    (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared
      ? 'Finish the prepared GitHub review before connecting another account.' : null);
  githubDeviceAdmission.current = () => githubGhOnlyBusy() ?? versionEnrollmentBusy() ?? gitBusy() ?? identityBusy() ?? savedOwnersBusy() ??
    savedOwnersPrerequisiteReason(false, false, undefined, false, false, true) ?? externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason() ??
    (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared ? 'Finish the prepared review before browser sign-in.' : null);
  const savedCommandPrerequisiteReason = (...args: Parameters<typeof savedOwnersPrerequisiteReason>): string | null =>
    playCleanupBusy() ?? actionsRetryBusy() ?? pullRequestBusy() ?? activityBusy() ?? repositoryCreateBusy() ?? versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? toolPreparationBusy() ?? identityBusy() ?? savedOwnersPrerequisiteReason(...args) ?? externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason() ?? null;
  const [artifactInspection] = useState(() => new ArtifactInspectionController({
    selectedProject: () => {
      const current=workspaceRef.current;
      return current.selectedId&&Object.hasOwn(current.projects,current.selectedId)?current.projects[current.selectedId]??null:null;
    },
    otherOperationReason: () => localHistoryBusy() ?? storeBusy() ?? preflightBusy() ?? androidBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  artifactInspectionControllerRef.current=artifactInspection;
  const artifactInspectionState=useSyncExternalStore(artifactInspection.subscribe,artifactInspection.getSnapshot,artifactInspection.getSnapshot);
  const [offlinePreflight] = useState(() => new OfflinePreflightController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    otherOperationReason: () => localHistoryBusy() ?? storeBusy() ?? artifactBusy() ?? androidBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  offlinePreflightControllerRef.current = offlinePreflight;
  const offlinePreflightState = useSyncExternalStore(offlinePreflight.subscribe, offlinePreflight.getSnapshot, offlinePreflight.getSnapshot);
  const [androidBuild] = useState(() => new AndroidBuildController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    releaseVersion: releaseVersion.getSnapshot,
    assetSession: assetSession.getSnapshot,
    otherOperationReason: () => localHistoryBusy() ?? storeBusy() ?? artifactBusy() ?? preflightBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  androidBuildControllerRef.current = androidBuild;
  const androidBuildState = useSyncExternalStore(androidBuild.subscribe, androidBuild.getSnapshot, androidBuild.getSnapshot);
  const [toolAcquisition] = useState(() => new ToolAcquisitionController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    otherOperationReason: () => agentToolSetupRef.current?.toolPreparePeerReason() ?? versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ?? savedOwnersWithoutToolsBusy() ?? savedOwnersPrerequisiteReason() ??
      externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason() ?? null,
    knownTools: () => {
      const state = androidBuildControllerRef.current?.getSnapshot();
      return [state?.catalogStatus ?? null, state?.toolSources ?? null, state?.toolRegistration ?? null];
    },
  }));
  toolAcquisitionControllerRef.current = toolAcquisition;
  const toolAcquisitionState = useSyncExternalStore(toolAcquisition.subscribe, toolAcquisition.getSnapshot, toolAcquisition.getSnapshot);
  const [projectRecovery] = useState(() => new ProjectRecoveryController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    otherOperationReason: () => localHistoryBusy() ?? storeBusy() ?? artifactBusy() ?? preflightBusy() ?? androidBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  projectRecoveryControllerRef.current = projectRecovery;
  const projectRecoveryState = useSyncExternalStore(projectRecovery.subscribe, projectRecovery.getSnapshot, projectRecovery.getSnapshot);
  const [iosArchive] = useState(() => new IOSArchiveController({
    selectedProject: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
    },
    releaseVersion: releaseVersion.getSnapshot,
    assetSession: assetSession.getSnapshot,
    otherOperationReason: () => localHistoryBusy() ?? storeBusy() ?? artifactBusy() ?? preflightBusy() ?? androidBusy() ?? recoveryBusy() ?? savedCommandPrerequisiteReason(),
  }));
  iosArchiveControllerRef.current = iosArchive;
  const iosArchiveState = useSyncExternalStore(iosArchive.subscribe, iosArchive.getSnapshot, iosArchive.getSnapshot);
  // Same saved observation and selected P8 projection as Store reads. These
  // comparison inputs never create the native key/account/journal authority.
  const appleOtherOperationReason = () => storeWithoutAppleBusy() ?? localHistoryBusy() ?? artifactBusy() ?? preflightBusy() ??
    androidBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason();
  const [appleProvisioning] = useState(() => new AppleProvisioningController({
    project: () => { const current = workspaceRef.current; return current.selectedId && Object.hasOwn(current.projects, current.selectedId)
      ? localStoreProjectObservation(current.projects[current.selectedId]!, releaseVersion.getSnapshot()) : null; },
    assets: assetSession.getSnapshot,
    // Do not call storeBusy()/savedCommandBusy(): those include this owner.
    otherOperationReason: appleOtherOperationReason,
  }));
  appleProvisioningControllerRef.current = appleProvisioning;
  const appleProvisioningState = useSyncExternalStore(appleProvisioning.subscribe, appleProvisioning.getSnapshot, appleProvisioning.getSnapshot);
  const [agentAppleProvisioning] = useState(() => new AgentAppleProvisioningController({
    syncOriginal: appleProvisioning.syncProject, delegate: appleProvisioning.delegatePrepared, current: () => {
      const service = cliService.current, current = workspaceRef.current;
      const project = current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId] ?? null : null;
      return {port: service.api?.mode === 'native' ? service.api.agentAppleProvisioning ?? null : null,
        nativeSession: service.api?.mode === 'native' ? service : null, projectId: project?.project.id ?? null,
        epoch: project ?? service, preview: service.api?.mode === 'preview', blockedReason: appleOtherOperationReason(),
        review: appleProvisioning.delegationReview()};
    },
  }));
  const [agentApplePreparation] = useState(() => new AgentApplePreparationController({
    syncOriginal:appleProvisioning.syncProject,selection:appleProvisioning.preparationSelection,reserve:appleProvisioning.reservePreparation,
    current:()=>{
      const service=cliService.current,current=workspaceRef.current;
      const project=current.selectedId&&Object.hasOwn(current.projects,current.selectedId)?current.projects[current.selectedId]??null:null;
      return {port:service.api?.mode==='native'?service.api.agentApplePreparation??null:null,session:service.api?.mode==='native'?service:null,
        projectId:project?.project.id??null,epoch:project??service,preview:service.api?.mode==='preview',blockedReason:appleOtherOperationReason()};
    },
  }));
  agentApplePrepareRef.current=agentApplePreparation;
  useSyncExternalStore(agentApplePreparation.subscribe,agentApplePreparation.getSnapshot,agentApplePreparation.getSnapshot);
  useEffect(()=>{agentApplePreparation.syncContext();});
  useEffect(()=>()=>agentApplePreparation.dispose(),[agentApplePreparation]);
  agentAppleControllerRef.current = agentAppleProvisioning;
  useSyncExternalStore(agentAppleProvisioning.subscribe, agentAppleProvisioning.getSnapshot, agentAppleProvisioning.getSnapshot);
  useEffect(() => { agentAppleProvisioning.syncContext(); });
  useEffect(() => () => agentAppleProvisioning.dispose(), [agentAppleProvisioning]);
  const [localStore] = useState(() => new LocalStorePreflightController({
    project: () => {const current=workspaceRef.current;return current.selectedId&&Object.hasOwn(current.projects,current.selectedId)?localStoreProjectObservation(current.projects[current.selectedId]!,releaseVersion.getSnapshot()):null;}, assets: assetSession.getSnapshot,
    otherOperationReason: () => agentStoreBusy() ?? appleProvisioningBusy() ?? storeReconcileBusy() ?? storeExecuteBusy() ?? storePrepareBusy() ?? localHistoryBusy() ?? artifactBusy() ?? preflightBusy() ?? androidBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  localStoreControllerRef.current=localStore;
  const localStoreState=useSyncExternalStore(localStore.subscribe,localStore.getSnapshot,localStore.getSnapshot);
  const [localHistory] = useState(() => new LocalReleaseHistoryController({
    projectId: () => {
      const current = workspaceRef.current;
      return current.selectedId && Object.hasOwn(current.projects, current.selectedId) ? current.projects[current.selectedId]?.project.id ?? null : null;
    },
    delegationReason: () => agentLocalHistoryRef.current?.ownerReason()??null,
    otherOperationReason: () => storeBusy() ?? artifactBusy() ?? preflightBusy() ?? androidBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  localHistoryControllerRef.current = localHistory;
  const localHistoryState = useSyncExternalStore(localHistory.subscribe, localHistory.getSnapshot, localHistory.getSnapshot);
  const [agentLocalHistory]=useState(()=>new AgentLocalHistoryController({delegate:r=>localHistory.delegatePrepared(r),preparationReason:r=>localHistory.cliPreparationReason(r),current:()=>{
    const service=cliService.current,w=workspaceRef.current;
    const project=w.selectedId&&Object.hasOwn(w.projects,w.selectedId)?w.projects[w.selectedId]??null:null;
    const r=localHistory.delegationReview();
    // Exclude only this exact controller's retained Prepared. The delegate
    // method independently pins its private Attempt across all publications.
    return {port:service.api?.mode==='native'?service.api.agentLocalHistory??null:null,nativeSession:service.api?.mode==='native'?service:null,
      projectId:project?.project.id??null,epoch:project??service,preview:service.api?.mode==='preview',reviews:r?[r]:[],
      blockedReason:storeBusy()??artifactBusy()??preflightBusy()??androidBusy()??recoveryBusy()??iosBusy()??savedCommandPrerequisiteReason()};
  }}));
  agentLocalHistoryRef.current=agentLocalHistory;
  useSyncExternalStore(agentLocalHistory.subscribe,agentLocalHistory.getSnapshot,agentLocalHistory.getSnapshot);
  useEffect(()=>{agentLocalHistory.syncContext();});
  useEffect(()=>()=>agentLocalHistory.dispose(),[agentLocalHistory]);
  const [localStorePrepare] = useState(() => new LocalStorePrepareController({
    project: () => {const current=workspaceRef.current;return current.selectedId&&Object.hasOwn(current.projects,current.selectedId)?localStoreProjectObservation(current.projects[current.selectedId]!,releaseVersion.getSnapshot()):null;}, assets: assetSession.getSnapshot,
    history: localHistory.getSnapshot,
    // Exclude this controller's own intent from reciprocal admission.
    otherOperationReason: () => agentStoreBusy() ?? appleProvisioningBusy() ?? storeReconcileBusy() ?? storeExecuteBusy() ?? (localStoreControllerRef.current ? localStoreOwnerReason(localStoreControllerRef.current.getSnapshot()) : null) ?? localHistoryBusy() ?? artifactBusy() ?? preflightBusy() ?? androidBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  localStorePrepareControllerRef.current=localStorePrepare;
  const localStorePrepareState=useSyncExternalStore(localStorePrepare.subscribe,localStorePrepare.getSnapshot,localStorePrepare.getSnapshot);
  // One permission, not one per platform/panel. Attach only the existing
  // installed port; neither mounting nor context reconciliation sends work.
  const [agentStoreAccess]=useState(()=>new AgentStoreAccessController({delegate:(r)=>(r.kind==='execute'?localStoreExecuteControllerRef.current:r.kind==='reconcile'?localStoreReconcileControllerRef.current:r.kind==='access-check'?localStore:localStorePrepare)?.delegatePrepared(r,r.statusRevision)??null,current:()=>{
    const service=cliService.current,current=workspaceRef.current;
    const project=current.selectedId&&Object.hasOwn(current.projects,current.selectedId)?current.projects[current.selectedId]??null:null;
    const id=project?.project.id??null;
    const access=storeReviewFromState(localStore.getSnapshot(),'access-check',id);
    const prepare=storeReviewFromState(localStorePrepare.getSnapshot(),'candidate-prepare',id);
    // These refs are declared before this constructor's syncContext; later
    // controller consts must not be read during the first source call.
    const execute=localStoreExecuteControllerRef.current,reconcile=localStoreReconcileControllerRef.current;
    const executeReview=execute?storeReviewFromState(execute.getSnapshot(),'execute',id):null;
    const reconcileReview=reconcile?storeReviewFromState(reconcile.getSnapshot(),'reconcile',id):null;
    const selected=agentStoreControllerRef.current?.peerReview()??null;
    const peers=storeSelectedPeerReason(selected,'access-check',localStore,localStoreOwnerReason(localStore.getSnapshot()))??
      storeSelectedPeerReason(selected,'candidate-prepare',localStorePrepare,localStorePrepareOwnerReason(localStorePrepare.getSnapshot()))??
      storeSelectedPeerReason(selected,'execute',execute,storeExecuteBusy())??storeSelectedPeerReason(selected,'reconcile',reconcile,storeReconcileBusy());
    return {port:service.api?.mode==='native'?service.api.agentStoreAccess??null:null,
      nativeSession:service.api?.mode==='native'?service:null,projectId:id,epoch:project??service,
      preview:service.api?.mode==='preview',reviews:[...(access?[access]:[]),...(prepare?[prepare]:[]),...(executeReview?[executeReview]:[]),...(reconcileReview?[reconcileReview]:[])],
      blockedReason:storePreparationControllerRef.current?.ownerReason()??appleProvisioningBusy()??peers??localHistoryBusy()??artifactBusy()??preflightBusy()??androidBusy()??recoveryBusy()??iosBusy()??savedCommandPrerequisiteReason()};
  }}));
  agentStoreControllerRef.current=agentStoreAccess;
  useSyncExternalStore(agentStoreAccess.subscribe,agentStoreAccess.getSnapshot,agentStoreAccess.getSnapshot);
  useEffect(()=>{agentStoreAccess.syncContext();});
  useEffect(()=>()=>agentStoreAccess.dispose(),[agentStoreAccess]);
  const [storePreparationAccess]=useState(()=>new StorePreparationController({current:kind=>{
    const service=cliService.current,w=workspaceRef.current;
    const project=w.selectedId&&Object.hasOwn(w.projects,w.selectedId)?w.projects[w.selectedId]??null:null;
    const tools=androidBuild.getSnapshot();
    // Reconcile uses this original Android application observation too, but
    // never its tool catalogue/selection/loan. Candidate upload alone needs tools.
    const androidObservation=kind==='android-candidate-upload'||kind.startsWith('android-')&&storePreparationRelease(kind)?.kind==='reconcile';
    const observation=project?(androidObservation?(tools.project?.projectId===project.project.id?tools.project:null):localStoreProjectObservation(project,releaseVersion.getSnapshot())):null;
    const input=storePreparationInput(kind,observation,assetSession.getSnapshot(),localHistory.getSnapshot(),tools);
    const peer=storePreparationControllerRef.current?.peer()??null;
    const domain=peer?storePreparationNativeOperation(peer.input.kind):null;
    const peers=storePreparationPeerReason(peer&&domain==='local-store-preflight'?peer.input:null,peer?.review??null,localStore.getSnapshot(),localStoreOwnerReason(localStore.getSnapshot()))??
      storePreparationPeerReason(peer&&domain==='local-store-prepare'?peer.input:null,peer?.review??null,localStorePrepare.getSnapshot(),localStorePrepareOwnerReason(localStorePrepare.getSnapshot()))??
      storePreparationPeerReason(peer&&domain==='local-store-execute'?peer.input:null,peer?.review??null,localStoreExecuteControllerRef.current?.getSnapshot()??null,storeExecuteBusy())??
      storePreparationPeerReason(peer&&(domain==='local-store-reconcile'||domain==='local-store-recovery-settle')?peer.input:null,peer?.review??null,localStoreReconcileControllerRef.current?.getSnapshot()??null,storeReconcileBusy());
    return {port:service.api?.mode==='native'?service.api.agentStorePreparation??null:null,nativeSession:service.api?.mode==='native'?service:null,
      projectId:project?.project.id??null,epoch:project??service,preview:service.api?.mode==='preview',input,
      blockedReason:agentStoreControllerRef.current?.ownerReason()??appleProvisioningBusy()??peers??localHistoryBusy()??artifactBusy()??preflightBusy()??androidBusy()??recoveryBusy()??iosBusy()??savedCommandPrerequisiteReason()};
  }}));
  storePreparationControllerRef.current=storePreparationAccess;
  useSyncExternalStore(storePreparationAccess.subscribe,storePreparationAccess.getSnapshot,storePreparationAccess.getSnapshot);
  useEffect(()=>{storePreparationAccess.syncContext();});
  useEffect(()=>()=>storePreparationAccess.dispose(),[storePreparationAccess]);
  const agentStoreReason=storePreparationAccess.ownerReason()??agentStoreAccess.ownerReason();
  // One shared facade. These exceptions exclude only the selected
  // controller's own prepared object; its private delegate method rematches it.
  const [agentToolSetup]=useState(()=>new AgentToolSetupController({
    prepareRequirements:()=>toolAcquisition.prepareForCli(),prepareReason:()=>toolAcquisition.checkReason(),
    delegate:r=>r.kind==='doctor'?diagnostics.delegateToolSetup(r):r.kind==='inspect-saved-requirements'?toolAcquisition.delegateSavedRequirements(r):r.kind==='acquire-reviewed-missing'?toolAcquisition.delegateReviewedAcquisition(r):r.prepared?toolAcquisition.delegateToolSetup(r):androidBuild.delegateToolSetup(r),
    current:kind=>{
      const service=cliService.current,w=workspaceRef.current,p=w.selectedId&&Object.hasOwn(w.projects,w.selectedId)?w.projects[w.selectedId]??null:null;
      const doctor=diagnostics.toolSetupReview(),tools=toolAcquisition.toolSetupReview(),savedInspect=toolAcquisition.savedRequirementsReview(),reviewedAcquire=toolAcquisition.reviewedAcquisitionReview();
      const inspect=androidBuild.toolSetupReview('inspect-picked-sources'),register=androidBuild.toolSetupReview('register-reviewed-sources');
      const sources=kind==='inspect-picked-sources'||kind==='register-reviewed-sources',prepared=kind==='inspect-requirements'||kind==='acquire-missing'||kind==='inspect-saved-requirements'||kind==='acquire-reviewed-missing';
      const peers=versionEnrollmentBusy()??gitBusy()??githubGhBusy()??identityBusy()??
        savedOwnersWithoutToolsBusy(false,false,false,false,false,false,false,false,false,false,false,false,false,false,sources)??
        (prepared?null:toolAcquisition.ownerReason())??savedOwnersPrerequisiteReason(false,false,undefined,false,false,false,undefined,kind==='doctor')??
        externalBusy()??cliReadAccessControllerRef.current?.pendingReason()??null;
      return {port:service.api?.mode==='native'?service.api.agentToolSetup??null:null,nativeSession:service.api?.mode==='native'?service:null,
        projectId:p?.project.id??null,epoch:p??service,preview:service.api?.mode==='preview',
        reviews:[...(doctor?[doctor]:[]),...(tools?[tools]:[]),...(savedInspect?[savedInspect]:[]),...(reviewedAcquire?[reviewedAcquire]:[]),...(inspect?[inspect]:[]),...(register?[register]:[])],blockedReason:peers};
    }}));
  agentToolSetupRef.current=agentToolSetup;
  useSyncExternalStore(agentToolSetup.subscribe,agentToolSetup.getSnapshot,agentToolSetup.getSnapshot);
  useEffect(()=>{agentToolSetup.syncContext();});
  useEffect(()=>()=>agentToolSetup.dispose(),[agentToolSetup]);


  const [localStoreExecute] = useState(() => new LocalStoreExecuteController({
    project: () => {
      if(assetSession.getSnapshot().scope.platform!=='ios'&&assetSession.getSnapshot().scope.stage==='candidate')return androidBuild.getSnapshot().project;
      const current=workspaceRef.current;
      return current.selectedId&&Object.hasOwn(current.projects,current.selectedId)?localStoreProjectObservation(current.projects[current.selectedId]!,releaseVersion.getSnapshot()):null;
    }, assets: assetSession.getSnapshot,
    history: localHistory.getSnapshot, tools: androidBuild.getSnapshot,
    // Same reciprocal admission, excluding only this original's own slot.
    otherOperationReason: () => agentStoreBusy() ?? appleProvisioningBusy() ?? storeReconcileBusy() ?? storePrepareBusy() ?? (localStoreControllerRef.current ? localStoreOwnerReason(localStoreControllerRef.current.getSnapshot()) : null) ?? localHistoryBusy() ?? artifactBusy() ?? preflightBusy() ?? androidBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  localStoreExecuteControllerRef.current=localStoreExecute;
  const localStoreExecuteState=useSyncExternalStore(localStoreExecute.subscribe,localStoreExecute.getSnapshot,localStoreExecute.getSnapshot);
  const [localStoreReconcile] = useState(() => new LocalStoreReconcileController({
    project: () => {
      if(assetSession.getSnapshot().scope.platform!=='ios')return androidBuild.getSnapshot().project;
      const current=workspaceRef.current;
      return current.selectedId&&Object.hasOwn(current.projects,current.selectedId)?localStoreProjectObservation(current.projects[current.selectedId]!,releaseVersion.getSnapshot()):null;
    }, assets: assetSession.getSnapshot,
    history: localHistory.getSnapshot,
    // Same reciprocal admission, excluding only this original's own slot.
    otherOperationReason: () => agentStoreBusy() ?? appleProvisioningBusy() ?? storeExecuteBusy() ?? storePrepareBusy() ?? (localStoreControllerRef.current ? localStoreOwnerReason(localStoreControllerRef.current.getSnapshot()) : null) ?? localHistoryBusy() ?? artifactBusy() ?? preflightBusy() ?? androidBusy() ?? recoveryBusy() ?? iosBusy() ?? savedCommandPrerequisiteReason(),
  }));
  localStoreReconcileControllerRef.current=localStoreReconcile;
  const localStoreReconcileState=useSyncExternalStore(localStoreReconcile.subscribe,localStoreReconcile.getSnapshot,localStoreReconcile.getSnapshot);
  const appleOtherReason = appleOtherOperationReason();
  const identityState = useSyncExternalStore<ProjectIdentityNativeState | null>(identityBinding?.native.subscribe ?? emptyIdentitySubscribe,
    identityBinding?.native.getState ?? emptyIdentitySnapshot, identityBinding?.native.getState ?? emptyIdentitySnapshot);
  const identityUi = useSyncExternalStore<ProjectIdentityUiState | null>(identityBinding?.ui.subscribe ?? emptyIdentitySubscribe,
    identityBinding?.ui.getSnapshot ?? emptyIdentitySnapshot, identityBinding?.ui.getSnapshot ?? emptyIdentitySnapshot);
  const identityActionState = useSyncExternalStore<AgentIdentityActionView | null>(identityBinding?.actions?.subscribe ?? emptyIdentitySubscribe,
    identityBinding?.actions?.getSnapshot ?? emptyIdentitySnapshot, identityBinding?.actions?.getSnapshot ?? emptyIdentitySnapshot);
  useEffect(() => { identityBinding?.actions?.sync(); }, [identityBinding, identityState, identityUi]);
  const identityOtherReason = identityAdmission.current();
  useEffect(() => { identityRef.current?.ui.sync(); }, [identityBinding, identityOtherReason]);
  const identityContext = useCallback((service: object): IdentityUiContext => {
    const w = workspaceRef.current, selected = w.selectedId ? w.projects[w.selectedId] ?? null : null;
    const proposal = identityRef.current?.service === service ? identityRef.current.proposal : null;
    const selection = proposal ? (selected?.project.id === proposal.runtimeId ? { ...proposal.request.change.selection, continuity: 'unknown' as const } : null) :
      savedIdentityInput(selected, selected ? identityInputs.current.get(selected.project.id) : undefined).selection;
    return { projectId: selected?.project.id ?? null, selection,
      contextEpoch: identityEpoch.current, preview: pathService.current.api?.mode === 'preview',
      blocked: service !== pathService.current || identityRef.current?.rebindFailed === true || bootstrapPending.current || connectionPicking.current || identityAdmission.current() !== null };
  }, []);
  const connectIdentity = useCallback((service: { api: DesktopApi | null; info: AppInfo | null }, requested?: AgentIdentityProposal | null) => {
    const base = service.api?.mode === 'native' ? service.api.projectIdentity : null;
    const old = identityRef.current;
    const proposal = requested === undefined ? (old?.service === service ? old.proposal : null) : requested;
    if (!base || old?.service === service && old.proposal === proposal) return;
    const port = proposal ? service.api?.agentIdentity && bindAgentIdentityApi(base, service.api.agentIdentity, proposal) : base;
    if (!port) return;
    // Never dispose/rebind an original Promise, active review or unknown cleanup.
    if (old?.rebindFailed || old?.actions?.pendingReason() || old?.native.ownerReason()) return;
    retireIdentity();
    if (old?.actions?.pendingReason() || old?.native.ownerReason()) return; // Original status/permission promises remain retained.
    const retainFailedDisposal = () => {
      if (!old) return;
      // Disposal may clear subscriptions before unlisten throws. Keep the same
      // original pair and explicitly refresh the view; never reconnect it.
      const retained = { ...old, rebindFailed: true };
      identityRef.current = retained; setIdentityBinding(retained);
    };
    try { old?.ui.dispose(); old?.native.dispose(); }
    catch { retainFailedDisposal(); return; }
    if (old?.actions?.pendingReason() || old?.native.ownerReason()) { retainFailedDisposal(); return; }
    const native = new ProjectIdentityNativeController(port, { current: () => identityContext(service),
      otherOperationReason: () => identityAdmission.current(),
      // Called only AFTER the real Apply invocation is retained. These effects
      // may retire local consent, but never cancel a submitted original Apply.
      onMutationSubmitted: (projectId) => identityInvalidation.current(projectId),
      onOutcome: (original) => { if (original.applySubmitted) identityInvalidation.current(original.projectId); } });
    const ui = new ProjectIdentityController(() => identityContext(service), native);
    const actions = proposal ? new AgentIdentityActionController(() => ({ api: service.api?.agentIdentityActions ?? null,
      connection: pathService.current === service ? service : null, proposal, native, editor: ui, epoch: identityEpoch.current,
      projectId: workspaceRef.current.selectedId, blocked: identityContext(service).blocked })) : null;
    const pair: IdentityBinding = { service, native, ui, rebindFailed: false, proposal, proposalSeeded: false, actions };
    identityRef.current = pair; setIdentityBinding(pair); native.connect();
  }, [identityContext, retireIdentity]);
  useEffect(() => {
    const binding = identityRef.current;
    if (!binding?.proposal || binding !== identityBinding || binding.ui.getSnapshot() !== identityUi || binding.proposalSeeded || !identityUi?.canEditDraft || identityUi.session?.intent !== 'edit') return;
    // Only draft DATA is copied, once after the original native analysis.
    // Neither new-app acknowledgement nor preview/Apply consent is restored.
    binding.proposalSeeded = true;
    const change = binding.proposal.request.change;
    if (binding.ui.setIntent(change.identityIntent) && change.identityIntent === 'new-application') binding.ui.setDesiredIdentity(change.desiredIdentity);
  }, [identityBinding, identityUi]);
  const agentPermissionContext = useCallback((): IdentityPermissionContext => {
    const service = pathService.current;
    return { service, api: service.api?.mode === 'native' ? service.api.agentIdentity ?? null : null,
      projectId: workspaceRef.current.selectedId, epoch: identityEpoch.current };
  }, []);
  const agentPermissionBlocked = useCallback(() => !workspaceRef.current.selectedId || !!(playCleanupBusy() || actionsRetryBusy() ||
    pullRequestBusy() || activityBusy() || repositoryCreateBusy() || versionEnrollmentBusy() || gitBusy() || identityBusy()),
    [playCleanupBusy, actionsRetryBusy, pullRequestBusy, activityBusy, repositoryCreateBusy, versionEnrollmentBusy, gitBusy, identityBusy]);
  const acknowledgeAgentProposals = useCallback((value: boolean) => {
    const book = agentRequestWork.current, context = agentPermissionContext();
    const usable = !book.normal && !book.revoke && !book.uncertain && !agentPermissionBlocked() &&
      (!book.original || book.original.api === context.api && book.original.service === context.service);
    book.permission = acknowledgeIdentityPermission(book.permission, value && usable, context);
    setAgentProposalAcknowledged(identityPermissionAcknowledged(book.permission, context));
  }, [agentPermissionContext, agentPermissionBlocked]);
  const agentRequestAction = useCallback(async (action: 'status' | 'allow' | 'revoke' | 'decline', intentId?: string) => {
    // The existing retained native service keeps Revoke usable during a failed
    // reconnect. New Allow/status never borrows that old service binding.
    const book = agentRequestWork.current, slot = action === 'revoke' ? 'revoke' : 'normal';
    const fallback = action === 'revoke' ? cliService.current : pathService.current;
    // An unrelated Check on a replacement service cannot steal the old
    // permission's STOP target. First Allow already latches its original here.
    const retained = action === 'revoke' ? book.original ?? book.normal?.origin : null;
    const service = retained?.service ?? fallback;
    const port = retained?.api ?? (fallback.api?.mode === 'native' ? fallback.api.agentIdentity : null);
    const context = agentPermissionContext(), project = context.projectId;
    if (!port || book[slot] || action !== 'revoke' && book.revoke) return;
    if (action === 'allow' && (agentPermissionBlocked() || book.uncertain ||
        book.original !== null && (book.original.api !== port || book.original.service !== service) ||
        !identityPermissionAcknowledged(book.permission, context))) {
      book.permission = emptyIdentityPermission; setAgentProposalAcknowledged(false);
      setAgentMessage({ service, text: 'Check request permission, then confirm this project. Revoke any uncertain original permission first.' }); return;
    }
    if (book.epoch === Number.MAX_SAFE_INTEGER && action !== 'revoke') { setAgentMessage({ service, text: 'Request controls need attention. Keep the original Desktop task; do not replay.' }); return; }
    const expected = action === 'allow' ? consumeIdentityPermission(book.permission, context).expectedPermissionRevision : null;
    if (action === 'allow' && expected === null) return;
    book.permission = emptyIdentityPermission;
    const epoch = book.epoch = Math.min(Number.MAX_SAFE_INTEGER, book.epoch + 1);
    // Bound normal+revoke slots; revoke remains available during first Allow.
    // Original promise completion is not a project operation/finality receipt.
    const origin = { service, api: port };
    const work: IdentityPermissionWork = { promise: null, superseded: false, origin };
    const allow = port.allow, revoke = port.revoke, decline = port.decline, status = port.status;
    const stillCurrent = () => {
      const current = agentPermissionContext();
      return current.service === service && current.api === port && current.projectId === project && current.epoch === context.epoch;
    };
    if (action === 'allow') book.original = origin;
    // Stop stays usable even if the display epoch saturates. Its original
    // native revoke still runs; no late normal result may overwrite it.
    if (action === 'revoke' && book.normal) book.normal.superseded = true;
    book[slot] = work; // Latch BEFORE a native invocation or reentrant listener.
    setAgentProposalAcknowledged(false); setAgentRequestPending(true); setAgentMessage(null);
    try {
      // Keep the existing two slots. Reentrant Stop or selection/owner changes
      // can happen after publication but may not dispatch behind that Stop.
      if (book[slot] !== work || work.superseded || book.epoch !== epoch || action !== 'revoke' &&
          (book.revoke !== null || !stillCurrent()) || action === 'allow' && agentPermissionBlocked()) return;
      work.promise = action === 'allow' ? allow.call(port, project!, expected!) : action === 'revoke' ? revoke.call(port) :
        action === 'decline' ? decline.call(port, intentId!) : status.call(port);
      const value = await work.promise;
      if (work.superseded || book[slot] !== work || book.epoch !== epoch) return;
      if (action !== 'revoke' && !stillCurrent()) {
        if (action === 'allow') { book.uncertain = true; setAgentMessage({ service, text: 'Selection changed while permission was pending. Revoke the original permission before allowing again.' }); }
        return;
      }
      const checked = action === 'status' ? parseAgentIdentityCheck(value) : null;
      const parsed = action === 'status' ? checked : parseAgentIdentityGuiStatus(value);
      if (!parsed) throw new Error('unconfirmed');
      if (work.superseded || book[slot] !== work || book.epoch !== epoch) return;
      if (action !== 'revoke' && !stillCurrent()) {
        if (action === 'allow') { book.uncertain = true; setAgentMessage({ service, text: 'Selection changed while permission was pending. Revoke the original permission before allowing again.' }); }
        return;
      }
      if (action === 'revoke') {
        if (parsed.lease.enabled) throw new Error('unconfirmed revoke');
        book.original = null; book.uncertain = false;
      } else if (action === 'status') {
        if (parsed.lease.enabled && book.original === null) book.original = origin;
        if (checked && !book.uncertain && (!book.original || book.original.api === port && book.original.service === service)) {
          book.permission = observedIdentityPermission(context, checked.permissionRevision);
        }
      }
      setAgentObserved({ service, value: parsed });
      setAgentMessage(book.uncertain ? { service, text: 'Permission remains uncertain. Revoke the original permission before a fresh Check and confirmation.' } :
        action === 'allow' && parsed.lease.enabled ? { service, text: 'Identity proposals were observed allowed for up to 15 minutes. Each still needs separate native source review and exact-change approval.' } : null);
    } catch {
      if (!work.superseded && book[slot] === work && book.epoch === epoch) {
        if (action === 'allow' || action === 'revoke') { book.uncertain = true; book.original = origin; }
        setAgentMessage({ service, text: 'The request permission/status could not be confirmed. Check again or revoke the original; do not replay an edit.' });
      }
    } finally {
      if (book[slot] === work) book[slot] = null;
      setAgentRequestPending(book.normal !== null || book.revoke !== null);
    }
  }, [agentPermissionContext, agentPermissionBlocked]);
  identityInvalidation.current = (projectId) => {
    snapshotIntentBatch(projectId);
    dispatch({ type: 'project-identity-intent', projectId });
    releaseVersion.saveIntent(); releaseInputs.saveIntent();
    assetSession.savedProjectChanged(projectId);
  };
  gitReadAdmission.current = () => versionEnrollmentBusy() ?? gitLocalRef.current?.ownerReason() ?? githubGhBusy() ?? identityBusy() ?? savedOwnersBusy() ?? savedOwnersPrerequisiteReason(false, false, undefined, false, false, false, 'git-read') ?? externalBusy() ??
    cliReadAccessControllerRef.current?.pendingReason() ??
    (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared
      ? 'Finish the prepared GitHub review before reading local project files.' : null);
  const [gitRead] = useState(() => new GitReadController({ current: () => ({
    api: pathService.current.api?.gitRead ?? null,
    session: pathService.current.api?.mode === 'native' && !gitReadGenerationLost.current ? pathService.current : null,
    projectId: workspaceRef.current.selectedId, epoch: gitReadEpoch.current, blocked: gitReadAdmission.current(),
  }) }));
  gitReadRef.current = gitRead;
  const gitReadState = useSyncExternalStore(gitRead.subscribe, gitRead.getSnapshot, gitRead.getSnapshot);
  const syncGitRead = useCallback(() => {
    gitRead.syncContext();
    const service = pathService.current, projectId = workspaceRef.current.selectedId;
    const usable = service.api?.mode === 'native' && !!service.api.gitRead && !!projectId &&
      Object.hasOwn(workspaceRef.current.projects, projectId) && !gitReadGenerationLost.current;
    let entry = usable ? gitRepositories.current.find((value) => value.service === service && value.projectId === projectId) : undefined;
    // Bounded in-memory local drafts; never evict an earlier draft or retarget
    // its port on service replacement. Native registration has its own bounds.
    if (!entry && usable && projectId && gitRepositories.current.length < 64) {
      entry = { service, projectId, controller: new GitRepositoryController(projectId, gitRead.port(projectId)) };
      gitRepositories.current.push(entry);
    }
    for (const value of gitRepositories.current) value.controller.setActive(value === entry);
    const nextRepository = entry?.controller ?? null;
    // Native status bursts render this effect repeatedly. Even a same-value
    // dispatch can leave ordinary work queued behind synchronous store updates.
    // Compare before dispatch, retaining immediate selection/ABA tracking too.
    if (selectedGitRepository.current !== nextRepository) {
      selectedGitRepository.current = nextRepository;
      setGitRepository(nextRepository);
    }
    gitLocalRef.current?.syncContext();
  }, [gitRead]);
  syncGitReadRef.current = syncGitRead;
  useEffect(() => { syncGitRead(); });
  useEffect(() => {
    const timer = window.setInterval(() => {
      const original = gitRead.getSnapshot();
      if (gitRead.ownerReason() && !original.uncertain && original.original?.phase !== 'settled' && gitRead.canCheck()) void gitRead.checkStatus();
    }, 1000);
    return () => window.clearInterval(timer); // Stops observation only, not the original native read.
  }, [gitRead]);
  gitLocalAdmission.current = (scope) => versionEnrollmentBusy() ?? gitReadRef.current?.ownerReason() ?? githubGhBusy() ?? identityBusy() ?? savedOwnersBusy() ??
    savedOwnersPrerequisiteReason(false, false, undefined, false, false, false, scope) ?? externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason() ??
    (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared
      ? 'Finish the prepared GitHub review before reviewing local Git changes.' : null);
  const [gitLocal] = useState(() => new GitLocalController({
    current: (scope) => {
      const service = pathService.current, projectId = workspaceRef.current.selectedId;
      const entry = gitRepositories.current.find((value) => value.service === service && value.projectId === projectId);
      return { api: service.api?.gitLocal ?? null,
        session: service.api?.mode === 'native' && !gitReadGenerationLost.current ? service : null,
        projectId, epoch: gitReadEpoch.current, repository: entry?.controller ?? null, reader: gitReadRef.current,
        fetchConnection: githubConnection.getSnapshot(), pushConnection: githubConnection.getSnapshot(), blocked: gitLocalAdmission.current(scope) };
    },
    onMutationSubmitted: (projectId) => {
      // After actual Apply entry, including a lost/throwing acknowledgement.
      // These invalidate eligibility only; no draft/old baseline is replaced.
      snapshotIntentBatch(projectId);
      dispatch({ type: 'git-local-intent', projectId });
      releaseVersion.saveIntent(); releaseInputs.saveIntent();
      assetSession.savedProjectChanged(projectId);
    },
  }));
  gitLocalRef.current = gitLocal;
  const gitLocalState = useSyncExternalStore(gitLocal.subscribe, gitLocal.getSnapshot, gitLocal.getSnapshot);
  const gitLocalProjectName = gitLocalState.projectId ? workspace.projects[gitLocalState.projectId]?.project.name : undefined;
  const [agentGitIndex] = useState(() => new GitIndexPermission((action) => {
    const service=pathService.current, projectId=workspaceRef.current.selectedId;
    const repository=gitRepositories.current.find(v=>v.service===service&&v.projectId===projectId)?.controller.getSnapshot();
    const read=gitReadRef.current?.getSnapshot(), operation=read?.original;
    const current=!!projectId && !!repository && repository.active && !repository.stale && !repository.blocked && !repository.busy
      && !!read?.status && !read.stale && !read.uncertain && !read.busy && operation?.action.kind==='observe'
      && operation.phase==='settled' && operation.outcome==='ok' && operation.context.projectId===projectId;
    return {api:service.api?.mode==='native'?service.api.agentGitIndex??null:null,
      project:current&&repository&&read?.status&&operation&&projectId?{projectId,expectedDocumentRevision:read.status.documentRevision,
        readOperationId:operation.operationId,action,paths:[...repository.selected].sort(gitReadPathOrder)}:null,
      blocked:!!(gitLocalAdmission.current()??gitLocalRef.current?.ownerReason())};
  }));
  useEffect(()=>{agentGitIndex.syncContext();});
  const [agentGitCommit] = useState(() => new GitCommitPermission(() => {
    const service=pathService.current, projectId=workspaceRef.current.selectedId;
    const repository=gitRepositories.current.find(v=>v.service===service&&v.projectId===projectId)?.controller.getSnapshot();
    const read=gitReadRef.current?.getSnapshot(), operation=read?.original;
    const current=!!projectId && !!repository && repository.active && !repository.stale && !repository.blocked && !repository.busy
      && !!read?.status && !read.stale && !read.uncertain && !read.busy && operation?.action.kind==='observe'
      && operation.phase==='settled' && operation.outcome==='ok' && operation.context.projectId===projectId;
    return {api:service.api?.mode==='native'?service.api.agentGitCommit??null:null,
      project:current&&repository&&read?.status&&operation&&projectId?{projectId,expectedDocumentRevision:read.status.documentRevision,
        readOperationId:operation.operationId,message:repository.draft.message,authorName:repository.draft.authorName,authorEmail:repository.draft.authorEmail}:null,
      blocked:!!(gitLocalAdmission.current()??gitLocalRef.current?.ownerReason())};
  }));
  useEffect(()=>{agentGitCommit.syncContext();});
  const [agentGitRepository] = useState(() => new GitRepositoryPermission((kind) => {
    const service = pathService.current, projectId = workspaceRef.current.selectedId;
    const repository = gitRepositories.current.find(v => v.service === service && v.projectId === projectId)?.controller ?? null;
    return gitRepositoryPermissionContext(kind, {
      api: service.api?.mode === 'native' ? service.api.agentGitRepository ?? null : null,
      session: service.api?.mode === 'native' && !gitReadGenerationLost.current ? service : null,
      projectId, epoch: gitReadEpoch.current, repository, reader: gitReadRef.current, local: gitLocalRef.current,
      blocked: connectionPicking.current ? 'Finish selecting the original native project first.' :
        gitLocalAdmission.current() ?? gitLocalRef.current?.ownerReason() ?? null,
    });
  }));
  // Display/currentness only; the retained Permission owns every actual call.
  useEffect(() => { agentGitRepository.syncContext(); });
  const [agentGitRemote] = useState(() => new GitRemotePermission((kind) => {
    const service = pathService.current, projectId = workspaceRef.current.selectedId;
    return gitRemotePermissionContext(kind, {
      api: service.api?.mode === 'native' ? service.api.agentGitRemote ?? null : null,
      session: service.api?.mode === 'native' && !gitReadGenerationLost.current ? service : null,
      projectId, epoch: gitReadEpoch.current, repository: gitRepositories.current.find(v => v.service === service && v.projectId === projectId)?.controller ?? null,
      reader: gitReadRef.current, local: gitLocalRef.current, connection: githubConnection.getSnapshot(),
      blocked: connectionPicking.current ? 'Finish selecting the original native project first.' :
        gitLocalAdmission.current(kind === 'fetch' ? 'git-fetch' : 'git-push') ?? gitLocalRef.current?.ownerReason() ?? null,
    });
  }));
  useEffect(() => { agentGitRemote.syncContext(); });
  const requests = useRef(0);
  const bootGeneration = useRef(0);
  const [cliReadAccess] = useState(() => new CliReadAccessController({
    current: () => {
      const service = cliService.current, current = workspaceRef.current;
      const project = current.selectedId ? current.projects[current.selectedId]?.project : null;
      return {
        port: service.api?.mode === 'native' ? service.api.applicationRead ?? null : null,
        nativeSession: service.api?.mode === 'native' ? service : null,
        selectedProject: project && !connectionPicking.current ? { id: project.id, name: project.name } : null,
        preview: service.api?.mode === 'preview',
        // Only OTHER original owners. In particular, Revoke stays available
        // during Allow and during unrelated work. A connected GitHub session
        // alone is not execution and does not prevent this limited read grant.
        busy: service !== pathService.current || !!(versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ?? savedOwnersBusy() ?? savedOwnersPrerequisiteReason(false, false, undefined, false, true) ?? externalBusy()),
      };
    },
  }));
  cliReadAccessControllerRef.current = cliReadAccess;
  const cliReadState = useSyncExternalStore(cliReadAccess.subscribe, cliReadAccess.getSnapshot, cliReadAccess.getSnapshot);
  const cliReadNeedsAttention = cliReadState.pendingCount > 0 || cliReadState.issue !== null;
  // Keep the retained controller when its Advanced panel is hidden. This
  // refreshes display/admission only; it never starts an IPC request or grant.
  useEffect(() => { cliReadAccess.syncContext(); });
  const [agentLocalChecks] = useState(() => new AgentLocalCheckPermission(() => {
    const service = cliService.current, current = workspaceRef.current;
    const project = current.selectedId ? current.projects[current.selectedId] : null;
    const usable = project && !connectionPicking.current && !isDirty(project) && project.snapshotRequest === null &&
      !project.snapshotPredatesSave && !project.saveRecoveryRequired && project.savedConfigContent !== null;
    return { api: service.api?.mode === 'native' ? service.api.agentLocalChecks ?? null : null,
      project: usable ? { projectId: project.project.id, draftRevision: project.revision, baselineGeneration: project.baselineGeneration } : null,
      blocked: service !== pathService.current || !!(versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ?? savedOwnersBusy() ??
        savedOwnersPrerequisiteReason(false, false, undefined, false, true) ?? externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason()),
    };
  }));
  // App-owned pending calls survive the Advanced panel being hidden. Current
  // context is also sampled again synchronously inside the Allow event.
  useEffect(() => { agentLocalChecks.syncContext(); });
  const [agentAndroidBuild] = useState(() => new AgentAndroidBuildPermission(() => {
    const service = cliService.current;
    return { api: service.api?.mode === 'native' ? service.api.agentAndroidBuild ?? null : null,
      project: androidBuildControllerRef.current?.agentBuildApproval() ?? null,
      blocked: service !== pathService.current || connectionPicking.current || !!(versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ??
        externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason()),
    };
  }));
  useEffect(() => { agentAndroidBuild.syncContext(); });
  const [agentIOSArchive] = useState(() => {
    const permission: AgentIOSArchivePermission = new AgentIOSArchivePermission(() => {
    const service = cliService.current;
    return { api: service.api?.mode === 'native' ? service.api.agentIOSArchive ?? null : null,
      project: iosArchiveControllerRef.current?.agentArchiveApproval(permission.acknowledgedInspection()) ?? null,
      blocked: service !== pathService.current || connectionPicking.current || !!(versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ??
        externalBusy() ?? cliReadAccessControllerRef.current?.pendingReason()),
    };
    });
    return permission;
  });
  useEffect(() => { agentIOSArchive.syncContext(); });
  const [externalObserver] = useState(() => new ExternalProjectObservationController({
    current: () => {
      const current = workspaceRef.current;
      return { api: pathService.current.api, session: current.selectedId ? current.projects[current.selectedId] ?? null : null,
        versionState: releaseVersionControllerRef.current?.getSnapshot() ?? null };
    },
    otherOperationReason: () => versionEnrollmentBusy() ?? gitBusy() ?? githubGhBusy() ?? identityBusy() ?? savedOwnersBusy() ?? savedOwnersPrerequisiteReason() ?? cliReadAccessControllerRef.current?.pendingReason() ??
      (githubPreflight.getSnapshot().status?.prepared || githubRelease.getSnapshot().status?.prepared
        ? 'Review or retire the prepared GitHub task before refreshing saved files.' : null) ??
      methodReason(pathService.current.info, 'project.snapshot', pathService.current.api?.mode ?? 'unavailable'),
    onObservation: (outcome, stillCurrent) => {
      // The original read is already settled. Check once before this entirely
      // synchronous batch; its own intent/reducer changes legitimately retire
      // the old scope. Unchanged polls never reach this callback.
      if (!stillCurrent()) return false;
      snapshotIntentBatch(outcome.projectId);
      const requestId = ++requests.current;
      dispatch({ type: 'snapshot-start', projectId: outcome.projectId, requestId });
      if (outcome.kind === 'observed') dispatch({ type: 'snapshot-done', projectId: outcome.projectId, requestId,
        snapshot: outcome.snapshot, observedAt: outcome.observedAt });
      else dispatch({ type: 'snapshot-failed', projectId: outcome.projectId, requestId, error: outcome.error });
      return true;
    },
  }));
  externalObserverRef.current = externalObserver;
  const externalObservation = useSyncExternalStore(externalObserver.subscribe, externalObserver.getSnapshot, externalObserver.getSnapshot);
  const mode = api?.mode ?? 'unavailable';
  const preview = mode === 'preview';
  const showIOS = showsLocalBuild('ios', info, preview, iosArchiveState.status);
  const showAndroid = showsLocalBuild('android', info, preview, androidBuildState.status);
  const showAndroidSigning = showAndroid && (preview || (info?.localBuildPlatforms?.androidSigning ?? info?.capabilities?.hostPlatform !== 'windows'));
  const session = workspace.selectedId ? workspace.projects[workspace.selectedId] ?? null : null;
  const nativeSaveAvailable = mode === 'native' && saveState.status?.capability.available === true &&
    !saveState.observationIssue && !saveState.integrityFailed && !saveState.generationLost && !saveState.nativeBlocked;
  const nativeWorkflowAvailable = mode === 'native' && workflowState.status?.capability.available === true &&
    !workflowState.observationIssue && !workflowState.integrityFailed && !workflowState.generationLost && !workflowState.nativeBlocked;
  const nativeMetadataAvailable = mode === 'native' && metadataState.edit.status?.capability.available === true &&
    !metadataState.edit.observationIssue && !metadataState.edit.integrityFailed && !metadataState.edit.generationLost && !metadataState.edit.nativeBlocked;
  const nativeVersionAvailable = mode === 'native' && versionEditState.edit.status?.capability.available === true &&
    !versionEditState.edit.observationIssue && !versionEditState.edit.integrityFailed && !versionEditState.edit.generationLost && !versionEditState.edit.nativeBlocked;
  const nativeImagesAvailable = mode === 'native' && metadataImagesState.catalog !== null &&
    metadataImagesState.selectionInitialized && metadataImagesState.editInitialized && metadataImagesState.selectionListening && metadataImagesState.editListening &&
    metadataImagesState.selectionStatus?.capability.available === true && metadataImagesState.editStatus?.capability.available === true &&
    !metadataImagesState.reading && !metadataImagesState.integrityFailed && !metadataImagesState.generationLost && !metadataImagesState.nativeBlocked &&
    !metadataImagesState.selectionIssue && !metadataImagesState.editIssue;
  const localEditingLabel = nativeWorkflowAvailable || nativeMetadataAvailable || nativeVersionAvailable || nativeImagesAvailable ? 'Local editing' : nativeSaveAvailable ? 'Config editing' : loading ? 'Checking runtime' :
    preview ? 'Browser preview' : info?.runtime.state !== 'available' ? 'Runtime unavailable' : 'Read-only session';

  const bootstrap = useCallback(async () => {
    const preparationError = installationPreparation.reconnectionError();
    if (preparationError) { setBootError(preparationError); return; }
    const originalPlayCleanup = playCleanupBusy();
    if (originalPlayCleanup) { setBootError({ code: 'github_play_cleanup_busy', message: originalPlayCleanup, retryable: false }); return; }
    const originalActionsRetry = actionsRetryBusy();
    if (originalActionsRetry) { setBootError({ code: 'github_actions_retry_busy', message: originalActionsRetry, retryable: false }); return; }
    const originalPullRequest = pullRequestBusy();
    if (originalPullRequest) { setBootError({ code: 'github_pull_request_busy', message: originalPullRequest, retryable: false }); return; }
    const originalActivity = activityBusy();
    if (originalActivity) { setBootError({ code: 'github_activity_busy', message: originalActivity, retryable: false }); return; }
    const originalRepository = repositoryCreateBusy();
    if (originalRepository) { setBootError({ code: 'repository_create_busy', message: originalRepository, retryable: false }); return; }
    const originalCounter = versionEnrollmentBusy();
    if (originalCounter) { setBootError({ code: 'version_enrollment_busy', message: originalCounter, retryable: false }); return; }
    const originalGit = gitBusy();
    if (originalGit) { setBootError({ code: 'git_read_busy', message: originalGit, retryable: false }); return; }
    const originalGh = githubGhBusy();
    if (originalGh) { setBootError({ code: 'github_cli_busy', message: originalGh, retryable: false }); return; }
    githubGhEntry.beforeContextIntent(); githubDevice.beforeContextIntent();
    const originalIdentity = identityBusy();
    if (originalIdentity) {
      setBootError({ code: 'identity_busy', message: originalIdentity, retryable: false }); return;
    }
    const originalApple = appleProvisioningBusy();
    if (originalApple) { setBootError({ code: 'apple_provisioning_busy', message: originalApple, retryable: false }); return; }
    const originalTools = toolPreparationBusy();
    if (originalTools) { setBootError({ code: 'tool_acquisition_busy', message: originalTools, retryable: false }); return; }
    // Reconnecting is not permission to close an original review to get it out
    // of the way. Only a genuinely settled owner reaches this retirement.
    retireIdentity();
    if (cliReadAccessControllerRef.current?.pendingReason()) {
      setBootError({ code: 'cli_access_busy', message: 'Finish the current CLI access request before reconnecting. You can still turn off access.', retryable: false });
      return;
    }
    cliReadAccessControllerRef.current?.invalidateContext();
    externalObserverRef.current?.beforeWorkspaceAction();
    versionEdit.beginConnection();
    metadataImages.beginConnection();
    retirePathPicker();
    pathService.current = { api: null, info: null }; syncGitReadRef.current();
    cliReadAccessControllerRef.current?.syncContext();
    // Reconnection cannot discard a pending or unverified original picker.
    if (projectPathOwnerReason(pathPickerRef.current)) return;
    artifactInspection.beginConnection();
    offlinePreflight.beginConnection(); localStore.beginConnection(); localStorePrepare.beginConnection(); localStoreExecute.beginConnection(); localStoreReconcile.beginConnection(); localHistory.beginConnection(); appleProvisioning.beginConnection();
    androidBuild.beginConnection();
    toolAcquisition.beginConnection();
    projectRecovery.beginConnection(); iosArchive.beginConnection();
    if (savedCommandBusy()) { setBootError(versionOwnerReason(versionEdit.getSnapshot(), workspaceRef.current.selectedId ?? '') ?
      versionEditError({ code: 'VersionEditBusy' }) : artifactBusy() ? artifactInspectionError({code:'artifact_inspection_busy'}) : metadataImagesOwnerReason(metadataImages.getSnapshot()) ? metadataImagesError({ code: 'metadata_images_busy' }) : recoveryBusy() ? projectRecoveryError({ code: 'project_recovery_busy' }) : androidBusy() ? androidBuildError({ code: 'android_build_busy' }) : iosBusy() ? iosArchiveError({ code: 'ios_archive_busy' }) : offlinePreflightError({ code: 'offline_preflight_busy' })); return; }
    bootstrapPending.current = true;
    const generation = ++bootGeneration.current;
    const helpGeneration = {};
    connectionHelpGeneration.current = helpGeneration;
    githubConnection.setHelp(null);
    githubConnection.setContext(null);
    connectionHandoffRef.current = null; connectionPortRef.current = null; githubGhApiRef.current = null; githubDeviceApiRef.current = null;
    githubGhEntry.attach(null, null); githubDevice.attach(null, null); // Refuses replacement if an original read intervened.
    void githubConnection.attach(null);
    void githubRemoteSetup.connect(null); void githubPublication.connect(null); repositoryCreate.connect(null); githubActivity.connect(null); githubPullRequest.connect(null); githubActionsRetry.connect(null); githubPlayCleanup.connect(null);
    void githubPreflight.connect(null);
    void githubRelease.connect(null);
    void githubHistory.connect(null);
    githubSetup.beginConnection();
    environment.beginConnection();
    releaseVersion.beginConnection();
    releaseInputs.beginConnection();
    diagnostics.beginConnection();
    releaseEvidence.beginConnection();
    metadataText.beginConnection();
    configEdit.serviceIntent();
    setLoading(true);
    setBootError(null);
    setCatalogError(null);
    workspaceDiagnostics().setPhase('connecting');
    passivePending.current += 1; setPassivePending(passivePending.current);
    try {
      const connection = await desktopApi();
      if (generation !== bootGeneration.current) return;
      if (!installationPreparation.connect(connection, connection.mode === 'native')) {
        throw installationPreparation.reconnectionError() ?? { code: 'installation_document_unavailable' };
      }
      setApi(connection);
      // This fixed native Status has its own qualification gate. Passive
      // appInfo/catalogue success never enables tool execution.
      void artifactInspection.connect(connection);
      void offlinePreflight.connect(connection); void localStore.connect(connection); void localStorePrepare.connect(connection); void localStoreExecute.connect(connection); void localStoreReconcile.connect(connection); void localHistory.connect(connection).then(localHistory.syncProject);
      void androidBuild.connect(connection);
      void toolAcquisition.connect(connection.toolAcquisition ?? null);
      void appleProvisioning.connect(connection.appleProvisioning ?? null);
      void projectRecovery.connect(connection);
      void iosArchive.connect(connection);
      void diagnostics.connect(connection);
      void releaseEvidence.connect(connection);
      const port: GitHubConnectionObservationPort = {
        mode: connection.mode, subscribe: connection.subscribeGitHubConnection, status: connection.githubConnectionStatus,
        refresh: connection.refreshGitHubConnection, disconnect: connection.disconnectGitHubConnection,
      };
      connectionPortRef.current = port;
      connectionHandoffRef.current = connection.mode === 'native' ? { port, submit: connection.connectGitHubToken } : null;
      githubGhApiRef.current = connection.mode === 'native' ? connection.githubGhEntry ?? null : null;
      githubDeviceApiRef.current = connection.mode === 'native' ? connection.githubDevice ?? null : null;
      // No account discovery or Connect on attach. Availability/status remains
      // an explicit read; failed rebind retains old original controls.
      githubGhEntry.attach(githubGhApiRef.current, port);
      githubDevice.attach(githubDeviceApiRef.current, port);
      // Fixed read-only Status may expose an unavailable native gate. Working
      // passive appInfo is neither credential admission nor TLS qualification.
      void githubConnection.attach(port);
      void githubRemoteSetup.connect(connection); void githubPublication.connect(connection);
      repositoryCreate.connect(connection.githubRepositoryCreate ?? null);
      githubActivity.connect(connection.githubActivity ?? null);
      githubPullRequest.connect(connection.githubPullRequest ?? null); githubActionsRetry.connect(connection.githubActionsRetry ?? null); githubPlayCleanup.connect(connection.githubPlayCleanup ?? null);
      void githubPreflight.connect(connection);
      void githubRelease.connect(connection);
      void githubHistory.connect(connection);
      const appInfo = await connection.appInfo();
      if (generation !== bootGeneration.current) return;
      workspaceDiagnostics().setPhase(appInfo?.runtime?.state === 'available' ? 'runtime-available' : 'runtime-unavailable');
      pathService.current = { api: connection, info: appInfo }; syncGitReadRef.current();
      cliService.current = pathService.current;
      connectIdentity(pathService.current);
      cliReadAccessControllerRef.current?.syncContext();
      setInfo(appInfo);
      githubSetup.setConnection(connection, appInfo);
      environment.setConnection(connection, appInfo);
      releaseVersion.setConnection(connection, appInfo);
      releaseInputs.setConnection(connection, appInfo);
      metadataText.setConnection(connection, appInfo);
      if (connection.mode === 'preview' || methodReason(appInfo, 'catalog', connection.mode) === null) {
        try {
          const result = await connection.catalog();
          if (generation === bootGeneration.current) {
            if (!githubSetup.admitHelp(result.githubSetup)) throw githubSetupError({ code: 'GitHubSetupHelpUnavailable' });
            releaseInputs.setCatalog(result);
            setCatalog(result);
            metadataText.setHelp(result.metadataText);
            versionEdit.setHelp(result.releaseVersionEdit);
            if (helpGeneration === connectionHelpGeneration.current) {
              githubConnection.setHelp(result.githubConnection); syncConnectionContext();
            }
          }
        } catch (error) {
          if (generation === bootGeneration.current) { releaseInputs.setCatalog(null); setCatalog(null); githubSetup.helpUnavailable(); metadataText.setHelp(null); versionEdit.setHelp(null); setCatalogError(apiError(error)); }
        }
      } else {
        releaseInputs.setCatalog(null);
        setCatalog(null);
        githubSetup.helpUnavailable();
        metadataText.setHelp(null); versionEdit.setHelp(null);
      }
    } catch (error) {
      if (generation === bootGeneration.current) {
        retireIdentity();
        appleProvisioning.beginConnection();
        pathService.current = { api: null, info: null }; syncGitReadRef.current();
        identityRef.current?.ui.sync();
        cliReadAccessControllerRef.current?.invalidateContext();
        cliReadAccessControllerRef.current?.syncContext();
        githubGhEntry.beforeContextIntent(); githubDevice.beforeContextIntent();
        connectionHandoffRef.current = null; connectionPortRef.current = null; githubGhApiRef.current = null; githubDeviceApiRef.current = null;
        githubGhEntry.attach(null, null); githubDevice.attach(null, null);
        githubConnection.setHelp(null); githubConnection.setContext(null); void githubConnection.attach(null); void githubRemoteSetup.connect(null); void githubPublication.connect(null); repositoryCreate.connect(null); githubActivity.connect(null); githubPullRequest.connect(null); githubActionsRetry.connect(null); githubPlayCleanup.connect(null); void githubPreflight.connect(null); void githubRelease.connect(null); void githubHistory.connect(null);
        setInfo(null); setCatalog(null); versionEdit.setHelp(null); githubSetup.connectionUnavailable(); environment.connectionUnavailable(); releaseVersion.connectionUnavailable(); releaseInputs.connectionUnavailable(); setBootError(apiError(error));
      }
    } finally {
      passivePending.current -= 1; setPassivePending(passivePending.current);
      if (generation === bootGeneration.current) { bootstrapPending.current = false; setLoading(false); externalObserverRef.current?.syncContext(); identityRef.current?.ui.sync(); githubGhEntry.syncContext(); githubDevice.syncContext(); }
    }
  }, [installationPreparation, githubPlayCleanup, playCleanupBusy, githubActionsRetry, actionsRetryBusy, githubPullRequest, pullRequestBusy, githubActivity, activityBusy, repositoryCreate, repositoryCreateBusy, versionEnrollmentBusy, gitBusy, githubSetup, githubConnection, githubGhEntry, githubDevice, githubGhBusy, githubRemoteSetup, githubPublication, githubPreflight, githubRelease, githubHistory, environment, releaseVersion, releaseInputs, diagnostics, releaseEvidence, artifactInspection, artifactBusy, offlinePreflight, localStore, localStorePrepare, localStoreExecute, localStoreReconcile, localHistory, appleProvisioning, appleProvisioningBusy, androidBuild, toolAcquisition, toolPreparationBusy, projectRecovery, iosArchive, androidBusy, recoveryBusy, iosBusy, savedCommandBusy, metadataText, metadataImages, versionEdit, syncConnectionContext, retirePathPicker, identityBusy, retireIdentity, connectIdentity]);

  // Before bootstrap: retire consent on the actual saved/key projection, and
  // keep the view responsive to peer-owner changes without renewing an intent.
  useEffect(() => {
    const a = assetSession.subscribe(appleProvisioning.syncProject), b = releaseVersion.subscribe(appleProvisioning.syncProject);
    appleProvisioning.syncProject(); return () => { a(); b(); };
  }, [assetSession, releaseVersion, appleProvisioning]);
  useEffect(() => appleProvisioning.syncProject(), [appleProvisioning, appleOtherReason]);
  useEffect(() => appleProvisioning.setVisible(page === 'dashboard'), [appleProvisioning, page]);

  // Only comparison invalidation. Changed catalogue/source/registration DATA
  // retires reviews; these projections cannot authorize acquisition.
  useEffect(() => {
    const changed = () => toolAcquisition.syncProject();
    const off = androidBuild.subscribe(changed); changed(); return off;
  }, [androidBuild, toolAcquisition]);
  // Subscribe before bootstrap. A version read/replacement retires consent
  // synchronously, before React publishes another frame of the review.
  useEffect(() => releaseVersion.subscribe(() => androidBuild.syncReleaseVersion()), [releaseVersion, androidBuild]);
  useEffect(() => {
    // Original connection intent/pins, not every status timestamp. This retires
    // a UI review on account/repository/session ABA before another handoff.
    const key = () => {
      const c = githubConnection.getSnapshot(), s = c.status;
      return JSON.stringify([c.context, c.busy, c.blocked, c.uncertain, c.retirementPending,
        s?.session?.id, s?.session?.state, s?.account.state, s?.account.value?.id,
        s?.repository.state, s?.repository.value?.id]);
    };
    let original = key();
    return githubConnection.subscribe(() => {
      const next = key();
      if (next !== original) { original = next; versionEnrollment.beforeContextIntent(); versionReserve.beforeContextIntent(); }
      versionEnrollment.syncContext(); versionReserve.syncContext();
    });
  }, [githubConnection, versionEnrollment, versionReserve]);
  // Fresh reads, changed assignments and observation retirement invalidate UI
  // consent synchronously. They do not cancel/drop an already retained native
  // reservation or the consume-once handoff now owned by the version editor.
  useEffect(() => {
    const retire = () => { versionReserve.beforeContextIntent(); versionReserve.syncContext(); };
    const a = releaseVersion.subscribe(retire), b = assetSession.subscribe(retire), c = localStore.subscribe(retire);
    return () => { a(); b(); c(); };
  }, [releaseVersion, assetSession, localStore, versionReserve]);
  useEffect(() => githubConnection.subscribe(repositoryCreate.syncContext), [githubConnection, repositoryCreate]);
  useEffect(() => githubConnection.subscribe(githubActivity.syncContext), [githubConnection, githubActivity]);
  useEffect(() => githubConnection.subscribe(githubPullRequest.syncContext), [githubConnection, githubPullRequest]);
  useEffect(() => githubConnection.subscribe(githubActionsRetry.syncContext), [githubConnection, githubActionsRetry]);
  useEffect(() => githubConnection.subscribe(githubPlayCleanup.syncContext), [githubConnection, githubPlayCleanup]);
  useEffect(() => githubConnection.subscribe(githubPublication.syncContext), [githubConnection, githubPublication]);
  useEffect(() => releaseVersion.subscribe(githubPublication.syncCounterSource), [releaseVersion, githubPublication]);
  useEffect(() => githubConnection.subscribe(githubRemoteSetup.syncContext), [githubConnection, githubRemoteSetup]);
  useEffect(() => githubConnection.subscribe(githubPreflight.syncContext), [githubConnection, githubPreflight]);
  useEffect(() => githubConnection.subscribe(githubHistory.syncContext), [githubConnection, githubHistory]);
  useEffect(() => releaseVersion.subscribe(() => iosArchive.syncReleaseVersion()), [releaseVersion, iosArchive]);
  // Exact assignment/context changes retire signed consent before a new render;
  // idle retained records remain available to the existing native borrower.
  useEffect(() => {
    const unsubscribe = assetSession.subscribe(githubRemoteSetup.syncAssetSession);
    githubRemoteSetup.syncAssetSession();
    return unsubscribe;
  }, [assetSession, githubRemoteSetup]);
  useEffect(() => assetSession.subscribe(() => iosArchive.syncAssetSession()), [assetSession, iosArchive]);
  useEffect(() => assetSession.subscribe(() => androidBuild.syncAssetSession()), [assetSession, androidBuild]);
  useEffect(() => {
    let scope = JSON.stringify(assetSession.getSnapshot().scope);
    return assetSession.subscribe(() => {
      const next = JSON.stringify(assetSession.getSnapshot().scope);
      if (scope !== next) { scope = next; retireIdentity(); }
    });
  }, [assetSession, retireIdentity]);
  // Subscribe before bootstrap; a generic asset-only event must recheck the
  // same held selection even when no further image status event will arrive.
  useEffect(() => {
    const unsubscribe = assetSession.subscribe(metadataImages.syncAssetSession);
    metadataImages.syncAssetSession();
    return unsubscribe;
  }, [assetSession, metadataImages]);
  useEffect(() => githubConnection.subscribe(githubRelease.syncContext), [githubConnection, githubRelease]);

  useEffect(() => {
    void bootstrap();
    return () => { githubGhEntry.beforeContextIntent(); githubDevice.beforeContextIntent(); githubGhApiRef.current = null; githubDeviceApiRef.current = null; retireIdentity(); externalObserverRef.current?.beforeWorkspaceAction(); bootGeneration.current += 1; pathService.current = { api: null, info: null }; syncGitReadRef.current(); retirePathPicker(); connectionHelpGeneration.current = {}; githubConnection.setHelp(null); releaseInputs.connectionUnavailable(); };
  }, [bootstrap]);

  useEffect(() => { if (api) void configEdit.connect(api); }, [api, configEdit]);
  useEffect(() => () => configEdit.dispose(), [configEdit]);
  useEffect(() => () => cliReadAccess.dispose(), [cliReadAccess]);
  useEffect(() => () => versionEnrollment.dispose(), [versionEnrollment]);
  useEffect(() => () => versionReserve.dispose(), [versionReserve]);
  useEffect(() => () => { identityRef.current?.ui.dispose(); identityRef.current?.native.dispose(); }, []);
  useEffect(() => () => githubSetup.dispose(), [githubSetup]);
  useEffect(() => () => environment.dispose(), [environment]);
  useEffect(() => () => installationPreparation.dispose(), [installationPreparation]);
  useEffect(() => () => releaseVersion.dispose(), [releaseVersion]);
  useEffect(() => () => releaseInputs.dispose(), [releaseInputs]);
  useEffect(() => () => diagnostics.dispose(), [diagnostics]);
  useEffect(() => () => artifactInspection.dispose(), [artifactInspection]);
  useEffect(() => () => offlinePreflight.dispose(), [offlinePreflight]);
  useEffect(() => () => toolAcquisition.dispose(), [toolAcquisition]);
  useEffect(() => () => localStore.dispose(), [localStore]);
  useEffect(() => () => appleProvisioning.dispose(), [appleProvisioning]);
  useEffect(() => () => localStorePrepare.dispose(), [localStorePrepare]);
  useEffect(() => () => localStoreExecute.dispose(), [localStoreExecute]);
  useEffect(() => {
    const a=assetSession.subscribe(localStoreExecute.syncProject),b=androidBuild.subscribe(localStoreExecute.syncProject),c=localHistory.subscribe(localStoreExecute.syncProject),d=releaseVersion.subscribe(localStoreExecute.syncProject);
    localStoreExecute.syncProject();return()=>{a();b();c();d();};
  },[assetSession,androidBuild,localHistory,releaseVersion,localStoreExecute]);
  useEffect(() => () => localStoreReconcile.dispose(), [localStoreReconcile]);
  useEffect(() => {
    const a=assetSession.subscribe(localStoreReconcile.syncProject),b=androidBuild.subscribe(localStoreReconcile.syncProject),c=localHistory.subscribe(localStoreReconcile.syncProject),d=releaseVersion.subscribe(localStoreReconcile.syncProject);
    localStoreReconcile.syncProject();return()=>{a();b();c();d();};
  },[assetSession,androidBuild,localHistory,releaseVersion,localStoreReconcile]);
  useEffect(() => {
    const a=assetSession.subscribe(localStorePrepare.syncProject),b=releaseVersion.subscribe(localStorePrepare.syncProject),c=localHistory.subscribe(localStorePrepare.syncProject);
    localStorePrepare.syncProject();return()=>{a();b();c();};
  },[assetSession,releaseVersion,localHistory,localStorePrepare]);
  useEffect(() => () => localHistory.dispose(), [localHistory]);
  useEffect(() => {const a=assetSession.subscribe(localStore.syncProject), b=releaseVersion.subscribe(localStore.syncProject);localStore.syncProject(); localStorePrepare.syncProject();return()=>{a();b();};},[assetSession,releaseVersion,localStore]);
  useEffect(() => () => androidBuild.dispose(), [androidBuild]);
  useEffect(() => () => projectRecovery.dispose(), [projectRecovery]);
  useEffect(() => () => iosArchive.dispose(), [iosArchive]);
  useEffect(() => () => releaseEvidence.dispose(), [releaseEvidence]);
  useEffect(() => () => githubGhEntry.dispose(), [githubGhEntry]);
  useEffect(() => () => githubDevice.dispose(), [githubDevice]);
  useEffect(() => () => githubConnection.dispose(), [githubConnection]);
  useEffect(() => () => githubPublication.dispose(), [githubPublication]);
  useEffect(() => () => repositoryCreate.dispose(), [repositoryCreate]);
  useEffect(() => () => githubActivity.dispose(), [githubActivity]);
  useEffect(() => () => githubPullRequest.dispose(), [githubPullRequest]);
  useEffect(() => () => githubActionsRetry.dispose(), [githubActionsRetry]);
  useEffect(() => () => githubPlayCleanup.dispose(), [githubPlayCleanup]);
  useEffect(() => () => githubRemoteSetup.dispose(), [githubRemoteSetup]);
  useEffect(() => () => githubPreflight.dispose(), [githubPreflight]);
  useEffect(() => () => githubRelease.dispose(), [githubRelease]);
  useEffect(() => () => githubHistory.dispose(), [githubHistory]);
  useEffect(() => { if(api)void initialization.connect(api); },[api,initialization]);
  useEffect(() => ()=>initialization.dispose(),[initialization]);
  useEffect(() => { if (api) void workflowEdit.connect(api); }, [api, workflowEdit]);
  useEffect(() => () => workflowEdit.dispose(), [workflowEdit]);
  useEffect(() => { if (api) void metadataText.connect(api); }, [api, metadataText]);
  useEffect(() => () => metadataText.dispose(), [metadataText]);
  useEffect(() => { if (api) void metadataImages.connect(metadataImagesApi(api.mode)); }, [api, metadataImages]);
  useEffect(() => () => metadataImages.dispose(), [metadataImages]);
  useEffect(() => { if (api) void versionEdit.connect(api); }, [api, versionEdit]);
  useEffect(() => () => versionEdit.dispose(), [versionEdit]);
  useEffect(() => { if (api) void assetSession.connect(api); }, [api, assetSession]);
  useEffect(() => () => agentUploadKey.dispose(), [agentUploadKey]);
  useEffect(() => () => assetSession.dispose(), [assetSession]);

  useEffect(() => {
    const visibility = () => externalObserver.setVisible(!document.hidden);
    const focus = () => { void externalObserver.focus(); };
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('focus', focus);
    visibility();
    return () => {
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('focus', focus);
      void externalObserver.dispose();
    };
  }, [externalObserver]);
  useEffect(() => {
    const warn = (event: BeforeUnloadEvent) => {
      retireIdentity();
      externalObserverRef.current?.beforeWorkspaceAction();
      cliReadAccessControllerRef.current?.invalidateContext();
      githubGhEntryRef.current?.beforeContextIntent(); githubDeviceRef.current?.beforeContextIntent();
      void toolAcquisitionControllerRef.current?.cancel();
      void appleProvisioningControllerRef.current?.cancel();
      initializationControllerRef.current?.requestClose();
      editControllerRef.current?.shutdownIntent();
      versionEditControllerRef.current?.shutdownIntent();
      metadataControllerRef.current?.shutdownIntent();
      imageControllerRef.current?.shutdownIntent();
      githubHistoryControllerRef.current?.beforeWorkspaceAction();
      if (Object.values(workspaceRef.current.projects).some(isDirty) ||
          versionEditControllerRef.current && versionProjectDirty(versionEditControllerRef.current.getSnapshot()) || metadataControllerRef.current && metadataProjectDirty(metadataControllerRef.current.getSnapshot().entries) ||
          diagnosticsControllerRef.current && diagnosticsOwnerReason(diagnosticsControllerRef.current.getSnapshot()) || savedCommandBusy()) {
        event.preventDefault();
        event.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, []);

  const navigate = (next: Page) => {
    if (next !== page) gitLocal.beforeContextIntent();
    externalObserver.beforeWorkspaceAction();
    initialization.setVisible(next==='dashboard');
    workflowEdit.setVisible(next==='github');
    configEdit.setRecoveryVisible(next === 'settings' || next === 'metadata');
    metadataText.setVisible(next === 'metadata');
    metadataImages.setVisible(next === 'metadata');
    versionEdit.setVisible(next === 'dashboard');
    retirePathPicker();
    artifactInspection.setVisible(next === 'artifacts');
    offlinePreflight.setVisible(next === 'releases');
    localStore.setVisible(next === 'releases');
    localStorePrepare.setVisible(next === 'releases');
    localStoreExecute.setVisible(next === 'releases');
    localStoreReconcile.setVisible(next === 'releases');
    localHistory.setVisible(next === 'releases');
    appleProvisioning.setVisible(next === 'dashboard');
    androidBuild.setVisible(next === 'releases');
    androidBuild.setToolSetupVisible(next === 'environment' && environment.getSnapshot().platform === 'android' && environment.getSnapshot().operation === 'build');
    projectRecovery.setVisible(next === 'recovery');
    iosArchive.setVisible(next === 'releases');
    iosArchive.setRecoveryVisible(next === 'recovery');
    diagnostics.setVisible(next === 'environment');
    toolAcquisition.setVisible(next === 'environment' && environment.getSnapshot().platform === 'android' && environment.getSnapshot().operation === 'build');
    if (next !== 'settings') { setCliAccessReveal(0); setIdentityReveal(0); }
    if (next !== 'environment') setToolSetupReveal?.(0);
    setReleaseCheckFocus(null);
    setPage(next);
    globalThis.scrollTo?.(0, 0);
    main.current?.scrollTo?.(0, 0);
    main.current?.focus({ preventScroll: true });
    if (typeof document !== 'undefined' && main.current && document.activeElement !== main.current) {
      queueMicrotask(() => {
        if (main.current && (document.activeElement === null || document.activeElement === document.body)) {
          main.current.focus({ preventScroll: true });
        }
      });
    }
  };
  const reviewCredentialChecks = (kind: 'offline' | 'android-signing' | 'store-access') => {
    if (savedCommandBusy() || diagnosticsOwnerReason(diagnostics.getSnapshot())) return;
    // Navigation selects a review only. The existing controller still owns
    // availability, original private inputs, consent, Start and cancellation.
    if (kind === 'android-signing') androidBuild.setBuildMode('signed');
    navigate('releases');
    setReleaseCheckFocus(kind);
  };
  const refreshReason = savedCommandBusy() ?? methodReason(info, 'project.snapshot', mode);
  const validateReason = savedCommandBusy() ?? methodReason(info, 'config.validate', mode);
  const reviewReason = savedCommandBusy() ?? methodReason(info, 'config.preview', mode);
  const suggestReason = savedCommandBusy() ?? methodReason(info, 'config.suggest', mode);
  // Example loading remains an explicit preview action, never a fallback for
  // missing native project-selection DATA or a failed native picker.
  const chooseReason = loading ? 'Application capabilities are being loaded.' : choosing ? 'Finish the original project selection first.'
    : savedCommandBusy() ?? (preview ? null : projectSelectionReason(info, mode))
      ?? (initializationState.status?.capability.reason === 'shutdown' || saveState.status?.capability.reason === 'shutdown' || workflowState.status?.capability.reason === 'shutdown'
        || metadataImagesState.selectionStatus?.capability.reason === 'shutdown' || metadataImagesState.editStatus?.capability.reason === 'shutdown'
        || metadataState.edit.status?.capability.reason === 'shutdown' || versionEditState.edit.status?.capability.reason === 'shutdown' || diagnosticsState.status?.capability.reason === 'shutdown'
        ? 'The application is shutting down.' : null);
  const chooseDisabled = chooseReason !== null;

  function snapshotIntentBatch(projectId: string) {
    retireIdentity();
    externalObserverRef.current?.beforeWorkspaceAction();
    githubHistory.beforeWorkspaceAction();
    initialization.snapshotIntent();
    workflowEdit.selectionIntent();
    configEdit.snapshotIntent(projectId);
    metadataImages.snapshotIntent(projectId);
    versionEdit.snapshotIntent(projectId);
    metadataText.snapshotIntent(projectId);
    retirePathPicker();
    artifactInspection.snapshotIntent(projectId);
    toolAcquisition.snapshotIntent(projectId);
    offlinePreflight.snapshotIntent(projectId); localStore.snapshotIntent(); localStorePrepare.snapshotIntent(); localStoreExecute.snapshotIntent(); localStoreReconcile.snapshotIntent(); localHistory.snapshotIntent(); appleProvisioning.snapshotIntent();
    androidBuild.snapshotIntent(projectId);
    projectRecovery.snapshotIntent(projectId);
    iosArchive.snapshotIntent(projectId);
  }
  const loadSnapshot = async (projectId: string, recoveryReload = false) => {
    snapshotIntentBatch(projectId);
    if (!api || savedCommandBusy() || (refreshReason !== null && !preview)) return;
    const requestId = ++requests.current;
    passivePending.current += 1; setPassivePending(passivePending.current);
    try {
      dispatch({ type: 'snapshot-start', projectId, requestId, recoveryReload });
      const snapshot = await api.snapshot(projectId);
      dispatch({ type: 'snapshot-done', projectId, requestId, snapshot, observedAt: Date.now() });
      externalObserver.dismissNotice();
    } catch (error) {
      dispatch({ type: 'snapshot-failed', projectId, requestId, error: apiError(error) });
    } finally { passivePending.current -= 1; setPassivePending(passivePending.current); }
  };

  const chooseProject = async () => {
    externalObserver.beforeWorkspaceAction();
    githubHistory.beforeWorkspaceAction();
    initialization.selectionIntent();
    workflowEdit.selectionIntent();
    configEdit.selectionIntent();
    metadataImages.selectionIntent();
    versionEdit.selectionIntent();
    retirePathPicker();
    artifactInspection.selectionIntent();
    toolAcquisition.selectionIntent();
    offlinePreflight.selectionIntent(); localStore.selectionIntent(); localStorePrepare.selectionIntent(); localStoreExecute.selectionIntent(); localStoreReconcile.selectionIntent(); localHistory.selectionIntent(); appleProvisioning.selectionIntent();
    androidBuild.selectionIntent();
    projectRecovery.selectionIntent();
    iosArchive.selectionIntent();
    if (!api || savedCommandBusy() || chooseDisabled || connectionPicking.current) return;
    // Admission of the native picker retires the original GitHub context even
    // if selection later cancels/fails. Do not wait for a successful folder.
    connectionPicking.current = true; advanceConnectionContext(); githubConnection.setContext(null);
    metadataImages.setSelectionPending(true);
    releaseVersion.setSelectionPending(true);
    releaseInputs.setSelectionPending(true);
    diagnostics.setSelectionPending(true);
    artifactInspection.setSelectionPending(true);
    toolAcquisition.setSelectionPending(true);
    offlinePreflight.setSelectionPending(true); localStore.setSelectionPending(true); localStorePrepare.setSelectionPending(true); localStoreExecute.setSelectionPending(true); localStoreReconcile.setSelectionPending(true); localHistory.setSelectionPending(true); appleProvisioning.setSelectionPending(true);
    androidBuild.setSelectionPending(true);
    projectRecovery.setSelectionPending(true);
    iosArchive.setSelectionPending(true);
    metadataText.setSelectionPending(true);
    versionEdit.setSelectionPending(true);
    retireIdentity();
    setChoosing(true);
    setChooseError(null);
    try {
      const project = await api.chooseProject();
      if (!project) return;
      const alreadyLoaded = workspaceRef.current.projects[project.id]?.snapshot;
      dispatch({ type: 'select', project });
      if (!alreadyLoaded) await loadSnapshot(project.id);
    } catch (error) { setChooseError(apiError(error)); }
    finally { connectionPicking.current = false; identityRef.current?.ui.sync(); setChoosing(false); syncConnectionContext(); releaseVersion.setSelectionPending(false); releaseInputs.setSelectionPending(false); metadataText.setSelectionPending(false); metadataImages.setSelectionPending(false); versionEdit.setSelectionPending(false); diagnostics.setSelectionPending(false); artifactInspection.setSelectionPending(false); toolAcquisition.setSelectionPending(false); offlinePreflight.setSelectionPending(false); localStore.setSelectionPending(false); localStorePrepare.setSelectionPending(false); localStoreExecute.setSelectionPending(false); localStoreReconcile.setSelectionPending(false); localHistory.setSelectionPending(false); appleProvisioning.setSelectionPending(false); androidBuild.setSelectionPending(false); projectRecovery.setSelectionPending(false); iosArchive.setSelectionPending(false); }
  };

  const changeApplicationRepository = (value: string) => {
    if (versionEnrollmentBusy()) return;
    githubGhEntry.beforeContextIntent(); githubDevice.beforeContextIntent();
    retireIdentity();
    if (value === applicationRepositoryRef.current) return;
    externalObserver.beforeWorkspaceAction();
    advanceConnectionContext(); applicationRepositoryRef.current = value;
    // Invalidate synchronously, before React can publish this input edit.
    syncConnectionContext(); setApplicationRepository(value);
  };

  const validate = async () => {
    externalObserver.beforeWorkspaceAction();
    if (!api || savedCommandBusy() || !session?.draft || validateReason !== null || session.validationRequest || session.reviewRequest) return;
    const projectId = session.project.id;
    const requestId = ++requests.current;
    const revision = session.revision;
    const baselineGeneration = session.baselineGeneration;
    const draft = structuredClone(session.draft);
    passivePending.current += 1; setPassivePending(passivePending.current);
    try {
      dispatch({ type: 'validate-start', projectId, requestId, revision, baselineGeneration });
      const result = await api.validate(draft);
      dispatch({ type: 'validate-done', projectId, requestId, result });
    } catch (error) { dispatch({ type: 'validate-failed', projectId, requestId, error: apiError(error) }); }
    finally { passivePending.current -= 1; setPassivePending(passivePending.current); }
  };

  const review = async () => {
    externalObserver.beforeWorkspaceAction();
    if (!api || savedCommandBusy() || !session?.draft || reviewReason !== null || session.reviewRequest || session.validationRequest) return;
    const projectId = session.project.id;
    const binding = { id: ++requests.current, revision: session.revision, baselineGeneration: session.baselineGeneration };
    const base = structuredClone(session.baseline);
    const draft = structuredClone(session.draft);
    passivePending.current += 1; setPassivePending(passivePending.current);
    try {
      dispatch({ type: 'review-start', projectId, binding });
      const result = await api.configPreview(base, draft);
      dispatch({ type: 'review-done', projectId, requestId: binding.id, result });
    } catch (error) { dispatch({ type: 'review-failed', projectId, requestId: binding.id, error: apiError(error) }); }
    finally { passivePending.current -= 1; setPassivePending(passivePending.current); }
  };

  const suggest = async () => {
    externalObserver.beforeWorkspaceAction();
    if (!api || savedCommandBusy() || !session || session.draft !== null || suggestReason !== null || session.suggestionRequest || session.snapshotRequest) return;
    const projectId = session.project.id;
    const projection = suggestionHints(session.snapshot?.discovery.hints ?? null);
    const binding = {
      id: ++requests.current, revision: session.revision, baselineGeneration: session.baselineGeneration,
      observationGeneration: session.observationGeneration, observedHints: session.snapshot !== null,
      partial: session.snapshot?.discovery.partial ?? false, omittedStrings: projection.omittedStrings,
    };
    passivePending.current += 1; setPassivePending(passivePending.current);
    try {
      dispatch({ type: 'suggest-start', projectId, binding });
      const result = await api.suggestConfig(projection.hints);
      dispatch({ type: 'suggest-done', projectId, requestId: binding.id, result });
    } catch (error) { dispatch({ type: 'suggest-failed', projectId, requestId: binding.id, error: apiError(error) }); }
    finally { passivePending.current -= 1; setPassivePending(passivePending.current); }
  };

  const edit = (path: string, value: JsonValue | undefined) => {
    if (session) dispatch({ type: 'edit', projectId: session.project.id, path, value });
  };

  const projectPathStartReason = (): string | null => {
    const owner = projectPathOwnerReason(pathPickerRef.current); if (owner) return owner;
    if (bootstrapPending.current) return 'Application capabilities are being loaded. Text entry remains available.';
    const service = pathService.current;
    return projectPathAvailabilityReason(service.info, service.api?.mode ?? 'unavailable')
      ?? savedCommandBusy() ?? savedCommandPrerequisiteReason();
  };
  const chooseProjectPath = async (field: ProjectPathField) => {
    const service = pathService.current;
    // A queued click from an older editor cannot select into a different view.
    if (!session || workspaceRef.current.selectedId !== session.project.id || workspaceRef.current.projects[session.project.id] !== session) return;
    if (!service.api || projectPathStartReason() !== null || !catalog?.fields.some((entry) => entry.path === field && entry.input === 'text')) return;
    const next = beginProjectPath(pathPickerRef.current, workspaceRef.current, field, service);
    if (next === pathPickerRef.current || !next.pending) return;
    const binding = next.pending;
    publishPathPicker(next);
    const finish = (outcome: { reply: unknown } | { error: unknown }) => {
      const completion = finishProjectPath(pathPickerRef.current, binding, workspaceRef.current, pathService.current, outcome);
      // Consume once before ordinary onEdit dispatch, never auto-save, replace a
      // baseline, switch projects or unset the other Xcode field.
      publishPathPicker(completion.state);
      if (completion.edit) edit(completion.edit.field, completion.edit.value);
    };
    try { finish({ reply: await service.api.chooseProjectPath({ projectId: binding.projectId, field: binding.field }) }); }
    catch (error) { finish({ error }); }
  };

  const draftRetained = (projectId: string) => !!(identityBusy() && identityRef.current?.native.getState().projectId === projectId) || initialization.retainsDraft(projectId) || editRetainsDraft(configEdit.getSnapshot(), projectId) || workflowEdit.retainsDraft(projectId) || metadataRetainsDraft(metadataText.getSnapshot(), projectId) || versionRetainsDraft(versionEdit.getSnapshot(), projectId);

  const projectScriptsContext = (): ProjectScriptContext => {
    const current = workspaceRef.current, service = pathService.current;
    return { session: current.selectedId ? current.projects[current.selectedId] ?? null : null, catalog,
      service: service.api?.mode === 'native' ? service : null, epoch: identityEpoch.current, preview,
      // This is only a local draft edit: an idle connected account is not a
      // reason to disconnect, but pending/unknown owners and reviews still gate.
      reason: bootstrapPending.current ? 'Wait for the current application capabilities.' :
        projectPathOwnerReason(pathPickerRef.current) ?? savedCommandBusy() ?? savedCommandPrerequisiteReason(false, false, undefined, false, true) };
  };
  const p12FingerprintContext = (): AppleP12FingerprintContext => ({ ...projectScriptsContext(), controller: appleProvisioning });
  const useP12Fingerprint = (edit: AppleP12FingerprintEdit): boolean => {
    if (!applyAppleP12Fingerprint(edit, p12FingerprintContext, dispatch)) return false;
    navigate('settings');
    return true;
  };
  // Same live owners as Home; this view only reveals existing controls or
  // selects an exact returned history row. It cannot start a check or build.
  const rehearsalContext = (): RehearsalContext => {
    const current = workspaceRef.current, service = pathService.current;
    const selected = current.selectedId ? current.projects[current.selectedId] ?? null : null;
    return { session: selected, nativeSession: service.api?.mode === 'native' ? service : null,
      epoch: identityEpoch.current, preview: service.api?.mode === 'preview',
      readReason: (bootstrapPending.current ? 'Wait for the current application capabilities.' : savedCommandBusy() ??
        methodReason(service.info, 'project.snapshot', service.api?.mode ?? 'unavailable')) ??
        configurationOwnerReason(configEdit.getSnapshot(), selected?.project.id ?? '') ??
        workflowEdit.ownerReason(selected?.project.id ?? '') ??
        metadataOwnerReason(metadataText.getSnapshot(), selected?.project.id ?? '') ??
        (passivePending.current > 0 ? 'An original project read is still pending.' : null),
      resume: { platform: environment.getSnapshot().platform, android: androidBuild.getSnapshot(), ios: iosArchive.getSnapshot(),
        toolPreparation: toolAcquisition.getSnapshot(), diagnostics: diagnostics.getSnapshot(), credentials: assetSession.getSnapshot(),
        localChecks: offlinePreflight.getSnapshot(), androidSubmissionPending: androidBuild.hasPendingGuiSubmission(),
        iosSubmissionPending: iosArchive.hasPendingGuiSubmission(), localChecksSubmissionPending: offlinePreflight.hasPendingGuiSubmission(),
        otherOwnerReason: savedCommandBusy() },
      version: releaseVersion.getSnapshot(), history: localHistory.getSnapshot(), historyController: localHistory,
      historyReason: localHistory.prepareReason(), store: localStore.getSnapshot(), storeReason: localStore.prepareReason() };
  };
  const showRehearsalTarget = (target: RehearsalTarget) => {
    if (target === 'original-controls') { main.current?.focus({ preventScroll: true }); main.current?.scrollTo({ top: 0 }); return; }
    const ids = { 'local-checks': 'release-local-checks', 'android-build': 'release-android-build',
      'ios-build': 'release-ios-build', history: 'release-local-history', 'store-access': 'release-store-access' } as const;
    revealReleaseSection(document.getElementById(ids[target]));
  };
  const rehearsalAction = (action: RehearsalAction) => {
    if (action.kind === 'select-candidate') { selectRehearsalCandidate(action, rehearsalContext, showRehearsalTarget); return; }
    if (action.kind === 'show') { showRehearsalTarget(action.target); return; }
    const next = action.action;
    if (next.kind === 'navigate') { navigate(next.page); return; }
    if (next.kind === 'open-build-tools') {
      environment.setContext(next.platform, 'build'); diagnostics.setContext(next.platform, 'build'); navigate('environment'); return;
    }
    if (next.kind === 'show-original-controls') { showRehearsalTarget('original-controls'); return; }
    // Refresh/Choose/Read remain separate explicit Home actions, never effects
    // of this walkthrough's navigation.
    navigate('dashboard');
  };
  const showMetadataProject = (projectId: string, key?: string) => {
    dispatch({ type: 'switch', projectId });
    if (key) metadataText.selectContext(key);
    navigate('metadata');
  };
  const showVersionProject = (projectId: string) => {
    if (connectionPicking.current || !Object.hasOwn(workspaceRef.current.projects, projectId) ||
        workspaceRef.current.projects[projectId]?.project.id !== projectId) return;
    if (workspaceRef.current.selectedId !== projectId) dispatch({ type: 'switch', projectId });
    navigate('dashboard');
  };
  const showRetainedEditProject = (attention: RetainedEditAttention) => {
    const projects = workspaceRef.current.projects;
    if (connectionPicking.current || !Object.hasOwn(projects, attention.projectId) ||
        projects[attention.projectId]?.project.id !== attention.projectId) return;
    // Preserve ordinary context retirement and drafts. This does not recover an
    // edit, reload its original outcome, or infer a public-text locale.
    if (workspaceRef.current.selectedId !== attention.projectId) dispatch({ type: 'switch', projectId: attention.projectId });
    navigate(attention.page);
  };

  const identityInput = savedIdentityInput(session, session ? identityInputs.current.get(session.project.id) : undefined);
  const retainedIdentityText = session ? identityTexts.current.get(session.project.id) ?? '' : '';
  const identityAttention = identityBusy() !== null || !!identityUi?.session && (identityUi.tone === 'danger' || identityUi.tone === 'warning');
  const changeIdentityInput = (next: IdentityInput) => {
    if (!session || workspaceRef.current.selectedId !== session.project.id || next.target.length > 255) return;
    retireIdentity(); identityInputs.current.set(session.project.id, next);
    identityRef.current?.ui.sync(); updateIdentityInputs((value) => value + 1);
  };
  const identityTargetHints = iosAppTargetHints(session);
  const currentIdentityTargetChoice = (): IosTargetChoiceContext => {
    const w = workspaceRef.current, selected = w.selectedId ? w.projects[w.selectedId] ?? null : null;
    const binding = identityRef.current, service = pathService.current;
    return { session: selected, service, binding, epoch: identityEpoch.current,
      platform: savedIdentityInput(selected, selected ? identityInputs.current.get(selected.project.id) : undefined).platform,
      blocked: service.api?.mode !== 'native' || !binding || binding.service !== service || !!binding.proposal ||
        connectionPicking.current || bootstrapPending.current || identityBusy() !== null || identityAdmission.current() !== null };
  };
  // Pin the rendered saved observation, not whichever project a late click sees.
  const shownIdentityTargetChoice = { ...currentIdentityTargetChoice(), session, platform: identityInput.platform };
  const chooseIdentityTarget = (name: string) => copyIosAppTarget(identityTargetHints, shownIdentityTargetChoice, name,
    currentIdentityTargetChoice, retireIdentity, (target) => {
      if (!session) return;
      identityInputs.current.set(session.project.id, { platform: 'ios', target });
      identityRef.current?.ui.sync(); updateIdentityInputs(value => value + 1);
    });
  const keepIdentityText = (text: string) => {
    const current = identityRef.current?.ui.getSnapshot().context;
    if (current?.projectId && text.length <= 255 && Object.hasOwn(workspaceRef.current.projects, current.projectId))
      identityTexts.current.set(current.projectId, text);
  };
  const showIdentity = () => {
    const original = identityRef.current?.native.getState().projectId;
    if (original && Object.hasOwn(workspaceRef.current.projects, original) && workspaceRef.current.selectedId !== original)
      dispatch({ type: 'switch', projectId: original });
    setIdentityReveal((value) => value + 1); navigate('settings');
  };

  // Command-line permissions live on the Automation page. Any retained or
  // uncertain grant is surfaced on every other page until it is resolved.
  const automationAttention = agentLocalHistory.ownerReason() ?? agentStoreReason;

  const sessionBadgeTone: 'warning' | 'neutral' = preview || appleProvisioningState.issue !== null || toolAcquisitionState.issue !== null || artifactInspectionState.nativeBlocked || initializationState.nativeBlocked || metadataImagesState.nativeBlocked || metadataImagesState.integrityFailed || metadataImagesState.generationLost || metadataImagesState.selectionIssue || metadataImagesState.editIssue || saveState.nativeBlocked || workflowState.nativeBlocked || metadataState.edit.nativeBlocked || versionEditState.edit.nativeBlocked || diagnosticsState.nativeBlocked || localHistoryState.blocked || localStoreState.blocked || localStorePrepareState.blocked || localStoreExecuteState.blocked || localStoreReconcileState.blocked || offlinePreflightState.nativeBlocked || androidBuildState.nativeBlocked || projectRecoveryState.nativeBlocked || iosArchiveState.nativeBlocked ? 'warning' : 'neutral';
  const sessionBadgeLabel = preview ? 'Browser preview' : initializationState.status?.active ? 'Project setup in progress' : recoveryBusy() ? 'Recovery in progress' : androidBusy() ? 'Android build in progress' : iosBusy() ? 'iOS build in progress' : artifactBusy() ? 'Build files in progress' : localHistoryBusy() ? 'Release history in progress' : storeBusy() ? 'Store operation in progress' : preflightBusy() ? 'Local checks in progress' : toolPreparationBusy() ? 'Tool preparation in progress' : diagnosticsState.status?.active ? 'Build tools in progress' : saveState.status?.active ? 'Project settings task in progress' : workflowState.status?.active ? 'GitHub files task in progress' : metadataImagesOwnerReason(metadataImagesState) ? 'Store images in progress' : metadataState.edit.status?.active ? 'Store listing task in progress' : versionEditState.edit.status?.active ? 'Version task in progress' : localEditingLabel;
  const engineState = loading ? 'loading' : bootError ? 'error' : preview ? 'preview' : info?.runtime.state ?? 'unknown';
  const engineLabel = loading ? 'Connecting' : bootError ? 'Service offline' : preview ? 'Example data only'
    : info?.runtime.state === 'available' ? info.runtime.mode === 'bundled' ? 'Bundled engine ready' : 'Development engine ready'
      : info?.runtime.state === 'disabled' ? 'Engine disabled' : info ? 'Engine unavailable' : 'Engine not checked';
  const engineDetail = preview ? 'Browser preview uses example data. Project files, credentials and release operations are unavailable.'
    : bootError ? bootError.message
      : info?.runtime.reason ?? (info?.runtime.state === 'available' ? 'Local engine connected. No browser fallback or mock engine is enabled.' : 'A trusted packaged runtime has not been supplied.');
  const savedConfigData = session?.snapshot?.config.data ?? null;
  const configuredAndroidId = textValue(getValue(savedConfigData, 'android.applicationId'), '');
  const configuredIosId = textValue(getValue(savedConfigData, 'ios.bundleId'), '');
  const configuredIosAppStoreAppId = textValue(getValue(savedConfigData, 'ios.appStoreAppId'), '');
  const setupReadinessReason = (loading ? 'Capabilities are loading.' : refreshReason) ?? configurationOwnerReason(saveState, session?.project.id ?? '') ??
    workflowEdit.ownerReason(session?.project.id ?? '') ?? metadataOwnerReason(metadataState, session?.project.id ?? '') ??
    (passivePending.current > 0 ? 'An original project read is still pending.' : null);
  const prepareConfigSave = () => {
    if (!session) return;
    dispatch({ type: 'config-save-intent', projectId: session.project.id });
    releaseInputs.saveIntent();
    releaseVersion.saveIntent();
    if (workspaceRef.current.selectedId === session.project.id) configEdit.start(session.project.id);
  };
  const applyConfigSave = (binding: Parameters<ConfigEditController['apply']>[0]) => {
    const projectId = configEdit.getSnapshot().attempt?.binding.projectId;
    if (projectId) dispatch({ type: 'config-save-intent', projectId });
    releaseInputs.saveIntent();
    releaseVersion.saveIntent();
    return configEdit.apply(binding);
  };
  const reloadConfigRecovery = (projectId: string) => {
    if (!configEdit.getSnapshot().status?.active && !configEdit.getSnapshot().nativeBlocked) void loadSnapshot(projectId, true);
  };
  const readReleaseVersion = () => {
    externalObserver.beforeWorkspaceAction();
    artifactInspection.versionIntent();
    androidBuild.versionIntent();
    iosArchive.versionIntent();
    toolAcquisition.versionIntent();
    appleProvisioning.versionIntent();
    githubPublication.versionIntent();
    return releaseVersion.read();
  };
  const readReleaseVersionForBuild = () => {
    externalObserver.beforeWorkspaceAction();
    toolAcquisition.versionIntent();
    appleProvisioning.versionIntent();
    githubPublication.versionIntent();
    void releaseVersion.read();
  };
  const readUpdatedVersionFromNotice = () => {
    navigate('dashboard');
    externalObserver.beforeWorkspaceAction();
    toolAcquisition.versionIntent();
    appleProvisioning.versionIntent();
    githubPublication.versionIntent();
    void releaseVersion.read();
  };
  const openAppleSigningCredentials = () => {
    if (appleProvisioning.ownerReason()) return;
    appleProvisioning.beforeWorkspaceAction();
    assetSession.setScope({ executionMode: 'local', platform: 'ios', stage: 'candidate', purpose: 'provisioning' });
    navigate('credentials');
  };
  const openAgentIdentityProposal = (proposal: AgentIdentityProposal) => {
    if (session?.project.id !== proposal.runtimeId) return;
    connectIdentity(pathService.current, proposal);
    if (identityRef.current?.proposal === proposal) {
      navigate('settings');
      setIdentityReveal((n) => n + 1);
    }
  };
  const returnToLocalIdentityDraft = () => connectIdentity(pathService.current, null);
  const identityConnectedToCurrentService = Boolean(identityBinding && identityBinding.service === pathService.current && mode === 'native');
  const hasNativeAgentIdentity = cliService.current.api?.mode === 'native' && Boolean(cliService.current.api.agentIdentity);
  const agentProposalAckDisabled = agentRequestPending || agentRequestWork.current.uncertain || agentPermissionBlocked() ||
    !identityPermissionChecked(agentRequestWork.current.permission, agentPermissionContext());
  const agentProposalAllowDisabled = !session || !pathService.current.api?.agentIdentity || agentRequestPending || agentPermissionBlocked() ||
    agentRequestWork.current.uncertain || !agentProposalAcknowledged || !identityPermissionAcknowledged(agentRequestWork.current.permission, agentPermissionContext());
  const agentProposalRevokeDisabled = agentRequestWork.current.revoke !== null;
  const agentProposalCheckDisabled = agentRequestPending || !pathService.current.api?.agentIdentity;
  const connectionHandoff = connectionHandoffRef.current;
  const gitRepositoryLimitReached = !gitRepository && gitRepositories.current.length >= 64;
  const appleProvisioningNeedsAttention = !!agentApplePreparation.ownerReason() || !!agentAppleProvisioning.ownerReason() || appleProvisioningState.retained || appleProvisioningState.issue !== null || appleProvisioningState.consent !== null || appleProvisioningState.result?.decision === 'registration-unconfirmed' || appleProvisioningState.profileResult?.decision === 'creation-unconfirmed' || appleProvisioningState.certificateResult?.decision === 'request-unconfirmed' || appleProvisioningState.p12Result?.decision === 'assembled' && appleProvisioningState.savedP12 === null || appleProvisioningState.p12Result?.decision === 'blocked' && appleProvisioningState.p12Result.reason === 'account-pending' || appleProvisioningState.keyResult?.decision === 'produced' && appleProvisioningState.savedKey === null || appleProvisioningState.status?.operation?.phase === 'terminal' && appleProvisioningState.status.operation.outcome !== 'complete';

  return {
    api,
    installationPreparation,
    info,
    catalog,
    loading,
    bootError,
    catalogError,
    choosing,
    chooseError,
    workspace,
    dispatch,
    applicationRepository,
    mode,
    preview,
    showIOS,
    showAndroid,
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
    githubConnection,
    connectionState,
    originalConnection,
    githubGhEntry,
    githubGhState,
    repositoryCreate,
    repositoryCreateState,
    githubActivity,
    activityState,
    githubPullRequest,
    pullRequestState,
    githubActionsRetry,
    actionsRetryState,
    agentGithubAction,
    githubPlayCleanup,
    playCleanupState,
    versionEnrollment,
    versionEnrollmentState,
    githubPublication,
    githubPublicationState,
    githubRemoteSetup,
    githubRemoteSetupState,
    githubPreflight,
    githubPreflightState,
    githubRelease,
    githubReleaseState,
    githubHistory,
    githubHistoryState,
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
    localStore,
    localStoreState,
    localHistory,
    localHistoryState,
    agentLocalHistory,
    localStorePrepare,
    localStorePrepareState,
    agentStoreAccess,
    storePreparationAccess,
    agentStoreReason,
    agentToolSetup,
    localStoreExecute,
    localStoreExecuteState,
    localStoreReconcile,
    localStoreReconcileState,
    identityBinding,
    identityState,
    identityUi,
    identityActionState,
    identityOtherReason,
    identityInput,
    retainedIdentityText,
    identityAttention,
    identityTargetHints,
    shownIdentityTargetChoice,
    agentRequests,
    agentRequestMessage,
    agentRequestPending,
    agentProposalAcknowledged,
    gitRead,
    gitReadState,
    gitRepository,
    gitLocal,
    gitLocalProjectName,
    agentGitIndex,
    agentGitCommit,
    agentGitRepository,
    agentGitRemote,
    cliReadAccess,
    cliReadState,
    cliReadNeedsAttention,
    agentLocalChecks,
    agentAndroidBuild,
    agentIOSArchive,
    externalObserver,
    externalObservation,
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
    changeApplicationRepository,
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
    rehearsalContext,
    rehearsalAction,
    showMetadataProject,
    showVersionProject,
    showRetainedEditProject,
    changeIdentityInput,
    chooseIdentityTarget,
    keepIdentityText,
    showIdentity,
    acknowledgeAgentProposals,
    agentRequestAction,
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
    playCleanupBusy,
    identityBusy,
    localHistoryBusy,
    storeBusy,
    preflightBusy,
    androidBusy,
    iosBusy,
    identityAdmission,
    setupReadinessReason,
    prepareConfigSave,
    applyConfigSave,
    reloadConfigRecovery,
    readReleaseVersion,
    readReleaseVersionForBuild,
    readUpdatedVersionFromNotice,
    openAppleSigningCredentials,
    openAgentIdentityProposal,
    returnToLocalIdentityDraft,
    identityConnectedToCurrentService,
    hasNativeAgentIdentity,
    agentProposalAckDisabled,
    agentProposalAllowDisabled,
    agentProposalRevokeDisabled,
    agentProposalCheckDisabled,
    connectionHandoff,
    gitRepositoryLimitReached,
    appleProvisioningNeedsAttention,
  };
}

export type DesktopControllers = ReturnType<typeof useDesktopControllers>;
