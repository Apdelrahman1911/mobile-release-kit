import { createAgentLocalHistoryPort } from './agentLocalHistoryProtocol.ts';
import { createStorePreparationPort } from './agentStorePreparation.ts';
import { createVersionEditAgentApi } from './serviceVersionEditProtocol.ts';
import { createAgentGithubActionPort } from './agentGithubActionAccess.ts';
import { createMetadataServiceApi } from './serviceMetadataTextProtocol.ts';
import { createAgentToolSetupPort } from './agentToolSetup.ts';
import { createConfigurationApi } from './serviceConfigurationProtocol.ts';
import { uploadKeyRequestFits, parseUploadKeyStatus, type UploadKeyCommand, type UploadKeyStatus } from './credentialUploadKey.ts';
import { STORE_RECONCILE_EVENT, encodeLocalStoreReconcileRequest, parseLocalStoreReconcileStatus, localStoreReconcileError, type StoreReconcileCommand } from './localStoreReconcileProtocol.ts';
import { STORE_EXECUTE_EVENT, encodeLocalStoreExecuteRequest, parseLocalStoreExecuteStatus, localStoreExecuteError, type StoreExecuteCommand } from './localStoreExecuteProtocol.ts';
import type { LocalStoreReconcileStatus } from './localStoreReconcileTypes.ts';
import type { LocalStoreExecuteStatus } from './localStoreExecuteTypes.ts';
import { STORE_PREPARE_EVENT, encodeLocalStorePrepareRequest, parseLocalStorePrepareStatus, localStorePrepareError, type StorePrepareCommand } from './localStorePrepareProtocol.ts';
import type { LocalStorePrepareStatus } from './localStorePrepareTypes.ts';
import { LOCAL_HISTORY_EVENT, encodeLocalHistoryRequest, parseLocalHistoryStatus, localHistoryError } from './localReleaseHistoryProtocol.ts';
import type { LocalHistoryCommand } from './localReleaseHistoryProtocol.ts';
import type { LocalHistoryStatus } from './localReleaseHistoryTypes.ts';
import { STORE_EVENT, encodeLocalStoreRequest, parseLocalStoreStatus, localStoreError } from './localStorePreflightProtocol.ts';
import type { StoreCommand } from './localStorePreflightProtocol.ts';
import type { LocalStoreStatus } from './localStorePreflightTypes.ts';
import { PUBLICATION_EVENT, publicationError, publicationRequestFits, parsePublicationStatus } from './githubPublicationProtocol.ts';
import type { PublicationCommand } from './githubPublicationProtocol.ts';
import type { PublicationStatus } from './githubPublicationTypes.ts';
import { ARTIFACT_INSPECTION_EVENT, encodeArtifactInspectionRequest, artifactInspectionError, parseArtifactInspectionStatus } from './artifactInspectionProtocol.ts';
import type { ArtifactInspectionCommand } from './artifactInspectionProtocol.ts';
import type { ArtifactInspectionStatus } from './artifactInspectionTypes.ts';
import { initializationRequestFits, parseProjectInitializationStatus, initializationError } from './projectInitializationProtocol.ts';
import { createInitializationAgentApi } from './serviceInitializationProtocol.ts';
import { createWorkflowEditAgentApi } from './serviceWorkflowEditProtocol.ts';
import type { ProjectInitializationCommand } from './projectInitializationProtocol.ts';
import type { ProjectInitializationStatus } from './projectInitializationTypes.ts';
import { installationError, installationCheckError, installationPreparationError, parseInstallationReveal, parseInstallationCancel,
  parseInstallationStatus, parseInstallationPreparationRequest, parseInstallationPreparationStatus } from './installation.ts';
import type { ApiError, AppInfo, BridgeMode, Catalog, ConfigEditStatus, ConfigPreview, ConfigSuggestion, DesktopApi, JsonObject, ProjectReference, ProjectSnapshot, SuggestionHints, ValidationResult } from './types.ts';
import { environmentError, environmentRequestFits, parseEnvironmentResult } from './environment.ts';
import { parseReleaseVersionObservation, releaseVersionError, releaseVersionRequestFits } from './releaseVersion.ts';
import { evidenceError, evidenceRequestFits, parseEvidenceStatus } from './candidateEvidence.ts';
import type { EvidenceCommand, EvidenceStatus } from './candidateEvidence.ts';
import { lifecycleEvidenceRequestFits, parseLifecycleEvidenceStatus } from './lifecycleEvidence.ts';
import type { LifecycleEvidenceCommand, LifecycleEvidenceStatus } from './lifecycleEvidence.ts';
import { ENVIRONMENT_DIAGNOSTICS_EVENT, environmentDiagnosticsError, environmentDiagnosticsRequestFits, parseEnvironmentDiagnosticsStatus } from './environmentDiagnosticsProtocol.ts';
import type { EnvironmentDiagnosticsCommand } from './environmentDiagnosticsProtocol.ts';
import type { EnvironmentDiagnosticsStatus } from './environmentDiagnosticsTypes.ts';
import { githubSetupError, githubSetupRequestFits, githubSetupResultMatches, parseCatalogGitHubSetup, parseGitHubSetupResult } from './githubSetupProtocol.ts';
import { parseCatalogCredentialGuide } from './credentialGuide.ts';
import { assetError, assetRequestFits, parseAssetStatus } from './assetSessionProtocol.ts';
import type { AssetCommand } from './assetSessionProtocol.ts';
import type { AssetStatus } from './assetSessionTypes.ts';
import { parseGitHubWorkflowEditStatus, workflowEditError, workflowEditRequestFits } from './githubWorkflowEditProtocol.ts';
import type { GitHubWorkflowEditCommand } from './githubWorkflowEditProtocol.ts';
import type { GitHubWorkflowEditStatus } from './githubWorkflowEditTypes.ts';
import { GITHUB_CONNECTION_ENTRY_AVAILABLE, GITHUB_CONNECTION_EVENT, githubConnectionError, githubConnectionRequestFits,
  parseGitHubConnectionHelp, parseGitHubConnectionStatus } from './githubConnectionProtocol.ts';
import type { GitHubConnectionStatus } from './githubConnectionTypes.ts';
import { GITHUB_REMOTE_SETUP_EVENT, githubRemoteSetupError, githubRemoteSetupRequestFits, parseGitHubRemoteSetupStatus } from './GitHubRemoteSetupProtocol.ts';
import type { GitHubRemoteSetupCommand } from './GitHubRemoteSetupProtocol.ts';
import type { GitHubRemoteSetupStatus } from './GitHubRemoteSetupTypes.ts';
import { GITHUB_PREFLIGHT_EVENT, githubPreflightError, githubPreflightRequestFits, parseGitHubPreflightStatus } from './githubPreflightProtocol.ts';
import { GITHUB_RELEASE_EVENT, githubReleaseError, githubReleaseRequestFits, parseGitHubReleaseStatus } from './githubReleaseProtocol.ts';
import type { GitHubPreflightCommand } from './githubPreflightProtocol.ts';
import type { GitHubReleaseCommand } from './githubReleaseProtocol.ts';
import type { GitHubPreflightStatus } from './githubPreflightTypes.ts';
import type { GitHubReleaseStatus } from './githubReleaseTypes.ts';
import { GITHUB_HISTORY_EVENT, githubHistoryError, githubHistoryRequestFits, parseGitHubHistoryStatus } from './githubHistoryProtocol.ts';
import type { GitHubHistoryCommand } from './githubHistoryProtocol.ts';
import type { GitHubHistoryStatus } from './githubHistoryTypes.ts';
import { metadataTextError, metadataTextRequestFits, parseMetadataTextEditStatus, parseMetadataTextGuide, parseMetadataTextObservation, parseMetadataTextValidation } from './metadataTextProtocol.ts';
import type { MetadataTextCommand } from './metadataTextProtocol.ts';
import { VERSION_EDIT_EVENT, parseVersionEditGuide, parseVersionEditStatus, versionEditError, versionEditRequestFits } from './releaseVersionEdit.ts';
import type { VersionEditCommand, VersionEditStatus } from './releaseVersionEdit.ts';
import { OFFLINE_PREFLIGHT_EVENT, encodeOfflinePreflightRequest, offlinePreflightError, parseOfflinePreflightStatus } from './offlinePreflightProtocol.ts';
import type { OfflinePreflightCommand } from './offlinePreflightProtocol.ts';
import type { OfflinePreflightStatus } from './offlinePreflightTypes.ts';
import { ANDROID_BUILD_EVENT, encodeAndroidBuildRequest, androidBuildError, parseAndroidBuildStatus } from './androidBuildProtocol.ts';
import type { AndroidBuildCommand } from './androidBuildProtocol.ts';
import type { AndroidBuildStatus } from './androidBuildTypes.ts';
import { ANDROID_CATALOG_EVENT, androidCatalogError, encodeAndroidCatalogRequest, parseAndroidToolchainCatalogStatus } from './androidToolchainCatalogProtocol.ts';
import type { AndroidCatalogCommand } from './androidToolchainCatalogProtocol.ts';
import type { AndroidToolchainCatalogStatus } from './androidToolchainCatalogTypes.ts';
import { ANDROID_TOOL_SOURCES_EVENT, androidToolSourcesError, encodeAndroidToolSourcesRequest, parseAndroidToolSourcesStatus } from './androidToolSources.ts';
import type { AndroidToolSourcesCommand, AndroidToolSourcesStatus } from './androidToolSources.ts';
import { ANDROID_TOOL_REGISTRATION_EVENT, androidToolRegistrationError, encodeAndroidToolRegistrationRequest,
  parseAndroidToolRegistrationStatus, ANDROID_TOOL_SERVICE_EVENT, androidToolServiceError,
  encodeAndroidToolServiceRequest, parseAndroidToolServiceStatus } from './androidToolRegistration.ts';
import type { AndroidToolRegistrationCommand, AndroidToolRegistrationStatus, AndroidToolServiceCommand, AndroidToolServiceStatus } from './androidToolRegistration.ts';
import { IOS_ARCHIVE_EVENT, encodeIOSArchiveRequest, iosArchiveError, parseIOSArchiveStatus } from './iosArchiveProtocol.ts';
import type { IOSArchiveCommand } from './iosArchiveProtocol.ts';
import type { IOSArchiveStatus } from './iosArchiveTypes.ts';
import { PROJECT_RECOVERY_EVENT, encodeProjectRecoveryRequest, projectRecoveryError, parseProjectRecoveryStatus } from './projectRecoveryProtocol.ts';
import type { ProjectRecoveryCommand } from './projectRecoveryProtocol.ts';
import type { ProjectRecoveryStatus } from './projectRecoveryTypes.ts';
import { parseProjectPathRequest, parseProjectPathSelection, projectPathError } from './projectPaths.ts';
import { cliReadAccessProjectIdFits, cliReadAccessRevisionFits } from './cliReadAccess.ts';
import { createProjectIdentityApi, createAgentIdentityApi } from './projectIdentityNative.ts';
import { createAgentIdentityActionApi } from './agentIdentityActions.ts';
import { createAgentLocalCheckApi } from './agentLocalChecks.ts';
import { createAgentAndroidBuildApi } from './agentAndroidBuild.ts';
import { createGitIndexApi } from './service_git_permission.ts';
import { createGitCommitApi } from './service_git_commit_permission.ts';
import { createGitRepositoryPermissionApi } from './service_git_repository_permission.ts';
import { createGitRemotePermissionApi } from './service_git_remote_permission.ts';
import { createAgentIOSArchiveApi } from './agentIOSArchive.ts';
import { createGitHubDeviceApi } from './githubDeviceConnectionProtocol.ts';
import { createGitHubGhApi } from './githubGhEntryProtocol.ts';
import { createGitReadApi } from './gitReadProtocol.ts';
import { createVersionReservePort } from './versionReserve.ts';
import { createReserveReviewPort } from './versionReserveReview.ts';
import { createAgentUploadKeyAccessPort } from './agentUploadKeyAccess.ts';
import { createAgentVersionReserveAccessPort } from './agentVersionReserveAccess.ts';
import { createApplePreparationPort } from './agentApplePreparation.ts';
import { createAppleCliPort } from './agentAppleProvisioning.ts';
import { createAgentStoreAccessPort } from './agentStoreAccess.ts';
import { createVersionEnrollmentPort } from './versionEnrollment.ts';
import { createAgentVersionEnrollmentPort } from './agentVersionEnrollment.ts';
import { createRepositoryCreatePort } from './githubRepositoryCreateNative.ts';
import { createGitHubActivityPort } from './githubActivityProtocol.ts';
import { createGitHubPullRequestPort } from './githubPullRequestProtocol.ts';
import { createGitHubActionsRetryPort } from './githubActionsRetryProtocol.ts';
import { createGitHubPlayCleanupPort } from './githubPlayCleanupProtocol.ts';
import { createGitLocalApi } from './gitLocalProtocol.ts';
import { createToolAcquisitionApi } from './toolAcquisitionNative.ts';
import { createAppleProvisioningApi } from './appleProvisioningNative.ts';

export type NativeInvoke = <T>(command: string, args?: Record<string, unknown> | Uint8Array) => Promise<T>;
export type NativeEditListen = (event: 'mrk:agent-workflow-edit' | 'mrk:agent-initialization' | 'mrk:agent-version-reserve-review' | 'mrk-agent-apple-preparation' | 'mrk:agent-version-edit' | 'mrk:agent-metadata-text' | 'mrk:agent-configuration' | 'apple-bundle-provisioning-state-changed' | 'tool-acquisition-state-changed' | 'project-identity-state-changed' | 'config-edit-state' | 'asset-session-state' | 'github-workflow-edit-status' | 'github-connection-status' | 'github-history-status' | 'github-preflight-status' | 'github-remote-setup-status' | 'github-setup-publication-status' | 'github-repository-create-status' | 'github-activity-status' | 'github-pull-request-status' | 'github-actions-retry-status' | 'github-play-cleanup-status' | 'github-release-status' | 'metadata-text-edit-status' | 'release-version-edit-status' | 'environment-diagnostics-state-changed' | 'local-release-history-state-changed' | 'local-store-preflight-state-changed' | 'local-store-prepare-state-changed' | 'local-store-execute-state-changed' | 'local-store-reconcile-state-changed' | 'offline-preflight-state-changed' | 'android-build-state-changed' | 'android-toolchain-catalog-state-changed' | 'android-tool-sources-state-changed' | 'android-tool-registration-state-changed' | 'android-tool-service-state-changed' | 'project-recovery-state-changed' | 'ios-archive-state-changed' | 'project-initialization-state-changed' | 'artifact-inspection-state-changed', onStatus: (status: unknown) => void) => Promise<() => void>;

function connectionReply(value: unknown): GitHubConnectionStatus {
  const status = parseGitHubConnectionStatus(value);
  if (!status) throw githubConnectionError(null);
  return status;
}
function connectionRejection(error: unknown): never { throw githubConnectionError(error); }

export function bridgeMode(previewFlag: unknown, isNative: boolean): BridgeMode {
  if (previewFlag === '1') return 'preview';
  return isNative ? 'native' : 'unavailable';
}

export function apiError(error: unknown): ApiError {
  if (typeof error === 'object' && error !== null && 'code' in error && 'message' in error &&
      typeof error.code === 'string' && typeof error.message === 'string') {
    return { code: error.code.slice(0, 80), message: error.message.slice(0, 1024), retryable: false };
  }
  // Do not expose arbitrary rejection data, tool output, or project values.
  return { code: 'BridgeUnavailable', message: 'The desktop service did not return a usable response. No operation was confirmed.', retryable: false };
}

export function createNativeApi(mode: Exclude<BridgeMode, 'preview'>, invoke: NativeInvoke, listen?: NativeEditListen): DesktopApi {
  const recoveryCall = async (command: ProjectRecoveryCommand, value: unknown): Promise<ProjectRecoveryStatus> => {
    try {
      if (mode !== 'native') throw { code: 'project_recovery_unavailable' };
      const body = encodeProjectRecoveryRequest(command, value);
      if (!body) throw { code: 'project_recovery_invalid' };
      // Raw IPC keeps duplicate-aware admission in the native command parser.
      const status = parseProjectRecoveryStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'project_recovery_protocol' };
      return status;
    } catch (error) { throw projectRecoveryError(error); }
  };
  const publicationCall = async (command: PublicationCommand, value: unknown): Promise<PublicationStatus> => {
    try {
      if (mode !== 'native' || !listen) throw { code: 'github_setup_publication_refused_runtime_unavailable' };
      if (!publicationRequestFits(command, value)) throw { code: 'github_setup_publication_refused_invalid_input' };
      const status = parsePublicationStatus(await invoke<unknown>(command, structuredClone(value)));
      if (!status) throw { code: 'github_setup_publication_unknown' };
      return status;
    } catch (error) { throw publicationError(error); }
  };
  const githubRemoteSetupCall = async (command: GitHubRemoteSetupCommand, value: unknown): Promise<GitHubRemoteSetupStatus> => {
    try {
      if (mode !== 'native') throw { code: 'github_remote_setup_refused_runtime_unavailable' };
      if (!githubRemoteSetupRequestFits(command, value)) throw { code: 'github_remote_setup_refused_invalid_input' };
      const status = parseGitHubRemoteSetupStatus(await invoke<unknown>(command, structuredClone(value)));
      if (!status) throw { code: 'github_remote_setup_unknown' };
      return status;
    } catch (error) { throw githubRemoteSetupError(error); }
  };
  const githubHistoryCall = async (command: GitHubHistoryCommand, value: unknown): Promise<GitHubHistoryStatus> => {
    try {
      if (mode !== 'native' || ((command === 'github_history_start' || command === 'github_history_download_primary') && !listen)) throw { code: 'github_history_refused_runtime_unavailable' };
      if (!githubHistoryRequestFits(command, value)) throw { code: 'github_history_refused_invalid_input' };
      // The closed request carries correlation DATA only, not a root, hash,
      // token or provider choice. Native independently admits the saved original.
      const status = parseGitHubHistoryStatus(await invoke<unknown>(command, structuredClone(value)));
      if (!status) throw { code: 'github_history_unknown' };
      return status;
    } catch (error) { throw githubHistoryError(error); }
  };
  const githubPreflightCall = async (command: GitHubPreflightCommand, value: unknown): Promise<GitHubPreflightStatus> => {
    try {
      if (mode !== 'native') throw { code: 'github_preflight_refused_runtime_unavailable' };
      if (!githubPreflightRequestFits(command, value)) throw { code: 'github_preflight_refused_invalid_input' };
      const status = parseGitHubPreflightStatus(await invoke<unknown>(command, structuredClone(value)));
      if (!status) throw { code: 'github_preflight_unknown' };
      return status;
    } catch (error) { throw githubPreflightError(error); }
  };
  const githubReleaseCall = async (command: GitHubReleaseCommand, value: unknown): Promise<GitHubReleaseStatus> => {
    try {
      if (mode !== 'native') throw { code: 'github_release_refused_runtime_unavailable' };
      if (!githubReleaseRequestFits(command, value)) throw { code: 'github_release_refused_invalid_input' };
      const status = parseGitHubReleaseStatus(await invoke<unknown>(command, structuredClone(value)));
      if (!status) throw { code: 'github_release_unknown' };
      return status;
    } catch (error) { throw githubReleaseError(error); }
  };
  const androidCall = async (command: AndroidBuildCommand, value: unknown): Promise<AndroidBuildStatus> => {
    try {
      if (mode !== 'native') throw { code: 'android_build_unavailable' };
      const body = encodeAndroidBuildRequest(command, value);
      if (!body) throw { code: 'android_build_invalid' };
      // Raw IPC keeps duplicate-aware admission in the native command parser.
      const status = parseAndroidBuildStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'android_build_protocol' };
      return status;
    } catch (error) { throw androidBuildError(error); }
  };
  const androidCatalogCall = async (command: AndroidCatalogCommand, value: unknown): Promise<AndroidToolchainCatalogStatus> => {
    try {
      if (mode !== 'native') throw { code: 'android_catalog_unavailable' };
      const body = encodeAndroidCatalogRequest(command, value);
      if (!body) throw { code: 'android_catalog_invalid' };
      const status = parseAndroidToolchainCatalogStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'android_catalog_unconfirmed' };
      return status;
    } catch (error) { throw androidCatalogError(error); }
  };
  const androidSourcesCall = async (command: AndroidToolSourcesCommand, value: unknown): Promise<AndroidToolSourcesStatus> => {
    try {
      if (mode !== 'native') throw { code: 'android_sources_unavailable' };
      const body = encodeAndroidToolSourcesRequest(command, value);
      if (!body) throw { code: 'android_sources_invalid' };
      const status = parseAndroidToolSourcesStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'android_sources_unconfirmed' };
      return status;
    } catch (error) { throw androidToolSourcesError(error); }
  };
  const androidRegistrationCall = async (command: AndroidToolRegistrationCommand, value: unknown): Promise<AndroidToolRegistrationStatus> => {
    try {
      if (mode !== 'native') throw { code: 'android_registration_unavailable' };
      const body = encodeAndroidToolRegistrationRequest(command, value);
      if (!body) throw { code: 'android_registration_invalid' };
      // Raw IPC preserves duplicate-aware native admission. Parsed helper
      // terminal messages are never accepted in place of the app owner Status.
      const status = parseAndroidToolRegistrationStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'android_registration_unconfirmed' };
      return status;
    } catch (error) { throw androidToolRegistrationError(error); }
  };
  const androidServiceCall = async (command: AndroidToolServiceCommand, value: unknown): Promise<AndroidToolServiceStatus> => {
    try {
      if (mode !== 'native') throw { code: 'android_service_unavailable' };
      const body = encodeAndroidToolServiceRequest(command, value);
      if (!body) throw { code: 'android_service_invalid' };
      const status = parseAndroidToolServiceStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'android_service_unconfirmed' };
      return status;
    } catch (error) { throw androidToolServiceError(error); }
  };
  const iosCall = async (command: IOSArchiveCommand, value: unknown): Promise<IOSArchiveStatus> => {
    try {
      if (mode !== 'native') throw { code: 'ios_archive_unavailable' };
      const body = encodeIOSArchiveRequest(command, value);
      if (!body) throw { code: 'ios_archive_invalid' };
      // Raw IPC keeps duplicate-aware admission in the native command parser.
      const status = parseIOSArchiveStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'ios_archive_protocol' };
      return status;
    } catch (error) { throw iosArchiveError(error); }
  };
  const localHistoryCall = async (command:LocalHistoryCommand,value:unknown):Promise<LocalHistoryStatus>=>{
    try{if(mode!=='native')throw localHistoryError();const body=encodeLocalHistoryRequest(command,value);
      if(!body)throw localHistoryError();const status=parseLocalHistoryStatus(await invoke<unknown>(command,body));
      if(!status)throw localHistoryError();return status;
    }catch(error){throw localHistoryError(error);}
  };
  const storePrepareCall = async (command:StorePrepareCommand,value:unknown):Promise<LocalStorePrepareStatus>=>{
    try{if(mode!=='native')throw localStorePrepareError();const body=encodeLocalStorePrepareRequest(command,value);
      if(!body)throw localStorePrepareError();const status=parseLocalStorePrepareStatus(await invoke<unknown>(command,body));
      if(!status)throw localStorePrepareError();return status;
    }catch(error){throw localStorePrepareError(error);}
  };
  const storeExecuteCall = async (command:StoreExecuteCommand,value:unknown):Promise<LocalStoreExecuteStatus>=>{
    try{if(mode!=='native')throw localStoreExecuteError();const body=encodeLocalStoreExecuteRequest(command,value);
      if(!body)throw localStoreExecuteError();const status=parseLocalStoreExecuteStatus(await invoke<unknown>(command,body));
      if(!status)throw localStoreExecuteError();return status;
    }catch(error){throw localStoreExecuteError(error);}
  };
  const storeReconcileCall = async (command:StoreReconcileCommand,value:unknown):Promise<LocalStoreReconcileStatus>=>{
    try{if(mode!=='native')throw localStoreReconcileError();const body=encodeLocalStoreReconcileRequest(command,value);
      if(!body)throw localStoreReconcileError();const status=parseLocalStoreReconcileStatus(await invoke<unknown>(command,body));
      if(!status)throw localStoreReconcileError();return status;
    }catch(error){throw localStoreReconcileError(error);}
  };
  const storeCall = async (command:StoreCommand,value:unknown):Promise<LocalStoreStatus>=>{
    try{if(mode!=='native')throw localStoreError();const body=encodeLocalStoreRequest(command,value);
      if(!body)throw localStoreError();const status=parseLocalStoreStatus(await invoke<unknown>(command,body));
      if(!status)throw localStoreError();return status;
    }catch(error){throw localStoreError(error);}
  };
  const offlineCall = async (command: OfflinePreflightCommand, value: unknown): Promise<OfflinePreflightStatus> => {
    try {
      if (mode !== 'native') throw { code: 'offline_preflight_unavailable' };
      const body = encodeOfflinePreflightRequest(command, value);
      if (!body) throw { code: 'offline_preflight_invalid' };
      // Uint8Array is Tauri Raw IPC. Never wrap JSON text in an object/string.
      const status = parseOfflinePreflightStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'offline_preflight_protocol' };
      return status;
    } catch (error) { throw offlinePreflightError(error); }
  };
  const artifactCall = async (command: ArtifactInspectionCommand, value: unknown): Promise<ArtifactInspectionStatus> => {
    try {
      if (mode !== 'native') throw { code: 'artifact_inspection_unavailable' };
      const body = encodeArtifactInspectionRequest(command, value);
      if (!body) throw { code: 'artifact_inspection_invalid' };
      // Uint8Array is Tauri Raw IPC. Never wrap JSON text in an object/string.
      const status = parseArtifactInspectionStatus(await invoke<unknown>(command, body));
      if (!status) throw { code: 'artifact_inspection_protocol' };
      return status;
    } catch (error) { throw artifactInspectionError(error); }
  };
  const evidenceCall = async (command: EvidenceCommand, args: Record<string, unknown>): Promise<EvidenceStatus> => {
    try {
      if (mode !== 'native') throw { code: 'artifact_evidence_unavailable' };
      if (!evidenceRequestFits(command, args)) throw { code: 'artifact_evidence_invalid' };
      const result = parseEvidenceStatus(await invoke<unknown>(command, structuredClone(args)));
      if (!result) throw { code: 'artifact_evidence_protocol' };
      return result;
    } catch (error) { throw evidenceError(error); }
  };
  const releaseEvidenceCall = async (command: LifecycleEvidenceCommand, args: Record<string, unknown>): Promise<LifecycleEvidenceStatus> => {
    try {
      if (mode !== 'native') throw { code: 'artifact_evidence_unavailable' };
      if (!lifecycleEvidenceRequestFits(command, args)) throw { code: 'artifact_evidence_invalid' };
      const result = parseLifecycleEvidenceStatus(await invoke<unknown>(command, structuredClone(args)));
      if (!result || command === 'release_evidence_choose' && (result.operation?.kind !== 'choose' || result.operation.stage !== args.stage)
          || command === 'release_evidence_observe' && (result.operation?.kind !== 'observe' || result.operation.selectionId !== args.selectionId)
          || command === 'release_evidence_cancel' && (!result.operation || result.operation.operationId !== args.operationId || result.operation.selectionId !== args.selectionId)) throw { code: 'artifact_evidence_protocol' };
      return result;
    } catch (error) { throw evidenceError(error); }
  };
  const diagnosticsCall = async (command: EnvironmentDiagnosticsCommand, args: unknown): Promise<EnvironmentDiagnosticsStatus> => {
    try {
      if (mode !== 'native') throw { code: 'environment_diagnostics_unavailable' };
      if (!environmentDiagnosticsRequestFits(command, args)) throw { code: 'environment_diagnostics_invalid' };
      const status = parseEnvironmentDiagnosticsStatus(await invoke<unknown>(command, structuredClone(args) as Record<string, unknown>));
      if (!status) throw { code: 'environment_diagnostics_status_invalid' };
      return status;
    } catch (error) { throw environmentDiagnosticsError(error); }
  };
  const call = async <T>(command: string, args?: Record<string, unknown>): Promise<T> => {
    if (mode !== 'native') {
      throw { code: 'NativeBridgeRequired', message: 'Open the installed desktop application. Browser preview requires an explicit developer build flag.', retryable: false } satisfies ApiError;
    }
    try { return await invoke<T>(command, args); }
    catch (error) { throw apiError(error); }
  };
  const uploadKeyCall = async (command: UploadKeyCommand, args: unknown): Promise<UploadKeyStatus> => {
    try {
      if (!uploadKeyRequestFits(command, args)) throw { code: 'asset_invalid_request' };
      return parseUploadKeyStatus(await call<unknown>(command, structuredClone(args) as Record<string, unknown>));
    } catch (error) { throw assetError(error); }
  };
  const assetCall = async (command: AssetCommand, args: Record<string, unknown>): Promise<AssetStatus> => {
    try {
      if (!assetRequestFits(command, args)) throw { code: 'asset_invalid_request' };
      // These bounded copies belong only to this invocation. Neither input nor
      // raw rejection data is kept in UI state, diagnostics or browser storage.
      const result = parseAssetStatus(await call<unknown>(command, structuredClone(args)));
      if (!result) throw { code: 'AssetStatusInvalid' };
      return result;
    } catch (error) { throw assetError(error); }
  };
  const initializationCall = async (command: ProjectInitializationCommand, args: unknown): Promise<ProjectInitializationStatus> => {
    try {
      if (!initializationRequestFits(command,args)) throw {code:'ProjectInitializationRequestInvalid'};
      const status=parseProjectInitializationStatus(await call<unknown>(command,structuredClone(args) as Record<string,unknown>));
      if(!status)throw {code:'ProjectInitializationStatusInvalid'};
      return structuredClone(status);
    }catch(error){throw initializationError(error);}
  };
  const workflowCall = async (command: GitHubWorkflowEditCommand, args: unknown): Promise<GitHubWorkflowEditStatus> => {
    try {
      if (!workflowEditRequestFits(command, args)) throw { code: 'GitHubWorkflowRequestInvalid' };
      const value = await call<unknown>(command, structuredClone(args) as Record<string, unknown>);
      const status = parseGitHubWorkflowEditStatus(value);
      if (!status) throw { code: 'GitHubWorkflowStatusInvalid' };
      return structuredClone(status);
    } catch (error) { throw workflowEditError(error); }
  };
  const metadataCall = async <T>(command: MetadataTextCommand, args: unknown, parse: (value: unknown) => T | null): Promise<T> => {
    try {
      if (!metadataTextRequestFits(command, args)) throw { code: 'MetadataTextRequestInvalid' };
      const request = structuredClone(args) as Record<string, unknown>;
      const result = parse(await call<unknown>(command, request));
      if (!result) throw { code: command.startsWith('metadata_text_edit_') ? 'MetadataTextStatusInvalid' : 'MetadataTextResponseInvalid' };
      if (command === 'metadata_text_observe' || command === 'metadata_text_validate') {
        const passive = result as { platform?: unknown; locale?: unknown };
        if (passive.platform !== request.platform || command === 'metadata_text_observe' && passive.locale !== request.locale) throw { code: 'MetadataTextResponseInvalid' };
      }
      return structuredClone(result);
    } catch (error) { throw metadataTextError(error); }
  };
  const versionCall = async (command: VersionEditCommand, args: unknown): Promise<VersionEditStatus> => {
    try {
      if (mode !== 'native') throw { code: 'VersionEditUnavailable' };
      if (!versionEditRequestFits(command, args)) throw { code: 'VersionEditInvalid' };
      const status = parseVersionEditStatus(await invoke<unknown>(command, command === 'version_reserve_edit' ?
        new TextEncoder().encode(JSON.stringify(args)) : structuredClone(args) as Record<string, unknown>));
      if (!status) throw { code: 'VersionEditStatusInvalid' };
      return status;
    } catch (error) { throw versionEditError(error); }
  };
  const connectionCall = (command: 'github_connection_status' | 'github_connection_connect_token' | 'github_connection_refresh' | 'github_connection_disconnect', args: Record<string, unknown>): Promise<GitHubConnectionStatus> => {
    // Deliberately not async and not the generic call/apiError route. Start one
    // invoke synchronously; its callbacks do not close over the token arguments.
    // The compiled UI gate is not native capability. The original document
    // checks its sealed runtime/lifecycle gate again BEFORE copying a token.
    if (mode !== 'native') return Promise.reject(githubConnectionError({ code: 'github_connection_refused_runtime_unavailable' }));
    if ((command === 'github_connection_connect_token' || command === 'github_connection_refresh') && !GITHUB_CONNECTION_ENTRY_AVAILABLE)
      return Promise.reject(githubConnectionError({ code: 'github_connection_refused_unqualified' }));
    if (!githubConnectionRequestFits(command, args)) return Promise.reject(githubConnectionError({ code: 'github_connection_refused_invalid_input' }));
    try { return invoke<unknown>(command, args).then(connectionReply, connectionRejection); }
    catch (error) { return Promise.reject(githubConnectionError(error)); }
  };
  return {
    mode,
    projectIdentity: createProjectIdentityApi(mode, invoke, listen),
    agentIdentity: createAgentIdentityApi(mode, invoke),
    agentIdentityActions: createAgentIdentityActionApi(mode, invoke),
    agentLocalChecks: createAgentLocalCheckApi(mode, invoke),
    agentAndroidBuild: createAgentAndroidBuildApi(mode, invoke),
    agentGitIndex: createGitIndexApi(mode, invoke),
    agentGitCommit: createGitCommitApi(mode, invoke),
    agentGitRepository: createGitRepositoryPermissionApi(mode, invoke),
    agentGitRemote: createGitRemotePermissionApi(mode, invoke),
    agentIOSArchive: createAgentIOSArchiveApi(mode, invoke),
    githubGhEntry: createGitHubGhApi(mode, invoke),
    githubDevice: createGitHubDeviceApi(mode, invoke),
    gitRead: createGitReadApi(mode, invoke),
    versionReserve: mode === 'native' ? createVersionReservePort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    versionReserveReview:mode==='native'&&listen?createReserveReviewPort((command,bytes)=>invoke<unknown>(command,bytes),listen):null,
    agentUploadKeyAccess: mode === 'native' ? createAgentUploadKeyAccessPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    agentVersionReserveAccess: mode === 'native' ? createAgentVersionReserveAccessPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    agentGithubAction: mode === 'native' ? createAgentGithubActionPort((command,bytes)=>invoke<unknown>(command,bytes)) : null,
    agentApplePreparation: mode === 'native' && listen ? createApplePreparationPort((command,bytes)=>invoke<unknown>(command,bytes),listen) : null,
    agentAppleProvisioning: mode === 'native' ? createAppleCliPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    agentToolSetup: mode === 'native' ? createAgentToolSetupPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    agentStorePreparation: mode === 'native' ? createStorePreparationPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    agentLocalHistory: mode === 'native' ? createAgentLocalHistoryPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    agentStoreAccess: mode === 'native' ? createAgentStoreAccessPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    versionEnrollment: mode === 'native' ? createVersionEnrollmentPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    agentVersionEnrollment: mode === 'native' ? createAgentVersionEnrollmentPort((command, bytes) => invoke<unknown>(command, bytes)) : null,
    githubRepositoryCreate: createRepositoryCreatePort(mode, (command, bytes) => invoke<unknown>(command, bytes), listen ?? null),
    githubActivity: createGitHubActivityPort(mode, (command, bytes) => invoke<unknown>(command, bytes), listen ?? null),
    githubPullRequest: createGitHubPullRequestPort(mode, (command, bytes) => invoke<unknown>(command, bytes), listen ?? null),
    githubActionsRetry: createGitHubActionsRetryPort(mode, (command, bytes) => invoke<unknown>(command, bytes), listen ?? null),
    githubPlayCleanup: createGitHubPlayCleanupPort(mode, (command, bytes) => invoke<unknown>(command, bytes), listen ?? null),
    gitLocal: createGitLocalApi(mode, invoke),
    toolAcquisition: createToolAcquisitionApi(mode, invoke, listen),
    appleProvisioning: createAppleProvisioningApi(mode, invoke, listen),
    applicationRead: mode === 'native' ? Object.freeze({
      status: () => call<unknown>('application_read_status', {}),
      allow: (projectId: string, expectedPermissionRevision: string) => cliReadAccessProjectIdFits(projectId) && cliReadAccessRevisionFits(expectedPermissionRevision)
        ? call<unknown>('allow_application_read', { projectId, expectedPermissionRevision })
        : Promise.reject({ code: 'cli_access_invalid_request', message: 'Check access for the selected project in this app first.', retryable: false }),
      revoke: () => call<unknown>('revoke_application_read', {}),
    }) : undefined,
    appInfo: () => call<AppInfo>('app_info'),
    setWindowTheme: async (theme) => {
      if (mode !== 'native' || (theme !== 'light' && theme !== 'dark' && theme !== 'system')) return;
      try { await invoke<void>('set_window_theme', { theme }); } catch { /* best-effort OS chrome sync */ }
    },
    revealInstallation: async () => {
      try {
        if (mode !== 'native') throw { code: 'installation_reveal_unavailable' };
        // No caller arguments, generic opener, path override or retry.
        const result = parseInstallationReveal(await invoke<unknown>('reveal_installation', {}));
        if (!result) throw { code: 'installation_reveal_unconfirmed' };
        return result;
      } catch (error) { throw installationError(error); }
    },
    installationStatus: async () => {
      try {
        if (mode !== 'native') throw { code: 'installation_check_unavailable' };
        const result = parseInstallationStatus(await invoke<unknown>('installation_status', {}));
        if (!result) throw { code: 'installation_check_unconfirmed' };
        return result;
      } catch (error) { throw installationCheckError(error); }
    },
    inspectInstallation: async () => {
      try {
        if (mode !== 'native') throw { code: 'installation_check_unavailable' };
        const result = parseInstallationStatus(await invoke<unknown>('inspect_installation', {}));
        if (!result) throw { code: 'installation_check_unconfirmed' };
        return result;
      } catch (error) { throw installationCheckError(error); }
    },
    cancelInstallation: async (input) => {
      try {
        if (mode !== 'native') throw { code: 'installation_check_unavailable' };
        const args = parseInstallationCancel(input);
        if (!args) throw { code: 'installation_check_unconfirmed' };
        const result = parseInstallationStatus(await invoke<unknown>('cancel_installation', args));
        if (!result) throw { code: 'installation_check_unconfirmed' };
        return result;
      } catch (error) { throw installationCheckError(error); }
    },
    installationPreparationStatus: async () => {
      try {
        if (mode !== 'native') throw { code: 'macos_maintenance_unavailable' };
        const result = parseInstallationPreparationStatus(await invoke<unknown>('installation_preparation_status', {}));
        if (!result) throw { code: 'installation_preparation_unconfirmed' };
        return result;
      } catch (error) { throw installationPreparationError(error); }
    },
    prepareInstallationQuit: async (input) => {
      try {
        if (mode !== 'native') throw { code: 'macos_maintenance_unavailable' };
        const request = parseInstallationPreparationRequest(input);
        if (!request) throw { code: 'invalid_request' };
        const result = parseInstallationPreparationStatus(await invoke<unknown>('prepare_installation_quit', request));
        if (!result) throw { code: 'installation_preparation_unconfirmed' };
        return result;
      } catch (error) { throw installationPreparationError(error); }
    },
    chooseProject: () => call<ProjectReference | null>('choose_project'),
    chooseProjectPath: async (input) => {
      try {
        if (mode !== 'native') throw { code: 'project_path_unavailable' };
        const request = parseProjectPathRequest(input);
        if (!request) throw { code: 'project_path_invalid' };
        // Exactly these two non-path arguments; no draft, root, title or filter.
        const result = parseProjectPathSelection(await invoke<unknown>('choose_project_path', { projectId: request.projectId, field: request.field }), request);
        if (result === undefined) throw projectPathError(null);
        return result;
      } catch (error) { throw projectPathError(error); }
    },
    chooseEvidenceFolder: () => evidenceCall('artifact_evidence_choose', {}),
    evidenceStatus: () => evidenceCall('artifact_evidence_status', {}),
    observeEvidence: (selectionId) => evidenceCall('artifact_evidence_observe', { selectionId }),
    cancelEvidence: (operationId, selectionId) => evidenceCall('artifact_evidence_cancel', { operationId, selectionId }),
    chooseReleaseEvidenceFolder: (stage) => releaseEvidenceCall('release_evidence_choose', { stage }),
    releaseEvidenceStatus: () => releaseEvidenceCall('release_evidence_status', {}),
    observeReleaseEvidence: (selectionId) => releaseEvidenceCall('release_evidence_observe', { selectionId }),
    cancelReleaseEvidence: (operationId, selectionId) => releaseEvidenceCall('release_evidence_cancel', { operationId, selectionId }),
    snapshot: (projectId) => call<ProjectSnapshot>('project_snapshot', { projectId }),
    observeReleaseVersion: async (projectId) => {
      try {
        if (mode !== 'native') throw { code: 'runtime_unavailable' };
        const input = { projectId };
        if (!releaseVersionRequestFits(input)) throw { code: 'release_version_invalid_params' };
        // One fixed registered-ID route, not the generic reflective apiError
        // adapter. No supplied path, draft, key or platform crosses this seam.
        const request = structuredClone(input);
        const result = parseReleaseVersionObservation(await invoke<unknown>('release_version_observe', request));
        if (!result) throw { code: 'protocol_error' };
        return result;
      } catch (error) { throw releaseVersionError(error); }
    },
    catalog: async () => {
      const result = await call<Catalog>('catalog');
      const githubSetup = parseCatalogGitHubSetup(result);
      if (!githubSetup) throw githubSetupError({ code: 'GitHubSetupHelpUnavailable' });
      return { ...result, githubSetup: structuredClone(githubSetup), credentialGuide: parseCatalogCredentialGuide(result),
        githubConnection: parseGitHubConnectionHelp(result.githubConnection), metadataText: parseMetadataTextGuide(result.metadataText), releaseVersionEdit: parseVersionEditGuide(result.releaseVersionEdit) };
    },
    validate: (draft: JsonObject) => call<ValidationResult>('validate_config', { draft }),
    suggestConfig: (hints: SuggestionHints) => call<ConfigSuggestion>('suggest_config', { hints }),
    configPreview: (base: JsonObject | null, draft: JsonObject) => call<ConfigPreview>('preview_config', { base, draft }),
    environmentRequirements: async (input) => {
      try {
        if (mode !== 'native') throw { code: 'environment_unavailable' };
        if (!environmentRequestFits(input)) throw { code: 'environment_request_invalid' };
        const request = structuredClone(input);
        const value = await invoke<unknown>('environment_requirements', structuredClone({ draft: request.draft, platform: request.platform, operation: request.operation }));
        const result = parseEnvironmentResult(value, request);
        if (!result) throw { code: 'protocol_error' };
        return result;
      } catch (error) { throw environmentError(error); }
    },
    prepareProjectRecovery: (request) => recoveryCall('prepare_project_recovery', request),
    startProjectRecovery: (request) => recoveryCall('start_project_recovery', request),
    projectRecoveryStatus: () => recoveryCall('project_recovery_status', {}),
    cancelProjectRecovery: (operationId, ownerGeneration) => recoveryCall('cancel_project_recovery', { operationId, ownerGeneration }),
    subscribeProjectRecovery: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'project_recovery_unavailable' };
        return await listen(PROJECT_RECOVERY_EVENT, (value) => onStatus(parseProjectRecoveryStatus(value)));
      } catch (error) { throw projectRecoveryError(error); }
    },
    androidToolSourcesStatus: () => androidSourcesCall('android_tool_sources_status', { schemaVersion: 1 }),
    chooseAndroidToolSource: (request) => androidSourcesCall('choose_android_tool_source', request),
    cancelAndroidToolSource: (request) => androidSourcesCall('cancel_android_tool_source', request),
    subscribeAndroidToolSources: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'android_sources_unavailable' };
        return await listen(ANDROID_TOOL_SOURCES_EVENT, (value) => onStatus(parseAndroidToolSourcesStatus(value)));
      } catch (error) { throw androidToolSourcesError(error); }
    },
    androidToolRegistrationStatus: () => androidRegistrationCall('android_tool_registration_status', { schemaVersion: 1 }),
    inspectAndroidToolSources: (request) => androidRegistrationCall('inspect_android_tool_sources', request),
    registerAndroidToolSources: (request) => androidRegistrationCall('register_android_tool_sources', request),
    cancelAndroidToolRegistration: (request) => androidRegistrationCall('cancel_android_tool_registration', request),
    subscribeAndroidToolRegistration: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'android_registration_unavailable' };
        return await listen(ANDROID_TOOL_REGISTRATION_EVENT, (value) => onStatus(parseAndroidToolRegistrationStatus(value)));
      } catch (error) { throw androidToolRegistrationError(error); }
    },
    androidToolServiceStatus: () => androidServiceCall('android_tool_service_status', { schemaVersion: 1 }),
    checkAndroidToolService: (request) => androidServiceCall('check_android_tool_service', request),
    requestAndroidToolServiceRegistration: (request) => androidServiceCall('request_android_tool_service_registration', request),
    openAndroidToolServiceApprovalSettings: (request) => androidServiceCall('open_android_tool_service_approval_settings', request),
    cancelAndroidToolService: (request) => androidServiceCall('cancel_android_tool_service', request),
    subscribeAndroidToolService: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'android_service_unavailable' };
        return await listen(ANDROID_TOOL_SERVICE_EVENT, (value) => onStatus(parseAndroidToolServiceStatus(value)));
      } catch (error) { throw androidToolServiceError(error); }
    },
    androidToolchainCatalogStatus: () => androidCatalogCall('android_toolchain_catalog_status', { schemaVersion: 1 }),
    refreshAndroidToolchainCatalog: () => androidCatalogCall('refresh_android_toolchain_catalog', { schemaVersion: 1 }),
    recoverAndroidToolchain: (request) => androidCatalogCall('recover_android_toolchain', request),
    selectAndroidToolchain: (request) => androidCatalogCall('select_android_toolchain', request),
    cancelAndroidToolchainCatalog: (request) => androidCatalogCall('cancel_android_toolchain_catalog', request),
    subscribeAndroidToolchainCatalog: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'android_catalog_unavailable' };
        return await listen(ANDROID_CATALOG_EVENT, (value) => onStatus(parseAndroidToolchainCatalogStatus(value)));
      } catch (error) { throw androidCatalogError(error); }
    },
    prepareAndroidBuild: (request) => androidCall('prepare_android_build', request),
    startAndroidBuild: (request) => androidCall('start_android_build', request),
    androidBuildStatus: () => androidCall('android_build_status', {}),
    cancelAndroidBuild: (operationId, ownerGeneration) => androidCall('cancel_android_build', { operationId, ownerGeneration }),
    subscribeAndroidBuild: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'android_build_unavailable' };
        return await listen(ANDROID_BUILD_EVENT, (value) => onStatus(parseAndroidBuildStatus(value)));
      } catch (error) { throw androidBuildError(error); }
    },
    prepareIOSArchive: (request) => iosCall('prepare_ios_archive', request),
    startIOSArchive: (request) => iosCall('start_ios_archive', request),
    iosArchiveStatus: () => iosCall('ios_archive_status', {}),
    cancelIOSArchive: (operationId, ownerGeneration) => iosCall('cancel_ios_archive', { operationId, ownerGeneration }),
    subscribeIOSArchive: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'ios_archive_unavailable' };
        return await listen(IOS_ARCHIVE_EVENT, (value) => onStatus(parseIOSArchiveStatus(value)));
      } catch (error) { throw iosArchiveError(error); }
    },
    prepareLocalReleaseHistory:request=>localHistoryCall('prepare_local_release_history',request),
    startLocalReleaseHistory:request=>localHistoryCall('start_local_release_history',request),
    localReleaseHistoryStatus:()=>localHistoryCall('local_release_history_status',{}),
    cancelLocalReleaseHistory:(operationId,ownerGeneration)=>localHistoryCall('cancel_local_release_history',{operationId,ownerGeneration}),
    subscribeLocalReleaseHistory:async onStatus=>{
      if(mode!=='native'||!listen)throw localHistoryError();
      return await listen(LOCAL_HISTORY_EVENT,value=>onStatus(parseLocalHistoryStatus(value)));
    },
    prepareLocalStorePrepare:request=>storePrepareCall('prepare_local_store_prepare',request),
    startLocalStorePrepare:request=>storePrepareCall('start_local_store_prepare',request),
    localStorePrepareStatus:()=>storePrepareCall('local_store_prepare_status',{}),
    cancelLocalStorePrepare:(operationId,ownerGeneration)=>storePrepareCall('cancel_local_store_prepare',{operationId,ownerGeneration}),
    subscribeLocalStorePrepare:async onStatus=>{
      if(mode!=='native'||!listen)throw localStorePrepareError();
      return await listen(STORE_PREPARE_EVENT,value=>onStatus(parseLocalStorePrepareStatus(value)));
    },
    prepareLocalStoreExecute:request=>storeExecuteCall('prepare_local_store_execute',request),
    startLocalStoreExecute:request=>storeExecuteCall('start_local_store_execute',request),
    localStoreExecuteStatus:()=>storeExecuteCall('local_store_execute_status',{}),
    cancelLocalStoreExecute:(operationId,ownerGeneration)=>storeExecuteCall('cancel_local_store_execute',{operationId,ownerGeneration}),
    subscribeLocalStoreExecute:async onStatus=>{
      if(mode!=='native'||!listen)throw localStoreExecuteError();
      return await listen(STORE_EXECUTE_EVENT,value=>onStatus(parseLocalStoreExecuteStatus(value)));
    },
    prepareLocalStoreReconcile:request=>storeReconcileCall('prepare_local_store_reconcile',request),
    startLocalStoreReconcile:request=>storeReconcileCall('start_local_store_reconcile',request),
    localStoreReconcileStatus:()=>storeReconcileCall('local_store_reconcile_status',{}),
    cancelLocalStoreReconcile:(operationId,ownerGeneration)=>storeReconcileCall('cancel_local_store_reconcile',{operationId,ownerGeneration}),
    subscribeLocalStoreReconcile:async onStatus=>{
      if(mode!=='native'||!listen)throw localStoreReconcileError();
      return await listen(STORE_RECONCILE_EVENT,value=>onStatus(parseLocalStoreReconcileStatus(value)));
    },
    prepareLocalStorePreflight:request=>storeCall('prepare_local_store_preflight',request),
    startLocalStorePreflight:request=>storeCall('start_local_store_preflight',request),
    localStorePreflightStatus:()=>storeCall('local_store_preflight_status',{}),
    cancelLocalStorePreflight:(operationId,ownerGeneration)=>storeCall('cancel_local_store_preflight',{operationId,ownerGeneration}),
    subscribeLocalStorePreflight:async onStatus=>{
      if(mode!=='native'||!listen)throw localStoreError();
      return await listen(STORE_EVENT,value=>onStatus(parseLocalStoreStatus(value)));
    },
    prepareOfflinePreflight: (request) => offlineCall('prepare_offline_preflight', request),
    startOfflinePreflight: (request) => offlineCall('start_offline_preflight', request),
    offlinePreflightStatus: () => offlineCall('offline_preflight_status', {}),
    cancelOfflinePreflight: (operationId, ownerGeneration) => offlineCall('cancel_offline_preflight', { operationId, ownerGeneration }),
    subscribeOfflinePreflight: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'offline_preflight_unavailable' };
        return await listen(OFFLINE_PREFLIGHT_EVENT, (value) => onStatus(parseOfflinePreflightStatus(value)));
      } catch (error) { throw offlinePreflightError(error); }
    },
    pickArtifactInspection: (request) => artifactCall('artifact_inspection_pick', request),
    discardArtifactInspection: (request) => artifactCall('artifact_inspection_discard', request),
    prepareArtifactInspection: (request) => artifactCall('artifact_inspection_prepare', request),
    startArtifactInspection: (request) => artifactCall('artifact_inspection_start', request),
    artifactInspectionStatus: () => artifactCall('artifact_inspection_status', {}),
    cancelArtifactInspection: (operationId, ownerGeneration) => artifactCall('artifact_inspection_cancel', { operationId, ownerGeneration }),
    subscribeArtifactInspection: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'artifact_inspection_unavailable' };
        return await listen(ARTIFACT_INSPECTION_EVENT, (value) => onStatus(parseArtifactInspectionStatus(value)));
      } catch (error) { throw artifactInspectionError(error); }
    },
    startEnvironmentDiagnostics: (request) => diagnosticsCall('start_environment_diagnostics', request),
    cancelEnvironmentDiagnostics: (runId, ownerGeneration) => diagnosticsCall('cancel_environment_diagnostics', { runId, ownerGeneration }),
    environmentDiagnosticsStatus: () => diagnosticsCall('environment_diagnostics_status', {}),
    subscribeEnvironmentDiagnostics: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'environment_diagnostics_unavailable' };
        return await listen(ENVIRONMENT_DIAGNOSTICS_EVENT, (value) => onStatus(parseEnvironmentDiagnosticsStatus(value)));
      } catch (error) { throw environmentDiagnosticsError(error); }
    },
    proposeGitHubSetup: async (input) => {
      try {
        if (!githubSetupRequestFits(input)) throw { code: 'invalid_request' };
        // Closed arguments, no project path/identity, values, tokens or flags.
        // Copy before await so a retained test double/caller cannot rebind it.
        const request = structuredClone(input);
        const value = await call<unknown>('propose_github_setup', {
          draft: structuredClone(request.draft), toolingRepository: request.toolingRepository,
          toolingSha: request.toolingSha, suppliedSnapshot: structuredClone(request.suppliedSnapshot),
        });
        const result = parseGitHubSetupResult(value);
        if (!result || !githubSetupResultMatches(result, request)) throw { code: 'GitHubSetupResponseInvalid' };
        return structuredClone(result);
      } catch (error) { throw githubSetupError(error); }
    },
    agentVersionEdit: createVersionEditAgentApi(mode, invoke, listen),
    agentConfiguration: createConfigurationApi(mode, invoke, listen),
    agentInitialization: createInitializationAgentApi(mode, invoke, listen),
    agentWorkflowEdit: createWorkflowEditAgentApi(mode, invoke, listen),
    agentMetadataText: createMetadataServiceApi(mode, invoke, listen),
    openConfigEdit: (projectId) => call<ConfigEditStatus>('open_config_edit', { projectId }),
    openConfigRecovery: (projectId) => call<ConfigEditStatus>('open_config_edit', { projectId, intent: 'recover' }),
    prepareConfigRecovery: (sessionId, revision) => call<ConfigEditStatus>('prepare_config_edit', { sessionId, revision, intent: 'recover' }),
    applyConfigRecovery: (sessionId, planToken) => call<ConfigEditStatus>('apply_config_edit', { sessionId, planToken, intent: 'recover' }),
    prepareConfigEdit: ({ sessionId, revision, expectedBase, draft, draftRevision, baselineGeneration }) =>
      call<ConfigEditStatus>('prepare_config_edit', { sessionId, revision, expectedBase, draft, draftRevision, baselineGeneration }),
    applyConfigEdit: (sessionId, planToken) => call<ConfigEditStatus>('apply_config_edit', { sessionId, planToken }),
    closeConfigEdit: (sessionId) => call<ConfigEditStatus>('close_config_edit', { sessionId }),
    configEditStatus: () => call<ConfigEditStatus>('config_edit_status', {}),
    subscribeConfigEdit: async (onStatus) => {
      if (mode !== 'native' || !listen) throw { code: 'NativeBridgeRequired', message: 'Native edit status events are unavailable. Saving is disabled.', retryable: false } satisfies ApiError;
      try { return await listen('config-edit-state', onStatus); }
      catch (error) { throw apiError(error); }
    },
    openProjectInitialization: (request) => initializationCall('project_initialization_open',request),
    prepareProjectInitialization: (sessionId,revision,intent) => initializationCall('project_initialization_prepare',{sessionId,revision,intent}),
    applyProjectInitialization: (sessionId,planToken,intent) => initializationCall('project_initialization_apply',{sessionId,planToken,intent}),
    discardProjectInitialization: (sessionId) => initializationCall('project_initialization_discard',{sessionId}),
    projectInitializationStatus: () => initializationCall('project_initialization_status',{}),
    subscribeProjectInitialization: async (onStatus) => {
      if(mode!=='native'||!listen)throw initializationError({code:'NativeBridgeRequired'});
      try{return await listen('project-initialization-state-changed',onStatus);}catch(error){throw initializationError(error);}
    },
    openGitHubWorkflowRecovery: (projectId) => workflowCall('github_workflow_edit_open', { projectId, intent: 'recover' }),
    prepareGitHubWorkflowRecovery: (sessionId, revision) => workflowCall('github_workflow_edit_prepare', { sessionId, revision, intent: 'recover' }),
    applyGitHubWorkflowRecovery: (sessionId, planToken) => workflowCall('github_workflow_edit_apply', { sessionId, planToken, intent: 'recover' }),
    openGitHubWorkflowEdit: (projectId) => workflowCall('github_workflow_edit_open', { projectId }),
    prepareGitHubWorkflowEdit: (request) => workflowCall('github_workflow_edit_prepare', request),
    applyGitHubWorkflowEdit: (sessionId, planToken) => workflowCall('github_workflow_edit_apply', { sessionId, planToken }),
    closeGitHubWorkflowEdit: (sessionId) => workflowCall('github_workflow_edit_close', { sessionId }),
    githubWorkflowEditStatus: () => workflowCall('github_workflow_edit_status', {}),
    subscribeGitHubWorkflowEdit: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'NativeBridgeRequired' };
        return await listen('github-workflow-edit-status', onStatus);
      } catch (error) { throw workflowEditError(error); }
    },
    openReleaseVersionEdit: (request) => versionCall('reservationId' in request ? 'version_reserve_edit' : 'release_version_edit_open', request),
    prepareReleaseVersionEdit: (request) => versionCall('release_version_edit_prepare', request),
    applyReleaseVersionEdit: (sessionId, planToken, intent) => versionCall('release_version_edit_apply',
      intent === undefined ? { sessionId, planToken } : { sessionId, planToken, intent }),
    closeReleaseVersionEdit: (sessionId) => versionCall('release_version_edit_close', { sessionId }),
    releaseVersionEditStatus: () => versionCall('release_version_edit_status', {}),
    subscribeReleaseVersionEdit: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'VersionEditUnavailable' };
        return await listen(VERSION_EDIT_EVENT, onStatus);
      } catch (error) { throw versionEditError(error); }
    },
    observeMetadataText: (request) => metadataCall('metadata_text_observe', request, parseMetadataTextObservation),
    validateMetadataText: (request) => metadataCall('metadata_text_validate', request, parseMetadataTextValidation),
    openMetadataTextEdit: (request) => metadataCall('metadata_text_edit_open', request, parseMetadataTextEditStatus),
    prepareMetadataTextEdit: (request) => metadataCall('metadata_text_edit_prepare', request, parseMetadataTextEditStatus),
    applyMetadataTextEdit: (sessionId, planToken, intent) => metadataCall('metadata_text_edit_apply',
      intent === undefined ? { sessionId, planToken } : { sessionId, planToken, intent }, parseMetadataTextEditStatus),
    closeMetadataTextEdit: (sessionId) => metadataCall('metadata_text_edit_close', { sessionId }, parseMetadataTextEditStatus),
    metadataTextEditStatus: () => metadataCall('metadata_text_edit_status', {}, parseMetadataTextEditStatus),
    subscribeMetadataTextEdit: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'MetadataTextUnavailable' };
        return await listen('metadata-text-edit-status', onStatus);
      } catch (error) { throw metadataTextError(error); }
    },
    githubConnectionStatus: () => connectionCall('github_connection_status', {}),
    connectGitHubToken: (args) => connectionCall('github_connection_connect_token', args),
    refreshGitHubConnection: (args) => connectionCall('github_connection_refresh', args),
    disconnectGitHubConnection: (args) => connectionCall('github_connection_disconnect', args),
    subscribeGitHubConnection: (onStatus) => {
      if (mode !== 'native' || !listen) return Promise.reject(githubConnectionError({ code: 'github_connection_refused_runtime_unavailable' }));
      try { return listen(GITHUB_CONNECTION_EVENT, (value) => onStatus(parseGitHubConnectionStatus(value))).catch(connectionRejection); }
      catch (error) { return Promise.reject(githubConnectionError(error)); }
    },
    githubPublicationStatus: () => publicationCall('github_setup_publication_status', {}),
    githubPublicationPrepare: (args) => publicationCall('github_setup_publication_prepare', args),
    githubPublicationPublish: (args) => publicationCall('github_setup_publication_publish', args),
    githubPublicationPending: (args) => publicationCall('github_setup_publication_pending', args),
    githubPublicationReconcile: (args) => publicationCall('github_setup_publication_reconcile', args),
    githubPublicationDiscard: (args) => publicationCall('github_setup_publication_discard', args),
    githubPublicationCancel: (operationId) => publicationCall('github_setup_publication_cancel', { operationId }),
    subscribeGitHubPublication: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'github_setup_publication_refused_runtime_unavailable' };
        return await listen(PUBLICATION_EVENT, (value) => onStatus(parsePublicationStatus(value)));
      } catch (error) { throw publicationError(error); }
    },
    githubRemoteSetupStatus: () => githubRemoteSetupCall('github_remote_setup_status', {}),
    githubRemoteSetupPrepare: (args) => githubRemoteSetupCall('github_remote_setup_prepare', args),
    githubRemoteSetupApply: (args) => githubRemoteSetupCall('github_remote_setup_apply', args),
    githubRemoteSetupDiscard: (args) => githubRemoteSetupCall('github_remote_setup_discard', args),
    githubRemoteSetupCancel: (operationId) => githubRemoteSetupCall('github_remote_setup_cancel', { operationId }),
    subscribeGitHubRemoteSetup: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'github_remote_setup_refused_runtime_unavailable' };
        return await listen(GITHUB_REMOTE_SETUP_EVENT, (value) => onStatus(parseGitHubRemoteSetupStatus(value)));
      } catch (error) { throw githubRemoteSetupError(error); }
    },
    githubHistoryStatus: () => githubHistoryCall('github_history_status', {}),
    startGitHubHistory: (args) => githubHistoryCall('github_history_start', args),
    downloadGitHubCandidate: (args) => githubHistoryCall('github_history_download_primary', args),
    cancelGitHubHistory: (args) => githubHistoryCall('github_history_cancel', args),
    subscribeGitHubHistory: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'github_history_refused_runtime_unavailable' };
        return await listen(GITHUB_HISTORY_EVENT, (value) => onStatus(parseGitHubHistoryStatus(value)));
      } catch (error) { throw githubHistoryError(error); }
    },
    githubPreflightStatus: () => githubPreflightCall('github_preflight_status', {}),
    prepareGitHubPreflight: (args) => githubPreflightCall('github_preflight_prepare', args),
    dispatchGitHubPreflight: (args) => githubPreflightCall('github_preflight_dispatch', args),
    trackGitHubPreflight: (args) => githubPreflightCall('github_preflight_track', args),
    reconcileGitHubPreflight: (args) => githubPreflightCall('github_preflight_reconcile', args),
    loadGitHubPreflightPending: (args) => githubPreflightCall('github_preflight_pending', args),
    cancelGitHubPreflight: (args) => githubPreflightCall('github_preflight_cancel', args),
    subscribeGitHubPreflight: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'github_preflight_refused_runtime_unavailable' };
        return await listen(GITHUB_PREFLIGHT_EVENT, (value) => onStatus(parseGitHubPreflightStatus(value)));
      } catch (error) { throw githubPreflightError(error); }
    },
    githubReleaseStatus: () => githubReleaseCall('github_release_status', {}),
    prepareGitHubRelease: (args) => githubReleaseCall('github_release_prepare', args),
    dispatchGitHubRelease: (args) => githubReleaseCall('github_release_dispatch', args),
    trackGitHubRelease: (args) => githubReleaseCall('github_release_track', args),
    reconcileGitHubRelease: (args) => githubReleaseCall('github_release_reconcile', args),
    loadGitHubReleasePending: (args) => githubReleaseCall('github_release_pending', args),
    cancelGitHubRelease: (args) => githubReleaseCall('github_release_cancel', args),
    subscribeGitHubRelease: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'github_release_refused_runtime_unavailable' };
        return await listen(GITHUB_RELEASE_EVENT, (value) => onStatus(parseGitHubReleaseStatus(value)));
      } catch (error) { throw githubReleaseError(error); }
    },
    uploadKeyStatus: (request) => uploadKeyCall('upload_key_status', request),
    prepareUploadKey: (request) => uploadKeyCall('upload_key_prepare', request),
    createUploadKey: (request) => uploadKeyCall('upload_key_create', request),
    recoverUploadKey: (request) => uploadKeyCall('upload_key_recover', request),
    assetStatus: () => assetCall('vault_status', {}),
    openAssetSession: (storageMode = 'session') => assetCall('vault_open', { mode: storageMode }),
    prepareVaultInitialize: () => assetCall('vault_prepare_initialize', {}),
    unlockVault: () => assetCall('vault_unlock', {}),
    setAssetContext: (request) => assetCall('asset_context', { ...request }),
    chooseAsset: (request) => assetCall('asset_choose', { ...request }),
    prepareCredential: (request) => assetCall('credential_prepare', { ...request }),
    prepareAssetDelete: (record) => assetCall('vault_prepare_delete', { ...record }),
    exportCredentialBackup: (request) => assetCall('vault_backup_export', request),
    importCredentialBackup: (request) => assetCall('vault_backup_import', request),
    commitAsset: (previewToken) => assetCall('vault_commit', { previewToken }),
    bindAsset: (previewToken) => assetCall('vault_bind', { previewToken }),
    discardAsset: (operationId) => assetCall('vault_discard', { operationId }),
    lockAssetSession: () => assetCall('vault_lock', { discardSession: true }),
    subscribeAssets: async (onStatus) => {
      try {
        if (mode !== 'native' || !listen) throw { code: 'AssetSessionUnavailable' };
        return await listen('asset-session-state', onStatus);
      } catch (error) { throw assetError(error); }
    },
  };
}
