import type { LocalStoreReconcileApi } from './localStoreReconcileTypes.ts';
import type { LocalStoreExecuteApi } from './localStoreExecuteTypes.ts';
import type { LocalStorePrepareApi } from './localStorePrepareTypes.ts';
import type { LocalHistoryApi } from './localReleaseHistoryTypes.ts';
import type { LocalStorePreflightApi } from './localStorePreflightTypes.ts';
import type { PublicationApi } from './githubPublicationTypes.ts';
import type { ArtifactInspectionApi } from './artifactInspectionTypes.ts';
import type { ProjectInitializationApi } from './projectInitializationTypes.ts';
import type { InstallationDescription, InstallationRevealResult, InstallationStatus, InstallationPreparationStatus } from './installation.ts';
import type { AssetSessionApi } from './assetSessionTypes.ts';
import type { GitHubWorkflowEditApi } from './githubWorkflowEditTypes.ts';
import type { GitHubConnectionApi, GitHubConnectionHelp } from './githubConnectionTypes.ts';
import type { GitHubRemoteSetupApi } from './GitHubRemoteSetupTypes.ts';
import type { GitHubPreflightApi } from './githubPreflightTypes.ts';
import type { GitHubReleaseApi } from './githubReleaseTypes.ts';
import type { GitHubHistoryApi } from './githubHistoryTypes.ts';
import type { MetadataTextApi, MetadataTextGuide } from './metadataText.ts';
import type { EnvironmentRequest, EnvironmentResult } from './environment.ts';
import type { EnvironmentDiagnosticsApi } from './environmentDiagnosticsTypes.ts';
import type { ReleaseVersionApi } from './releaseVersion.ts';
import type { ReleaseVersionEditApi, VersionEditGuide } from './releaseVersionEdit.ts';
import type { CandidateEvidenceApi } from './candidateEvidence.ts';
import type { LifecycleEvidenceApi } from './lifecycleEvidence.ts';
import type { OfflinePreflightApi, SavedConfigContent } from './offlinePreflightTypes.ts';
import type { AndroidBuildApi } from './androidBuildTypes.ts';
import type { ProjectRecoveryApi } from './projectRecoveryTypes.ts';
import type { IOSArchiveApi } from './iosArchiveTypes.ts';

// Closed passive service contracts. Python owns field policy and assurance.
export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonValue[];
export interface JsonObject { [key: string]: JsonValue }

export interface Issue {
  code: string;
  status: 'INVALID' | 'SKIP';
  message: string;
  remediation: string;
}

export interface Assurance {
  basis: 'static-text' | 'schema-policy';
  projectCodeExecuted: false;
  toolsProbed: false;
  credentialsRead: false;
  gitObserved: false;
  storeContacted: false;
  writesPerformed: false;
  releaseReadiness: 'unknown';
}

export interface HelpContent {
  label: string;
  requiredness: 'required' | 'optional' | 'conditional';
  requiredWhen: string;
  what: string;
  why: string;
  where: string;
  format: string;
  failure: string;
}

export interface FieldHelp extends HelpContent {
  path: string;
  section: string;
  input: 'text' | 'boolean' | 'number' | 'enum' | 'string-list' | 'argv' | 'commands';
  options?: string[];
  example?: JsonValue;
}

export interface CredentialHelp extends Omit<HelpContent, 'label'> {
  name: string;
  kind: string;
  platform: string;
  stages: string[];
  alternatives: string[];
}

export type CredentialKindId = 'android-keystore' | 'android-firebase' | 'apple-p12' | 'apple-profile' | 'asc-p8' | 'ios-firebase' | 'google-wif' | 'project-read-token' | 'apple-review-contact' | 'apple-review-demo' | 'operation-commitment' | 'google-service-account';
export interface CredentialGuideField extends HelpContent {
  id: string;
  requirement: string;
  alternatives: string[];
  input: 'file' | 'secret' | 'text';
  maxBytes: number | null;
  suffixes: string[];
  requiredness: 'conditional';
}
export interface CredentialKind {
  id: CredentialKindId;
  label: string;
  platform: 'android' | 'ios' | 'project';
  defaultLabel: string;
  fields: CredentialGuideField[];
  plannedChecks: string[];
  notVerified: string[];
}
export interface CredentialGuide {
  schemaVersion: 1;
  policyVersion: 'credential-policy-v1';
  availability: 'guide-only';
  kinds: CredentialKind[];
  controls: (HelpContent & { id: string })[];
  states: { id: string; label: string; meaning: string }[];
}

export interface RequirementDescriptor {
  name: string;
  kind: string;
  stage: string;
  platform: string;
  environment: string;
  alternatives: string[];
  reason: string;
  state: 'unknown';
}

export interface Capabilities {
  coreVersion: string;
  apiVersion: 1;
  hostPlatform: 'linux' | 'macos' | 'windows' | 'other';
  mode: 'read-only-foundation';
  methods: { method: string; available: boolean; reason: string }[];
  actions: { id: string; available: false; reason: string }[];
  limitations: string[];
}

export interface Catalog {
  schemaVersion: 1;
  schema: JsonObject;
  fields: FieldHelp[];
  credentials: CredentialHelp[];
  credentialGuide: CredentialGuide | null;
  metadata: MetadataRules | null;
  metadataText: MetadataTextGuide | null;
  releaseVersionEdit: VersionEditGuide | null;
  githubSetup: GitHubSetupHelp;
  githubConnection: GitHubConnectionHelp | null;
  assurance: Assurance;
}

// Passive GitHub setup DTOs. Pins and digests are assertions, not authority.
export type GitHubWorkflowId = 'preflight' | 'candidate' | 'external-testing' | 'production-submit';
export type GitHubWorkflowPath = '.github/workflows/mobile-preflight.yml' | '.github/workflows/mobile-candidate.yml' | '.github/workflows/mobile-external-testing.yml' | '.github/workflows/mobile-production-submit.yml';
export type GitHubSetupStage = 'candidate' | 'external-testing' | 'production';
export type GitHubGuidanceId = 'source-authority' | 'protected-environments' | 'runner-policy' | 'credentials' | 'preflight-and-releases' | 'scope';
export interface GitHubHelpText {
  label: string;
  what: string;
  why: string;
  where: string;
  format: string;
  failure: string;
}
export interface GitHubSetupHelp {
  schemaVersion: 1;
  inputs: (GitHubHelpText & (
    { id: 'toolingRepository' | 'toolingSha'; requiredness: 'required' } |
    { id: 'suppliedSnapshot'; requiredness: 'optional' }
  ))[];
  guidance: (GitHubHelpText & { id: GitHubGuidanceId })[];
}
export type GitHubWorkflowAssertion =
  | { id: GitHubWorkflowId; state: 'absent' }
  | { id: GitHubWorkflowId; state: 'present'; byteLength: number; sha256: string };
export interface GitHubSuppliedSnapshot { workflows: GitHubWorkflowAssertion[] }
export interface GitHubSetupRequest {
  draft: JsonObject;
  toolingRepository: string;
  toolingSha: string;
  suppliedSnapshot: GitHubSuppliedSnapshot | null;
}
export interface GitHubProposalFacts {
  githubContacted: false;
  repositoryObserved: false;
  toolingRefResolved: false;
  templateCompatibility: 'unknown';
  comparisonBasis: 'caller-supplied-digest-summary';
  snapshotProvided: boolean;
  applyAvailable: false;
}
export interface GitHubRequirement extends RequirementDescriptor {
  kind: 'secret' | 'variable' | 'file' | 'manual';
  stage: GitHubSetupStage;
  platform: 'android' | 'ios' | 'project';
  environment: 'mobile-candidate' | 'mobile-external-testing' | 'mobile-production';
}
export type GitHubComparison = 'not-supplied' | 'reported-absent' | 'supplied-digest-match' | 'supplied-digest-differs';
export interface GitHubWorkflowProposal {
  id: GitHubWorkflowId;
  path: GitHubWorkflowPath;
  content: string;
  byteLength: number;
  sha256: string;
  comparison: GitHubComparison;
}
type GitHubAssurance = Assurance & { basis: 'schema-policy' };
interface GitHubInvalidIssue extends Issue {
  code: 'config.invalid';
  status: 'INVALID';
  message: 'Configuration does not satisfy the shared core format/policy rules; review the draft and contextual field guidance.';
  remediation: 'Correct the input and validate again; no changes were saved.';
}
interface GitHubResultBase {
  schemaVersion: 1;
  facts: GitHubProposalFacts;
  assurance: GitHubAssurance;
}
export interface GitHubSetupInvalid extends GitHubResultBase {
  state: 'invalid';
  validation: { valid: false; state: 'invalid'; issues: [GitHubInvalidIssue]; requirements: []; assurance: GitHubAssurance };
}
export interface GitHubSetupProposed extends GitHubResultBase {
  state: 'proposed';
  validation: { valid: true; state: 'format-valid'; issues: []; requirements: GitHubRequirement[]; assurance: GitHubAssurance };
  templateSet: { coreVersion: string; resourceVersion: 1; resourceSha256: string };
  tooling: { repository: string; sha: string; schemaReference: string; state: 'format-only' };
  workflows: GitHubWorkflowProposal[];
  settings: {
    configPath: 'release/mobile-release.json';
    sourcePolicy: { candidateBranch: string; productionBranch: string; basis: 'configured-policy' };
    environments: { stage: GitHubSetupStage; name: GitHubRequirement['environment'] }[];
    guidanceIds: GitHubGuidanceId[];
  };
}
export type GitHubSetupResult = GitHubSetupInvalid | GitHubSetupProposed;

export interface MetadataRules {
  requiredLocaleText: { android: string[]; ios: string[] };
  textLimits: Record<string, number>;
  androidReleaseNoteLimit: number;
  maxFileBytes: number;
  maxFiles: number;
  maxArchiveBytes: number;
  supportedSuffixes: string[];
  assurance: 'format-rules-only';
}

export interface ValidationResult {
  valid: boolean;
  state: 'invalid' | 'format-valid';
  issues: Issue[];
  requirements: RequirementDescriptor[];
  assurance: Assurance;
}

// Pure preparation only: no roots, file authority, mutation revision or tokens.
export interface SuggestionHints {
  platforms?: ('android' | 'ios')[];
  androidApplicationId?: string;
  iosBundleId?: string;
  versionSource?: string;
  versionNameKey?: string;
  versionBuildKey?: string;
}

export interface ConfigSuggestion {
  schemaVersion: 1;
  draft: JsonObject;
  platformSelectionRequired: boolean;
  provenance: { path: string; source: 'hint' | 'default' | 'example'; reason: string }[];
  validation: ValidationResult;
  assurance: Assurance;
}

export interface FieldContext {
  path: string;
  state: 'required' | 'optional' | 'forbidden' | 'unknown';
  present: boolean;
  reason: string;
}

export interface ValueSummary {
  present: boolean;
  type?: 'null' | 'boolean' | 'number' | 'string' | 'array' | 'object';
  // Immediate items for arrays or own keys for objects; never string length.
  count?: number;
}

export interface ConfigPreview {
  schemaVersion: 1;
  validation: ValidationResult;
  comparison: {
    baseProvided: boolean;
    kind: 'proposed-create' | 'compare';
    state: 'complete' | 'partial';
    semanticallyChanged: boolean;
    counts: { added: number; changed: number; removed: number };
    changes: { path: string; operation: 'add' | 'change' | 'remove'; before: ValueSummary; after: ValueSummary }[];
    unreviewedCount: number;
  };
  fields: FieldContext[];
  assurance: Assurance;
}

export interface ProjectSnapshot {
  root: string;
  observedAt: string;
  observationScope: 'single-request-non-atomic';
  config: {
    path: string;
    state: 'missing' | 'invalid' | 'format-valid' | 'unavailable';
    content: SavedConfigContent | null;
    data: JsonObject | null;
    issues: Issue[];
  };
  discovery: {
    state: 'unverified';
    partial: boolean;
    hints: JsonObject;
    scan: { entries: number; sourceFiles: number; sourceBytes: number; excludedEntries: number };
    limits: { [key: string]: number };
  };
  assurance: Assurance;
  issues: Issue[];
  setupAnalysis?: JsonObject;
  scriptDiscovery?: JsonObject;
}

export interface ProjectReference { id: string; name: string; path: string }
export type ProjectPathField = 'version.source' | 'ios.project' | 'ios.workspace' | 'metadata.root';
export interface ProjectPathRequest { projectId: string; field: ProjectPathField }
export interface ProjectPathSelection extends ProjectPathRequest { relativePath: string }
export interface ApiError { code: string; message: string; retryable: false }

export interface AppInfo {
  appName: string;
  appVersion: string;
  runtime: {
    state: 'available' | 'unavailable' | 'disabled';
    reason: string | null;
    mode: 'bundled' | 'development' | 'unavailable';
  };
  capabilities: Capabilities | null;
  xcodeSetup?: { guidance: string; state: 'check-installation' | 'update-macos' | 'install-full-xcode' | 'select-pinned-version' | 'install-ios-sdk' | 'detected' } | null;
  localBuildPlatforms?: { android: boolean; androidSigning?: boolean; ios: boolean };
  // Optional additive profile DATA. It grants neither a live native request
  // nor availability of any core method or asset-session operation.
  projectSelection?: { available: boolean; reason: string | null };
  // A separate installed-project profile, never the compatibility folder picker.
  projectPathSelection?: { available: boolean; reason: string | null };
  // Optional profile description, not an installation or signing assessment.
  installation?: InstallationDescription | null;
}

export type BridgeMode = 'native' | 'preview' | 'unavailable';

// Dedicated native edit owner, not methods on the passive query service.
// Tokens are opaque 32-lowercase-hex strings; all counters are bounded u32.
export type EditAvailability = 'available' | 'unsupported_platform' | 'runtime_unqualified' | 'cleanup_unknown' | 'shutdown' | 'other_edit_active';
export type NativeEditReason = 'none' | 'discarded' | 'cancelled' | 'active_timeout' | 'review_expired' | 'caller_lost' | 'window_lost' | 'shutdown' | 'runtime_unavailable' | 'spawn_failed' | 'protocol_error' | 'io_error' | 'output_limit' | 'cleanup_unknown';
export type CoreEditReason = 'none' | 'invalid_params' | 'invalid_config' | 'ignore_conflict' | 'stale_revision' | 'pending_state' | 'busy' | 'cancelled' | 'filesystem_error' | 'custody_unknown' | 'unsupported_platform';
export interface CoreEditOutcome {
  effect: 'not_started' | 'unchanged' | 'rolled_back' | 'committed' | 'unknown';
  journal: 'not_created' | 'clean' | 'recovery_required' | 'unknown';
  resources: 'settled' | 'unknown';
  reason: CoreEditReason;
}
export type FixedIgnoreLine = '.mobile-release/' | '.mobile-release-init-prepare/' | '.mobile-release-init/' | '.mobile-release-init-cleanup/' |
  '.mobile-release-metadata-text-prepare/' | '.mobile-release-metadata-text/' | '.mobile-release-metadata-text-cleanup/' |
  '.mobile-release-version-prepare/' | '.mobile-release-version/' | '.mobile-release-version-cleanup/' |
  '.mobile-release-metadata-images-prepare/' | '.mobile-release-metadata-images/' | '.mobile-release-metadata-images-cleanup/';
export interface PreparedConfigView {
  schemaVersion: 1;
  files: [
    { path: 'release/mobile-release.json'; action: 'create' | 'replace' | 'preserve'; beforeBytes: number | null; afterBytes: number },
    { path: '.gitignore'; action: 'create' | 'append' | 'preserve'; beforeBytes: number | null; afterBytes: number },
  ];
  createReleaseDirectory: boolean;
  rewritesConfigFormatting: boolean;
  ignoreAdditions: FixedIgnoreLine[];
  preview: ConfigPreview;
}
export type ConfigRecoveryAction = 'preparing_cleanup' | 'rollback' | 'committed_cleanup' | 'rolled_back_cleanup';
export interface ConfigRecoveryFact { size: number; mode: number; sha256: string }
export interface ConfigRecoveryView {
  schemaVersion: 1;
  kind: 'recovery';
  state: 'idle' | 'conflict' | 'recoverable';
  action: ConfigRecoveryAction | null;
  transactionId: string | null;
  files: { id: 'configuration' | 'root-ignore'; path: 'release/mobile-release.json' | '.gitignore';
    action: 'preserve' | 'remove' | 'restore'; before: ConfigRecoveryFact | null; after: ConfigRecoveryFact | null }[];
  privateCleanup: { fileCount: number; directoryCount: number; scope: 'inspected-configuration-journal-only' };
}
export interface ConfigRecoveryDetails {
  checkout: { revision: string; view: ConfigRecoveryView } | null;
  prepared: { revision: string; planToken: string; view: ConfigRecoveryView } | null;
}
export interface ConfigEditProjection {
  projectId: string;
  sessionId: string;
  ownerGeneration: string;
  phase: 'opening' | 'editing' | 'preparing' | 'reviewing' | 'applying' | 'finalizing' | 'final' | 'unknown';
  reviewRemainingMs: number;
  checkout: { revision: string; base: JsonObject | null } | null;
  prepared: { revision: string; planToken: string; draftRevision: number; baselineGeneration: number; view: PreparedConfigView } | null;
  // Omitted on the normal wire; explicit recovery never fabricates normal details.
  recovery?: ConfigRecoveryDetails;
  applySubmitted: boolean;
  coreOutcome: CoreEditOutcome | null;
  nativeReason: NativeEditReason;
  nativeFinality: 'pending' | 'settled' | 'unknown';
  lateSettled: boolean;
}
export interface ConfigEditStatus {
  schemaVersion: 1;
  windowGeneration: string;
  statusRevision: number;
  capability: { available: boolean; reason: EditAvailability };
  active: ConfigEditProjection | null;
  lastTerminal: ConfigEditProjection | null;
}
export interface PrepareConfigEditRequest {
  sessionId: string;
  revision: string;
  expectedBase: JsonObject | null;
  draft: JsonObject;
  draftRevision: number;
  baselineGeneration: number;
}

export interface DesktopApi extends LocalStoreReconcileApi, LocalStoreExecuteApi, LocalStorePrepareApi, LocalHistoryApi, LocalStorePreflightApi, PublicationApi, ArtifactInspectionApi, ProjectInitializationApi, AssetSessionApi, GitHubRemoteSetupApi, GitHubWorkflowEditApi, GitHubConnectionApi, GitHubPreflightApi, GitHubReleaseApi, GitHubHistoryApi, MetadataTextApi, ReleaseVersionEditApi, EnvironmentDiagnosticsApi, ReleaseVersionApi, CandidateEvidenceApi, LifecycleEvidenceApi, OfflinePreflightApi, AndroidBuildApi, IOSArchiveApi, ProjectRecoveryApi {
  mode: BridgeMode;
  // A closed, native-host-bound read-access port. Preview has no such service.
  readonly applicationRead?: import('./cliReadAccessController.ts').CliReadAccessPort;
  readonly projectIdentity?: import('./projectIdentityNative.ts').ProjectIdentityApi | null;
  readonly agentIdentity?: import('./projectIdentityNative.ts').AgentIdentityApi | null;
  readonly agentVersionEdit?: import('./serviceVersionEditProtocol.ts').VersionEditAgentApi | null;
  readonly agentMetadataText?: import('./serviceMetadataTextProtocol.ts').MetadataServiceApi | null;
  readonly agentConfiguration?: import('./serviceConfigurationProtocol.ts').ConfigurationApi | null;
  readonly agentInitialization?: import('./serviceInitializationProtocol.ts').InitializationAgentApi | null;
  readonly agentWorkflowEdit?: import('./serviceWorkflowEditProtocol.ts').WorkflowEditAgentApi | null;
  readonly agentIdentityActions?: import('./agentIdentityActions.ts').AgentIdentityActionApi | null;
  readonly agentLocalChecks?: import('./agentLocalChecks.ts').AgentLocalCheckApi | null;
  readonly agentAndroidBuild?: import('./agentAndroidBuild.ts').AgentAndroidBuildApi | null;
  readonly agentIOSArchive?: import('./agentIOSArchive.ts').AgentIOSArchiveApi | null;
  readonly agentGitCommit?: import('./service_git_commit_permission.ts').GitCommitApi | null;
  readonly agentGitRepository?: import('./service_git_repository_permission.ts').GitRepositoryPermissionApi | null;
  readonly agentGitRemote?: import('./service_git_remote_permission.ts').GitRemotePermissionApi | null;
  readonly agentGitIndex?: import('./service_git_permission.ts').PermissionApi<import('./service_git_permission.ts').GitIndexApproval> | null;
  readonly githubDevice?: import('./githubDeviceConnectionProtocol.ts').GitHubDeviceApi | null;
  readonly githubGhEntry?: import('./githubGhEntryProtocol.ts').GitHubGhApi | null;
  readonly gitRead?: import('./gitReadProtocol.ts').GitReadApi | null;
  readonly versionReserve?: import('./versionReserve.ts').VersionReservePort | null;
  readonly versionReserveReview?: import('./versionReserveReview.ts').ReserveReviewPort | null;
  readonly agentUploadKeyAccess?: import('./agentUploadKeyAccess.ts').AgentUploadKeyAccessPort | null;
  readonly agentVersionReserveAccess?: import('./agentVersionReserveAccess.ts').AgentVersionReserveAccessPort | null;
  readonly agentGithubAction?: import('./agentGithubActionAccess.ts').AgentGithubActionPort | null;
  readonly agentApplePreparation?: import('./agentApplePreparation.ts').ApplePreparationPort | null;
  readonly agentAppleProvisioning?: import('./agentAppleProvisioning.ts').AppleCliPort | null;
  readonly agentToolSetup?: import('./agentToolSetup.ts').AgentToolSetupPort | null;
  readonly agentStorePreparation?: import('./agentStorePreparation.ts').StorePreparationPort | null;
  readonly agentLocalHistory?: import('./agentLocalHistoryProtocol.ts').AgentLocalHistoryPort | null;
  readonly agentStoreAccess?: import('./agentStoreAccess.ts').AgentStoreAccessPort | null;
  readonly versionEnrollment?: import('./versionEnrollment.ts').VersionEnrollmentPort | null;
  readonly agentVersionEnrollment?: import('./agentVersionEnrollment.ts').AgentVersionEnrollmentPort | null;
  readonly githubRepositoryCreate?: import('./githubRepositoryCreateProtocol.ts').RepositoryCreatePort | null;
  readonly githubActivity?: import('./githubActivityProtocol.ts').GitHubActivityPort | null;
  readonly githubPullRequest?: import('./githubPullRequestProtocol.ts').PullRequestPort | null;
  readonly githubActionsRetry?: import('./githubActionsRetryProtocol.ts').ActionsRetryPort | null;
  readonly githubPlayCleanup?: import('./githubPlayCleanupProtocol.ts').PlayCleanupPort | null;
  readonly gitLocal?: import('./gitLocalProtocol.ts').GitLocalApi | null;
  // Fixed original native owner only; no preview or generic transport fallback.
  readonly toolAcquisition?: import('./toolAcquisitionNative.ts').ToolAcquisitionApi | null;
  readonly appleProvisioning?: import('./appleProvisioningNative.ts').AppleProvisioningApi | null;
  appInfo(): Promise<AppInfo>;
  setWindowTheme?: (theme: 'light' | 'dark' | 'system') => Promise<void>;
  revealInstallation(): Promise<InstallationRevealResult>;
  installationStatus(): Promise<InstallationStatus>;
  inspectInstallation(): Promise<InstallationStatus>;
  cancelInstallation(input: { operationId: number }): Promise<InstallationStatus>;
  installationPreparationStatus(): Promise<InstallationPreparationStatus>;
  prepareInstallationQuit(input: { confirmation: string }): Promise<InstallationPreparationStatus>;
  chooseProject(): Promise<ProjectReference | null>;
  chooseProjectPath(request: ProjectPathRequest): Promise<ProjectPathSelection | null>;
  snapshot(projectId: string): Promise<ProjectSnapshot>;
  catalog(): Promise<Catalog>;
  validate(draft: JsonObject): Promise<ValidationResult>;
  suggestConfig(hints: SuggestionHints): Promise<ConfigSuggestion>;
  configPreview(base: JsonObject | null, draft: JsonObject): Promise<ConfigPreview>;
  proposeGitHubSetup(request: GitHubSetupRequest): Promise<GitHubSetupResult>;
  environmentRequirements(request: EnvironmentRequest): Promise<EnvironmentResult>;
  openConfigEdit(projectId: string): Promise<ConfigEditStatus>;
  openConfigRecovery(projectId: string): Promise<ConfigEditStatus>;
  prepareConfigRecovery(sessionId: string, revision: string): Promise<ConfigEditStatus>;
  applyConfigRecovery(sessionId: string, planToken: string): Promise<ConfigEditStatus>;
  prepareConfigEdit(request: PrepareConfigEditRequest): Promise<ConfigEditStatus>;
  applyConfigEdit(sessionId: string, planToken: string): Promise<ConfigEditStatus>;
  closeConfigEdit(sessionId: string): Promise<ConfigEditStatus>;
  configEditStatus(): Promise<ConfigEditStatus>;
  // Payloads are validated before any renderer state/authority is advanced.
  subscribeConfigEdit(onStatus: (status: unknown) => void): Promise<() => void>;
}

export type Page = 'dashboard' | 'settings' | 'environment' | 'credentials' | 'metadata' | 'github' | 'releases' | 'store-console' | 'artifacts' | 'recovery' | 'automation';
