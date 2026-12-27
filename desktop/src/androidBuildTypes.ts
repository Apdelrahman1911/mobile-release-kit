import type { LocalCandidateInputs } from './localReleaseHistoryTypes.ts';
import type { AndroidToolchainCatalogApi } from './androidToolchainCatalogTypes.ts';
import type { AndroidToolSourcesApi } from './androidToolSources.ts';
import type { AndroidToolRegistrationApi } from './androidToolRegistration.ts';
// Closed renderer comparison/projection DATA only. These types confer no
// consent, file custody, tool selection, execution, cleanup or native finality.
export interface AndroidBuildSavedConfig { bytes: number; sha256: string }
export interface AndroidBuildSavedVersion extends AndroidBuildSavedConfig { source: string; name: string; build: number }
export interface AndroidBuildSavedPair { savedConfig: AndroidBuildSavedConfig; savedVersion: AndroidBuildSavedVersion }
export type AndroidBuildArtifactValidation = { mode: 'structure-and-version'; uploadCertificateSha256: null } |
  { mode: 'upload-signature'; uploadCertificateSha256: string };
export interface AndroidSigningAssignment {
  kind: 'android-keystore' | 'android-firebase'; recordId: string; recordRevision: number; contextRevision: number;
}
export interface AndroidSigningSelection { mode: 'local-upload-key'; assignments: AndroidSigningAssignment[] }
export interface PrepareAndroidBuild extends AndroidBuildSavedPair {
  operation?: 'android-candidate-inputs'; action?: 'create';
  projectId: string; draftRevision: number; baselineGeneration: number; artifactValidation: AndroidBuildArtifactValidation; signing?: AndroidSigningSelection;
}
export interface AndroidBuildIdentity { operationId: string; ownerGeneration: string }
export interface StartAndroidBuild extends AndroidBuildIdentity { consentVersion: 'saved-android-build-inspect-v3' | 'saved-android-local-sign-v1' | 'local-android-candidate-inputs-v1' }
export interface AndroidBuildContext extends Omit<PrepareAndroidBuild, 'operation'> { platform: 'android'; operation: 'android-build-inspect' | 'android-build-sign' | 'android-candidate-inputs' }
export type AndroidBuildAvailability = 'available' | 'busy' | 'shutdown' | 'cleanup-unknown' | 'document-lost' |
  'unsupported-platform' | 'runtime-unqualified' | 'toolchain-unqualified';
export type AndroidBuildPhase = 'awaiting-consent' | 'starting' | 'running' | 'stopping' | 'terminal' | 'unknown';
export type AndroidBuildOutcome = 'complete' | 'refused' | 'failed' | 'cancelled' | 'timed-out' | 'unknown';
export type AndroidBuildReason = 'none' | 'cancelled' | 'context-changed' | 'document-lost' | 'shutdown' | 'timed-out' |
  'protocol-error' | 'runtime-unavailable' | 'intent-expired' | 'stale-intent' |
  `saved-${'config' | 'version'}-${'missing' | 'invalid' | 'changed' | 'sensitive' | 'unsafe' | 'too-large'}` |
  'platform-disabled' | 'module-required' | 'toolchain-unavailable' | 'toolchain-mismatch' | 'project-admission-refused' |
  'command-failed' | 'command-incomplete' | 'artifact-missing' | 'artifact-ambiguous' | 'artifact-unsafe' | 'artifact-changed' |
  'input-limit' | 'result-limit' | 'work-retained' | 'cleanup-unknown' | 'signing-input-missing' | 'signing-input-invalid' |
  'signing-validation-failed' | 'signing-command-failed' | 'build-inputs-unrestored' | 'journal-unavailable' | 'recovery-required' | 'candidate-inputs-unavailable';
export type AndroidBuildStage = 'accepted' | 'inputs-bound' | 'validating-signing' | 'building' | 'capturing' | 'signing' | 'restoring-inputs' | 'inspecting' | 'disposing-work';
export type AndroidBuildCoreStatus = 'PASS' | 'FAIL' | 'MISSING' | 'BLOCKED' | 'INVALID' | 'SKIP' | 'MANUAL' | 'CONFIGURED' | 'NOT_APPLICABLE';
export type AndroidBuildCheckId = 'aab-structure' | 'aab-manifest' | 'application-id' | 'build-number' | 'version-name' |
  'release-flags' | 'signature' | 'signer' | 'core-lifecycle' | 'other-core-finding';
export type AndroidBuildAbi = 'arm64-v8a' | 'armeabi' | 'armeabi-v7a' | 'mips' | 'mips64' | 'x86' | 'x86_64';
export type AndroidBuildLimitation = 'saved-inputs-not-atomic' | 'project-code-effects-possible' | 'not-network-isolated' |
  'post-run-bytes-may-be-incremental-reused-or-stale' | 'source-binding-not-established' | 'artifact-signer-not-inspected' | 'upload-signature-check-not-store-enrollment' |
  'toolkit-signing-not-requested' | 'local-signing-not-store-enrollment' | 'store-operation-not-requested' | 'release-readiness-not-assessed' |
  'local-output-observation-not-current-file-authority' | 'core-terminal-requires-original-native-finality';
// Selection is a public label, never a renderer-supplied command or argv.
export interface AndroidBuildSelection { module: string; variant: string; applicationId: string; task: string }
export type AndroidBuildCommandObservation = { outcome: 'exited'; exitCode: number } |
  { outcome: 'not-dispatched' | 'unknown'; exitCode: null };
export interface AndroidBuildFinding { ordinal: number; check: AndroidBuildCheckId; status: AndroidBuildCoreStatus }
export interface AndroidBuildSummary { total: number; shown: number; omitted: number; counts: Record<AndroidBuildCoreStatus, number> }
export interface AndroidBuildInspection { findings: AndroidBuildFinding[]; summary: AndroidBuildSummary }
export interface AndroidBuildActivity extends AndroidBuildInspection {
  stage: AndroidBuildStage; selection: AndroidBuildSelection | null; command: AndroidBuildCommandObservation;
}
export interface AndroidBuildArtifact {
  logicalName: 'android-aab'; platform: 'android'; kind: 'aab'; fileName: 'app-release.aab'; size: number; sha256: string;
  architectures: AndroidBuildAbi[]; unknownAbi: boolean; freshness: 'not-established';
}
export interface AndroidBuildAssurances {
  structure: 'passed' | 'failed' | 'not-checked'; nativeManifest: 'passed' | 'failed' | 'not-checked';
  applicationVersion: 'native-checked' | 'not-established'; signature: 'passed' | 'failed' | 'not-checked' | 'not-inspected';
  signer: 'matches-saved-upload-certificate' | 'failed' | 'not-checked' | 'not-inspected'; toolkitSigning: 'not-requested' | 'local-upload-key-verified';
  storeOperation: 'not-requested'; sourceBinding: 'not-established'; releaseReadiness: 'not-assessed';
}
// Returned selection labels are comparison data, never file paths or permits.
export interface AndroidMacToolchainSelection {
  instance: string; ownerUid: number; catalogGeneration: number;
  recordSha256: string; inventorySha256: string; osProviderSha256: string;
}
interface AndroidBuildResultCommon extends AndroidBuildInspection {
  scope: 'local-post-build-artifact-observation'; usedConfig: AndroidBuildSavedConfig;
  usedVersion: AndroidBuildSavedVersion; artifactValidation: AndroidBuildArtifactValidation; selection: AndroidBuildSelection;
  command: { outcome: 'exited'; exitCode: 0 }; artifacts: AndroidBuildArtifact[]; assurances: AndroidBuildAssurances;
  limitations: AndroidBuildLimitation[]; signing?: 'local-upload-key';
}
export type AndroidBuildResult = AndroidBuildResultCommon & (
  { schemaVersion: 1; toolchainProfile: 'android-local-linux-gnu-x86_64-v1' | 'android-local-windows-msvc-x86_64-v1'; toolchainSelection?: never } |
  { schemaVersion: 2; toolchainProfile: 'android-registered-macos-arm64-v1' | 'android-registered-macos-x86_64-v1'; toolchainSelection: AndroidMacToolchainSelection }
);
export interface AndroidCandidateInputsResult {
  schemaVersion: 1; scope: 'local-android-candidate-inputs'; headSequence: number;
  candidateInputs: LocalCandidateInputs; build: AndroidBuildResult;
}
export type AndroidBuildPublishedResult = AndroidBuildResult | AndroidCandidateInputsResult;
export interface AndroidBuildDisposition {
  work: 'not-created' | 'removed' | 'retained-work' | 'unknown';
  artifacts: 'not-created' | 'removed' | 'retained-local-result' | 'retained-incomplete' | 'unknown';
}
// This is the native Status projection, NOT a provisional Python core terminal.
// Interim/unknown projections withhold activity, disposition and result. Only
// native terminal finality can publish the paired observations; completion may
// still contain FAIL findings and never means release approval.
export interface AndroidBuildOperation extends AndroidBuildIdentity {
  readonly agentAndroidBuild?: import('./agentAndroidBuildOrigin.ts').AgentAndroidBuildOrigin;
  context: AndroidBuildContext; phase: AndroidBuildPhase; intentUsable: boolean; outcome: AndroidBuildOutcome | null;
  reason: AndroidBuildReason; stage: AndroidBuildStage | null; activity: AndroidBuildActivity | null;
  disposition: AndroidBuildDisposition | null; result: AndroidBuildPublishedResult | null;
}
export interface AndroidBuildStatus {
  schemaVersion: 1; statusRevision: number; availability: AndroidBuildAvailability; operation: AndroidBuildOperation | null;
}
// Interface declarations only; no renderer bridge, native command registration,
// preview implementation, Start handler or capability is enabled by this file.
export interface AndroidBuildApi extends AndroidToolchainCatalogApi, AndroidToolSourcesApi, AndroidToolRegistrationApi {
  prepareAndroidBuild(request: PrepareAndroidBuild): Promise<AndroidBuildStatus>;
  startAndroidBuild(request: StartAndroidBuild): Promise<AndroidBuildStatus>;
  androidBuildStatus(): Promise<AndroidBuildStatus>;
  cancelAndroidBuild(operationId: string, ownerGeneration: string): Promise<AndroidBuildStatus>;
  subscribeAndroidBuild(onStatus: (status: unknown) => void): Promise<() => void>;
}
