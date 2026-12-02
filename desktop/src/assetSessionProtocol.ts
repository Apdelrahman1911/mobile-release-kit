// Closed presentation/wire checks. Core alone judges credential policy. These
// limits apply to already-materialized JS data, not upstream IPC allocations.
import { assessmentMatchesNative } from './pairedStoreVersions.ts';
import type { ApiError } from './types.ts';
import { credentialBackupRequestFits, isCredentialBackupOperation } from './credentialBackup.ts';
import type { AssetFileKind, AssetKind, AssetReason, AssetStatus, CredentialAssessment } from './assetSessionTypes.ts';

export const ASSET_FILE_KINDS = ['android-keystore', 'android-firebase', 'ios-firebase', 'apple-p12', 'apple-profile', 'asc-p8', 'google-service-account'] as const;
export const ASSET_KINDS = [...ASSET_FILE_KINDS, 'google-wif', 'project-read-token', 'apple-review-contact', 'apple-review-demo', 'operation-commitment'] as const;
export const ASSET_REASONS = ['none', 'closed', 'unqualified', 'unsupported-platform', 'unsupported-filesystem', 'unsupported-format', 'invalid-request', 'busy', 'source-refused', 'source-changed', 'material-limit', 'parser-limit', 'project-overlap', 'exclusion-unconfirmed', 'capacity', 'context-stale', 'user-cancelled', 'review-expired', 'deadline', 'document-lost', 'shutdown', 'cleanup-unknown',
  'vault-uninitialized', 'vault-key-missing', 'vault-keyring-locked', 'vault-keyring-denied', 'vault-keyring-unavailable', 'vault-provider-unsupported', 'vault-corrupt', 'vault-interrupted', 'vault-durability-unknown'] as const;
export const ASSET_PLATFORMS = ['android', 'ios', 'project'] as const;
export const ASSET_STAGES = ['candidate', 'external-testing', 'production'] as const;
export const ASSET_PURPOSES = ['full', 'signing', 'store'] as const;
export const ASSET_EXECUTION_MODES = ['github', 'local'] as const;
export const SESSION_FIELDS = {
  'android-keystore': ['storePassword', 'keyAlias', 'keyPassword'],
  'android-firebase': [],
  'ios-firebase': [],
  'apple-p12': ['password'],
  'apple-profile': [],
  'asc-p8': ['keyId', 'issuerId'],
  'google-service-account': [],
  'google-wif': ['provider', 'serviceAccount'],
  'project-read-token': ['token'],
  'apple-review-contact': ['contactFirstName', 'contactLastName', 'contactEmail', 'contactPhone'],
  'apple-review-demo': ['demoUsername', 'demoPassword'],
  'operation-commitment': ['keyBase64', 'version'],
} as const;
const fieldLayout: Record<AssetKind, readonly (readonly [string, string])[]> = {
  'android-keystore': [['file', 'ANDROID_KEYSTORE_BASE64'], ['storePassword', 'ANDROID_KEYSTORE_PASSWORD'], ['keyAlias', 'ANDROID_KEY_ALIAS'], ['keyPassword', 'ANDROID_KEY_PASSWORD']],
  'android-firebase': [['file', 'ANDROID_GOOGLE_SERVICES_JSON_BASE64']],
  'google-service-account': [['file', 'GOOGLE_APPLICATION_CREDENTIALS']],
  'ios-firebase': [['file', 'IOS_GOOGLE_SERVICE_INFO_PLIST_BASE64']],
  'apple-p12': [['file', 'APPLE_DISTRIBUTION_P12_BASE64'], ['password', 'APPLE_DISTRIBUTION_P12_PASSWORD']],
  'apple-profile': [['file', 'APPLE_PROVISIONING_PROFILE_BASE64']],
  'asc-p8': [['file', 'ASC_PRIVATE_KEY_P8_BASE64'], ['keyId', 'ASC_KEY_ID'], ['issuerId', 'ASC_ISSUER_ID']],
  'google-wif': [['provider', 'GOOGLE_WIF_PROVIDER'], ['serviceAccount', 'GOOGLE_SERVICE_ACCOUNT']],
  'project-read-token': [['token', 'PROJECT_READ_TOKEN']],
  'apple-review-contact': [['contactFirstName', 'APPLE_REVIEW_CONTACT_FIRST_NAME'], ['contactLastName', 'APPLE_REVIEW_CONTACT_LAST_NAME'], ['contactEmail', 'APPLE_REVIEW_CONTACT_EMAIL'], ['contactPhone', 'APPLE_REVIEW_CONTACT_PHONE']],
  'apple-review-demo': [['demoUsername', 'APPLE_DEMO_ACCOUNT_USERNAME'], ['demoPassword', 'APPLE_DEMO_ACCOUNT_PASSWORD']],
  'operation-commitment': [['keyBase64', 'OPERATION_COMMITMENT_KEY_BASE64'], ['version', 'OPERATION_COMMITMENT_KEY_VERSION']],
};
const states = ['not-applicable', 'missing', 'unknown', 'invalid', 'configured', 'format-valid'];
const issues = ['not-run', 'incomplete', 'unsupported-format', 'unsupported-variant', 'material-limit', 'parser-limit', 'empty-file', 'suffix-conflict', 'malformed-container', 'required-missing', 'value-nul', 'scalar-format', 'pkcs8-algorithm', 'firebase-shape', 'identity-mismatch'];
const scopes = ['value-admission', 'identifier-format', 'credential-format', 'file-nonempty', 'suffix-consistency', 'container-parse', 'jks-header', 'pfx-envelope', 'cms-signed-data-envelope', 'pkcs8-envelope', 'json-document', 'plist-document', 'ec-p256-identifiers', 'firebase-shape', 'application-identity', 'service-account-format'];
const encoder = new TextEncoder();
type ObjectValue = Record<string, unknown>;
function object(value: unknown): value is ObjectValue {
  return typeof value === 'object' && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}
function keys(value: unknown, names: readonly string[]): value is ObjectValue {
  return object(value) && Object.keys(value).length === names.length && names.every((key) => Object.hasOwn(value, key));
}
function one(value: unknown, values: readonly string[]): boolean { return typeof value === 'string' && values.includes(value); }
export function isAssetFileKind(value: unknown): value is AssetFileKind { return one(value, ASSET_FILE_KINDS); }
export function assetCounter(value: unknown): value is number { return Number.isInteger(value) && (value as number) >= 0 && (value as number) <= 0xffff_ffff; }
function token(value: unknown): value is string { return typeof value === 'string' && value.length === 32 && /^[0-9a-f]{32}$/u.test(value); }
function projectId(value: unknown): value is string { return typeof value === 'string' && value.length >= 1 && value.length <= 64 && /^[A-Za-z0-9_-]+$/u.test(value); }
function scope(value: unknown, native = true): boolean {
  const hasMode = object(value) && Object.hasOwn(value, 'executionMode');
  const names = hasMode ? ['platform', 'stage', 'purpose', 'executionMode'] : ['platform', 'stage', 'purpose'];
  if (!keys(value, names) || !(one(value.platform, ASSET_PLATFORMS) || native && value.platform === 'both') || !one(value.stage, ASSET_STAGES) ||
      hasMode && !one(value.executionMode, ASSET_EXECUTION_MODES)) return false;
  if (value.platform === 'both' || value.purpose === 'version-inventory') return native && value.platform === 'both' && value.purpose === 'version-inventory' && value.stage === 'candidate' && hasMode && value.executionMode === 'local';
  // Apple setup is a separate local scope, not another generic release mode.
  // Omitted executionMode still means GitHub for the existing three purposes.
  return value.purpose === 'provisioning'
    ? value.platform === 'ios' && value.stage === 'candidate' && hasMode && value.executionMode === 'local'
    : one(value.purpose, ASSET_PURPOSES);
}
function list(value: unknown, maximum: number, check: (value: unknown) => boolean): value is unknown[] {
  return Array.isArray(value) && value.length <= maximum && value.every(check);
}
export function assetLabelFits(value: unknown): value is string | null {
  return value === null || typeof value === 'string' && value.length > 0 && value.length <= 128 &&
    !/[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(value) && encoder.encode(value).byteLength <= 128;
}
// Presentation gate only. The native original owner independently authorizes
// every operation; an unlocked-looking DTO is not a key or mutation lease.
export function assetStorageWritable(status: AssetStatus | null | undefined): boolean {
  return !!status?.capability.available && (status.mode === 'session' && status.modes.session.available || status.mode === 'encrypted' && status.modes.encrypted.available && status.persistence?.state === 'unlocked' && status.persistence.keyAccess === 'read-write');
}
// Count bytes while walking, before cloning/JSON.stringify. Strings remain
// immutable caller values; no secret copy is retained by this validator.
export function assetJsonFits(value: unknown, limit: number): boolean {
  let nodes = 0; let bytes = 0;
  const seen = new Set<object>();
  const charge = (count: number): boolean => { bytes += count; return bytes <= limit; };
  const string = (text: string): boolean => {
    if (text.length > limit || /[\ud800-\udfff]/u.test(text)) return false;
    let size = 2;
    for (const character of text) {
      const code = character.codePointAt(0)!;
      size += code < 32 ? ([8, 9, 10, 12, 13].includes(code) ? 2 : 6) : code === 34 || code === 92 ? 2 : code < 128 ? 1 : code < 2048 ? 2 : code < 65536 ? 3 : 4;
      if (size > limit) return false;
    }
    return charge(size);
  };
  const visit = (item: unknown, depth: number): boolean => {
    if (++nodes > 20000 || depth > 32) return false;
    if (item === null) return charge(4);
    if (typeof item === 'boolean') return charge(item ? 4 : 5);
    if (typeof item === 'number') return Number.isFinite(item) && charge(String(item).length);
    if (typeof item === 'string') return string(item);
    if (typeof item !== 'object' || seen.has(item)) return false;
    seen.add(item);
    if (Array.isArray(item)) {
      if (Object.getPrototypeOf(item) !== Array.prototype || item.length > 20000 || Reflect.ownKeys(item).length !== item.length + 1 || !charge(2 + Math.max(0, item.length - 1))) return false;
      for (let index = 0; index < item.length; index += 1) {
        const descriptor = Object.getOwnPropertyDescriptor(item, index);
        if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || !visit(descriptor.value, depth + 1)) return false;
      }
      return true;
    }
    if (!object(item)) return false;
    const names = Reflect.ownKeys(item);
    return names.length <= 20000 && charge(2 + Math.max(0, names.length - 1) + names.length) && names.every((name) => {
      const descriptor = Object.getOwnPropertyDescriptor(item, name);
      return typeof name === 'string' && descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value') && ++nodes <= 20000 && string(name) && visit(descriptor.value, depth + 1);
    });
  };
  try { return visit(value, 0); } catch { return false; }
}

function assessment(value: unknown): value is CredentialAssessment {
  if (!keys(value, ['schemaVersion', 'policyVersion', 'kind', 'context', 'applicability', 'state', 'fields', 'identity', 'assurance']) ||
      value.schemaVersion !== 1 || value.policyVersion !== 'credential-policy-v1' || !one(value.kind, ASSET_KINDS) ||
      !scope(value.context, false) || !one(value.state, states) || !one(value.identity, ['not-applicable', 'not-assessed', 'match', 'mismatch']) ||
      !keys(value.applicability, ['state', 'reason']) || !one(value.applicability.state, ['required', 'not-applicable']) ||
      !one(value.applicability.reason, ['selected', 'wrong-platform', 'platform-disabled', 'not-required'])) return false;
  if ((value.context as ObjectValue).purpose === 'provisioning' && !one(value.kind, ['asc-p8', 'apple-p12', 'apple-profile'])) return false;
  const layout = fieldLayout[value.kind as AssetKind];
  if (!Array.isArray(value.fields) || value.fields.length !== layout.length || !value.fields.every((field, index) => {
    const expected = layout[index];
    return !!expected && keys(field, ['id', 'requirement', 'presence', 'state', 'issues', 'checks']) &&
      field.id === expected[0] && field.requirement === (expected[1] === 'GOOGLE_APPLICATION_CREDENTIALS' ? expected[1] : `MOBILE_RELEASE_${expected[1]}`) && one(field.presence, ['missing', 'supplied']) && one(field.state, states) &&
      list(field.issues, 15, (item) => one(item, issues)) && new Set(field.issues).size === field.issues.length &&
      list(field.checks, 14, (check) => keys(check, ['scope', 'outcome']) && one(check.scope, scopes) && one(check.outcome, ['passed', 'failed', 'asserted-pass', 'asserted-fail']));
  })) return false;
  const a = value.assurance;
  return keys(a, ['basis', 'scalarValuesProcessed', 'fileObservationsProcessed', 'selectedFilesRead', 'keyringAccessed', 'storageWritesPerformed', 'projectCodeExecuted', 'sourceCustody', 'nativeValidation', 'serviceValidation', 'releaseReadiness']) &&
    a.basis === 'supplied-input-only' && typeof a.scalarValuesProcessed === 'boolean' && typeof a.fileObservationsProcessed === 'boolean' &&
    a.selectedFilesRead === false && a.keyringAccessed === false && a.storageWritesPerformed === false && a.projectCodeExecuted === false &&
    a.sourceCustody === 'not-established' && a.nativeValidation === 'not-run' && a.serviceValidation === 'not-run' && a.releaseReadiness === 'unknown';
}

export function parseAssetStatus(value: unknown): AssetStatus | null {
  try {
    const mode = object(value) ? Object.getOwnPropertyDescriptor(value, 'mode') : undefined;
    const encrypted = mode && Object.hasOwn(mode, 'value') && mode.value === 'encrypted';
    if (!assetJsonFits(value, encrypted ? 131072 : 32768) || !keys(value, ['schemaVersion', 'statusRevision', 'mode', 'persistence', 'capability', 'modes', 'context', 'operation', 'records', 'assignments', ...(object(value) && Object.hasOwn(value, 'backup') ? ['backup'] : [])]) ||
        value.schemaVersion !== 3 || !assetCounter(value.statusRevision) || !one(value.mode, ['closed', 'session', 'encrypted']) ||
        !keys(value.capability, ['available', 'reason']) || typeof value.capability.available !== 'boolean' || !one(value.capability.reason, ASSET_REASONS) ||
        (value.capability.available && value.capability.reason !== 'none') ||
        !keys(value.modes, ['session', 'encrypted'])) return null;
    for (const mode of ['session', 'encrypted']) {
      const capability = value.modes[mode];
      if (!keys(capability, ['available', 'reason']) || typeof capability.available !== 'boolean' || !one(capability.reason, ASSET_REASONS) ||
          capability.available !== (capability.reason === 'none') || capability.available && !value.capability.available) return null;
    }
    if ((value.modes.session as ObjectValue).available !== value.capability.available ||
        (value.modes.session as ObjectValue).reason !== value.capability.reason) return null;
    if (Object.hasOwn(value, 'backup') && (!keys(value.backup, ['available', 'reason']) || typeof value.backup.available !== 'boolean' ||
        !one(value.backup.reason, ASSET_REASONS) || value.backup.available !== (value.backup.reason === 'none') ||
        value.backup.available && (!value.capability.available || !(value.modes.encrypted as ObjectValue).available))) return null;
    if (encrypted ? !keys(value.persistence, ['state', 'reason', 'keyAccess']) ||
        !one(value.persistence.state, ['uninitialized', 'locked', 'unlocked', 'initializing', 'mutating', 'interrupted', 'unknown']) ||
        !one(value.persistence.reason, ASSET_REASONS) || !one(value.persistence.keyAccess, ['locked', 'read-only', 'read-write']) ||
        value.persistence.keyAccess === 'read-only' && value.persistence.state !== 'interrupted' ||
        value.persistence.keyAccess === 'read-write' && !one(value.persistence.state, ['unlocked', 'mutating']) ||
        value.persistence.keyAccess === 'locked' && one(value.persistence.state, ['unlocked', 'mutating']) : value.persistence !== null) return null;
    if (value.context !== null && (!keys(value.context, object(value.context) && Object.hasOwn(value.context, 'executionMode') ? ['revision', 'projectId', 'platform', 'stage', 'purpose', 'executionMode'] : ['revision', 'projectId', 'platform', 'stage', 'purpose']) || !assetCounter(value.context.revision) ||
        !projectId(value.context.projectId) || !scope({ platform: value.context.platform, stage: value.context.stage, purpose: value.context.purpose, ...(Object.hasOwn(value.context, 'executionMode') ? { executionMode: value.context.executionMode } : {}) }))) return null;
    if (!list(value.records, encrypted ? 128 : 32, (record) => keys(record, ['recordId', 'revision', 'kind', 'availability', 'storage', 'label', 'payloadState']) && token(record.recordId) &&
        assetCounter(record.revision) && (one(record.kind, ASSET_KINDS) || record.kind === 'apple-distribution-key' && encrypted === true &&
          record.availability !== 'assigned' && record.payloadState === 'not-checked' && record.label === null) && one(record.availability, ['unassigned', 'assigned', 'mutation-pending']) &&
        one(record.storage, ['session', 'encrypted']) && record.storage === value.mode && assetLabelFits(record.label) && one(record.payloadState, ['not-checked', 'assessed']) &&
        (encrypted ? record.revision > 0 : record.label === null)) ||
        new Set(value.records.map((record) => (record as ObjectValue).recordId)).size !== value.records.length) return null;
    if (!list(value.assignments, 8, (assignment) => keys(assignment, ['kind', 'recordId', 'recordRevision', 'contextRevision', 'availability']) &&
        one(assignment.kind, ASSET_KINDS) && token(assignment.recordId) && assetCounter(assignment.recordRevision) && assetCounter(assignment.contextRevision) &&
        one(assignment.availability, ['available', 'unavailable'])) || new Set(value.assignments.map((assignment) => (assignment as ObjectValue).kind)).size !== value.assignments.length) return null;
    const operation = value.operation;
    if (operation !== null) {
      if (!keys(operation, ['operationId', 'operation', 'phase', 'reason', 'source', 'settlement', 'storageOutcome', 'selectionToken', 'assessment', 'preview', ...(object(operation) && Object.hasOwn(operation, 'backupDelivered') ? ['backupDelivered'] : [])]) ||
          !assetCounter(operation.operationId) || !one(operation.operation, ['choose-file', 'choose-images', 'choose-artifact', 'inspect-installation', 'choose-project', 'choose-project-path', 'choose-android-source', 'choose-evidence-folder', 'inspect-evidence', 'prepare', 'prepare-delete', 'commit', 'bind', 'discard', 'lock', 'open-vault', 'prepare-initialize', 'initialize', 'unlock', 'prepare-backup-export', 'import-backup', 'generate-upload-key', 'recover-upload-key', 'apple-profile-setup', 'prepare-apple-distribution-key', 'assemble-apple-p12', 'use-apple-distribution-key']) ||
          !one(operation.phase, ['idle', 'admitting', 'picking', 'capturing', 'selected', 'assessing', 'preview', 'mutating', 'stopping', 'unknown']) ||
          !one(operation.reason, ASSET_REASONS) || !one(operation.source, ['not-run', 'pending', 'captured', 'refused', 'unknown']) ||
          !one(operation.settlement, ['pending', 'known', 'unknown', 'late-known']) || (operation.selectionToken !== null && !token(operation.selectionToken)) ||
          (operation.assessment !== null && !assessment(operation.assessment))) return null;
      const storage = operation.storageOutcome;
      if (value.mode === 'session' && (storage !== null || one(operation.operation, ['open-vault', 'prepare-initialize', 'initialize', 'unlock', 'prepare-backup-export', 'import-backup', 'generate-upload-key', 'recover-upload-key', 'apple-profile-setup', 'prepare-apple-distribution-key', 'assemble-apple-p12', 'use-apple-distribution-key']))) return null;
      if (storage !== null && (!keys(storage, ['effect', 'durability', 'cleanup']) || !one(operation.operation, ['initialize', 'commit', 'import-backup', 'generate-upload-key', 'apple-profile-setup', 'prepare-apple-distribution-key', 'assemble-apple-p12']) ||
          !one(storage.effect, ['not-started', 'known-none', 'known-applied', 'unknown']) || !one(storage.durability, ['not-run', 'confirmed', 'unknown']) ||
          !one(storage.cleanup, ['pending', 'known', 'unknown']) || storage.durability === 'confirmed' && storage.effect !== 'known-applied')) return null;
      if (operation.operation === 'inspect-installation' && (!one(operation.phase, ['idle', 'admitting', 'capturing', 'stopping', 'unknown']) || storage !== null)) return null;
      if (operation.operation === 'choose-images' && !one(operation.phase, ['idle', 'admitting', 'picking', 'capturing', 'selected', 'stopping', 'unknown'])) return null;
      if (operation.operation === 'choose-artifact' && !one(operation.phase, ['idle', 'admitting', 'picking', 'capturing', 'stopping', 'unknown'])) return null;
      if (['choose-images', 'choose-artifact', 'inspect-installation', 'choose-project-path', 'choose-android-source', 'choose-evidence-folder', 'inspect-evidence', 'prepare-backup-export', 'import-backup', 'generate-upload-key', 'recover-upload-key', 'apple-profile-setup', 'prepare-apple-distribution-key', 'assemble-apple-p12', 'use-apple-distribution-key'].includes(operation.operation as string) &&
          (operation.selectionToken !== null || operation.assessment !== null || operation.preview !== null)) return null;
      if (['generate-upload-key', 'apple-profile-setup', 'prepare-apple-distribution-key', 'assemble-apple-p12'].includes(operation.operation as string) && !one(operation.phase, ['idle', 'admitting', 'mutating', 'stopping', 'unknown'])) return null;
      if (['recover-upload-key', 'use-apple-distribution-key'].includes(operation.operation as string) && (!one(operation.phase, ['idle', 'admitting', 'stopping', 'unknown']) || storage !== null)) return null;
      if (isCredentialBackupOperation(operation.operation) && !one(operation.phase, ['idle', 'admitting', 'picking', 'capturing', 'selected', 'mutating', 'stopping', 'unknown'])) return null;
      if (Object.hasOwn(operation, 'backupDelivered') && (operation.backupDelivered !== true || operation.operation !== 'prepare-backup-export' ||
          operation.phase !== 'idle' || operation.settlement !== 'known' || operation.reason !== 'none' || !one(operation.source, ['not-run', 'captured']) || storage !== null ||
          !Object.hasOwn(value, 'backup') || !object(value.backup) || value.backup.available !== true || value.mode !== 'encrypted' || !object(value.persistence) ||
          value.persistence.state !== 'unlocked' || value.persistence.keyAccess !== 'read-write' || !object(value.context) || value.context.revision === 0 || operation.operationId === 0)) return null;
      if (operation.preview !== null && (!keys(operation.preview, ['token', 'action', 'expiresInMs', 'subject']) || !token(operation.preview.token) ||
          !one(operation.preview.action, ['save', 'bind', 'delete', 'initialize']) || !assetCounter(operation.preview.expiresInMs) || operation.preview.expiresInMs > 300000 ||
          operation.phase !== 'preview' || operation.settlement !== 'known' || operation.selectionToken !== null ||
          !(keys(operation.preview.subject, ['type', 'change']) && operation.preview.subject.type === 'vault' && operation.preview.subject.change === 'initialize' ||
            keys(operation.preview.subject, ['type', 'kind', 'change', 'recordId', 'recordRevision']) && operation.preview.subject.type === 'record' &&
            one(operation.preview.subject.kind, ASSET_KINDS) && one(operation.preview.subject.change, ['new', 'replace', 'assign', 'delete'])))) return null;
      if (operation.selectionToken !== null && (operation.phase !== 'selected' || operation.settlement !== 'known' || operation.source !== 'captured')) return null;
      if ((operation.phase === 'unknown' || operation.settlement === 'unknown' || operation.settlement === 'late-known' || operation.reason === 'document-lost') &&
          (operation.preview !== null || operation.selectionToken !== null)) return null;
    }
    // Cross-links protect display from a mismatched record/context. They do not
    // select requirements, validate values, or confer native assignment authority.
    const typed = value as unknown as AssetStatus;
    const evaluated = typed.operation?.assessment;
    // Closed mode always redacts private material and authority, with or
    // without a durable receipt. The redacted original operation may remain
    // observable even before all its originals settle.
    if (typed.mode === 'closed' && (typed.context !== null || typed.records.length || typed.assignments.length ||
        typed.operation?.selectionToken || evaluated || typed.operation?.preview)) return null;
    if (evaluated && (!typed.context || !assessmentMatchesNative(evaluated, typed.context))) return null;
    const preview = typed.operation?.preview;
    if (preview && ['save', 'bind'].includes(preview.action) && (!evaluated || evaluated.applicability.state !== 'required' || !['configured', 'format-valid'].includes(evaluated.state))) return null;
    if (preview) {
      const subject = preview.subject;
      if (subject.type === 'vault') {
        if (preview.action !== 'initialize' || evaluated || typed.operation?.operation !== 'prepare-initialize' || typed.mode !== 'encrypted' ||
            typed.persistence?.state !== 'uninitialized' || typed.persistence.keyAccess !== 'locked') return null;
      } else if (preview.action === 'initialize' || evaluated && evaluated.kind !== subject.kind) return null;
      else if (preview.action === 'save' && subject.change === 'new') {
        if (subject.recordId !== null || subject.recordRevision !== null) return null;
      } else {
        if (!(preview.action === 'save' && subject.change === 'replace') && !(preview.action === 'bind' && subject.change === 'assign') &&
            !(preview.action === 'delete' && subject.change === 'delete')) return null;
        if (!token(subject.recordId) || !assetCounter(subject.recordRevision) || !typed.records.some((record) => record.kind === subject.kind &&
            record.recordId === subject.recordId && record.revision === subject.recordRevision && (preview.action !== 'bind' || record.availability !== 'mutation-pending'))) return null;
      }
    }
    if (typed.mode === 'encrypted' && typed.persistence?.keyAccess !== 'read-write') {
      if (typed.assignments.length || typed.operation?.selectionToken || evaluated || preview?.subject.type === 'record') return null;
      if (typed.persistence?.keyAccess === 'locked' && typed.records.length ||
          typed.persistence?.keyAccess === 'read-only' && typed.records.some((record) => record.payloadState !== 'not-checked' || record.availability !== 'unassigned')) return null;
    }
    for (const assignment of typed.assignments) {
      if (assignment.availability === 'available' && (!assetStorageWritable(typed) || !typed.context || typed.context.revision !== assignment.contextRevision ||
          !typed.records.some((record) => record.recordId === assignment.recordId && record.revision === assignment.recordRevision && record.kind === assignment.kind && record.availability === 'assigned') ||
          typed.operation?.phase === 'unknown' || typed.operation?.settlement === 'unknown' || typed.operation?.settlement === 'late-known')) return null;
    }
    if ((typed.capability.reason === 'document-lost' || typed.operation?.reason === 'document-lost') && (typed.context !== null || typed.records.length || typed.assignments.length ||
        typed.operation?.selectionToken || typed.operation?.assessment || typed.operation?.preview)) return null;
    return structuredClone(typed);
  } catch { return null; }
}

function draftPlatformEnabled(draft: ObjectValue, platform: 'android' | 'ios'): boolean {
  if (!Object.hasOwn(draft, platform)) return false;
  const config = draft[platform];
  return object(config) && Object.hasOwn(config, 'enabled') && config.enabled === true;
}
function recordRef(value: unknown): boolean { return keys(value, ['recordId', 'expectedRevision']) && token(value.recordId) && assetCounter(value.expectedRevision); }
function fields(value: unknown, names: readonly string[]): boolean {
  return keys(value, names) && names.every((key) => value[key] === null || (typeof value[key] === 'string' && value[key].length <= 4096 &&
    !/[\ud800-\udfff]/u.test(value[key]) && encoder.encode(value[key]).byteLength <= 4096));
}
export type AssetCommand = 'vault_status' | 'vault_open' | 'vault_prepare_initialize' | 'vault_unlock' | 'asset_context' | 'asset_choose' | 'credential_prepare' | 'vault_prepare_delete' | 'vault_commit' | 'vault_bind' | 'vault_discard' | 'vault_lock' | 'vault_backup_export' | 'vault_backup_import';
export function assetRequestFits(command: AssetCommand, value: unknown): boolean {
  const limit = command === 'asset_context' ? 1048576 : command === 'credential_prepare' ? 131072 : 1024;
  if (!assetJsonFits(value, limit)) return false;
  switch (command) {
    case 'vault_status': case 'vault_prepare_initialize': case 'vault_unlock': return keys(value, []);
    case 'vault_open': return keys(value, ['mode']) && one(value.mode, ['session', 'encrypted']);
    case 'vault_lock': return keys(value, ['discardSession']) && value.discardSession === true;
    case 'vault_commit': case 'vault_bind': return keys(value, ['previewToken']) && token(value.previewToken);
    case 'vault_discard': return keys(value, ['operationId']) && assetCounter(value.operationId);
    case 'vault_prepare_delete': return recordRef(value);
    case 'vault_backup_export': case 'vault_backup_import': return credentialBackupRequestFits(command, value);
    case 'asset_context': return keys(value, object(value) && Object.hasOwn(value, 'executionMode') ? ['projectId', 'draft', 'platform', 'stage', 'purpose', 'executionMode'] : ['projectId', 'draft', 'platform', 'stage', 'purpose']) && projectId(value.projectId) && object(value.draft) &&
      assetJsonFits(value.draft, 524288) && (value.platform !== 'both' || draftPlatformEnabled(value.draft, 'android') && draftPlatformEnabled(value.draft, 'ios')) && scope({ platform: value.platform, stage: value.stage, purpose: value.purpose, ...(Object.hasOwn(value, 'executionMode') ? { executionMode: value.executionMode } : {}) });
    case 'asset_choose': return keys(value, ['contextRevision', 'kind', 'replacement']) && assetCounter(value.contextRevision) && isAssetFileKind(value.kind) &&
      (value.replacement === null || recordRef(value.replacement));
    case 'credential_prepare': {
      if (!object(value) || !Object.hasOwn(value, 'contextRevision') || !assetCounter(value.contextRevision) ||
          !Object.hasOwn(value, 'source') || !object(value.source) || !Object.hasOwn(value.source, 'type')) return false;
      const source = value.source;
      if (source.type === 'record') return keys(value, ['contextRevision', 'source']) && keys(source, ['type', 'recordId', 'expectedRevision']) && token(source.recordId) && assetCounter(source.expectedRevision);
      const labelled = keys(value, ['contextRevision', 'source', 'fields', 'label']) && assetLabelFits(value.label);
      if (!keys(value, ['contextRevision', 'source', 'fields']) && !labelled) return false;
      if (source.type === 'selection') return keys(source, ['type', 'selectionToken']) && token(source.selectionToken) &&
        (fields(value.fields, []) || fields(value.fields, SESSION_FIELDS['android-keystore']) || fields(value.fields, SESSION_FIELDS['apple-p12']) || fields(value.fields, SESSION_FIELDS['asc-p8']));
      return keys(source, ['type', 'kind', 'replacement']) && source.type === 'scalar' && one(source.kind, ['google-wif', 'project-read-token', 'apple-review-contact', 'apple-review-demo', 'operation-commitment']) &&
        (source.replacement === null || recordRef(source.replacement)) && fields(value.fields, SESSION_FIELDS[source.kind as 'google-wif' | 'project-read-token' | 'apple-review-contact' | 'apple-review-demo' | 'operation-commitment']);
    }
  }
}

const errorMessages: Record<string, string> = {
  assessment_invalid_request: 'The assessment request has an unsupported shape or value type.',
  assessment_limit: 'The assessment request exceeds a supported interface bound.',
  assessment_version: 'This assessment schema version is unavailable.',
  assessment_policy_stale: 'Credential policy changed; prepare the context again.',
  assessment_context_invalid: 'The submitted draft is not valid for assessment.',
  assessment_unavailable: 'Credential assessment is unavailable; no credential was verified.',
  assessment_context_stale: 'Assessment context changed; prepare again.',
  busy: 'Two read-only queries already own the available slots.',
  shutting_down: 'The application is stopping its owned queries.',
  query_timeout: 'The read-only query exceeded its operation deadline.',
  cleanup_unknown: 'Original query cleanup is unconfirmed. Further queries are disabled; the owner is retained.',
  AssetStatusInvalid: 'The session service returned an unsupported status. No action or cleanup is confirmed. Check the original session status.',
  AssetSessionUnavailable: 'Session import is unavailable. No private input was accepted or verified.',
};
export function assetError(error: unknown): ApiError {
  let code = '';
  try {
    const field = object(error) ? Object.getOwnPropertyDescriptor(error, 'code') : undefined;
    if (field && Object.hasOwn(field, 'value') && typeof field.value === 'string') code = field.value;
  } catch { /* Uninspectable rejections use the generic session error. */ }
  if (code.startsWith('asset_') && ASSET_REASONS.filter((reason) => reason !== 'none').some((reason) => code === `asset_${reason.replaceAll('-', '_')}`)) {
    return { code, message: 'This session action was not completed. See its status reason.', retryable: false };
  }
  const safe = Object.hasOwn(errorMessages, code) ? code : 'AssetSessionUnavailable';
  return { code: safe, message: errorMessages[safe]!, retryable: false };
}

export const ASSET_REASON_HELP: Record<AssetReason, string> = {
  none: 'The last observed step has no reported refusal. This is not release or Store verification.',
  closed: 'Choose memory-only storage or an available encrypted vault before providing private inputs. No mode is selected automatically.',
  unqualified: 'The requested native capability has not completed its required qualification. This action is unavailable; check the separately listed storage modes before providing private inputs.',
  'unsupported-platform': 'Session import needs its separately admitted native profile: Linux x86_64 or Apple-silicon macOS. Apple P12/profile collection is macOS-only. Windows and browser previews cannot collect these inputs; format support does not enable a native profile.',
  'unsupported-filesystem': 'The native profile requires its admitted local filesystem: ext-family on Linux or APFS on macOS. Network, overlay and FUSE sources are refused. Your original file was not changed.',
  'unsupported-format': 'Supported observations are JKS headers, Android Firebase JSON, iOS Firebase XML plist, unencrypted P8 PKCS#8 envelopes and, on admitted macOS, P12 and DER CMS profile envelopes. P8 assessment checks envelope/EC-P256 identifiers only, not mathematical key validity or account access. Passwords and Apple authenticity are not tested. Binary plist is not enabled.',
  'invalid-request': 'The submitted input does not fit the supported interface. Review the field guide; no repair or retry was performed.',
  busy: 'The original session operation still owns its slot. Wait for its status or request Cancel; do not start a replacement operation.',
  'source-refused': 'The original file could not be safely captured. It must be a supported private regular file outside registered projects, without symbolic-link traversal. The app will not change its permissions or contents.',
  'source-changed': 'An original file, directory or registered project changed during observation. No changed source was silently substituted.',
  'material-limit': 'The file exceeds this importer’s material-size limit. Select a supported original; the app does not truncate files.',
  'parser-limit': 'The file exceeds the supported parser’s size or complexity limits. This does not prove the original file is malformed.',
  'project-overlap': 'The selected file entry is inside a registered project. Select the private original outside project folders; the app will not move or delete it.',
  'exclusion-unconfirmed': 'A later project selection could not confirm every retained file’s original location. Discard or reselect the affected session record explicitly before trying another project.',
  capacity: 'Memory-only storage permits 32 records / 64 MiB. The encrypted vault permits 128 descriptors / 1 GiB on disk, with bounded private memory. Explicitly review an unneeded copy for removal; original files are never deleted.',
  'context-stale': 'The project, draft or release scope changed. Submit the current context and prepare again before keeping or assigning anything.',
  'user-cancelled': 'Cancellation was requested. Old record bytes may remain, but old assignments are not automatically restored. Wait for the original cleanup status.',
  'review-expired': 'The original five-minute review expired. It cannot be extended by refreshing. Discard the review and prepare explicitly again.',
  deadline: 'The operation exceeded its work deadline. Its original owners must still settle; a timeout is not successful cleanup.',
  'document-lost': 'The original application view was lost. Assignment authority is revoked and only redacted cleanup status remains available.',
  shutdown: 'The application is stopping its original owners. No new input or assignment can be accepted.',
  'cleanup-unknown': 'Original cleanup could not be confirmed. Do not retry, replace or assume private buffers are gone. Keep the application open while its original owners report any late settlement.',
  'vault-uninitialized': 'No initialized encrypted vault was found. Review Initialize to create this app’s private store and one protected wrapping key; nothing is created in a project.',
  'vault-key-missing': 'The exact wrapping key is missing from the admitted persistent OS keyring. Existing encrypted files cannot be unlocked. Do not replace the key or delete files; preserve them for recovery.',
  'vault-keyring-locked': 'The protected OS keyring is locked. On macOS, open Keychain Access and unlock your existing login keychain yourself, then wait for original cleanup to be known. If the vault session has closed, choose Open encrypted vault before choosing Unlock vault. Do not retry while cleanup is pending, unknown or late-known. The app only retrieves its exact key from an already-unlocked login keychain; it does not unlock or replace the keychain, replace a key or use plaintext fallback. Status does not access the keyring.',
  'vault-keyring-denied': 'The OS keyring request was declined or could not complete. No unlocked key or credential use is confirmed. Check original cleanup before another explicit action.',
  'vault-keyring-unavailable': 'The required persistent OS keyring is unavailable. No session-keyring, plaintext or password fallback is used.',
  'vault-provider-unsupported': 'This desktop has not admitted the required persistent keyring profile. Reading this guide or passing a format check cannot enable encrypted storage.',
  'vault-corrupt': 'The vault’s original files or authenticated data could not be validated. Keep them unchanged; the app will not repair, overwrite or silently skip them.',
  'vault-interrupted': 'An earlier storage change is incomplete or uncertain. A valid header may be explicitly unlocked for read-only names. Saving, removing, preparing and assigning stay disabled; no automatic replay or repair is performed.',
  'vault-durability-unknown': 'A storage change may have happened, but disk persistence was not confirmed. Preserve the current files and original operation status. Do not retry the change or assume it was rolled back.',
};
