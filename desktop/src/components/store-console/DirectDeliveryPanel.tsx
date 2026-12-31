import { useEffect, useRef, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { Badge, SectionHeading } from '../Common.tsx';
import { Icon } from '../Icon.tsx';
import type { PlayAuthMode } from '../../storeConsole/playTypes.ts';

export type Provider = 'google-play' | 'app-store-connect';
export type AscOperation = 'testflight-beta-notes' | 'testflight-group-assign' | 'app-store-version-manual-draft' | 'ipa-build-upload';
export type AscPlatform = 'IOS' | 'MAC_OS' | 'TV_OS' | 'VISION_OS';
export type AscReconcileTargetKind = 'buildUploadId' | 'appStoreVersionId' | 'buildId';

export interface PreflightData {
  provider: string;
  ready: boolean;
  blockers: string[];
  warnings: string[];
  verificationStatus: string;
  platformOs?: string;
}

export interface PreparedData {
  provider: string;
  operation: string;
  appIdentifier: string;
  target: string;
  releaseMode: string;
  artifactSha256: string | null;
  artifactBytes: number;
  mappingSha256?: string | null;
  confirmationDigest: string;
  requiresProductionConfirm: boolean;
  verificationStatus: string;
}

export interface DeliveryReceiptData {
  provider: string;
  operation: string;
  appIdentifier: string;
  target: string;
  releaseMode: string;
  confirmationDigest: string;
  verificationStatus: string;
  outcome: Record<string, unknown>;
}

export interface ReconcileReportData {
  provider: string;
  appIdentifier: string;
  target: string;
  matched: boolean;
  observed: Record<string, unknown>;
}

export interface DirectDeliveryPanelProps {
  androidApplicationId: string;
  iosBundleId: string;
  iosAppStoreAppId?: string;
  initialPlayAuthMode?: PlayAuthMode;
  preview: boolean;
  onOpenAccounts: () => void;
}

const ANDROID_PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/;
const ASC_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const VERSION_STRING_RE = /^[0-9]+(?:\.[0-9]+){0,3}$/;
const POSITIVE_INT_RE = /^[1-9][0-9]{0,15}$/;
const ASC_PLATFORMS: readonly AscPlatform[] = ['IOS', 'MAC_OS', 'TV_OS', 'VISION_OS'];

export const BLOCKER_LABELS: Record<string, string> = {
  'capability-disabled:storeUploads': 'Store uploads are disabled in Settings. Enable Store uploads under Project Settings → Allowed capabilities.',
  'invalid-package-name': 'Enter a valid Android package name (e.g. com.example.app).',
  'invalid-auth-mode': 'Select a supported Google Play authentication source (Vault service account or ADC).',
  'invalid-track': 'Select or enter a valid Google Play track name.',
  'invalid-release-status': 'Select a supported Google Play release status.',
  'invalid-user-fraction': 'In-progress rollouts require a user fraction strictly between 0 and 1.',
  'production-requires-draft-only': 'Production releases must use draft status.',
  'forbidden-changes-in-review-behavior': 'Google Play edits must keep ERROR_IF_IN_REVIEW to avoid cancelling an active review.',
  'invalid-artifact-kind': 'Select either an Android App Bundle (.aab) or APK (.apk) artifact.',
  'invalid-version-code': 'Enter a positive integer Google Play version code.',
  'production-track-draft-only:requires-separate-production-confirmation': 'Production track uploads stay in draft and require separate production confirmation.',
  'invalid-operation': 'Select a supported App Store Connect operation.',
  'invalid-app-id': 'Enter a valid App Store Connect App ID (e.g. 1234567890).',
  'asc-numeric-app-id-required': 'Enter a numeric App Store Connect App ID (e.g. 1234567890).',
  'automatic-release-refused:manual-only': 'Automatic App Store release is disabled; only manual release is permitted.',
  'unverified-build-uploads-api-opt-in-required': 'Acknowledge the unverified API 4.1 notice before uploading an IPA.',
  'asc-build-uploads-api-4.1-unverified-until-live-64:use-macos-transporter-or-github-workflow-for-production': 'App Store Connect Build Uploads API 4.1 is not yet live-verified; use macOS Transporter or a GitHub workflow for production uploads.',
  'invalid-platform': 'Select a supported App Store platform.',
  'invalid-version-string': 'Enter a valid version string (e.g. 1.0.0).',
  'invalid-build-version': 'Enter a valid numeric build version (e.g. 108).',
  'invalid-beta-localization-id': 'Enter a valid TestFlight beta localization ID.',
  'invalid-whats-new': 'Enter TestFlight What’s New notes (1–4000 characters).',
  'invalid-beta-group-id': 'Enter a valid TestFlight beta group ID.',
  'invalid-build-id': 'Enter a valid App Store Connect Build ID.',
  'missing-reconcile-target': 'Enter a target resource ID before running live reconciliation.',
  'ambiguous-reconcile-target': 'Specify only one App Store Connect reconcile target at a time.',
};

export function humanizeDeliveryCode(code: string): string {
  return BLOCKER_LABELS[code] ?? code.replace(/[:_-]+/g, ' ');
}

export function sanitizeDirectDeliveryError(err: unknown): string {
  const fallback = 'Direct Store delivery request did not complete.';
  let raw = '';
  if (typeof err === 'string') {
    raw = err;
  } else if (err instanceof Error) {
    raw = err.message;
  } else if (typeof err === 'object' && err !== null && 'message' in err) {
    const candidate = (err as { message: unknown }).message;
    if (typeof candidate === 'string') raw = candidate;
  }
  const normalized = raw
    .replace(/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)/g, '[REDACTED]')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/\bBasic\s+[A-Za-z0-9+/=]+/gi, 'Basic [REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED]')
    .replace(/[\r\n\t]+/g, ' ')
    .trim();
  if (!normalized || normalized === '[object Object]') return fallback;
  return normalized.length > 300 ? `${normalized.slice(0, 297)}...` : normalized;
}

function cleanConfigId(value: string): string {
  const trimmed = value.trim();
  return !trimmed || trimmed.toLowerCase() === 'not configured' ? '' : trimmed;
}

export function isValidAndroidPackageName(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length <= 200 && ANDROID_PACKAGE_RE.test(trimmed);
}

export function parseRolloutFraction(value: string): number | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  return Number.isFinite(num) && num > 0 && num < 1 ? num : null;
}

export function parsePositiveVersionCode(value: string): number | null {
  const trimmed = value.trim();
  if (!POSITIVE_INT_RE.test(trimmed)) return null;
  const num = Number(trimmed);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

export interface PreviewValidationInput {
  provider: Provider;
  packageName: string;
  playAuthMode?: PlayAuthMode;
  track: string;
  releaseStatus: string;
  userFraction: string;
  artifactKind?: 'aab' | 'apk';
  allowReplaceProductionDraft?: boolean;
  appId: string;
  ascOperation: AscOperation;
  platformName?: AscPlatform;
  versionString: string;
  buildVersion?: string;
  betaLocalizationId: string;
  whatsNew?: string;
  betaGroupId: string;
  buildId?: string;
  allowUnverifiedIpa: boolean;
}

export function evaluatePreviewDelivery(
  input: PreviewValidationInput,
  phase: 'preflight' | 'prepare',
): { preflight: PreflightData; prepared: PreparedData | null } {
  const blockers: string[] = [];
  const warnings: string[] = [];
  const trimmedTrack = input.track.trim() || 'internal';
  const isProductionTrack = trimmedTrack.toLowerCase() === 'production';
  const canonicalTrack = isProductionTrack ? 'production' : trimmedTrack;
  const trimmedPkg = input.packageName.trim();
  const playAuthMode = input.playAuthMode ?? 'vault';
  const artifactKind = input.artifactKind ?? 'aab';
  const trimmedAppId = input.appId.trim();
  const platformName: AscPlatform = input.platformName ?? 'IOS';
  const versionString = input.versionString.trim();
  const trimmedBuildVersion = (input.buildVersion ?? '').trim();
  const trimmedLocId = input.betaLocalizationId.trim();
  const trimmedWhatsNew = (input.whatsNew ?? '').trim();
  const trimmedGrpId = input.betaGroupId.trim();
  const trimmedBuildId = (input.buildId ?? '').trim();
  const isAscIpa = input.provider === 'app-store-connect' && input.ascOperation === 'ipa-build-upload';

  if (input.provider === 'google-play') {
    if (!isValidAndroidPackageName(trimmedPkg)) {
      blockers.push('invalid-package-name');
    }
    if (playAuthMode !== 'vault' && playAuthMode !== 'adc') {
      blockers.push('invalid-auth-mode');
    }
    if (artifactKind !== 'aab' && artifactKind !== 'apk') {
      blockers.push('invalid-artifact-kind');
    }
    if (isProductionTrack && input.releaseStatus !== 'draft') {
      blockers.push('production-requires-draft-only');
    }
    if (input.releaseStatus === 'inProgress' && parseRolloutFraction(input.userFraction) === null) {
      blockers.push('invalid-user-fraction');
    }
    if (isProductionTrack) {
      warnings.push('production-track-draft-only:requires-separate-production-confirmation');
    }
  } else {
    if (!/^[0-9]{1,20}$/.test(trimmedAppId)) {
      blockers.push('asc-numeric-app-id-required');
    }
    if (isAscIpa) {
      warnings.push('asc-build-uploads-api-4.1-unverified-until-live-64:use-macos-transporter-or-github-workflow-for-production');
      if (!input.allowUnverifiedIpa) {
        blockers.push('unverified-build-uploads-api-opt-in-required');
      }
    }
    if (phase === 'prepare') {
      if (input.ascOperation === 'app-store-version-manual-draft' || isAscIpa) {
        if (!ASC_PLATFORMS.includes(platformName)) {
          blockers.push('invalid-platform');
        }
        if (!VERSION_STRING_RE.test(versionString)) {
          blockers.push('invalid-version-string');
        }
      }
      if (isAscIpa && trimmedBuildVersion && (trimmedBuildVersion.length > 18 || !VERSION_STRING_RE.test(trimmedBuildVersion))) {
        blockers.push('invalid-build-version');
      }
      if (input.ascOperation === 'testflight-beta-notes') {
        if (!ASC_ID_RE.test(trimmedLocId)) {
          blockers.push('invalid-beta-localization-id');
        }
        if (trimmedWhatsNew.length === 0 || trimmedWhatsNew.length > 4000) {
          blockers.push('invalid-whats-new');
        }
      }
      if (input.ascOperation === 'testflight-group-assign') {
        if (!ASC_ID_RE.test(trimmedGrpId)) {
          blockers.push('invalid-beta-group-id');
        }
        if (!ASC_ID_RE.test(trimmedBuildId)) {
          blockers.push('invalid-build-id');
        }
      }
    }
  }

  const verificationStatus = isAscIpa
    ? 'unverified_until_live_64'
    : 'cross-platform-rest-ready-awaiting-live-64';
  const preflight: PreflightData = {
    provider: input.provider,
    ready: blockers.length === 0,
    blockers,
    warnings,
    verificationStatus,
    platformOs: 'preview',
  };

  if (phase === 'preflight' || blockers.length > 0) {
    return { preflight, prepared: null };
  }

  let target: string;
  if (input.provider === 'google-play') {
    target = `track:${canonicalTrack}`;
  } else if (isAscIpa) {
    target = `build-upload:${platformName}:${versionString}`;
  } else if (input.ascOperation === 'app-store-version-manual-draft') {
    target = `app-store-version:${platformName}:${versionString}`;
  } else if (input.ascOperation === 'testflight-beta-notes') {
    target = `testflight-localization:${trimmedLocId}`;
  } else {
    target = `testflight-group:${trimmedGrpId}`;
  }

  return {
    preflight,
    prepared: {
      provider: input.provider,
      operation: input.provider === 'google-play' ? `play-${artifactKind}-upload` : input.ascOperation,
      appIdentifier: input.provider === 'google-play' ? trimmedPkg : trimmedAppId,
      target,
      releaseMode: input.provider === 'google-play' ? input.releaseStatus : 'MANUAL',
      artifactSha256: input.provider === 'google-play' || isAscIpa
        ? 'preview-digest-00000000000000000000000000000000000000000000000000'
        : null,
      artifactBytes: 0,
      confirmationDigest: 'preview-confirmation-digest-000000000000000000000000000000000000',
      requiresProductionConfirm: (input.provider === 'google-play' && isProductionTrack)
        || (input.provider === 'app-store-connect' && input.ascOperation === 'app-store-version-manual-draft'),
      verificationStatus,
    },
  };
}

export function exampleArtifactPath(filename: string, platformHint?: string): string {
  const platform = platformHint
    ?? (typeof navigator !== 'undefined' ? `${navigator.platform ?? ''} ${navigator.userAgent ?? ''}` : '');
  return /\bWin/i.test(platform) ? `C:\\path\\to\\${filename}` : `/absolute/path/to/${filename}`;
}

function verificationBadgeLabel(status: string): string {
  if (status === 'unverified_until_live_64') return 'Unverified API 4.1';
  if (status === 'cross-platform-rest-ready-awaiting-live-64') return 'Cross-platform REST';
  return status;
}

function formatOutcomeFacts(outcome: Record<string, unknown>): Array<{ label: string; value: string }> {
  const pairs: Array<[string, string]> = [
    ['versionCode', 'Version code'],
    ['editId', 'Edit ID'],
    ['commitId', 'Commit ID'],
    ['committed', 'Committed'],
    ['preservedReleases', 'Preserved releases'],
    ['mappingUploaded', 'Mapping uploaded'],
    ['buildUploadId', 'Build upload ID'],
    ['buildUploadFileId', 'Upload file ID'],
    ['buildUploadState', 'Build upload state'],
    ['fileDeliveryState', 'File delivery state'],
    ['chunksUploaded', 'Chunks uploaded'],
    ['appStoreVersionId', 'App Store version ID'],
    ['versionString', 'Version string'],
    ['cfBundleVersion', 'Build version'],
    ['platform', 'Platform'],
    ['betaLocalizationId', 'Beta localization ID'],
    ['betaGroupId', 'Beta group ID'],
    ['buildId', 'Build ID'],
    ['updated', 'Updated'],
    ['assigned', 'Assigned'],
    ['autoNotifyEnabled', 'Auto-notify testers'],
  ];
  const rows: Array<{ label: string; value: string }> = [];
  for (const [key, label] of pairs) {
    const raw = outcome[key];
    if (raw === undefined || raw === null || raw === '') continue;
    if (typeof raw === 'boolean') {
      rows.push({ label, value: raw ? 'Yes' : 'No' });
    } else if (typeof raw === 'string' || typeof raw === 'number') {
      rows.push({ label, value: String(raw) });
    }
  }
  return rows;
}

export function DeliveryReceiptCard({ receipt }: { receipt: DeliveryReceiptData }) {
  const facts = formatOutcomeFacts(receipt.outcome);
  return (
    <div className="session-progress direct-delivery-status" role="status" aria-label="Delivery receipt">
      <div className="button-row">
        <Badge tone="info">Delivery receipt</Badge>
        <Badge tone="neutral">{receipt.operation}</Badge>
        <Badge tone="info">{verificationBadgeLabel(receipt.verificationStatus)}</Badge>
      </div>
      <p className="save-note">
        Target: <code>{receipt.target}</code> · App: <code>{receipt.appIdentifier}</code> · Digest: <code>{receipt.confirmationDigest.slice(0, 16)}…</code>
      </p>
      {facts.length > 0 && (
        <p className="save-note">
          {facts.map((fact, idx) => (
            <span key={fact.label}>
              {idx > 0 ? ' · ' : ''}
              {fact.label}: <code>{fact.value}</code>
            </span>
          ))}
        </p>
      )}
    </div>
  );
}

export function ReconcileReportCard({ report }: { report: ReconcileReportData }) {
  const observed = report.observed;
  const playReleases = Array.isArray(observed.releases) ? observed.releases : null;
  const ascFacts: Array<{ label: string; value: string }> = [];
  for (const [key, label] of [
    ['id', 'Resource ID'],
    ['state', 'State'],
    ['versionString', 'Version string'],
    ['cfBundleShortVersionString', 'Short version'],
    ['cfBundleVersion', 'Build version'],
    ['platform', 'Platform'],
    ['appStoreState', 'App Store state'],
    ['releaseType', 'Release type'],
    ['version', 'Build version'],
    ['processingState', 'Processing state'],
    ['expired', 'Expired'],
  ] as const) {
    const val = observed[key];
    if (val === undefined || val === null || val === '') continue;
    ascFacts.push({ label, value: typeof val === 'boolean' ? (val ? 'Yes' : 'No') : String(val) });
  }

  return (
    <div className="session-progress direct-delivery-status" role="status" aria-label="Reconcile report">
      <div className="button-row">
        <Badge tone={report.matched ? 'info' : 'warning'}>
          {report.matched ? 'Matched' : 'Not yet matched'}
        </Badge>
        <Badge tone="neutral">{report.provider}</Badge>
      </div>
      <p className="save-note">
        Target: <code>{report.target}</code> · Identifier: <code>{report.appIdentifier}</code>
      </p>
      {playReleases && (
        <p className="save-note">
          Observed track releases:{' '}
          {playReleases.length === 0
            ? 'none'
            : playReleases.map((rel, idx) => {
                const entry = (rel ?? {}) as { status?: unknown; versionCodes?: unknown };
                const status = typeof entry.status === 'string' ? entry.status : 'unknown';
                const codes = Array.isArray(entry.versionCodes) ? entry.versionCodes.map(String).join(', ') : '';
                return (
                  <span key={`${status}-${codes}-${idx}`}>
                    {idx > 0 ? ' · ' : ''}
                    <code>{status}</code> ({codes || 'no version codes'})
                  </span>
                );
              })}
        </p>
      )}
      {observed.cleanupFailed === true && (
        <p className="review-caution">
          Temporary Google Play read edit cleanup did not confirm deletion.
        </p>
      )}
      {ascFacts.length > 0 && (
        <p className="save-note">
          {ascFacts.map((fact, idx) => (
            <span key={fact.label}>
              {idx > 0 ? ' · ' : ''}
              {fact.label}: <code>{fact.value}</code>
            </span>
          ))}
        </p>
      )}
    </div>
  );
}

export function DirectDeliveryPanel({
  androidApplicationId,
  iosBundleId: _iosBundleId,
  iosAppStoreAppId = '',
  initialPlayAuthMode = 'vault',
  preview,
  onOpenAccounts,
}: DirectDeliveryPanelProps) {
  const initialAndroidId = cleanConfigId(androidApplicationId);
  const initialIosAppId = cleanConfigId(iosAppStoreAppId);
  const [provider, setProvider] = useState<Provider>('google-play');
  const [packageName, setPackageName] = useState(initialAndroidId);
  const [playAuthMode, setPlayAuthMode] = useState<PlayAuthMode>(initialPlayAuthMode);
  const [track, setTrack] = useState('internal');
  const [releaseStatus, setReleaseStatus] = useState('draft');
  const [userFraction, setUserFraction] = useState('0.1');
  const [artifactKind, setArtifactKind] = useState<'aab' | 'apk'>('aab');
  const [allowReplaceProductionDraft, setAllowReplaceProductionDraft] = useState(false);
  const [playArtifactPath, setPlayArtifactPath] = useState('');
  const [ascArtifactPath, setAscArtifactPath] = useState('');

  const [appId, setAppId] = useState(initialIosAppId);
  const [ascOperation, setAscOperation] = useState<AscOperation>('testflight-beta-notes');
  const [platformName, setPlatformName] = useState<AscPlatform>('IOS');
  const [versionString, setVersionString] = useState('1.0.0');
  const [buildVersion, setBuildVersion] = useState('');
  const [betaLocalizationId, setBetaLocalizationId] = useState('');
  const [whatsNew, setWhatsNew] = useState('');
  const [betaGroupId, setBetaGroupId] = useState('');
  const [buildId, setBuildId] = useState('');
  const [allowUnverifiedIpa, setAllowUnverifiedIpa] = useState(false);

  const [storeUploadsAllowed, setStoreUploadsAllowed] = useState<boolean | null>(null);
  const [preflight, setPreflight] = useState<PreflightData | null>(null);
  const [prepared, setPrepared] = useState<PreparedData | null>(null);
  const [receipt, setReceipt] = useState<DeliveryReceiptData | null>(null);
  const [explicitConfirm, setExplicitConfirm] = useState(false);
  const [productionConfirm, setProductionConfirm] = useState(false);
  const [productionEcho, setProductionEcho] = useState('');
  const [busy, setBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [reconcileVersionCode, setReconcileVersionCode] = useState('');
  const [ascReconcileKind, setAscReconcileKind] = useState<AscReconcileTargetKind>('buildUploadId');
  const [reconcileBuildUploadId, setReconcileBuildUploadId] = useState('');
  const [reconcileAppStoreVersionId, setReconcileAppStoreVersionId] = useState('');
  const [reconcileExpectedVersion, setReconcileExpectedVersion] = useState('1.0.0');
  const [reconcileBuildId, setReconcileBuildId] = useState('');
  const [reconcileBusy, setReconcileBusy] = useState(false);
  const [reconcileReport, setReconcileReport] = useState<ReconcileReportData | null>(null);
  const [reconcileError, setReconcileError] = useState<string | null>(null);

  const prevAndroidIdRef = useRef(initialAndroidId);
  const prevIosAppIdRef = useRef(initialIosAppId);
  const prevPlayAuthModeRef = useRef<PlayAuthMode>(initialPlayAuthMode);

  useEffect(() => {
    const next = cleanConfigId(androidApplicationId);
    if (next !== prevAndroidIdRef.current) {
      prevAndroidIdRef.current = next;
      setPackageName(next);
      setPreflight(null);
      setPrepared(null);
      setReceipt(null);
      setExplicitConfirm(false);
      setProductionConfirm(false);
      setProductionEcho('');
      setStatusMessage(null);
      setErrorMessage(null);
      setReconcileReport(null);
      setReconcileError(null);
    }
  }, [androidApplicationId]);

  useEffect(() => {
    const next = cleanConfigId(iosAppStoreAppId);
    if (next !== prevIosAppIdRef.current) {
      prevIosAppIdRef.current = next;
      setAppId(next);
      setPreflight(null);
      setPrepared(null);
      setReceipt(null);
      setExplicitConfirm(false);
      setProductionConfirm(false);
      setProductionEcho('');
      setStatusMessage(null);
      setErrorMessage(null);
      setReconcileReport(null);
      setReconcileError(null);
    }
  }, [iosAppStoreAppId]);

  useEffect(() => {
    if (initialPlayAuthMode !== prevPlayAuthModeRef.current) {
      prevPlayAuthModeRef.current = initialPlayAuthMode;
      setPlayAuthMode(initialPlayAuthMode);
    }
  }, [initialPlayAuthMode]);

  useEffect(() => {
    if (!isTauri() || preview) {
      setStoreUploadsAllowed(true);
      return;
    }
    let active = true;
    invoke<{ storeUploads?: boolean }>('capability_settings')
      .then((settings) => { if (active) setStoreUploadsAllowed(settings.storeUploads !== false); })
      .catch(() => { if (active) setStoreUploadsAllowed(null); });
    return () => { active = false; };
  }, [preview]);

  function resetReview() {
    setPreflight(null);
    setPrepared(null);
    setExplicitConfirm(false);
    setProductionConfirm(false);
    setProductionEcho('');
    setStatusMessage(null);
    setErrorMessage(null);
  }

  function populateReconcileFromReceipt(nextReceipt: DeliveryReceiptData | null) {
    if (!nextReceipt) return;
    const out = nextReceipt.outcome;
    if (nextReceipt.provider === 'google-play') {
      if (typeof out.versionCode === 'number' && Number.isSafeInteger(out.versionCode) && out.versionCode > 0) {
        setReconcileVersionCode(String(out.versionCode));
      }
      return;
    }
    if (typeof out.buildUploadId === 'string' && out.buildUploadId) {
      setAscReconcileKind('buildUploadId');
      setReconcileBuildUploadId(out.buildUploadId);
    } else if (typeof out.appStoreVersionId === 'string' && out.appStoreVersionId) {
      setAscReconcileKind('appStoreVersionId');
      setReconcileAppStoreVersionId(out.appStoreVersionId);
      if (typeof out.versionString === 'string' && out.versionString) {
        setReconcileExpectedVersion(out.versionString);
      }
    } else if (typeof out.buildId === 'string' && out.buildId) {
      setAscReconcileKind('buildId');
      setReconcileBuildId(out.buildId);
    }
  }

  function buildPayload(phase: 'preflight' | 'prepare' | 'execute') {
    if (provider === 'google-play') {
      const parsedFraction = releaseStatus === 'inProgress' ? parseRolloutFraction(userFraction) : null;
      const isProd = track.trim().toLowerCase() === 'production';
      return {
        provider,
        phase,
        packageName: packageName.trim(),
        authMode: playAuthMode,
        track: track.trim() || 'internal',
        releaseStatus,
        ...(releaseStatus === 'inProgress' ? { userFraction: parsedFraction } : {}),
        allowReplaceProductionDraft: isProd ? allowReplaceProductionDraft : false,
        artifactKind,
        artifactPath: playArtifactPath.trim() || null,
        changesInReviewBehavior: 'ERROR_IF_IN_REVIEW',
        confirmationDigest: prepared?.confirmationDigest ?? '',
        explicitConfirm,
        productionConfirm,
        productionTargetEcho: productionEcho.trim(),
      };
    }
    return {
      provider,
      phase,
      operation: ascOperation,
      appId: appId.trim(),
      releaseType: 'MANUAL',
      versionString: versionString.trim(),
      buildVersion: buildVersion.trim() || null,
      platformName,
      betaLocalizationId: betaLocalizationId.trim() || null,
      whatsNew: whatsNew.trim() || null,
      betaGroupId: betaGroupId.trim() || null,
      buildId: buildId.trim() || null,
      artifactPath: ascArtifactPath.trim() || null,
      allowUnverifiedBuildUploadsApi: allowUnverifiedIpa,
      confirmationDigest: prepared?.confirmationDigest ?? '',
      explicitConfirm,
      productionConfirm,
      productionTargetEcho: productionEcho.trim(),
    };
  }

  function buildReconcilePayload(): Record<string, unknown> {
    if (provider === 'google-play') {
      return {
        provider,
        phase: 'reconcile',
        packageName: packageName.trim(),
        authMode: playAuthMode,
        track: track.trim() || 'internal',
        releaseStatus,
        expectedVersionCode: parsePositiveVersionCode(reconcileVersionCode),
      };
    }
    return {
      provider,
      phase: 'reconcile',
      appId: appId.trim() || null,
      buildUploadId: ascReconcileKind === 'buildUploadId' ? (reconcileBuildUploadId.trim() || null) : null,
      appStoreVersionId: ascReconcileKind === 'appStoreVersionId' ? (reconcileAppStoreVersionId.trim() || null) : null,
      expectedVersionString: ascReconcileKind === 'appStoreVersionId' ? reconcileExpectedVersion.trim() : null,
      buildId: ascReconcileKind === 'buildId' ? (reconcileBuildId.trim() || null) : null,
    };
  }

  async function runPhase(phase: 'preflight' | 'prepare' | 'execute') {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      if (preview || !isTauri()) {
        if (phase === 'preflight' || phase === 'prepare') {
          const result = evaluatePreviewDelivery({
            provider,
            packageName,
            playAuthMode,
            track,
            releaseStatus,
            userFraction,
            artifactKind,
            allowReplaceProductionDraft,
            appId,
            ascOperation,
            platformName,
            versionString,
            buildVersion,
            betaLocalizationId,
            whatsNew,
            betaGroupId,
            buildId,
            allowUnverifiedIpa,
          }, phase);
          setPreflight(result.preflight);
          if (phase === 'preflight') {
            setPrepared(null);
            setStatusMessage(
              result.preflight.blockers.length > 0
                ? 'Preview preflight found blockers to resolve before preparing. No live Store request was sent.'
                : 'Preview preflight completed. No live Store request was sent.',
            );
          } else if (result.prepared) {
            setPrepared(result.prepared);
            setExplicitConfirm(false);
            setProductionConfirm(false);
            setProductionEcho('');
            setStatusMessage('Preview delivery plan prepared. Live execution requires the installed desktop app.');
          } else {
            setPrepared(null);
            setErrorMessage(result.preflight.blockers.map(humanizeDeliveryCode).join(' '));
          }
        } else {
          setErrorMessage('Browser preview cannot execute live Store uploads. Use the installed desktop app.');
        }
        return;
      }

      const response = await invoke<{ ok?: boolean; phase?: string; data?: unknown }>('direct_store_delivery', {
        request: buildPayload(phase),
      });
      if (phase === 'preflight') {
        setPreflight((response.data ?? null) as PreflightData | null);
        setPrepared(null);
        setStatusMessage('Preflight checks completed.');
      } else if (phase === 'prepare') {
        setPrepared((response.data ?? null) as PreparedData | null);
        setExplicitConfirm(false);
        setProductionConfirm(false);
        setProductionEcho('');
        setStatusMessage('Delivery plan prepared with single-use confirmation digest.');
      } else {
        const nextReceipt = (response.data ?? null) as DeliveryReceiptData | null;
        setReceipt(nextReceipt);
        populateReconcileFromReceipt(nextReceipt);
        setStatusMessage('Direct Store delivery executed.');
        setPrepared(null);
        setExplicitConfirm(false);
        setProductionConfirm(false);
        setProductionEcho('');
      }
    } catch (err) {
      setErrorMessage(sanitizeDirectDeliveryError(err));
    } finally {
      setBusy(false);
    }
  }

  async function runReconcile() {
    setReconcileBusy(true);
    setReconcileError(null);
    try {
      if (preview || !isTauri()) {
        setReconcileError('Live Store reconciliation requires the installed desktop app with assigned credentials.');
        return;
      }
      const response = await invoke<{ ok?: boolean; phase?: string; data?: unknown }>('direct_store_delivery', {
        request: buildReconcilePayload(),
      });
      setReconcileReport((response.data ?? null) as ReconcileReportData | null);
    } catch (err) {
      setReconcileError(sanitizeDirectDeliveryError(err));
    } finally {
      setReconcileBusy(false);
    }
  }

  const isProductionTrack = track.trim().toLowerCase() === 'production';
  const isBrowserPreview = preview || !isTauri();

  return (
    <section className="card" aria-label="Cross-platform direct Store delivery">
      <SectionHeading
        title="Direct Store Delivery"
        description="Cross-platform HTTPS REST delivery for Google Play and App Store Connect on macOS, Windows, and Linux. Every live mutation requires preflight, a prepared SHA-256 digest, and explicit confirmation."
      />

      {storeUploadsAllowed === false && (
        <div className="notice notice-warning" role="alert">
          <Icon name="circleAlert" size={16} />
          <div>
            <strong>Store uploads are disabled in Settings</strong>
            <p>Enable &ldquo;Store uploads&rdquo; under Project Settings → Allowed capabilities before running live delivery. Read-only reconciliation remains available below.</p>
          </div>
        </div>
      )}

      <div className="button-row direct-delivery-provider-row">
        <button
          type="button"
          aria-pressed={provider === 'google-play'}
          className={`button small ${provider === 'google-play' ? 'primary' : 'secondary'}`}
          onClick={() => { setProvider('google-play'); resetReview(); setReceipt(null); setReconcileReport(null); setReconcileError(null); }}
        >
          <Icon name="play" size={14} />Google Play
        </button>
        <button
          type="button"
          aria-pressed={provider === 'app-store-connect'}
          className={`button small ${provider === 'app-store-connect' ? 'primary' : 'secondary'}`}
          onClick={() => { setProvider('app-store-connect'); resetReview(); setReceipt(null); setReconcileReport(null); setReconcileError(null); }}
        >
          <Icon name="apple" size={14} />App Store Connect
        </button>
        <button type="button" className="button small secondary" onClick={onOpenAccounts}>
          <Icon name="key" size={14} />Assign Store credentials
        </button>
      </div>

      {provider === 'google-play' ? (
        <div className="direct-delivery-form">
          <div className="form-grid direct-delivery-grid">
            <label className="direct-delivery-field">
              <span>Package name</span>
              <input type="text" value={packageName} placeholder="com.example.app"
                onChange={(e) => { setPackageName(e.target.value); resetReview(); }} />
            </label>
            <label className="direct-delivery-field">
              <span>Authentication source</span>
              <select value={playAuthMode} onChange={(e) => { setPlayAuthMode(e.target.value as PlayAuthMode); resetReview(); }}>
                <option value="vault">Assigned Vault service account (recommended)</option>
                <option value="adc">Application Default Credentials (ADC)</option>
              </select>
            </label>
            <label className="direct-delivery-field">
              <span>Track (defaults to internal)</span>
              <select value={track} onChange={(e) => {
                const next = e.target.value;
                setTrack(next);
                if (next.toLowerCase() === 'production') {
                  setReleaseStatus('draft');
                } else {
                  setAllowReplaceProductionDraft(false);
                }
                resetReview();
              }}>
                <option value="internal">internal (recommended)</option>
                <option value="alpha">alpha (closed testing)</option>
                <option value="beta">beta (open testing)</option>
                <option value="production">production (draft only)</option>
              </select>
            </label>
            <label className="direct-delivery-field">
              <span>Release status</span>
              <select value={releaseStatus} onChange={(e) => { setReleaseStatus(e.target.value); resetReview(); }}>
                <option value="draft">draft (safe default)</option>
                {!isProductionTrack && <option value="completed">completed (testing track only)</option>}
                {!isProductionTrack && <option value="inProgress">inProgress</option>}
                {!isProductionTrack && <option value="halted">halted</option>}
              </select>
            </label>
            {!isProductionTrack && releaseStatus === 'inProgress' && (
              <label className="direct-delivery-field">
                <span>Rollout fraction (0 &lt; x &lt; 1)</span>
                <input type="text" value={userFraction} placeholder="0.1"
                  onChange={(e) => { setUserFraction(e.target.value); resetReview(); }} />
              </label>
            )}
            <label className="direct-delivery-field">
              <span>Artifact kind</span>
              <select value={artifactKind} onChange={(e) => { setArtifactKind(e.target.value as 'aab' | 'apk'); resetReview(); }}>
                <option value="aab">Android App Bundle (.aab)</option>
                <option value="apk">APK (.apk)</option>
              </select>
            </label>
          </div>
          <label className="direct-delivery-field">
            <span>Local artifact path (.{artifactKind})</span>
            <input type="text" value={playArtifactPath} placeholder={exampleArtifactPath(`app-release.${artifactKind}`)}
              onChange={(e) => { setPlayArtifactPath(e.target.value); resetReview(); }} />
          </label>
          {isProductionTrack && (
            <label className="direct-delivery-check">
              <input
                type="checkbox"
                checked={allowReplaceProductionDraft}
                onChange={(e) => { setAllowReplaceProductionDraft(e.target.checked); resetReview(); }}
              />
              <span>Replace an existing production draft release (preserves any live rollout on production).</span>
            </label>
          )}
        </div>
      ) : (
        <div className="direct-delivery-form">
          <div className="form-grid direct-delivery-grid direct-delivery-grid--asc">
            <label className="direct-delivery-field">
              <span>App Store Connect App ID</span>
              <input type="text" value={appId} placeholder="e.g. 1234567890"
                onChange={(e) => { setAppId(e.target.value); resetReview(); }} />
            </label>
            <label className="direct-delivery-field">
              <span>Operation (manual release only)</span>
              <select value={ascOperation} onChange={(e) => { setAscOperation(e.target.value as AscOperation); resetReview(); }}>
                <option value="testflight-beta-notes">TestFlight beta notes</option>
                <option value="testflight-group-assign">TestFlight beta group assignment</option>
                <option value="app-store-version-manual-draft">App Store manual draft version</option>
                <option value="ipa-build-upload">IPA upload (API 4.1 · unverified)</option>
              </select>
            </label>
            {(ascOperation === 'app-store-version-manual-draft' || ascOperation === 'ipa-build-upload') && (
              <>
                <label className="direct-delivery-field">
                  <span>Platform</span>
                  <select value={platformName} onChange={(e) => { setPlatformName(e.target.value as AscPlatform); resetReview(); }}>
                    <option value="IOS">IOS</option>
                    <option value="MAC_OS">MAC_OS</option>
                    <option value="TV_OS">TV_OS</option>
                    <option value="VISION_OS">VISION_OS</option>
                  </select>
                </label>
                <label className="direct-delivery-field">
                  <span>Version string</span>
                  <input type="text" value={versionString} placeholder="1.0.0"
                    onChange={(e) => { setVersionString(e.target.value); resetReview(); }} />
                </label>
              </>
            )}
            {ascOperation === 'ipa-build-upload' && (
              <label className="direct-delivery-field">
                <span>Build version (CFBundleVersion, optional)</span>
                <input type="text" value={buildVersion} placeholder="Defaults to Info.plist CFBundleVersion"
                  onChange={(e) => { setBuildVersion(e.target.value); resetReview(); }} />
              </label>
            )}
            {ascOperation === 'testflight-beta-notes' && (
              <label className="direct-delivery-field">
                <span>Beta localization ID</span>
                <input type="text" value={betaLocalizationId} placeholder="beta-localization-id"
                  onChange={(e) => { setBetaLocalizationId(e.target.value); resetReview(); }} />
              </label>
            )}
            {ascOperation === 'testflight-group-assign' && (
              <>
                <label className="direct-delivery-field">
                  <span>Beta group ID</span>
                  <input type="text" value={betaGroupId} placeholder="beta-group-id"
                    onChange={(e) => { setBetaGroupId(e.target.value); resetReview(); }} />
                </label>
                <label className="direct-delivery-field">
                  <span>Build ID</span>
                  <input type="text" value={buildId} placeholder="build-id"
                    onChange={(e) => { setBuildId(e.target.value); resetReview(); }} />
                </label>
              </>
            )}
          </div>
          {ascOperation === 'testflight-beta-notes' && (
            <label className="direct-delivery-field play-reply-field">
              <span>What&apos;s New (TestFlight notes)</span>
              <textarea
                rows={3}
                value={whatsNew}
                placeholder="Summarize what testers should verify in this build."
                onChange={(e) => { setWhatsNew(e.target.value); resetReview(); }}
              />
            </label>
          )}
          {ascOperation === 'ipa-build-upload' && (
            <>
              <label className="direct-delivery-field">
                <span>Local IPA path (.ipa)</span>
                <input type="text" value={ascArtifactPath} placeholder={exampleArtifactPath('App.ipa')}
                  onChange={(e) => { setAscArtifactPath(e.target.value); resetReview(); }} />
              </label>
              <label className="direct-delivery-check">
                <input type="checkbox" checked={allowUnverifiedIpa}
                  onChange={(e) => { setAllowUnverifiedIpa(e.target.checked); resetReview(); }} />
                <span>
                  Acknowledge that App Store Connect Build Uploads API 4.1 has not yet been verified against a live account.
                  <code className="technical-only"> (unverified_until_live_64 · #64)</code>
                </span>
              </label>
            </>
          )}
        </div>
      )}

      <div className="button-row direct-delivery-actions">
        <button type="button" className="button secondary" disabled={busy} onClick={() => void runPhase('preflight')}>
          1. Run preflight
        </button>
        <button type="button" className="button secondary" disabled={busy || storeUploadsAllowed === false} onClick={() => void runPhase('prepare')}>
          2. Prepare plan &amp; digest
        </button>
      </div>

      {preflight && (
        <div className="session-progress direct-delivery-status" role="status">
          <div className="button-row">
            <Badge tone={preflight.ready ? 'info' : 'warning'}>{preflight.ready ? 'Preflight ready' : 'Preflight blocked'}</Badge>
            <Badge tone="info">{verificationBadgeLabel(preflight.verificationStatus)}</Badge>
            <code className="technical-only">{preflight.verificationStatus}</code>
          </div>
          {preflight.blockers.length > 0 && (
            <p className="review-caution">
              Blockers: {preflight.blockers.map(humanizeDeliveryCode).join(' ')}
              <code className="technical-only"> ({preflight.blockers.join(', ')})</code>
            </p>
          )}
          {preflight.warnings.length > 0 && (
            <p className="save-note">
              Warnings: {preflight.warnings.map(humanizeDeliveryCode).join(' ')}
              <code className="technical-only"> ({preflight.warnings.join(', ')})</code>
            </p>
          )}
        </div>
      )}

      {prepared && (
        <div className="session-progress direct-delivery-status">
          <div className="button-row">
            <Badge tone="info">Prepared · single-use digest</Badge>
            <Badge tone="neutral">{prepared.releaseMode.replace(/[_-]+/g, ' ').replace(/^([A-Z]+)$/, (m) => m.charAt(0) + m.slice(1).toLowerCase()).replace(/^./, (c) => c.toUpperCase())}</Badge>
            <code className="technical-only">{prepared.verificationStatus}</code>
          </div>
          <p className="save-note">
            Target: <code>{prepared.target}</code> · App: <code>{prepared.appIdentifier}</code>
            {prepared.artifactSha256 && <> · Artifact SHA-256: <code>{prepared.artifactSha256.slice(0, 16)}…</code> ({prepared.artifactBytes.toLocaleString()} bytes)</>}
          </p>
          <p className="save-note">Confirmation digest: <code>{prepared.confirmationDigest}</code></p>
          <label className="direct-delivery-check">
            <input type="checkbox" checked={explicitConfirm} onChange={(e) => setExplicitConfirm(e.target.checked)} />
            <span>I have reviewed this exact target and single-use confirmation digest and authorize execution.</span>
          </label>
          {prepared.requiresProductionConfirm && (
            <div className="direct-delivery-prod-box">
              <label className="direct-delivery-check">
                <input type="checkbox" checked={productionConfirm} onChange={(e) => setProductionConfirm(e.target.checked)} />
                <span>Confirm production draft target (no automatic public release).</span>
              </label>
              <label className="direct-delivery-field">
                <span>Type exact target <code>{prepared.target}</code> to confirm:</span>
                <input type="text" value={productionEcho} placeholder={prepared.target}
                  onChange={(e) => setProductionEcho(e.target.value)} />
              </label>
            </div>
          )}
          <div className="button-row direct-delivery-execute-row">
            <button
              type="button"
              className="button primary"
              disabled={busy || storeUploadsAllowed === false || !explicitConfirm
                || (prepared.requiresProductionConfirm && (!productionConfirm || productionEcho.trim() !== prepared.target))}
              onClick={() => void runPhase('execute')}
            >
              3. Execute direct delivery
            </button>
          </div>
        </div>
      )}

      {receipt && <DeliveryReceiptCard receipt={receipt} />}

      {statusMessage && <p role="status" className="save-note direct-delivery-note">{statusMessage}</p>}
      {errorMessage && <p role="alert" className="review-caution direct-delivery-note">{errorMessage}</p>}

      <div className="session-progress direct-delivery-status" aria-label="Reconcile live Store state">
        <SectionHeading
          title="Reconcile live Store state"
          description="Read-only live verification against Google Play or App Store Connect. Available even when Store uploads are disabled in Settings."
        />
        {provider === 'google-play' ? (
          <div className="form-grid direct-delivery-grid">
            <label className="direct-delivery-field">
              <span>Expected version code</span>
              <input
                type="text"
                value={reconcileVersionCode}
                placeholder="e.g. 108"
                onChange={(e) => { setReconcileVersionCode(e.target.value); setReconcileReport(null); setReconcileError(null); }}
              />
            </label>
          </div>
        ) : (
          <div className="form-grid direct-delivery-grid direct-delivery-grid--asc">
            <label className="direct-delivery-field">
              <span>Reconcile target</span>
              <select
                value={ascReconcileKind}
                onChange={(e) => { setAscReconcileKind(e.target.value as AscReconcileTargetKind); setReconcileReport(null); setReconcileError(null); }}
              >
                <option value="buildUploadId">Build upload ID</option>
                <option value="appStoreVersionId">App Store version ID</option>
                <option value="buildId">Build ID</option>
              </select>
            </label>
            {ascReconcileKind === 'buildUploadId' && (
              <label className="direct-delivery-field">
                <span>Build upload ID</span>
                <input
                  type="text"
                  value={reconcileBuildUploadId}
                  placeholder="build-upload-id"
                  onChange={(e) => { setReconcileBuildUploadId(e.target.value); setReconcileReport(null); setReconcileError(null); }}
                />
              </label>
            )}
            {ascReconcileKind === 'appStoreVersionId' && (
              <>
                <label className="direct-delivery-field">
                  <span>App Store version ID</span>
                  <input
                    type="text"
                    value={reconcileAppStoreVersionId}
                    placeholder="app-store-version-id"
                    onChange={(e) => { setReconcileAppStoreVersionId(e.target.value); setReconcileReport(null); setReconcileError(null); }}
                  />
                </label>
                <label className="direct-delivery-field">
                  <span>Expected version string</span>
                  <input
                    type="text"
                    value={reconcileExpectedVersion}
                    placeholder="1.0.0"
                    onChange={(e) => { setReconcileExpectedVersion(e.target.value); setReconcileReport(null); setReconcileError(null); }}
                  />
                </label>
              </>
            )}
            {ascReconcileKind === 'buildId' && (
              <label className="direct-delivery-field">
                <span>Build ID</span>
                <input
                  type="text"
                  value={reconcileBuildId}
                  placeholder="build-id"
                  onChange={(e) => { setReconcileBuildId(e.target.value); setReconcileReport(null); setReconcileError(null); }}
                />
              </label>
            )}
          </div>
        )}
        <div className="button-row direct-delivery-actions">
          <button
            type="button"
            className="button secondary"
            disabled={reconcileBusy || isBrowserPreview}
            onClick={() => void runReconcile()}
          >
            4. Reconcile live Store state
          </button>
        </div>
        {isBrowserPreview && (
          <p className="save-note">Live Store reconciliation requires the installed desktop app with assigned credentials.</p>
        )}
        {reconcileReport && <ReconcileReportCard report={reconcileReport} />}
        {reconcileError && <p role="alert" className="review-caution">{reconcileError}</p>}
      </div>
    </section>
  );
}
