import { useEffect, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { Badge, SectionHeading } from '../Common.tsx';
import { Icon } from '../Icon.tsx';

type Provider = 'google-play' | 'app-store-connect';
type AscOperation = 'testflight-beta-notes' | 'testflight-group-assign' | 'app-store-version-manual-draft' | 'ipa-build-upload';

interface PreflightData {
  provider: string;
  ready: boolean;
  blockers: string[];
  warnings: string[];
  verificationStatus: string;
  platformOs?: string;
}

interface PreparedData {
  provider: string;
  operation: string;
  appIdentifier: string;
  target: string;
  releaseMode: string;
  artifactSha256: string | null;
  artifactBytes: number;
  confirmationDigest: string;
  requiresProductionConfirm: boolean;
  verificationStatus: string;
}

export interface DirectDeliveryPanelProps {
  androidApplicationId: string;
  iosBundleId: string;
  iosAppStoreAppId?: string;
  preview: boolean;
  onOpenAccounts: () => void;
}

const BLOCKER_LABELS: Record<string, string> = {
  'asc-numeric-app-id-required': 'Enter a numeric App Store Connect App ID (e.g. 1234567890).',
  'production-requires-draft-only': 'Production releases must use draft status.',
  'unverified-build-uploads-api-opt-in-required': 'Acknowledge the unverified API 4.1 notice before uploading an IPA.',
  'production-track-draft-only:requires-separate-production-confirmation': 'Production track uploads stay in draft and require separate production confirmation.',
};

function humanizeDeliveryCode(code: string): string {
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
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g, '[REDACTED]')
    .replace(/[\r\n\t]+/g, ' ')
    .trim();
  if (!normalized || normalized === '[object Object]') return fallback;
  return normalized.length > 300 ? `${normalized.slice(0, 297)}...` : normalized;
}

function cleanConfigId(value: string): string {
  const trimmed = value.trim();
  return !trimmed || trimmed.toLowerCase() === 'not configured' ? '' : trimmed;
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

export function DirectDeliveryPanel({
  androidApplicationId,
  iosBundleId: _iosBundleId,
  iosAppStoreAppId = '',
  preview,
  onOpenAccounts,
}: DirectDeliveryPanelProps) {
  const initialAndroidId = cleanConfigId(androidApplicationId);
  const initialIosAppId = cleanConfigId(iosAppStoreAppId);
  const [provider, setProvider] = useState<Provider>('google-play');
  const [packageName, setPackageName] = useState(initialAndroidId);
  const [track, setTrack] = useState('internal');
  const [releaseStatus, setReleaseStatus] = useState('draft');
  const [artifactKind, setArtifactKind] = useState<'aab' | 'apk'>('aab');
  const [artifactPath, setArtifactPath] = useState('');

  const [appId, setAppId] = useState(initialIosAppId);
  const [ascOperation, setAscOperation] = useState<AscOperation>('testflight-beta-notes');
  const [versionString, setVersionString] = useState('1.0.0');
  const [betaLocalizationId, setBetaLocalizationId] = useState('');
  const [betaGroupId, setBetaGroupId] = useState('');
  const [allowUnverifiedIpa, setAllowUnverifiedIpa] = useState(false);

  const [storeUploadsAllowed, setStoreUploadsAllowed] = useState<boolean | null>(null);
  const [preflight, setPreflight] = useState<PreflightData | null>(null);
  const [prepared, setPrepared] = useState<PreparedData | null>(null);
  const [explicitConfirm, setExplicitConfirm] = useState(false);
  const [productionConfirm, setProductionConfirm] = useState(false);
  const [productionEcho, setProductionEcho] = useState('');
  const [busy, setBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    const clean = cleanConfigId(androidApplicationId);
    if (clean && !packageName) setPackageName(clean);
  }, [androidApplicationId, packageName]);

  useEffect(() => {
    const clean = cleanConfigId(iosAppStoreAppId);
    if (clean && !appId) setAppId(clean);
  }, [iosAppStoreAppId, appId]);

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
    setPrepared(null);
    setExplicitConfirm(false);
    setProductionConfirm(false);
    setProductionEcho('');
    setStatusMessage(null);
    setErrorMessage(null);
  }

  function buildPayload(phase: 'preflight' | 'prepare' | 'execute' | 'reconcile') {
    if (provider === 'google-play') {
      return {
        provider,
        phase,
        packageName: packageName.trim(),
        track: track.trim() || 'internal',
        releaseStatus,
        artifactKind,
        artifactPath: artifactPath.trim() || null,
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
      versionString: versionString.trim() || '1.0.0',
      platformName: 'IOS',
      betaLocalizationId: betaLocalizationId.trim() || null,
      betaGroupId: betaGroupId.trim() || null,
      artifactPath: artifactPath.trim() || null,
      allowUnverifiedBuildUploadsApi: allowUnverifiedIpa,
      confirmationDigest: prepared?.confirmationDigest ?? '',
      explicitConfirm,
      productionConfirm,
      productionTargetEcho: productionEcho.trim(),
    };
  }

  async function runPhase(phase: 'preflight' | 'prepare' | 'execute') {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      if (preview || !isTauri()) {
        if (phase === 'preflight') {
          const blockers: string[] = [];
          const warnings: string[] = [];
          if (provider === 'google-play' && track === 'production' && releaseStatus !== 'draft') {
            blockers.push('production-requires-draft-only');
          }
          if (provider === 'app-store-connect' && !/^[0-9]{1,20}$/.test(appId.trim())) {
            blockers.push('asc-numeric-app-id-required');
          }
          if (provider === 'app-store-connect' && ascOperation === 'ipa-build-upload') {
            if (!allowUnverifiedIpa) {
              blockers.push('unverified-build-uploads-api-opt-in-required');
            }
          }
          if (provider === 'google-play' && track === 'production') {
            warnings.push('production-track-draft-only:requires-separate-production-confirmation');
          }
          setPreflight({
            provider,
            ready: blockers.length === 0,
            blockers,
            warnings,
            verificationStatus: provider === 'app-store-connect' && ascOperation === 'ipa-build-upload'
              ? 'unverified_until_live_64'
              : 'cross-platform-rest-ready-awaiting-live-64',
            platformOs: 'preview',
          });
          setStatusMessage(
            blockers.length > 0
              ? 'Preview preflight found blockers to resolve before preparing. No live Store request was sent.'
              : 'Preview preflight completed. No live Store request was sent.',
          );
        } else if (phase === 'prepare') {
          const isAscIpa = provider === 'app-store-connect' && ascOperation === 'ipa-build-upload';
          setPrepared({
            provider,
            operation: provider === 'google-play' ? 'play-bundle-upload' : ascOperation,
            appIdentifier: provider === 'google-play' ? (packageName || 'com.example.app') : (appId.trim() || 'Not configured'),
            target: provider === 'google-play'
              ? `track:${track}`
              : isAscIpa
                ? `build-upload:IOS:${versionString}`
                : `app-store-version:IOS:${versionString}`,
            releaseMode: provider === 'google-play' ? releaseStatus : 'MANUAL',
            artifactSha256: 'preview-digest-00000000000000000000000000000000000000000000000000',
            artifactBytes: 0,
            confirmationDigest: 'preview-confirmation-digest-000000000000000000000000000000000000',
            requiresProductionConfirm: (provider === 'google-play' && track === 'production')
              || (provider === 'app-store-connect' && ascOperation === 'app-store-version-manual-draft'),
            verificationStatus: isAscIpa ? 'unverified_until_live_64' : 'cross-platform-rest-ready-awaiting-live-64',
          });
          setStatusMessage('Preview delivery plan prepared. Live execution requires the installed desktop app.');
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
        setStatusMessage('Direct Store delivery executed.');
        setPrepared(null);
      }
    } catch (err) {
      setErrorMessage(sanitizeDirectDeliveryError(err));
    } finally {
      setBusy(false);
    }
  }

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
            <p>Enable &ldquo;Store uploads&rdquo; under Project Settings → Allowed capabilities before running live delivery.</p>
          </div>
        </div>
      )}

      <div className="button-row direct-delivery-provider-row">
        <button
          type="button"
          className={`button small ${provider === 'google-play' ? 'primary' : 'secondary'}`}
          onClick={() => { setProvider('google-play'); setPreflight(null); resetReview(); }}
        >
          <Icon name="play" size={14} />Google Play
        </button>
        <button
          type="button"
          className={`button small ${provider === 'app-store-connect' ? 'primary' : 'secondary'}`}
          onClick={() => { setProvider('app-store-connect'); setPreflight(null); resetReview(); }}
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
              <span>Track (defaults to internal)</span>
              <select value={track} onChange={(e) => { setTrack(e.target.value); if (e.target.value === 'production') setReleaseStatus('draft'); resetReview(); }}>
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
                {track !== 'production' && <option value="completed">completed (testing track only)</option>}
                {track !== 'production' && <option value="inProgress">inProgress</option>}
                <option value="halted">halted</option>
              </select>
            </label>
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
            <input type="text" value={artifactPath} placeholder={exampleArtifactPath(`app-release.${artifactKind}`)}
              onChange={(e) => { setArtifactPath(e.target.value); resetReview(); }} />
          </label>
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
              <label className="direct-delivery-field">
                <span>Version string</span>
                <input type="text" value={versionString} placeholder="1.0.0"
                  onChange={(e) => { setVersionString(e.target.value); resetReview(); }} />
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
              <label className="direct-delivery-field">
                <span>Beta group ID</span>
                <input type="text" value={betaGroupId} placeholder="beta-group-id"
                  onChange={(e) => { setBetaGroupId(e.target.value); resetReview(); }} />
              </label>
            )}
          </div>
          {ascOperation === 'ipa-build-upload' && (
            <>
              <label className="direct-delivery-field">
                <span>Local IPA path (.ipa)</span>
                <input type="text" value={artifactPath} placeholder={exampleArtifactPath('App.ipa')}
                  onChange={(e) => { setArtifactPath(e.target.value); resetReview(); }} />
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

      {statusMessage && <p role="status" className="save-note direct-delivery-note">{statusMessage}</p>}
      {errorMessage && <p role="alert" className="review-caution direct-delivery-note">{errorMessage}</p>}
    </section>
  );
}
