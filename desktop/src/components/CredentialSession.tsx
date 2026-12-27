import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import type { ProjectSession } from '../drafts.ts';
import type { CredentialGuide, CredentialKind, HelpContent } from '../types.ts';
import type { AssetDisplayState, AssetKind, AssetRecordRef, AssetScope, CredentialAssessment, CredentialIssue } from '../assetSessionTypes.ts';
import { AssetSessionController, assetCancellationReason, assetContextReason, assetImageOperationPending, assetIntentPending, assetSessionReason } from '../assetSessionController.ts';
import { ASSET_KINDS, ASSET_EXECUTION_MODES, ASSET_PLATFORMS, ASSET_PURPOSES, ASSET_REASON_HELP, ASSET_STAGES, SESSION_FIELDS, assetLabelFits, assetStorageWritable, isAssetFileKind } from '../assetSessionProtocol.ts';
import { sessionControlHelp, sessionKindHelp, sessionTargetLabel } from '../assetSessionHelp.ts';
import { CredentialUploadKey } from './CredentialUploadKey.tsx';
import { credentialBackupMessage, credentialBackupReason, isCredentialBackupOperation } from '../credentialBackup.ts';
import { RELEASE_INPUT_STAGES, preparationScopeChanged, preparationSessionReason, sessionPreparationKind } from '../releaseInputGuidance.ts';
import type { ReleaseInputPreparationLocal, ReleaseInputPreparationTarget } from '../releaseInputGuidance.ts';
import { Badge, ErrorNotice, HelpButton, SectionHeading } from './Common.tsx';
import { Icon } from './Icon.tsx';

const issueHelp: Record<CredentialIssue, string> = {
  'not-run': 'This check was not run.', incomplete: 'The supplied observation is incomplete.',
  'unsupported-format': 'This file format is not supported by this importer.', 'unsupported-variant': 'This variant is not supported; it has not been declared invalid.',
  'material-limit': 'The file exceeds the material-size limit.', 'parser-limit': 'The file exceeds a supported complexity limit.',
  'empty-file': 'The selected file is empty.', 'suffix-conflict': 'The file extension does not match this input kind.',
  'malformed-container': 'The supported container could not be parsed completely.', 'required-missing': 'Supply this required field before preparing again.',
  'value-nul': 'This field contains an unsupported NUL character.', 'scalar-format': 'The value does not match the required identifier format. Open its field help.',
  'pkcs8-algorithm': 'The selected key identifiers are not supported.', 'firebase-shape': 'The Firebase document lacks a supported Android client structure or iOS dictionary with a string BUNDLE_ID.',
  'identity-mismatch': 'The Firebase application identity does not match the submitted project draft.',
};
const stateLabel = { 'not-applicable': 'Not required here', missing: 'Missing', unknown: 'Not established', invalid: 'Needs correction', configured: 'Configured only', 'format-valid': 'Format / identity match' };

function Assessment({ value, guide, onHelp }: { value: CredentialAssessment; guide: CredentialGuide; onHelp: (help: HelpContent) => void }) {
  const original = guide.kinds.find((item) => item.id === value.kind);
  const kind = original ? sessionKindHelp(original) : null;
  return <div className="session-assessment">
    <div className="credential-row-heading"><h3>File check</h3><Badge tone={value.state === 'invalid' || value.state === 'missing' ? 'warning' : 'info'}>{stateLabel[value.state]}</Badge></div>
    <p>The core assessed the supplied fields and mechanical file observation. It did not test signing, account access or release readiness.</p>
    {value.applicability.state === 'not-applicable' && <p className="review-caution">This item is not required for the submitted context. No keep or assignment permission follows.</p>}
    <ul className="session-field-results">{value.fields.map((field) => {
      const help = kind?.fields.find((item) => item.id === field.id);
      return <li key={field.id}><div className="inline-heading"><strong>{help?.label ?? 'Credential field'}</strong>{help && <HelpButton content={help} onHelp={onHelp} />}<Badge tone={field.state === 'invalid' || field.state === 'missing' ? 'warning' : 'neutral'}>{stateLabel[field.state]}</Badge></div>
        <p>{field.presence === 'supplied' ? 'Supplied · value not displayed' : 'Not supplied'}</p>
        {field.issues.length > 0 && <ul>{field.issues.map((issue) => <li key={issue}>{issueHelp[issue]}</li>)}</ul>}
        {field.checks.some((check) => check.scope === 'jks-header') && <p>JKS header only: no password, alias entry, whole-file digest or signing verification.</p>}
        {field.checks.some((check) => check.scope === 'pfx-envelope') && <p>P12 envelope only: the password has not been tested, and no certificate, private key, expiry or signing identity has been verified.</p>}
        {field.checks.some((check) => check.scope === 'cms-signed-data-envelope') && <p>CMS envelope only: this does not establish an Apple issuer, profile validity, team, bundle ID or signing permission.</p>}
        {field.checks.some((check) => check.scope === 'pkcs8-envelope' || check.scope === 'ec-p256-identifiers') && <p>P8 envelope and EC/P-256 identifiers only: no mathematical private-key validity, account ownership, revocation, permissions or Store access has been verified.</p>}
        {value.kind === 'google-service-account' && <p>Local service-account JSON and RSA PKCS#8 envelope only: not proof of mathematical key validity, account ownership, revocation or Google Play permissions. No credential content is displayed or uploaded to GitHub.</p>}
        {value.kind === 'ios-firebase' && <p>iOS Firebase scope: XML plist format and bundle-ID match only. This is not iOS signing or Firebase account verification.</p>}
      </li>;
    })}</ul>
    <div className="session-assurance"><Badge>Native validation: not run</Badge><Badge>Service validation: not run</Badge><Badge>Release readiness: unknown</Badge></div>
  </div>;
}

function WriteOnlyFields({ kind, disabled, encrypted, labelHelp, prepareHelp, onPrepare, onHelp }: { kind: CredentialKind; disabled: boolean; encrypted: boolean; labelHelp: HelpContent | null; prepareHelp: HelpContent | null; onPrepare: (fields: Record<string, string | null>, label: string | null) => boolean; onHelp: (help: HelpContent) => void }) {
  const id = useId();
  const [values, setValues] = useState<Record<string, string>>({});
  const [label, setLabel] = useState('');
  const proposedLabel = label === '' ? null : label;
  const labelValid = !encrypted || assetLabelFits(proposedLabel);
  const names = SESSION_FIELDS[kind.id as AssetKind];
  return <form className="session-inputs" autoComplete="off" onSubmit={(event) => {
    event.preventDefault();
    if (disabled || !labelValid || encrypted && !labelHelp) return;
    const fields = Object.fromEntries(names.map((name) => [name, values[name] ?? null]));
    if (onPrepare(fields, encrypted ? proposedLabel : null)) { setValues({}); setLabel(''); }
  }}>
    {names.map((name) => {
      const help = kind.fields.find((field) => field.id === name);
      if (!help) return <p role="alert" key={name}>Field guidance is unavailable. Do not provide this private input.</p>;
      return <div className="field session-private-field" key={name}>
        <div className="field-label"><label htmlFor={`${id}-${name}`}>{help.label}</label><HelpButton content={help} onHelp={onHelp} /></div>
        <p className="field-description">{help.what}</p>
        <input id={`${id}-${name}`} type="password" autoComplete="new-password" autoCapitalize="none" autoCorrect="off" spellCheck={false} maxLength={4096} disabled={disabled}
          value={values[name] ?? ''} onChange={(event) => setValues((current) => ({ ...current, [name]: event.target.value }))} aria-describedby={`${id}-${name}-help`} />
        <div className="session-field-help" id={`${id}-${name}-help`}><p><strong>Find it:</strong> {help.where}</p><p><strong>Format:</strong> {help.format}</p><p><strong>Required when:</strong> {help.requiredWhen}</p></div>
      </div>;
    })}
    {encrypted && <div className="field">
      <div className="field-label"><label htmlFor={`${id}-label`}>Vault label (optional)</label>{labelHelp && <HelpButton content={labelHelp} onHelp={onHelp} />}</div>
      <p className="field-description">Choose a short nonsecret name, or leave empty to use the input kind and item number. This name is encrypted on disk; it is not proof of identity.</p>
      <input id={`${id}-label`} type="text" autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} maxLength={128}
        disabled={disabled || !labelHelp} value={label} onChange={(event) => setLabel(event.target.value)} aria-describedby={`${id}-label-help`} aria-invalid={!labelValid} />
      <p id={`${id}-label-help`}>At most 128 UTF-8 bytes, without control characters. No passwords, tokens or private identifiers. An unsupported label prevents preparation; your original file is not renamed.</p>
      {!labelValid && <p className="review-caution" role="alert">Use a shorter nonsecret label without control characters. Some characters take several UTF-8 bytes.</p>}
      {!labelHelp && <p role="alert">Label guidance is unavailable. No private input can be prepared.</p>}
    </div>}
    <p className="subtle-note"><Icon name="lock" size={16} />Write-only entry. Values are cleared after handoff or cancellation; they are not put into project settings or browser storage. Complete memory erasure is not promised.</p>
    <div className="button-row"><button className="button" type="submit" disabled={disabled || !labelValid || encrypted && !labelHelp || names.some((name) => !kind.fields.some((field) => field.id === name))}><Icon name="shield" size={16} />Prepare private review</button>{prepareHelp && <HelpButton content={prepareHelp} onHelp={onHelp} />}</div>
  </form>;
}

export function CredentialSession({ state, controller, project, guide, onHelp, nativeBusyReason = null,
  preparation, isPreparationCurrent, takePreparation, dismissPreparation }: {
  state: AssetDisplayState; controller: AssetSessionController; project: ProjectSession | null; guide: CredentialGuide | null;
  onHelp: (help: HelpContent) => void; nativeBusyReason?: string | null; preparation: ReleaseInputPreparationTarget | null;
  isPreparationCurrent: (target: ReleaseInputPreparationTarget) => boolean; takePreparation: (target: ReleaseInputPreparationTarget) => boolean;
  dismissPreparation: (target: ReleaseInputPreparationTarget) => void;
}) {
  const id = useId();
  type LocalChoices = Omit<ReleaseInputPreparationLocal, 'writeOnlyFormMounted'>;
  const [local, setLocal] = useState<LocalChoices>({ kindId: 'android-keystore', replacementId: null, confirmLock: false });
  const localRef = useRef(local);
  const { kindId, replacementId, confirmLock } = local;
  const changeLocal = (patch: Partial<LocalChoices>) => {
    const next = { ...localRef.current, ...patch };
    if (next.kindId === localRef.current.kindId && next.replacementId === localRef.current.replacementId && next.confirmLock === localRef.current.confirmLock) return;
    // Retained callbacks must see an already queued local choice, not wait for
    // React to render it. This reference never contains private form values.
    localRef.current = next; setLocal(next);
  };
  const mounted = useRef(true), sessionRef = useRef<HTMLElement>(null);
  const render = {}, renderRef = useRef<object | null>(null);
  // Bind only a committed view: an abandoned concurrent render must not disable
  // the still-visible handler. Local changes above retire callbacks immediately.
  useLayoutEffect(() => {
    mounted.current = true; renderRef.current = render;
    return () => { mounted.current = false; renderRef.current = null; };
  }, [render]);
  const [, expireView] = useState(0);
  useEffect(() => {
    if (state.previewDeadline === null) return;
    const timer = setTimeout(() => expireView((value) => value + 1), Math.max(0, state.previewDeadline - performance.now()) + 1);
    return () => clearTimeout(timer);
  }, [state.previewDeadline]);
  useEffect(() => {
    const old = localRef.current.kindId;
    const previous = state.scope.purpose === 'version-inventory' && !['asc-p8','google-service-account'].includes(old) ? 'google-service-account' : state.scope.purpose === 'provisioning' && !['asc-p8', 'apple-p12', 'apple-profile'].includes(old) ? 'asc-p8' : old;
    const kindId = previous === 'google-wif' && state.scope.executionMode === 'local' ? 'google-service-account' :
      previous === 'google-service-account' && state.scope.executionMode !== 'local' ? 'google-wif' : previous;
    changeLocal({ kindId, replacementId: null, confirmLock: false });
  }, [project?.project.id, state.scope.platform, state.scope.stage, state.scope.purpose, state.scope.executionMode]);
  const status = state.status;
  const operation = status?.operation;
  const projectPathOperation = operation?.operation === 'choose-project-path';
  const imageOperation = operation?.operation === 'choose-images';
  const installationOperation = operation?.operation === 'inspect-installation';
  const imageActive = assetImageOperationPending(status) || imageOperation && state.blocked;
  const baseReason = nativeBusyReason ?? assetSessionReason(state);
  const contextReason = nativeBusyReason ?? assetContextReason(state);
  const cancellationReason = assetCancellationReason(state);
  const inSession = status?.mode === 'session';
  const encrypted = status?.mode === 'encrypted';
  const storage = encrypted ? 'encrypted' : 'session';
  const writable = assetStorageWritable(status);
  const persistence = status?.persistence;
  const nativeAvailable = state.mode === 'native' && status?.capability.available === true && !state.blocked && !state.observationFailed;
  const idle = !operation || (operation.phase === 'idle' && operation.settlement === 'known');
  const projectPathActive = projectPathOperation && !idle;
  const installationActive = installationOperation && (!idle || state.blocked);
  const intentPending = assetIntentPending(state);
  const backupActive = state.intent?.type === 'backup' && intentPending || isCredentialBackupOperation(operation?.operation) && !idle;
  const uploadKeyActive = state.intent?.type === 'upload-key' && intentPending || operation?.operation === 'generate-upload-key' && !idle;
  const effectiveKindId = intentPending && state.intent?.type === 'record' ? state.intent.kind : kindId;
  const originalKind = guide?.kinds.find((item) => item.id === (operation?.selectionToken ? state.selectionKind : effectiveKindId));
  const kind = originalKind ? sessionKindHelp(originalKind) : null;
  const originalSelectedKind = guide?.kinds.find((item) => item.id === effectiveKindId);
  const selectedKind = originalSelectedKind ? sessionKindHelp(originalSelectedKind) : null;
  const selectionVisible = !!(nativeAvailable && writable && guide && !projectPathActive && !imageActive && !installationActive && !backupActive && !uploadKeyActive);
  // The complete existing outer + inner render condition protects even an
  // unsubmitted private form. Navigation never inspects or resets its values.
  const writeOnlyFormMounted = selectionVisible && !!kind && (!!(operation?.selectionToken && state.selectionKind) ||
    (idle && !intentPending && (kindId === 'google-wif' || kindId === 'project-read-token' || kindId === 'apple-review-contact' || kindId === 'apple-review-demo' || kindId === 'operation-commitment')));
  const backupReason = nativeBusyReason ?? credentialBackupReason(state) ?? (confirmLock ? 'Finish or close the lock confirmation first.' :
    writeOnlyFormMounted ? 'Finish the open private-input form before starting a backup action. Backup controls will not clear that form.' : null);
  const backupMessage = credentialBackupMessage(state, controller.backupExportCompleted(state));
  const startBackupAction = (record?: AssetRecordRef) => {
    if (!mounted.current || renderRef.current !== render || localRef.current !== local || controller.getSnapshot() !== state || backupReason !== null) return;
    if (record) controller.exportBackup(record, state);
    else controller.importBackup(state);
  };
  const replacement = controller.replacement(kindId, replacementId);
  const preview = operation?.preview;
  const expired = state.previewDeadline === null || performance.now() >= state.previewDeadline;
  const usable = writable && state.contextCurrent && !baseReason && !state.busy && !state.updatingContext;
  const controlHelp = (name: string) => {
    const help = sessionControlHelp(guide, name, storage);
    return help ? <HelpButton content={help} onHelp={onHelp} /> : null;
  };
  const intentTarget = state.intent?.type === 'record' ? sessionTargetLabel(guide, { type: 'record', kind: state.intent.kind, change: state.intent.change,
    recordId: state.intent.record?.recordId ?? null, recordRevision: state.intent.record?.expectedRevision ?? null }, status?.records ?? [], storage) : null;
  const reviewTarget = preview ? sessionTargetLabel(guide, preview.subject, status?.records ?? [], storage) : null;
  const scopeChange = (name: keyof AssetScope, value: string) => {
    const next = { ...state.scope, [name]: value } as AssetScope;
    if (next.purpose === 'provisioning' && (next.executionMode !== 'local' || next.platform !== 'ios' || next.stage !== 'candidate')) next.purpose = 'full';
    if (state.scope.purpose === 'version-inventory' && (next.platform !== 'both' || next.purpose !== 'version-inventory' || next.stage !== 'candidate' || next.executionMode !== 'local')) { if(next.platform==='both')next.platform='android';if(next.purpose==='version-inventory')next.purpose='store'; }
    controller.setScope(next);
  };
  const prepare = (fields: Record<string, string | null>, label: string | null): boolean => {
    if (operation?.selectionToken) return controller.prepareSelection(state.selectionKind === 'android-keystore' ?
      { storePassword: fields.storePassword ?? null, keyAlias: fields.keyAlias ?? null, keyPassword: fields.keyPassword ?? null } :
      state.selectionKind === 'apple-p12' ? { password: fields.password ?? null } :
      state.selectionKind === 'asc-p8' ? { keyId: fields.keyId ?? null, issuerId: fields.issuerId ?? null } : {}, label);
    if (replacement === undefined) return false;
    if (kindId === 'google-wif') return controller.prepareScalar('google-wif', { provider: fields.provider ?? null, serviceAccount: fields.serviceAccount ?? null }, replacement, label);
    if (kindId === 'project-read-token') return controller.prepareScalar('project-read-token', { token: fields.token ?? null }, replacement, label);
    if (kindId === 'apple-review-contact') return controller.prepareScalar('apple-review-contact', { contactFirstName: fields.contactFirstName ?? null, contactLastName: fields.contactLastName ?? null, contactEmail: fields.contactEmail ?? null, contactPhone: fields.contactPhone ?? null }, replacement, label);
    if (kindId === 'apple-review-demo') return controller.prepareScalar('apple-review-demo', { demoUsername: fields.demoUsername ?? null, demoPassword: fields.demoPassword ?? null }, replacement, label);
    if (kindId === 'operation-commitment') return controller.prepareScalar('operation-commitment', { keyBase64: fields.keyBase64 ?? null, version: fields.version ?? null }, replacement, label);
    return false;
  };
  const preparationCurrent = preparation !== null && isPreparationCurrent(preparation);
  const originalPreparationKind = preparationCurrent ? preparation.source.help.guide?.kinds.find((entry) => entry.id === preparation.guideId) : null;
  const preparationKind = originalPreparationKind ? sessionKindHelp(originalPreparationKind) : null;
  const preparationReason = !preparationCurrent ? 'This preparation guide is no longer current. Open the relevant current-draft requirement again.' :
    !guide?.kinds.some((entry) => entry.id === preparation.guideId) ? 'The session field guide is unavailable. No private input should be provided.' :
      preparationSessionReason(preparation, state, { ...local, writeOnlyFormMounted }, nativeBusyReason);
  const preparationHelp = (content: HelpContent) => { if (preparation && isPreparationCurrent(preparation)) onHelp(content); };
  const continuePreparation = () => {
    if (!mounted.current || renderRef.current !== render || localRef.current !== local || !preparation ||
        controller.getSnapshot() !== state || !isPreparationCurrent(preparation)) return;
    const nextKind = sessionPreparationKind(preparation.guideId);
    if (!nextKind || !guide?.kinds.some((entry) => entry.id === nextKind) ||
        preparationSessionReason(preparation, controller.getSnapshot(), { ...localRef.current, writeOnlyFormMounted }, nativeBusyReason) !== null) return;
    if (!takePreparation(preparation)) return;
    if (preparationScopeChanged(preparation, state.scope)) controller.setScope({ ...preparation.scope });
    if (nextKind !== local.kindId) changeLocal({ kindId: nextKind });
    sessionRef.current?.focus();
  };
  return <section ref={sessionRef} tabIndex={-1} className="card credential-session" aria-label="Where your keys are kept controls">
    <SectionHeading title="Signing files and keys" description="Choose storage, add your signing files, then assign them to this release." />
    <h3 id={`${id}-title`} className="inline-heading">Where your keys are kept {controlHelp('mode')}<Badge tone={writable ? 'info' : 'neutral'}>{inSession ? 'Memory-only session' : encrypted ? `Encrypted vault · ${persistence?.state ?? 'unknown'}` : nativeAvailable && status?.mode === 'closed' ? 'Not opened yet' : 'Storage closed'}</Badge></h3>
    <p className="technical-only">Nothing is uploaded or written into your repository. Native selection preserves the original. Memory-only copies last for this launch; explicitly saved encrypted records can remain for later launches. Neither mode automatically assigns an input or starts a release.</p>
    {encrypted && persistence && <div className="session-context" role="status"><p><strong>Key access:</strong> {persistence.keyAccess}. {persistence.reason !== 'none' ? ASSET_REASON_HELP[persistence.reason] : writable ? 'Unlocked descriptors are not proof that their stored payloads are ready. Assess the exact revision before assigning.' : 'Wait for the original operation to settle before continuing.'}</p>{persistence.keyAccess === 'read-only' && <p>Read-only interrupted vault: authenticated labels only. Preparing, saving, removing and assigning inputs are unavailable; no automatic repair is attempted.</p>}</div>}
    <CredentialUploadKey assets={state} controller={controller} disabledReason={nativeBusyReason ?? (confirmLock ? 'Finish or close the lock confirmation first.' : writeOnlyFormMounted ? 'Finish the open private-input form before starting signing setup.' : null)} />
    {preparation && <div className="session-context" aria-label="Current requirement preparation guide">
      <div className="inline-heading"><h3>Get this file ready</h3><Badge>Guide</Badge></div>
      {preparationCurrent && preparationKind && <>
        <p><strong>{preparationKind.label}</strong> · {project?.project.name ?? 'Selected project'} · draft revision {preparation.source.project?.draftRevision}</p>
        <p>{preparation.scope.platform === 'project' ? 'Project dependency access' : preparation.scope.platform === 'ios' ? 'iOS' : 'Android'} · {RELEASE_INPUT_STAGES.find((stage) => stage.id === preparation.scope.stage)?.label} · All selected input roles (full)</p>
        <p><strong>Current-draft requirement:</strong> {preparation.requirement.name}<br />{preparation.requirement.reason}</p>
        <p>Current in-memory draft only: saved files, credential presence, signing and account access have not been checked. Release readiness is unknown.</p>
        <details><summary>What this input is, where to find it, and supported formats</summary>
          <p>These fields belong to one input. Companion field help is not an additional requirement or presence result; the core decides what your draft requires.</p>
          {preparationKind.fields.map((field) => <div key={field.id} className="session-field-help">
            <div className="inline-heading"><h4>{field.label}</h4><HelpButton content={field} onHelp={preparationHelp} /></div>
            <p>{field.what}</p><p><strong>Find it:</strong> {field.where}</p><p><strong>Format:</strong> {field.format}</p><p><strong>If incorrect:</strong> {field.failure}</p>
          </div>)}
        </details>
        <p>Continue sets the choices in the existing private-input controls. When storage is writable, changing release context submits that context and makes earlier assignment displays stale. It does not unlock a vault, choose a file, read a credential, save an input, assign it or start a release.</p>
        <p><strong>Next explicit step:</strong> {!nativeAvailable ? 'Read the availability reason below; this guide cannot enable collection.' : !writable ? encrypted ? 'Use the vault status and explicit initialization or unlock action below; locked and interrupted storage cannot collect inputs.' : 'Choose a storage mode when you are ready.' : !state.contextCurrent || preparationScopeChanged(preparation, state.scope) ? 'Wait for the changed context, or use Submit current context if it is not current.' : isAssetFileKind(preparation.guideId) ? 'Use Select file, then prepare and review separately.' : 'Use the private fields, then Prepare private review.'}</p>
      </>}
      {preparationReason && <p className="review-caution" role="status">{preparationReason}</p>}
      <div className="button-row"><button type="button" className="button secondary" disabled={preparationReason !== null} onClick={continuePreparation}>Continue with this context</button><button type="button" className="button secondary" onClick={() => dismissPreparation(preparation)}>Close guidance</button></div>
    </div>}
    {!nativeAvailable && <div className="notice notice-warning"><Icon name="lock" size={18} /><div><strong>Private input is currently unavailable</strong><p>{baseReason ?? 'Native qualification is required before collection.'}</p><p>Guides remain available. Do not paste credentials into project configuration to work around this gate.</p></div></div>}
    {nativeAvailable && status && !status.modes.encrypted.available && <p role="status"><strong>Encrypted storage is unavailable:</strong> {ASSET_REASON_HELP[status.modes.encrypted.reason]} Memory-only storage and status/cleanup controls remain independent.</p>}
    {state.error && <ErrorNotice error={state.error} title="The session action was not confirmed" />}
    <div className="button-row">
      {status?.mode === 'closed' && <><button className="button" disabled={!!baseReason || !status.modes.session.available || !guide || !idle} onClick={() => controller.open()}><Icon name="key" size={16} />Start session — keep inputs in memory</button><button className="button secondary" disabled={!!baseReason || !status.modes.encrypted.available || !guide || !idle} onClick={() => controller.open('encrypted')}>Open encrypted vault</button></>}
      {encrypted && persistence?.state === 'uninitialized' && <><button className="button" disabled={!!baseReason || !status?.modes.encrypted.available || !guide || !idle} onClick={() => controller.prepareInitialize()}>Review vault initialization…</button>{controlHelp('initialize')}</>}
      {encrypted && persistence?.keyAccess === 'locked' && ['locked', 'interrupted'].includes(persistence.state) && <><button className="button" disabled={!!baseReason || !status?.modes.encrypted.available || !guide || !idle} onClick={() => controller.unlock()}>Unlock vault</button>{controlHelp('unlock')}</>}
      <button className="button secondary" disabled={state.mode !== 'native' || state.observing} onClick={() => void controller.checkStatus()}><Icon name="refresh" size={16} />{state.observing ? 'Checking original status…' : 'Check storage status'}</button>
      {(inSession || encrypted) && <button className="button secondary" disabled={!!state.busy || projectPathActive || imageActive || installationActive} onClick={() => changeLocal({ confirmLock: true })}>{encrypted ? 'Lock vault…' : 'Discard session…'}</button>}
    </div>
    {encrypted && <div className="session-backup" aria-label="Encrypted backup and restore">
      <h3>Encrypted backup &amp; restore</h3>
      {backupReason && <p className="review-caution" role="status">{backupReason}</p>}
      <p>Unlocking alone does not make backup available. When the controls are available, use <strong>Back up…</strong> on a saved item below. Choose one private folder for the encrypted backup and a different folder for its recovery code. Keep both outside your projects and store the code separately—you need both to restore.</p>
      <p>Restoring adds a new, unassigned copy. It never replaces your existing signing key or assigns a credential automatically.</p>
      <button type="button" className="button secondary small" disabled={backupReason !== null} onClick={() => startBackupAction()}>Restore a backup…</button>
    </div>}
    {confirmLock && <div className="session-review" role="group" aria-label="Confirm private-input lock"><div className="inline-heading"><h3>{encrypted ? 'Lock vault and revoke all current assignments?' : 'Discard all session copies and assignments?'}</h3>{controlHelp('lock')}</div><p>{encrypted ? 'Saved encrypted records stay on disk. Decrypted copies become unavailable and are released as original work settles. You must explicitly unlock and reassess records before assigning again.' : 'Files stay untouched. No session record is kept for your next launch.'} This cannot force cleanup of an unsettled operation or guarantee memory erasure.</p><div className="button-row"><button className="button secondary" onClick={() => changeLocal({ confirmLock: false })}>Go back</button><button className="button danger" disabled={!!state.busy || projectPathActive || imageActive || installationActive} onClick={() => { if (controller.lock()) changeLocal({ confirmLock: false }); }}>{encrypted ? 'Lock vault' : 'Discard session copies'}</button></div></div>}
    <div className="session-context">
      <div className="inline-heading"><h3>Use for this release</h3>{controlHelp('project')}<Badge tone={state.contextCurrent ? 'info' : 'warning'}>{state.contextCurrent ? 'Context submitted · not yet policy-validated' : 'Context not current'}</Badge></div>
      <p><strong>Project:</strong> {project?.project.name ?? 'Choose a project first'} · {project?.draft ? 'Current in-memory draft' : 'Prepare a draft in Project settings'}</p>
      <div className="session-context-fields">{([
        ['platform', 'Platform', ASSET_PLATFORMS], ['stage', 'Release stage', ASSET_STAGES], ['purpose', 'Input purpose', ASSET_PURPOSES],
      ] as const).map(([name, label, options]) => <div className="field" key={name}><div className="field-label"><label htmlFor={`${id}-${name}`}>{label}</label>{controlHelp(name)}</div><select id={`${id}-${name}`} value={state.scope[name]} onChange={(event) => scopeChange(name, event.target.value)} disabled={state.blocked || nativeBusyReason !== null || imageActive || installationActive}>{state.scope.purpose === 'version-inventory' && (name==='platform'||name==='purpose') && <option value={name==='platform'?'both':'version-inventory'} disabled>{name==='platform'?'Android + iOS':'Shared-version checks only'}</option>}{name === 'purpose' && state.scope.purpose === 'provisioning' && <option value="provisioning" disabled>Set up Apple signing</option>}{options.map((option) => <option key={option} value={option}>{option === 'project' ? 'Project dependency access' : option === 'candidate' ? 'Candidate / internal testing' : option === 'production' ? 'Production preparation' : option === 'full' ? 'All selected input roles' : option === 'store' ? 'Store access only' : option === 'signing' ? 'Build / signing only' : option === 'external-testing' ? 'External testing' : option === 'ios' ? 'iOS' : 'Android'}</option>)}</select></div>)}</div>
      <div className="field"><div className="field-label"><label htmlFor={`${id}-execution-mode`}>Where will Store operations run?</label><HelpButton onHelp={onHelp} content={{ label: 'Store execution location', requiredness: 'required', requiredWhen: 'Preparing Store credentials.', what: 'Choose GitHub Actions or this computer; this is separate from memory or encrypted storage.', why: 'GitHub uses keyless Workload Identity Federation. This computer uses an explicitly selected service-account key.', where: 'Choose the location where you intend to run your release. A local key is created in Google Cloud IAM, then assigned permissions in Google Play.', format: 'GitHub Actions is the default; choose This computer for local Store access.', failure: 'Changing location invalidates previous assessments and assignments. It does not run, authorize or publish a release.' }} /></div>
        <select id={`${id}-execution-mode`} value={state.scope.executionMode ?? 'github'} onChange={(event) => scopeChange('executionMode', event.target.value)} disabled={state.blocked || nativeBusyReason !== null || imageActive || installationActive}>{ASSET_EXECUTION_MODES.map((mode) => <option key={mode} value={mode}>{mode === 'github' ? 'GitHub Actions (keyless)' : 'This computer (local credentials)'}</option>)}</select>
      </div>
      <p>Changing execution location, project, draft, platform, stage or purpose makes prior assignment displays stale immediately. The core—not these selectors—decides which inputs are required.</p>
      <p><button type="button" disabled={!!contextReason || writeOnlyFormMounted || !!state.busy || imageActive || installationActive} onClick={() => controller.setScope({platform:'both',stage:'candidate',purpose:'version-inventory',executionMode:'local'})}>Use shared-version credentials</button> — for a saved version used by both Android and iOS.</p>
      {state.scope.purpose === 'version-inventory' && <p><strong>Shared-version checks only:</strong> assess and assign the Google service-account JSON and the App Store Connect P8 (with Key ID and Issuer ID) in this same context. This does not grant signing, publishing or GitHub secret access. Changing context invalidates both assignments. The later Store check separately asks permission for a temporary Play edit.</p>}
      {state.scope.purpose === 'provisioning' && <p><strong>Set up Apple signing:</strong> use your existing encrypted P12/password and App Store Connect P8 here. Assess and assign each for this dedicated context, then return to Apple setup. A saved profile is not assigned automatically.</p>}
      <button className="button secondary small" disabled={!nativeAvailable || !writable || !project || state.updatingContext || nativeBusyReason !== null || imageActive || installationActive} onClick={() => controller.submitContext()}>{state.updatingContext ? 'Submitting current context…' : 'Submit current context'}</button>
      <details><summary>Help: choose the right credentials</summary>
        <p>For Android inputs on an admitted macOS, Linux, or Windows session, choose <strong>Android</strong> and your intended release stage and purpose. Candidate build/signing can use an existing JKS upload key and required Firebase JSON. GitHub Store contexts assess WIF identifiers; local Store contexts use a selected service-account JSON. Neither format assessment logs in; the core decides which inputs are needed.</p>
        <p>For a project dependency token, choose <strong>Project dependency access</strong> rather than Android or iOS. This private-input step does not fetch source or verify token permissions.</p>
        <p>For local signed iOS export, first save the intended draft, then use <strong>iOS · Candidate / internal testing · Build / signing only</strong>. Keep or save the P12/password and App Store profile here, then explicitly assess and assign each retained input before reviewing the saved export in Releases. ASC P8 and Store access are not needed.</p>
        <p>For App Store Connect P8 registration on an admitted macOS, Linux, or Windows session, use <strong>iOS · your intended stage · All selected input roles or Store access only</strong>. Those contexts admit ASC P8 for Store access; Apple P12 and profile preparation use the dedicated Apple signing or local signing context. This does not enable a Store operation. Encrypted storage has its own availability and separate save/assignment steps.</p>
      </details>
    </div>
    {selectionVisible && guide && <>
      <div className="session-selection">
        {idle && !intentPending ? <>
          <div className="field"><div className="field-label"><label htmlFor={`${id}-kind`}>What would you like to provide?</label>{controlHelp('choose')}</div><select id={`${id}-kind`} value={kindId} disabled={!!state.busy} onChange={(event) => changeLocal({ kindId: event.target.value as AssetKind, replacementId: null })}>{ASSET_KINDS.filter((kind) => state.scope.purpose !== 'version-inventory' || ['google-service-account','asc-p8'].includes(kind)).filter((kind) => state.scope.purpose !== 'provisioning' || ['asc-p8', 'apple-p12', 'apple-profile'].includes(kind)).filter((kind) => kind === 'google-service-account' ? state.scope.executionMode === 'local' : kind !== 'google-wif' || state.scope.executionMode !== 'local').map((kind) => <option key={kind} value={kind}>{guide.kinds.find((entry) => entry.id === kind)?.label ?? 'Supported session input'}</option>)}</select></div>
          <div className="field"><div className="field-label"><label htmlFor={`${id}-replace`}>New or replacement copy?</label>{controlHelp('replace')}</div><select id={`${id}-replace`} value={replacementId ?? ''} disabled={!!state.busy} onChange={(event) => changeLocal({ replacementId: event.target.value || null })}><option value="">{encrypted ? 'Save a new encrypted record' : 'Keep a new session record'}</option>{status?.records.map((record, index) => record.kind === kindId && <option key={record.recordId} value={record.recordId}>Replace item {index + 1}{record.label ? ` · ${record.label}` : ''} · revision {record.revision}</option>)}</select><p>Starting a replacement makes old assignments unavailable, even if you cancel. The old record is not silently reassigned.</p></div>
        </> : <div className="session-intent" role="status"><strong>Requested action:</strong> {state.intent?.change === 'replace' ? 'Replace' : state.intent?.change === 'assign' ? 'Assess for assignment' : state.intent?.change === 'delete' ? 'Review removal of' : 'Prepare'} {intentTarget ?? 'an unconfirmed target'}<p>Page navigation cannot change this target. Cancel the original operation before choosing a different action.</p></div>}
        {isAssetFileKind(effectiveKindId) && <>
          <p>{effectiveKindId === 'google-service-account' ? 'Choose the original private JSON downloaded from Google Cloud IAM → Service Accounts → Keys. Grant that account the required app permissions in Google Play Console. Keep the original outside project folders; the app captures it privately and never uploads it as a GitHub secret. Only supported JSON and PKCS#8 envelope format are checked here.' : effectiveKindId === 'android-keystore' ? 'Select a private .jks or .keystore original outside project folders. Only its JKS header is recognized; PKCS#12 is not supported for Android here.' : effectiveKindId === 'apple-p12' ? 'On an admitted macOS, Linux, or Windows session, select the authorized Apple Distribution .p12 or .pfx export outside project folders, then enter its original password below. Envelope assessment does not test the password or authenticate a certificate.' : effectiveKindId === 'apple-profile' ? 'On an admitted macOS, Linux, or Windows session, select the Apple-issued App Store .mobileprovision profile for this team, bundle ID and distribution certificate. DER CMS envelope assessment alone proves none of those matches.' : effectiveKindId === 'asc-p8' ? 'Select the original private .p8 downloaded from App Store Connect, outside registered projects, then enter its key ID and issuer ID. Only the unencrypted PKCS#8 envelope and EC/P-256 identifiers are assessed; the key and account are not validated.' : effectiveKindId === 'ios-firebase' ? 'Select the iOS GoogleService-Info.plist downloaded from Firebase project settings, in XML format. The core checks its BUNDLE_ID against your submitted draft; binary plist is not supported.' : 'Select the Android google-services.json downloaded from Firebase project settings. Every supported client is checked against your draft by the core.'}</p>
          {selectedKind?.fields.find((field) => field.id === 'file') && <div className="inline-heading"><span>Where to find this file and what to expect</span><HelpButton content={selectedKind.fields.find((field) => field.id === 'file')!} onHelp={onHelp} /></div>}
          <button className="button secondary" disabled={!!contextReason || !idle || replacement === undefined} onClick={() => { if (replacement !== undefined) controller.choose(effectiveKindId, replacement); }}><Icon name="folder" size={17} />{effectiveKindId === 'asc-p8' && replacement === null ? 'Add Apple key…' : 'Select file…'}</button>
          <p>No path entry, manual registration, renaming or copy into an internal folder. Native selection never sends the original filename or bytes to this view.</p>
        </>}
        {contextReason && <p className="review-caution">{contextReason}</p>}
        {writeOnlyFormMounted && kind &&
          <WriteOnlyFields key={`${state.entryGeneration}-${kind.id}-${replacementId ?? 'new'}`} kind={kind} encrypted={encrypted} labelHelp={sessionControlHelp(guide, 'label', storage)} disabled={!!contextReason || (idle && replacement === undefined)} prepareHelp={sessionControlHelp(guide, 'prepare', storage)} onPrepare={prepare} onHelp={onHelp} />}
      </div>
    </>}
    {cancellationReason && <p className="review-caution" role="status">{cancellationReason}</p>}
    {backupMessage && <div className="session-progress" role="status" aria-live="polite"><h3>{backupMessage.title}</h3><p>{backupMessage.text}</p>
      {operation && isCredentialBackupOperation(operation.operation) && <>
        {operation.phase !== 'idle' && <button type="button" className="button secondary small" disabled={!!cancellationReason} onClick={() => controller.discard()}>Request cancel</button>}
        <details><summary>Technical status</summary><p>Phase: {operation.phase} · Cleanup: {operation.settlement}</p><p>{ASSET_REASON_HELP[operation.reason]}</p>
          {operation.storageOutcome && <p>Storage effect: {operation.storageOutcome.effect} · Durability: {operation.storageOutcome.durability} · Cleanup: {operation.storageOutcome.cleanup}. These facts alone do not confirm a completed restore.</p>}
        </details>
      </>}
    </div>}
    {operation && !isCredentialBackupOperation(operation.operation) && (installationOperation ? <div className="session-progress" role="status"><h3>Installation check</h3><p>Phase: {operation.phase} · Cleanup: {operation.settlement}</p><p>This is a read-only installation check, not a credential or image selection. Observe or cancel the exact check in Environment. These controls cannot discard, replace or cancel it.</p></div>
      : imageOperation ? <div className="session-progress" role="status" aria-live="polite"><div className="credential-row-heading"><h3>Image selection status</h3><Badge tone={operation.settlement === 'unknown' || operation.settlement === 'late-known' ? 'warning' : 'neutral'}>{operation.phase}</Badge></div><p><strong>Source custody:</strong> {operation.source} · <strong>Settlement:</strong> {operation.settlement} · <strong>Reason:</strong> {operation.reason}</p><p>This is a passive busy and retirement display, not a credential selection or review. Captured images are not imported or Store-validated. Image review, copy consent and Stop remain with the original image operation in Metadata.</p><p>Pending, unknown or late-known status does not confirm cleanup. These controls cannot discard, replace or cancel that image owner.</p></div>
      : projectPathOperation ? <div className="session-progress" role="status" aria-live="polite"><div className="credential-row-heading"><h3>Folder picker status</h3><Badge>{operation.phase}</Badge></div><p><strong>Settlement:</strong> {operation.settlement} · <strong>Reason:</strong> {operation.reason}</p><p>This selects a project-relative draft path, not a credential or asset. Only the original picker offers Cancel; a pending or unknown result does not confirm selection or cleanup.</p></div>
      : <div className="session-progress" role="status" aria-label="Private-input operation" aria-live="polite"><div className="credential-row-heading"><h3>Status</h3><span role="group" aria-label="Private-input operation phase"><Badge tone={operation.settlement === 'unknown' || operation.settlement === 'late-known' ? 'warning' : 'neutral'}>{operation.phase}</Badge></span></div><p><strong>Action:</strong> <span role="group" aria-label="Private-input operation action">{operation.operation}</span> · <strong>Source custody:</strong> {operation.source} · <strong>Settlement:</strong> <span role="group" aria-label="Private-input operation settlement">{operation.settlement}</span></p><p>{ASSET_REASON_HELP[operation.reason]}</p>
        {operation.storageOutcome && <div><p><strong>Storage effect:</strong> <span role="group" aria-label="Where your keys are kept effect">{operation.storageOutcome.effect}</span> · <strong>Durability:</strong> <span role="group" aria-label="Where your keys are kept durability">{operation.storageOutcome.durability}</span> · <strong>Cleanup:</strong> <span role="group" aria-label="Where your keys are kept cleanup">{operation.storageOutcome.cleanup}</span></p><p>These are separate facts. An applied change is not a successful operation if cancellation, failure, uncertain durability or unconfirmed cleanup remains. Locking does not erase this receipt. No rollback or retry is inferred.</p></div>}
        {operation.phase !== 'idle' && <button className="button secondary small" disabled={!!cancellationReason} onClick={() => controller.discard()}>Request cancel / discard this operation</button>}<p>A pending result is not a successful import. Cancellation does not erase an unknown owner or restore an old assignment.</p></div>)}
    {operation?.assessment && guide && <Assessment value={operation.assessment} guide={guide} onHelp={onHelp} />}
    {preview && <div className="session-review" role="group" aria-label="Explicit private-input review"><div className="inline-heading"><h3>{preview.action === 'initialize' ? 'Create a new encrypted vault?' : preview.action === 'save' ? encrypted ? 'Save this encrypted input?' : 'Keep this input for this session?' : preview.action === 'bind' ? 'Assign this record to the submitted context?' : encrypted ? 'Remove this encrypted copy?' : 'Remove this session copy?'}</h3>{controlHelp(preview.action === 'bind' ? 'assign' : preview.action)}</div>
      <p><strong>Exact target:</strong> <span role="group" aria-label="Private-input review target">{reviewTarget ?? 'Not established — confirmation is unavailable'}</span>{preview.subject.change === 'replace' ? ' · Replace this revision' : ''}</p>
      {!state.reviewReady && <p className="review-caution">The original action and this review have not been positively matched. Check status, or discard and prepare explicitly again. No confirmation will be sent.</p>}
      <p>{preview.action === 'initialize' ? 'Create application-managed encrypted storage outside your projects and its new protected OS keyring entry. Existing, conflicting or inaccessible state is not overwritten, adopted or repaired. No credential or assignment is created.' : preview.action === 'save' ? encrypted ? 'Save the captured snapshot and supplied fields as an encrypted copy. Saved means not assigned: the stored payload has not yet been checked for use. Next, explicitly choose Assess and assign on the actual saved revision.' : 'Only the native-captured snapshot and supplied fields are retained in memory. Keeping is not assigning; review the separate assignment step next.' : preview.action === 'bind' ? 'This assigns the exact freshly assessed revision to the submitted project draft and release scope. It does not start a build, verify an account or authorize a release.' : 'Only this stored copy is removed. The original file is never deleted, and old assignments will not be restored if you cancel.'}</p>
      <p>{expired ? 'This review has expired or is no longer current. No confirmation will be submitted.' : 'The original review lasts at most five minutes. Refreshing or moving from Keep to Assign does not extend it.'}</p>
      <div className="button-row"><button className="button secondary" disabled={!!cancellationReason} onClick={() => controller.discard()}>Discard review</button>{controlHelp('discard')}<button className={`button${preview.action === 'delete' ? ' danger' : ''}`} disabled={!!baseReason || expired || !state.reviewReady || !reviewTarget || (preview.action === 'save' || preview.action === 'bind') && !usable || preview.action === 'delete' && !writable} onClick={() => controller.confirmPreview(preview.token, preview.action)}>{preview.action === 'initialize' ? 'Create encrypted vault' : preview.action === 'save' ? encrypted ? 'Save encrypted copy' : 'Keep for this session' : preview.action === 'bind' ? 'Assign to this context' : encrypted ? 'Remove encrypted copy' : 'Remove session copy'}</button></div>
    </div>}
    {!!status?.records.length && <div className="session-records"><div className="inline-heading"><h3>{encrypted ? 'Encrypted stored records' : 'Kept session records'}</h3>{controlHelp('assign')}</div><p>{encrypted ? 'Authenticated descriptors only; a listed label is not payload assessment or assignment. At most 128 records / 1 GiB on disk. Labels are optional user text, never filled from original filenames.' : 'Fixed labels only; no secret value or original filename is displayed. At most 32 records / 64 MiB; retained only for this launch.'}</p>
      {status.records.map((record, index) => {
        const assigned = usable && status.assignments.some((assignment) => assignment.recordId === record.recordId && assignment.recordRevision === record.revision && assignment.kind === record.kind && assignment.contextRevision === status.context?.revision && assignment.availability === 'available');
        const pendingAppleKey = record.kind === 'apple-distribution-key';
        const recordLabel = `${pendingAppleKey ? 'Pending Apple signing key' : guide?.kinds.find((kind) => kind.id === record.kind)?.label ?? 'Private input'} · item ${index + 1}${record.label ? ` · ${record.label}` : ''}`;
        return <article key={record.recordId} aria-label={`Private input · ${recordLabel}`}><div><h4>{recordLabel}</h4><p>Revision <span role="group" aria-label="Private-input record revision">{record.revision}</span> · {encrypted ? 'encrypted stored copy' : 'retained only in this session'}</p><Badge tone={assigned ? 'info' : 'neutral'}>{assigned ? 'Assigned to current submitted context' : record.availability === 'mutation-pending' ? 'Change pending · unavailable' : 'Not assigned to the current draft'}</Badge><p>{pendingAppleKey ? 'Saved for Apple signing setup. Keep this key and an encrypted backup; finish or recover certificate setup with the original operation. It cannot be assigned or removed here.' : record.payloadState === 'not-checked' ? 'Payload not checked for the current session and draft. Assess this exact revision before assigning.' : 'Payload assessed for its submitted context; a changed draft needs preparation again. Native signing, account access and release readiness remain unverified.'}</p></div><div className="button-row">{encrypted && <button type="button" className="button secondary small" disabled={backupReason !== null || record.availability === 'mutation-pending'} onClick={() => startBackupAction({ recordId: record.recordId, expectedRevision: record.revision })}>Back up…</button>}<button className="button secondary small" disabled={pendingAppleKey || !usable || !idle || record.availability === 'mutation-pending'} onClick={() => controller.prepareRecord({ recordId: record.recordId, expectedRevision: record.revision })}>{encrypted ? 'Assess and assign…' : 'Review assignment'}</button><button className="button secondary small" disabled={pendingAppleKey || !!baseReason || !writable || !idle || record.availability === 'mutation-pending'} onClick={() => controller.prepareDelete({ recordId: record.recordId, expectedRevision: record.revision })}>Review removal…</button></div></article>;
      })}
    </div>}
    <details className="session-limit-note"><summary>Advanced: platform support and verification limits</summary>
      <p>Input collection and encrypted storage each require their own qualified native profile; UI controls never enable those gates. Binary plist is unavailable. Admitted macOS, Linux, and Windows sessions can collect supported Android inputs, Google Service Account JSON, ASC P8, and Apple P12/profile envelopes (envelope assessment only). Encrypted storage uses the OS-backed vault on each platform (macOS login Keychain, Linux Secret Service, or Windows DPAPI with CRYPTPROTECT_UI_FORBIDDEN and NTFS owner-only ACLs); availability for this exact build is shown above. Actual password, identity, Apple profile and artifact checks belong to separately admitted operations in Releases, not this session assessment. iOS Firebase supports XML plist checks only. No Store action is requested.</p>
    </details>
  </section>;
}
