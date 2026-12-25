import { ProgressiveDisclosure } from './ProgressiveDisclosure.tsx';
import { TechnicalDetails } from './TechnicalDetails.tsx';
import { ServiceMetadataTextAccess } from './ServiceMetadataTextAccess.tsx';
import { useEffect, useId, useRef, useState } from 'react';
import { savedTextRecoveryActionLabel, savedTextRecoveryGuidance, savedTextRecoveryPreservationGuidance } from '../savedTextRecovery.ts';
import type { SavedTextRecoveryApplyBinding, SavedTextRecoveryAttempt, SavedTextRecoveryDomain, SavedTextRecoveryView } from '../savedTextRecovery.ts';
import { metadataCacheBytes, metadataLineEndings, metadataNoOp, metadataTextDirty, metadataTextSavedFresh } from '../metadataText.ts';
import type { MetadataActionId, MetadataPreparedFile, MetadataRetainedDraftChange, MetadataTextEditProjection, PreparedMetadataTextView } from '../metadataText.ts';
import { currentMetadataApplyBinding } from '../metadataTextEditController.ts';
import type { MetadataApplyBinding, MetadataDiscardBinding, MetadataRetainedDraftReview, MetadataTextEditController, MetadataTextState } from '../metadataTextEditController.ts';
import { normalMetadataTextResult } from '../metadataTextProtocol.ts';
import type { ProjectSession } from '../drafts.ts';
import type { HelpContent } from '../types.ts';
import { Badge, EmptyState, ErrorNotice, HelpButton, SectionHeading, openNativeDialog } from './Common.tsx';
import { Icon } from './Icon.tsx';

function ActionHelp({ state, id, onHelp }: { state: MetadataTextState; id: MetadataActionId; onHelp: (help: HelpContent) => void }) {
  const help = state.help?.actions.find((action) => action.id === id);
  return help ? <HelpButton content={help} onHelp={onHelp} /> : null;
}
function RawText({ file, side }: { file: MetadataPreparedFile; side: 'before' | 'after' }) {
  const value = side === 'before' ? file.before.state === 'present' ? file.before : null : file.after;
  return <section className="metadata-raw"><h4>{side === 'before' ? 'Bytes' : 'Reviewed replacement bytes'}</h4>
    {value ? <><p>{value.byteLength.toLocaleString()} UTF-8 bytes · {metadataLineEndings(value.text)} · {value.text.endsWith('\n') || value.text.endsWith('\r') ? 'Final line ending present' : 'No final line ending'}</p>
      <code className="metadata-digest">SHA256 {value.sha256}</code><pre tabIndex={0} aria-label={`${side === 'before' ? 'Complete original' : 'Complete reviewed'} public text for ${file.path}`}><code>{value.text}</code></pre></> : <p>Observed absent. No original text was fabricated.</p>}
  </section>;
}
function FileReview({ view }: { view: PreparedMetadataTextView }) {
  return <div className="metadata-native-review">
    <p className="review-caution">Review all {view.files.length} files for {view.platform} / {view.locale}. {metadataNoOp(view) ? 'No files need changing. Confirmation rechecks them before reporting success.' : 'Files are saved one at a time with recovery protection; the whole bundle does not change at once.'} Configuration and .gitignore are checked but never changed here.</p>
    <div className="review-table-wrap"><table className="review-table"><caption>Files in this review</caption><thead><tr><th scope="col">Destination</th><th scope="col">Action</th><th scope="col">Before → after</th><th scope="col">Line-ending styles</th></tr></thead>
      <tbody>{view.files.map((file) => <tr key={file.id}><th scope="row"><code>{file.path}</code></th><td>{file.action === 'preserve' ? 'Preserve exact original' : file.action === 'create' ? 'Create absent file' : 'Replace reviewed original'}</td>
        <td>{file.before.state === 'absent' ? 'Absent' : `${file.before.byteLength} bytes`} → {file.after.byteLength} bytes</td><td>{file.lineEndingsChanged ? 'Changed — inspect below' : 'Unchanged'}</td></tr>)}</tbody></table></div>
    <p className="save-note">{view.createDirectories.length ? <>Only these observed-missing directories may be created: {view.createDirectories.map((path) => <code key={path}>{path} </code>)}.</> : 'No missing directories need to be created.'} Exact-preserved files keep their bytes, mode and identity. No file is deleted or renamed.</p>
    {view.files.map((file) => <details className="metadata-file-review" key={file.id}><summary><code>{file.path}</code><Badge tone={file.action === 'preserve' ? 'neutral' : 'warning'}>{file.action}</Badge></summary>
      <p>Complete before/after text, not a truncated diff. Browser display cannot show CR/LF byte distinctions visually; the explicit style summaries, byte lengths and native digests describe the frozen payloads. No trimming or BOM removal is implied.</p>
      <div className="metadata-raw-grid"><RawText file={file} side="before" /><RawText file={file} side="after" /></div>
    </details>)}
    <p className="subtle-note">Only this required public-text bundle passed core format validation. Other locales, screenshots, hidden files, historical changelogs, private review/TestFlight data, archives and Store readiness remain uninspected.</p>
  </div>;
}
function SaveConfirmation({ view, allowed, onCancel, onConfirm }: { view: PreparedMetadataTextView; allowed: boolean; onCancel: () => void; onConfirm: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null); const titleId = useId();
  const [reviewed, setReviewed] = useState(false);
  useEffect(() => { const element = dialog.current; if (!element) return; return openNativeDialog(element); }, []);
  return <dialog ref={dialog} className="confirm-dialog metadata-confirm-dialog" aria-modal="true" aria-labelledby={titleId} onCancel={(event) => { event.preventDefault(); onCancel(); }}><div className="dialog-content">
    <h2 id={titleId}>{metadataNoOp(view) ? 'Confirm unchanged text?' : 'Save your Store text?'}</h2>
    <p>Saves the text you reviewed for <strong>{view.platform} / {view.locale}</strong> to your project. Nothing is sent to a Store. Closing this keeps your draft.</p>
    <details><summary>Files that will change</summary><ul className="metadata-confirm-files">{view.files.map((file) => <li key={file.id}><code>{file.path}</code> — {file.action}</li>)}</ul></details>
    <label className="save-confirm-check"><input type="checkbox" checked={reviewed} onChange={(event) => setReviewed(event.target.checked)} />I reviewed the changes.</label>
    <details><summary>Save safeguards</summary><p>No configuration, credentials, screenshots, Git/index changes, Store synchronization or release operation is included. A save already submitted may finish after cancellation. Files are checked again before saving. Only this original one-use native plan is submitted. There is no force, automatic rebase, replacement token or automatic retry. All original dependencies and targets must still match.</p></details>
    {!allowed && <p className="review-caution" role="alert">This review is no longer current. Your draft is kept. Check this operation’s status before starting a new review.</p>}
    <div className="button-row"><button autoFocus type="button" className="button secondary" onClick={onCancel}>Keep reviewing</button><button type="button" className="button primary" disabled={!allowed || !reviewed} onClick={onConfirm}>{metadataNoOp(view) ? 'Confirm unchanged text' : 'Save text'}</button></div>
  </div></dialog>;
}
// Pure presentation shared by the two existing editors. The supplied binding
// is a frozen original review; this panel never manufactures an Apply request.
function RecoveryFileFacts({ view }: { view: SavedTextRecoveryView }) {
  return <div className="review-table-wrap"><table className="review-table"><caption>Inspected journal files — not your current draft</caption>
    <thead><tr><th scope="col">Exact selected path</th><th scope="col">Authorized effect</th><th scope="col">File</th><th scope="col">Interrupted save’s file</th></tr></thead>
    <tbody>{view.files.map((file) => <tr key={file.path}><th scope="row"><code>{file.path}</code></th><td>{file.effect.replaceAll('_', ' ')}</td>
      {(['before', 'after'] as const).map((side) => { const facts = file[side]; return <td key={side}>{facts ? <>{facts.byteLength} bytes · mode {facts.mode.toString(8).padStart(4, '0')}
        <br /><code className="metadata-digest">SHA256 {facts.sha256}</code></> : 'Not recorded / absent for this side'}</td>; })}</tr>)}</tbody>
  </table></div>;
}
function RecoveryConfirmation<D extends SavedTextRecoveryDomain>({ binding, allowed, onCancel, onConfirm }: {
  binding: SavedTextRecoveryApplyBinding<D>; allowed: boolean; onCancel: () => void; onConfirm: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null), mounted = useRef(false), titleId = useId(), inputId = useId();
  const [reviewed, setReviewed] = useState(false), [confirmation, setConfirmation] = useState('');
  useEffect(() => { mounted.current = true; const element = dialog.current; const close = element ? openNativeDialog(element) : undefined; return () => { mounted.current = false; close?.(); }; }, []);
  return <dialog ref={dialog} className="confirm-dialog saved-text-recovery-confirm" aria-modal="true" aria-labelledby={titleId} onCancel={(event) => { event.preventDefault(); onCancel(); }}><div className="dialog-content">
    <h2 id={titleId}>{savedTextRecoveryActionLabel[binding.action]}?</h2>
    <p>Project <code>{binding.projectId}</code> · {binding.domain === 'metadata_text' ? 'Public-text' : 'Saved-version'} journal <code>{binding.transactionId}</code>.</p>
    <RecoveryFileFacts view={binding.view} />
    <p>Private cleanup: {binding.view.privateCleanup.fileCount} inspected owned files and {binding.view.privateCleanup.directoryCount} directories only.
      {' '}Readonly configuration and ignore dependencies must still match. No current draft is saved or replaced.</p>
    <label className="save-confirm-check"><input type="checkbox" checked={reviewed} onChange={(event) => setReviewed(event.target.checked)} />I reviewed the action, exact file effects, both byte/digest/mode summaries and private cleanup scope.</label>
    <label htmlFor={inputId}>Type <strong>RECOVER</strong> to confirm this one original plan</label>
    <input id={inputId} value={confirmation} onChange={(event) => setConfirmation(event.target.value)} autoComplete="off" spellCheck={false} />
    <p>A submitted recovery may already have effects when cancellation is requested. There is no continue-save, force, replacement plan or automatic retry.</p>
    {!allowed && <p className="review-caution" role="alert">This exact review is no longer eligible. Close the dialog and inspect the original operation’s status; your draft is kept.</p>}
    <div className="button-row"><button autoFocus type="button" className="button secondary" onClick={onCancel}>Keep reviewing</button>
      <button type="button" className="button primary" disabled={!allowed || !reviewed || confirmation !== 'RECOVER'} onClick={() => {
        if (mounted.current && dialog.current?.isConnected && dialog.current.open && allowed && reviewed && confirmation === 'RECOVER') onConfirm();
      }}>Confirm recovery action</button></div>
  </div></dialog>;
}
export function SavedTextRecoveryPanel<D extends SavedTextRecoveryDomain>({ domain, projectId, attempt, inspectReason, remainingMs, readPending, current,
  onInspect, onClose, onStatus, canApply, onApply }: {
  domain: D; projectId: string | null; attempt: SavedTextRecoveryAttempt<D> | null; inspectReason: string | null;
  remainingMs: number; readPending: boolean; current: SavedTextRecoveryApplyBinding<D> | null;
  onInspect: () => void; onClose: () => void; onStatus: () => void;
  canApply: (binding: SavedTextRecoveryApplyBinding<D>) => boolean; onApply: (binding: SavedTextRecoveryApplyBinding<D>) => boolean;
}) {
  const [confirmation, setConfirmation] = useState<SavedTextRecoveryApplyBinding<D> | null>(null);
  const owner = attempt?.projection, view = owner?.recovery.prepared?.view ?? owner?.recovery.checkout?.view;
  const terminal = owner?.phase === 'final' || owner?.phase === 'unknown';
  return <section className="card saved-text-recovery" aria-label={domain === 'metadata_text' ? 'Public-text recovery inspection' : 'Saved-version recovery inspection'}>
    <SectionHeading title="Inspect an interrupted saved-file edit" description="A separate, explicit inspection of this editor’s persisted journal. No normal checkout or current draft is used as recovery authority." />
    <p>Selected project: <code>{projectId ?? 'None'}</code>. Close any original live review and wait for settlement before inspecting. Unknown cleanup cannot be reset here.</p>
    <div className="button-row"><button type="button" className="button secondary" disabled={inspectReason !== null} title={inspectReason ?? undefined} onClick={onInspect}>Inspect recovery</button>
      <button type="button" className="button small secondary" disabled={readPending} onClick={onStatus}>Check recovery status</button>
      {attempt && !attempt.handled && !attempt.closeClaimed && !terminal && <button type="button" className="button secondary" onClick={onClose}>{attempt.applyClaimed ? 'Request recovery cancellation' : 'Close inspection, keep drafts'}</button>}</div>
    {inspectReason && <p className="save-note">{inspectReason}</p>}
    {attempt && <p>Recovery project: <code>{attempt.binding.projectId}</code>. {owner ? `Original phase: ${owner.phase}.` : 'Waiting for the original inspection; no result is assumed.'}</p>}
    {view && <><p className={view.state === 'conflict' ? 'review-caution' : 'save-note'} role={view.state === 'conflict' ? 'alert' : 'status'}>{savedTextRecoveryGuidance(view)}</p>
      {view.state === 'conflict' && <p>Conflict category: <code>{view.reason}</code>.</p>}
      {view.selection && <dl className="save-outcome-facts">{Object.entries(view.selection).map(([key, value]) => <div key={key}><dt>{key}</dt><dd><code>{String(value)}</code></dd></div>)}</dl>}
      {view.action && <><h3>{savedTextRecoveryActionLabel[view.action]}</h3><RecoveryFileFacts view={view} />
        <p>Private cleanup is limited to {view.privateCleanup.fileCount} inspected owned files and {view.privateCleanup.directoryCount} directories. No other domain, current draft, Store state or build-input recovery is included.</p></>}
    </>}
    {attempt?.succeeded && <div className="notice notice-info" role="status"><p><strong>Recovery action completed; current draft kept.</strong>
      {' '}This clears only this editor’s own journal attention. An earlier committed cleanup is not a new Save. Explicitly Load/Refresh and reconcile public text, or Reload saved version values with its discard confirmation, before another normal save or build consent.</p></div>}
    {owner?.coreOutcome && <p>Effect: {owner.coreOutcome.effect}; journal: {owner.coreOutcome.journal}; core resources: {owner.coreOutcome.resources}; core reason: {owner.coreOutcome.reason}.
      {' '}Native: {owner.nativeFinality}; reason: {owner.nativeReason}{owner.lateSettled ? '; late settlement (not success)' : ''}.</p>}
    {terminal && !attempt?.succeeded && <p className="review-caution" role="alert">No successful recovery is confirmed. Idle/conflict inspection, discard, failure and late settlement do not clear earlier attention or mark drafts Saved.</p>}
    {attempt?.invalidated && !terminal && <p className="review-caution">Project, navigation or service context changed. The original review is closing; no replacement plan or automatic retry is used.</p>}
    {current && <><p>Review expires in about {Math.ceil(remainingMs / 1000)} seconds; the native deadline remains authoritative.</p>
      <button type="button" className="button primary" disabled={!canApply(current)} onClick={() => { if (canApply(current)) setConfirmation(current); }}>Review recovery confirmation…</button></>}
    <p className="subtle-note">{savedTextRecoveryPreservationGuidance}</p>
    {confirmation && <RecoveryConfirmation key={confirmation.planToken} binding={confirmation} allowed={canApply(confirmation)} onCancel={() => setConfirmation(null)}
      onConfirm={() => { if (canApply(confirmation) && onApply(confirmation)) setConfirmation(null); }} />}
  </section>;
}

function operationNotice(owner: MetadataTextEditProjection): { title: string; detail: string; technical?: string; danger: boolean } {
  const core = owner.coreOutcome;
  if (owner.recovery) return { title: 'Recovery inspection / action', danger: owner.phase === 'unknown' || core?.journal === 'recovery_required',
    detail: 'This is not a normal Save. Open the editor’s recovery inspection to review its exact original action and finality; current drafts remain separate.' };
  if (owner.phase === 'unknown' || owner.nativeFinality === 'unknown') return { title: core?.effect === 'committed' ? 'Text written; completion not confirmed' : 'Text save or cleanup is unconfirmed', danger: true,
    detail: `${core?.effect === 'committed' ? 'The reviewed text was written, but cleanup is not confirmed.' : owner.applySubmitted ? 'The save may already have happened.' : 'No save request is recorded, but cleanup is not confirmed.'} Keep recovery files and operation details. Do not save again, delete journals or assume changes were undone.`,
    technical: 'Known original outcome evidence is retained. Late native settlement does not clear earlier uncertainty or authorize another edit.' };
  if (core?.journal === 'recovery_required') return { title: core.effect === 'committed' ? 'Text written; recovery needs attention' : 'Text recovery needs attention', danger: true,
    detail: 'Keep the recovery files and any outside changes. After known original settlement, use this editor’s explicit Inspect recovery action. Saving through another editor cannot bypass this block.',
    technical: 'Only complete journals with matching original recovery context can be inspected and separately confirmed. Legacy, incomplete or changed evidence remains a protected conflict, not permission to delete state.' };
  const normal = normalMetadataTextResult(owner);
  if (normal) return { title: normal === 'saved' ? 'Text saved' : 'Text checked; no changes needed', danger: false,
    detail: normal === 'saved' ? 'The reviewed text was saved and cleanup completed. Any newer draft and your configuration are unchanged.' : 'All reviewed files were rechecked and left unchanged.',
    technical: normal === 'saved' ? 'The original native owner confirmed committed effect, a clean journal and full settlement. Only matching submitted text may advance its own baseline.' : 'The original owner created no journal and fully settled. Original bytes, modes and file identity were preserved.' };
  if (owner.phase === 'final') return { title: core?.effect === 'committed' ? 'Text written; completion needs attention' : core?.effect === 'rolled_back' ? 'This save’s changes were undone' : 'Text review ended; draft kept', danger: core?.effect === 'committed',
    detail: core?.reason === 'ignore_conflict' ? 'Required metadata journal ignore coverage is absent or ambiguous. Use the separate configuration save to review its fixed .gitignore additions; text save cannot modify or bypass ignore rules.' :
      core?.reason === 'stale_revision' ? 'A file, folder, saved configuration or ignore rule changed. Your draft was not merged or saved over it. Refresh and compare the new observation before another review.' :
      core?.reason === 'invalid_params' ? 'The text was refused. Use Validate text for field-specific guidance. Your draft is kept.' :
      core?.effect === 'committed' ? 'Do not save again. The reviewed text was written, but interruption or cleanup needs attention.' :
      core?.effect === 'rolled_back' ? 'Only this save’s changes were undone, not unrelated changes. Your text draft remains in memory.' : 'No successful save is confirmed. Closing or refusing the review did not discard text or save configuration.' };
  if (owner.phase === 'reviewing') return { title: 'Review text changes', danger: false, detail: 'Nothing has been saved. Check every file below, then confirm the whole bundle—or close the review and keep your draft.' };
  if (owner.phase === 'applying') return { title: 'Saving text…', danger: false, detail: 'Wait for confirmation before assuming the save succeeded. Newer draft changes are kept. Do not save again.', technical: 'Apply admission is not finality. The original core outcome and native resource settlement are still pending.' };
  if (owner.phase === 'finalizing') return { title: 'Finishing the text operation…', danger: false, detail: 'Cancellation may be too late to stop the save. Wait for the result; do not assume changes were undone or cleanup succeeded.', technical: 'Core outcome and native resource settlement remain authoritative.' };
  return { title: owner.phase === 'opening' ? 'Checking the saved locale…' : 'Preparing text changes…', danger: false, detail: 'Checking the saved configuration, ignore rules and selected text files. No text or directories are written during review.', technical: 'The native owner captures the registered project and original config, ignore, ancestor and target bindings before Prepare.' };
}

export function MetadataTextSave({ state, controller, detailed, onShowProject, onHelp }: {
  state: MetadataTextState; controller: MetadataTextEditController; detailed: boolean;
  onShowProject: (projectId: string, key?: string) => void; onHelp: (help: HelpContent) => void;
}) {
  const [confirmation, setConfirmation] = useState<MetadataApplyBinding | null>(null);
  const [, refreshClock] = useState(0);
  const edit = state.edit; const attempt = edit.attempt;
  const owner = attempt?.projection ?? edit.unknownEvidence ?? edit.status?.active ?? edit.status?.lastTerminal;
  const binding = currentMetadataApplyBinding(state);
  const owned = Boolean(attempt && owner?.sessionId === attempt.sessionId);
  const terminal = owner?.phase === 'final' || owner?.phase === 'unknown';
  const showReview = detailed && state.projectId === owner?.projectId && owner?.prepared;
  const notice = owner ? operationNotice(owner) : null;
  const clockOwner = edit.recovery && !edit.recovery.handled ? edit.recovery.projection : owner;
  useEffect(() => {
    if (!clockOwner || !['editing', 'preparing', 'reviewing'].includes(clockOwner.phase)) return;
    // UI estimate only. Samples can shorten this deadline, never renew it;
    // native admission independently checks the original absolute lifetime.
    const timer = setInterval(() => { controller.recoveryTick(); refreshClock((value) => value + 1); }, 1000);
    return () => clearInterval(timer);
  }, [clockOwner?.phase, clockOwner?.sessionId, controller]);
  useEffect(() => { if (confirmation && (!detailed || !controller.canApply(confirmation))) setConfirmation(null); }, [confirmation, detailed, state, controller]);
  if (!detailed && !notice && !attempt && !edit.recovery && !edit.observationIssue && !edit.nativeBlocked) return null;
  return <>
    {detailed && <ProgressiveDisclosure title="Need to recover an interrupted edit?"
      needsAttention={Boolean(edit.recovery && !edit.recovery.handled || edit.unknownEvidence ||
        state.projectId && edit.recoveryProjects.includes(state.projectId))}>
      <SavedTextRecoveryPanel domain="metadata_text" projectId={state.projectId} attempt={edit.recovery} inspectReason={controller.inspectRecoveryReason()}
      remainingMs={controller.remainingRecoveryReviewMs()} readPending={edit.readPending} current={controller.currentRecoveryApplyBinding()}
      onInspect={() => { controller.inspectRecovery(); }} onClose={() => controller.requestRecoveryClose()} onStatus={() => void controller.checkStatus()}
      canApply={(value) => controller.canApplyRecovery(value)} onApply={(value) => controller.applyRecovery(value)} />
    </ProgressiveDisclosure>}
    {!detailed && edit.recovery && <section className="card" aria-label="Retained metadata recovery"><p>Metadata recovery: {edit.recovery.projection?.phase ?? 'opening'}; drafts kept.
      {' '}{edit.recovery.succeeded ? 'Matching recovery completed, not a new Save.' : 'No recovery success is assumed.'}</p>
      <button type="button" className="button small secondary" onClick={() => onShowProject(edit.recovery!.binding.projectId)}>View original recovery</button></section>}
    {(notice || attempt || edit.observationIssue || edit.nativeBlocked) && <section className="card metadata-save-panel" aria-label="Metadata file-save operation">
    <SectionHeading title={edit.integrityFailed ? 'Text status could not be verified' : notice?.title ?? 'Waiting for text review…'} description="Local text files only. This operation does not change configuration or Store listings.">
      <ActionHelp state={state} id="save" onHelp={onHelp} />
    </SectionHeading>
    {(edit.integrityFailed || edit.observationIssue) && <p className="review-caution" role="alert">This operation’s status is unavailable or contradictory. Keep your drafts and known result details. A missing reply does not mean it is safe to start or submit the save again.</p>}
    {notice && <div className={`notice notice-${notice.danger ? 'danger' : 'info'}`} role={notice.danger ? 'alert' : 'status'}><Icon name="shield" size={18} /><p>{notice.detail}</p></div>}
    {owner && !owned && <p className="save-note">Read-only summary. This view cannot confirm a save it did not start.</p>}
    {attempt?.invalidated && !terminal && <p className="review-caution">The selection, configuration, text or connection changed before saving. This review is closing; your draft is kept. A late reply cannot make the old review current again.</p>}
    {attempt?.closeRequested && !terminal && <p className="review-caution">{attempt.applyClaimed ? 'Cancellation requested; the save result is still pending.' : 'Closing the review, not deleting the draft. Wait for confirmation.'}</p>}
    {attempt?.applyClaimed && owner?.phase === 'reviewing' && <p role="status">Save was requested once. Wait for confirmation; do not submit it again.</p>}
    {edit.nativeBlocked && <p className="review-caution" role="alert">Native cleanup uncertainty blocks all edit domains even if an earlier result was saved. Preserve evidence; no generic journal reset or recovery retry is available.</p>}
    {owner && <p className="save-note">{state.entries[attempt?.binding.key ?? '']?.projectName ?? owner.projectId} · {owner.platform} / {owner.locale}</p>}
    {owner && <details className="metadata-outcome-details"><summary>Save and recovery details</summary>{notice?.technical && <p>{notice.technical}</p>}<dl className="save-outcome-facts"><div><dt>Project / locale</dt><dd>{state.entries[attempt?.binding.key ?? '']?.projectName ?? owner.projectId} · {owner.platform} / {owner.locale}</dd></div>
      <div><dt>Effect / journal</dt><dd>{owner.coreOutcome?.effect ?? 'Not reported'} / {owner.coreOutcome?.journal ?? 'Not reported'}</dd></div><div><dt>Core / native resources</dt><dd>{owner.coreOutcome?.resources ?? 'Not reported'} / {owner.nativeFinality}{owner.lateSettled ? ' · late settled' : ''}</dd></div>
      <div><dt>Reason</dt><dd>{owner.coreOutcome?.reason !== 'none' ? owner.coreOutcome?.reason ?? owner.nativeReason : owner.nativeReason}</dd></div></dl>
      <p>Only the original session and one-use plan token can authorize this operation. Known effect, journal state, core resource status and native finality are separate facts. Review lifetime uses a local estimate; the original native deadline remains authoritative.</p></details>}
    {showReview && <FileReview view={showReview.view} />}
    <div className="button-row">
      {showReview && owned && !terminal && <button type="button" className="button primary" disabled={!binding || !controller.canApply(binding)} onClick={() => { if (binding && controller.canApply(binding)) setConfirmation(binding); }}>{metadataNoOp(showReview.view) ? 'Confirm unchanged text' : 'Save text…'}<Icon name="check" size={16} /></button>}
      {attempt && !attempt.handled && !attempt.closeRequested && !edit.generationLost && !edit.nativeBlocked && !terminal && <button type="button" className="button secondary" onClick={() => controller.requestClose()}>{attempt.applyClaimed ? 'Request cancellation' : 'Close review, keep draft'}</button>}
      {owner && (!detailed || state.projectId !== owner.projectId) && <button type="button" className="button secondary" onClick={() => onShowProject(owner.projectId, attempt?.binding.key)}>View text {terminal ? 'result' : 'review'}</button>}
      {edit.mode === 'native' && <button type="button" className="button small secondary" disabled={edit.readPending} onClick={() => void controller.checkStatus()}><Icon name="refresh" size={15} />{edit.readPending ? 'Checking status…' : 'Check save status'}</button>}
    </div>
    {owned && owner?.phase === 'reviewing' && <p className="save-note">Review expires in about {Math.ceil(controller.remainingReviewMs() / 1000)} seconds. Changing the selection, configuration or text before saving closes this review and keeps your drafts.</p>}
    {confirmation && owner?.prepared && <SaveConfirmation key={confirmation.planToken} view={owner.prepared.view} allowed={detailed && controller.canApply(confirmation)} onCancel={() => setConfirmation(null)} onConfirm={() => { controller.apply(confirmation); setConfirmation(null); }} />}
  </section>}
  </>;
}

function DiscardConfirmation({ label, blocked, onCancel, onConfirm }: { label: string; blocked: string | null; onCancel: () => void; onConfirm: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null); const title = useId();
  useEffect(() => { const element = dialog.current; if (!element) return; return openNativeDialog(element); }, []);
  return <dialog ref={dialog} className="confirm-dialog" aria-modal="true" aria-labelledby={title} onCancel={(event) => { event.preventDefault(); onCancel(); }}><div className="dialog-content"><h2 id={title}>{label}?</h2>
    <p>Only this in-memory public-text bundle is affected. Configuration, other locale drafts and files on disk are unchanged. No native review is closed and no text is saved by discard.</p>
    {blocked && <p className="review-caution" role="alert">{blocked}</p>}<div className="button-row"><button autoFocus type="button" className="button secondary" onClick={onCancel}>Keep draft</button><button type="button" className="button danger" disabled={blocked !== null} onClick={onConfirm}>{label}</button></div></div></dialog>;
}
function RetainedDraftText({ change, side }: { change: MetadataRetainedDraftChange; side: 'before' | 'after' }) {
  const text = side === 'before' ? change.before : change.after;
  const label = side === 'before' ? 'Current observed comparison' : 'Retained unsaved replacement';
  return <section className="metadata-raw"><h4>{label}</h4>{text === null ? <p>Observed absent. Using this draft does not create a file.</p> : <>
    <p>{new TextEncoder().encode(text).byteLength.toLocaleString()} UTF-8 bytes · {metadataLineEndings(text)} · {text.endsWith('\n') || text.endsWith('\r') ? 'Final line ending present' : 'No final line ending'}</p>
    <pre tabIndex={0} aria-label={`${label} for ${change.path}`}><code>{text}</code></pre>
  </>}</section>;
}
function RetainedDraftConfirmation({ review, blocked, onCancel, onConfirm }: {
  review: MetadataRetainedDraftReview; blocked: string | null; onCancel: () => void; onConfirm: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null); const mounted = useRef(false); const titleId = useId();
  const [reviewed, setReviewed] = useState(false);
  useEffect(() => {
    mounted.current = true; const element = dialog.current; const close = element ? openNativeDialog(element) : undefined;
    return () => { mounted.current = false; close?.(); };
  }, []);
  return <dialog ref={dialog} className="confirm-dialog metadata-confirm-dialog" aria-modal="true" aria-labelledby={titleId} onCancel={(event) => { event.preventDefault(); onCancel(); }}><div className="dialog-content">
    <h2 id={titleId}>Review retained draft for current settings</h2>
    <p><strong>{review.projectName}</strong> · project <code>{review.target.projectId}</code> · {review.target.platform} / {review.target.locale} · <code>{review.target.metadataRoot}</code></p>
    <p>Reuse {review.changes.length} edited public-text {review.changes.length === 1 ? 'field' : 'fields'} from configuration baseline {review.source.configBaselineGeneration} in the selected current baseline {review.target.configBaselineGeneration}. Every edited field still matches its original path and exact text or absence. Newly observed, untouched fields stay as they are.</p>
    {review.changes.map((change) => <section className="metadata-file-review" key={change.id}><h3><code>{change.path}</code></h3>
      <div className="metadata-raw-grid"><RetainedDraftText change={change} side="before" /><RetainedDraftText change={change} side="after" /></div>
    </section>)}
    <p>Complete text is shown without trimming, newline conversion or BOM removal. Byte and line-ending descriptions are local previews, not a native save plan. The original retained bundle and both comparison baselines are kept.</p>
    <label className="save-confirm-check"><input type="checkbox" checked={reviewed} onChange={(event) => setReviewed(event.target.checked)} />I reviewed every shown destination and the complete before/after text.</label>
    <p>Use as unsaved draft only. Nothing is read, saved, validated, copied to the clipboard or sent to a Store. Validate text and separately review and confirm Save afterward. Closing the app still loses in-memory drafts.</p>
    {blocked && <p className="review-caution" role="alert">{blocked}</p>}
    <div className="button-row"><button autoFocus type="button" className="button secondary" onClick={onCancel}>Keep both drafts</button>
      <button type="button" className="button primary" disabled={blocked !== null || !reviewed} onClick={() => {
        if (mounted.current && dialog.current?.isConnected && dialog.current.open && reviewed && blocked === null) onConfirm();
      }}>Use as unsaved draft</button></div>
  </div></dialog>;
}
export function MetadataTextEditor({ state, controller, session, onShowProject, onHelp }: {
  state: MetadataTextState; controller: MetadataTextEditController; session: ProjectSession | null;
  onShowProject: (projectId: string, key?: string) => void; onHelp: (help: HelpContent) => void;
}) {
  const id = useId(); const entry = controller.selectedEntry();
  const [discard, setDiscard] = useState<{ binding: MetadataDiscardBinding; action: 'reset' | 'latest' | 'forget'; label: string } | null>(null);
  const [retainedReview, setRetainedReview] = useState<MetadataRetainedDraftReview | null>(null);
  const [retainedNotice, setRetainedNotice] = useState<string | null>(null);
  const retained = Object.values(state.entries);
  const oldContexts = retained.filter((item) => item.context.projectId === state.projectId && !state.choices.some((choice) => choice.key === item.context.key));
  const loadReason = controller.loadReason(); const validateReason = controller.validateReason(); const reviewReason = controller.startReason();
  const currentValidation = entry ? controller.validationCurrent(entry) : false;
  const fields = entry?.fields ?? [];
  const baseline = entry?.baseline ?? null;
  const saveActionsUnavailable = !entry && validateReason !== null && reviewReason !== null;
  const changedFields = baseline ? fields.filter((field) => field.text !== (baseline.originals.find((original) => original.id === field.id)?.text ?? '')).length : 0;
  const askDiscard = (key: string, action: 'reset' | 'latest' | 'forget', label: string) => {
    const binding = controller.discardBinding(key); if (binding) setDiscard({ binding, action, label });
  };
  return <>
    <section className="card metadata-text-editor" aria-labelledby={`${id}-title`}>
      <SectionHeading title="Store text" description="Choose a language to edit its listing."><Badge>{state.mode === 'preview' ? 'Browser preview · unavailable' : 'Selected text only'}</Badge></SectionHeading>
      <h3 id={`${id}-title`} className="sr-only">Configured public locale text</h3>
      <div className={entry ? "listing-counter-row" : "listing-counter-row technical-only"} aria-label="Store text counters">
        <span className="listing-counter"><strong>{fields.length}</strong>{fields.length === 1 ? 'text field' : 'text fields'}</span>
        <span className="listing-counter"><strong>{entry?.baseline?.source === 'saved' ? 'Saved' : entry?.baseline ? 'Observed' : 'Not loaded'}</strong>baseline</span>
        <span className="listing-counter"><strong>{changedFields}</strong>{changedFields === 1 ? 'unsaved change' : 'unsaved changes'}</span>
        {entry?.validation && <Badge tone={!currentValidation ? 'warning' : entry.validation.result.valid ? 'info' : 'danger'}>{!currentValidation ? 'Check again' : entry.validation.result.valid ? 'Validated' : 'Needs changes'}</Badge>}
      </div>
      <p className="metadata-public-note">This text is public. Don’t paste passwords, private contacts or test accounts.</p>
      <div className="metadata-context-row"><label htmlFor={`${id}-context`}>Language</label><select id={`${id}-context`} value={state.selectedKey ?? ''} disabled={!session || !state.choices.length && !oldContexts.length} onChange={(event) => controller.selectContext(event.target.value)}>
        <option value="" disabled>No languages set up yet</option><optgroup label="Your languages">{state.choices.map((choice) => <option key={choice.key} value={choice.key}>{choice.platform} / {choice.locale}</option>)}</optgroup>
        {oldContexts.length > 0 && <optgroup label="Earlier settings (kept drafts)">{oldContexts.map((item) => <option key={item.context.key} value={item.context.key}>{item.context.platform} / {item.context.locale} · earlier configuration {item.context.configBaselineGeneration}</option>)}</optgroup>}
      </select><button type="button" className={entry?.baseline ? "button secondary" : "button primary"} disabled={loadReason !== null} aria-describedby={`${id}-load-reason`} onClick={() => void controller.load()}><Icon name="refresh" size={16} />{entry?.loadRequest ? 'Loading text…' : entry?.baseline ? 'Refresh text' : 'Load text'}</button><ActionHelp state={state} id="load" onHelp={onHelp} /></div>
      <p id={`${id}-load-reason`} className="save-note">{loadReason ?? 'Loading never overwrites text you are editing.'}</p>
      {!state.help && <p className="review-caution">The packaged text-field guide is unavailable. No fallback limits, validation, observation or save result has been invented.</p>}
      {retainedNotice && <p className="save-note" role="status">{retainedNotice}</p>}
      {state.cacheError && <ErrorNotice error={state.cacheError} title="Text cache full; existing drafts kept" />}
      {entry?.loadError && <ErrorNotice error={entry.loadError} title="Text could not be loaded; earlier draft kept" />}
      {entry?.editError && <ErrorNotice error={entry.editError} title="The previous text draft was kept" />}
      {entry?.stale && <p className="review-caution">The observed text/configuration no longer matches this original baseline, or its observation failed. Review the newer observation below and explicitly reconcile. No automatic rebase, blank fallback or overwrite permission was granted.</p>}
      {entry?.observationPredatesSave && <p className="save-note">This passive observation predates the latest original save/recovery boundary. Refresh explicitly; retained facts are not a fabricated fresh file read.</p>}
      {entry?.lastSave && !metadataTextSavedFresh(entry) && <p className="review-caution">An earlier submitted text revision was {entry.lastSave.result}. Your newer draft and baseline were kept and were not marked saved. Refresh and reconcile explicitly.</p>}
      {entry?.fields && entry.baseline ? <div className="metadata-text-fields">{entry.fields.map((field, index) => {
        const guide = state.help?.fields.find((row) => row.platform === entry.context.platform && row.id === field.id);
        const original = entry.baseline!.originals[index]; const assertion = entry.baseline!.assertion.fields[index]; const result = entry.validation?.result.fields[index];
        const changed = field.text !== (original?.text ?? ''); const fieldId = `${id}-field-${index}`;
        return <div className="metadata-text-field" key={field.id}><div className="inline-heading"><label htmlFor={fieldId}>{guide?.label ?? field.id}</label><Badge tone="info">Required</Badge>
          <Badge tone={changed ? 'warning' : 'neutral'}>{changed ? 'Unsaved changes' : entry.baseline!.source === 'saved' ? 'Saved' : assertion?.state === 'absent' ? 'Empty' : 'Saved'}</Badge>{guide && <HelpButton content={guide} onHelp={onHelp} />}</div>
          <p id={`${fieldId}-guide`}>{guide?.what ?? 'Restore the core guide before editing.'}</p>
          <textarea id={fieldId} value={field.text} disabled={!guide} rows={field.id.includes('description') || field.id === 'release_notes.txt' ? 7 : 3}
            autoComplete="off" aria-describedby={`${fieldId}-guide ${fieldId}-count`} aria-invalid={currentValidation && result ? !result.valid : undefined}
            onChange={(event) => controller.editField(entry.context.key, field.id, event.target.value)} />
          <p id={`${fieldId}-count`} className="metadata-count">{result ? `${result.characterCount.toLocaleString()} of ${result.limit.toLocaleString()} characters${currentValidation ? '' : ' (check again after editing)'}` : 'Use “Check text” to count characters.'} {original?.text !== null && original?.text !== undefined ? `Original line endings: ${metadataLineEndings(original.text)}.` : 'No original bytes.'}</p>
          <TechnicalDetails label="File and format details"><p><code>{original?.path}</code></p><p className="save-note">{guide?.format} Untouched originals retain raw bytes. After editing, browser newline normalization is part of the new draft and must be reviewed. {new TextEncoder().encode(field.text).byteLength.toLocaleString()} UTF-8 bytes of the 32 KiB editor budget.</p></TechnicalDetails>
          {result?.issues.length ? <ul className="issues">{result.issues.map((issue) => <li key={issue.code}><Badge tone={currentValidation ? 'danger' : 'warning'}>{currentValidation ? issue.status : 'Earlier result'}</Badge><div><strong>{issue.message}</strong><code>{issue.code}</code></div></li>)}</ul> : null}
        </div>;
      })}</div> : <EmptyState compact icon="metadata" title={entry?.loadRequest ? 'Reading only the selected public text…' : 'No public text has been loaded'} description="Choose a language and load its text to start editing." />}
      <div className={`button-row metadata-text-actions metadata-save-bar${saveActionsUnavailable ? ' technical-only' : ''}`} role="group" aria-label="Store text save and review actions"><button type="button" className="button secondary" disabled={validateReason !== null} aria-describedby={`${id}-validate-reason`} onClick={() => void controller.validate()}>{entry?.validationRequest ? 'Checking text…' : 'Check text'}</button><ActionHelp state={state} id="validate" onHelp={onHelp} />
        <button type="button" className="button primary" disabled={reviewReason !== null} aria-describedby={`${id}-review-reason`} onClick={() => controller.start()}>Review changes<Icon name={reviewReason ? 'lock' : 'search'} size={16} /></button><ActionHelp state={state} id="review" onHelp={onHelp} />
        {entry && <><button type="button" className="text-button" disabled={!metadataTextDirty(entry) || controller.discardReason(entry.context.key) !== null} onClick={() => askDiscard(entry.context.key, 'reset', 'Discard text draft changes')}>Discard text changes</button><ActionHelp state={state} id="discard" onHelp={onHelp} /></>}
      </div><p id={`${id}-validate-reason`} className={saveActionsUnavailable ? "save-note technical-only" : "save-note"}>{validateReason ?? 'Checks length and format. Nothing is saved or sent.'}</p>
      <p id={`${id}-review-reason`} className={saveActionsUnavailable ? "save-note technical-only" : "save-note"}>{reviewReason ?? 'You’ll see every change before anything is saved.'}</p>
      {entry?.validationError && <ErrorNotice error={entry.validationError} title="Text validation was not accepted" />}
      {entry?.validation && <p role="status" className="metadata-validation-status"><Badge tone={!currentValidation ? 'warning' : entry.validation.result.valid ? 'info' : 'danger'}>{!currentValidation ? 'Check again' : entry.validation.result.valid ? 'Text looks good' : 'Needs changes'}</Badge> {!currentValidation ? 'The text changed since the last check.' : entry.validation.result.valid ? 'Not saved yet.' : 'See the notes under each field.'}</p>}
      {entry?.stale && entry.observation && !entry.observationPredatesSave && <details className="metadata-latest-observation"><summary>Separate newer observation · original draft is still above</summary><code>Configuration SHA256 {entry.observation.baseline.config.sha256}</code>
        {entry.observation.fields.map((field) => <section key={field.id}><h4>{field.path}</h4>{field.state === 'present' ? <><code>{field.byteLength} bytes · SHA256 {field.sha256}</code><pre tabIndex={0}><code>{field.text}</code></pre></> : <p>Observed absent.</p>}</section>)}
        <button type="button" className="button secondary" disabled={controller.discardReason(entry.context.key) !== null || entry.loadRequest !== null || loadReason !== null} onClick={() => askDiscard(entry.context.key, 'latest', 'Discard draft and use latest observation')}>Discard draft & use this observation</button><ActionHelp state={state} id="discard" onHelp={onHelp} />
      </details>}
    </section>
    <MetadataTextSave state={state} controller={controller} detailed onShowProject={onShowProject} onHelp={onHelp} />
    <ServiceMetadataTextAccess controller={controller.agent} />
    {retained.length > 0 && <details className="card metadata-retained"><summary>Retained locale text · {retained.length} / 32 bundles · {(metadataCacheBytes(state.entries) / 1024 / 1024).toFixed(2)} / 8 MiB</summary>
      <p>Refresh, project switches and locale removal never evict these drafts or move their text. To reuse an earlier draft, first select and load its same project, metadata root, platform and locale under the current saved configuration above. Then review its retained changes below; conflicting fields are never merged or forced.</p>
      <p>Using a retained draft is not a save or transaction recovery. Closing the app loses all in-memory text; no automatic persistence or cache eviction is used.</p>
      <ul>{retained.map((item, index) => {
        const earlierDraft = item.context.projectId === state.projectId && item.context.configBaselineGeneration < (session?.baselineGeneration ?? 0) && metadataTextDirty(item);
        const reason = earlierDraft ? controller.retainedDraftReason(item.context.key) : null;
        return <li key={item.context.key}><div><strong>{item.projectName} · {item.context.platform} / {item.context.locale}</strong><code>{item.context.metadataRoot} · configuration baseline {item.context.configBaselineGeneration}</code><Badge tone={metadataTextDirty(item) ? 'warning' : 'neutral'}>{metadataTextDirty(item) ? 'Unsaved text' : 'Retained in memory'}</Badge></div>
          <button type="button" className="button small secondary" onClick={() => onShowProject(item.context.projectId, item.context.key)}>View original context</button>
          {earlierDraft && <div><button type="button" className="button small secondary" disabled={reason !== null} aria-describedby={`${id}-retained-${index}`} onClick={() => {
            const review = controller.reviewRetainedDraft(item.context.key); if (review) { setRetainedNotice(null); setRetainedReview(review); }
          }}>Review retained draft for current settings</button><p id={`${id}-retained-${index}`} className="save-note">{reason ?? 'Review matching edited fields before using them as an unsaved draft. The original bundle is kept.'}</p></div>}
          <button type="button" className="text-button" disabled={controller.discardReason(item.context.key) !== null} onClick={() => askDiscard(item.context.key, 'forget', 'Forget this retained text bundle')}>Forget bundle…</button></li>;
      })}</ul>
      <ActionHelp state={state} id="discard" onHelp={onHelp} />
    </details>}
    {retainedReview && <RetainedDraftConfirmation key={JSON.stringify(retainedReview.binding)} review={retainedReview} blocked={controller.retainedDraftReviewReason(retainedReview)}
      onCancel={() => setRetainedReview(null)} onConfirm={() => {
        const accepted = controller.adoptRetainedDraft(retainedReview); setRetainedReview(null);
        setRetainedNotice(accepted ? 'Retained changes are now an unsaved draft in the selected current locale. The original bundle is kept. Validate text, then separately review and confirm Save.' :
          'The retained draft could not be reused. Both bundles were kept; inspect the current context and any cache limit before reviewing again.');
      }} />}
    {discard && <DiscardConfirmation label={discard.label} blocked={controller.discardReason(discard.binding.key) ?? (JSON.stringify(controller.discardBinding(discard.binding.key)) !== JSON.stringify(discard.binding) ? 'The draft changed while confirmation was open. Cancel and inspect its current contents.' : null)}
      onCancel={() => setDiscard(null)} onConfirm={() => { controller.discard(discard.binding, discard.action); setDiscard(null); }} />}
  </>;
}
