import { useId } from 'react';
import type { HelpContent } from '../types.ts';
import type { ArtifactInspectionController, ArtifactInspectionState } from '../artifactInspection.ts';
import { artifactInspectionOwnerReason } from '../artifactInspection.ts';
import { artifactAvailabilityText, artifactReasonText } from '../artifactInspectionProtocol.ts';
import { Badge, ErrorNotice, HelpButton, SectionHeading } from './Common.tsx';
import type { ArtifactInspectionResult } from '../artifactInspectionTypes.ts';
import { artifactInspectionCheckRows, artifactInspectionHelp, artifactInspectionLimitationText } from '../artifactInspectionProtocol.ts';

// Presentation only. A later native-owner join decides whether a result exists
// and is current; this component never promotes a core reply to settled Status.
export function ArtifactInspectionGuidance() {
  return <div>
    <h3>Inspect files you already have</h3>
    <p>{artifactInspectionHelp.requiredWhen}</p>
    <p>{artifactInspectionHelp.what}</p>
    <p>{artifactInspectionHelp.where}</p>
    <p>{artifactInspectionHelp.format}</p>
    <p>{artifactInspectionHelp.failure}</p>
  </div>;
}
export function ArtifactInspectionResultView({result,historical}:{result:ArtifactInspectionResult;historical:boolean}) {
  const checks=artifactInspectionCheckRows(result);
  const counts={pass:0,fail:0,unavailable:0,not_applicable:0};
  for(const row of result.checks)counts[row.status]+=1;
  const tone=(status:string)=>status==='pass'?'info':status==='fail'?'danger':status==='unavailable'?'warning':'neutral';
  return <section className="artifact-evidence" aria-label="Artifact byte inspection result">
    <div className="artifact-evidence-heading"><div><span className="eyebrow">VERIFICATION EVIDENCE</span><h3>Recorded artifact checks</h3></div><Badge tone={counts.fail?'danger':counts.unavailable?'warning':'info'}>{counts.fail?`${counts.fail} failed`:counts.unavailable?`${counts.unavailable} unavailable`:'Recorded'}</Badge></div>
    {historical&&<p role="status">Historical result — the project, saved inputs or selection changed. This report is not a current inspection of the new context.</p>}
    <p>Completed observation does not mean every check passed. Bytes, structure, saved-context comparison, signature verification and signer policy are separate facts. No release readiness or source provenance is established.</p>
    <div className="artifact-summary" aria-label="Artifact check summary">
      <div><span>Passed</span><strong>{counts.pass}</strong></div>
      <div><span>Failed</span><strong>{counts.fail}</strong></div>
      <div><span>Unavailable</span><strong>{counts.unavailable}</strong></div>
      <div><span>Not applicable</span><strong>{counts.not_applicable}</strong></div>
    </div>
    <h4>Evidence basis</h4>
    <dl className="artifact-facts">
      <div><dt>Saved configuration used</dt><dd>{result.usedConfig.bytes} bytes<span className="technical-only"> · SHA256 <code>{result.usedConfig.sha256}</code></span></dd></div>
      <div><dt>Saved version used</dt><dd>{result.usedVersion.name} · build {result.usedVersion.build}<span className="technical-only"> · {result.usedVersion.bytes} bytes · SHA256 <code>{result.usedVersion.sha256}</code></span></dd></div>
    </dl>
    <h4>Selected inputs observed</h4>
    <div className="review-table-wrap"><table className="review-table artifact-evidence-table"><caption>Selected input evidence</caption><thead><tr><th scope="col">Input</th><th scope="col">Kind</th><th scope="col">Size</th><th scope="col">Entries</th><th scope="col" className="technical-only">Identity commitment</th></tr></thead>
      <tbody>{result.artifacts.map(input=><tr key={input.role}>
        <th scope="row">{input.role==='artifact'?result.format.toUpperCase():input.role==='archive'?'Xcode archive':'Debug symbols'}<code>{input.label}</code></th>
        <td>{input.kind}</td><td>{input.bytes.toLocaleString()} bytes</td><td>{input.entries} {input.entries===1?'entry':'entries'}</td>
        <td className="technical-only">{input.identity.method==='sha256-file'?'File byte SHA256':'Canonical directory inventory commitment (sha256-tree-v1), not a raw archive-file SHA256'}<code>{input.identity.sha256}</code></td>
      </tr>)}</tbody></table></div>
    <h4>Observed metadata — not expected policy</h4>
    <div className="review-table-wrap"><table className="review-table artifact-evidence-table"><caption>Observed package metadata</caption><thead><tr><th scope="col">Metadata</th><th scope="col">Observed value</th></tr></thead><tbody>
      {([
        ['Android application ID',result.observed.applicationId],['Apple bundle ID',result.observed.bundleId],
        ['Version name',result.observed.versionName],['Version build',result.observed.versionBuild],
        ['Signer certificate SHA256',result.observed.signerSha256],['Apple team ID',result.observed.teamId],
      ] as const).map(([label,value])=><tr key={label} className={label === 'Signer certificate SHA256' ? 'technical-only' : undefined}><th scope="row">{label}</th><td>{value===null?'Not observed':<code>{value}</code>}</td></tr>)}
    </tbody></table></div>
    <h4>Inspection results</h4>
    <div className="review-table-wrap"><table className="review-table artifact-evidence-table"><caption className="sr-only">Independent checks of the selected bytes</caption><thead><tr><th scope="col">Check</th><th scope="col">Outcome</th><th scope="col">Meaning</th></tr></thead><tbody>
      {checks.map((row,index)=><tr key={row.check}><th scope="row">{row.label}</th><td><Badge tone={tone(result.checks[index]?.status??'unavailable')}>{row.statusLabel}</Badge></td><td>{row.explanation}</td></tr>)}
    </tbody></table></div>
    <h4>What this report does not establish</h4>
    <ul>{result.limitations.map(value=><li key={value}>{artifactInspectionLimitationText[value]}</li>)}</ul>
  </section>;
}

export function ArtifactInspection({state,controller,projectName,onHelp,compact=false,onShow}:{
  state:ArtifactInspectionState;controller:ArtifactInspectionController;projectName:string|null;
  onHelp:(help:HelpContent)=>void;compact?:boolean;onShow?:()=>void;
}){
  const field=useId(),owner=artifactInspectionOwnerReason(state),op=state.status?.operation,selection=state.status?.selection,consent=state.consent;
  if(compact&&!owner)return null;
  const discardReason=controller.discardReason();
  const controls=<div className="button-row">
    <button type="button" className="button secondary small" disabled={!controller.canCheckStatus()} onClick={()=>void controller.checkStatus()}>{state.readPending?'Reading original status…':'Check artifact status'}</button>
    {op&&op.phase!=='terminal'&&<button type="button" className="button secondary small" disabled={!controller.canCancel()} onClick={()=>controller.cancel()}>Cancel original inspection</button>}
    {!compact&&(selection||op)&&<button type="button" className="button secondary small" disabled={discardReason!==null||!selection||selection.phase==='idle'&&!op} onClick={()=>void controller.discard()}>Discard selection and review</button>}
    {compact&&onShow&&<button type="button" className="button secondary small" onClick={onShow}>Show in Artifacts</button>}
  </div>;
  if(compact)return <section className="notice notice-warning" aria-label="Artifact inspection owner"><div>
    <strong>Artifact inspection owner retained</strong><p>{owner}</p>{controls}
    {state.pickerPending&&<p>Use Cancel in the original native file picker. Closing this view does not settle it.</p>}
  </div></section>;
  const prepareReason=controller.prepareReason(),runReason=controller.runReason();
  const statusBannerText = state.status ? artifactAvailabilityText[state.status.availability] : 'Waiting for original native status.';
  const shortStatusText = !state.status ? 'Waiting for native status'
    : state.status.availability === 'unsupported-platform' || state.status.availability === 'runtime-unqualified' ? 'Unavailable on this host'
      : state.status.availability === 'available' ? 'Ready to inspect'
        : state.status.availability === 'busy' ? 'Inspection in progress'
          : statusBannerText;
  return <section className="card artifact-inspection" aria-label="Inspect selected artifact bytes">
    <SectionHeading title="Inspect selected artifact bytes" description="Choose an Android App Bundle or iOS package to inspect locally.">
      <HelpButton content={artifactInspectionHelp} onHelp={onHelp}/>
    </SectionHeading>
    <div className={selection || op ? "artifact-status-strip" : "artifact-status-strip technical-only"} aria-label="Artifact inspection context">
      <span><span>Project</span><strong>{projectName??'Not selected'}</strong></span>
      <span><span>Format</span><strong>{state.format.toUpperCase()}</strong></span>
      <span><span>Selection</span><strong>{selection&&selection.items.length?`${selection.items.length} selected`:'Not selected'}</strong></span>
      <span><span>Status</span><strong>{shortStatusText}</strong></span>
    </div>
    <p className="technical-only"><strong>Registered project:</strong> {projectName??'Choose a project first'}. Expected identity, version and signer policy come from its saved originals, not artifact metadata or an unsaved draft.</p>
    <p className="technical-only">A file selection has not yet been inspected. A completed report is not release readiness, Store approval or authenticated build provenance.</p>
    <div className="form-field artifact-format-field"><label htmlFor={field}>Artifact format</label><select id={field} value={state.format} disabled={controller.pickReason('artifact')!==null}
      onChange={event=>{if(event.target.value==='aab'||event.target.value==='ipa')controller.setFormat(event.target.value);}}>
      <option value="aab">Android App Bundle (.aab)</option><option value="ipa">iOS app package (.ipa)</option>
    </select></div>
    <div className="button-row artifact-picker-actions">{(['artifact','archive','dsyms'] as const).filter(role=>state.format==='ipa'||role==='artifact').map(role=>{
      const reason=controller.pickReason(role),label=role==='artifact'?`Choose ${state.format.toUpperCase()}`:role==='archive'?'Choose optional archive':'Choose optional debug symbols';
      const showReason = reason && (!state.status || reason !== statusBannerText);
      return <div key={role}><button type="button" className={role === 'artifact' ? 'button primary' : 'button secondary'} disabled={reason!==null} onClick={()=>void controller.pick(role)}>{label}</button>{showReason&&<p className="save-note">{reason}</p>}</div>;
    })}</div>
    {state.format === 'ipa' && <p className="save-note">IPA archives and debug symbols can be supported directories or packed ZIPs; symbols require the archive. No path is entered as text.</p>}
    {selection&&<ul>{selection.items.map(item=><li key={item.selectionId}>{item.role}: <strong>{item.label}</strong> · {item.kind} · selected, not yet verified</li>)}</ul>}
    {state.pickerPending&&<p role="status">The original native picker or input probe is still active. Use the native panel’s Cancel; other actions stay disabled until original settlement.</p>}
    <div className={state.status && state.status.availability !== 'available' ? "artifact-status-line" : "artifact-status-line technical-only"} role="group" aria-label="Artifact inspection status">
      <p>{statusBannerText}</p>
    </div>
    {!consent && <div className={!selection?.items.length && prepareReason ? 'technical-only' : undefined}><button type="button" className="button" disabled={prepareReason!==null} onClick={()=>void controller.prepare()}>Review artifact inspection</button>
      {prepareReason&&<p className="review-caution">{prepareReason}</p>}</div>}
    {consent&&<div className="session-review artifact-review" role="group" aria-label="Confirm selected artifact inspection">
      <h3>Inspect these selected inputs?</h3>
      <p>Project {projectName??consent.binding.context.projectId}; format {consent.binding.context.format.toUpperCase()}; saved configuration {consent.binding.context.savedConfig.bytes} bytes<span className="technical-only"> · SHA256 <code>{consent.binding.context.savedConfig.sha256}</code></span>.</p>
      <p>The original review expires within five minutes; checking status does not renew it. Byte, structure, expected-context, signature and signer-policy checks remain separate. Missing tools or policy are unavailable, not passed.</p>
      <label><input type="checkbox" checked={consent.acknowledged} onChange={event=>controller.setAcknowledged(consent.operationId,consent.ownerGeneration,event.target.checked)}/>
        I understand this inspects only the selected bytes using saved inputs, does not authenticate source provenance or authorize release, and Cancel waits for original cleanup.</label>
      <div className="button-row"><button type="button" className="button" disabled={runReason!==null} onClick={()=>void controller.start(consent.operationId,consent.ownerGeneration)}>Inspect selected bytes</button></div>
      {runReason&&<p className="review-caution">{runReason}</p>}
    </div>}
    {state.error&&<ErrorNotice error={state.error} title="No new artifact outcome confirmed"/>}
    {state.originalUnconfirmed&&<p role="status">The original action acknowledgement is unconfirmed. Check its status; do not repeat Start.</p>}
    {op&&<div className="artifact-operation-status" role="status"><strong>Inspection: {op.phase}{op.outcome?` · ${op.outcome}`:''}</strong><p>{artifactReasonText[op.reason]}</p></div>}
    {owner&&<p className="review-caution">{owner}</p>}{controls}
    {(selection || op) && <p className="save-note">Discard does not delete your files. It requires known original settlement. Unknown cleanup keeps the native owner and conflicting actions blocked.</p>}
    {op?.result&&<ArtifactInspectionResultView result={op.result} historical={state.historical}/>}
  </section>;
}
