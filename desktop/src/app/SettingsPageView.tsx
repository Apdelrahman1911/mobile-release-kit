import type { ReactNode } from 'react';
import { AgentIdentityAction } from '../components/AgentIdentityAction.tsx';
import { AgentLocalCheckAccess } from '../components/AgentLocalCheckAccess.tsx';
import { CliReadAccessPanel } from '../components/CliReadAccessPanel.tsx';
import { PageHeading } from '../components/Common.tsx';
import { Icon } from '../components/Icon.tsx';
import { IosAppTargetField } from '../components/IosAppTargetField.tsx';
import { ProgressiveDisclosure } from '../components/ProgressiveDisclosure.tsx';
import { ProjectIdentityEditor } from '../components/ProjectIdentityEditor.tsx';
import { ServiceConfigurationAccess } from '../components/ServiceConfigurationAccess.tsx';
import { PermissionSettings } from '../permissionsSettings.tsx';
import type { DesktopControllers } from './useDesktopControllers.ts';

export interface SettingsPageViewProps {
  desktop: DesktopControllers;
  identityReveal: number;
  cliAccessReveal: number;
  editor: ReactNode;
  configurationSave: ReactNode;
}

export function SettingsPageView({
  desktop,
  identityReveal,
  cliAccessReveal,
  editor,
  configurationSave,
}: SettingsPageViewProps) {
  const {
    identityAttention,
    identityBinding,
    identityConnectedToCurrentService,
    session,
    identityBusy,
    identityInput,
    changeIdentityInput,
    identityTargetHints,
    shownIdentityTargetChoice,
    chooseIdentityTarget,
    identityOtherReason,
    loading,
    refreshReason,
    loadSnapshot,
    retainedIdentityText,
    identityUi,
    returnToLocalIdentityDraft,
    keepIdentityText,
    identityActionState,
    cliReadNeedsAttention,
    agentRequestMessage,
    agentRequests,
    configEdit,
    navigate,
    cliReadAccess,
    agentLocalChecks,
    choosing,
    savedCommandBusy,
    hasNativeAgentIdentity,
    agentProposalAcknowledged,
    agentProposalAckDisabled,
    acknowledgeAgentProposals,
    agentProposalAllowDisabled,
    agentProposalRevokeDisabled,
    agentProposalCheckDisabled,
    agentRequestAction,
  } = desktop;

  return <div className="shell-settings-page">
    <PageHeading eyebrow="PROJECT SETTINGS" title="Set up your project" description="Change your app settings one group at a time. Review the proposed file changes before saving." />
    <PermissionSettings />
    <div className="shell-settings-layout">
      <div className="shell-settings-form">
        {editor}
        <ProgressiveDisclosure title="App ID · keep this app or set up a separate new app" needsAttention={identityAttention} reveal={identityReveal}>
          <p>Keep the current ID when updating an existing app. This editor reads saved files; it never saves or replaces your unsaved settings draft.</p>
          {identityBinding && identityConnectedToCurrentService ? <>
            <fieldset disabled={!session || identityBusy() !== null || !!identityBinding.proposal}><legend>Choose the app to inspect</legend>
              <label className="field"><span className="field-label">Platform</span><select value={identityInput.platform}
                onChange={(event) => changeIdentityInput({ platform: event.target.value === 'ios' ? 'ios' : 'android', target: identityInput.target })}>
                <option value="android">Android</option><option value="ios">iOS</option></select></label>
              {identityInput.platform === 'ios' && <IosAppTargetField value={identityInput.target} hints={identityTargetHints} choiceDisabled={shownIdentityTargetChoice.blocked}
                onChange={(target) => changeIdentityInput({ platform: 'ios', target })} onChoose={chooseIdentityTarget} />}
              {identityInput.project && <p className="subtle-note">Saved Xcode project: <code>{identityInput.project}</code></p>}
            </fieldset>
            {identityInput.reason && <p className="review-caution">{identityInput.reason}</p>}
            {identityOtherReason && <p className="subtle-note">{identityOtherReason}</p>}
            <div className="button-row"><button type="button" className="button small secondary" disabled={!session || loading || refreshReason !== null || identityBusy() !== null}
              onClick={() => { if (session) void loadSnapshot(session.project.id); }}>Check saved project files</button></div>
            {!identityBinding.proposal && retainedIdentityText && retainedIdentityText !== identityUi?.desiredIdentity && <div className="notice notice-info">
              <div><strong>Your local app ID draft is kept</strong><p><code>{retainedIdentityText}</code></p>
                <p>Read the app ID again before reusing this text. No earlier preview or approval carries over.</p>
                <button type="button" className="button small secondary" disabled={!identityUi?.canChooseNew}
                  onClick={() => { if (identityBinding.ui.setIntent('new-application')) identityBinding.ui.setDesiredIdentity(retainedIdentityText); }}>Reuse local draft text</button>
              </div></div>}
            {identityBinding.proposal && <div className="button-row"><button type="button" className="button small secondary" disabled={identityBusy() !== null}
              onClick={returnToLocalIdentityDraft}>Return to my local app ID draft</button></div>}
            <ProjectIdentityEditor controller={identityBinding.ui} onDraftChange={identityBinding.proposal ? undefined : keepIdentityText}
              requestedChange={identityBinding.proposal?.request.change} delegated={identityActionState?.claimed ?? false}
              agentAction={identityBinding.actions ? <AgentIdentityAction controller={identityBinding.actions} /> : undefined} />
          </> : <p>App ID editing needs the connected native Desktop app. No app ID files are changed here; your local drafts are kept.</p>}
        </ProgressiveDisclosure>
        <ProgressiveDisclosure title="Advanced · CLI / AI access" needsAttention={cliReadNeedsAttention || !!agentRequestMessage || !!agentRequests?.pending} reveal={cliAccessReveal}>
          <ServiceConfigurationAccess controller={configEdit.agent} detailed onShow={() => navigate('settings')} />
          <CliReadAccessPanel controller={cliReadAccess} />
          <AgentLocalCheckAccess controller={agentLocalChecks} blocked={loading || choosing || !session || savedCommandBusy() !== null} />
          {hasNativeAgentIdentity && <section className="card"><h3>Let an agent propose an app ID</h3>
            <p>Separate from read access. Enable this only for the selected project, for up to 15 minutes. Proposal permission alone cannot Apply. Read the saved source and acknowledge a new app when applicable, then continue here or explicitly delegate that exact change once to the agent.</p>
            <p>Current observation: {agentRequests ? agentRequests.lease.enabled ? 'request permission was observed enabled' : 'request permission was observed disabled' : 'not checked'}. Status is not an approval or completed edit.</p>
            {agentRequestMessage && <p role="status" className="review-caution">{agentRequestMessage}</p>}
            <label><input type="checkbox" checked={agentProposalAcknowledged}
              disabled={agentProposalAckDisabled}
              onChange={(event) => acknowledgeAgentProposals(event.target.checked)} /> After checking, allow proposals for this selected project. This does not approve an edit.</label>
            <div className="button-row"><button type="button" className="button secondary" disabled={agentProposalAllowDisabled}
              onClick={() => void agentRequestAction('allow')}>Allow identity proposals · 15 minutes</button>
              <button type="button" className="button secondary" disabled={agentProposalRevokeDisabled}
                onClick={() => void agentRequestAction('revoke')}>Revoke proposals and request original stop</button>
              <button type="button" className="button secondary" disabled={agentProposalCheckDisabled}
                onClick={() => void agentRequestAction('status')}>Check requests</button></div>
            {agentRequests?.requests.map((row) => <p key={row.intentId}><code>{row.intentId}</code> · {row.state}
              {row.operationId && <> · original session <code>{row.operationId}</code>; query its separate operation history (which may be unavailable)</>}</p>)}
          </section>}
        </ProgressiveDisclosure>
      </div>
      <aside className="shell-settings-review" aria-label="Project settings review and save">
        <div className="shell-review-heading"><span className="eyebrow">REVIEW &amp; SAVE</span><h2>Check before saving</h2><p>Review the file changes and confirm when you’re ready to save.</p></div>
        {configurationSave}
        <p className="shell-review-note technical-only"><Icon name="shield" size={14} />Configuration is not verification. A saved file does not make a build, signing identity or Store release ready.</p>
      </aside>
    </div>
  </div>;
}
