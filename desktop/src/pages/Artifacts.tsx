import { ProgressiveDisclosure } from '../components/ProgressiveDisclosure.tsx';
import type { ArtifactInspectionController, ArtifactInspectionState } from '../artifactInspection.ts';
import { ArtifactInspection } from '../components/ArtifactInspection.tsx';
import type { HelpContent } from '../types.ts';
import type { LifecycleEvidenceController, LifecycleEvidenceView } from '../lifecycleEvidence.ts';
import { ReleaseEvidence } from '../components/ReleaseEvidence.tsx';
import { Badge, PageHeading } from '../components/Common.tsx';

export function Artifacts({ state, controller, inspectionState, inspectionController, projectName, onHelp }: {
  inspectionState:ArtifactInspectionState;inspectionController:ArtifactInspectionController;
  state: LifecycleEvidenceView; controller: LifecycleEvidenceController; projectName: string | null; onHelp: (help: HelpContent) => void;
}) {
  const phase = state.status?.phase;
  const evidenceNeedsAttention = Boolean(state.pending || state.cancelling || state.integrityFailed ||
    state.mode === 'native' && (state.uncertain || state.error) || phase && ['choosing', 'observing', 'stopping', 'refused', 'unknown'].includes(phase));
  return <div className="artifacts-page">
    <PageHeading eyebrow="BUILD FILES" title="Inspect a build" description="Inspect a local app package or read the evidence from a previous release.">
      <div className="heading-badges technical-only"><Badge>Selected bytes only</Badge><Badge>No upload</Badge></div>
    </PageHeading>
    <ArtifactInspection state={inspectionState} controller={inspectionController} projectName={projectName} onHelp={onHelp}/>
    <ProgressiveDisclosure title="Saved release evidence" needsAttention={evidenceNeedsAttention}>
      <ReleaseEvidence state={state} controller={controller} projectName={projectName} onHelp={onHelp} />
    </ProgressiveDisclosure>
  </div>;
}
