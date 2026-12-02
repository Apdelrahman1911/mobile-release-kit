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
  return <div className="artifacts-page">
    <PageHeading eyebrow="BUILD FILES" title="Inspect a build" description="Open a built app package or a folder of release results to see what it contains. Inspecting a file does not change or upload it.">
      <div className="heading-badges technical-only"><Badge>Selected bytes only</Badge><Badge>No upload</Badge></div>
    </PageHeading>
    <ArtifactInspection state={inspectionState} controller={inspectionController} projectName={projectName} onHelp={onHelp}/>
    <ReleaseEvidence state={state} controller={controller} projectName={projectName} onHelp={onHelp} />
  </div>;
}
