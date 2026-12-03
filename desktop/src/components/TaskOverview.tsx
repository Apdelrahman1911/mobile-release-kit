import { setupActivitySummary } from '../setupOverview.ts';
import type { SetupAction, SetupOverview } from '../setupOverview.ts';
import { Badge } from './Common.tsx';
import { Icon } from './Icon.tsx';

export function TaskOverview({ overview, preview, onAction }: {
  overview: SetupOverview;
  preview: boolean;
  onAction: (action: SetupAction) => void;
}) {
  const current = overview.stages.find((stage) => stage.id === overview.currentStage)!;
  const activity = overview.attentionActivity;
  const warning = activity && ['unknown', 'recovery-required', 'failed'].includes(activity.state);
  return <section className="card guided-overview" aria-label="Project release overview">
    <div className="guided-next-grid">
      <div className="guided-next-step" aria-live="polite">
        <Badge tone={warning ? 'warning' : 'info'}>{activity ? warning ? 'Attention needed' : 'Current task' : preview ? 'Explore the example' : 'Your next step'}</Badge>
        <h2>{activity ? activity.task : current.title}</h2>
        {activity && !overview.attentionIsCurrentProject && <p>{activity.projectId === null
          ? 'This task is tracked separately from the selected project.' : 'This work belongs to a different project.'} Your selected project has not changed.</p>}
        <p role={warning ? 'alert' : undefined}>{activity ? setupActivitySummary(activity) : current.summary}</p>
        <button type="button" className="button primary" disabled={overview.next.disabledReason !== null}
          aria-describedby={overview.next.disabledReason ? 'guided-next-reason' : undefined} onClick={() => onAction(overview.next.action)}>
          {overview.next.label}<Icon name="arrow" size={17} />
        </button>
        {overview.next.disabledReason && <p id="guided-next-reason" className="guided-blocker">{overview.next.disabledReason}</p>}
        <p className={activity ? "guided-safety" : "guided-safety technical-only"}>{activity ? 'Keep the original task until its outcome is known.' : 'Opening a step never builds, uploads or publishes anything.'}</p>
      </div>
    </div>
  </section>;
}
