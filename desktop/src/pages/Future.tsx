import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { flushSync } from 'react-dom';
import type { HelpContent } from '../types.ts';
import type { RetainedEditAttention } from '../drafts.ts';
import { Badge, EmptyState, HelpButton, PageHeading, SectionHeading } from '../components/Common.tsx';
import { Icon } from '../components/Icon.tsx';
import { TechnicalDetails } from '../components/TechnicalDetails.tsx';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/index.ts';
import '../release-pages.css';

export type ReleaseTab = 'check' | 'android' | 'ios' | 'store' | 'github' | 'results';
type ReleaseTabId = 'readiness' | 'local-builds' | 'store-release' | 'history';

const REVEAL_EVENT = 'mrk-release-section-reveal';

/** Kept for existing callers: reveal a section inside the matching release tab. */
export function revealReleaseSection(element: HTMLElement | null) {
  if (!element) return;
  const holder = element.closest<HTMLElement>('[data-release-panel]');
  const tab = holder?.dataset.releasePanel as ReleaseTabId | undefined;
  if (!tab) { element.focus({ preventScroll: true }); element.scrollIntoView({ block: 'start' }); return; }
  window.dispatchEvent(new CustomEvent(REVEAL_EVENT, { detail: { tab, element } }));
}

export function Releases({ rehearsal, offlineChecks, androidBuild, iosArchive, evidence, storeOperations, storeNeedsAttention = false, historyNeedsAttention = false, protectedWorkflows, workflowNeedsAttention = false, running = {}, onOpenGitHub }: { rehearsal?: ReactNode; offlineChecks: ReactNode; androidBuild: ReactNode; iosArchive: ReactNode; evidence: ReactNode; storeOperations?: ReactNode; storeNeedsAttention?: boolean; historyNeedsAttention?: boolean; protectedWorkflows?: ReactNode; workflowNeedsAttention?: boolean; running?: Partial<Record<ReleaseTab, boolean>>; onOpenGitHub: () => void }) {
  const [active, setActive] = useState<ReleaseTabId>(() => storeNeedsAttention || workflowNeedsAttention ? 'store-release' : historyNeedsAttention ? 'history' : 'readiness');
  const localRunning = Boolean(running.check || running.android || running.ios);
  useEffect(() => {
    const reveal = (event: Event) => {
      const detail = (event as CustomEvent<{ tab?: ReleaseTabId; element?: HTMLElement | null }>).detail;
      if (!detail?.tab) return;
      flushSync(() => setActive(detail.tab!));
      const element = detail.element;
      if (element) requestAnimationFrame(() => { element.focus({ preventScroll: true }); element.scrollIntoView({ block: 'start' }); });
    };
    window.addEventListener(REVEAL_EVENT, reveal);
    return () => window.removeEventListener(REVEAL_EVENT, reveal);
  }, []);
  return <div className="release-pages rp-releases">
    <PageHeading eyebrow="BUILD & RELEASE" title="Build and release your app" description="Choose what you want to do. Building happens on this computer; anything that reaches a Store or GitHub asks for your approval first.">
      <div className="heading-badges"><Badge>Explicit Store approvals</Badge></div>
    </PageHeading>
    <Tabs defaultValue="readiness" value={active} onValueChange={(value) => setActive(value as ReleaseTabId)} className="release-tabs">
      <TabsList aria-label="Build and release sections">
        <TabsTrigger value="readiness">Version &amp; Readiness</TabsTrigger>
        <TabsTrigger value="local-builds">Local Builds{localRunning && <span className="tab-count">Running</span>}</TabsTrigger>
        <TabsTrigger value="store-release">Store Release{(storeNeedsAttention || workflowNeedsAttention) && <span className="tab-count">Attention</span>}</TabsTrigger>
        <TabsTrigger value="history">History{historyNeedsAttention && <span className="tab-count">Attention</span>}</TabsTrigger>
      </TabsList>
      <TabsContent value="readiness">
        <div data-release-panel="readiness" className="rp-tab-panel">
          <div className="rp-tab-intro"><strong>Read saved status before choosing a change</strong><p>The walkthrough reads existing owners and points to their controls. It never starts a build, check, upload or Store release.</p></div>
          {rehearsal ?? <EmptyState compact icon="rocket" title="Readiness guidance is unavailable" description="The release walkthrough could not be prepared in this view. Use the original controls below for their current status." />}
        </div>
      </TabsContent>
      <TabsContent value="local-builds">
        <div data-release-panel="local-builds" className="rp-tab-panel">
          <div className="rp-tab-intro"><strong>Read first, review second</strong><p>Saved checks, Android builds and iOS archives keep their own status and review steps. Opening a review does not run project code or sign anything.</p>{localRunning && <Badge tone="info">An original local task is still in progress</Badge>}</div>
          <div data-release-anchor="local-checks">{offlineChecks}</div>
          <div data-release-anchor="android-build">{androidBuild}</div>
          <div data-release-anchor="ios-build">{iosArchive}</div>
        </div>
      </TabsContent>
      <TabsContent value="store-release">
        <div data-release-panel="store-release" className="rp-tab-panel">
          <div className="rp-tab-intro"><strong>Store access is separate from signing</strong><p>Read the saved Store status, then review one step at a time. Every upload, promotion or access check asks for its own approval; none is automatic.</p>{storeNeedsAttention && <Badge tone="warning">A Store task needs attention</Badge>}</div>
          <section id="release-store-operations" tabIndex={-1}>{storeOperations ?? <EmptyState compact icon="rocket" title="Store controls are unavailable" description="No Store owner was supplied to this view. Nothing was uploaded or changed." />}</section>
          <section id="release-github-operations" tabIndex={-1}>{protectedWorkflows}</section>
        </div>
      </TabsContent>
      <TabsContent value="history">
        <div data-release-panel="history" className="rp-tab-panel">
          <div className="rp-tab-intro"><strong>History is evidence, not current readiness</strong><p>Saved results and GitHub runs describe an earlier point in time. A missing record does not prove that a release did not happen.</p>{historyNeedsAttention && <Badge tone="warning">Local history needs attention</Badge>}</div>
          {evidence}
          <section className="card"><EmptyState icon="github" title="See past GitHub releases" description="Open GitHub to connect your project and pick a release run to read. Missing results do not prove that no release happened, and past results do not show what is in the Store now."><button type="button" className="button secondary" onClick={onOpenGitHub}>Open GitHub history</button></EmptyState></section>
        </div>
      </TabsContent>
    </Tabs>
  </div>;
}

const editAttentionHelp: HelpContent = {
  label: 'Retained file-edit alerts', requiredness: 'conditional',
  what: 'A settings, workflow, public-text, or saved-version save previously reported that its file transaction needs recovery.',
  why: 'Keeping this alert visible prevents a later operation or project switch from hiding that earlier problem.',
  where: 'These alerts come from edit results already observed in this app session. No journal or remote service is inspected by this list.',
  format: 'Nothing to enter here. A loaded project can be opened in its usual editor; text/version editors offer a separate explicit Inspect recovery and frozen confirmation. Navigation itself neither inspects nor repairs files.',
  requiredWhen: 'When an earlier file edit reported recovery was required. Keep the original files and evidence; use the original status controls for an active operation.',
  failure: 'An empty list, changing projects, or restarting the app does not prove that files are clean or a retry is safe. These file-edit alerts are not assessed by project build-input recovery.',
};

export function Recovery({ projectRecovery, attention, choosingProject, onOpenProject, onHelp, evidenceGuidance, onOpenReleases }: {
  projectRecovery: ReactNode;
  evidenceGuidance: ReactNode;
  onOpenReleases?: () => void;
  attention: readonly RetainedEditAttention[];
  choosingProject: boolean;
  onOpenProject: (attention: RetainedEditAttention) => void;
  onHelp: (help: HelpContent) => void;
}) {
  return <div className="release-pages rp-recovery">
    <PageHeading eyebrow="RECOVER WORK" title="Check interrupted work safely" description="If a task stopped part-way, find out what actually happened before you try again. Nothing here repeats or undoes a step on its own.">
      <div className="heading-badges"><Badge>Read original status</Badge><Badge>No automatic retry</Badge></div>
    </PageHeading>
    {evidenceGuidance}
    <section className="card rp-triage-card" aria-label="Recovery triage">
      <SectionHeading title="Triage interrupted work" description="Start with the original owner. Every row below is an earlier observation in this session, not a fresh file or remote check.">
        <div className="rp-badge-row"><Badge tone={attention.length ? 'warning' : 'neutral'}>{attention.length} retained save{alternation(attention.length)}</Badge><HelpButton content={editAttentionHelp} onHelp={onHelp} /></div>
      </SectionHeading>
      <ol className="rp-steps">
        <li><span>1</span><div><strong>Keep files and records</strong><p>Do not rename, delete or replace project files, build artifacts, signing inputs or release records while an outcome is unconfirmed.</p></div></li>
        <li><span>2</span><div><strong>Check the original task</strong><p>Use the status, cancel and recovery controls for the operation that stopped. A cancellation request is not proof that it stopped.</p></div></li>
        <li><span>3</span><div><strong>Open only the matching editor</strong><p>Choose the project and area that produced the alert. Navigation keeps drafts and does not itself inspect or repair files.</p></div></li>
        <li><span>4</span><div><strong>Verify before repeating</strong><p>Check the actual local or remote state before another build, upload or workflow run. A missing desktop record is not permission to retry.</p></div></li>
      </ol>
      {attention.length === 0
        ? <EmptyState compact icon="recovery" title="No interrupted saves in this session" description="Earlier sessions aren’t checked here. Project read recovery remains available below." />
        : <div className="rp-table-wrap"><table className="rp-table rp-triage-table">
          <thead><tr><th scope="col">Project</th><th scope="col">Area</th><th scope="col">State</th><th scope="col"><span className="sr-only">Action</span></th></tr></thead>
          <tbody>{attention.map((item, index) => <tr key={`${item.page}:${item.projectId}`}>
            <td><strong>{item.projectName ?? 'Project not loaded in this window'}</strong></td>
            <td>{item.domain}{item.page === 'metadata' && <p className="save-note">This alert does not retain a specific locale or file outcome.</p>}</td>
            <td><Badge tone="warning">Recovery required</Badge><p className="save-note">Files have not been rechecked.</p></td>
            <td className="rp-table-action"><button type="button" className="button small secondary"
              disabled={item.projectName === null || choosingProject} aria-describedby={`edit-attention-${index}`}
              onClick={() => onOpenProject(item)}>Open {item.domain.toLowerCase()}</button>
              <p id={`edit-attention-${index}`} className="save-note">{item.projectName === null
                ? 'Navigation is unavailable because the original project is not loaded here. Its alert remains retained.'
                : choosingProject ? 'Finish choosing a project before navigating.'
                  : 'Opens the editor. Your drafts are kept, and nothing is recovered until you confirm.'}</p></td>
          </tr>)}</tbody>
        </table></div>}
    </section>
    {projectRecovery}
    {onOpenReleases && <section className="card"><SectionHeading title="A GitHub release was interrupted" description="Check the release request on the Build & release page before running it again." /><button type="button" className="button secondary" onClick={onOpenReleases}>Open GitHub release</button></section>}
    <div className="notice notice-warning"><Icon name="shield" /><div><strong>Before you retry anything</strong><p>Keep your project files, build files and release records as they are. A missing record doesn’t mean it’s safe to run a step again.</p>
      <TechnicalDetails label="What this page can and can’t check"><p>The build-input action above does not recover file edits, signing accounts or Store operations. The retained alerts below are earlier file-edit observations, not a fresh journal inspection or an assessment of current local or remote operations. Use the public-text or saved-version editor’s explicit Inspect recovery only after original native settlement; complete matching journals may then offer one separately confirmed action. This screen does not establish that a project is clean or an operation can safely be retried.</p></TechnicalDetails></div></div>
    <TechnicalDetails label="More recovery guidance">
    <p className="review-caution">Text/version recovery cannot infer missing original context from legacy or incomplete journals. Keep public files, private journal names/contents, original operation details and unsaved drafts. Do not delete or rename controls, force an edit, use generic init --recover, or repeatedly retry a conflict; obtain manual reconciliation assistance.</p>
    <p className="review-caution">Cancelling saved checks or an Android build cannot undo effects already performed by project code. A retained work folder is not a successful artifact or a safe retry. Project admission refusal does not establish a recoverable signing session or distinguish busy ownership from recovery need. Keep the original operation and its status. The build-input flow does not inspect or clean retained artifact folders or signing accounts.</p>
    </TechnicalDetails>
    <section className="card"><SectionHeading title="For other interrupted operations" /><ul className="plain-list"><li><Icon name="shield" size={17} /><span>Do not infer a safe retry from a missing desktop record.</span></li><li><Icon name="box" size={17} /><span>Keep original files, artifacts, and existing release evidence intact.</span></li><li><Icon name="github" size={17} /><span>Check the actual protected workflow or Store operation before considering another mutation.</span></li></ul></section>
  </div>;
}

function alternation(count: number): string {
  return count === 1 ? '' : 's';
}
