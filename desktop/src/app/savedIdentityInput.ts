import type { AgentIdentityActionController } from '../agentIdentityActions.ts';
import { getValue, isObject } from '../catalog.ts';
import type { ProjectSession } from '../drafts.ts';
import { copyBoundedComparisonData, savedConfigFromSnapshot, sameSavedConfig } from '../offlinePreflightProtocol.ts';
import { parseIdentityContext } from '../projectIdentity.ts';
import type { IdentitySelection } from '../projectIdentity.ts';
import type { ProjectIdentityController } from '../projectIdentityController.ts';
import type { AgentIdentityApi, AgentIdentityProposal, ProjectIdentityNativeController } from '../projectIdentityNative.ts';

export interface IdentityInput { platform: 'android' | 'ios'; target: string }
export interface IdentityBinding {
  service: object;
  native: ProjectIdentityNativeController;
  ui: ProjectIdentityController;
  rebindFailed: boolean;
  proposal: AgentIdentityProposal | null;
  proposalSeeded: boolean;
  actions: AgentIdentityActionController | null;
}
export interface IdentityPermissionOrigin { service: object; api: AgentIdentityApi }
export interface IdentityPermissionWork { promise: Promise<unknown> | null; superseded: boolean; origin: IdentityPermissionOrigin }

export interface SavedIdentityInputResult {
  platform: 'android' | 'ios';
  target: string;
  project: string | null;
  selection: IdentitySelection | null;
  reason: string | null;
}

export const emptyIdentitySubscribe = () => () => {};
export const emptyIdentitySnapshot = () => null;

// Only the actual saved configuration supplies source coordinates. This is
// input selection, not a native checkout, Store fact or eligibility decision.
export function savedIdentityInput(session: ProjectSession | null, input?: IdentityInput): SavedIdentityInputResult {
  let platform = input?.platform ?? 'android';
  const target = input?.target ?? '';
  const unavailable = (reason: string, project: string | null = null): SavedIdentityInputResult => ({ platform, target, project, selection: null, reason });
  try {
    const snapshot = session?.snapshot, content = savedConfigFromSnapshot(snapshot);
    if (!session || !snapshot || snapshot.root !== session.project.path || !content ||
        !sameSavedConfig(content, session.savedConfigContent) || session.snapshotRequest !== null || session.snapshotError ||
        session.snapshotPredatesSave || session.saveRecoveryRequired || session.saveRecoveryNeedsReload)
      return unavailable('Check the saved project files first. Your unsaved settings are kept separate.');
    const saved = copyBoundedComparisonData(snapshot.config.data, 512 * 1024, 32768);
    if (!isObject(saved)) return unavailable('The saved project settings could not be read. Keep your draft and check the saved files.');
    if (!input && getValue(saved, 'ios.enabled') === true && getValue(saved, 'android.enabled') !== true) platform = 'ios';
    if (getValue(saved, `${platform}.enabled`) !== true)
      return unavailable(`Save the ${platform === 'ios' ? 'iOS' : 'Android'} project settings before reading its app ID.`);
    const module = getValue(saved, 'android.module'), project = getValue(saved, 'ios.project');
    if (platform === 'ios' && getValue(saved, 'ios.workspace') !== undefined)
      return unavailable('This editor supports a saved .xcodeproj without a workspace. For this workspace layout, update the bundle ID in Xcode; do not remove the workspace just to use this editor.');
    const selected = platform === 'android' ? { platform, target: module, project: null, continuity: 'unknown' } :
      { platform, target, project, continuity: 'unknown' };
    const parsed = parseIdentityContext({ projectId: session.project.id, selection: selected, contextEpoch: 0, preview: false, blocked: false });
    if (!parsed?.selection) return unavailable(platform === 'android'
      ? 'Choose and save the real Android app module in project settings. This editor will not assume a module.'
      : 'Use the saved .xcodeproj and enter its exact app target below. A scheme name is not an app target.', typeof project === 'string' ? project : null);
    return { platform, target, project: parsed.selection.project, selection: parsed.selection, reason: null };
  } catch { return unavailable('The saved project settings are not usable for this editor. Keep your draft and check the saved files.'); }
}
