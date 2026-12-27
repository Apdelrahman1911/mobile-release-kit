import type { AndroidBuildStatus } from './androidBuildTypes.ts';
import type { IOSArchiveStatus } from './iosArchiveTypes.ts';
import type { AppInfo } from './types.ts';

export type BuildPlatform = 'android' | 'ios';

export function showsLocalBuild(
  platform: BuildPlatform, info: AppInfo | null, preview: boolean,
  status: AndroidBuildStatus | IOSArchiveStatus | null,
): boolean {
  if (preview) return true;
  if (status?.availability === 'unsupported-platform') return false;
  if (info?.localBuildPlatforms) return info.localBuildPlatforms[platform] === true;
  // Earlier native builds report the host through the passive capabilities.
  const host = info?.capabilities?.hostPlatform;
  return host === 'macos' || (platform === 'android' && (host === 'linux' || host === 'windows'));
}
