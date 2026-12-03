/**
 * The browser's User Timing timeline retains the latest sample for each fixed
 * milestone. Enable it with VITE_MRK_PERF_METRICS=1 or the local diagnostic flag.
 */
function enabled(): boolean {
  if (import.meta.env?.VITE_MRK_PERF_METRICS === '1') return true;
  try {
    return globalThis.localStorage?.getItem('mrk.perf.metrics') === '1';
  } catch {
    return false;
  }
}

const noop = () => {};

export function beginUiTiming(name: 'workspace-mount' | 'configuration-load', active = enabled()): () => void {
  if (!active || (name !== 'workspace-mount' && name !== 'configuration-load')) return noop;

  try {
    const clock = globalThis.performance;
    if (typeof clock?.mark !== 'function' || typeof clock.measure !== 'function' ||
        typeof clock.clearMarks !== 'function' || typeof clock.clearMeasures !== 'function') return noop;

    const label = `mrk:${name}`;
    const start = `${label}:start`;
    clock.clearMarks(start);
    const started = clock.mark(start)?.startTime;
    clock.clearMarks(start);
    if (!Number.isFinite(started)) return noop;

    return () => {
      try {
        clock.clearMeasures(label);
        clock.measure(label, { start: started });
      } catch {
        // Some webviews expose User Timing without numeric-start measure support.
      }
    };
  } catch {
    return noop;
  }
}
