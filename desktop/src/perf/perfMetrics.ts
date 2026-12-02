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

export function beginUiTiming(name: 'workspace-mount' | 'configuration-load', active = enabled()): () => void {
  const clock = globalThis.performance;
  if (!active || typeof clock?.mark !== 'function' || typeof clock.measure !== 'function') return () => {};
  const label = `mrk:${name}`;
  const start = `${label}:start`;
  clock.clearMarks(start);
  const started = clock.mark(start).startTime;
  return () => {
    clock.clearMeasures(label);
    clock.measure(label, { start: started });
    clock.clearMarks(start);
  };
}
