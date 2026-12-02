import { useEffect, useState } from 'react';

/** Clamp caller input to a finite, non-negative timer delay. */
export function normalizeDebounceDelay(delayMs: number): number {
  return Number.isFinite(delayMs) ? Math.min(2_147_483_647, Math.max(0, Math.trunc(delayMs))) : 0;
}

/**
 * Return the latest value after it has stayed unchanged for `delayMs`.
 * The pending timer is always cleared on change and unmount; zero delays apply
 * on the next effect without scheduling a timer.
 */
export function useDebouncedValue<T>(value: T, delayMs = 250): T {
  const delay = normalizeDebounceDelay(delayMs);
  const [debounced, setDebounced] = useState(() => value);
  useEffect(() => {
    if (delay === 0) {
      setDebounced(() => value);
      return;
    }
    const timer = setTimeout(() => setDebounced(() => value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}
