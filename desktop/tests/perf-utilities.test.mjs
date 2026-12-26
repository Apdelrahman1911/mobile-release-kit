import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { RequestCache, createRequestCache } from '../src/perf/requestCache.ts';
import {
  DEFAULT_VIRTUAL_OVERSCAN, clampVirtualIndex, computeVirtualWindow, nextVirtualIndex, scrollTopForIndex, useVirtualList,
} from '../src/perf/useVirtualList.ts';
import { normalizeDebounceDelay, useDebouncedValue } from '../src/perf/useDebouncedValue.ts';
import { beginUiTiming } from '../src/perf/perfMetrics.ts';
import { manualChunkFor } from '../vite.config.mjs';

const tick = () => new Promise((resolve) => setImmediate(resolve));

test('request cache returns settled values within TTL and expires lazily without a timer', async () => {
  let now = 1_000;
  let loads = 0;
  const cache = createRequestCache({ maxEntries: 4, ttlMs: 100, now: () => now });
  const load = async () => { loads += 1; return { version: loads }; };
  assert.deepEqual(await cache.get('config', load), { version: 1 });
  assert.equal(loads, 1);
  now = 1_099;
  assert.deepEqual(await cache.get('config', load), { version: 1 });
  assert.equal(loads, 1);
  now = 1_100;
  assert.deepEqual(await cache.get('config', load), { version: 2 });
  assert.equal(loads, 2);
  now = 1_200;
  assert.equal(cache.prune(), 1);
  assert.equal(cache.size, 0);
});

test('request cache deduplicates concurrent loaders and never caches a rejection', async () => {
  const cache = new RequestCache({ ttlMs: 1_000, now: () => 0 });
  let calls = 0;
  let fail = true;
  const loader = async () => { calls += 1; if (fail) throw new Error('offline'); return calls; };
  const first = cache.get('status', loader);
  const second = cache.get('status', loader);
  assert.equal(first, second);
  await assert.rejects(first, /offline/);
  assert.equal(calls, 1);
  assert.equal(cache.has('status'), false);
  fail = false;
  assert.equal(await cache.get('status', loader), 2);
  assert.equal(cache.pendingCount, 0);
});

test('request cache is a bounded LRU and refreshes recency on read', async () => {
  const cache = new RequestCache({ maxEntries: 2, ttlMs: 1_000, now: () => 0 });
  await cache.get('a', async () => 'a');
  await cache.get('b', async () => 'b');
  assert.equal(await cache.get('a', async () => 'stale'), 'a');
  await cache.get('c', async () => 'c');
  assert.deepEqual(cache.keys(), ['a', 'c']);
  assert.equal(cache.size, 2);
});

test('zero limits mean no retention and no pending de-duplication', async () => {
  let calls = 0;
  const cache = new RequestCache({ maxEntries: 0, maxPending: 0, ttlMs: 1_000, now: () => 0 });
  const loader = async () => { calls += 1; return calls; };
  assert.equal(await cache.get('a', loader), 1);
  assert.equal(await cache.get('a', loader), 2);
  assert.equal(cache.size, 0);
  assert.equal(cache.pendingCount, 0);
});

test('pending reads coalesce at capacity and excess distinct reads can be retried', async () => {
  const cache = new RequestCache({ maxPending: 2, ttlMs: 1_000, now: () => 0 });
  const resolvers = [];
  const pending = [0, 1].map((index) => cache.get(`item-${index}`, () => new Promise((resolve) => {
    resolvers[index] = resolve;
  })));
  assert.equal(cache.pendingCount, 2);
  await tick();
  assert.equal(cache.get('item-1', () => assert.fail('duplicate load')), pending[1]);
  await assert.rejects(cache.get('item-2', () => assert.fail('excess load')), /pending cache reads/);
  resolvers[0]('zero'); resolvers[1]('one');
  assert.deepEqual(await Promise.all(pending), ['zero', 'one']);
  assert.equal(await cache.get('item-2', () => 'two'), 'two');
  assert.equal(cache.pendingCount, 0);
  assert.equal(cache.size, 3);
});

test('exact invalidation retires a pending completion instead of letting it repopulate', async () => {
  const cache = new RequestCache({ ttlMs: 1_000, now: () => 0 });
  let resolveOld;
  const old = cache.get('project', () => new Promise((resolve) => { resolveOld = resolve; }));
  assert.equal(cache.invalidate('project'), true);
  assert.equal(cache.pendingCount, 0);
  const fresh = await cache.get('project', async () => 'fresh');
  resolveOld('stale');
  assert.equal(await old, 'stale');
  await tick();
  assert.equal(fresh, 'fresh');
  assert.equal(cache.peek('project'), 'fresh');
});

test('prefix invalidation removes matching entries and retires matching pending keys only', async () => {
  let now = 0;
  const cache = new RequestCache({ ttlMs: 1_000, now: () => now });
  await cache.get('project:a', async () => 'a');
  await cache.get('project:b', async () => 'b');
  await cache.get('github:status', async () => 'github');
  let resolvePending;
  const pending = cache.get('project:c', () => new Promise((resolve) => { resolvePending = resolve; }));
  assert.equal(cache.invalidatePrefix('project:'), 3);
  assert.equal(cache.has('github:status'), true);
  assert.equal(cache.has('project:a'), false);
  assert.equal(cache.pendingCount, 0);
  await tick();
  resolvePending('late');
  await pending;
  await tick();
  assert.equal(cache.peek('project:c'), undefined);
  now = 10;
  assert.equal(await cache.get('project:a', async () => 'a2'), 'a2');
});

test('clear drops values and makes every in-flight completion stale', async () => {
  const cache = new RequestCache({ ttlMs: 1_000, now: () => 0 });
  await cache.get('a', async () => 'a');
  let resolvePending;
  const pending = cache.get('b', () => new Promise((resolve) => { resolvePending = resolve; }));
  cache.clear();
  await tick();
  resolvePending('b');
  await pending;
  await tick();
  assert.equal(cache.size, 0);
  assert.equal(cache.pendingCount, 0);
});

test('TTL overrides and aliases remain bounded and do not resurrect expired values', async () => {
  let now = 0;
  const cache = new RequestCache({ maxSize: 1, ttl: 50, clock: () => now });
  assert.equal(await cache.get('short', async () => 'short', { ttl: 10 }), 'short');
  now = 10;
  assert.equal(await cache.get('short', async () => 'again'), 'again');
  assert.equal(cache.keys().length, 1);
  now = 60;
  assert.equal(cache.has('short'), false);
});

test('fixed-row window math keeps overscan bounded at both ends', () => {
  const top = computeVirtualWindow({ count: 100, rowHeight: 20, viewportHeight: 100, scrollTop: 0, overscan: 2 });
  assert.deepEqual([top.start, top.end, top.visibleStart, top.visibleEnd], [0, 7, 0, 5]);
  assert.equal(top.totalHeight, 2_000);
  const middle = computeVirtualWindow({ count: 100, rowHeight: 20, viewportHeight: 100, scrollTop: 200, overscan: 2 });
  assert.deepEqual([middle.start, middle.end, middle.visibleStart, middle.visibleEnd], [8, 17, 10, 15]);
  const bottom = computeVirtualWindow({ count: 100, rowHeight: 20, viewportHeight: 100, scrollTop: 99_999, overscan: 2 });
  assert.deepEqual([bottom.start, bottom.end, bottom.visibleStart, bottom.visibleEnd], [93, 100, 95, 100]);
  assert.deepEqual(computeVirtualWindow({ count: 0, rowHeight: 20, viewportHeight: 100, scrollTop: 0 }), {
    start: 0, end: 0, visibleStart: 0, visibleEnd: 0, totalHeight: 0,
  });
  assert.equal(DEFAULT_VIRTUAL_OVERSCAN, 4);
});

test('keyboard navigation clamps at the ends and ignores unowned keys', () => {
  const options = { count: 10, pageSize: 3 };
  assert.equal(nextVirtualIndex(5, 'ArrowDown', options), 6);
  assert.equal(nextVirtualIndex(5, 'ArrowUp', options), 4);
  assert.equal(nextVirtualIndex(5, 'Home', options), 0);
  assert.equal(nextVirtualIndex(5, 'End', options), 9);
  assert.equal(nextVirtualIndex(5, 'PageDown', options), 8);
  assert.equal(nextVirtualIndex(5, 'PageUp', options), 2);
  assert.equal(nextVirtualIndex(0, 'ArrowUp', options), 0);
  assert.equal(nextVirtualIndex(9, 'ArrowDown', options), 9);
  assert.equal(nextVirtualIndex(5, 'Tab', options), null);
  assert.equal(nextVirtualIndex(5, 'ArrowDown', { count: 0 }), null);
  assert.equal(clampVirtualIndex(-3, 10), 0);
  assert.equal(clampVirtualIndex(99, 10), 9);
  assert.equal(clampVirtualIndex(2, 0), 0);
});

test('scroll targeting supports nearest, start, center and end alignment within bounds', () => {
  const options = { count: 10, rowHeight: 20, viewportHeight: 100, currentScrollTop: 0 };
  assert.equal(scrollTopForIndex(4, options), 0);
  assert.equal(scrollTopForIndex(5, options), 20);
  assert.equal(scrollTopForIndex(9, { ...options, currentScrollTop: 80 }), 100);
  assert.equal(scrollTopForIndex(5, { ...options, align: 'start' }), 100);
  assert.equal(scrollTopForIndex(5, { ...options, align: 'center' }), 60);
  assert.equal(scrollTopForIndex(0, { ...options, align: 'end' }), 0);
  assert.equal(scrollTopForIndex(99, { ...options, align: 'start' }), 100);
});

test('the virtual list hook renders only the fixed overscanned window and exposes stable list props', () => {
  function Probe() {
    const list = useVirtualList({ count: 100, rowHeight: 20, viewportHeight: 60, overscan: 2 });
    return createElement('div', { 'data-list': 'probe', ...list.containerProps },
      createElement('div', list.contentProps, list.virtualItems.map((item) => createElement('div', {
        ...list.getItemProps(item.index), key: item.key,
      }, String(item.index)))));
  }
  const html = renderToStaticMarkup(createElement(Probe));
  assert.match(html, /role="list"/);
  assert.match(html, /tabindex="0"/);
  assert.equal((html.match(/data-virtual-index=/g) ?? []).length, 5);
  assert.match(html, /data-virtual-index="0"/);
  assert.match(html, /data-virtual-index="4"/);
  assert.doesNotMatch(html, /data-virtual-index="5"/);
  assert.match(html, /aria-setsize="100"/);
});

test('debounced values expose their initial value and normalize hostile delays', () => {
  function Probe() {
    return createElement('span', null, useDebouncedValue('current', 120));
  }
  assert.equal(renderToStaticMarkup(createElement(Probe)), '<span>current</span>');
  assert.equal(normalizeDebounceDelay(120.9), 120);
  assert.equal(normalizeDebounceDelay(-2), 0);
  assert.equal(normalizeDebounceDelay(Number.NaN), 0);
  assert.equal(normalizeDebounceDelay(Number.POSITIVE_INFINITY), 0);
});

test('manual chunks separate vendors, feature layers and the lazy configuration editor', () => {
  assert.equal(manualChunkFor('/repo/node_modules/react/index.js'), 'vendor-react');
  assert.equal(manualChunkFor('/repo/node_modules/react-dom/client.js'), 'vendor-react');
  assert.equal(manualChunkFor('/repo/node_modules/scheduler/index.js'), 'vendor-react');
  assert.equal(manualChunkFor('/repo/node_modules/@tauri-apps/api/core.js'), 'vendor-tauri');
  assert.equal(manualChunkFor('/repo/node_modules/other/index.js'), undefined);
  assert.equal(manualChunkFor('/repo/desktop/src/App.tsx'), undefined);
  assert.equal(manualChunkFor('/repo/desktop/src/app/preferences.ts'), undefined);
  assert.equal(manualChunkFor('/repo/desktop/src/app/AppShellChrome.tsx'), undefined);
  assert.equal(manualChunkFor('C:\\repo\\desktop\\src\\app\\useDesktopControllers.ts'), undefined);
  assert.equal(manualChunkFor('/repo/desktop/src/main.tsx'), undefined);
  assert.equal(manualChunkFor('/repo/desktop/src/components/DraftEditor.tsx'), 'feature-components');
  assert.equal(manualChunkFor('/repo/desktop/src/pages/Dashboard.tsx'), 'feature-pages');
  assert.equal(manualChunkFor('/repo/desktop/src/drafts.ts'), 'feature-runtime');
  assert.equal(manualChunkFor('/repo/desktop/src/preview.ts'), undefined);
  assert.equal(manualChunkFor('/repo/desktop/src/components/GuidedConfigurationFields.tsx'), 'feature-guided-configuration');
  assert.equal(manualChunkFor('/repo/desktop/src/components/guidedConfiguration.css'), 'feature-guided-configuration');
  assert.equal(manualChunkFor('C:\\repo\\desktop\\src\\pages\\Dashboard.tsx'), 'feature-pages');
});

test('cache, virtualization and metrics source contain no polling primitives', () => {
  for (const file of ['requestCache.ts', 'useVirtualList.ts', 'perfMetrics.ts']) {
    const source = readFileSync(new URL(`../src/perf/${file}`, import.meta.url), 'utf8');
    assert.doesNotMatch(source, /setInterval|requestAnimationFrame|PerformanceObserver/, file);
  }
});

test('opt-in UI milestones publish bounded User Timing entries', () => {
  const label = 'mrk:configuration-load';
  beginUiTiming('configuration-load', false)();
  assert.equal(performance.getEntriesByName(label).length, 0);
  try {
    beginUiTiming('configuration-load', true)();
    beginUiTiming('configuration-load', true)();
    assert.equal(performance.getEntriesByName(label, 'measure').length, 1);
    assert.equal(performance.getEntriesByName(label + ':start', 'mark').length, 0);
  } finally {
    performance.clearMeasures(label);
  }
});

test('request cache treats prototype names and control characters as distinct map keys', async () => {
  const cache = new RequestCache();
  for (const key of ['__proto__', 'constructor', 'a\0b', 'ab']) {
    assert.equal(await cache.get(key, () => key), key);
    assert.equal(cache.peek(key), key);
  }
  assert.equal(cache.size, 4);
});

test('512 readers share one refresh at expiry and can retry after a shared rejection', async () => {
  let now = 0;
  const cache = new RequestCache({ now: () => now, ttlMs: 10, maxPending: 1 });
  await cache.get('status', () => 'old');
  now = 10;
  const refresh = Promise.withResolvers();
  let loads = 0;
  const readers = Array.from({ length: 512 }, () => cache.get('status', () => {
    loads++;
    return refresh.promise;
  }));
  assert.equal(new Set(readers).size, 1);
  assert.equal(cache.peek('status'), undefined);
  assert.equal(cache.pendingCount, 1);
  await assert.rejects(cache.get('other', () => assert.fail('ran excess loader')), RangeError);
  const error = new Error('refresh failed');
  refresh.reject(error);
  const outcomes = await Promise.allSettled(readers);
  assert.ok(outcomes.every(result => result.status === 'rejected' && result.reason === error));
  assert.equal(loads, 1);
  assert.equal(cache.pendingCount, 0);
  assert.equal(cache.size, 0);
  const retry = Promise.withResolvers();
  const fresh = cache.get('status', () => retry.promise);
  now = 40;
  retry.resolve('fresh');
  assert.equal(await fresh, 'fresh');
  now = 49;
  assert.equal(cache.peek('status'), 'fresh');
  now = 50;
  assert.equal(cache.has('status'), false);
});

test('LRU pressure preserves a repeatedly accessed key and the most recent inserts', async () => {
  const cache = new RequestCache({ maxEntries: 4, now: () => 0 });
  await cache.get('hot', () => 'keep');
  for (let i = 0; i < 200; i++) {
    assert.equal(cache.peek('hot'), 'keep');
    await cache.get(String(i), () => i);
  }
  assert.deepEqual(cache.keys(), ['197', '198', 'hot', '199']);
});

test('zero and negative TTL overrides leave live entries in a full cache', async () => {
  for (const ttlMs of [0, -5]) {
    const cache = new RequestCache({ maxEntries: 1, now: () => 0 });
    await cache.get('keep', () => 'retained');
    assert.equal(await cache.get('once', () => 'ephemeral', { ttlMs }), 'ephemeral');
    assert.deepEqual(cache.keys(), ['keep']);
  }
});

test('zero and negative maxEntries still coalesce pending reads', async () => {
  for (const maxEntries of [0, -3]) {
    const cache = new RequestCache({ maxEntries });
    const first = cache.get('item', () => 1);
    assert.equal(cache.get('item', () => assert.fail('duplicate load')), first);
    assert.equal(await first, 1);
    assert.equal(cache.size, 0);
    assert.equal(await cache.get('item', () => 2), 2);
  }
});

test('a rejection after exact or prefix invalidation preserves the replacement pending read', async () => {
  for (const invalidate of [cache => cache.invalidate('set:a'), cache => cache.invalidatePrefix('set:')]) {
    const cache = new RequestCache({ maxPending: 1 });
    const old = Promise.withResolvers();
    const retired = cache.get('set:a', () => old.promise);
    invalidate(cache);
    const replacement = Promise.withResolvers();
    const current = cache.get('set:a', () => replacement.promise);
    old.reject(new Error('retired'));
    await assert.rejects(retired, /retired/);
    assert.equal(cache.get('set:a', () => assert.fail('lost replacement')), current);
    replacement.resolve(42);
    assert.equal(await current, 42);
    assert.equal(cache.peek('set:a'), 42);
    assert.equal(cache.pendingCount, 0);
  }
});

test('virtual windows clamp extreme offsets and overscan for small and large lists', () => {
  for (const [count, scrollTop, start, end, visibleStart, visibleEnd] of [
    [0, -100, 0, 0, 0, 0], [1, 100, 0, 1, 0, 1],
    [100_000, -100, 0, 8, 0, 5], [100_000, 500_001, 24_997, 25_009, 25_000, 25_006],
    [100_000, Number.MAX_SAFE_INTEGER, 99_992, 100_000, 99_995, 100_000],
  ]) {
    assert.deepEqual(computeVirtualWindow({ count, scrollTop, rowHeight: 20, viewportHeight: 100, overscan: 3 }),
      { start, end, visibleStart, visibleEnd, totalHeight: count * 20 });
  }
});

test('nonpositive viewports have no visible rows even between row boundaries', () => {
  for (const viewportHeight of [0, -10]) {
    assert.deepEqual(computeVirtualWindow({ count: 10, rowHeight: 20, viewportHeight, scrollTop: 23, overscan: 2 }),
      { start: 0, end: 3, visibleStart: 1, visibleEnd: 1, totalHeight: 200 });
  }
});

test('nonpositive row heights use one pixel and negative overscan uses zero rows', () => {
  for (const rowHeight of [0, -10]) {
    assert.deepEqual(computeVirtualWindow({ count: 12, rowHeight, viewportHeight: 5, scrollTop: 100, overscan: -3 }),
      { start: 7, end: 12, visibleStart: 7, visibleEnd: 12, totalHeight: 12 });
  }
});

test('a 100,000-row hook materializes keys and markup only for its eight rendered rows', () => {
  const keys = [];
  function Probe() {
    const { virtualItems, getItemProps } = useVirtualList({
      count: 100_000, rowHeight: 20, viewportHeight: 100, overscan: 3,
      getItemKey(index) { keys.push(index); return index; },
    });
    return virtualItems.map(({ index, key }) => createElement('div', { ...getItemProps(index), key }));
  }
  const html = renderToStaticMarkup(createElement(Probe));
  assert.deepEqual(keys, [0, 1, 2, 3, 4, 5, 6, 7]);
  assert.equal((html.match(/role="listitem"/g) ?? []).length, 8);
  assert.match(html, /aria-setsize="100000"/);
});

test('metrics retain one measure per fixed milestone under repeated and unknown inputs', () => {
  const names = ['workspace-mount', 'configuration-load'];
  const labels = names.map(name => 'mrk:' + name);
  const unknown = 'unknown-milestone';
  try {
    for (let i = 0; i < 256; i++) beginUiTiming(names[i % 2], true)();
    beginUiTiming(unknown, true)();
    for (const label of labels) assert.equal(performance.getEntriesByName(label, 'measure').length, 1);
    assert.equal(performance.getEntriesByName('mrk:' + unknown).length, 0);
  } finally {
    for (const label of [...labels, 'mrk:' + unknown]) performance.clearMeasures(label);
  }
});

test('nonfinite mark timestamps never reach measure', t => {
  for (const startTime of [NaN, Infinity, -Infinity]) {
    const measure = t.mock.fn();
    t.mock.method(performance, 'mark', () => ({ startTime }));
    t.mock.method(performance, 'measure', measure);
    beginUiTiming('workspace-mount', true)();
    assert.equal(measure.mock.callCount(), 0);
    t.mock.restoreAll();
  }
});

test('missing or throwing user timing methods never interrupt the caller', () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'performance');
  const complete = { mark: () => ({ startTime: 0 }), measure() {}, clearMeasures() {}, clearMarks() {} };
  try {
    for (const method of Object.keys(complete)) {
      for (const substitute of [undefined, () => { throw new Error(method); }]) {
        Object.defineProperty(globalThis, 'performance', { configurable: true, value: { ...complete, [method]: substitute } });
        assert.doesNotThrow(() => beginUiTiming('workspace-mount', true)(), method);
      }
    }
    for (const clock of [undefined, { ...complete, mark() {} }]) {
      Object.defineProperty(globalThis, 'performance', { configurable: true, value: clock });
      assert.doesNotThrow(() => beginUiTiming('workspace-mount', true)());
    }
  } finally {
    Object.defineProperty(globalThis, 'performance', original);
  }
});
