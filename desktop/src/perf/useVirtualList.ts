import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent as ReactKeyboardEvent, RefObject, UIEvent as ReactUIEvent } from 'react';

export const DEFAULT_VIRTUAL_OVERSCAN = 4;

export interface VirtualWindowOptions {
  count: number;
  rowHeight: number;
  viewportHeight: number;
  scrollTop: number;
  overscan?: number;
}

export interface VirtualWindow {
  /** First rendered (overscanned) index. */
  start: number;
  /** Exclusive end of the rendered (overscanned) range. */
  end: number;
  /** First actually visible index. */
  visibleStart: number;
  /** Exclusive end of the actually visible range. */
  visibleEnd: number;
  totalHeight: number;
}

export interface VirtualScrollTargetOptions {
  count: number;
  rowHeight: number;
  viewportHeight: number;
  currentScrollTop?: number;
  align?: 'auto' | 'start' | 'center' | 'end';
}

export interface VirtualKeyOptions {
  count: number;
  pageSize?: number;
  viewportHeight?: number;
  rowHeight?: number;
}

export interface ScrollToIndexOptions {
  align?: 'auto' | 'start' | 'center' | 'end';
  behavior?: ScrollBehavior;
}

export interface UseVirtualListOptions {
  count: number;
  rowHeight: number;
  overscan?: number;
  /** Controlled viewport height. When omitted the element is measured. */
  viewportHeight?: number;
  initialIndex?: number;
  getItemKey?: (index: number) => string | number;
  onActivate?: (index: number) => void;
}

export interface VirtualItem {
  index: number;
  key: string | number;
  start: number;
  size: number;
}

export interface VirtualItemProps {
  'data-virtual-index': number;
  role: 'listitem';
  tabIndex: 0 | -1;
  'aria-posinset': number;
  'aria-setsize': number;
  style: CSSProperties;
  ref: (node: HTMLDivElement | null) => void;
  onFocus: () => void;
}

export interface VirtualListContainerProps {
  ref: RefObject<HTMLDivElement | null>;
  tabIndex: number;
  role: 'list';
  onScroll: (event: ReactUIEvent<HTMLDivElement>) => void;
  onKeyDown: (event: ReactKeyboardEvent<HTMLDivElement>) => void;
  style: CSSProperties;
}

export interface UseVirtualListResult {
  containerRef: RefObject<HTMLDivElement | null>;
  containerProps: VirtualListContainerProps;
  contentProps: { style: CSSProperties };
  virtualItems: VirtualItem[];
  window: VirtualWindow;
  totalHeight: number;
  activeIndex: number;
  setActiveIndex: (index: number) => void;
  focusIndex: (index: number, options?: ScrollToIndexOptions) => void;
  scrollToIndex: (index: number, options?: ScrollToIndexOptions) => void;
  getItemProps: (index: number) => VirtualItemProps;
}

function finite(value: number | undefined, fallback: number): number {
  return value !== undefined && Number.isFinite(value) ? value : fallback;
}

export function clampVirtualIndex(index: number, count: number): number {
  if (!Number.isFinite(count) || count <= 0) return 0;
  const limit = Math.max(0, Math.trunc(count) - 1);
  if (!Number.isFinite(index)) return 0;
  return Math.max(0, Math.min(Math.trunc(index), limit));
}

/**
 * Fixed-row window math. `start`/`end` include overscan; `visibleStart`/
 * `visibleEnd` describe only the rows intersecting the viewport. Scroll input
 * is clamped to the real scroll range so a stale or hostile value cannot make
 * the rendered range drift far outside the list.
 */
export function computeVirtualWindow(options: VirtualWindowOptions): VirtualWindow {
  const rowHeight = Math.max(1, finite(options.rowHeight, 1));
  const count = Math.max(0, Math.trunc(finite(options.count, 0)));
  const viewportHeight = Math.max(0, finite(options.viewportHeight, 0));
  const overscan = Math.max(0, Math.trunc(finite(options.overscan, DEFAULT_VIRTUAL_OVERSCAN)));
  const totalHeight = rowHeight * count;
  const maxScrollTop = Math.max(0, totalHeight - viewportHeight);
  const scrollTop = Math.max(0, Math.min(finite(options.scrollTop, 0), maxScrollTop));
  if (count === 0) {
    return { start: 0, end: 0, visibleStart: 0, visibleEnd: 0, totalHeight: 0 };
  }
  const visibleStart = Math.min(count, Math.floor(scrollTop / rowHeight));
  const visibleEnd = viewportHeight === 0
    ? visibleStart
    : Math.min(count, Math.ceil((scrollTop + viewportHeight) / rowHeight));
  return {
    start: Math.max(0, visibleStart - overscan),
    end: Math.min(count, visibleEnd + overscan),
    visibleStart,
    visibleEnd,
    totalHeight,
  };
}

/**
 * Map a standard list-navigation key to an index. Returns null for keys this
 * hook does not own so browser shortcuts and text editing keep working.
 */
export function nextVirtualIndex(current: number, key: string, options: VirtualKeyOptions): number | null {
  const count = Math.max(0, Math.trunc(finite(options.count, 0)));
  if (count === 0) return null;
  const rowHeight = Math.max(1, finite(options.rowHeight, 1));
  const viewportHeight = Math.max(0, finite(options.viewportHeight, 0));
  const pageSize = Math.max(1, Math.trunc(finite(options.pageSize, Math.floor(viewportHeight / rowHeight) || 1)));
  const index = clampVirtualIndex(current, count);
  let next: number;
  switch (key) {
    case 'ArrowDown': next = index + 1; break;
    case 'ArrowUp': next = index - 1; break;
    case 'Home': next = 0; break;
    case 'End': next = count - 1; break;
    case 'PageDown': next = index + pageSize; break;
    case 'PageUp': next = index - pageSize; break;
    default: return null;
  }
  return clampVirtualIndex(next, count);
}

/** Compute the target scrollTop for an index using a conventional alignment. */
export function scrollTopForIndex(index: number, options: VirtualScrollTargetOptions): number {
  const count = Math.max(0, Math.trunc(finite(options.count, 0)));
  if (count === 0) return 0;
  const rowHeight = Math.max(1, finite(options.rowHeight, 1));
  const viewportHeight = Math.max(0, finite(options.viewportHeight, 0));
  const totalHeight = rowHeight * count;
  const maxScrollTop = Math.max(0, totalHeight - viewportHeight);
  const current = Math.max(0, Math.min(finite(options.currentScrollTop, 0), maxScrollTop));
  const target = clampVirtualIndex(index, count);
  const itemTop = target * rowHeight;
  const itemBottom = itemTop + rowHeight;
  let next: number;
  switch (options.align ?? 'auto') {
    case 'start': next = itemTop; break;
    case 'end': next = itemBottom - viewportHeight; break;
    case 'center': next = itemTop - (viewportHeight - rowHeight) / 2; break;
    default:
      next = itemTop < current ? itemTop : itemBottom > current + viewportHeight ? itemBottom - viewportHeight : current;
  }
  return Math.max(0, Math.min(next, maxScrollTop));
}

function isEditableTarget(target: EventTarget | null, container: EventTarget | null): boolean {
  if (!target || target === container) return false;
  const element = target as HTMLElement;
  if (element.isContentEditable) return true;
  if (element.closest?.('a[href],button,input,textarea,select,[contenteditable="true"]')) return true;
  return typeof element.closest === 'function' && element.closest('[data-virtual-index]') === null;
}

/**
 * Fixed-row virtual list with keyboard navigation, roving focus and optional
 * smooth scrolling. The hook owns no polling loop: scroll, resize and key
 * events drive every update, and focus follows the next rendered window.
 */
export function useVirtualList(options: UseVirtualListOptions): UseVirtualListResult {
  const { count, rowHeight, overscan = DEFAULT_VIRTUAL_OVERSCAN, viewportHeight, initialIndex = 0, getItemKey, onActivate } = options;
  const safeCount = Math.max(0, Math.trunc(finite(count, 0)));
  const safeRowHeight = Math.max(1, finite(rowHeight, 1));
  const containerRef = useRef<HTMLDivElement | null>(null);
  const itemNodes = useRef(new Map<number, HTMLDivElement>());
  const pendingFocus = useRef<number | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [measuredViewport, setMeasuredViewport] = useState(0);
  const [activeIndex, setActiveIndexState] = useState(() => clampVirtualIndex(initialIndex, safeCount));
  const effectiveViewport = viewportHeight === undefined ? measuredViewport : Math.max(0, finite(viewportHeight, 0));

  const setActiveIndex = useCallback((index: number) => {
    setActiveIndexState(clampVirtualIndex(index, safeCount));
  }, [safeCount]);

  useEffect(() => {
    setActiveIndexState((current) => clampVirtualIndex(current, safeCount));
  }, [safeCount]);

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;
    const measure = () => setMeasuredViewport(element.clientHeight);
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const virtualWindow = useMemo(() => computeVirtualWindow({
    count: safeCount, rowHeight: safeRowHeight, viewportHeight: effectiveViewport, scrollTop, overscan,
  }), [safeCount, safeRowHeight, effectiveViewport, scrollTop, overscan]);

  const scrollToIndex = useCallback((index: number, target: ScrollToIndexOptions = {}) => {
    const element = containerRef.current;
    const top = scrollTopForIndex(index, {
      count: safeCount,
      rowHeight: safeRowHeight,
      viewportHeight: effectiveViewport,
      currentScrollTop: scrollTop,
      align: target.align ?? 'auto',
    });
    const behavior = target.behavior ?? 'smooth';
    if (element && typeof element.scrollTo === 'function') {
      element.scrollTo({ top, behavior });
    } else {
      if (element) element.scrollTop = top;
      setScrollTop(top);
      return;
    }
    if (behavior !== 'smooth') setScrollTop(top);
  }, [safeCount, safeRowHeight, effectiveViewport, scrollTop]);

  const focusIndex = useCallback((index: number, target: ScrollToIndexOptions = {}) => {
    const next = clampVirtualIndex(index, safeCount);
    pendingFocus.current = next;
    setActiveIndexState(next);
    scrollToIndex(next, { align: 'auto', behavior: 'auto', ...target });
  }, [safeCount, scrollToIndex]);

  useEffect(() => {
    const index = pendingFocus.current;
    if (index === null) return;
    const node = itemNodes.current.get(index);
    if (node?.isConnected) {
      pendingFocus.current = null;
      node.focus({ preventScroll: true });
    }
  }, [virtualWindow, activeIndex]);

  const handleScroll = useCallback((event: ReactUIEvent<HTMLDivElement>) => {
    setScrollTop(event.currentTarget.scrollTop);
    if (viewportHeight === undefined) setMeasuredViewport(event.currentTarget.clientHeight);
  }, [viewportHeight]);

  const pageSize = Math.max(1, Math.floor(effectiveViewport / safeRowHeight) || 1);
  const handleKeyDown = useCallback((event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
    if (isEditableTarget(event.target, event.currentTarget)) return;
    if (event.key === 'Enter' || event.key === ' ') {
      if (!onActivate || safeCount === 0) return;
      event.preventDefault();
      onActivate(activeIndex);
      return;
    }
    const next = nextVirtualIndex(activeIndex, event.key, {
      count: safeCount, pageSize, viewportHeight: effectiveViewport, rowHeight: safeRowHeight,
    });
    if (next === null) return;
    event.preventDefault();
    focusIndex(next);
  }, [activeIndex, effectiveViewport, focusIndex, onActivate, pageSize, safeCount, safeRowHeight]);

  const virtualItems = useMemo(() => {
    const items: VirtualItem[] = [];
    for (let index = virtualWindow.start; index < virtualWindow.end; index += 1) {
      items.push({
        index,
        key: getItemKey ? getItemKey(index) : index,
        start: index * safeRowHeight,
        size: safeRowHeight,
      });
    }
    return items;
  }, [getItemKey, safeRowHeight, virtualWindow]);

  const getItemProps = useCallback((index: number): VirtualItemProps => ({
    'data-virtual-index': index,
    role: 'listitem',
    tabIndex: index === activeIndex ? 0 : -1,
    'aria-posinset': index + 1,
    'aria-setsize': safeCount,
    style: {
      position: 'absolute',
      top: index * safeRowHeight,
      left: 0,
      right: 0,
      height: safeRowHeight,
      boxSizing: 'border-box',
    },
    ref: (node) => {
      if (node) itemNodes.current.set(index, node);
      else itemNodes.current.delete(index);
    },
    onFocus: () => setActiveIndexState(index),
  }), [activeIndex, safeCount, safeRowHeight]);

  const containerProps = useMemo<VirtualListContainerProps>(() => ({
    ref: containerRef,
    tabIndex: 0,
    role: 'list',
    onScroll: handleScroll,
    onKeyDown: handleKeyDown,
    style: { position: 'relative', overflowY: 'auto' },
  }), [handleKeyDown, handleScroll]);

  const contentProps = useMemo(() => ({
    style: { position: 'relative' as const, height: virtualWindow.totalHeight },
  }), [virtualWindow.totalHeight]);

  return {
    containerRef,
    containerProps,
    contentProps,
    virtualItems,
    window: virtualWindow,
    totalHeight: virtualWindow.totalHeight,
    activeIndex,
    setActiveIndex,
    focusIndex,
    scrollToIndex,
    getItemProps,
  };
}
