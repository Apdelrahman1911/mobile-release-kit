import { createContext, useContext, useId, useState } from 'react';
import type { ButtonHTMLAttributes, HTMLAttributes, KeyboardEvent, ReactNode } from 'react';
import { cn, stateAttribute } from './utils.ts';

export type TabsOrientation = 'horizontal' | 'vertical';

interface TabsContextValue {
  value: string;
  setValue: (value: string) => void;
  baseId: string;
  orientation: TabsOrientation;
}

const TabsContext = createContext<TabsContextValue | null>(null);

function useTabs(component: string): TabsContextValue {
  const context = useContext(TabsContext);
  if (!context) throw new Error(`${component} must be rendered inside <Tabs>.`);
  return context;
}

function triggerId(baseId: string, value: string): string {
  return `${baseId}-tab-${encodeURIComponent(value)}`;
}

function contentId(baseId: string, value: string): string {
  return `${baseId}-panel-${encodeURIComponent(value)}`;
}

export interface TabsProps extends Omit<HTMLAttributes<HTMLDivElement>, 'defaultValue' | 'onChange'> {
  /** The initially selected tab. */
  defaultValue: string;
  /** Optional controlled value. */
  value?: string;
  onValueChange?: (value: string) => void;
  orientation?: TabsOrientation;
  children?: ReactNode;
}

/**
 * Tabs keeps every panel mounted. Inactive panels receive the native `hidden`
 * attribute, so forms, scroll positions and effect-owned state survive tab
 * switches while assistive technology only sees the selected panel.
 */
export function Tabs({
  defaultValue,
  value,
  onValueChange,
  orientation = 'horizontal',
  className,
  children,
  ...props
}: TabsProps) {
  const [internalValue, setInternalValue] = useState(defaultValue);
  const baseId = useId();
  const activeValue = value ?? internalValue;

  const setValue = (next: string) => {
    if (next === activeValue) return;
    if (value === undefined) setInternalValue(next);
    onValueChange?.(next);
  };

  return (
    <TabsContext.Provider value={{ value: activeValue, setValue, baseId, orientation }}>
      <div
        className={cn('ui-tabs', className)}
        data-orientation={orientation}
        data-value={activeValue}
        {...props}
      >
        {children}
      </div>
    </TabsContext.Provider>
  );
}

export interface TabsListProps extends HTMLAttributes<HTMLDivElement> {
  /** Accessible name for the tab list. */
  'aria-label'?: string;
  children?: ReactNode;
}

export function TabsList({ className, onKeyDown, children, ...props }: TabsListProps) {
  const { orientation } = useTabs('TabsList');

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    onKeyDown?.(event);
    if (event.defaultPrevented) return;
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;

    const tabs = Array.from(
      event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]:not([disabled])'),
    );
    if (tabs.length === 0) return;

    const isRtl =
      orientation === 'horizontal' &&
      typeof getComputedStyle === 'function' &&
      getComputedStyle(event.currentTarget).direction === 'rtl';
    const forward = orientation === 'horizontal' ? (isRtl ? 'ArrowLeft' : 'ArrowRight') : 'ArrowDown';
    const backward = orientation === 'horizontal' ? (isRtl ? 'ArrowRight' : 'ArrowLeft') : 'ArrowUp';
    const isForward = event.key === forward;
    const isBackward = event.key === backward;
    const isHome = event.key === 'Home';
    const isEnd = event.key === 'End';
    if (!isForward && !isBackward && !isHome && !isEnd) return;

    event.preventDefault();
    const focused = document.activeElement;
    const target = event.target instanceof HTMLElement ? event.target.closest('[role="tab"]') : null;
    const active = focused && tabs.includes(focused as HTMLButtonElement) ? focused : target;
    const currentIndex = tabs.findIndex((tab) => tab === active);
    let nextIndex: number;
    if (isHome) nextIndex = 0;
    else if (isEnd) nextIndex = tabs.length - 1;
    else if (isForward) nextIndex = currentIndex < 0 ? 0 : (currentIndex + 1) % tabs.length;
    else nextIndex = currentIndex < 0 ? tabs.length - 1 : (currentIndex - 1 + tabs.length) % tabs.length;

    const nextTab = tabs[nextIndex];
    nextTab?.focus();
    nextTab?.click();
  };

  return (
    <div
      role="tablist"
      aria-orientation={orientation}
      className={cn('ui-tabs__list', 'ui-tabs-list', className)}
      data-orientation={orientation}
      onKeyDown={handleKeyDown}
      {...props}
    >
      {children}
    </div>
  );
}

export interface TabsTriggerProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  value: string;
  children?: ReactNode;
}

export function TabsTrigger({
  value,
  className,
  onClick,
  disabled,
  children,
  ...props
}: TabsTriggerProps) {
  const tabs = useTabs('TabsTrigger');
  const active = tabs.value === value;
  return (
    <button
      type="button"
      role="tab"
      id={triggerId(tabs.baseId, value)}
      aria-selected={active}
      aria-controls={contentId(tabs.baseId, value)}
      tabIndex={active ? 0 : -1}
      data-state={stateAttribute(active)}
      data-value={value}
      className={cn('ui-tabs__trigger', 'ui-tabs-trigger', className)}
      disabled={disabled}
      onClick={(event) => {
        onClick?.(event);
        if (!event.defaultPrevented) tabs.setValue(value);
      }}
      {...props}
    >
      {children}
    </button>
  );
}

export interface TabsContentProps extends HTMLAttributes<HTMLDivElement> {
  value: string;
  children?: ReactNode;
}

export function TabsContent({ value, className, children, ...props }: TabsContentProps) {
  const tabs = useTabs('TabsContent');
  const active = tabs.value === value;
  return (
    <div
      role="tabpanel"
      id={contentId(tabs.baseId, value)}
      aria-labelledby={triggerId(tabs.baseId, value)}
      tabIndex={active ? 0 : undefined}
      hidden={!active}
      data-state={stateAttribute(active)}
      data-value={value}
      className={cn('ui-tabs__content', 'ui-tabs-content', className)}
      {...props}
    >
      {children}
    </div>
  );
}
