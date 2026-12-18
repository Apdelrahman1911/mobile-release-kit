import { cloneElement, isValidElement, useId, useState } from 'react';
import type { HTMLAttributes, ReactElement, ReactNode } from 'react';
import { cn } from './utils.ts';

export interface TooltipProps extends Omit<HTMLAttributes<HTMLSpanElement>, 'content'> {
  content?: ReactNode;
  /** Alias for content. */
  label?: ReactNode;
  children: ReactNode;
  side?: 'top' | 'right' | 'bottom' | 'left';
}

/**
 * Dependency-free tooltip using hover and focus. The tooltip remains in the
 * accessibility tree; `aria-describedby` gives assistive technology the same
 * text that is revealed visually.
 */
export function Tooltip({ content, label, children, side = 'top', className, ...props }: TooltipProps) {
  const id = useId();
  const [open, setOpen] = useState(false);

  const described = isValidElement(children)
    ? cloneElement(children as ReactElement<{ 'aria-describedby'?: string }>, {
        'aria-describedby': [
          (children as ReactElement<{ 'aria-describedby'?: string }>).props['aria-describedby'],
          id,
        ]
          .filter(Boolean)
          .join(' '),
      })
    : children;

  return (
    <span
      className={cn('ui-tooltip', className)}
      {...props}
      onMouseEnter={(event) => {
        props.onMouseEnter?.(event);
        setOpen(true);
      }}
      onMouseLeave={(event) => {
        props.onMouseLeave?.(event);
        setOpen(false);
      }}
      onFocus={(event) => {
        props.onFocus?.(event);
        setOpen(true);
      }}
      onBlur={(event) => {
        props.onBlur?.(event);
        setOpen(false);
      }}
      onKeyDown={(event) => {
        props.onKeyDown?.(event);
        if (event.key === 'Escape') setOpen(false);
      }}
    >
      {described}
      <span id={id} role="tooltip" className="ui-tooltip__content" data-side={side} data-state={open ? 'open' : 'closed'}>
        {content ?? label}
      </span>
    </span>
  );
}

export interface SkeletonProps extends HTMLAttributes<HTMLDivElement> {
  width?: number | string;
  height?: number | string;
}

export function Skeleton({ className, width, height, style, ...props }: SkeletonProps) {
  return (
    <div
      className={cn('ui-skeleton', className)}
      style={{ width, height, ...style }}
      aria-hidden="true"
      {...props}
    />
  );
}

export interface SpinnerProps extends HTMLAttributes<HTMLSpanElement> {
  label?: string;
  size?: 'sm' | 'default' | 'lg';
}

export function Spinner({ className, label = 'Loading', size = 'default', ...props }: SpinnerProps) {
  return (
    <span role="status" className={cn('ui-spinner', `ui-spinner--${size}`, className)} {...props}>
      <span className="ui-sr-only">{label}</span>
    </span>
  );
}

export interface EmptyStateProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  icon?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  compact?: boolean;
  children?: ReactNode;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  compact = false,
  className,
  children,
  ...props
}: EmptyStateProps) {
  return (
    <div className={cn('ui-empty-state', className)} data-compact={compact ? 'true' : undefined} {...props}>
      {icon && (
        <div className="ui-empty-state__icon" aria-hidden="true">
          {icon}
        </div>
      )}
      <h3 className="ui-empty-state__title">{title}</h3>
      {description && <p className="ui-empty-state__description">{description}</p>}
      {action && <div className="ui-empty-state__action">{action}</div>}
      {children}
    </div>
  );
}

export type KpiTrendTone = 'neutral' | 'success' | 'warning' | 'destructive' | 'info';

export interface KpiCardProps extends HTMLAttributes<HTMLDivElement> {
  label: ReactNode;
  value: ReactNode;
  description?: ReactNode;
  trend?: ReactNode;
  trendTone?: KpiTrendTone;
  icon?: ReactNode;
}

export function KpiCard({
  label,
  value,
  description,
  trend,
  trendTone = 'neutral',
  icon,
  className,
  ...props
}: KpiCardProps) {
  return (
    <div className={cn('ui-kpi-card', className)} {...props}>
      <div className="ui-kpi-card__heading">
        <span className="ui-kpi-card__label">{label}</span>
        {icon && (
          <span className="ui-kpi-card__icon" aria-hidden="true">
            {icon}
          </span>
        )}
      </div>
      <div className="ui-kpi-card__value">{value}</div>
      {(description || trend) && (
        <div className="ui-kpi-card__footer">
          {trend && (
            <span className="ui-kpi-card__trend" data-tone={trendTone}>
              {trend}
            </span>
          )}
          {description && <span className="ui-kpi-card__description">{description}</span>}
        </div>
      )}
    </div>
  );
}

export interface PageHeaderProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  eyebrow?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  breadcrumbs?: ReactNode;
  children?: ReactNode;
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  breadcrumbs,
  className,
  children,
  ...props
}: PageHeaderProps) {
  const hasActions = actions !== undefined || children !== undefined;
  return (
    <div className={cn('ui-page-header', className)} {...props}>
      <div className="ui-page-header__copy">
        {breadcrumbs && <div className="ui-page-header__breadcrumbs">{breadcrumbs}</div>}
        {eyebrow && <span className="ui-page-header__eyebrow">{eyebrow}</span>}
        <h1 className="ui-page-header__title">{title}</h1>
        {description && <p className="ui-page-header__description">{description}</p>}
      </div>
      {hasActions && (
        <div className="ui-page-header__actions">
          {actions}
          {children}
        </div>
      )}
    </div>
  );
}

export interface SectionHeaderProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}

export function SectionHeader({
  title,
  description,
  actions,
  className,
  children,
  ...props
}: SectionHeaderProps) {
  const hasActions = actions !== undefined || children !== undefined;
  return (
    <div className={cn('ui-section-header', className)} {...props}>
      <div className="ui-section-header__copy">
        <h2 className="ui-section-header__title">{title}</h2>
        {description && <p className="ui-section-header__description">{description}</p>}
      </div>
      {hasActions && (
        <div className="ui-section-header__actions">
          {actions}
          {children}
        </div>
      )}
    </div>
  );
}

export interface SeparatorProps extends HTMLAttributes<HTMLDivElement> {
  orientation?: 'horizontal' | 'vertical';
  decorative?: boolean;
}

export function Separator({
  orientation = 'horizontal',
  decorative = true,
  className,
  ...props
}: SeparatorProps) {
  return (
    <div
      role={decorative ? 'none' : 'separator'}
      aria-orientation={orientation}
      className={cn('ui-separator', `ui-separator--${orientation}`, className)}
      {...props}
    />
  );
}

export interface ProgressProps extends HTMLAttributes<HTMLDivElement> {
  value?: number;
  max?: number;
  label?: string;
}

export function Progress({ value = 0, max = 100, label = 'Progress', className, ...props }: ProgressProps) {
  const safeMax = max > 0 ? max : 100;
  const clamped = Math.min(Math.max(value, 0), safeMax);
  const percentage = Math.round((clamped / safeMax) * 100);
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={safeMax}
      aria-valuenow={clamped}
      className={cn('ui-progress', className)}
      {...props}
    >
      <progress className="ui-progress__bar ui-progress__meter" max={100} value={percentage} aria-hidden="true" />
    </div>
  );
}

export interface VisuallyHiddenProps extends HTMLAttributes<HTMLSpanElement> {}

export function VisuallyHidden({ className, ...props }: VisuallyHiddenProps) {
  return <span className={cn('ui-sr-only', className)} {...props} />;
}
