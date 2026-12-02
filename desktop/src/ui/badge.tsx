import type { HTMLAttributes, ReactNode } from 'react';
import { cn } from './utils.ts';

export type BadgeVariant =
  | 'default'
  | 'secondary'
  | 'outline'
  | 'destructive'
  | 'success'
  | 'warning'
  | 'info'
  | 'neutral';

export type BadgeTone = BadgeVariant | 'danger' | 'muted';

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
  /** Legacy/semantic tone alias. `danger` maps to destructive. */
  tone?: BadgeTone;
  dot?: boolean;
  children?: ReactNode;
}

function resolvedBadgeVariant(variant: BadgeVariant, tone?: BadgeTone): BadgeVariant {
  const requested = tone ?? variant;
  if (requested === 'danger') return 'destructive';
  if (requested === 'muted') return 'secondary';
  return requested;
}

export function Badge({ className, variant = 'default', tone, dot = false, children, ...props }: BadgeProps) {
  const resolved = resolvedBadgeVariant(variant, tone);
  return (
    <span
      className={cn('ui-badge', `ui-badge--${resolved}`, dot && 'ui-badge--dot', className)}
      data-variant={resolved}
      {...props}
    >
      {dot && <span className="ui-badge__dot" aria-hidden="true" />}
      {children}
    </span>
  );
}
