import { forwardRef } from 'react';
import type { ButtonHTMLAttributes } from 'react';
import { cn } from './utils.ts';

export type ButtonVariant =
  | 'default'
  | 'primary'
  | 'secondary'
  | 'outline'
  | 'ghost'
  | 'destructive'
  | 'danger'
  | 'link';

export type ButtonSize = 'sm' | 'md' | 'default' | 'lg' | 'icon';

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

function resolvedVariant(variant: ButtonVariant): string {
  if (variant === 'primary') return 'default';
  if (variant === 'danger') return 'destructive';
  return variant;
}

function resolvedSize(size: ButtonSize): string {
  return size === 'md' ? 'default' : size;
}

export function buttonClassName({
  variant = 'default',
  size = 'default',
  className,
  loading = false,
}: Pick<ButtonProps, 'variant' | 'size' | 'className' | 'loading'> = {}): string {
  return cn(
    'ui-button',
    `ui-button--${resolvedVariant(variant)}`,
    `ui-button--${resolvedSize(size)}`,
    loading && 'ui-button--loading',
    className,
  );
}

/**
 * Native, dependency-free button. `primary` and `danger` are retained as
 * aliases so legacy call sites can migrate without changing their vocabulary.
 */
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    className,
    variant = 'default',
    size = 'default',
    loading = false,
    disabled,
    children,
    type = 'button',
    ...props
  },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      className={buttonClassName({ variant, size, className, loading })}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading && <span className="ui-spinner ui-button__spinner" aria-hidden="true" />}
      {children}
    </button>
  );
});

Button.displayName = 'Button';

/** shadcn-compatible alias for the class-name helper. */
export const buttonVariants = buttonClassName;
