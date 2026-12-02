import type { HTMLAttributes, ReactNode } from 'react';
import { cn } from './utils.ts';

export type AlertVariant = 'default' | 'info' | 'success' | 'warning' | 'destructive';

export interface AlertProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  variant?: AlertVariant | 'danger';
  title?: ReactNode;
  icon?: ReactNode;
  children?: ReactNode;
}

function resolveAlertVariant(variant: AlertProps['variant']): AlertVariant {
  return variant === 'danger' ? 'destructive' : variant ?? 'default';
}

export function AlertTitle({ className, ...props }: HTMLAttributes<HTMLHeadingElement>) {
  return <h3 className={cn('ui-alert__title', className)} {...props} />;
}

export function AlertDescription({ className, ...props }: HTMLAttributes<HTMLParagraphElement>) {
  return <p className={cn('ui-alert__description', className)} {...props} />;
}

export function Alert({
  variant = 'default',
  title,
  icon,
  className,
  children,
  role,
  ...props
}: AlertProps) {
  const resolved = resolveAlertVariant(variant);
  const content =
    typeof children === 'string' || typeof children === 'number' ? (
      <AlertDescription>{children}</AlertDescription>
    ) : (
      children
    );
  return (
    <div
      role={role ?? (resolved === 'destructive' || resolved === 'warning' ? 'alert' : 'status')}
      className={cn('ui-alert', className)}
      data-variant={resolved}
      {...props}
    >
      {icon && (
        <span className="ui-alert__icon" aria-hidden="true">
          {icon}
        </span>
      )}
      <div className="ui-alert__content">
        {title && <AlertTitle>{title}</AlertTitle>}
        {content}
      </div>
    </div>
  );
}

export type CalloutTone = 'note' | 'info' | 'success' | 'warning' | 'danger';

export interface CalloutProps extends Omit<AlertProps, 'variant'> {
  tone?: CalloutTone;
  variant?: AlertProps['variant'];
}

export function Callout({ tone, variant: variantProp, className, ...props }: CalloutProps) {
  const variant: AlertVariant = tone
    ? tone === 'note'
      ? 'default'
      : tone === 'danger'
        ? 'destructive'
        : tone
    : resolveAlertVariant(variantProp ?? 'info');
  return <Alert variant={variant} className={cn('ui-callout', className)} {...props} />;
}
