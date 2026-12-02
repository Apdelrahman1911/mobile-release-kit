import { useId, useState } from 'react';
import type { ReactNode } from 'react';
import { Checkbox } from './form.tsx';
import { Badge } from './badge.tsx';
import { Button } from './button.tsx';
import { cn } from './utils.ts';

export type ApprovalGuardStatus = 'approved' | 'requires-approval' | 'blocked' | 'unavailable';

export interface ApprovalGuardProps {
  status?: ApprovalGuardStatus;
  /** Alias for status. */
  state?: ApprovalGuardStatus;
  /** Convenience alias for status="approved". */
  approved?: boolean;
  title?: ReactNode;
  reason?: ReactNode;
  /** Alias for reason. */
  description?: ReactNode;
  children?: ReactNode;
  onRequestApproval?: () => void;
  /** Alias for onRequestApproval. */
  onApprove?: () => void;
  requestLabel?: ReactNode;
  /** Alias for requestLabel. */
  approveLabel?: ReactNode;
  pending?: boolean;
  disabled?: boolean;
  className?: string;
}

const defaultTitles: Record<Exclude<ApprovalGuardStatus, 'approved'>, string> = {
  'requires-approval': 'Approval required',
  blocked: 'Action blocked',
  unavailable: 'Action unavailable',
};

function ApprovalRequest({ pending, disabled, children, onRequest }: {
  pending: boolean;
  disabled: boolean;
  children: ReactNode;
  onRequest: () => void;
}) {
  const [acknowledged, setAcknowledged] = useState(false);
  return (
    <>
      <label className="ui-label">
        <Checkbox
          checked={acknowledged}
          disabled={disabled || pending}
          onChange={(event) => setAcknowledged(event.currentTarget.checked)}
        />
        I have reviewed this action.
      </label>
      <Button
        className="ui-approval-guard__request"
        loading={pending}
        disabled={disabled || !acknowledged}
        onClick={() => {
          setAcknowledged(false);
          onRequest();
        }}
      >
        {children}
      </Button>
    </>
  );
}

/**
 * Guards a content region behind explicit approval. Guarded children remain
 * mounted inside a disabled fieldset so a denied or pending state does not
 * discard the user's in-progress form state.
 */
export function ApprovalGuard({
  status,
  state,
  approved = false,
  title,
  reason,
  description,
  children,
  onRequestApproval,
  onApprove,
  requestLabel,
  approveLabel,
  pending = false,
  disabled = false,
  className,
}: ApprovalGuardProps) {
  const generatedId = useId();
  const titleId = `${generatedId}-approval-title`;
  const reasonId = `${generatedId}-approval-reason`;
  const resolved: ApprovalGuardStatus = approved ? 'approved' : status ?? state ?? 'requires-approval';
  const requestAction = onRequestApproval ?? onApprove;
  const reasonText = reason ?? description;

  if (resolved === 'approved') return <>{children}</>;

  const badgeVariant =
    resolved === 'blocked' ? 'destructive' : resolved === 'unavailable' ? 'secondary' : 'warning';
  const isBlocked = resolved === 'blocked';
  const contentDisabled =
    disabled || isBlocked || resolved === 'requires-approval' || resolved === 'unavailable';

  return (
    <section
      className={cn('ui-approval-guard', className)}
      data-state={resolved}
      aria-labelledby={titleId}
      aria-describedby={reasonId}
    >
      <div className="ui-approval-guard__header">
        <span className="ui-approval-guard__lock" aria-hidden="true">
          ◇
        </span>
        <div className="ui-approval-guard__copy">
          <div className="ui-approval-guard__eyebrow">
            <Badge variant={badgeVariant} dot>
              {resolved === 'requires-approval'
                ? 'Review required'
                : isBlocked
                  ? 'Blocked'
                  : 'Unavailable'}
            </Badge>
          </div>
          <h2 id={titleId} className="ui-approval-guard__title">
            {title ?? defaultTitles[resolved]}
          </h2>
          <p id={reasonId} className="ui-approval-guard__reason">
            {reasonText ??
              (resolved === 'requires-approval'
                ? 'This action changes release state. Review the details and request explicit approval before continuing.'
                : isBlocked
                  ? 'A prerequisite is not satisfied. Resolve it before trying this action again.'
                  : 'This action is not available in the current environment.')}
          </p>
        </div>
        {resolved === 'requires-approval' && requestAction && (
          <ApprovalRequest pending={pending} disabled={disabled} onRequest={requestAction}>
            {requestLabel ?? approveLabel ?? 'Request approval'}
          </ApprovalRequest>
        )}
      </div>
      {children && (
        <fieldset
          className="ui-approval-guard__content"
          disabled={contentDisabled}
          aria-disabled={contentDisabled}
          aria-describedby={reasonId}
        >
          {children}
        </fieldset>
      )}
    </section>
  );
}
