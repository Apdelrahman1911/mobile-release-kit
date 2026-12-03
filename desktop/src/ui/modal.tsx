import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState } from 'react';
import type {
  ButtonHTMLAttributes,
  HTMLAttributes,
  ReactNode,
  RefObject,
  SyntheticEvent,
} from 'react';
import { cn } from './utils.ts';

export type ModalVariant = 'dialog' | 'sheet';
export type SheetSide = 'top' | 'right' | 'bottom' | 'left';

interface ModalContextValue {
  open: boolean;
  setOpen: (open: boolean) => void;
  variant: ModalVariant;
  contentId: string;
  titleId: string;
  descriptionId: string;
}

const ModalContext = createContext<ModalContextValue | null>(null);

export function useModal(component: string): ModalContextValue {
  const context = useContext(ModalContext);
  if (!context) throw new Error(`${component} must be rendered inside <Dialog> or <Sheet>.`);
  return context;
}

export interface ModalProps {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  variant?: ModalVariant;
  children?: ReactNode;
}

export function Modal({
  open,
  defaultOpen = false,
  onOpenChange,
  variant = 'dialog',
  children,
}: ModalProps) {
  const [uncontrolledOpen, setUncontrolledOpen] = useState(defaultOpen);
  const controlled = open !== undefined;
  const actualOpen = controlled ? open : uncontrolledOpen;
  const contentId = useId();
  const titleId = `${contentId}-title`;
  const descriptionId = `${contentId}-description`;

  const setOpen = useCallback(
    (next: boolean) => {
      if (!controlled) setUncontrolledOpen(next);
      onOpenChange?.(next);
    },
    [controlled, onOpenChange],
  );

  const value = useMemo(
    () => ({ open: actualOpen, setOpen, variant, contentId, titleId, descriptionId }),
    [actualOpen, contentId, descriptionId, setOpen, titleId, variant],
  );

  return <ModalContext.Provider value={value}>{children}</ModalContext.Provider>;
}

export interface ModalTriggerProps extends ButtonHTMLAttributes<HTMLButtonElement> {}

export function ModalTrigger({ className, onClick, children, ...props }: ModalTriggerProps) {
  const { open, setOpen } = useModal('ModalTrigger');
  return (
    <button
      type="button"
      className={cn('ui-button ui-button--outline', className)}
      aria-haspopup="dialog"
      aria-expanded={open}
      onClick={(event) => {
        onClick?.(event);
        if (!event.defaultPrevented) setOpen(!open);
      }}
      {...props}
    >
      {children}
    </button>
  );
}

export interface ModalContentProps extends Omit<HTMLAttributes<HTMLDialogElement>, 'onCancel'> {
  onCancel?: (event: SyntheticEvent<HTMLDialogElement>) => void;
  side?: SheetSide;
  size?: 'sm' | 'md' | 'lg' | 'full';
  closeLabel?: string;
  closeOnEscape?: boolean;
  closeOnOverlayClick?: boolean;
  initialFocusRef?: RefObject<HTMLElement | null>;
  showClose?: boolean;
  forceMount?: boolean;
  children?: ReactNode;
}

export function ModalContent({
  side = 'right',
  size = 'md',
  closeLabel = 'Close',
  closeOnEscape = true,
  closeOnOverlayClick = true,
  initialFocusRef,
  showClose = true,
  forceMount = false,
  className,
  onClick,
  onCancel,
  children,
  ...props
}: ModalContentProps) {
  const { open, setOpen, variant, titleId, descriptionId } = useModal('ModalContent');
  const dialogRef = useRef<HTMLDialogElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const element = dialogRef.current;
    if (!open || !element) return;
    if (typeof document !== 'undefined') {
      const active = document.activeElement;
      previousFocus.current = active instanceof HTMLElement ? active : null;
    }
    if (!element.open) {
      let fallback = false;
      if (typeof element.showModal === 'function') {
        try {
          element.showModal();
        } catch {
          element.setAttribute('open', '');
          fallback = true;
        }
      } else {
        element.setAttribute('open', '');
        fallback = true;
      }
      if (fallback) {
        const focusable = element.querySelector<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        );
        if (focusable) focusable.focus();
        else {
          element.setAttribute('tabindex', '-1');
          element.focus();
        }
      }
    }
    initialFocusRef?.current?.focus();

    return () => {
      if (element.open) {
        if (typeof element.close === 'function') element.close();
        else element.removeAttribute('open');
      }
      previousFocus.current?.focus?.();
    };
  }, [initialFocusRef, open]);

  if (!open && !forceMount) return null;

  return (
    <dialog
      ref={dialogRef}
      className={cn(
        'ui-modal',
        variant === 'sheet' && 'ui-modal--sheet',
        variant === 'sheet' && `ui-modal--sheet-${side}`,
        `ui-modal--${size}`,
        className,
      )}
      data-variant={variant}
      data-side={side}
      data-state={open ? 'open' : 'closed'}
      role="dialog"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      aria-modal="true"
      onCancel={(event) => {
        onCancel?.(event);
        if (!event.defaultPrevented) {
          event.preventDefault();
          if (closeOnEscape) setOpen(false);
        }
      }}
      onClick={(event) => {
        onClick?.(event);
        if (
          !event.defaultPrevented &&
          closeOnOverlayClick &&
          event.target === event.currentTarget
        ) {
          setOpen(false);
        }
      }}
      {...props}
    >
      <div className="ui-modal__surface">
        {showClose && (
          <button
            type="button"
            className="ui-button ui-button--ghost ui-button--icon ui-modal__close"
            aria-label={closeLabel}
            onClick={() => setOpen(false)}
          >
            <span aria-hidden="true">×</span>
          </button>
        )}
        {children}
      </div>
    </dialog>
  );
}

export interface ModalHeaderProps extends HTMLAttributes<HTMLDivElement> {}

export function ModalHeader({ className, ...props }: ModalHeaderProps) {
  return <div className={cn('ui-modal__header', className)} {...props} />;
}

export interface ModalTitleProps extends HTMLAttributes<HTMLHeadingElement> {
  as?: 'h2' | 'h3';
}

export function ModalTitle({ className, as: Heading = 'h2', ...props }: ModalTitleProps) {
  const { titleId } = useModal('ModalTitle');
  return <Heading id={titleId} className={cn('ui-modal__title', className)} {...props} />;
}

export interface ModalDescriptionProps extends HTMLAttributes<HTMLParagraphElement> {}

export function ModalDescription({ className, ...props }: ModalDescriptionProps) {
  const { descriptionId } = useModal('ModalDescription');
  return <p id={descriptionId} className={cn('ui-modal__description', className)} {...props} />;
}

export interface ModalFooterProps extends HTMLAttributes<HTMLDivElement> {}

export function ModalFooter({ className, ...props }: ModalFooterProps) {
  return <div className={cn('ui-modal__footer', className)} {...props} />;
}

export interface ModalCloseProps extends ButtonHTMLAttributes<HTMLButtonElement> {}

export function ModalClose({ className, onClick, children = 'Close', ...props }: ModalCloseProps) {
  const { setOpen } = useModal('ModalClose');
  return (
    <button
      type="button"
      className={cn('ui-button ui-button--outline', className)}
      onClick={(event) => {
        onClick?.(event);
        if (!event.defaultPrevented) setOpen(false);
      }}
      {...props}
    >
      {children}
    </button>
  );
}
