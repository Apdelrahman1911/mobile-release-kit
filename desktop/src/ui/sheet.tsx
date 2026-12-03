import {
  Modal,
  ModalClose,
  ModalContent,
  ModalDescription,
  ModalFooter,
  ModalHeader,
  ModalTitle,
  ModalTrigger,
  type ModalContentProps,
  type ModalProps,
} from './modal.tsx';

export type SheetProps = Omit<ModalProps, 'variant'>;

export function Sheet({ children, ...props }: SheetProps) {
  return (
    <Modal variant="sheet" {...props}>
      {children}
    </Modal>
  );
}

export const SheetTrigger = ModalTrigger;
export const SheetClose = ModalClose;
export const SheetHeader = ModalHeader;
export const SheetTitle = ModalTitle;
export const SheetDescription = ModalDescription;
export const SheetFooter = ModalFooter;

export type SheetContentProps = ModalContentProps;

export function SheetContent({ children, side = 'right', ...props }: SheetContentProps) {
  return (
    <ModalContent side={side} {...props}>
      {children}
    </ModalContent>
  );
}
