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

export type DialogProps = Omit<ModalProps, 'variant'>;

export function Dialog({ children, ...props }: DialogProps) {
  return (
    <Modal variant="dialog" {...props}>
      {children}
    </Modal>
  );
}

export const DialogTrigger = ModalTrigger;
export const DialogClose = ModalClose;
export const DialogHeader = ModalHeader;
export const DialogTitle = ModalTitle;
export const DialogDescription = ModalDescription;
export const DialogFooter = ModalFooter;

export type DialogContentProps = Omit<ModalContentProps, 'side' | 'size'> & {
  size?: ModalContentProps['size'];
};

export function DialogContent({ children, ...props }: DialogContentProps) {
  return <ModalContent {...props}>{children}</ModalContent>;
}
