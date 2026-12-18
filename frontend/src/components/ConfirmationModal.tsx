import type { ReactNode } from "react";
import { AlertTriangle } from "lucide-react";
import ModalShell, { ModalActions, ModalButton } from "./ModalShell";

type Props = {
    isOpen: boolean;
    title?: string;
    message: string;
    confirmText?: string;
    cancelText?: string;
    showTitleIcon?: boolean;
    suspendUnderlyingDialogs?: boolean;
    children?: ReactNode;
    onConfirm: () => void;
    onCancel: () => void;
};

function ConfirmationModal({
    isOpen,
    title = "Confirm Action",
    message,
    confirmText = "Yes",
    cancelText = "No",
    showTitleIcon = false,
    suspendUnderlyingDialogs = false,
    children,
    onConfirm,
    onCancel
}: Readonly<Props>) {
    return (
        <ModalShell
            isOpen={isOpen}
            title={showTitleIcon ? <><AlertTriangle aria-hidden="true" size={18} strokeWidth={2} className="mr-2 text-amber-400" />{title}</> : title}
            onClose={onCancel}
            testId="confirmation-modal-backdrop"
            size="compact"
            suspendUnderlyingDialogs={suspendUnderlyingDialogs}
            footer={
                <ModalActions>
                    <ModalButton onClick={onCancel}>{cancelText}</ModalButton>
                    <ModalButton onClick={onConfirm} variant="danger">{confirmText}</ModalButton>
                </ModalActions>
            }
        >
            {children ?? (
                <p className="flex items-start gap-3 text-[15px] leading-6 text-neutral-200">
                    <AlertTriangle aria-hidden="true" size={18} strokeWidth={2} className="mt-[3px] shrink-0 text-red-400" />
                    <span>{message}</span>
                </p>
            )}
        </ModalShell>
    );
}

export default ConfirmationModal;
