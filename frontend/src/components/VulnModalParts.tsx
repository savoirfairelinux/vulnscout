import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { AlertTriangle, Check, Copy } from "lucide-react";
import ModalShell, { ModalActions, ModalButton } from "./ModalShell";
import { choicePillClass } from "../helpers/overviewStyles";
import { statusTone, vulnCardClass, vulnCardTitleClass, vulnSmallIconButtonClass } from "../helpers/vulnModalStyles";

/** Card on the vulnerability modal surface with an uppercase heading. */
export function VulnCard({ title, count, actions, children, className = "", headingLevel = "h3", titleClassName = "" }: Readonly<{
    title?: ReactNode; count?: number; actions?: ReactNode; children?: ReactNode; className?: string; headingLevel?: "h3" | "h4"; titleClassName?: string;
}>) {
    const Heading = headingLevel;
    return (
        <section className={`${vulnCardClass} ${className}`.trim()}>
            {(title || actions) && (
                <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                    {title && (
                        <Heading className={`${vulnCardTitleClass} ${titleClassName}`.trim()}>
                            {title}
                            {count !== undefined && (
                                <span className="rounded-full bg-white/10 px-2 py-px text-[12px] font-semibold normal-case tracking-normal tabular-nums text-neutral-200">{count}</span>
                            )}
                        </Heading>
                    )}
                    {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
                </div>
            )}
            {children}
        </section>
    );
}

/** Simplified status as a dot plus word pill. */
export function StatusPill({ status, className = "" }: Readonly<{ status: string; className?: string }>) {
    const tone = statusTone(status);
    return (
        <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-[13px] font-semibold leading-5 ${tone.pill} ${className}`.trim()}>
            <span aria-hidden="true" className={`h-2 w-2 rounded-full ${tone.dot}`} />
            {status}
        </span>
    );
}

/** Copy a value to the clipboard and confirm it inline. */
export function CopyIdButton({ value, label }: Readonly<{ value: string; label: string }>) {
    const [copied, setCopied] = useState(false);
    const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
    useEffect(() => () => { if (timer.current) clearTimeout(timer.current); }, []);
    const copy = async () => {
        try {
            await navigator.clipboard.writeText(value);
            setCopied(true);
            if (timer.current) clearTimeout(timer.current);
            timer.current = setTimeout(() => setCopied(false), 2000);
        } catch {
            // Clipboard access can be denied by the browser.
        }
    };
    return (
        <button type="button" onClick={copy} aria-label={label} title={label} className={`${vulnSmallIconButtonClass} border border-white/10 bg-white/5`}>
            {copied ? <Check aria-hidden="true" size={15} className="text-green-400" /> : <Copy aria-hidden="true" size={15} />}
        </button>
    );
}

/** Pill-shaped checkbox (variant / package choice). The native checkbox stays visible. */
export function CheckChip({ checked, disabled, onChange, title, children }: Readonly<{
    checked: boolean; disabled?: boolean; onChange: (checked: boolean) => void; title?: string; children: ReactNode;
}>) {
    return (
        <label
            className={`${choicePillClass(checked)} select-none ${disabled ? "!cursor-not-allowed opacity-40" : ""}`}
            title={title}
        >
            <input
                type="checkbox"
                checked={checked}
                disabled={disabled}
                onChange={event => onChange(event.target.checked)}
                className="h-4 w-4 rounded accent-sfl-light focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
            />
            {children}
        </label>
    );
}

/** Non-destructive confirmation: amber warning, primary confirm. */
export function AdvisoryConfirmModal({ isOpen, title, message, confirmText, cancelText, suspendUnderlyingDialogs = false, onConfirm, onCancel }: Readonly<{
    isOpen: boolean; title: string; message: string; confirmText: string; cancelText: string; suspendUnderlyingDialogs?: boolean;
    onConfirm: () => void; onCancel: () => void;
}>) {
    return (
        <ModalShell
            isOpen={isOpen}
            title={title}
            onClose={onCancel}
            testId="confirmation-modal-backdrop"
            size="compact"
            suspendUnderlyingDialogs={suspendUnderlyingDialogs}
            footer={
                <ModalActions>
                    <ModalButton onClick={onCancel}>{cancelText}</ModalButton>
                    <ModalButton onClick={onConfirm} variant="primary">{confirmText}</ModalButton>
                </ModalActions>
            }
        >
            <p className="flex items-start gap-3 text-[15px] leading-6 text-neutral-200">
                <AlertTriangle aria-hidden="true" size={18} strokeWidth={2} className="mt-[3px] shrink-0 text-amber-400" />
                <span>{message}</span>
            </p>
        </ModalShell>
    );
}
