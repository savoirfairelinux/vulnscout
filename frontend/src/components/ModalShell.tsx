import { useEffect, useId, useRef } from "react";
import type { AnchorHTMLAttributes, ButtonHTMLAttributes, MouseEvent, MutableRefObject, ReactNode } from "react";
import { X } from "lucide-react";

type ModalSize = "compact" | "standard" | "large" | "wide" | "fullscreen";

const sizeClasses: Record<ModalSize, string> = {
    compact: "max-w-[448px]",
    standard: "max-w-[576px]",
    large: "max-w-[768px]",
    wide: "max-w-[896px]",
    fullscreen: "h-[calc(100vh-2rem)] max-w-[calc(100vw-2rem)]",
};

type ModalButtonVariant = "primary" | "secondary" | "danger";

const buttonVariantClasses: Record<ModalButtonVariant, string> = {
    primary: "bg-cyan-800 text-white hover:bg-cyan-700",
    secondary: "border border-white/15 bg-transparent text-neutral-100 hover:bg-white/10",
    danger: "bg-red-800 text-white hover:bg-red-700",
};

let bodyScrollLockCount = 0;
let originalBodyOverflow = "";

function lockBodyScroll() {
    if (bodyScrollLockCount === 0) originalBodyOverflow = document.body.style.overflow;
    bodyScrollLockCount += 1;
    document.body.style.overflow = "hidden";
}

function unlockBodyScroll() {
    bodyScrollLockCount = Math.max(0, bodyScrollLockCount - 1);
    if (bodyScrollLockCount === 0) document.body.style.overflow = originalBodyOverflow;
}

export function ModalActions({ children, align = "end" }: Readonly<{ children: ReactNode; align?: "end" | "between" }>) {
    return <div className={`flex items-center gap-3 ${align === "between" ? "justify-between" : "justify-end"}`}>{children}</div>;
}

export function ModalButton({ variant = "secondary", className = "", type = "button", ...props }: Readonly<ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ModalButtonVariant }>) {
    return (
        <button
            {...props}
            type={type}
            className={`inline-flex h-9 items-center justify-center gap-2 rounded-[10px] px-4 text-[14px] font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-950 disabled:cursor-not-allowed disabled:opacity-50 ${buttonVariantClasses[variant]} ${className}`.trim()}
        />
    );
}

export function ModalLink({ variant = "primary", className = "", ...props }: Readonly<AnchorHTMLAttributes<HTMLAnchorElement> & { variant?: ModalButtonVariant }>) {
    return (
        <a
            {...props}
            className={`inline-flex h-9 items-center justify-center gap-2 rounded-[10px] px-4 text-center text-[14px] font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-950 ${buttonVariantClasses[variant]} ${className}`.trim()}
        />
    );
}

export type ModalHeaderProps = {
    title: ReactNode;
    titleId: string;
    onClose: () => void;
    children?: ReactNode;
    subtitle?: ReactNode;
    icon?: ReactNode;
    actions?: ReactNode;
    closeLabel?: string;
    showCloseButton?: boolean;
    closeDisabled?: boolean;
    className?: string;
};

export function ModalHeader({
    title,
    titleId,
    onClose,
    children,
    subtitle,
    icon,
    actions,
    closeLabel = "Close modal",
    showCloseButton = true,
    closeDisabled = false,
    className = "",
}: Readonly<ModalHeaderProps>) {
    return (
        <div className={`border-b border-white/10 bg-neutral-900 px-6 py-4 ${className}`.trim()}>
            {/* The close button sits outside the wrapping title/actions group so it stays visible on narrow screens. */}
            <div className="flex items-start gap-4 md:items-center">
                <div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-4">
                    <div className="min-w-[10rem] flex-1">
                        <div className="flex items-center gap-2">
                            {icon}
                            <h2 id={titleId} className="flex min-w-0 items-center text-[17px] font-semibold leading-6 text-neutral-50">{title}</h2>
                        </div>
                        {subtitle && <div className="mt-1 text-[13px] text-neutral-400">{subtitle}</div>}
                    </div>
                    {actions && <div className="flex min-w-0 flex-wrap items-center gap-2">{actions}</div>}
                </div>
                {showCloseButton && <button
                    type="button"
                    onClick={onClose}
                    disabled={closeDisabled}
                    aria-label={closeLabel}
                    className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-neutral-400 transition-colors hover:bg-white/10 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light disabled:cursor-not-allowed disabled:text-neutral-600"
                >
                    <X aria-hidden="true" size={18} strokeWidth={2} />
                </button>}
            </div>
            {children}
        </div>
    );
}

export type ModalShellProps = {
    isOpen: boolean;
    title: ReactNode;
    children: ReactNode;
    onClose: () => void;
    subtitle?: ReactNode;
    icon?: ReactNode;
    headerActions?: ReactNode;
    headerContent?: ReactNode;
    footer?: ReactNode;
    size?: ModalSize;
    closeLabel?: string;
    showCloseButton?: boolean;
    closeDisabled?: boolean;
    closeOnEscape?: boolean;
    closeOnBackdrop?: boolean;
    closeOnPanel?: boolean;
    suspendUnderlyingDialogs?: boolean;
    embedded?: boolean;
    compactEmbedded?: boolean;
    testId?: string;
    titleId?: string;
    descriptionId?: string;
    contentClassName?: string;
    backdropClassName?: string;
    panelClassName?: string;
    surfaceClassName?: string;
    panelRef?: MutableRefObject<HTMLDivElement | null>;
    panelTabIndex?: number;
};

export default function ModalShell({
    isOpen,
    title,
    children,
    onClose,
    subtitle,
    icon,
    headerActions,
    headerContent,
    footer,
    size = "standard",
    closeLabel = "Close modal",
    showCloseButton = true,
    closeDisabled = false,
    closeOnEscape = true,
    closeOnBackdrop = true,
    closeOnPanel = false,
    suspendUnderlyingDialogs = false,
    embedded = false,
    compactEmbedded = false,
    testId = "modal-backdrop",
    titleId,
    descriptionId,
    contentClassName = "",
    backdropClassName = "",
    panelClassName = "",
    surfaceClassName = "",
    panelRef,
    panelTabIndex,
}: Readonly<ModalShellProps>) {
    const generatedTitleId = useId();
    const resolvedTitleId = titleId ?? generatedTitleId;
    const internalPanelRef = useRef<HTMLDivElement | null>(null) as MutableRefObject<HTMLDivElement | null>;
    const onCloseRef = useRef(onClose);
    onCloseRef.current = onClose;

    useEffect(() => {
        if (!isOpen || embedded) return;

        const previouslyFocusedElement = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        const panel = internalPanelRef.current;
        lockBodyScroll();
        panel?.focus();

        const suspendedOverlays: HTMLElement[] = [];
        if (suspendUnderlyingDialogs && panel) {
            for (const overlay of document.querySelectorAll<HTMLElement>('[data-modal-overlay]')) {
                if (overlay === panel.parentElement) break;
                if (overlay.contains(panel) || overlay.hasAttribute("inert")) continue;
                overlay.setAttribute("inert", "");
                suspendedOverlays.push(overlay);
            }
        }

        const handleKeyDown = (event: KeyboardEvent) => {
            const openModalPanels = document.querySelectorAll('[role="dialog"][aria-modal="true"]');
            if (openModalPanels[openModalPanels.length - 1] !== panel) return;
            if (event.key === "Escape" && closeOnEscape) {
                onCloseRef.current();
                return;
            }
            if (event.key !== "Tab" || !panel) return;

            const focusableElements = Array.from(panel.querySelectorAll<HTMLElement>(
                'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
            )).filter(element => !element.hasAttribute("hidden"));
            if (focusableElements.length === 0) {
                event.preventDefault();
                panel.focus();
                return;
            }

            const firstElement = focusableElements[0];
            const lastElement = focusableElements[focusableElements.length - 1];
            const activeElement = document.activeElement;
            const focusAtBoundary = activeElement === panel || !panel.contains(activeElement);
            if (event.shiftKey && (focusAtBoundary || activeElement === firstElement)) {
                event.preventDefault();
                lastElement.focus();
            } else if (!event.shiftKey && (focusAtBoundary || activeElement === lastElement)) {
                event.preventDefault();
                firstElement.focus();
            }
        };

        document.addEventListener("keydown", handleKeyDown);
        return () => {
            document.removeEventListener("keydown", handleKeyDown);
            for (const overlay of suspendedOverlays) overlay.removeAttribute("inert");
            unlockBodyScroll();
            previouslyFocusedElement?.focus();
        };
    }, [closeOnEscape, embedded, isOpen, suspendUnderlyingDialogs]);

    if (!isOpen) return null;

    const handleBackdropMouseDown = (event: MouseEvent<HTMLDivElement>) => {
        if (closeOnBackdrop && event.target === event.currentTarget) onClose();
    };

    return (
        <div
            data-testid={testId}
            data-modal-overlay={embedded ? undefined : true}
            tabIndex={-1}
            className={`${embedded ? "w-full" : "fixed inset-0 z-[100] !m-0 flex items-center justify-center bg-black/70 p-4 backdrop-blur-[1px]"} ${backdropClassName}`.trim()}
            onMouseDown={handleBackdropMouseDown}
        >
            <div
                ref={node => {
                    internalPanelRef.current = node;
                    if (panelRef) panelRef.current = node;
                }}
                tabIndex={panelTabIndex ?? (embedded ? undefined : -1)}
                role={embedded ? "region" : "dialog"}
                aria-modal={embedded ? undefined : true}
                aria-labelledby={resolvedTitleId}
                aria-describedby={descriptionId}
                onMouseDown={event => {
                    if (closeOnPanel && event.target === event.currentTarget) onClose();
                }}
                className={`relative flex max-h-[calc(100vh-2rem)] w-full flex-col overflow-hidden rounded-[16px] border border-white/10 bg-neutral-900 text-neutral-100 shadow-[0_24px_64px_-16px_rgba(0,0,0,0.7)] outline-none ${sizeClasses[size]} ${embedded ? compactEmbedded ? "max-w-none" : "max-w-none [&_.text-xs]:!text-base [&_.text-sm]:!text-lg [&_h3]:!text-2xl [&_h4]:!text-xl [&_input]:h-5 [&_input]:w-5" : ""} ${surfaceClassName} ${panelClassName}`.trim()}
            >
                <ModalHeader
                    title={title}
                    titleId={resolvedTitleId}
                    onClose={onClose}
                    subtitle={subtitle}
                    icon={icon}
                    actions={headerActions}
                    closeLabel={closeLabel}
                    showCloseButton={showCloseButton}
                    closeDisabled={closeDisabled}
                    className={`${embedded ? compactEmbedded ? "px-6 py-4" : "px-10 py-8" : ""} ${surfaceClassName}`.trim()}
                >
                    {headerContent}
                </ModalHeader>
                <div className={`min-h-0 overflow-y-auto bg-neutral-900 px-6 py-5 text-left ${surfaceClassName} ${contentClassName}`.trim()}>{children}</div>
                {footer && <footer className={`border-t border-white/10 bg-neutral-950 px-6 py-4 ${embedded ? compactEmbedded ? "px-6 py-3" : "px-10 py-7 [&_button]:px-6 [&_button]:py-3" : ""} ${surfaceClassName}`.trim()}>{footer}</footer>}
            </div>
        </div>
    );
}
