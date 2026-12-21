import { useEffect, useId, useRef } from "react";
import type { AnchorHTMLAttributes, ButtonHTMLAttributes, MouseEvent, MutableRefObject, ReactNode } from "react";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { faXmark } from "@fortawesome/free-solid-svg-icons";

type ModalSize = "compact" | "standard" | "large" | "wide" | "fullscreen";

const sizeClasses: Record<ModalSize, string> = {
    compact: "max-w-md",
    standard: "max-w-xl",
    large: "max-w-3xl",
    wide: "max-w-4xl",
    fullscreen: "h-[calc(100vh-2rem)] max-w-[calc(100vw-2rem)]",
};

type ModalButtonVariant = "primary" | "secondary" | "danger";

const buttonVariantClasses: Record<ModalButtonVariant, string> = {
    primary: "bg-cyan-700 text-white hover:bg-cyan-600",
    secondary: "border border-neutral-600 bg-neutral-800 text-neutral-200 hover:bg-neutral-700 hover:text-white",
    danger: "bg-red-700 text-white hover:bg-red-600",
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

// Regions that stay usable beside an open dialog, such as the docked agent chat.
const COMPANION_SELECTOR = "[data-modal-companion]";

// Make everything outside `element` inert, so assistive technologies and the keyboard stay inside the
// dialog. Companion regions are skipped. Returns the elements to restore when the dialog closes.
function inertOutside(element: HTMLElement): HTMLElement[] {
    const changed: HTMLElement[] = [];
    const visit = (node: Element) => {
        if (!(node instanceof HTMLElement) || node.hasAttribute("inert") || node.matches(COMPANION_SELECTOR)) return;
        if (node.querySelector(COMPANION_SELECTOR)) {
            Array.from(node.children).forEach(visit);
            return;
        }
        node.setAttribute("inert", "");
        changed.push(node);
    };
    for (let current: HTMLElement | null = element; current && current !== document.body; current = current.parentElement) {
        for (const sibling of Array.from(current.parentElement?.children ?? [])) {
            if (sibling !== current) visit(sibling);
        }
    }
    return changed;
}

export function ModalActions({ children, align = "end" }: Readonly<{ children: ReactNode; align?: "end" | "between" }>) {
    return <div className={`flex items-center gap-3 ${align === "between" ? "justify-between" : "justify-end"}`}>{children}</div>;
}

export function ModalButton({ variant = "secondary", className = "", type = "button", ...props }: Readonly<ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ModalButtonVariant }>) {
    return (
        <button
            {...props}
            type={type}
            className={`rounded-md px-4 py-2 text-sm font-semibold transition-colors focus:outline-none focus:ring-2 focus:ring-cyan-500 focus:ring-offset-2 focus:ring-offset-neutral-950 disabled:cursor-not-allowed disabled:opacity-50 ${buttonVariantClasses[variant]} ${className}`.trim()}
        />
    );
}

export function ModalLink({ variant = "primary", className = "", ...props }: Readonly<AnchorHTMLAttributes<HTMLAnchorElement> & { variant?: ModalButtonVariant }>) {
    return (
        <a
            {...props}
            className={`rounded-md px-4 py-2 text-center text-sm font-semibold transition-colors focus:outline-none focus:ring-2 focus:ring-cyan-500 focus:ring-offset-2 focus:ring-offset-neutral-950 ${buttonVariantClasses[variant]} ${className}`.trim()}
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
    closeLabel = "Close dialog",
    showCloseButton = true,
    closeDisabled = false,
    className = "",
}: Readonly<ModalHeaderProps>) {
    return (
        <div className={`border-b border-neutral-700 bg-neutral-900 px-5 py-4 ${className}`.trim()}>
            <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="min-w-[10rem] flex-1">
                    <div className="flex items-center gap-2">
                        {icon}
                        <h2 id={titleId} className="text-lg font-semibold text-white">{title}</h2>
                    </div>
                    {subtitle && <div className="mt-1 text-sm text-neutral-400">{subtitle}</div>}
                </div>
                <div className="flex shrink-0 items-center gap-2">
                    {actions}
                    {showCloseButton && <button
                        type="button"
                        onClick={onClose}
                        disabled={closeDisabled}
                        aria-label={closeLabel}
                        className="inline-flex h-8 w-8 items-center justify-center rounded-md text-sm text-neutral-400 transition-colors hover:bg-neutral-700 hover:text-white disabled:cursor-not-allowed disabled:text-neutral-600"
                    >
                        <FontAwesomeIcon icon={faXmark} aria-hidden="true" role="presentation" />
                    </button>}
                </div>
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
    closeLabel = "Close dialog",
    showCloseButton = true,
    closeDisabled = false,
    closeOnEscape = true,
    closeOnBackdrop = true,
    closeOnPanel = false,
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

        const inertElements = panel?.parentElement ? inertOutside(panel.parentElement) : [];

        const handleKeyDown = (event: KeyboardEvent) => {
            if (event.target instanceof Element && event.target.closest(COMPANION_SELECTOR)) return;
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
            for (const element of inertElements) element.removeAttribute("inert");
            unlockBodyScroll();
            previouslyFocusedElement?.focus();
        };
    }, [closeOnEscape, embedded, isOpen]);

    if (!isOpen) return null;

    const handleBackdropMouseDown = (event: MouseEvent<HTMLDivElement>) => {
        if (closeOnBackdrop && event.target === event.currentTarget) onClose();
    };

    return (
        <div
            data-testid={testId}
            data-modal-overlay={embedded ? undefined : true}
            tabIndex={-1}
            className={`${embedded ? "w-full" : "fixed inset-0 z-[100] flex items-center justify-center bg-black/70 p-4"} ${backdropClassName}`.trim()}
            onMouseDown={handleBackdropMouseDown}
        >
            <div
                ref={node => {
                    internalPanelRef.current = node;
                    if (panelRef) panelRef.current = node;
                }}
                tabIndex={panelTabIndex ?? (embedded ? undefined : -1)}
                role={embedded ? undefined : "dialog"}
                aria-modal={embedded ? undefined : true}
                aria-labelledby={embedded ? undefined : resolvedTitleId}
                aria-describedby={descriptionId}
                onMouseDown={event => {
                    if (closeOnPanel && event.target === event.currentTarget) onClose();
                }}
                className={`relative flex max-h-[calc(100vh-2rem)] w-full flex-col overflow-hidden rounded-lg border border-neutral-700 bg-neutral-900 text-neutral-100 shadow-2xl outline-none ${sizeClasses[size]} ${embedded ? compactEmbedded ? "max-w-none" : "max-w-none [&_.text-xs]:!text-base [&_.text-sm]:!text-lg [&_h3]:!text-2xl [&_h4]:!text-xl [&_input]:h-5 [&_input]:w-5" : ""} ${surfaceClassName} ${panelClassName}`.trim()}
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
                <div className={`min-h-0 overflow-y-auto bg-neutral-900 p-5 text-left ${surfaceClassName} ${contentClassName}`.trim()}>{children}</div>
                {footer && <div className={`border-t border-neutral-700 bg-neutral-950/60 px-5 py-4 ${embedded ? compactEmbedded ? "px-6 py-3" : "px-10 py-7 [&_button]:px-6 [&_button]:py-3" : ""} ${surfaceClassName}`.trim()}>{footer}</div>}
            </div>
        </div>
    );
}
