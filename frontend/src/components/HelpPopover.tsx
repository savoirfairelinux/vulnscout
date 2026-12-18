import { useCallback, useId, useRef, useState } from "react";
import type { ReactNode } from "react";
import { CircleHelp } from "lucide-react";
import useDismissablePopover from "../hooks/useDismissablePopover";
import PopoverSurface from "./PopoverSurface";

type Props = {
    ariaLabel: string;
    children: ReactNode;
    heading?: ReactNode;
    title?: string;
    open?: boolean;
    onOpenChange?: (open: boolean) => void;
    className?: string;
    buttonClassName?: string;
    surfaceClassName?: string;
    role?: "dialog" | "tooltip";
};

export default function HelpPopover({
    ariaLabel,
    children,
    heading,
    title,
    open: controlledOpen,
    onOpenChange,
    className = "",
    buttonClassName = "",
    surfaceClassName = "",
    role = "dialog",
}: Readonly<Props>) {
    const [internalOpen, setInternalOpen] = useState(false);
    const rootRef = useRef<HTMLDivElement>(null);
    const panelId = useId();
    const open = controlledOpen ?? internalOpen;
    const setOpen = useCallback((nextOpen: boolean) => {
        if (controlledOpen === undefined) setInternalOpen(nextOpen);
        onOpenChange?.(nextOpen);
    }, [controlledOpen, onOpenChange]);
    const dismiss = useCallback(() => setOpen(false), [setOpen]);

    useDismissablePopover(open, rootRef, dismiss);

    return (
        <div ref={rootRef} className={`relative ${className}`.trim()}>
            <button
                type="button"
                aria-label={ariaLabel}
                aria-expanded={open}
                aria-controls={open ? panelId : undefined}
                aria-describedby={open && role === "tooltip" ? panelId : undefined}
                title={title ?? ariaLabel}
                className={`inline-flex items-center justify-center rounded-full text-neutral-300 transition-colors hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light ${buttonClassName}`.trim()}
                onClick={() => setOpen(!open)}
            >
                <CircleHelp aria-hidden="true" size={16} strokeWidth={2} />
            </button>
            {open && (
                <PopoverSurface id={panelId} role={role} className={surfaceClassName}>
                    {heading && <h3 className="mb-2 text-[14px] font-semibold text-neutral-50">{heading}</h3>}
                    {children}
                </PopoverSurface>
            )}
        </div>
    );
}