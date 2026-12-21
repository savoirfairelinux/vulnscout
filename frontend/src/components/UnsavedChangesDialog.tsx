import { useEffect, useId, useRef } from "react";
import { outlineButtonClass, primaryButtonClass } from "../helpers/overviewStyles";

type Props = {
    label: string;
    onSave: () => void;
    onDiscard: () => void;
    onCancel: () => void;
};

/** Save / Discard / Cancel prompt shown before leaving an item with unsaved edits. */
function UnsavedChangesDialog({ label, onSave, onDiscard, onCancel }: Readonly<Props>) {
    const titleId = useId();
    const textId = useId();
    const panelRef = useRef<HTMLDivElement>(null);
    const saveRef = useRef<HTMLButtonElement>(null);
    const onCancelRef = useRef(onCancel);
    onCancelRef.current = onCancel;

    useEffect(() => {
        const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        saveRef.current?.focus();
        const handleKeyDown = (event: KeyboardEvent) => {
            if (event.key === "Escape") {
                event.stopPropagation();
                onCancelRef.current();
                return;
            }
            if (event.key !== "Tab" || !panelRef.current) return;
            const buttons = Array.from(panelRef.current.querySelectorAll<HTMLElement>("button"));
            const first = buttons[0];
            const last = buttons[buttons.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault();
                first.focus();
            }
        };
        // Capture phase, so Escape does not also reach popovers listening on document.
        document.addEventListener("keydown", handleKeyDown, true);
        return () => {
            document.removeEventListener("keydown", handleKeyDown, true);
            trigger?.focus();
        };
    }, []);

    return (
        <div className="fixed inset-0 z-[10000] flex items-center justify-center bg-black/70 p-4">
            <div
                ref={panelRef}
                role="alertdialog"
                aria-modal="true"
                aria-labelledby={titleId}
                aria-describedby={textId}
                className="w-full max-w-md overflow-hidden rounded-[16px] border border-white/10 bg-neutral-900 text-neutral-100 shadow-[0_24px_64px_-16px_rgba(0,0,0,0.7)]"
            >
                <div className="px-6 py-5">
                    <h2 id={titleId} className="text-[17px] font-semibold text-neutral-50">Unsaved changes</h2>
                    <p id={textId} className="mt-2 text-[14px] text-neutral-300">You have unsaved changes in {label}.</p>
                </div>
                <div className="flex justify-end gap-3 border-t border-white/10 bg-neutral-950 px-6 py-4">
                    <button ref={saveRef} type="button" className={primaryButtonClass} onClick={onSave}>Save</button>
                    <button type="button" className={outlineButtonClass} onClick={onDiscard}>Discard</button>
                    <button type="button" className={outlineButtonClass} onClick={onCancel}>Cancel</button>
                </div>
            </div>
        </div>
    );
}

export default UnsavedChangesDialog;
