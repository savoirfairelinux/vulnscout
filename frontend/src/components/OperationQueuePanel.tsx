/**
 * One operation in the queue: collapsible card with progress bar and logs.
 *
 * Consumes the shared `Operation` shape, so scans, refreshes, uploads and
 * exports all render through this single component.
 */

import { useEffect, useId, useRef, useState } from "react";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { Ban, Check, ChevronRight, Download, X } from "lucide-react";
import type { IconDefinition } from "@fortawesome/free-solid-svg-icons";
import type { Operation } from "../types/operation";
import { isActive, percentOf } from "../types/operation";

type ColorScheme = {
    border: string;
    headerBg: string;
    iconText: string;
    titleText: string;
    subtitleText: string;
    bar: string;
};

type Props = {
    operation: Operation;
    icon: IconDefinition;
    colors: ColorScheme;
    /** e.g. " (variant 2 of 3)" — the caller knows the batch grouping. */
    positionLabel?: string;
    /** Omitted for the steps of a run, which is dismissed as a whole. */
    onDismiss?: () => void;
    onCancel?: () => void;
    onDownload?: () => void;
};

export default function OperationQueuePanel({
    operation, icon, colors, positionLabel = "", onDismiss, onCancel, onDownload,
}: Readonly<Props>) {
    const { status, label, scope, progress, logs } = operation;
    const pct = percentOf(operation);
    const hasProgressContent = logs.length > 0 || progress.total > 0 || progress.current > 0;
    const isActivelyRunning = status === "running" && hasProgressContent;
    const expandsForStatus = isActivelyRunning || status === "error";
    const [isOpen, setIsOpen] = useState(expandsForStatus);
    const contentId = useId();
    const title = scope?.variant_name ?? label;

    const logBoxRef = useRef<HTMLDivElement>(null);
    useEffect(() => {
        setIsOpen(expandsForStatus);
    }, [expandsForStatus]);

    useEffect(() => {
        const el = logBoxRef.current;
        if (el) el.scrollTop = el.scrollHeight;
    }, [logs.length]);

    let statusText: string;
    if (status === "queued" || (status === "running" && !isActivelyRunning)) statusText = "queued";
    else if (isActivelyRunning) statusText = "in progress";
    else if (status === "error") statusText = "failed";
    else if (status === "cancelled") statusText = "cancelled";
    else statusText = "complete";

    return (
        <section className="rounded-[14px] border border-white/[0.06] bg-white/[0.04] p-4">
            <div className="flex items-center gap-2">
                <button
                    type="button"
                    onClick={() => setIsOpen(open => !open)}
                    aria-expanded={isOpen}
                    aria-controls={contentId}
                    className="flex min-w-0 flex-1 items-center gap-2.5 rounded-md text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                >
                    <ChevronRight aria-hidden="true" size={15}
                        className={`shrink-0 text-neutral-400 transition-transform ${isOpen ? "rotate-90" : ""}`}
                    />
                    <FontAwesomeIcon icon={icon} className={`shrink-0 ${colors.iconText}`} />
                    <span
                        className="min-w-0 truncate text-[14px] font-semibold text-neutral-50"
                        title={`${label} – ${title} ${statusText}${positionLabel}`}
                    >
                        {label} – {title} {statusText}{positionLabel}
                    </span>
                    {status === "done" && (
                        <Check size={15} strokeWidth={2.5} className="shrink-0 text-green-400" aria-label="Complete" role="img" />
                    )}
                    <span className="ml-auto truncate text-[12px] text-neutral-400">
                        {progress.message ?? ""}
                        {progress.total > 0 && ` (${pct}%)`}
                    </span>
                </button>
                {isActive(operation) && onCancel && (
                    <button
                        type="button"
                        onClick={onCancel}
                        title="Cancel"
                        aria-label={`Cancel ${label} – ${title}`}
                        className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-neutral-400 transition-colors hover:bg-white/10 hover:text-red-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                    >
                        <Ban aria-hidden="true" size={15} />
                    </button>
                )}
                {status === "done" && onDownload && (
                    <button type="button" onClick={onDownload} title="Download export" aria-label={`Download ${label}`}
                        className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-neutral-400 transition-colors hover:bg-white/10 hover:text-cyan-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light">
                        <Download aria-hidden="true" size={15} />
                    </button>
                )}
                {!isActive(operation) && onDismiss && (
                    <button
                        type="button"
                        onClick={onDismiss}
                        title="Close"
                        className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-neutral-400 transition-colors hover:bg-white/10 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                    >
                        <X aria-hidden="true" size={16} />
                    </button>
                )}
            </div>

            {isOpen && (
                <div id={contentId} className="mt-3 space-y-3">
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/10">
                        {!isActivelyRunning && status !== "done" && status !== "error" && status !== "cancelled" ? (
                            <div className="h-full w-full animate-pulse bg-white/20" />
                        ) : (
                            <div
                                className={[
                                    "h-full transition-all duration-500 ease-out",
                                    status === "done" ? "bg-emerald-400" : status === "error" ? "bg-red-500" : "bg-cyan-400",
                                ].join(" ")}
                                style={{ width: `${pct}%` }}
                            />
                        )}
                    </div>

                    <div
                        ref={logBoxRef}
                        className="max-h-52 space-y-0.5 overflow-y-auto rounded-[10px] border border-white/[0.06] bg-black/70 px-3 py-2.5 font-mono text-[12px] text-neutral-300"
                    >
                        {logs.map((line, i) => {
                            let tone = "";
                            if (line.includes("ERROR")) tone = "text-red-400";
                            else if (line.startsWith("✓")) tone = "text-green-400 font-semibold";
                            return <div key={i} className={tone}>{line}</div>;
                        })}
                    </div>
                </div>
            )}
        </section>
    );
}
