/**
 * Every operation of one enqueued batch, collapsed into a single queue entry.
 *
 * Scans create one step per scanner and variant, refreshes one per provider.
 * This panel shows the batch's overall progress and expands to its steps.
 */

import { useId, useState } from "react";
import type { ReactNode } from "react";
import { Ban, Check, ChevronRight, Layers, X } from "lucide-react";
import type { Operation } from "../types/operation";
import { isActive, percentOf } from "../types/operation";
import { runStatus } from "../helpers/operationRuns";

type Props = {
    steps: readonly Operation[];
    renderStep: (step: Operation) => ReactNode;
    onDismiss: () => void;
    onCancel?: () => void;
};

const STATUS_TEXT: Record<string, string> = {
    queued: "queued",
    running: "in progress",
    error: "failed",
    cancelled: "cancelled",
    done: "complete",
};

const BAR_CLASS: Record<string, string> = {
    done: "bg-emerald-400",
    error: "bg-red-500",
};

function runTitle(steps: readonly Operation[]): string {
    const label = steps.some(step => step.kind === "scan") ? "Scan run" : "Vulnerability data refresh";
    const variants = [...new Set(steps.flatMap(step => step.scope?.variant_name ? [step.scope.variant_name] : []))];
    if (variants.length === 0) return label;
    return `${label} – ${variants.length === 1 ? variants[0] : `${variants.length} variants`}`;
}

export default function OperationRunPanel({ steps, renderStep, onDismiss, onCancel }: Readonly<Props>) {
    const [isOpen, setIsOpen] = useState(false);
    const contentId = useId();
    const status = runStatus(steps);
    const active = steps.some(isActive);
    const finished = steps.filter(step => !isActive(step)).length;
    const current = steps.find(step => step.status === "running");
    const pct = status === "done"
        ? 100
        : Math.round(((finished + (current ? percentOf(current) / 100 : 0)) / steps.length) * 100);
    const title = runTitle(steps);
    const currentLabel = current
        ? `${current.label}${current.scope?.variant_name ? ` – ${current.scope.variant_name}` : ""}: ${current.progress.message}`
        : "";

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
                    <Layers aria-hidden="true" size={16} className="shrink-0 text-cyan-300" />
                    <span className="text-[14px] font-semibold text-neutral-50">
                        {title} {STATUS_TEXT[status]} ({finished} of {steps.length} steps)
                    </span>
                    {status === "done" && (
                        <Check size={15} strokeWidth={2.5} className="shrink-0 text-green-400" aria-label="Complete" role="img" />
                    )}
                    <span className="ml-auto truncate text-[12px] text-neutral-400">
                        {currentLabel}{active && ` (${pct}%)`}
                    </span>
                </button>
                {active && onCancel && (
                    <button
                        type="button"
                        onClick={onCancel}
                        title="Cancel"
                        aria-label={`Cancel ${title}`}
                        className="inline-flex h-7 w-7 items-center justify-center rounded-md text-neutral-400 transition-colors hover:bg-white/10 hover:text-red-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                    >
                        <Ban aria-hidden="true" size={15} />
                    </button>
                )}
                {!active && (
                    <button
                        type="button"
                        onClick={onDismiss}
                        title="Close"
                        aria-label={`Close ${title}`}
                        className="inline-flex h-7 w-7 items-center justify-center rounded-md text-neutral-400 transition-colors hover:bg-white/10 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                    >
                        <X aria-hidden="true" size={16} />
                    </button>
                )}
            </div>
            <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-white/10">
                <div
                    className={`h-full transition-all duration-500 ease-out ${BAR_CLASS[status] ?? "bg-cyan-400"}`}
                    style={{ width: `${pct}%` }}
                />
            </div>
            {isOpen && (
                <div id={contentId} className="mt-3 space-y-2 pl-4">
                    {steps.map(step => <div key={step.op_id}>{renderStep(step)}</div>)}
                </div>
            )}
        </section>
    );
}
