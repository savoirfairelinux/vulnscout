import type { ReactNode } from "react";
import { AlertTriangle, Check, XCircle } from "lucide-react";

const noticeTones = {
    error: { className: "border-red-700/60 bg-red-800", Icon: XCircle },
    warning: { className: "border-amber-700/60 bg-amber-800", Icon: AlertTriangle },
};

/** MessageBanner look without the dismiss button, for wizard states that must stay visible. */
export function Notice({ tone, children, action }: Readonly<{ tone: keyof typeof noticeTones; children: ReactNode; action?: ReactNode }>) {
    const { className, Icon } = noticeTones[tone];
    return (
        <div role="alert" className={`mt-4 flex flex-wrap items-center gap-3 rounded-[14px] border px-4 py-3 text-white shadow-[0_8px_24px_-12px_rgba(0,0,0,0.5)] ${className}`}>
            <Icon aria-hidden="true" size={18} strokeWidth={2} className="shrink-0" />
            <p className="min-w-0 flex-1 text-[14px] font-medium leading-5">{children}</p>
            {action}
        </div>
    );
}

/** Round selection mark shown in the corner of a choice card. */
export function RadioMark({ checked }: Readonly<{ checked: boolean }>) {
    return checked
        ? <span aria-hidden="true" className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-sfl-light text-neutral-900"><Check size={14} strokeWidth={3} /></span>
        : <span aria-hidden="true" className="h-6 w-6 shrink-0 rounded-full border-2 border-white/25" />;
}

type StepItem = { key: string; label: string; detail?: string };

/** Horizontal stepper for the in-page wizard (stacked on phones): done steps get a check, the current one is filled. */
export function StepTrack({ steps, current }: Readonly<{ steps: StepItem[]; current: number }>) {
    return (
        <ol className="flex flex-col gap-y-3 sm:flex-row sm:flex-wrap sm:items-center sm:gap-x-4">
            {steps.map((step, index) => {
                const done = index < current;
                const active = index === current;
                return (
                    <li key={step.key} aria-current={active ? "step" : undefined} className="flex min-w-0 items-center gap-4">
                        <span className="flex min-w-0 items-center gap-3">
                            <span aria-hidden="true" className={[
                                "flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-[13px] font-semibold",
                                done ? "bg-cyan-900/70 text-sfl-light"
                                    : active ? "bg-cyan-800 text-white ring-2 ring-sfl-light/50"
                                        : "border border-white/25 text-neutral-400",
                            ].join(" ")}>
                                {done ? <Check size={15} strokeWidth={3} /> : index + 1}
                            </span>
                            <span className={`text-[14px] ${active ? "font-semibold text-neutral-50" : done ? "text-neutral-200" : "text-neutral-400"}`}>
                                {step.label}
                                {done && <span className="sr-only"> (completed)</span>}
                            </span>
                            {done && step.detail && <span className="max-w-[16rem] truncate text-[14px] text-neutral-400" title={step.detail}>· {step.detail}</span>}
                        </span>
                        {index < steps.length - 1 && <span aria-hidden="true" className={`hidden h-0.5 w-12 rounded-full sm:block ${done ? "bg-sfl-light" : "bg-white/15"}`} />}
                    </li>
                );
            })}
        </ol>
    );
}

/** Compact numbered step list for the dialog header. */
export function StepList({ steps, current }: Readonly<{ steps: StepItem[]; current: number }>) {
    return (
        <ol className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-[13px] font-semibold">
            {steps.map((step, index) => (
                <li key={step.key} aria-current={index === current ? "step" : undefined} className={index <= current ? "text-sfl-link" : "text-neutral-400"}>
                    <span aria-hidden="true" className="mr-1">{index + 1}.</span>{step.label}
                </li>
            ))}
        </ol>
    );
}
