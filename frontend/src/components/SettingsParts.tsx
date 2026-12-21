// Copyright (C) 2026 Savoir-faire Linux, Inc.
// SPDX-License-Identifier: GPL-3.0-only

import type { ReactNode } from "react";

/**
 * Settings card: same look as HistoryWidgets' SectionCard, plus a heading id
 * (kept for the section's aria-labelledby), aria-busy and a danger tone.
 */
export function SettingsCard({
    icon, title, headingId, description, actions, children, className = "", tone = "default", iconTone, busy, disabled,
}: Readonly<{
    icon?: ReactNode;
    title: ReactNode;
    headingId?: string;
    description?: ReactNode;
    actions?: ReactNode;
    children?: ReactNode;
    className?: string;
    tone?: "default" | "danger";
    iconTone?: "cyan" | "red";
    busy?: boolean;
    disabled?: boolean;
}>) {
    const danger = tone === "danger";
    const redIcon = (iconTone ?? (danger ? "red" : "cyan")) === "red";
    return (
        <section
            aria-labelledby={headingId}
            aria-busy={busy}
            aria-disabled={disabled}
            className={[
                "rounded-[14px] border bg-zinc-700 p-5 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)]",
                danger ? "border-red-500/40" : "border-white/[0.06]",
                className,
            ].join(" ").trim()}
        >
            <div className="flex flex-wrap items-center gap-3">
                {icon && (
                    <div
                        aria-hidden="true"
                        className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] ${redIcon ? "bg-red-950/70 text-red-300" : "bg-cyan-900/70 text-cyan-200"}`}
                    >
                        {icon}
                    </div>
                )}
                <div className="min-w-0 flex-1">
                    <h2 id={headingId} className={`text-[15px] font-semibold leading-6 ${danger ? "text-red-200" : "text-neutral-50"}`}>{title}</h2>
                    {description && <p className="mt-0.5 text-[13px] text-neutral-300">{description}</p>}
                </div>
                {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
            </div>
            {children && <div className="mt-4">{children}</div>}
        </section>
    );
}

/** Numbered step title used by the Transfer form. */
export function StepHeading({ step, children }: Readonly<{ step: number; children: ReactNode }>) {
    return (
        <div className="mb-3 flex items-center gap-2.5 text-[14px] font-semibold text-neutral-100">
            <span aria-hidden="true" className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-cyan-900/70 text-[12px] font-bold text-cyan-200">
                {step}
            </span>
            {children}
        </div>
    );
}
