import type { ReactNode } from "react";
import { ArrowRight } from "lucide-react";
import { secondaryButtonClass } from "../helpers/overviewStyles";

type CardProps = {
    title: ReactNode;
    subtitle?: ReactNode;
    aside?: ReactNode;
    className?: string;
    children: ReactNode;
};

/** Refreshed card: zinc-700 surface, 14px radius, header with title and optional right-hand aside. */
export function OverviewCard({ title, subtitle, aside, className = "", children }: Readonly<CardProps>) {
    return (
        <section className={`flex min-w-0 flex-col rounded-[14px] border border-white/[0.06] bg-zinc-700 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)] ${className}`}>
            <header className="flex flex-wrap items-start justify-between gap-3 px-5 pt-5">
                <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                    <h2 className="text-[15px] font-semibold leading-snug text-neutral-50">{title}</h2>
                    {subtitle && <p className="mt-0.5 text-[13px] text-neutral-400">{subtitle}</p>}
                </div>
                {aside && <div className="shrink-0 text-[13px] text-neutral-400">{aside}</div>}
            </header>
            {children}
        </section>
    );
}

export type LegendEntry = {
    label: string;
    value: number;
    color: string;
    onSelect?: () => void;
};

/** Legend grid (as many columns as fit): dot, label and right-aligned count. Entries are buttons when they filter. */
export function LegendGrid({ entries, label }: Readonly<{ entries: LegendEntry[]; label: string }>) {
    return (
        <ul aria-label={label} className="grid grid-cols-[repeat(auto-fill,minmax(8.5rem,1fr))] gap-x-4 gap-y-1 text-[13px]">
            {entries.map(entry => {
                const content = (
                    <>
                        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: entry.color }} />
                        <span className="truncate text-neutral-200">{entry.label}</span>
                        <span className="ml-auto tabular-nums text-neutral-300">{entry.value}</span>
                    </>
                );
                return (
                    <li key={entry.label}>
                        {entry.onSelect ? (
                            <button
                                type="button"
                                onClick={entry.onSelect}
                                title={`Show ${entry.label.toLowerCase()} vulnerabilities`}
                                className="-mx-1.5 flex w-[calc(100%+0.75rem)] items-center gap-2 rounded-md px-1.5 py-0.5 text-left hover:bg-white/5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                            >
                                {content}
                            </button>
                        ) : (
                            <span className="flex items-center gap-2 py-0.5">{content}</span>
                        )}
                    </li>
                );
            })}
        </ul>
    );
}

/** Donut wrapper: the chart fills the square and the headline sits in the hole. */
export function DonutFrame({ value, caption, title, children }: Readonly<{ value: string; caption: string; title?: string; children: ReactNode }>) {
    return (
        <div className="relative aspect-square w-[150px] 2xl:w-[170px]" title={title}>
            <div className="absolute inset-0">{children}</div>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center" aria-hidden="true">
                <span className="text-[32px] font-bold leading-none tracking-tight text-neutral-50 tabular-nums">{value}</span>
                <span className="mt-1.5 text-[11px] font-medium uppercase tracking-[0.14em] text-neutral-300">{caption}</span>
            </div>
        </div>
    );
}

export function SeeAllButton({ onClick, label }: Readonly<{ onClick: () => void; label: string }>) {
    return (
        <button type="button" onClick={onClick} aria-label={label} className={`${secondaryButtonClass} h-9`}>
            See all
            <ArrowRight aria-hidden="true" size={15} strokeWidth={2} />
        </button>
    );
}
