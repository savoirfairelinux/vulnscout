import type { ReactNode } from "react";
import { Check } from "lucide-react";

/** Blue page toolbar: title on the left, filters next to it, actions pushed right. */
export function PageToolbar({ title, children, actions }: Readonly<{ title: ReactNode; children?: ReactNode; actions?: ReactNode }>) {
    return (
        <header className="flex w-full flex-wrap items-center gap-3 rounded-[14px] border border-sky-700/60 bg-sky-800 px-4 py-3 text-white">
            <h1 className="mr-2 text-[20px] font-bold leading-tight">{title}</h1>
            {children}
            {actions && <div className="ml-auto flex min-w-0 flex-wrap items-center gap-2">{actions}</div>}
        </header>
    );
}

/** Toolbar toggle: outlined when off, filled with a check when on. */
export function ToolbarToggle({ pressed, onClick, icon, children, title, activeClassName = "border-transparent bg-emerald-700 hover:bg-emerald-600" }: Readonly<{
    pressed: boolean; onClick: () => void; icon?: ReactNode; children: ReactNode; title?: string; activeClassName?: string;
}>) {
    return (
        <button
            type="button"
            aria-pressed={pressed}
            title={title}
            onClick={onClick}
            className={[
                "inline-flex h-9 items-center gap-2 rounded-[10px] border px-3 text-[14px] font-semibold text-white transition-colors",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-sky-800",
                pressed ? activeClassName : "border-white/20 hover:bg-white/10",
            ].join(" ")}
        >
            {icon}
            {children}
            {pressed && <Check aria-hidden="true" size={15} strokeWidth={2.25} />}
        </button>
    );
}

export type BadgeTone = "neutral" | "cyan" | "green" | "amber" | "rose" | "gray";

const BADGE_TONES: Record<BadgeTone, string> = {
    neutral: "rounded-md bg-white/10 text-neutral-200 font-medium",
    gray: "rounded-full bg-white/10 text-neutral-200 font-semibold",
    cyan: "rounded-full bg-cyan-500/15 text-cyan-300 font-semibold",
    green: "rounded-full bg-emerald-500/15 text-emerald-300 font-semibold",
    amber: "rounded-full bg-amber-500/15 text-amber-300 font-semibold",
    rose: "rounded-full bg-rose-500/15 text-rose-300 font-semibold",
};

/** Small label. Pass `dot` for status badges (style guide: dot plus word). `className` overrides the tone colors. */
export function Badge({ tone = "neutral", dot, className, children }: Readonly<{ tone?: BadgeTone; dot?: string; className?: string; children: ReactNode }>) {
    return (
        <span className={["inline-flex items-center gap-1.5 whitespace-nowrap px-2.5 py-0.5 text-[13px] leading-5", className ?? BADGE_TONES[tone], className ? "rounded-full font-semibold" : ""].join(" ")}>
            {dot && <span aria-hidden="true" className={`h-2 w-2 rounded-full ${dot}`} />}
            {children}
        </span>
    );
}

/** Uppercase section label used above stat rows ("SCAN RESULT"). Rendered as a heading at the given level. */
export function Overline({ children, as: Tag = "h3", className = "" }: Readonly<{ children: ReactNode; as?: "h3" | "h4" | "p"; className?: string }>) {
    return <Tag className={`text-[11px] font-semibold uppercase tracking-[0.12em] text-neutral-400 ${className}`}>{children}</Tag>;
}

/** Big number with its label underneath. */
export function StatBlock({ value, label }: Readonly<{ value?: number; label: string }>) {
    return (
        <div className="min-w-0">
            <div className="text-[26px] font-bold leading-tight tracking-tight text-neutral-50 tabular-nums">{value?.toLocaleString() ?? "—"}</div>
            <div className="text-[13px] text-neutral-300">{label}</div>
        </div>
    );
}

export function StatRow({ children }: Readonly<{ children: ReactNode }>) {
    return <div className="mt-2 flex flex-wrap gap-x-12 gap-y-3">{children}</div>;
}

/** Card for one history entry (scan, refresh run). */
export function HistoryCard({ children, selected = false, className = "", label }: Readonly<{ children: ReactNode; selected?: boolean; className?: string; label?: string }>) {
    return (
        <article
            aria-label={label}
            className={[
                "relative rounded-[14px] border bg-zinc-700 p-5 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)]",
                selected ? "border-sfl-light ring-1 ring-sfl-light" : "border-white/[0.06]",
                className,
            ].join(" ")}
        >
            {children}
        </article>
    );
}

/** Vertical timeline rail with a marker centred on each card. */
export function TimelineItem({ marker, first, last, children }: Readonly<{ marker: ReactNode; first: boolean; last: boolean; children: ReactNode }>) {
    return (
        <li className="relative flex items-stretch">
            <div aria-hidden="true" className="relative w-10 shrink-0">
                <div className="absolute left-1/2 w-0.5 -translate-x-1/2 bg-cyan-700" style={{ top: first ? "2.25rem" : 0, bottom: last ? "calc(100% - 2.25rem)" : 0 }} />
                <div className="absolute left-1/2 top-9 -translate-x-1/2 -translate-y-1/2">{marker}</div>
            </div>
            <div className="min-w-0 flex-1 pb-4 pl-3">{children}</div>
        </li>
    );
}

/** Settings and AI context card: icon tile, h2 title, optional description and header actions. */
export function SectionCard({ icon, title, description, actions, children, className = "", headingLevel = "h2" }: Readonly<{
    icon?: ReactNode; title: ReactNode; description?: ReactNode; actions?: ReactNode; children?: ReactNode; className?: string; headingLevel?: "h2" | "h3";
}>) {
    const Heading = headingLevel;
    return (
        <section className={`rounded-[14px] border border-white/[0.06] bg-zinc-700 p-5 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)] ${className}`.trim()}>
            <div className="flex flex-wrap items-start gap-3">
                {icon && <div aria-hidden="true" className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-cyan-900/70 text-cyan-200">{icon}</div>}
                <div className="min-w-0 flex-1">
                    <Heading className="text-[15px] font-semibold leading-6 text-neutral-50">{title}</Heading>
                    {description && <p className="mt-0.5 text-[13px] text-neutral-300">{description}</p>}
                </div>
                {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
            </div>
            {children && <div className="mt-4">{children}</div>}
        </section>
    );
}
