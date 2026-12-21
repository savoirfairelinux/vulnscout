/** Dialog body styles shared by the scan, refresh, dependency, file and operation dialogs. */

/** Inner panel on the neutral-900 dialog surface. */
export const dialogPanelClass = "rounded-[12px] border border-white/10 bg-white/[0.03]";

/** Dialog body section heading (h3) and its supporting sentence. */
export const dialogHeadingClass = "text-[15px] font-semibold text-neutral-50";
export const dialogTextClass = "mt-1 text-[13px] text-neutral-400";

/** Native checkbox and radio inputs. */
export const checkClass = "h-4 w-4 shrink-0 accent-cyan-500 disabled:cursor-not-allowed disabled:opacity-40";

/** Small cyan text action such as Select all / Collapse all. */
export const linkButtonClass = [
    "rounded text-[13px] font-semibold text-sfl-link transition-colors hover:text-cyan-200",
    "disabled:cursor-default disabled:text-neutral-500",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light",
].join(" ");

/** Compact outlined button for rows, toolbars and pagers inside a dialog (32px). */
export const smallOutlineButtonClass = [
    "inline-flex h-8 items-center justify-center gap-1.5 rounded-[8px] border border-white/15 px-3 text-[13px] font-semibold text-neutral-100 transition-colors",
    "hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light",
].join(" ");

/** Compact filter field inside a dialog (32px). */
export const smallInputClass = [
    "h-8 rounded-[8px] border border-white/15 bg-zinc-800 px-3 text-[13px] text-neutral-100 placeholder:text-neutral-500",
    "focus:border-sfl-light focus:outline-none focus:ring-2 focus:ring-sfl-light/40",
].join(" ");

/** Data tables inside dialogs: slate head, zinc rows, mono IDs. */
export const dialogTableWrapClass = "overflow-auto rounded-[12px] border border-white/10 bg-zinc-800/70";
export const dialogTableClass = "w-full text-left text-[13px] text-neutral-200";
export const dialogTheadClass = "sticky top-0 z-[1] bg-slate-700 text-[11px] uppercase tracking-[.07em] text-neutral-200";
export const dialogThClass = "px-4 py-2.5 font-semibold";
export const dialogRowClass = "border-t border-white/[0.06] hover:bg-white/[0.04]";
export const dialogTdClass = "px-4 py-2.5";

/** Neutral chip for scanner/source names and mono tokens. */
export const chipClass = "inline-flex items-center rounded-md bg-white/10 px-2 py-0.5 text-[12px] font-medium text-neutral-200";
export const monoChipClass = "inline-flex items-center rounded-md bg-white/10 px-2 py-0.5 font-mono text-[12px] text-neutral-100";

/** Count bubble that follows a heading or label. */
export const countBubbleClass = "rounded-full bg-white/10 px-2 py-px text-[12px] font-semibold tabular-nums text-neutral-200";

/** Status pill with a leading dot (see statusDotClass). */
export const statusPillClass = (tone: "green" | "amber" | "red" | "cyan" | "neutral") => [
    "inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[12px] font-semibold",
    {
        green: "bg-emerald-500/15 text-emerald-300",
        amber: "bg-amber-500/15 text-amber-300",
        red: "bg-red-500/15 text-red-300",
        cyan: "bg-cyan-500/15 text-cyan-200",
        neutral: "bg-white/10 text-neutral-200",
    }[tone],
].join(" ");
export const statusDotClass = (tone: "green" | "amber" | "red" | "cyan" | "neutral") => `h-1.5 w-1.5 rounded-full ${{
    green: "bg-emerald-400",
    amber: "bg-amber-400",
    red: "bg-red-400",
    cyan: "bg-cyan-400",
    neutral: "bg-neutral-400",
}[tone]}`;

/** Collapsible details summary inside dialog panels. */
export const detailsSummaryClass = "cursor-pointer text-[14px] font-semibold text-neutral-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light rounded";
