const focusRing = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800";

/** Status pill colours (dot plus word) for the simplified assessment statuses. */
const STATUS_TONES: Record<string, { pill: string; dot: string }> = {
    "not affected": { pill: "bg-teal-500/15 text-teal-200", dot: "bg-teal-400" },
    fixed: { pill: "bg-emerald-500/15 text-emerald-300", dot: "bg-emerald-400" },
    exploitable: { pill: "bg-red-500/20 text-orange-200", dot: "bg-orange-500" },
    affected: { pill: "bg-red-500/20 text-orange-200", dot: "bg-orange-500" },
    "pending assessment": { pill: "bg-orange-500/15 text-orange-200", dot: "bg-orange-400" },
};
const FALLBACK_TONE = { pill: "bg-white/10 text-neutral-200", dot: "bg-neutral-400" };

export const statusTone = (status: string) => STATUS_TONES[status.toLowerCase()] ?? FALLBACK_TONE;

/** Row and header checkboxes inside the review tables. */
export const reviewCheckboxClass = `h-4 w-4 cursor-pointer rounded accent-cyan-600 disabled:cursor-not-allowed ${focusRing}`;

/** Dashed outline used for "Reset Filters", matching the SBOM page. */
export const resetFiltersButtonClass = `inline-flex h-9 items-center rounded-[10px] border border-dashed border-white/25 px-3 text-[14px] font-medium text-neutral-100 transition-colors hover:bg-white/10 ${focusRing}`;

/** Native select styled like the refreshed filter buttons; highlighted while it filters. */
export const filterSelectClass = (active: boolean) => [
    "h-9 cursor-pointer rounded-[10px] border bg-neutral-800 pl-3 pr-8 text-[14px] font-medium text-neutral-100 transition-colors hover:bg-white/10",
    focusRing,
    active ? "border-sfl-light" : "border-white/15",
].join(" ");

/** Cyan monospace vulnerability id that opens the details modal. */
export const vulnIdCellClass = `flex h-full w-full cursor-pointer items-center px-4 py-[14px] font-mono text-[13px] text-sfl-link transition-colors hover:bg-white/[0.04] hover:underline ${focusRing}`;

/** Muted placeholder for empty cells. */
export const emptyCellClass = "text-neutral-500";

/** Small text buttons used for row actions in the AI Assessments table (Approve / Edit / Reject). */
const rowActionBase = `inline-flex h-8 items-center justify-center rounded-lg px-3 text-[13px] font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${focusRing}`;
export const rowApproveButtonClass = `${rowActionBase} bg-green-700 text-white hover:bg-green-600`;
export const rowEditButtonClass = `${rowActionBase} border border-white/15 text-neutral-100 hover:bg-white/10`;
export const rowRejectButtonClass = `${rowActionBase} bg-red-800 text-white hover:bg-red-700`;
