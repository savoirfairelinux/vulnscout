/** Vulnerability modal: slate surface (gray-700) with darker cards, per the wireframe. */
export const vulnCardClass = "rounded-[14px] border border-white/[0.06] bg-[#2a3243] p-5 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)]";

/** Uppercase card title ("LINKS", "ASSESSMENT HISTORY"). */
export const vulnCardTitleClass = "flex items-center gap-2 text-[13px] font-semibold uppercase tracking-[0.1em] text-neutral-200";

/** Field labels in the details card. */
export const vulnDetailLabelClass = "text-[14px] text-neutral-400";

/** Bordered table shell that bleeds to the card edges. */
export const vulnTableClass = "w-full border-collapse text-left text-[14px]";
export const vulnTableHeadRowClass = "bg-slate-700/70 text-[11px] uppercase tracking-[.07em] text-neutral-300";
export const vulnTableRowClass = "border-t border-white/[0.06] align-top";

const focusRing = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-gray-700";

/** Outlined 36px button on the modal surface. */
export const vulnOutlineButtonClass = [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] border border-white/15 px-3 text-[14px] font-semibold text-neutral-100 transition-colors",
    "hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Agent action: cyan outline. */
export const vulnAgentButtonClass = [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] border border-cyan-500/70 px-3 text-[14px] font-semibold text-cyan-200 transition-colors",
    "hover:bg-cyan-900/40 disabled:cursor-not-allowed disabled:border-neutral-600 disabled:text-neutral-400 disabled:hover:bg-transparent",
    focusRing,
].join(" ");

/** Edit mode toggle: filled blue. */
export const vulnEditButtonClass = (active: boolean) => [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] px-4 text-[14px] font-semibold text-white transition-colors",
    "disabled:cursor-not-allowed disabled:opacity-50",
    active ? "bg-blue-700 hover:bg-blue-800" : "bg-blue-600 hover:bg-blue-500",
    focusRing,
].join(" ");

/** Square 36px outlined icon button (pager, shortcuts, docs). Callers pass an aria-label. */
export const vulnIconButtonClass = [
    "inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] border border-white/15 text-neutral-200 transition-colors",
    "hover:bg-white/10 hover:text-neutral-50 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent",
    focusRing,
].join(" ");

/** Small icon button inside a card (copy, edit, delete). */
export const vulnSmallIconButtonClass = [
    "inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-neutral-300 transition-colors",
    "hover:bg-white/10 hover:text-neutral-50 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Filled 32px buttons on the AI suggestion card. */
export const aiApproveButtonClass = `inline-flex h-8 items-center justify-center rounded-[10px] bg-green-600 px-3 text-[13px] font-semibold text-white transition-colors hover:bg-green-500 disabled:cursor-not-allowed disabled:opacity-60 ${focusRing}`;
export const aiEditButtonClass = `inline-flex h-8 items-center justify-center rounded-[10px] bg-slate-600 px-3 text-[13px] font-semibold text-white transition-colors hover:bg-slate-500 disabled:cursor-not-allowed disabled:opacity-60 ${focusRing}`;
export const aiRejectButtonClass = `inline-flex h-8 items-center justify-center rounded-[10px] bg-red-600 px-3 text-[13px] font-semibold text-white transition-colors hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-60 ${focusRing}`;

/** Neutral chip: package · variant targets, sources. */
export const vulnChipClass = "inline-flex items-center gap-1.5 rounded-md bg-white/10 px-2 py-0.5 text-[13px] font-medium text-neutral-200";

const STATUS_TONES: Record<string, { pill: string; dot: string }> = {
    "exploitable": { pill: "bg-red-500/15 text-red-200", dot: "bg-red-500" },
    "affected": { pill: "bg-red-500/15 text-red-200", dot: "bg-red-500" },
    "pending assessment": { pill: "bg-orange-500/15 text-orange-200", dot: "bg-orange-500" },
    "not affected": { pill: "bg-teal-500/15 text-teal-200", dot: "bg-teal-400" },
    "fixed": { pill: "bg-green-500/15 text-green-300", dot: "bg-green-500" },
};
const UNKNOWN_STATUS_TONE = { pill: "bg-white/10 text-neutral-300", dot: "bg-neutral-400" };

/** Status pill colors (dot plus word), keyed by the simplified status. */
export const statusTone = (status: string | undefined | null) =>
    STATUS_TONES[(status ?? "").trim().toLowerCase()] ?? UNKNOWN_STATUS_TONE;

/** Timeline marker color for an assessment row. */
export const statusMarkerClass = (status: string | undefined | null) => statusTone(status).dot;

/** Origin badge tones for assessment history. */
export const originBadgeClass = (origin: string): string => {
    switch (origin) {
        case "custom": return "bg-white/10 text-neutral-200";
        case "sbom": return "bg-cyan-500/15 text-cyan-300";
        case "scc": return "bg-sky-500/20 text-sky-200";
        case "grype": return "bg-purple-500/20 text-purple-200";
        case "yocto_cve_check": return "bg-teal-500/15 text-teal-200";
        case "nvd":
        case "nvd_cpe": return "bg-orange-500/20 text-orange-200";
        case "osv": return "bg-green-500/15 text-green-300";
        default: return "bg-white/10 text-neutral-300";
    }
};

/** Card-scoped form controls: darker fill so they read on the slate cards. */
const vulnFieldBase = [
    "w-full rounded-[10px] border border-white/15 bg-[#1e2533] px-3 text-[14px] text-neutral-100 placeholder:text-neutral-500 transition-colors",
    "focus:border-sfl-light focus:outline-none focus:ring-2 focus:ring-sfl-light/40",
    "disabled:cursor-not-allowed disabled:opacity-50 aria-[invalid=true]:border-red-500",
].join(" ");
export const vulnSelectClass = `h-9 pr-8 ${vulnFieldBase}`;
export const vulnTextareaClass = `min-h-[80px] resize-y whitespace-pre-wrap py-2 ${vulnFieldBase}`;

/** Inline validation or save error inside an editor. */
export const vulnInlineErrorClass = "mt-3 rounded-[10px] border border-red-700/70 bg-red-950/40 px-3 py-2 text-[13px] text-red-200";

/** Amber notice row for the "outdated packages" toggle. */
export const vulnOutdatedToggleClass = "mt-4 flex cursor-pointer select-none items-center gap-3 text-[14px] text-neutral-200";

/**
 * Lays the ModalShell title and subtitle (copy button, severity, status) out on one row.
 * Targets panel > header > row > title/actions group > title column, since ModalShell stacks them by default.
 */
export const VULN_HEADER_ROW_CLASS = [
    "[&>div:first-child>div:first-child>div:first-child>div:first-child]:flex",
    "[&>div:first-child>div:first-child>div:first-child>div:first-child]:flex-wrap",
    "[&>div:first-child>div:first-child>div:first-child>div:first-child]:items-center",
    "[&>div:first-child>div:first-child>div:first-child>div:first-child]:gap-x-3",
    "[&>div:first-child>div:first-child>div:first-child>div:first-child]:gap-y-2",
    "[&>div:first-child>div:first-child>div:first-child>div:first-child>div:last-child]:!mt-0",
    "[&>div:first-child>div:first-child>div:first-child>div:first-child>div:last-child]:flex",
    "[&>div:first-child>div:first-child>div:first-child>div:first-child>div:last-child]:items-center",
    "[&>div:first-child>div:first-child>div:first-child>div:first-child>div:last-child]:gap-2",
].join(" ");
