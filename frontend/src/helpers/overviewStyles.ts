export const CARD_BG = "#3f3f46";

export const secondaryButtonClass = [
    "inline-flex items-center gap-2 rounded-[10px] border border-white/15 px-3 text-[13px] font-medium text-neutral-100",
    "hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-700",
].join(" ");

const focusRing = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800";

/** Filled cyan action, one per view or card (36px). */
export const primaryButtonClass = [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] bg-cyan-800 px-4 text-[14px] font-semibold text-white transition-colors",
    "hover:bg-cyan-700 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Outlined action on a card or page surface. */
export const outlineButtonClass = [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] border border-white/15 px-4 text-[14px] font-semibold text-neutral-100 transition-colors",
    "hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Square 32px icon-only button; callers must pass an aria-label. */
export const iconButtonClass = [
    "inline-flex h-8 w-8 items-center justify-center rounded-lg text-neutral-300 transition-colors",
    "hover:bg-white/10 hover:text-neutral-50 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Outlined button inside the blue page toolbar. */
export const toolbarButtonClass = [
    "inline-flex h-9 items-center gap-2 rounded-[10px] border border-white/20 px-3 text-[14px] font-semibold text-white transition-colors",
    "hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-sky-800",
].join(" ");

/** The one primary action in the blue page toolbar: white with cyan text. */
export const toolbarPrimaryButtonClass = [
    "inline-flex h-9 items-center gap-2 rounded-[10px] bg-white px-4 text-[14px] font-semibold text-cyan-800 transition-colors",
    "hover:bg-cyan-50 disabled:cursor-not-allowed disabled:opacity-60",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-sky-800",
].join(" ");

/** Scanner and import colors from the style guide: solid for toggles and markers, tinted for card badges. */
export const SCANNER_COLORS: Record<string, { solid: string; tint: string; marker: string }> = {
    grype: { solid: "bg-purple-700 text-white", tint: "bg-purple-500/20 text-purple-200", marker: "bg-purple-600" },
    osv: { solid: "bg-green-700 text-white", tint: "bg-green-500/15 text-green-300", marker: "bg-green-600" },
    nvd: { solid: "bg-orange-700 text-white", tint: "bg-orange-500/20 text-orange-200", marker: "bg-orange-600" },
    scc: { solid: "bg-sky-700 text-white", tint: "bg-sky-500/20 text-sky-200", marker: "bg-sky-600" },
    sbom: { solid: "bg-cyan-700 text-white", tint: "bg-cyan-500/15 text-cyan-300", marker: "bg-cyan-500" },
};

/** Filled red action, only for deletion. */
export const dangerButtonClass = [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] bg-red-800 px-4 text-[14px] font-semibold text-white transition-colors",
    "hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Red outline for destructive actions that open a confirmation first. */
export const dangerOutlineButtonClass = [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] border border-red-700/70 px-4 text-[14px] font-semibold text-red-200 transition-colors",
    "hover:bg-red-900/40 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Green outline for import and export actions. */
export const importExportButtonClass = [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] border border-emerald-700/70 bg-emerald-950/40 px-4 text-[14px] font-semibold text-emerald-200 transition-colors",
    "hover:bg-emerald-900/50 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Text-only cyan action. */
export const ghostButtonClass = [
    "inline-flex h-9 items-center justify-center gap-2 rounded-[10px] px-3 text-[14px] font-semibold text-sfl-link transition-colors",
    "hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50",
    focusRing,
].join(" ");

/** Text fields: label above, 36px control, error text below in words. */
export const fieldLabelClass = "mb-1.5 block text-[13px] font-medium text-neutral-200";
export const fieldHintClass = "mt-1.5 text-[12px] text-neutral-400";
export const fieldErrorClass = "mt-1.5 text-[13px] text-red-300";
const fieldBase = [
    "w-full rounded-[10px] border border-white/15 bg-zinc-800 px-3 text-[14px] text-neutral-100 placeholder:text-neutral-500 transition-colors",
    "focus:border-sfl-light focus:outline-none focus:ring-2 focus:ring-sfl-light/40",
    "disabled:cursor-not-allowed disabled:opacity-50 aria-[invalid=true]:border-red-500",
].join(" ");
export const inputClass = `h-9 ${fieldBase}`;
export const selectClass = `h-9 pr-8 ${fieldBase}`;
export const textareaClass = `min-h-[80px] py-2 ${fieldBase}`;

/** Underline tabs: tabs switch content. Pair with tabCountClass for counts. */
export const tabListClass = "flex flex-wrap items-end gap-6 border-b border-white/10";
export const tabClass = (active: boolean) => [
    "-mb-px inline-flex items-center gap-2 border-b-2 pb-2.5 pt-1 text-[14px] font-semibold transition-colors",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800 rounded-t",
    active ? "border-sfl-light text-neutral-50" : "border-transparent text-neutral-400 hover:text-neutral-100",
].join(" ");
export const tabCountClass = (active: boolean) =>
    `rounded-full px-2 py-px text-[12px] font-semibold tabular-nums ${active ? "bg-cyan-500/20 text-cyan-200" : "bg-white/10 text-neutral-300"}`;

/** Segmented control: segments switch a view. */
export const segmentGroupClass = "inline-flex items-center gap-1 rounded-[10px] border border-white/15 p-1";
export const segmentClass = (active: boolean) => [
    "inline-flex h-7 items-center gap-1.5 rounded-[7px] px-3 text-[13px] font-semibold transition-colors",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light",
    active ? "bg-cyan-800 text-white" : "text-neutral-300 hover:bg-white/10 hover:text-white",
].join(" ");

/** Choice cards and pills: border, tint and ring when selected. */
export const choiceCardClass = (selected: boolean) => [
    "flex cursor-pointer items-start gap-3 rounded-[12px] border p-4 transition-colors",
    selected ? "border-sfl-light/80 bg-cyan-900/30 ring-1 ring-sfl-light/50" : "border-white/10 bg-white/[0.02] hover:bg-white/[0.05]",
].join(" ");
export const choicePillClass = (selected: boolean) => [
    "inline-flex h-8 cursor-pointer items-center gap-2 rounded-full border px-3 text-[13px] font-medium transition-colors",
    selected ? "border-sfl-light/70 bg-cyan-900/40 text-neutral-50" : "border-white/15 text-neutral-200 hover:bg-white/10",
].join(" ");

/** AI content stays amber until a person approves it. */
export const aiContentClass = "rounded-[12px] border border-amber-600/70 bg-amber-950/40";

/** Dashed empty state: state the fact, then offer the action that fills it. */
export const emptyStateClass = "rounded-[14px] border border-dashed border-white/15 bg-white/[0.02] px-6 py-10 text-center text-[14px] text-neutral-300";
