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
