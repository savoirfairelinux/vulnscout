// Shared Tailwind classes for the AI Context page, built on the shared style guide primitives.
import {
    fieldErrorClass,
    fieldHintClass,
    fieldLabelClass,
    importExportButtonClass,
    inputClass,
    outlineButtonClass,
    primaryButtonClass,
    textareaClass,
} from "../../helpers/overviewStyles";

export const FIELD = inputClass;
export const TEXTAREA = `${textareaClass} resize-y`;
export const LABEL = fieldLabelClass;
export const HELP = "text-[12px] text-neutral-400";
export const HINT = fieldHintClass;
export const WARNING = "text-[13px] text-amber-300";
export const ERROR = "text-[13px] text-red-300";
export const FIELD_ERROR = fieldErrorClass;

export const BUTTON_PRIMARY = primaryButtonClass;
export const BUTTON_SECONDARY = `${outlineButtonClass} text-sfl-link`;
export const BUTTON_TRANSFER = importExportButtonClass;
/** Compact outline action inside cards and table headers (32px). */
export const BUTTON_SMALL = `${outlineButtonClass} !h-8 !px-3 !text-[13px] text-sfl-link`;

export const BADGE_BASE = "inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-bold uppercase tracking-[.08em]";
export const BADGE_PROJECT = `${BADGE_BASE} bg-cyan-500/15 text-cyan-300`;
export const BADGE_VARIANT = `${BADGE_BASE} bg-violet-500/20 text-violet-300`;

export const PANEL = "rounded-[14px] border border-white/[0.06] bg-zinc-700 p-6 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)]";
/** Card nested inside the panel: host folders, components, threats, risks. */
export const INNER_CARD = "rounded-[12px] border border-white/10 bg-neutral-800/60 p-4";
export const INNER_CARD_TITLE = "text-[15px] font-semibold text-neutral-50";
export const COUNT_CHIP = "rounded-full bg-white/10 px-2 py-px text-[12px] font-semibold tabular-nums text-neutral-300";

export const TABLE_WRAP = "overflow-x-auto rounded-[10px] border border-white/10";
export const TABLE = "w-full border-collapse text-left text-[13px]";
export const TABLE_HEAD_ROW = "bg-slate-700";
export const TH = "px-3 py-2.5 text-[11px] font-semibold uppercase tracking-[.07em] text-neutral-300 align-bottom whitespace-nowrap";
export const TABLE_ROW = "border-t border-white/[0.06] bg-[#2a2a2e]";
export const CELL = "px-3 py-2.5 align-top";
export const CELL_FIELD = `${inputClass} !h-8 !text-[13px] min-w-[8rem]`;
export const ID_CHIP = "inline-flex items-center rounded-md bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[12.5px] font-semibold text-cyan-300";
export const TABLE_EMPTY = "px-3 py-6 text-center text-[13px] text-neutral-400";
export const REMOVE_TEXT_BUTTON =
    "rounded-md px-1.5 py-1 text-[13px] font-semibold text-red-300 hover:bg-red-900/30 hover:text-red-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light aria-disabled:cursor-not-allowed aria-disabled:opacity-40 aria-disabled:hover:bg-transparent disabled:cursor-not-allowed disabled:opacity-40";

/** Checkbox option row in the Targets and Threats columns; tinted cyan when ticked. */
export const checkOptionClass = (checked: boolean) => [
    "flex cursor-pointer items-start gap-2 rounded-[8px] border px-2.5 py-1.5 text-[13px] leading-snug transition-colors",
    "has-[:disabled]:cursor-not-allowed has-[:disabled]:opacity-60",
    checked ? "border-sfl-light/60 bg-cyan-900/40 text-neutral-50" : "border-white/10 text-neutral-200 hover:bg-white/5",
].join(" ");
export const CHECKBOX = "mt-0.5 h-4 w-4 shrink-0 accent-cyan-600";

const RATING_TONES: Record<string, string> = {
    high: "border-rose-500/60 bg-rose-950/50 text-rose-200",
    medium: "border-amber-500/60 bg-amber-950/40 text-amber-200",
    low: "border-teal-500/60 bg-teal-950/40 text-teal-200",
    none: "border-dashed border-white/25 bg-transparent text-neutral-400",
};
/** Likelihood and impact select, colored by its rating so the table reads at a glance. */
export const ratingSelectClass = (value: string | null) => [
    "h-8 w-full min-w-[7.5rem] rounded-full border pl-3 pr-8 text-[13px] font-semibold transition-colors",
    "focus:outline-none focus:ring-2 focus:ring-sfl-light/40 disabled:cursor-not-allowed disabled:opacity-50 aria-[invalid=true]:border-red-500",
    RATING_TONES[value ?? "none"] ?? RATING_TONES.none,
].join(" ");
