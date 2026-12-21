/** Page-level card used by the Export wizard and the custom reports manager. */
export const exportCardClass = "rounded-[14px] border border-white/[0.06] bg-zinc-700 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)]";

/** Heading of the active wizard step; focused programmatically after navigation. */
export const stepHeadingClass = "text-[17px] font-semibold leading-6 text-neutral-50 outline-none";
export const stepDescriptionClass = "mt-1 text-[14px] text-neutral-300";

/** Compact text action inside a step ("Select all", "Clear visible"). */
export const linkActionClass = [
    "inline-flex h-8 items-center rounded-lg px-2.5 text-[13px] font-semibold text-sfl-link transition-colors",
    "hover:bg-white/10 hover:text-white disabled:cursor-not-allowed disabled:opacity-50",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light",
].join(" ");

export const checkboxClass = "h-4 w-4 shrink-0 cursor-pointer accent-sfl-light disabled:cursor-not-allowed";

/** Tinted file-type badge colors for template and asset lists. */
const EXTENSION_TONES: Record<string, string> = {
    adoc: "bg-cyan-500/15 text-cyan-200",
    asciidoc: "bg-cyan-500/15 text-cyan-200",
    j2: "bg-indigo-500/20 text-indigo-200",
    jinja: "bg-indigo-500/20 text-indigo-200",
    jinja2: "bg-indigo-500/20 text-indigo-200",
    csv: "bg-emerald-500/15 text-emerald-300",
    json: "bg-emerald-500/15 text-emerald-300",
    xml: "bg-emerald-500/15 text-emerald-300",
    html: "bg-sky-500/15 text-sky-200",
    htm: "bg-sky-500/15 text-sky-200",
    md: "bg-sky-500/15 text-sky-200",
    markdown: "bg-sky-500/15 text-sky-200",
    png: "bg-amber-500/15 text-amber-200",
    jpg: "bg-amber-500/15 text-amber-200",
    jpeg: "bg-amber-500/15 text-amber-200",
    gif: "bg-amber-500/15 text-amber-200",
    webp: "bg-amber-500/15 text-amber-200",
};

export const extensionBadgeClass = (extension: string) =>
    `inline-flex h-7 min-w-[3.5rem] shrink-0 items-center justify-center rounded-md px-2 font-mono text-[12px] font-semibold uppercase ${EXTENSION_TONES[extension.toLowerCase()] ?? "bg-white/10 text-neutral-200"}`;

export const fileExtension = (fileName: string) => fileName.includes(".") ? fileName.split(".").pop() ?? "" : "";
