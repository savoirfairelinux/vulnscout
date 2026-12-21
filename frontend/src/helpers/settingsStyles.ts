// Copyright (C) 2026 Savoir-faire Linux, Inc.
// SPDX-License-Identifier: GPL-3.0-only

/** Settings-only class helpers layered on the shared overviewStyles primitives. */

const focusRing = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-700";

export const settingsNavItemClass = (active: boolean) => [
    "flex w-full items-center gap-3 rounded-[10px] px-3 py-2 text-left text-[14px] font-medium transition-colors",
    active
        ? "bg-cyan-900/70 text-white shadow-[inset_3px_0_0_#56b0c9]"
        : "text-neutral-200 hover:bg-white/[0.06] hover:text-white",
    focusRing,
].join(" ");

export const settingsTreeRowClass = (selected: boolean) => [
    "group flex items-center rounded-[10px] transition-colors",
    selected ? "bg-cyan-900/70 shadow-[inset_3px_0_0_#56b0c9]" : "hover:bg-white/[0.06]",
].join(" ");

export const settingsVariantRowClass = (selected: boolean) => [
    "group mt-0.5 flex items-center rounded-[10px] transition-colors",
    selected
        ? "bg-violet-950/80 text-white shadow-[inset_3px_0_0_#a78bfa]"
        : "text-neutral-300 hover:bg-white/[0.06] hover:text-white",
].join(" ");

export const settingsTreeButtonClass = `rounded-[8px] ${focusRing}`;

export const settingsRenameButtonClass = [
    "mr-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] text-neutral-400 opacity-0 transition-opacity",
    "hover:bg-white/10 hover:text-neutral-50 focus-visible:opacity-100 group-hover:opacity-100",
    focusRing,
].join(" ");

export const settingsDashedButtonClass = [
    "flex w-full items-center gap-2 rounded-[10px] border border-dashed border-white/20 px-3 py-2 text-left text-[13px] italic text-neutral-400 transition-colors",
    "hover:border-sfl-light/70 hover:text-cyan-200",
    focusRing,
].join(" ");

export const settingsCountPillClass = "ml-auto rounded-full bg-white/10 px-2 py-px text-[12px] font-semibold tabular-nums text-neutral-200";

export const settingsOverlineClass = "text-[11px] font-semibold uppercase tracking-[0.12em] text-neutral-400";

/** Inline code chip used for env vars and accepted values inside descriptions. */
export const codeChipClass = "rounded-[6px] bg-zinc-800 px-1.5 py-px font-mono text-[12px] text-neutral-100";

/** Env var name shown next to a field label. */
export const envHintClass = "ml-1.5 font-mono text-[11px] font-normal tracking-wide text-neutral-400";

export const settingsListRowClass = "flex items-center justify-between gap-3 rounded-[10px] border border-white/10 bg-zinc-800/70 px-3 py-2 text-[14px] text-neutral-100";

export const pageTagClass = (tone: "cyan" | "violet") =>
    `rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-[0.08em] ${
        tone === "cyan" ? "bg-cyan-900/70 text-cyan-200" : "bg-violet-900/60 text-violet-200"
    }`;
