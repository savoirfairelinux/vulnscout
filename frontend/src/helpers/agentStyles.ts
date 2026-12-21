import { selectClass } from './overviewStyles';

const panelFocus = 'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-[#121214]';

/** Agent panel surface, darker than the page so the chat reads as its own column. */
export const agentPanelBg = 'bg-[#121214]';

/** 32px icon-only button in the agent panel; callers pass an aria-label. */
export const agentIconButtonClass = [
    'inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-neutral-300 transition-colors',
    'hover:bg-white/10 hover:text-neutral-50 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent',
    panelFocus,
].join(' ');

/** Compact select for the model, context and thinking rows. */
export const agentSelectClass = `${selectClass.replace('h-9 ', 'h-8 ')} min-w-0 truncate text-[13px] ${panelFocus}`;

/** Small outlined action inside the panel (Back, Remove, Stop). */
export const agentOutlineButtonClass = [
    'inline-flex h-8 shrink-0 items-center justify-center gap-1.5 rounded-[10px] border border-white/15 px-3 text-[13px] font-semibold text-neutral-100 transition-colors',
    'hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-40',
    panelFocus,
].join(' ');

/** Small filled cyan action inside the panel. */
export const agentPrimaryButtonClass = [
    'inline-flex h-8 shrink-0 items-center justify-center gap-1.5 rounded-[10px] bg-cyan-800 px-3 text-[13px] font-semibold text-white transition-colors',
    'hover:bg-cyan-700 disabled:cursor-not-allowed disabled:opacity-50',
    panelFocus,
].join(' ');

/** Outlined cyan chip under the scope line ("Help fill this tab", "Assess vulnerability"). */
export const agentChipButtonClass = [
    'inline-flex h-8 items-center gap-2 rounded-[10px] border border-white/15 px-3 text-[13px] font-semibold text-sfl-link transition-colors',
    'hover:border-sfl-light/60 hover:bg-white/5 disabled:cursor-not-allowed disabled:opacity-50',
    panelFocus,
].join(' ');

/** Text-only cyan link-style action. */
export const agentLinkButtonClass = `inline-flex items-center gap-1.5 rounded text-[13px] font-semibold text-sfl-link hover:underline disabled:opacity-50 ${panelFocus}`;

/** Bubble of a message the user sent. */
export const agentUserBubbleClass = 'max-w-[90%] whitespace-pre-wrap break-words rounded-[14px] bg-neutral-800 px-4 py-3 text-[14px] leading-6 text-neutral-100 [overflow-wrap:anywhere]';

/** Amber notice (queue paused, failure elsewhere, failed request). */
export const agentWarningClass = 'rounded-[12px] border border-amber-600/60 bg-amber-950/40 text-amber-200';

/** Red notice with retry and dismiss actions. */
export const agentErrorClass = 'rounded-[12px] border border-red-700/60 bg-red-950/50 text-red-200';
