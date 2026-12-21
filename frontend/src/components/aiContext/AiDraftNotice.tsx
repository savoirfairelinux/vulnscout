import type { AiDraftConflict } from "../../handlers/context";
import { Bot, Loader2, TriangleAlert } from "lucide-react";
import { aiContentClass } from "../../helpers/overviewStyles";
import { BUTTON_SMALL } from "./styles";

export type AiDraftNoticeState =
    | { kind: 'drafting'; fileName: string; onCancel?: () => void }
    | { kind: 'loaded'; source: string; summary: string; rebased: boolean; renumbered: Record<string, string> }
    | { kind: 'pending'; source: string }
    | { kind: 'conflict'; source: string; conflicts: AiDraftConflict[] };

const MAX_CONFLICTS = 10;
const BOX = "flex flex-wrap items-start gap-3 px-4 py-3 text-[14px] leading-relaxed";
const INFO = `${BOX} rounded-[12px] border border-cyan-600/60 bg-cyan-950/40 text-cyan-50`;
// AI content stays amber until a person saves it.
const WARN = `${BOX} ${aiContentClass} text-amber-50`;
const ICON = "mt-0.5 h-4 w-4 shrink-0";

/** Where the variant's AI draft stands: being drafted, loaded for review, waiting, or in conflict. */
export default function AiDraftNotice({ notice, onDiscard, busy }: Readonly<{
    notice: AiDraftNoticeState; onDiscard: () => void; busy: boolean;
}>) {
    if (notice.kind === 'drafting') {
        return (
            <div role="status" className={INFO}>
                <Loader2 aria-hidden="true" className={`${ICON} animate-spin text-cyan-300`} />
                <p className="flex-1">AI is drafting from {notice.fileName}… Editing is paused until the draft is ready.</p>
                {notice.onCancel && <button type="button" className={BUTTON_SMALL} onClick={notice.onCancel}>Cancel</button>}
            </div>
        );
    }
    const discard = <button type="button" className={`${BUTTON_SMALL} !text-amber-100`} onClick={onDiscard} disabled={busy}>Discard AI draft</button>;
    if (notice.kind === 'pending') {
        return (
            <div role="status" className={WARN}>
                <Bot aria-hidden="true" className={`${ICON} text-amber-300`} />
                <p className="flex-1">The agent prepared a draft from {notice.source}. Save or discard your edits to review it.</p>
                {discard}
            </div>
        );
    }
    if (notice.kind === 'conflict') {
        const hidden = notice.conflicts.length - MAX_CONFLICTS;
        return (
            <div role="alert" className={WARN}>
                <TriangleAlert aria-hidden="true" className={`${ICON} text-amber-300`} />
                <div className="flex-1 space-y-1">
                    <p>The AI draft from {notice.source} conflicts with changes saved since it was made, so it was not loaded.</p>
                    <ul className="list-disc pl-5">
                        {notice.conflicts.slice(0, MAX_CONFLICTS).map((c, i) => <li key={`${c.path}-${i}`}>{c.path}: {c.reason}</li>)}
                    </ul>
                    {hidden > 0 && <p>…and {hidden} more.</p>}
                </div>
                {discard}
            </div>
        );
    }
    const renumbered = Object.entries(notice.renumbered).map(([from, to]) => `${from} → ${to}`).join(', ');
    return (
        <div role="status" className={WARN}>
            <Bot aria-hidden="true" className={`${ICON} text-amber-300`} />
            <div className="flex-1 space-y-1">
                <p>Unsaved AI draft from {notice.source}: {notice.summary}. Review every tab, then Save changes to accept or Discard AI draft to reject.</p>
                {notice.rebased && (
                    <p className="text-[13px] text-amber-100/80">
                        The context was saved after the draft was made; the draft was merged onto it{renumbered ? ` and renumbered ${renumbered}` : ''}.
                    </p>
                )}
            </div>
            {discard}
        </div>
    );
}
