import { Folder, Lock } from "lucide-react";

export type SidebarSelection = { kind: 'project' } | { kind: 'variant'; id: string };

type Props = {
    projectName: string;
    variants: { id: string; name: string }[];
    inScopeIds: string[];
    selected: SidebarSelection | null;
    onSelect: (selection: SidebarSelection) => void;
};

const HINT_ID = "ai-context-scope-hint";
const ITEM = [
    "flex w-full items-center gap-2.5 rounded-[10px] border-l-2 px-3 py-2 text-left text-[14px] transition-colors",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light",
].join(" ");
const ITEM_CURRENT = "border-sfl-light bg-cyan-900/50 font-semibold text-white";
const ITEM_IDLE = "border-transparent text-neutral-200 hover:bg-white/5";

function ContextSidebar({ projectName, variants, inScopeIds, selected, onSelect }: Readonly<Props>) {
    const projectSelected = selected?.kind === 'project';
    const hasLocked = variants.some(v => !inScopeIds.includes(v.id));

    return (
        <nav aria-label="AI context items"
            className="w-64 shrink-0 self-start rounded-[14px] border border-white/[0.06] bg-zinc-700 p-3 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)]">
            <p className="truncate px-3 pb-2 pt-1 text-[11px] font-semibold uppercase tracking-[.1em] text-neutral-400">{projectName}</p>
            <button
                type="button"
                aria-current={projectSelected ? 'true' : undefined}
                onClick={() => onSelect({ kind: 'project' })}
                className={`${ITEM} ${projectSelected ? ITEM_CURRENT : ITEM_IDLE}`}
            >
                <Folder aria-hidden="true" className="h-4 w-4 shrink-0 text-neutral-400" />
                Project description
            </button>
            <div className="mb-1.5 mt-5 flex items-baseline justify-between px-3">
                <h2 className="text-[11px] font-semibold uppercase tracking-[.1em] text-neutral-400">Variants</h2>
                <span className="text-[12px] text-neutral-400">{inScopeIds.length} of {variants.length} in scope</span>
            </div>
            <ul className="space-y-0.5">
                {variants.map(variant => {
                    const locked = !inScopeIds.includes(variant.id);
                    const current = selected?.kind === 'variant' && selected.id === variant.id;
                    let tone = ITEM_IDLE;
                    if (locked) tone = 'border-transparent cursor-not-allowed text-neutral-500';
                    else if (current) tone = ITEM_CURRENT;
                    return (
                        <li key={variant.id}>
                            <button
                                type="button"
                                aria-current={current ? 'true' : undefined}
                                aria-disabled={locked ? 'true' : undefined}
                                aria-describedby={locked ? HINT_ID : undefined}
                                onClick={() => { if (!locked) onSelect({ kind: 'variant', id: variant.id }); }}
                                className={`${ITEM} ${tone}`}
                            >
                                <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${current
                                    ? 'bg-violet-400'
                                    : 'border border-neutral-500'}`} />
                                <span className="truncate">{variant.name}</span>
                                {locked && <Lock aria-hidden="true" className="ml-auto h-3.5 w-3.5 shrink-0" />}
                            </button>
                        </li>
                    );
                })}
            </ul>
            {hasLocked && (
                <p id={HINT_ID} className="mt-3 px-3 pb-1 text-[13px] leading-relaxed text-neutral-400">
                    Locked variants are outside the current scope. Add them with the project/variant selector in the top bar.
                </p>
            )}
        </nav>
    );
}

export default ContextSidebar;
