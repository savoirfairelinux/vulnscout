import { useRef } from "react";
import type { KeyboardEvent, ReactNode } from "react";
import { Loader2 } from "lucide-react";
import { tabClass, tabCountClass, tabListClass } from "../../helpers/overviewStyles";
import type { VariantDraft } from "../../handlers/context";
import ContextTab from "./ContextTab";
import SystemTab from "./SystemTab";
import ThreatModelTab from "./ThreatModelTab";
import RisksTab from "./RisksTab";
import { BADGE_VARIANT, BUTTON_PRIMARY, BUTTON_SECONDARY, PANEL } from "./styles";

export type VariantTab = 'context' | 'system' | 'threat_model' | 'risks';

type Props = {
    projectName: string;
    variantId: string;
    variantName: string;
    draft: VariantDraft;
    onDraftChange: (draft: VariantDraft) => void;
    onSave: () => void;
    saving: boolean;
    dirty: boolean;
    /** Opens the copy dialog; the button is disabled without it. */
    onCopyFrom?: () => void;
    fieldErrors: Record<string, string>;
    /** Changes whenever the draft is loaded, reset or saved; per-draft UI state starts over. */
    draftGeneration: number;
    tab: VariantTab;
    onTabChange: (tab: VariantTab) => void;
    /** Read-only while the AI drafts this variant. */
    locked?: boolean;
    /** Extra header buttons, after Copy from…. */
    extraActions?: ReactNode;
};

const TABS: { key: VariantTab; label: string }[] = [
    { key: 'context', label: 'Context' },
    { key: 'system', label: 'System' },
    { key: 'threat_model', label: 'Threat model' },
    { key: 'risks', label: 'Risks' },
];

const tabId = (key: VariantTab) => `ai-variant-tab-${key}`;
const panelId = (key: VariantTab) => `ai-variant-panel-${key}`;

/** Target tab for a tablist key press (arrows wrap, Home/End jump), or null for other keys. */
function keyTarget(key: string, index: number): number | null {
    const last = TABS.length - 1;
    if (key === 'ArrowRight') return index === last ? 0 : index + 1;
    if (key === 'ArrowLeft') return index === 0 ? last : index - 1;
    if (key === 'Home') return 0;
    if (key === 'End') return last;
    return null;
}

function VariantEditor({
    projectName, variantId, variantName, draft, onDraftChange, onSave, saving, dirty,
    onCopyFrom, fieldErrors, draftGeneration, tab, onTabChange, locked = false, extraActions,
}: Readonly<Props>) {
    const tabRefs = useRef<Partial<Record<VariantTab, HTMLButtonElement | null>>>({});
    const counts: Record<VariantTab, number> = {
        context: 0,
        system: 0,
        threat_model: draft.stride.threats.length,
        risks: draft.stride.risks.length,
    };

    // Automatic activation: moving focus also selects the tab.
    const handleKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
        const target = keyTarget(event.key, index);
        if (target === null) return;
        event.preventDefault();
        const next = TABS[target].key;
        onTabChange(next);
        tabRefs.current[next]?.focus();
    };

    return (
        <section aria-labelledby="ai-variant-heading" className={`${PANEL} space-y-5`}>
            <div className="flex flex-wrap items-center gap-3">
                <h2 id="ai-variant-heading" className="text-[20px] font-bold leading-tight text-white">{variantName}</h2>
                <span className={BADGE_VARIANT}>Variant</span>
                <button type="button" onClick={onCopyFrom} disabled={!onCopyFrom || saving || locked} className={BUTTON_SECONDARY}>
                    Copy from…
                </button>
                {extraActions}
                <button type="button" onClick={onSave} disabled={!dirty || saving || locked} className={`${BUTTON_PRIMARY} ml-auto`}>
                    {saving && <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />}
                    Save changes
                </button>
            </div>
            <div role="tablist" aria-label="Variant context sections" className={tabListClass}>
                {TABS.map(({ key, label }, index) => {
                    const selected = key === tab;
                    const count = counts[key];
                    return (
                        <button
                            key={key}
                            ref={element => { tabRefs.current[key] = element; }}
                            type="button"
                            role="tab"
                            id={tabId(key)}
                            aria-selected={selected}
                            aria-controls={panelId(key)}
                            tabIndex={selected ? 0 : -1}
                            onClick={() => onTabChange(key)}
                            onKeyDown={event => handleKeyDown(event, index)}
                            className={tabClass(selected)}
                        >
                            {label}
                            {/* Hidden from the tab name; each table repeats its row count. */}
                            {count > 0 && <span aria-hidden="true" className={tabCountClass(selected)}>{count}</span>}
                        </button>
                    );
                })}
            </div>
            {TABS.map(({ key }) => (
                <div key={key} role="tabpanel" id={panelId(key)} aria-labelledby={tabId(key)} hidden={key !== tab}>
                    {key === 'context' && (
                        <ContextTab
                            projectName={projectName}
                            variantName={variantName}
                            draft={draft}
                            onDraftChange={onDraftChange}
                            variantId={variantId}
                            fieldErrors={fieldErrors}
                            disabled={saving || locked}
                            locked={locked}
                        />
                    )}
                    {key === 'system' && (
                        <SystemTab
                            key={`${variantId}:${draftGeneration}`}
                            draft={draft}
                            onDraftChange={onDraftChange}
                            fieldErrors={fieldErrors}
                            disabled={saving || locked}
                        />
                    )}
                    {key === 'threat_model' && (
                        <ThreatModelTab
                            key={`${variantId}:${draftGeneration}`}
                            draft={draft}
                            onDraftChange={onDraftChange}
                            fieldErrors={fieldErrors}
                            disabled={saving || locked}
                        />
                    )}
                    {key === 'risks' && (
                        <RisksTab
                            key={`${variantId}:${draftGeneration}`}
                            draft={draft}
                            onDraftChange={onDraftChange}
                            fieldErrors={fieldErrors}
                            disabled={saving || locked}
                        />
                    )}
                </div>
            ))}
        </section>
    );
}

export default VariantEditor;
