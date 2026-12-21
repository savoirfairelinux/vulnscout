import { useState, useRef, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { ArrowUpDown, ChevronDown } from 'lucide-react';
import { choiceCardClass, choicePillClass, fieldLabelClass, primaryButtonClass, segmentClass, segmentGroupClass, selectClass } from '../helpers/overviewStyles';
import { checkClass, linkButtonClass } from '../helpers/dialogStyles';
import Projects from '../handlers/project';
import type { Project } from '../handlers/project';
import Variants from '../handlers/variant';
import type { Variant } from '../handlers/variant';
import type { FrontendScope } from '../handlers/config';
import HelpPopover from './HelpPopover';


type Mode = 'select' | 'compare';

// Snapshot of the currently-applied (loaded) scope, used to restore the panel
// controls to the active configuration each time it is reopened.
type AppliedScope = {
    projectId: string;
    mode: Mode;
    variantIds: string[];
    compareBaseId: string;
    compareOp: 'difference' | 'intersection';
    compareId: string;
};

export type ApplySelection = (
    projectId: string, variantId: string, compareVariantId: string, operation: string,
    variantIds: string[], multiOperation: string, includeOutdated: boolean, evidenceOnly: boolean,
) => void | boolean | Promise<boolean | void>;

type Props = {
    defaultProject?: { id: string; name: string } | null;
    defaultVariant?: { id: string; name: string } | null;
    defaultScope?: FrontendScope | null;
    includeOutdated?: boolean;
    loading?: boolean;
    // Returning (or resolving) false rejects the apply: the previous scope stays applied.
    onApply: ApplySelection;
};

type ScopeArgs = [string, string, string, string, string[], string];

function ProjectVariantSelector({ defaultProject, defaultScope, includeOutdated = false, loading, onApply }: Readonly<Props>) {
    const [isOpen, setIsOpen] = useState(false);
    const buttonRef = useRef<HTMLButtonElement>(null);
    const panelRef = useRef<HTMLFieldSetElement>(null);

    const [projects, setProjects] = useState<Project[]>([]);
    const [variants, setVariants] = useState<Variant[]>([]);
    const [variantsProjectId, setVariantsProjectId] = useState('');
    const [selectedProjectId, setSelectedProjectId] = useState<string>('');
    const [draftEvidence, setDraftEvidence] = useState<boolean | null>(null);
    const draftIncludeOutdated = draftEvidence ?? includeOutdated;

    // Two mutually-exclusive modes:
    //  - 'select': pick one or more variants; data relevant to *any* of them (union)
    //  - 'compare': diff/intersection between a base variant and a compare variant
    const [mode, setMode] = useState<Mode>('select');

    // Select-variants mode state (all variants selected by default)
    const [selectedVariantIds, setSelectedVariantIds] = useState<string[]>([]);

    // Compare-variants mode state
    const [compareBaseVariantId, setCompareBaseVariantId] = useState<string>('');
    const [compareOperation, setCompareOperation] = useState<'difference' | 'intersection'>('difference');
    const [selectedCompareVariantId, setSelectedCompareVariantId] = useState<string>('');

    // Applied (display) state — initialised from props when they arrive
    const [appliedProject, setAppliedProject] = useState<string>('');
    const [appliedLabel, setAppliedLabel] = useState<string>('');

    // Snapshot of the scope that is actually applied/loaded. Reopening the
    // panel restores its controls from this so the user always sees the
    // current settings checked rather than stale, un-applied edits.
    const [appliedScope, setAppliedScope] = useState<AppliedScope | null>(null);
    const appliedScopeRef = useRef<AppliedScope | null>(null);
    // Selection to apply once variants finish (re)loading for a project. Used
    // both for the initial config scope and when reopening restores a project.
    const pendingRestoreRef = useRef<string[] | null>(null);
    // While the caller decides on an apply (e.g. an unsaved-changes prompt is
    // open), the panel must not close, so a rejection keeps the user's edits.
    const applyPendingRef = useRef(false);
    const [applyPending, setApplyPending] = useState(false);
    const [applyError, setApplyError] = useState('');
    // Mirror project/variants in refs so the open-restore effect can read the
    // latest values without re-running on every change.
    const variantsRef = useRef<Variant[]>([]);
    const selectedProjectIdRef = useRef<string>('');

    const applyScope = (scope: AppliedScope) => {
        appliedScopeRef.current = scope;
        setAppliedScope(scope);
    };

    useEffect(() => { variantsRef.current = variants; }, [variants]);
    useEffect(() => { selectedProjectIdRef.current = selectedProjectId; }, [selectedProjectId]);

    // A persisted browser scope supersedes the server's default project.
    useEffect(() => {
        const initialProjectId = defaultScope?.project_id ?? defaultProject?.id;
        if (initialProjectId) {
            if (defaultScope?.mode === 'select') {
                pendingRestoreRef.current = defaultScope.variant_ids;
            }
            const initialProject = projects.find(project => project.id === initialProjectId)
                ?? (defaultProject?.id === initialProjectId ? defaultProject : null);
            setSelectedProjectId(initialProjectId);
            setAppliedProject(initialProject?.name ?? '');
        }
    }, [defaultProject, defaultScope, projects]);

    // Default the compare base / compare variant once variants are available
    useEffect(() => {
        if (variants.length === 0) return;
        if (!compareBaseVariantId || !variants.some(v => v.id === compareBaseVariantId)) {
            setCompareBaseVariantId(variants[0].id);
        }
    }, [variants, compareBaseVariantId]);

    useEffect(() => {
        if (variants.length === 0) return;
        const compareIsValid = selectedCompareVariantId !== compareBaseVariantId
            && variants.some(v => v.id === selectedCompareVariantId);
        if (!compareIsValid) {
            const first = variants.find(v => v.id !== compareBaseVariantId);
            setSelectedCompareVariantId(first?.id ?? '');
        }
    }, [compareBaseVariantId, variants, selectedCompareVariantId]);

    // Load projects on mount
    useEffect(() => {
        Projects.list()
            .then(setProjects)
            .catch(() => setProjects([]));
    }, []);

    // Load variants when selected project changes
    useEffect(() => {
        let cancelled = false;
        setVariants([]);
        if (!selectedProjectId) return;
        Variants.list(selectedProjectId)
            .then(vs => {
                if (cancelled) return;
                setVariants(vs);
                setVariantsProjectId(selectedProjectId);
                const restore = pendingRestoreRef.current;
                pendingRestoreRef.current = null;
                if (restore) {
                    // Restore a previously-applied (or configured) selection,
                    // keeping only the ids that still exist for this project.
                    const valid = restore.filter(id => vs.some(v => v.id === id));
                    setSelectedVariantIds(valid.length ? valid : vs.map(v => v.id));
                } else {
                    // Select Variants mode defaults to all variants selected
                    setSelectedVariantIds(vs.map(v => v.id));
                }
            })
            .catch(() => {
                if (cancelled) return;
                setVariants([]);
                setSelectedVariantIds([]);
            });
        return () => { cancelled = true; };
    }, [selectedProjectId]);

    // Establish the initial applied scope from config once variants are known,
    // so the first reopen reflects the configured project/variant.
    useEffect(() => {
        const initialProjectId = defaultScope?.project_id ?? defaultProject?.id;
        if (appliedScope || variants.length === 0 || !selectedProjectId) return;
        if (initialProjectId !== selectedProjectId) return;
        const validVariantIds = (defaultScope?.mode === 'select' && defaultScope.variant_ids.length > 0)
            ? defaultScope.variant_ids.filter(id => variants.some(v => v.id === id))
            : variants.map(v => v.id);
        const initialScope: AppliedScope = defaultScope ? {
            projectId: selectedProjectId,
            mode: defaultScope.mode,
            variantIds: validVariantIds,
            compareBaseId: defaultScope.compare_base_id,
            compareOp: defaultScope.compare_operation,
            compareId: defaultScope.compare_variant_id,
        } : {
            projectId: selectedProjectId,
            mode: 'select',
            variantIds: validVariantIds,
            compareBaseId: variants[0]?.id ?? '',
            compareOp: 'difference',
            compareId: '',
        };
        applyScope(initialScope);
        setMode(initialScope.mode);
        setSelectedVariantIds(initialScope.variantIds);
        setCompareBaseVariantId(initialScope.compareBaseId);
        setCompareOperation(initialScope.compareOp);
        setSelectedCompareVariantId(initialScope.compareId);
        if (initialScope.mode === 'compare') {
            const base = variants.find(v => v.id === initialScope.compareBaseId);
            const compare = variants.find(v => v.id === initialScope.compareId);
            const symbol = initialScope.compareOp === 'difference' ? '∖' : '∩';
            setAppliedLabel(`${base?.name ?? 'All'} ${symbol} ${compare?.name ?? ''}`);
        } else if (initialScope.variantIds.length === variants.length) {
            setAppliedLabel('All variants');
        } else if (initialScope.variantIds.length === 1) {
            setAppliedLabel(variants.find(v => v.id === initialScope.variantIds[0])?.name ?? '');
        } else {
            setAppliedLabel(`${initialScope.variantIds.length} variants (∪)`);
        }
    }, [variants, selectedProjectId, appliedScope, defaultProject?.id, defaultScope]);

    // Restore the panel controls from the applied scope each time it opens.
    useEffect(() => {
        if (!isOpen) return;
        setApplyError('');
        const scope = appliedScopeRef.current;
        if (!scope) return;
        setMode(scope.mode);
        setCompareBaseVariantId(scope.compareBaseId);
        setCompareOperation(scope.compareOp);
        setSelectedCompareVariantId(scope.compareId);
        if (scope.projectId !== selectedProjectIdRef.current) {
            // Switching back to the applied project reloads its variants; defer
            // the selection restore until they arrive.
            pendingRestoreRef.current = scope.variantIds;
            setSelectedProjectId(scope.projectId);
        } else if (scope.mode === 'select') {
            const valid = scope.variantIds.filter(id => variantsRef.current.some(v => v.id === id));
            setSelectedVariantIds(valid.length ? valid : variantsRef.current.map(v => v.id));
        }
    }, [isOpen]);

    // Close panel when clicking outside
    useEffect(() => {
        function handleClickOutside(event: MouseEvent) {
            if (
                !applyPendingRef.current &&
                panelRef.current && !panelRef.current.contains(event.target as Node) &&
                buttonRef.current && !buttonRef.current.contains(event.target as Node)
            ) {
                setIsOpen(false);
            }
        }
        if (isOpen) {
            document.addEventListener('mousedown', handleClickOutside);
            return () => document.removeEventListener('mousedown', handleClickOutside);
        }
    }, [isOpen]);

    // Close on Escape
    useEffect(() => {
        function handleEscape(event: KeyboardEvent) {
            if (event.key === 'Escape' && !applyPendingRef.current) setIsOpen(false);
        }
        if (isOpen) {
            document.addEventListener('keydown', handleEscape);
            return () => document.removeEventListener('keydown', handleEscape);
        }
    }, [isOpen]);

    const getPanelPosition = () => {
        if (!buttonRef.current) return { top: 0, right: 0 };
        const rect = buttonRef.current.getBoundingClientRect();
        return { top: rect.bottom + 4, right: window.innerWidth - rect.right };
    };

    const allSelected = variants.length > 0 && selectedVariantIds.length === variants.length;

    // Commit the label and snapshot only once the caller accepts the apply.
    const requestApply = (args: ScopeArgs, label: string, scope: AppliedScope) => {
        const applied = appliedScopeRef.current;
        const evidenceOnly = draftIncludeOutdated !== includeOutdated
            && applied?.projectId === scope.projectId && applied.mode === scope.mode
            && (scope.mode === 'compare'
                ? applied.compareBaseId === scope.compareBaseId && applied.compareId === scope.compareId && applied.compareOp === scope.compareOp
                : applied.variantIds.length === scope.variantIds.length && scope.variantIds.every(id => applied.variantIds.includes(id)));
        const commit = () => {
            if (!evidenceOnly) {
                setAppliedProject(projects.find(p => p.id === scope.projectId)?.name ?? '');
                setAppliedLabel(label);
                applyScope(scope);
            }
            setIsOpen(false);
        };
        const result = onApply(...args, draftIncludeOutdated, evidenceOnly);
        if (!(result instanceof Promise)) {
            if (result !== false) commit();
            return;
        }
        applyPendingRef.current = true;
        setApplyPending(true);
        result
            .then(applied => { if (applied !== false) commit(); })
            // The previous scope stays applied; the open panel says why.
            .catch((error: unknown) => setApplyError(
                `Could not apply the selection: ${error instanceof Error && error.message ? error.message : 'unknown error'}`,
            ))
            .finally(() => {
                applyPendingRef.current = false;
                setApplyPending(false);
            });
    };

    const handleApply = () => {
        if (applyDisabled || applyPendingRef.current) return;
        setApplyError('');
        if (mode === 'compare' && compareBaseVariantId && selectedCompareVariantId) {
            const base = variants.find(v => v.id === compareBaseVariantId);
            const compareVariant = variants.find(v => v.id === selectedCompareVariantId);
            const opSymbol = { difference: '∖', intersection: '∩' }[compareOperation];
            requestApply(
                [selectedProjectId, compareBaseVariantId, selectedCompareVariantId, compareOperation, [], ''],
                `${base?.name ?? 'All'} ${opSymbol} ${compareVariant?.name ?? ''}`,
                {
                    projectId: selectedProjectId,
                    mode: 'compare',
                    variantIds: [],
                    compareBaseId: compareBaseVariantId,
                    compareOp: compareOperation,
                    compareId: selectedCompareVariantId,
                },
            );
            return;
        }

        // Select Variants mode — union of the selected variants
        const wholeProject = allSelected || selectedVariantIds.length === 0;
        const selectScope: AppliedScope = {
            projectId: selectedProjectId,
            mode: 'select',
            variantIds: wholeProject ? variants.map(v => v.id) : [...selectedVariantIds],
            compareBaseId: compareBaseVariantId,
            compareOp: compareOperation,
            compareId: selectedCompareVariantId,
        };
        if (wholeProject) {
            requestApply([selectedProjectId, '', '', '', [], ''], 'All variants', selectScope);
        } else if (selectedVariantIds.length === 1) {
            const variant = variants.find(v => v.id === selectedVariantIds[0]);
            requestApply([selectedProjectId, selectedVariantIds[0], '', '', [], ''], variant?.name ?? '', selectScope);
        } else {
            requestApply(
                [selectedProjectId, '', '', '', selectedVariantIds, 'union'],
                `${selectedVariantIds.length} variants (∪)`,
                selectScope,
            );
        }
    };

    const applyDisabled = loading || !selectedProjectId || selectedProjectId !== variantsProjectId
        || (mode === 'select' && !selectedVariantIds.some(id => variants.some(variant => variant.id === id)))
        || (mode === 'compare' && (compareBaseVariantId === selectedCompareVariantId
            || !variants.some(variant => variant.id === compareBaseVariantId)
            || !variants.some(variant => variant.id === selectedCompareVariantId)));

    const panelPosition = isOpen ? getPanelPosition() : { top: 0, right: 0 };
    const projectLabel = appliedProject || 'Select Project';
    const variantLabel = appliedLabel || (appliedProject ? 'All variants' : 'No variant');
    const triggerLabel = `${projectLabel} / ${variantLabel}`;

    return (
        <>
            <button
                ref={buttonRef}
                onClick={() => {
                    if (applyPendingRef.current) return;
                    if (!isOpen) setDraftEvidence(null);
                    setIsOpen(!isOpen);
                }}
                className={[
                    'flex h-9 min-w-0 max-w-full items-center gap-2 rounded-[10px] border border-white/15 bg-cyan-900/60 pl-3 pr-2.5 text-left transition-colors sm:gap-3',
                    'hover:border-white/25 hover:bg-cyan-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light',
                    isOpen ? 'border-sfl-light/60 bg-cyan-900' : ''
                ].join(' ')}
                type="button"
                title={triggerLabel}
            >
                <div className="flex min-w-0 max-w-[240px] flex-col items-start leading-none">
                    <span aria-hidden="true" className="max-w-full truncate text-[9.5px] font-semibold uppercase tracking-[0.12em] text-cyan-200/80">Project · Variant</span>
                    <span className="mt-1 flex min-w-0 max-w-full items-baseline gap-1 text-[13px]">
                        <span className="truncate font-semibold">{projectLabel}</span>
                        <span aria-hidden="true" className="opacity-60">/</span>
                        <span className="truncate font-normal opacity-90">{variantLabel}</span>
                    </span>
                </div>
                <ChevronDown aria-hidden="true" size={15} strokeWidth={2} className={`shrink-0 transition-transform ${isOpen ? 'rotate-180' : ''}`} />
            </button>

            {isOpen && createPortal(
                <fieldset
                    ref={panelRef}
                    disabled={applyPending}
                    className="fixed z-[9999] w-80 min-w-0 overflow-y-auto rounded-[14px] border border-cyan-400/40 bg-neutral-900 p-4 text-neutral-50 shadow-[0_18px_50px_rgba(0,0,0,0.45)]"
                    style={{
                        top: panelPosition.top,
                        right: panelPosition.right,
                        maxHeight: `calc(100dvh - ${panelPosition.top + 8}px)`,
                    }}
                >
                    <p className="mb-3 text-[15px] font-semibold text-neutral-50">
                        Project &amp; Variant
                    </p>

                    {/* Project select */}
                    <label className={fieldLabelClass}>Project</label>
                    <select
                        value={selectedProjectId}
                        onChange={e => {
                            pendingRestoreRef.current = null;
                            setVariantsProjectId('');
                            setSelectedProjectId(e.target.value);
                        }}
                        className={`${selectClass} mb-3`}
                    >
                        <option value="">— select a project —</option>
                        {projects.map(p => (
                            <option key={p.id} value={p.id}>{p.name}</option>
                        ))}
                    </select>

                    {/* Mode selector — exclusive choice */}
                    <div className="mb-3 flex flex-wrap gap-2">
                        <label className={choicePillClass(mode === 'select')}>
                            <input
                                type="radio"
                                name="variant-mode"
                                value="select"
                                checked={mode === 'select'}
                                onChange={() => setMode('select')}
                                className={checkClass}
                            />
                            <span className="font-semibold">Select Variants</span>
                        </label>
                        <label className={choicePillClass(mode === 'compare')}>
                            <input
                                type="radio"
                                name="variant-mode"
                                value="compare"
                                checked={mode === 'compare'}
                                onChange={() => setMode('compare')}
                                className={checkClass}
                            />
                            <span className="font-semibold">Compare variants</span>
                        </label>
                    </div>

                    {/* Select Variants mode */}
                    {mode === 'select' && (
                        <div className="mb-4 border-t border-white/10 pt-3">
                            <div className="flex items-center justify-between mb-1">
                                <label className={`${fieldLabelClass} mb-0`}>Variants</label>
                                <button
                                    type="button"
                                    onClick={() => setSelectedVariantIds(
                                        allSelected ? [] : variants.map(v => v.id)
                                    )}
                                    disabled={!selectedProjectId || variants.length === 0}
                                    className={linkButtonClass}
                                >
                                    {allSelected ? 'Clear all' : 'Select all'}
                                </button>
                            </div>
                            <div className="flex max-h-44 flex-col gap-0.5 overflow-y-auto rounded-[10px] border border-white/10 bg-zinc-800/70 p-1.5">
                                {!selectedProjectId && (
                                    <span className="px-1.5 py-1 text-[12px] text-neutral-400">Select a project first</span>
                                )}
                                {selectedProjectId && variants.length === 0 && (
                                    <span className="px-1.5 py-1 text-[12px] text-neutral-400">No variants available</span>
                                )}
                                {variants.map(v => (
                                    <label key={v.id} className="flex cursor-pointer items-center gap-2 rounded-md px-1.5 py-1 text-[13px] hover:bg-white/[0.05]">
                                        <input
                                            type="checkbox"
                                            checked={selectedVariantIds.includes(v.id)}
                                            onChange={e => {
                                                setSelectedVariantIds(prev =>
                                                    e.target.checked
                                                        ? [...prev, v.id]
                                                        : prev.filter(id => id !== v.id)
                                                );
                                            }}
                                            className={checkClass}
                                        />
                                        <span className="truncate">{v.name}</span>
                                    </label>
                                ))}
                            </div>
                            {selectedProjectId && variants.length > 0 && selectedVariantIds.length === 0 && (
                                <p className="mt-1 text-[12px] text-amber-300">Select at least one variant.</p>
                            )}
                        </div>
                    )}

                    {/* Compare variants mode */}
                    {mode === 'compare' && (
                        <div className="mb-4 border-t border-white/10 pt-3">
                            <div className="mb-3 grid grid-cols-2 gap-2">
                                {([
                                    { value: 'difference', symbol: 'Exclusion', desc: 'Only present in compared variant' },
                                    { value: 'intersection', symbol: 'Intersection', desc: 'common to both variants' },
                                ] as { value: 'difference' | 'intersection'; symbol: string; desc: string }[]).map(op => (
                                    <label key={op.value} className={`${choiceCardClass(compareOperation === op.value)} flex cursor-pointer flex-col gap-1 p-2.5 text-[13px]`}>
                                        <input
                                            type="radio"
                                            name="compare-operation"
                                            value={op.value}
                                            checked={compareOperation === op.value}
                                            onChange={() => setCompareOperation(op.value)}
                                            className={checkClass}
                                        />
                                        <span className="flex items-center gap-2 font-semibold">{op.symbol}</span>
                                        <span className="text-[12px] text-neutral-400">— {op.desc}</span>
                                    </label>
                                ))}
                            </div>
                            <label className={fieldLabelClass}>Base variant</label>
                            <select
                                value={compareBaseVariantId}
                                onChange={e => setCompareBaseVariantId(e.target.value)}
                                disabled={!selectedProjectId}
                                className={`${selectClass} mb-3`}
                            >
                                {variants.map(v => (
                                    <option key={v.id} value={v.id}>{v.name}</option>
                                ))}
                            </select>
                            <label className={fieldLabelClass}>Compare variant</label>
                            <select
                                value={selectedCompareVariantId}
                                onChange={e => setSelectedCompareVariantId(e.target.value)}
                                disabled={!compareBaseVariantId}
                                className={selectClass}
                            >
                                {variants.filter(v => v.id !== compareBaseVariantId).map(v => (
                                    <option key={v.id} value={v.id}>{v.name}</option>
                                ))}
                            </select>
                            <button
                                type="button"
                                onClick={() => {
                                    const tmp = compareBaseVariantId;
                                    setCompareBaseVariantId(selectedCompareVariantId);
                                    setSelectedCompareVariantId(tmp);
                                }}
                                disabled={!compareBaseVariantId || !selectedCompareVariantId}
                                title="Swap variants"
                                className={`${linkButtonClass} mt-2 inline-flex items-center gap-1.5`}
                            >
                                <ArrowUpDown aria-hidden="true" size={14} />
                                Swap variants
                            </button>
                        </div>
                    )}

                    <div className="mb-4 border-t border-white/10 pt-3">
                        <div className="relative mb-1.5 flex items-center gap-2">
                            <span className={`${fieldLabelClass} mb-0`}>Evidence mode</span>
                            <HelpPopover ariaLabel="Evidence mode help" role="tooltip" className="!static"
                                surfaceClassName="!inset-x-0 !bottom-full !top-auto !mb-2 !mt-0 !w-full">
                                <p>Applies to evidence in Vulnerabilities, SBOM, and Metrics.</p>
                                <p className="mt-2"><strong>Current:</strong> Show evidence from the latest published SBOM and applicable tool scans.</p>
                                <p className="mt-2"><strong>Ever observed:</strong> Include historical evidence from older published scans in the selected scope.</p>
                            </HelpPopover>
                        </div>
                        <div className={`${segmentGroupClass} flex w-full`}
                            role="group" aria-label="Evidence mode">
                            {(['Current', 'Ever observed'] as const).map(label => {
                                const historical = label === 'Ever observed';
                                const selected = draftIncludeOutdated === historical;
                                return (
                                    <button key={label} type="button" aria-pressed={selected}
                                        onClick={() => setDraftEvidence(historical === includeOutdated ? null : historical)}
                                        className={`${segmentClass(selected)} flex-1 justify-center disabled:opacity-50`}
                                    >
                                        {label}
                                    </button>
                                );
                            })}
                        </div>
                    </div>

                    {applyError && <p role="alert" className="mb-2 text-[12px] text-amber-300">{applyError}</p>}

                    {/* Apply button */}
                    <div className="flex justify-end border-t border-white/10 pt-3">
                    <button
                        onClick={handleApply}
                        disabled={applyDisabled}
                        className={primaryButtonClass}
                        type="button"
                    >
                        Apply
                    </button>
                    </div>
                </fieldset>,
                document.body
            )}
        </>
    );
}

export default ProjectVariantSelector;
