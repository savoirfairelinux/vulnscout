import { useState, useRef, useEffect, useId } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faLayerGroup, faChevronDown, faSort } from '@fortawesome/free-solid-svg-icons';
import Projects from '../handlers/project';
import type { Project } from '../handlers/project';
import Variants from '../handlers/variant';
import type { Variant } from '../handlers/variant';
import type { FrontendScope } from '../handlers/config';
import HelpPopover from './HelpPopover';

const greenTheme = true;
const bgHoverColor = greenTheme ? 'hover:bg-cyan-700' : 'dark:hover:bg-neutral-700';
const bgActiveColor = greenTheme ? 'bg-cyan-900' : 'dark:bg-neutral-800';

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
    const ids = useId();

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
            if (event.key !== 'Escape' || applyPendingRef.current) return;
            if (panelRef.current?.contains(document.activeElement)) buttonRef.current?.focus();
            setIsOpen(false);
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
            // The panel unmounts with focus on Apply; keep focus on its trigger.
            buttonRef.current?.focus();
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

    return (
        <>
            <button
                ref={buttonRef}
                onClick={() => {
                    if (applyPendingRef.current) return;
                    if (!isOpen) setDraftEvidence(null);
                    setIsOpen(!isOpen);
                }}
                aria-label={appliedProject
                    ? `Project: ${appliedProject}, ${appliedLabel || 'All variants'}`
                    : 'Select Project'}
                aria-expanded={isOpen}
                aria-controls={isOpen ? `${ids}-panel` : undefined}
                className={[
                    'flex items-center h-full px-4 py-2',
                    bgHoverColor,
                    isOpen ? bgActiveColor : ''
                ].join(' ')}
                type="button"
            >
                <FontAwesomeIcon icon={faLayerGroup} className="mr-2" />
                <div className="flex flex-col items-start leading-tight mr-2">
                    <span className="font-bold text-sm max-w-[160px] truncate">
                        {appliedProject || 'Select Project'}
                    </span>
                    <span className="text-xs font-normal text-cyan-100 max-w-[160px] truncate">
                        {appliedLabel || (appliedProject ? 'All variants' : 'No variant')}
                    </span>
                </div>
                <FontAwesomeIcon icon={faChevronDown} className="text-xs" />
            </button>

            {isOpen && (
                <fieldset
                    ref={panelRef}
                    id={`${ids}-panel`}
                    aria-labelledby={`${ids}-title`}
                    disabled={applyPending}
                    className="fixed z-[9999] bg-cyan-900 text-neutral-50 border border-cyan-700 rounded-lg shadow-xl p-4 w-72 min-w-0 overflow-y-auto"
                    style={{
                        top: panelPosition.top,
                        right: panelPosition.right,
                        maxHeight: `calc(100dvh - ${panelPosition.top + 8}px)`,
                    }}
                >
                    <p id={`${ids}-title`} aria-hidden="true" className="text-xs font-semibold uppercase tracking-wide text-cyan-300 mb-3">
                        Project &amp; Variant
                    </p>

                    {/* Project select */}
                    <label htmlFor={`${ids}-project`} className="block text-sm mb-1">Project</label>
                    <select
                        id={`${ids}-project`}
                        value={selectedProjectId}
                        onChange={e => {
                            pendingRestoreRef.current = null;
                            setVariantsProjectId('');
                            setSelectedProjectId(e.target.value);
                        }}
                        className="w-full rounded px-2 py-1 text-sm bg-cyan-800 border border-cyan-600 focus:outline-none focus:border-cyan-400 mb-3"
                    >
                        <option value="">— select a project —</option>
                        {projects.map(p => (
                            <option key={p.id} value={p.id}>{p.name}</option>
                        ))}
                    </select>

                    {/* Mode selector — exclusive choice */}
                    <div role="radiogroup" aria-label="Variant mode" className="flex flex-col gap-1.5 mb-3">
                        <label className="flex min-h-[24px] items-center gap-2 text-sm cursor-pointer">
                            <input
                                type="radio"
                                name="variant-mode"
                                value="select"
                                checked={mode === 'select'}
                                onChange={() => setMode('select')}
                                className="h-[16px] w-[16px] accent-cyan-400 shrink-0"
                            />
                            <span className="font-semibold">Select Variants</span>
                        </label>
                        <label className="flex min-h-[24px] items-center gap-2 text-sm cursor-pointer">
                            <input
                                type="radio"
                                name="variant-mode"
                                value="compare"
                                checked={mode === 'compare'}
                                onChange={() => setMode('compare')}
                                className="h-[16px] w-[16px] accent-cyan-400 shrink-0"
                            />
                            <span className="font-semibold">Compare variants</span>
                        </label>
                    </div>

                    {/* Select Variants mode */}
                    {mode === 'select' && (
                        <div className="border-t border-cyan-700 pt-3 mb-4">
                            <div className="flex items-center justify-between mb-1">
                                <span id={`${ids}-variants`} aria-hidden="true" className="block text-sm">Variants</span>
                                <button
                                    type="button"
                                    onClick={() => setSelectedVariantIds(
                                        allSelected ? [] : variants.map(v => v.id)
                                    )}
                                    disabled={!selectedProjectId || variants.length === 0}
                                    className="text-xs text-cyan-300 hover:text-cyan-100 disabled:opacity-40 disabled:cursor-not-allowed"
                                >
                                    {allSelected ? 'Clear all' : 'Select all'}
                                </button>
                            </div>
                            <div role="group" aria-labelledby={`${ids}-variants`} className="max-h-44 overflow-y-auto rounded border border-cyan-600 bg-cyan-800 p-2 flex flex-col gap-1">
                                {!selectedProjectId && (
                                    <span className="text-xs text-cyan-300">Select a project first</span>
                                )}
                                {selectedProjectId && variants.length === 0 && (
                                    <span className="text-xs text-cyan-300">No variants available</span>
                                )}
                                {variants.map(v => (
                                    <label key={v.id} className="flex min-h-[24px] items-center gap-2 text-sm cursor-pointer">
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
                                            className="h-[16px] w-[16px] accent-cyan-400 shrink-0"
                                        />
                                        <span className="truncate">{v.name}</span>
                                    </label>
                                ))}
                            </div>
                            {selectedProjectId && variants.length > 0 && selectedVariantIds.length === 0 && (
                                <p className="text-xs text-amber-300 mt-1">Select at least one variant.</p>
                            )}
                        </div>
                    )}

                    {/* Compare variants mode */}
                    {mode === 'compare' && (
                        <div className="border-t border-cyan-700 pt-3 mb-4">
                            <div role="radiogroup" aria-label="Comparison" className="flex flex-col gap-1.5 mb-3">
                                {([
                                    { value: 'difference', symbol: 'Exclusion', desc: 'Only present in compared variant' },
                                    { value: 'intersection', symbol: 'Intersection', desc: 'common to both variants' },
                                ] as { value: 'difference' | 'intersection'; symbol: string; desc: string }[]).map(op => (
                                    <label key={op.value} className="flex min-h-[24px] items-center gap-2 text-sm cursor-pointer">
                                        <input
                                            type="radio"
                                            name="compare-operation"
                                            value={op.value}
                                            checked={compareOperation === op.value}
                                            onChange={() => setCompareOperation(op.value)}
                                            className="h-[16px] w-[16px] accent-cyan-400 shrink-0"
                                        />
                                        <span className="font-mono text-xs">{op.symbol}</span>
                                        <span className="text-xs text-cyan-300">— {op.desc}</span>
                                    </label>
                                ))}
                            </div>
                            <label htmlFor={`${ids}-base`} className="block text-sm mb-1">Base variant</label>
                            <select
                                id={`${ids}-base`}
                                value={compareBaseVariantId}
                                onChange={e => setCompareBaseVariantId(e.target.value)}
                                disabled={!selectedProjectId}
                                className="w-full rounded px-2 py-1 text-sm bg-cyan-800 border border-cyan-600 focus:outline-none focus:border-cyan-400 mb-3 disabled:opacity-50 disabled:cursor-not-allowed"
                            >
                                {variants.map(v => (
                                    <option key={v.id} value={v.id}>{v.name}</option>
                                ))}
                            </select>
                            <label htmlFor={`${ids}-compare`} className="block text-sm mb-1">Compare variant</label>
                            <select
                                id={`${ids}-compare`}
                                value={selectedCompareVariantId}
                                onChange={e => setSelectedCompareVariantId(e.target.value)}
                                disabled={!compareBaseVariantId}
                                className="w-full rounded px-2 py-1 text-sm bg-cyan-800 border border-cyan-600 focus:outline-none focus:border-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed"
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
                                className="mt-2 w-full flex items-center justify-center gap-2 py-1 rounded border border-cyan-600 text-xs text-cyan-300 hover:bg-cyan-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors duration-150"
                            >
                                <FontAwesomeIcon icon={faSort} />
                                Swap variants
                            </button>
                        </div>
                    )}

                    <div className="border-t border-cyan-700 pt-3 mb-4">
                        <div className="relative mb-1 flex items-center gap-2 text-sm">
                            <span aria-hidden="true">Evidence mode</span>
                            <HelpPopover ariaLabel="Evidence mode help" role="tooltip" className="!static"
                                surfaceClassName="!inset-x-0 !bottom-full !top-auto !mb-2 !mt-0 !w-full">
                                <p>Applies to evidence in Vulnerabilities, SBOM, and Metrics.</p>
                                <p className="mt-2"><strong>Current:</strong> Show evidence from the latest published SBOM and applicable tool scans.</p>
                                <p className="mt-2"><strong>Ever observed:</strong> Include historical evidence from older published scans in the selected scope.</p>
                            </HelpPopover>
                        </div>
                        <div className="flex rounded border border-cyan-600 p-0.5 text-sm"
                            role="group" aria-label="Evidence mode">
                            {(['Current', 'Ever observed'] as const).map(label => {
                                const historical = label === 'Ever observed';
                                const selected = draftIncludeOutdated === historical;
                                return (
                                    <button key={label} type="button" aria-pressed={selected}
                                        onClick={() => setDraftEvidence(historical === includeOutdated ? null : historical)}
                                        className={`flex-1 rounded px-2 py-1 font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyan-300 disabled:opacity-50 ${
                                            selected ? 'bg-cyan-700 text-white' : 'enabled:hover:bg-cyan-800'
                                        }`}
                                    >
                                        {label}
                                    </button>
                                );
                            })}
                        </div>
                    </div>

                    {applyError && <p role="alert" className="text-xs text-amber-300 mb-2">{applyError}</p>}

                    {/* Apply button */}
                    <button
                        onClick={handleApply}
                        disabled={applyDisabled}
                        className="w-full py-1.5 rounded bg-cyan-700 hover:bg-cyan-600 disabled:opacity-40 disabled:cursor-not-allowed text-sm font-semibold transition-colors duration-150"
                        type="button"
                    >
                        Apply
                    </button>
                </fieldset>
            )}
        </>
    );
}

export default ProjectVariantSelector;
