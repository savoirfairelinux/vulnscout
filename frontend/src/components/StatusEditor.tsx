import { useState, useEffect, useCallback, useMemo } from "react";
import MessageBanner from './MessageBanner';
import type { Variant } from '../handlers/variant';
import type { AssessmentTargetPair } from '../handlers/assessments';
import { formatPkgId } from '../helpers/pkgId';
import TargetPairSelector from './TargetPairSelector';
import AgentActionButton from './AgentActionButton';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faWandMagicSparkles } from '@fortawesome/free-solid-svg-icons';
import type { AgentActionState } from '../types/agent';

const targetKeys = (targets: AssessmentTargetPair[]) => targets
    .map(target => JSON.stringify([target.variant_id ?? '', target.package]))
    .sort();

type PostAssessment = {
    vuln_id?: string,
    packages?: string[],
    status: string,
    justification?: string,
    impact_statement?: string,
    status_notes?: string,
    workaround?: string,
    variant_ids?: string[],
    targets?: AssessmentTargetPair[]
}

type Props = {
    onAddAssessment: (data: PostAssessment) => void;
    progressBar?: number;
    clearFields?: boolean;
    onFieldsChange?: (hasChanges: boolean) => void;
    triggerBanner?: (message: string, type: "error" | "success") => void;
    defaultStatus?: string;
    variants?: Variant[];
    availablePackages?: string[];
    defaultSelectedPackages?: string[];
    /** variant_id -> packages that exist for this CVE in that variant */
    variantPackageMap?: Record<string, string[]>;
    /** variant_id -> historical findings that may be selected explicitly */
    variantFindingsMap?: Record<string, Array<{ pkg: string; outdated: boolean }>>;
    findingsLoading?: boolean;
    findingsError?: string;
    exactTargetSelection?: boolean;
    /** When provided, offers a Manual / AI choice; AI mode assesses the selected targets with AI. */
    onAssessWithAi?: (targets: AssessmentTargetPair[]) => void;
    /** Whether an identical Assess with AI request is already queued or running. */
    aiAssessState?: (targets: AssessmentTargetPair[]) => AgentActionState | undefined;
}

function StatusEditor ({onAddAssessment, progressBar, clearFields: shouldClearFields, onFieldsChange, triggerBanner, defaultStatus = "under_investigation", variants, availablePackages, defaultSelectedPackages, variantPackageMap, variantFindingsMap, findingsLoading = false, findingsError, exactTargetSelection = false, onAssessWithAi, aiAssessState}: Readonly<Props>) {
    const outdatedPackages = useMemo(() => {
        const packages = new Set<string>();
        for (const finding of Object.values(variantFindingsMap ?? {}).flat()) {
            if (finding.outdated) packages.add(finding.pkg);
        }
        return packages;
    }, [variantFindingsMap]);
    const packagesWithCurrentFindings = useMemo(() => new Set(
        Object.values(variantFindingsMap ?? {}).flatMap(findings =>
            findings.filter(finding => !finding.outdated).map(finding => finding.pkg)
        )
    ), [variantFindingsMap]);
    const currentPackages = useMemo(
        () => (availablePackages ?? []).filter(pkg =>
            !outdatedPackages.has(pkg) || packagesWithCurrentFindings.has(pkg)
        ),
        [availablePackages, outdatedPackages, packagesWithCurrentFindings]
    );
    // When multiple choices exist, start fully unchecked so the user makes an
    // explicit selection; when exactly one exists auto-select it.
    const initialPackages = useMemo(() => {
        if (currentPackages.length === 1) return currentPackages;
        if (defaultSelectedPackages && defaultSelectedPackages.length === 1) return defaultSelectedPackages;
        return [];
    }, [defaultSelectedPackages, currentPackages]);

    const [status, setStatus] = useState(defaultStatus);
    const [justification, setJustification] = useState("none");
    const [statusNotes, setStatusNotes] = useState("");
    const [workaround, setWorkaround] = useState("");
    const [impact, setImpact] = useState("");
    const [selectedVariantIds, setSelectedVariantIds] = useState<string[]>(
        variants?.length === 1 ? [variants[0].id] : []
    );
    const [selectedPackages, setSelectedPackages] = useState<string[]>(initialPackages);
    const exactTargetMode = Boolean(exactTargetSelection && variants?.length && availablePackages);
    const compatibilityReady = !findingsLoading && !findingsError && variantPackageMap !== undefined;
    const compatibilityError = findingsError ?? (
        exactTargetMode && !findingsLoading && variantPackageMap === undefined
            ? "Target compatibility is unavailable. Try again."
            : undefined
    );
    const initialTargets = useMemo<AssessmentTargetPair[]>(() => {
        if (!variantPackageMap) return [];
        const initialVariantIds = variants?.length === 1 ? [variants[0].id] : [];
        return initialVariantIds.flatMap(variantId => initialPackages.flatMap(pkg =>
            (variantPackageMap[variantId] ?? []).includes(pkg)
                ? [{variant_id: variantId, package: pkg}]
                : []
        ));
    }, [initialPackages, variantPackageMap, variants]);
    const [selectedTargets, setSelectedTargets] = useState<AssessmentTargetPair[]>(initialTargets);
    const initialTargetKeys = useMemo(() => targetKeys(initialTargets), [initialTargets]);
    const [includeOutdatedPackages, setIncludeOutdatedPackages] = useState(false);
    const [mode, setMode] = useState<'manual' | 'ai'>('manual');
    const aiMode = Boolean(onAssessWithAi) && mode === 'ai';

    const packageOptions = useMemo(() => {
        const options = new Set(currentPackages);
        if (includeOutdatedPackages) {
            for (const pkg of outdatedPackages) options.add(pkg);
        }
        return [...options];
    }, [currentPackages, includeOutdatedPackages, outdatedPackages]);
    const effectiveVariantPackageMap = useMemo(() => {
        if (!variantPackageMap) return undefined;
        const result: Record<string, string[]> = {};
        for (const [variantId, packages] of Object.entries(variantPackageMap)) {
            const selectable = new Set(packages);
            if (includeOutdatedPackages) {
                for (const finding of variantFindingsMap?.[variantId] ?? []) {
                    if (finding.outdated) selectable.add(finding.pkg);
                }
            }
            result[variantId] = [...selectable];
        }
        return result;
    }, [variantPackageMap, variantFindingsMap, includeOutdatedPackages]);

    // A submitted assessment applies to the full package × variant product.
    // Therefore each enabled package must exist in every selected variant, and
    // each enabled variant must contain every selected package.
    const allowedPackages = useMemo<Set<string> | null>(() => {
        if (!effectiveVariantPackageMap || selectedVariantIds.length === 0) return null;

        const [firstVariantId, ...remainingVariantIds] = selectedVariantIds;
        const intersection = new Set(effectiveVariantPackageMap[firstVariantId] ?? []);
        for (const variantId of remainingVariantIds) {
            const packages = new Set(effectiveVariantPackageMap[variantId] ?? []);
            for (const pkg of intersection) {
                if (!packages.has(pkg)) intersection.delete(pkg);
            }
        }
        return intersection;
    }, [effectiveVariantPackageMap, selectedVariantIds]);

    const allowedVariants = useMemo<Set<string> | null>(() => {
        if (!effectiveVariantPackageMap || selectedPackages.length === 0) return null;

        const allowed = new Set<string>();
        for (const [vid, pkgs] of Object.entries(effectiveVariantPackageMap)) {
            if (selectedPackages.every(pkg => pkgs.includes(pkg))) allowed.add(vid);
        }
        return allowed;
    }, [effectiveVariantPackageMap, selectedPackages]);
    const [bannerMessage, setBannerMessage] = useState<string>('');
    const [bannerType, setBannerType] = useState<'error' | 'success'>('success');
    const [bannerVisible, setBannerVisible] = useState<boolean>(false);

    const internalTriggerBanner = (message: string, type: 'error' | 'success') => {
        setBannerMessage(message);
        setBannerType(type);
        setBannerVisible(true);
    };

    const closeBanner = () => {
        setBannerVisible(false);
    };

    // Reset selected packages when the available list changes (e.g. navigating to a different vuln)
    useEffect(() => {
        setSelectedPackages(initialPackages);
        setSelectedTargets(initialTargets);
    }, [initialPackages, initialTargets]);

    // Auto-select single variant when variants load asynchronously (e.g. Edit from Actions column)
    useEffect(() => {
        setSelectedVariantIds(variants?.length === 1 ? [variants[0].id] : []);
    }, [variants]);

    // When a variant is unchecked, drop packages that are no longer reachable.
    const handleVariantToggle = (variantId: string, checked: boolean) => {
        const nextVariants = checked
            ? [...selectedVariantIds, variantId]
            : selectedVariantIds.filter(id => id !== variantId);
        setSelectedVariantIds(nextVariants);

        if (!checked && effectiveVariantPackageMap) {
            setSelectedPackages(prev => prev.filter(pkg =>
                nextVariants.length > 0 && nextVariants.every(vid =>
                    (effectiveVariantPackageMap[vid] ?? []).includes(pkg)
                )
            ));
        }
    };

    // When a package is toggled, drop variants that are no longer compatible.
    // Runs on both check and uncheck so a variant that was selected before a
    // conflicting package is checked gets automatically deselected.
    const handlePackageToggle = (pkg: string, checked: boolean) => {
        const nextPackages = checked
            ? [...selectedPackages, pkg]
            : selectedPackages.filter(p => p !== pkg);
        setSelectedPackages(nextPackages);

        if (effectiveVariantPackageMap && nextPackages.length > 0) {
            setSelectedVariantIds(prev =>
                prev.filter(vid =>
                    nextPackages.every(p => (effectiveVariantPackageMap[vid] ?? []).includes(p))
                )
            );
        }
    };

    const handleIncludeOutdatedPackages = (checked: boolean) => {
        setIncludeOutdatedPackages(checked);
        setSelectedVariantIds([]);
        setSelectedPackages([]);
        setSelectedTargets([]);
    };

    // Update status when defaultStatus prop changes
    useEffect(() => {
        setStatus(defaultStatus);
    }, [defaultStatus]);

    // Check if fields have changes
    useEffect(() => {
        const selectedTargetKeys = targetKeys(selectedTargets);
        const hasChanges = (
            status !== defaultStatus ||
            justification !== "none" ||
            statusNotes !== "" ||
            workaround !== "" ||
            impact !== "" ||
            (exactTargetMode && (
                selectedTargetKeys.length !== initialTargetKeys.length
                || selectedTargetKeys.some((key, index) => key !== initialTargetKeys[index])
            ))
        );
        onFieldsChange?.(hasChanges);
    }, [status, justification, statusNotes, workaround, impact, selectedTargets, initialTargetKeys, exactTargetMode, onFieldsChange, defaultStatus]);

    function addAssessment () {
        if (status == '' || justification == '')
            return;
        if (status == "not_affected" && justification == 'none') {
            if (triggerBanner) {
                triggerBanner("You must provide a justification for this status", "error");
            } else {
                internalTriggerBanner("You must provide a justification for this status", "error");
            }
            return;
        }
        if (status == "false_positive" && impact == '') {
            if (triggerBanner) {
                triggerBanner("You must provide an impact statement for false positive status", "error");
            } else {
                internalTriggerBanner("You must provide an impact statement for false positive status", "error");
            }
            return;
        }
        if (exactTargetMode && !compatibilityReady) {
            const message = findingsLoading
                ? "Target compatibility is still loading"
                : (compatibilityError ?? "Target compatibility is unavailable. Try again.");
            if (triggerBanner) triggerBanner(message, "error");
            else internalTriggerBanner(message, "error");
            return;
        }
        if (exactTargetMode && selectedTargets.length === 0) {
            if (triggerBanner) {
                triggerBanner("You must select at least one valid target", "error");
            } else {
                internalTriggerBanner("You must select at least one valid target", "error");
            }
            return;
        }
        if (!exactTargetMode && variants && variants.length > 0 && selectedVariantIds.length === 0) {
            if (triggerBanner) {
                triggerBanner("You must select at least one variant", "error");
            } else {
                internalTriggerBanner("You must select at least one variant", "error");
            }
            return;
        }
        if (!exactTargetMode && availablePackages && availablePackages.length > 0 && selectedPackages.length === 0) {
            if (triggerBanner) {
                triggerBanner("You must select at least one package", "error");
            } else {
                internalTriggerBanner("You must select at least one package", "error");
            }
            return;
        }
        const exactVariantIds = [...new Set(selectedTargets.flatMap(target =>
            target.variant_id ? [target.variant_id] : []))];
        const exactPackages = [...new Set(selectedTargets.map(target => target.package))];
        onAddAssessment({
            status,
            justification: status == "not_affected" ? justification : undefined,
            status_notes: statusNotes,
            workaround,
            impact_statement: (status == "not_affected" || status == "false_positive") ? impact : undefined,
            variant_ids: exactTargetMode
                ? exactVariantIds
                : (selectedVariantIds.length > 0 ? selectedVariantIds : undefined),
            packages: exactTargetMode
                ? exactPackages
                : (selectedPackages.length > 0 ? selectedPackages : (availablePackages ?? [])),
            targets: exactTargetMode ? selectedTargets : undefined,
        });
    }

    const aiTargets: AssessmentTargetPair[] = exactTargetMode
        ? selectedTargets.filter(target => Boolean(target.variant_id))
        : selectedVariantIds.flatMap(variantId => selectedPackages.map(pkg => ({variant_id: variantId, package: pkg})));
    const aiState = aiTargets.length ? aiAssessState?.(aiTargets) : undefined;

    const clearInputs = useCallback(() => {
        setStatus(defaultStatus);
        setJustification("none");
        setStatusNotes("");
        setWorkaround("");
        setImpact("");
        setIncludeOutdatedPackages(false);
        setMode('manual');
        setSelectedVariantIds(variants?.length === 1 ? [variants[0].id] : []);
        setSelectedPackages(
            (availablePackages?.length === 1 ? availablePackages :
            defaultSelectedPackages?.length === 1 ? defaultSelectedPackages : [])
        );
        setSelectedTargets(initialTargets);
    }, [defaultStatus, defaultSelectedPackages, availablePackages, variants, initialTargets]);

    useEffect(() => {
        if (shouldClearFields) {
            clearInputs();
        }
    }, [shouldClearFields, clearInputs]);

    return (<>
        {!triggerBanner && bannerVisible && (
            <MessageBanner
                type={bannerType}
                message={bannerMessage}
                isVisible={bannerVisible}
                onClose={closeBanner}
            />
        )}

        {findingsLoading && (
            <p className="mt-3 text-xs text-gray-400 animate-pulse">Checking for previous package versions…</p>
        )}
        {exactTargetMode && compatibilityError && (
            <p role="alert" className="mt-3 rounded border border-red-700 bg-red-950/40 px-3 py-2 text-sm text-red-300">
                {compatibilityError}
            </p>
        )}
        {!findingsLoading && outdatedPackages.size > 0 && (
            <label className="mt-3 flex items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-200 cursor-pointer select-none">
                <span>
                    <span className="block font-medium">Allow new assessments on outdated packages/variant</span>
                    <span className="block text-xs text-amber-200/70">Changing this option resets the selected variants and packages.</span>
                </span>
                <input
                    type="checkbox"
                    aria-label="Allow new assessments on outdated packages/variant"
                    checked={includeOutdatedPackages}
                    onChange={event => handleIncludeOutdatedPackages(event.target.checked)}
                    className="h-4 w-4 accent-amber-500"
                />
            </label>
        )}
        {exactTargetMode && compatibilityReady && variants && (
            <TargetPairSelector
                variants={variants}
                packages={packageOptions}
                variantPackageMap={effectiveVariantPackageMap ?? {}}
                selectedTargets={selectedTargets}
                onChange={setSelectedTargets}
            />
        )}
        {!exactTargetMode && variants && variants.length > 0 && (
            <div className="mt-3 rounded-lg border border-gray-600 bg-gray-800/40 p-3">
                <p className="mb-2 text-sm font-medium text-gray-200">Apply to variants:</p>
                <span className="float-right -mt-7 text-xs text-gray-400">{selectedVariantIds.length} selected</span>
                <div className="flex flex-wrap gap-2">
                    {variants.map(v => {
                        const incompatible = allowedVariants !== null && !allowedVariants.has(v.id);
                        const selected = selectedVariantIds.includes(v.id);
                        const blocked = incompatible && !selected;
                        return (
                        <label
                            key={v.id}
                            className={[
                                'inline-flex items-center rounded-full border px-3 py-1.5 text-sm font-medium transition-colors select-none',
                                selected ? 'border-blue-400 bg-blue-500/20 text-blue-100' : 'border-gray-600 bg-gray-700/60 text-gray-300 hover:border-gray-500',
                                blocked ? 'cursor-not-allowed opacity-40' : 'cursor-pointer',
                            ].join(' ')}
                            title={blocked ? 'Not every selected package version applies to this variant' : undefined}
                        >
                            <input
                                type="checkbox"
                                checked={selected}
                                disabled={blocked}
                                onChange={(e) => handleVariantToggle(v.id, e.target.checked)}
                                className="sr-only"
                            />
                            <span aria-hidden="true" className="mr-1.5 text-xs">{selected ? '✓' : '+'}</span>
                            <span>{v.name}</span>
                        </label>
                        );
                    })}
                </div>
            </div>
        )}
        {!exactTargetMode && availablePackages && (availablePackages.length >= 1 || outdatedPackages.size > 0) && (
            <div className="mt-3 rounded-lg border border-gray-600 bg-gray-800/40 p-3">
                <p className="mb-2 text-sm font-medium text-gray-200">Apply to packages:</p>
                <span className="float-right -mt-7 text-xs text-gray-400">{selectedPackages.length} selected</span>
                <div className="flex flex-wrap gap-2">
                    {packageOptions.map(pkg => {
                        const isActive = !defaultSelectedPackages || defaultSelectedPackages.length === 0 || defaultSelectedPackages.includes(pkg);
                        const isOutdated = outdatedPackages.has(pkg);
                        const incompatible = allowedPackages !== null && !allowedPackages.has(pkg);
                        const selected = selectedPackages.includes(pkg);
                        const blocked = incompatible && !selected;
                        return (
                        <label
                            key={pkg}
                            className={[
                                'inline-flex items-center rounded-full border px-3 py-1.5 text-sm transition-colors select-none',
                                selected ? 'border-blue-400 bg-blue-500/20 text-blue-100' : 'border-gray-600 bg-gray-700/60 text-gray-300 hover:border-gray-500',
                                blocked ? 'cursor-not-allowed opacity-40' : 'cursor-pointer',
                            ].join(' ')}
                            title={blocked ? 'This package version does not apply to every selected variant' : (isOutdated ? 'From a previous scan' : undefined)}
                        >
                            <input
                                type="checkbox"
                                checked={selected}
                                disabled={blocked}
                                onChange={(e) => handlePackageToggle(pkg, e.target.checked)}
                                className="sr-only"
                            />
                            <span aria-hidden="true" className="mr-1.5 text-xs">{selected ? '✓' : '+'}</span>
                            <span className={`font-mono ${blocked ? 'text-gray-500' : isActive ? '' : 'italic'}`}>{formatPkgId(pkg)}</span>
                        </label>
                        );
                    })}
                </div>
            </div>
        )}
        {onAssessWithAi && (
            <fieldset className="mt-3 rounded-lg border border-gray-600 bg-gray-800/40 p-3">
                <legend className="sr-only">Select how an assessment is added</legend>
                <p aria-hidden="true" className="mb-2 text-sm font-medium text-gray-200">Select how an assessment is added:</p>
                <div className="flex flex-wrap items-center gap-6 text-sm text-gray-200">
                    <label className="inline-flex cursor-pointer items-center gap-2 select-none">
                        <input
                            type="radio"
                            name="new_assessment_mode"
                            value="manual"
                            checked={mode === 'manual'}
                            onChange={() => setMode('manual')}
                            className="h-4 w-4 accent-blue-500"
                        />
                        Manual
                    </label>
                    <label className="inline-flex cursor-pointer items-center gap-2 select-none">
                        <input
                            type="radio"
                            name="new_assessment_mode"
                            value="ai"
                            checked={mode === 'ai'}
                            onChange={() => setMode('ai')}
                            className="h-4 w-4 accent-blue-500"
                        />
                        <FontAwesomeIcon icon={faWandMagicSparkles} className="text-cyan-300" aria-hidden="true" />
                        AI
                    </label>
                </div>
            </fieldset>
        )}
        {!aiMode && <>
            <h3 className={onAssessWithAi ? "m-1 mt-3" : "m-1"}>
                Status:
                <select
                    value={status}
                    onChange={(event) => setStatus(event.target.value)}
                    className="p-1 px-2 bg-gray-800 mr-4"
                    name="new_assessment_status"
                    aria-label="Status"
                >
                    <option value="under_investigation">Pending Assessment</option>
                    <option value="affected">Affected / exploitable</option>
                    <option value="fixed">Fixed / patched</option>
                    <option value="not_affected">Not applicable</option>
                    <option value="false_positive">False positive</option>
                </select>
                {status == "not_affected" && <>
                    Justification:
                    <select
                        value={justification}
                        onChange={(event) => setJustification(event.target.value)}
                        className="p-1 px-2 bg-gray-800"
                        name="new_assessment_justification"
                    >
                        <option value="none">No justification</option>
                        <option value="component_not_present">Component not present</option>
                        <option value="vulnerable_code_not_present">vulnerable code not present</option>
                        <option value="code_not_reachable">The vulnerable code is not invoked at runtime</option>
                        <option value="requires_configuration">Exploitability requires a configurable option to be set/unset</option>
                        <option value="requires_environment">Exploitability requires a certain environment which is not present</option>
                        <option value="inline_mitigations_already_exist">Inline Mitigation already exist</option>
                    </select>
                </>}
            </h3>
            {(status == "not_affected" || status == "false_positive") && <>
                <textarea
                    value={impact}
                    onChange={(event: React.ChangeEvent<HTMLTextAreaElement>) => setImpact(event.target.value)}
                    name="new_assessment_impact"
                    className="bg-gray-800 m-1 p-1 px-2 min-w-[50%] placeholder:text-slate-400 resize-vertical whitespace-pre-wrap"
                    rows={3}
                    placeholder="why this vulnerability is not exploitable ?"
                /><br/>
            </>}
            <textarea
                value={statusNotes}
                onChange={(event: React.ChangeEvent<HTMLTextAreaElement>) => setStatusNotes(event.target.value)}
                name="new_assessment_status_notes"
                className="bg-gray-800 m-1 p-1 px-2 min-w-[50%] placeholder:text-slate-400 resize-vertical whitespace-pre-wrap"
                rows={3}
                placeholder="Free text notes about your review, details, actions taken, ..."
            /><br/>
            <textarea
                value={workaround}
                onChange={(event: React.ChangeEvent<HTMLTextAreaElement>) => setWorkaround(event.target.value)}
                name="new_assessment_workaround"
                className="bg-gray-800 m-1 p-1 px-2 min-w-[50%] placeholder:text-slate-400 text-white resize-vertical whitespace-pre-wrap"
                rows={3}
                placeholder="Describe workaround here if available"
            /><br/>
            <button
                onClick={addAssessment}
                type="button"
                className="mt-2 bg-blue-600 hover:bg-blue-700 focus:ring-4 focus:outline-none focus:ring-blue-800 font-medium rounded-lg px-4 py-2 text-center text-white"
            >Add assessment</button>
        </>}
        {aiMode && onAssessWithAi && <div>
            <AgentActionButton
                state={aiState}
                label="Start assessing"
                onRun={() => onAssessWithAi(aiTargets)}
                disabled={aiTargets.length === 0}
                title={aiTargets.length === 0 ? "Select at least one variant and one package" : "Assess the selected targets with AI"}
                iconClassName="mr-2"
                className="mt-3 rounded-lg bg-blue-600 px-4 py-2 text-center font-medium hover:bg-blue-700 focus:outline-none focus:ring-4 focus:ring-blue-800 disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-blue-600"
            />
        </div>}

        {progressBar !== undefined && <div className="p-4 pb-1 w-full">
             <progress max={1} value={progressBar} className="w-full h-2"></progress>
        </div>}
    </>);
}

export default StatusEditor

export type {PostAssessment}
