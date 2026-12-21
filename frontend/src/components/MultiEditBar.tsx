import { useState, useMemo, useEffect } from "react";
import { Clock, Loader2, PenLine, X } from 'lucide-react';
import type { Vulnerability } from "../handlers/vulnerabilities";
import StatusEditor from "./StatusEditor";
import type { PostAssessment } from './StatusEditor';
import TimeEstimateEditor from "./TimeEstimateEditor";
import type { PostTimeEstimate } from "./TimeEstimateEditor";
import { asAssessment, Assessment } from "../handlers/assessments";
import { patchEffort } from "../handlers/vulnerabilities";
import Variants from '../handlers/variant';
import BulkAssessmentAction from './BulkAssessmentAction';
import { Badge } from './HistoryWidgets';
import { selectionBarButtonClass } from '../helpers/vulnerabilityStyles';

type Props = {
    vulnerabilities: Vulnerability[];
    selectedVulns: string[];
    resetVulns: () => void;
    appendAssessment: (added: Assessment) => void;
    patchVuln: (vulnId: string, update: (latest: Vulnerability) => Vulnerability) => void;
    triggerBanner: (message: string, type: 'error' | 'success', source?: 'nvd' | 'epss' | 'ghsa' | 'euvd', refreshActivity?: boolean) => void;
    hideBanner: () => void;
    projectId?: string;
    variantId?: string;
    /** Origin variant when compare mode is active */
    baseVariantId?: string;
    /** 'difference' or 'intersection' when compare mode is active */
    compareOperation?: string;
    variantIds?: string[];
    multiOperation?: string;
};

const PANEL_CLASS = 'absolute left-0 top-0 z-50 w-full max-w-4xl rounded-[14px] border border-white/10 bg-neutral-900 p-5 text-neutral-100 shadow-[0_16px_40px_-12px_rgba(0,0,0,0.7)]';

function MultiEditBar ({vulnerabilities, selectedVulns, resetVulns, appendAssessment, patchVuln, triggerBanner, hideBanner, projectId, variantId, baseVariantId, compareOperation, variantIds, multiOperation} : Readonly<Props>) {

    const [panelOpened, setPanelOpened] = useState<number>(0)
    const [isLoading, setIsLoading] = useState<boolean>(false)
    const [affectedVariantNames, setAffectedVariantNames] = useState<string[]>([])
    const [isAllVariantsMode, setIsAllVariantsMode] = useState<boolean>(false)
    const loadingLabel = selectedVulns.length === 1 ? 'Editing selected CVE...' : 'Editing selected CVEs...'
    const hasSelection = selectedVulns.length >= 1
    const closePanel = () => {
        if (!isLoading) setPanelOpened(0)
    }

    useEffect(() => {
        if (selectedVulns.length === 0) {
            setPanelOpened(0);
            setIsLoading(false);
        }
    }, [selectedVulns.length]);

    useEffect(() => {
        if (panelOpened === 0 || isLoading) return;

        const handleKeyDown = (event: KeyboardEvent) => {
            if (event.key === 'Escape') {
                setPanelOpened(0);
            }
        };

        document.addEventListener('keydown', handleKeyDown);
        return () => {
            document.removeEventListener('keydown', handleKeyDown);
        };
    }, [panelOpened, isLoading]);

    // Recompute affected variants whenever the status panel opens or the selection changes
    useEffect(() => {
        if (panelOpened !== 1 || selectedVulns.length === 0) {
            setAffectedVariantNames([]);
            setIsAllVariantsMode(false);
            return;
        }
        let cancelled = false;
        (async () => {
            if (variantId) {
                // Compare or single-variant context — resolve names
                const allVariants = await Variants.listAll().catch(() => []);
                const compareMatch = allVariants.find(v => v.id === variantId);
                const names: string[] = compareMatch ? [compareMatch.name] : [variantId];
                // Intersection mode: also include the base (origin) variant
                if (compareOperation === 'intersection' && baseVariantId) {
                    const baseMatch = allVariants.find(v => v.id === baseVariantId);
                    const baseName = baseMatch ? baseMatch.name : baseVariantId;
                    if (!names.includes(baseName)) names.push(baseName);
                }
                if (!cancelled) {
                    setIsAllVariantsMode(false);
                    setAffectedVariantNames(names);
                }
            } else {
                // All-variants context — each CVE may have different variants, show generic message
                if (!cancelled) {
                    setIsAllVariantsMode(true);
                    setAffectedVariantNames([]);
                }
            }
        })();
        return () => { cancelled = true; };
    }, [panelOpened, selectedVulns, variantId, baseVariantId, compareOperation]);

    // Get the status only if ALL selected vulnerabilities have the exact same status
    const uniformStatus = useMemo((): string | undefined => {
        if (selectedVulns.length === 0) return undefined;

        const selectedVulnerabilities = vulnerabilities.filter(vuln => selectedVulns.includes(vuln.id));
        if (selectedVulnerabilities.length === 0) return undefined;

        const firstStatus = selectedVulnerabilities[0].assessments[selectedVulnerabilities[0].assessments.length - 1]?.status;
        const allHaveSameStatus = selectedVulnerabilities.every(vuln => vuln.assessments[vuln.assessments.length - 1]?.status === firstStatus);

        // Debug logging

        // Only return the status if ALL vulnerabilities have the same status
        return allHaveSameStatus ? firstStatus : undefined;
    }, [selectedVulns, vulnerabilities]);

    const addAssessment = async (content: PostAssessment) => {
        const scopedVariants = variantId
            ? [variantId, ...(compareOperation === 'intersection' && baseVariantId ? [baseVariantId] : [])]
            : multiOperation === 'difference' ? variantIds?.slice(0, 1) : variantIds;
        const rows = new Map(vulnerabilities.map(vuln => [vuln.id, vuln]));
        const assessmentRequests = selectedVulns.map(vuln_id => ({
            vuln_id,
            targets: Object.entries(rows.get(vuln_id)?.assessment_targets_by_variant ?? {})
                .filter(([id]) => !scopedVariants || scopedVariants.includes(id))
                .flatMap(([variant_id, packages]) => packages.map(packageId => ({ variant_id, package: packageId }))),
            status: content.status,
            status_notes: content.status_notes,
            justification: content.justification,
            impact_statement: content.impact_statement,
            workaround: content.workaround,
        }));
        const withoutTargets = assessmentRequests.filter(item => item.targets.length === 0);
        if (withoutTargets.length > 0) {
            triggerBanner(`No current package targets for: ${withoutTargets.map(item => item.vuln_id).join(', ')}`, 'error');
            return;
        }

        setIsLoading(true);
        try {
            const response = await fetch(import.meta.env.VITE_API_URL + '/api/assessments/batch', {
                method: 'POST',
                mode: 'cors',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ current_only: true, assessments: assessmentRequests })
            });

            const data = await response.json().catch(() => ({}));

            if (data?.status === 'success' && Array.isArray(data?.assessments)) {
                for (const assessmentData of data.assessments) {
                    const casted = asAssessment(assessmentData);
                    if (!Array.isArray(casted) && typeof casted === "object") {
                        appendAssessment(casted);
                    }
                }

                const vulnCount = data.vuln_count ?? data.count;
                const errorMsg = data.error_count ? ` (${data.error_count} failed)` : '';
                triggerBanner(`Successfully added assessments to ${vulnCount} vulnerabilities${errorMsg}`, 'success');
                resetVulns();
            } else {
                const errorMsg = data?.errors?.length
                    ? `Errors: ${data.errors.map((e: {error?: string}) => e.error).join(', ')}`
                    : `HTTP ${response.status}`;
                triggerBanner(`Failed to add assessments: ${errorMsg}`, 'error');
            }
        } catch (e) {
            triggerBanner(`Failed to add assessments: ${e}`, 'error');
        }

        setIsLoading(false);
        setPanelOpened(0);
    };

    const saveTimeEstimation = async (content: PostTimeEstimate) => {
        const effort = {
            optimistic: content.optimistic.formatAsIso8601(),
            likely: content.likely.formatAsIso8601(),
            pessimistic: content.pessimistic.formatAsIso8601(),
        };
        const rows = new Map(vulnerabilities.map(vuln => [vuln.id, vuln]));
        const targetsByVulnerability = selectedVulns.map(id => ({ id, targets: rows.get(id)?.effort_variant_ids ?? [] }));
        const withoutTargets = targetsByVulnerability.filter(item => item.targets.length === 0);
        if (withoutTargets.length > 0) {
            triggerBanner(`No time estimate targets for: ${withoutTargets.map(item => item.id).join(', ')}`, 'error');
            return;
        }

        const vulnerabilityUpdates = targetsByVulnerability.flatMap(
            ({ id, targets }) => targets.map(variant_id => ({ id, variant_id, effort })),
        );
        setIsLoading(true);
        try {
            const response = await fetch(import.meta.env.VITE_API_URL + '/api/vulnerabilities/batch', {
                method: 'PATCH',
                mode: 'cors',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ vulnerabilities: vulnerabilityUpdates })
            });

            const data = await response.json().catch(() => ({}));

            if (data?.status === 'success' && Array.isArray(data?.vulnerabilities)) {
                // Process successful updates
                for (const vulnData of data.vulnerabilities) {
                    patchVuln(vulnData.id, patchEffort(vulnData.effort));
                }

                const errorMsg = data.error_count ? ` (${data.error_count} failed)` : '';
                triggerBanner(`Successfully updated ${data.count} variant-scoped time estimates${errorMsg}`, 'success');
                resetVulns();
            } else {
                const errorMsg = data?.errors?.length
                    ? `Errors: ${data.errors.map((e: {error?: string}) => e.error).join(', ')}`
                    : `HTTP ${response.status}`;
                triggerBanner(`Failed to save time estimates: ${errorMsg}`, 'error');
            }
        } catch (e) {
            triggerBanner(`Failed to save time estimates: ${e}`, 'error');
        }

        setIsLoading(false);
        setPanelOpened(0);
    }

    return (<>
        {panelOpened > 0 && (
            <div
                data-testid="multi-edit-backdrop"
                className="fixed inset-0 z-30 bg-black/40"
                onMouseDown={closePanel}
            ></div>
        )}

        {isLoading && (
            <div className="absolute inset-0 z-50 flex items-center justify-center bg-black/40">
                <div role="status" className="flex flex-col items-center gap-3 text-white">
                    <Loader2 aria-hidden="true" size={36} className="animate-spin text-sfl-light" />
                    <span className="text-[14px] font-semibold">{loadingLabel}</span>
                </div>
            </div>
        )}

        <div className="relative mb-4 z-40 w-full">
            <div className="flex flex-wrap items-center gap-2 rounded-[14px] border border-cyan-500/30 bg-gradient-to-r from-cyan-800 via-sky-800 to-sky-900 px-3 py-2.5 text-white shadow-[0_8px_24px_-12px_rgba(0,0,0,0.5)]">
                <div className="mr-1 flex items-center gap-2.5">
                    <span className={[
                        "inline-flex h-8 min-w-8 items-center justify-center rounded-full px-2 text-[14px] font-bold tabular-nums transition-colors",
                        hasSelection ? "bg-cyan-400 text-cyan-950" : "bg-white/15 text-white/70"
                    ].join(' ')} data-testid="selected-vulns-count">
                        {selectedVulns.length}
                    </span>
                    <span className="whitespace-nowrap text-[14px] font-medium text-cyan-50">
                        Selected vulnerabilities
                    </span>
                </div>

                {/* Phones collapse the idle bar to its count so it doesn't take half the screen. */}
                <div className={hasSelection ? "contents" : "contents max-sm:hidden"}>
                    <button
                        type="button"
                        className={selectionBarButtonClass()}
                        disabled={!hasSelection}
                        onClick={() => { hideBanner(); resetVulns(); }}
                    >
                        <X aria-hidden="true" size={16} />
                        Reset selection
                    </button>

                    <span aria-hidden="true" className="mx-1 h-6 w-px bg-white/15" />

                    <BulkAssessmentAction
                        key={JSON.stringify([projectId, variantId, baseVariantId, compareOperation, variantIds, multiOperation])}
                        vulnerabilities={vulnerabilities}
                        selectedVulns={selectedVulns}
                        context={{ page: 'vulnerabilities', projectId, variantId, baseVariantId, compareOperation, variantIds, multiOperation }}
                        disabled={isLoading}
                        onPrepare={() => { hideBanner(); setPanelOpened(0); }}
                        onError={message => triggerBanner(message, 'error')}
                    />

                    <button
                        type="button"
                        className={selectionBarButtonClass(panelOpened === 1)}
                        disabled={!hasSelection}
                        aria-pressed={panelOpened === 1}
                        onClick={() => { hideBanner(); setPanelOpened(panelOpened == 1 ? 0 : 1); }}
                    >
                        <PenLine aria-hidden="true" size={16} />
                        Change status
                    </button>

                    <button
                        type="button"
                        className={selectionBarButtonClass(panelOpened === 2)}
                        disabled={!hasSelection}
                        aria-pressed={panelOpened === 2}
                        onClick={() => { hideBanner(); setPanelOpened(panelOpened == 2 ? 0 : 2); }}
                    >
                        <Clock aria-hidden="true" size={16} />
                        Change time estimate
                    </button>
                </div>
            </div>
        </div>

        <div className="relative z-50 w-full">
            <div className={[
                PANEL_CLASS,
                panelOpened == 1 ? 'block' : 'hidden'
            ].join(' ')} data-testid="multi-edit-status-panel">
                <StatusEditor
                    onAddAssessment={(data) => addAssessment(data)}
                    progressBar={undefined}
                    defaultStatus={uniformStatus}
                />
                {(isAllVariantsMode || affectedVariantNames.length > 0) && (
                    <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-white/10 pt-3 text-[13px] text-neutral-300">
                        {isAllVariantsMode ? (
                            <p>Will be applied to all possible variants on each CVE</p>
                        ) : (
                            <>
                                <p>Will be applied to variant{affectedVariantNames.length > 1 ? 's' : ''}:</p>
                                {affectedVariantNames.map(name => <Badge key={name}>{name}</Badge>)}
                            </>
                        )}
                    </div>
                )}
            </div>

            <div className={[
                PANEL_CLASS,
                panelOpened == 2 ? 'block' : 'hidden'
            ].join(' ')} data-testid="multi-edit-time-panel">
                <TimeEstimateEditor
                    onSaveTimeEstimation={(data) => saveTimeEstimation(data)}
                    progressBar={undefined}
                    actualEstimate={{optimistic: '', likely: '', pessimistic: ''}}
                />
            </div>
        </div>
    </>);
}

export default MultiEditBar;
