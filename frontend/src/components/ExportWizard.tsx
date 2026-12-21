import { useEffect, useMemo, useRef, useState } from "react";
import { CheckCircle2, ChevronLeft, ChevronRight, Download, FileText, Loader2, Package, RotateCw } from "lucide-react";
import type { Project } from "../handlers/project";
import type { Variant } from "../handlers/variant";
import { queueExport } from "../handlers/exportQueue";
import { downloadVulnerabilityHistory, sourceLabel } from "../handlers/vulnerabilityHistory";
import ModalShell, { ModalActions, ModalButton } from "./ModalShell";
import type { AgentViewContext } from "../types/agent";
import { Notice, RadioMark, StepList, StepTrack } from "./ExportParts";
import {
    choiceCardClass, emptyStateClass, fieldErrorClass, fieldHintClass, fieldLabelClass, inputClass,
    secondaryButtonClass, segmentClass, segmentGroupClass, selectClass,
} from "../helpers/overviewStyles";
import { checkboxClass, exportCardClass, linkActionClass, stepDescriptionClass, stepHeadingClass } from "../helpers/exportStyles";

export type ExportDocument = {
    id: string;
    category: string[];
    extension: string;
};

type ExportMode = "consolidated" | "per_variant";
type ExportType = "reports" | "sbom" | "history";
type WizardStep = "scope" | "type" | "documents" | "history";

const HISTORY_SOURCES: readonly string[] = ["sbom", "grype", "osv", "scc", "nvd", "epss", "ghsa", "euvd"];
const REFRESH_SOURCES: readonly string[] = ["nvd", "epss", "ghsa", "euvd"];

type Selection = {
    key: string;
    name: string;
    extension: string;
    category: string[];
};

type Props = {
    onAgentContextChange?: (context: AgentViewContext) => void;
    isOpen: boolean;
    embedded?: boolean;
    historyOnly?: boolean;
    scopeLoading?: boolean;
    scopeError?: string;
    onRetryScopeLoad?: () => void;
    project?: Project;
    variants: Variant[];
    documents: ExportDocument[];
    onClose?: () => void;
};

const reportCategories = [
    ["all", "All reports"],
    ["built-in", "Built-in reports"],
    ["custom", "Custom reports"],
] as const;

const documentCategoryLabel = (category: string[]) => {
    if (category.includes("sbom")) return "SBOM format";
    if (category.includes("custom")) return "Custom reports";
    if (category.includes("built-in")) return "Built-in reports";
    return category.join(", ");
};

export default function ExportWizard({ isOpen, embedded = false, historyOnly = false, scopeLoading = false, scopeError,
    onRetryScopeLoad, project, variants, documents, onClose, onAgentContextChange }: Readonly<Props>) {
    const [step, setStep] = useState<WizardStep>("scope");
    const [exportType, setExportType] = useState<ExportType | null>(historyOnly ? "history" : null);
    const [mode, setMode] = useState<ExportMode>("consolidated");
    const [category, setCategory] = useState("all");
    const [selected, setSelected] = useState<Set<string>>(new Set());
    const [enabledDocuments, setEnabledDocuments] = useState<Set<string>>(new Set());
    const [selectedVariantIds, setSelectedVariantIds] = useState<Set<string>>(new Set());
    const [historyMode, setHistoryMode] = useState<"window" | "last_refresh">("window");
    const [historySince, setHistorySince] = useState("");
    const [historyUntil, setHistoryUntil] = useState("");
    const [historyFormat, setHistoryFormat] = useState<"json" | "csv">("json");
    const [historySource, setHistorySource] = useState("");
    const [historyDownloaded, setHistoryDownloaded] = useState(false);
    useEffect(() => {
        if (!isOpen) return;
        onAgentContextChange?.({
            section: `export ${step}`, exportType: exportType ?? undefined, exportMode: mode,
            exportCategory: category,
            selectedVariantIds: [...selectedVariantIds],
            enabledExportDocuments: [...enabledDocuments],
            selectedExportKeys: [...selected].map(key => key.replace('\0', ' (') + ')'),
        });
    }, [isOpen, step, exportType, mode, category, selectedVariantIds, enabledDocuments, selected, onAgentContextChange]);
    const [exporting, setExporting] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const dialogRef = useRef<HTMLDivElement>(null);
    const stepHeadingRef = useRef<HTMLHeadingElement>(null);
    const focusStepHeadingOnChange = useRef(false);

    const selections = useMemo<Selection[]>(() => documents
        .filter(document => !document.category.includes("assets") && !document.id.startsWith("assets/"))
        .flatMap(document =>
        document.extension.split("|").map(extension => {
            const normalizedExtension = extension.trim();
            return {
                key: `${document.id}\0${normalizedExtension}`,
                name: document.id,
                extension: normalizedExtension,
                category: document.category,
            };
        })), [documents]);
    const visibleSelections = selections.filter(selection => {
        if (exportType === "sbom") return selection.category.includes("sbom");
        if (exportType === "reports") {
            return !selection.category.includes("sbom")
                && (category === "all" || selection.category.includes(category));
        }
        return false;
    });
    const selectionGroups = Array.from(visibleSelections.reduce((groups, selection) => {
        const group = groups.get(selection.name) ?? [];
        group.push(selection);
        groups.set(selection.name, group);
        return groups;
    }, new Map<string, Selection[]>()));
    const activeSteps: WizardStep[] = historyOnly
        ? ["scope", "history"]
        : ["scope", "type", exportType === "history" ? "history" : "documents"];
    const stepLabels: Record<WizardStep, string> = {
        scope: "Scope",
        type: "Export type",
        documents: "Documents",
        history: "History options",
    };
    const stepIndex = activeSteps.indexOf(step);

    useEffect(() => {
        if (!isOpen) return;
        setStep("scope");
        setExportType(historyOnly ? "history" : null);
        setMode("consolidated");
        setCategory("all");
        setSelected(new Set());
        setEnabledDocuments(new Set());
        setError(null);
        setHistoryMode("window");
        setHistorySince("");
        setHistoryUntil("");
        setHistoryFormat("json");
        setHistorySource("");
        setHistoryDownloaded(false);
        dialogRef.current?.focus();
    }, [historyOnly, isOpen]);

    useEffect(() => {
        if (isOpen) setSelectedVariantIds(new Set(variants.map(variant => variant.id)));
    }, [isOpen, variants]);

    useEffect(() => {
        if (!focusStepHeadingOnChange.current) return;
        focusStepHeadingOnChange.current = false;
        stepHeadingRef.current?.focus();
    }, [step]);

    if (!isOpen) return null;

    const navigateToStep = (nextStep: WizardStep) => {
        focusStepHeadingOnChange.current = true;
        setError(null);
        setHistoryDownloaded(false);
        setStep(nextStep);
    };

    const toggleSelection = (key: string) => {
        setSelected(current => {
            const next = new Set(current);
            if (next.has(key)) next.delete(key);
            else next.add(key);
            return next;
        });
    };

    const selectVisible = () => {
        setEnabledDocuments(current => new Set([
            ...current,
            ...selectionGroups.map(([name]) => name),
        ]));
        setSelected(current => {
            const next = new Set(current);
            visibleSelections.forEach(selection => next.add(selection.key));
            return next;
        });
    };

    const clearVisible = () => {
        setEnabledDocuments(current => {
            const next = new Set(current);
            selectionGroups.forEach(([name]) => next.delete(name));
            return next;
        });
        setSelected(current => {
            const next = new Set(current);
            visibleSelections.forEach(selection => next.delete(selection.key));
            return next;
        });
    };

    const toggleDocument = (name: string, documentSelections: Selection[]) => {
        const disabling = enabledDocuments.has(name);
        setEnabledDocuments(current => {
            const next = new Set(current);
            if (disabling) next.delete(name);
            else next.add(name);
            return next;
        });
        if (disabling || documentSelections.length === 1) {
            setSelected(current => {
                const next = new Set(current);
                documentSelections.forEach(selection => {
                    if (disabling) next.delete(selection.key);
                    else next.add(selection.key);
                });
                return next;
            });
        }
    };

    const toggleVariant = (variantId: string) => setSelectedVariantIds(current => {
        const next = new Set(current);
        if (next.has(variantId)) next.delete(variantId);
        else next.add(variantId);
        return next;
    });

    const launchExport = async () => {
        if (!project || selectedVariantIds.size === 0 || selected.size === 0) return;
        setExporting(true);
        setError(null);
        try {
            await queueExport({
                project_id: project.id,
                variant_ids: variants
                    .filter(variant => selectedVariantIds.has(variant.id))
                    .map(variant => variant.id),
                mode: exportType === "sbom" ? "per_variant" : mode,
                documents: selections
                    .filter(selection => selected.has(selection.key))
                    .map(({ name, extension }) => ({ name, extension })),
            }, project.name);
            if (embedded) {
                setStep("scope");
                setExportType(null);
                setSelected(new Set());
                setEnabledDocuments(new Set());
                setSelectedVariantIds(new Set(variants.map(variant => variant.id)));
            } else {
                onClose?.();
            }
        } catch (reason) {
            setError(reason instanceof Error ? reason.message : String(reason));
        } finally {
            setExporting(false);
        }
    };

    const sinceTime = new Date(historySince).getTime();
    const untilTime = new Date(historyUntil).getTime();
    const historyRangeValid = historyMode === "last_refresh" || (Number.isFinite(sinceTime)
        && (!historyUntil || (Number.isFinite(untilTime) && untilTime > sinceTime)));

    const launchHistoryExport = async () => {
        if (scopeLoading || scopeError || !project || selectedVariantIds.size === 0 || !historyRangeValid) return;
        setExporting(true);
        setError(null);
        setHistoryDownloaded(false);
        try {
            await downloadVulnerabilityHistory({
                projectId: project.id,
                variantIds: variants.filter(variant => selectedVariantIds.has(variant.id)).map(variant => variant.id),
                source: historySource || undefined,
                format: historyFormat,
                ...(historyMode === "last_refresh" ? { lastRefresh: true } : {
                    since: new Date(sinceTime).toISOString(),
                    until: historyUntil ? new Date(untilTime).toISOString() : undefined,
                }),
            });
            setHistoryDownloaded(true);
        } catch (reason) {
            setError(reason instanceof Error ? reason.message : String(reason));
        } finally {
            setExporting(false);
        }
    };


    const title = historyOnly ? "Export history" : "Generate export";
    const stepCounter = `Step ${stepIndex + 1} of ${activeSteps.length}`;
    const selectedVariantNames = variants.filter(variant => selectedVariantIds.has(variant.id)).map(variant => variant.name);
    const stepItems = activeSteps.map(currentStep => ({
        key: currentStep,
        label: stepLabels[currentStep],
        detail: currentStep === "scope" ? selectedVariantNames.join(", ") : undefined,
    }));
    const isFinalStep = step === "history" || step === "documents";

    const backButton = stepIndex > 0
        ? <ModalButton onClick={() => navigateToStep(activeSteps[stepIndex - 1])} disabled={exporting}>
            <ChevronLeft aria-hidden="true" size={16} strokeWidth={2} />Back
        </ModalButton>
        : null;
    const forwardButton = isFinalStep ? (
        <ModalButton
            variant="primary"
            onClick={step === "history" ? launchHistoryExport : launchExport}
            disabled={exporting || (step === "history"
                ? scopeLoading || !!scopeError || !project || selectedVariantIds.size === 0 || !historyRangeValid
                : selected.size === 0)}
        >
            {exporting
                ? <Loader2 aria-hidden="true" size={16} strokeWidth={2} className="animate-spin" />
                : <Download aria-hidden="true" size={16} strokeWidth={2} />}
            {exporting ? "Preparing export..." : step === "history" ? "Download history" : "Download export"}
        </ModalButton>
    ) : (
        <ModalButton
            variant="primary"
            onClick={() => navigateToStep(activeSteps[stepIndex + 1])}
            disabled={(step === "scope" && (scopeLoading || !!scopeError || !project || selectedVariantIds.size === 0))
                || (step === "type" && exportType === null)}
        >Next<ChevronRight aria-hidden="true" size={16} strokeWidth={2} /></ModalButton>
    );

    const body = <>
        {step === "scope" && <>
            <h3 ref={stepHeadingRef} tabIndex={-1} className={stepHeadingClass}>Project scope</h3>
            {scopeLoading ? <p role="status" className="mt-4 flex items-center gap-2 text-[14px] text-neutral-300">
                <Loader2 aria-hidden="true" size={16} strokeWidth={2} className="animate-spin text-sfl-light" />Loading project and variant scope…
            </p>
                : scopeError ? <Notice tone="error" action={onRetryScopeLoad && <button type="button" onClick={onRetryScopeLoad} className={secondaryButtonClass + " h-8 border-white/30"}>
                    <RotateCw aria-hidden="true" size={14} strokeWidth={2} />Retry loading scope
                </button>}>{scopeError}</Notice>
                    : project ? <>
                <p className={stepDescriptionClass}>Choose the variants to export from <span className="font-semibold text-neutral-50">{project.name}</span>.</p>
                <div className="mt-4">
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                        <h4 className="text-[13px] font-semibold text-neutral-200">Variants ({selectedVariantIds.size} of {variants.length} selected)</h4>
                        {variants.length > 1 && <div className="flex gap-1">
                            <button type="button" onClick={() => setSelectedVariantIds(new Set(variants.map(variant => variant.id)))} className={linkActionClass}>Select all</button>
                            <button type="button" onClick={() => setSelectedVariantIds(new Set())} className={linkActionClass}>Clear</button>
                        </div>}
                    </div>
                    <div data-testid="export-variant-grid" className="mt-2 grid max-h-56 grid-cols-1 gap-0.5 overflow-y-auto pr-1">
                        {variants.map(variant => <label key={variant.id} className="flex h-9 cursor-pointer items-center gap-3 rounded-lg px-2 text-[14px] text-neutral-100 transition-colors hover:bg-white/5">
                            <input type="checkbox" checked={selectedVariantIds.has(variant.id)} onChange={() => toggleVariant(variant.id)} className={checkboxClass} />
                            <span className="truncate">{variant.name}</span>
                        </label>)}
                    </div>
                    {variants.length === 0 && <p className={`${emptyStateClass} mt-2 py-6`}>This project has no variants.</p>}
                </div>
                <p className="mt-4 text-[13px] text-neutral-400">Use the project selector in the navigation bar to export another project.</p>
            </> : <Notice tone="warning">Select a project from the navigation bar before creating an export.</Notice>}
        </>}

        {step === "type" && <>
            <h3 ref={stepHeadingRef} tabIndex={-1} className={stepHeadingClass}>What do you want to export?</h3>
            <p className={stepDescriptionClass}>Choose one export family and configure its options in the final step.</p>
            <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-2">
                {([
                    ["reports", FileText, "Reports", "Built-in and custom reports, combined or generated separately for each variant."],
                    ["sbom", Package, "SBOM files", "Generated per variant and downloaded together as a ZIP archive."],
                ] as const).map(([value, Icon, label, description]) => (
                    <label key={value} className={`${choiceCardClass(exportType === value)} flex-col p-5 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-sfl-light`}>
                        <input type="radio" name="export-type" checked={exportType === value} onChange={() => {
                            setExportType(value);
                            if (value === "sbom") setMode("per_variant");
                            setSelected(new Set());
                            setEnabledDocuments(new Set());
                        }} className="sr-only" />
                        <span className="flex w-full items-start justify-between">
                            <span aria-hidden="true" className="flex h-10 w-10 items-center justify-center rounded-[10px] bg-white/10 text-neutral-100"><Icon size={20} strokeWidth={2} /></span>
                            <RadioMark checked={exportType === value} />
                        </span>
                        <span>
                            <span className="block text-[15px] font-semibold text-neutral-50">{label}</span>
                            <span className="mt-1.5 block text-[14px] text-neutral-300">{description}</span>
                        </span>
                    </label>
                ))}
            </div>
            {exportType === "reports" && <fieldset className="mt-6 rounded-[12px] border border-white/10 px-5 pb-5 pt-1">
                <legend className="px-2"><h4 className="text-[14px] font-semibold text-neutral-50">Output layout</h4></legend>
                <p className="text-[13px] text-neutral-300">Choose how project variants are represented in the archive.</p>
                <div className="mt-3 space-y-3">
                    {([
                        ["consolidated", "One combined report per template", "Each selected template generates one report combining data from all selected variants."],
                        ["per_variant", "One report per variant and template", "Each selected template generates a separate report for every selected variant."],
                    ] as const).map(([value, label, description]) => (
                        <label key={value} className="flex cursor-pointer items-start gap-3">
                            <input type="radio" name="export-mode" checked={mode === value} onChange={() => setMode(value)} className={`${checkboxClass} mt-0.5`} />
                            <span>
                                <span className="block text-[14px] font-medium text-neutral-50">{label}</span>
                                <span className="block text-[13px] text-neutral-300">{description}</span>
                            </span>
                        </label>
                    ))}
                </div>
            </fieldset>}
        </>}

        {step === "history" && <>
            <h3 ref={stepHeadingRef} tabIndex={-1} className={stepHeadingClass}>Export vulnerability history</h3>
            <p className={stepDescriptionClass}>Export recorded changes for vulnerabilities in the selected variants&apos; current active scope.</p>
            <fieldset disabled={exporting} className="mt-4">
                <legend className="mb-2 text-[14px] font-semibold text-neutral-50">History selection</legend>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    {([
                        ["window", "Time window", "Changes recorded between two dates."],
                        ["last_refresh", "Latest refresh", "For each vulnerability, the changes from the most recent refresh that updated it."],
                    ] as const).map(([value, label, description]) => (
                        <label key={value} className={choiceCardClass(historyMode === value)}>
                            <input type="radio" name="history-mode" checked={historyMode === value} onChange={() => {
                                setHistoryMode(value);
                                if (value === "last_refresh" && !REFRESH_SOURCES.includes(historySource)) setHistorySource("");
                                setHistoryDownloaded(false);
                            }} className={`${checkboxClass} mt-0.5`} />
                            <span>
                                <span className="block text-[14px] font-semibold text-neutral-50">{label}</span>
                                <span className="mt-0.5 block text-[13px] text-neutral-300">{description}</span>
                            </span>
                        </label>
                    ))}
                </div>
            </fieldset>
            {historyMode === "window" && <p className={`${fieldHintClass} mt-3`}>Times use your local timezone ({Intl.DateTimeFormat().resolvedOptions().timeZone}) and are converted to UTC for export. The start is inclusive; the end is exclusive.</p>}
            <fieldset disabled={exporting} className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                {historyMode === "window" && <>
                    <label className="block">
                        <span className={fieldLabelClass}>Since (required)</span>
                        <input type="datetime-local" step="1" required value={historySince} onChange={event => { setHistorySince(event.target.value); setHistoryDownloaded(false); }} className={`${inputClass} [color-scheme:dark]`} />
                    </label>
                    <label className="block">
                        <span className={fieldLabelClass}>Until (optional)</span>
                        <input type="datetime-local" step="1" value={historyUntil} aria-invalid={historySince && historyUntil && !historyRangeValid ? true : undefined} onChange={event => { setHistoryUntil(event.target.value); setHistoryDownloaded(false); }} className={`${inputClass} [color-scheme:dark]`} />
                    </label>
                </>}
                <label className="block">
                    <span className={fieldLabelClass}>History format</span>
                    <select value={historyFormat} onChange={event => { setHistoryFormat(event.target.value === "csv" ? "csv" : "json"); setHistoryDownloaded(false); }} className={selectClass}>
                        <option value="json">JSON</option>
                        <option value="csv">CSV</option>
                    </select>
                </label>
                <label className="block">
                    <span className={fieldLabelClass}>History source</span>
                    <select value={historySource} onChange={event => { setHistorySource(event.target.value); setHistoryDownloaded(false); }} className={selectClass}>
                        <option value="">All sources</option>
                        {(historyMode === "last_refresh" ? REFRESH_SOURCES : HISTORY_SOURCES).map(source =>
                            <option key={source} value={source}>{sourceLabel(source)}</option>)}
                    </select>
                </label>
            </fieldset>
            {historyMode === "window" && historySince && historyUntil && !historyRangeValid && <p role="alert" className={fieldErrorClass}>Until must be later than Since.</p>}
            <p className={`${fieldHintClass} mt-3`}>{historyMode === "window"
                ? "Leave Until empty to include all recorded changes since the start. An empty export is valid and does not prove a refresh completed successfully. Concurrent operations can contribute changes in the same window."
                : "Only refreshes that changed a vulnerability are considered; a vulnerability left unchanged by every refresh is omitted."}</p>
            {error && <Notice tone="error">{error}</Notice>}
            {historyDownloaded && <p role="status" className="mt-3 flex items-center gap-2 text-[14px] font-medium text-emerald-300">
                <CheckCircle2 aria-hidden="true" size={16} strokeWidth={2} />History download started.
            </p>}
        </>}

        {step === "documents" && <>
            <h3 ref={stepHeadingRef} tabIndex={-1} className={stepHeadingClass}>Select {exportType === "sbom" ? "SBOM files" : "reports"}</h3>
            <p className={stepDescriptionClass}>Choose every file to include in the export.</p>
            <div className="mt-4 flex flex-wrap items-center gap-3">
                {exportType === "reports" && <div className={segmentGroupClass}>
                    {reportCategories.map(([key, label]) => <button key={key} type="button" aria-pressed={category === key} onClick={() => setCategory(key)} className={segmentClass(category === key)}>{label}</button>)}
                </div>}
                <div className="ml-auto flex flex-wrap items-center gap-1">
                    <span className="mr-2 text-[13px] text-neutral-300 tabular-nums">{selected.size} selected</span>
                    <button type="button" onClick={selectVisible} className={linkActionClass}>Select visible</button>
                    <button type="button" onClick={clearVisible} className={linkActionClass}>Clear visible</button>
                </div>
            </div>
            <div className={`mt-4 grid grid-cols-1 gap-3 overflow-y-auto pr-1 ${embedded ? "max-h-96" : "max-h-56"}`}>
                {selectionGroups.map(([name, documentSelections]) => {
                    const documentEnabled = enabledDocuments.has(name);
                    const multipleFormats = documentSelections.length > 1;
                    return <fieldset key={name} className={`rounded-[12px] border px-4 py-3 transition-colors ${documentEnabled ? "border-sfl-light/70 bg-cyan-900/20" : "border-white/10 bg-white/[0.02]"}`}>
                        <legend className="sr-only">{name}</legend>
                        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
                            <label className="flex cursor-pointer items-center gap-2 text-[14px] text-neutral-100">
                                <input type="checkbox" checked={documentEnabled} onChange={() => toggleDocument(name, documentSelections)} className={checkboxClass} />
                                Include
                            </label>
                            <div className="min-w-0 flex-1">
                                <p aria-hidden="true" className="truncate text-[14px] font-semibold text-neutral-50">{name}</p>
                                <p className="text-[12px] text-neutral-400">{documentCategoryLabel(documentSelections[0].category)}</p>
                            </div>
                            <div className={`flex flex-wrap items-center gap-4 ${documentEnabled ? "" : "opacity-50"}`}>
                                {documentSelections.map(selection => <label key={selection.key} className={`flex items-center gap-1.5 text-[13px] font-medium uppercase text-neutral-200 ${documentEnabled && multipleFormats ? "cursor-pointer" : "cursor-not-allowed"}`}>
                                    <input type="checkbox" checked={selected.has(selection.key)} disabled={!documentEnabled || !multipleFormats} onChange={() => toggleSelection(selection.key)} className={checkboxClass} />
                                    {selection.extension}
                                </label>)}
                            </div>
                        </div>
                    </fieldset>;
                })}
                {visibleSelections.length === 0 && <p className={`${emptyStateClass} py-8`}>No documents in this category.</p>}
            </div>
            {error && <Notice tone="error">{error}</Notice>}
        </>}
    </>;

    if (embedded) {
        return (
            <div ref={dialogRef} role="region" aria-labelledby="export-wizard-title" tabIndex={-1} className={`${exportCardClass} text-neutral-100 outline-none`}>
                <h2 id="export-wizard-title" className="sr-only">{title}</h2>
                <div className="border-b border-white/10 px-6 py-4">
                    <StepTrack steps={stepItems} current={stepIndex} />
                </div>
                <div className="px-6 py-6">{body}</div>
                <div className="grid grid-cols-[1fr_auto_1fr] items-center gap-3 border-t border-white/10 px-6 py-4">
                    <div>{backButton}</div>
                    <p className="text-[13px] text-neutral-400">{stepCounter}</p>
                    <div className="flex justify-end">{forwardButton}</div>
                </div>
            </div>
        );
    }

    return (
        <ModalShell
            isOpen={isOpen}
            title={title}
            subtitle={stepCounter}
            titleId="export-wizard-title"
            onClose={() => onClose?.()}
            closeLabel="Close export wizard"
            closeDisabled={exporting}
            closeOnEscape={!exporting}
            closeOnBackdrop={!exporting}
            size="large"
            panelRef={dialogRef}
            panelTabIndex={-1}
            contentClassName="min-h-80"
            footer={<ModalActions align={backButton ? "between" : "end"}>{backButton}{forwardButton}</ModalActions>}
            headerContent={<StepList steps={stepItems} current={stepIndex} />}
        >
            {body}
        </ModalShell>
    );
}
