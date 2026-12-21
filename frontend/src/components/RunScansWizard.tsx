import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { CircleHelp, LoaderCircle, Play } from "lucide-react";
import type { Variant } from "../handlers/variant";
import type { ScanConfiguration } from "../handlers/project";
import { refreshSourcesForScans } from "../helpers/refreshSources";
import ModalShell, { ModalActions, ModalButton } from "./ModalShell";
import { choiceCardClass } from "../helpers/overviewStyles";
import { checkClass, dialogHeadingClass, dialogPanelClass, dialogTextClass, linkButtonClass, smallOutlineButtonClass } from "../helpers/dialogStyles";

type Props = {
    isOpen: boolean;
    variants: Variant[];
    selectedVariantIds: Set<string>;
    selectedScanTypes: Set<string>;
    selectedRefreshTypes: Set<string>;
    refreshMode: "complete" | "custom";
    excludeKernel: boolean;
    nativeConfigurations: Record<string, ScanConfiguration>;
    configurationLoading?: boolean;
    configurationError?: string | null;
    launchError?: string | null;
    onNativeConfigurationChange: (projectId: string, configuration: ScanConfiguration) => void;
    onClose: () => void;
    onToggleVariant: (variantId: string) => void;
    onToggleScanType: (scanType: string) => void;
    onToggleRefreshType: (refreshType: string) => void;
    onRefreshModeChange: (mode: "complete" | "custom") => void;
    onSelectAllVariants: () => void;
    onSelectNoVariants: () => void;
    onExcludeKernelChange: (exclude: boolean) => void;
    onLaunch: () => void;
};

const scanTypes = [
    { key: "grype", label: "Grype", description: "Matches SBOM packages against Grype vulnerability databases." },
    { key: "nvd", label: "NVD CPE", description: "Matches package CPEs against National Vulnerability Database records." },
    { key: "osv", label: "OSV", description: "Queries the Open Source Vulnerabilities database for affected package versions." },
    { key: "scc", label: "sbom-cve-check", description: "Checks the SBOM against CVE data using sbom-cve-check." },
] as const;

const refreshTypes = [
    { key: "nvd", label: "FKIE", description: "Refresh local NVD-FKIE data for newly discovered CVEs." },
    { key: "epss", label: "EPSS", description: "Refresh exploit prediction scores for newly discovered CVEs." },
    { key: "euvd", label: "ENISA EUVD", description: "Refresh EU vulnerability data for newly discovered CVEs." },
] as const;

const stepLabels = ["Scans", "Variants", "Filters", "Refresh", "Review"] as const;
const reviewStep = stepLabels.length;

export default function RunScansWizard({
    isOpen,
    variants,
    selectedVariantIds,
    selectedScanTypes,
    selectedRefreshTypes,
    refreshMode,
    excludeKernel,
    nativeConfigurations,
    configurationLoading = false,
    configurationError = null,
    launchError = null,
    onNativeConfigurationChange,
    onClose,
    onToggleVariant,
    onToggleScanType,
    onToggleRefreshType,
    onRefreshModeChange,
    onSelectAllVariants,
    onSelectNoVariants,
    onExcludeKernelChange,
    onLaunch,
}: Readonly<Props>) {
    const [step, setStep] = useState(1);
    const [showKernelHelp, setShowKernelHelp] = useState(false);
    const dialogRef = useRef<HTMLDivElement>(null);

    useEffect(() => {
        if (!isOpen) return;
        setStep(1);
        setShowKernelHelp(false);
        dialogRef.current?.focus();
    }, [isOpen]);

    if (!isOpen) return null;

    const availableRefreshTypes: Set<string> = refreshSourcesForScans(selectedScanTypes);
    const effectiveRefreshTypes = refreshMode === "complete"
        ? availableRefreshTypes
        : new Set([...selectedRefreshTypes].filter(type => availableRefreshTypes.has(type)));
    const selectedProjectIds = [...new Set(variants.filter(variant => selectedVariantIds.has(variant.id)).map(variant => variant.project_id))];
    const nativeGroups = selectedProjectIds.filter(projectId => nativeConfigurations[projectId]);
    const projectLabel = (projectId: string) => variants.filter(variant => variant.project_id === projectId).map(variant => variant.name).join(", ");
    const nextDisabled = (step === 1 && selectedScanTypes.size === 0)
        || (step === 2 && selectedVariantIds.size === 0)
        || (step === 3 && (configurationLoading || !!configurationError));
    const footer = (
        <ModalActions align="between">
            {step === 1
                ? <ModalButton onClick={onClose}>Cancel</ModalButton>
                : <ModalButton onClick={() => setStep(value => value - 1)}>Back</ModalButton>}
            {step < reviewStep ? (
                <ModalButton variant="primary" onClick={() => setStep(value => value + 1)} disabled={nextDisabled}>Next</ModalButton>
            ) : (
                <ModalButton variant="primary" onClick={onLaunch} disabled={configurationLoading || !!configurationError}><Play aria-hidden="true" size={16} strokeWidth={2} />Launch scans</ModalButton>
            )}
        </ModalActions>
    );
    const reviewRow = (heading: string, editLabel: string, target: number, body: ReactNode) => (
        <section className={`${dialogPanelClass} flex items-center justify-between gap-4 px-4 py-3`}>
            <div className="min-w-0">
                <h4 className="text-[14px] font-semibold text-neutral-50">{heading}</h4>
                <div className="mt-0.5 break-words text-[13px] text-neutral-300">{body}</div>
            </div>
            <button type="button" onClick={() => setStep(target)} className={smallOutlineButtonClass} aria-label={editLabel}>Edit</button>
        </section>
    );

    return (
        <ModalShell
            isOpen={isOpen}
            title="Run scans"
            subtitle={`Step ${step} of ${reviewStep}`}
            titleId="scan-wizard-title"
            onClose={onClose}
            closeLabel="Close scan wizard"
            size="standard"
            panelRef={dialogRef}
            panelTabIndex={-1}
            contentClassName="min-h-72 px-6 py-5"
            footer={footer}
            headerContent={
                <ol className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-[13px] font-semibold">
                    {stepLabels.map((label, index) => (
                        <li key={label} aria-current={index + 1 === step ? "step" : undefined} className={index + 1 <= step ? "text-sfl-link" : "text-neutral-400"}>
                            <span className="mr-1">{index + 1}.</span>{label}
                        </li>
                    ))}
                </ol>
            }
        >
            {launchError && <p role="alert" className="mb-4 rounded-[10px] border border-red-500/40 bg-red-950/40 px-3 py-2 text-[13px] text-red-200">{launchError}</p>}
            {step === 1 && <>
                <h3 className={dialogHeadingClass}>Select scans</h3>
                <p className={dialogTextClass}>Choose the vulnerability scanners to run.</p>
                <div className="mt-4 grid grid-cols-1 gap-3">
                    {scanTypes.map(({ key, label, description }) => (
                        <label key={key} className={choiceCardClass(selectedScanTypes.has(key))}>
                            <input type="checkbox" checked={selectedScanTypes.has(key)} onChange={() => onToggleScanType(key)} className={`${checkClass} mt-0.5`} />
                            <span className="flex flex-col"><span className="text-[14px] font-semibold text-neutral-50">{label}</span><span className="mt-0.5 text-[13px] text-neutral-300">{description}</span></span>
                        </label>
                    ))}
                </div>
            </>}

            {step === 2 && <>
                <h3 className={dialogHeadingClass}>Select context variants</h3>
                <p className={dialogTextClass}>Choose the variants whose SBOMs should be scanned.</p>
                <div className="mt-4 flex items-center justify-between gap-3">
                    <span className="text-[13px] font-semibold text-neutral-100">Context variants</span>
                    {variants.length > 1 && <div className="flex gap-4">
                        <button type="button" onClick={onSelectAllVariants} className={linkButtonClass}>Select all</button>
                        <button type="button" onClick={onSelectNoVariants} className={linkButtonClass}>Select none</button>
                    </div>}
                </div>
                <div className="mt-3 grid max-h-72 grid-cols-1 gap-3 overflow-y-auto p-0.5">
                    {variants.length === 0 && <span className="text-[13px] text-neutral-400">No variants found</span>}
                    {variants.map((variant) => (
                        <label key={variant.id} className={`${choiceCardClass(selectedVariantIds.has(variant.id))} items-center py-3`}>
                            <input type="checkbox" checked={selectedVariantIds.has(variant.id)} onChange={() => onToggleVariant(variant.id)} className={checkClass} />
                            <span className="truncate text-[14px] font-semibold text-neutral-50">{variant.name}</span>
                        </label>
                    ))}
                </div>
            </>}

            {step === 3 && <>
                <h3 className={dialogHeadingClass}>Package filters</h3>
                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                    <h4 className="text-[14px] font-semibold text-neutral-100">Exclude kernel companion packages?</h4>
                    <button type="button" onClick={() => setShowKernelHelp(value => !value)} aria-expanded={showKernelHelp} className={`${linkButtonClass} inline-flex items-center gap-1.5`}>
                        <CircleHelp aria-hidden="true" size={14} strokeWidth={2} />Why exclude kernel packages?
                    </button>
                </div>
                {showKernelHelp && <p className="mt-2 rounded-[10px] border border-sky-700/40 bg-sky-950/40 p-3 text-[13px] leading-relaxed text-sky-100">Yocto kernel recipes create many companion packages that share the same kernel CPE. Excluding those companions avoids duplicate findings and slower scans while retaining CVE coverage for the real kernel package.</p>}
                <div className="mt-3 grid grid-cols-2 gap-3">
                    <label className={choiceCardClass(excludeKernel)}>
                        <input type="radio" name="exclude-kernel" checked={excludeKernel} onChange={() => onExcludeKernelChange(true)} className={`${checkClass} mt-0.5`} />
                        <span className="flex flex-col"><span className="text-[14px] font-semibold text-neutral-50">Yes</span><span className="mt-0.5 text-[13px] text-neutral-300">Avoid duplicate kernel findings.</span></span>
                    </label>
                    <label className={choiceCardClass(!excludeKernel)}>
                        <input type="radio" name="exclude-kernel" checked={!excludeKernel} onChange={() => onExcludeKernelChange(false)} className={`${checkClass} mt-0.5`} />
                        <span className="flex flex-col"><span className="text-[14px] font-semibold text-neutral-50">No</span><span className="mt-0.5 text-[13px] text-neutral-300">Scan every kernel-related package.</span></span>
                    </label>
                </div>
                <p className="mt-3 text-[13px] text-neutral-400">The main kernel package is always scanned.</p>
                <section aria-label="Native packages to scan" className="mt-5">
                    <h4 className="text-[14px] font-semibold text-neutral-100">Native packages to scan</h4>
                    <p className="mt-1 text-[12px] leading-relaxed text-neutral-400">Select the Yocto build-host packages you want to scan. Unchecked packages ending in -native will be skipped; other packages are unaffected.</p>
                    {configurationLoading && <p role="status" className="mt-4 flex items-center gap-2 text-[13px] text-neutral-300"><LoaderCircle aria-hidden="true" size={16} className="animate-spin text-cyan-300" />Loading native package preferences...</p>}
                    {configurationError && <p role="alert" className="mt-4 rounded-[10px] border border-red-500/40 bg-red-950/40 px-3 py-2 text-[13px] text-red-200">{configurationError}</p>}
                    {!configurationLoading && !configurationError && nativeGroups.map(projectId => {
                        const configuration = nativeConfigurations[projectId];
                        const packageNames = [...new Set([
                            "gcc-native", "g++-native", "cmake-native",
                            ...configuration.native_packages, ...configuration.native_package_exceptions,
                        ].map(name => name.trim().toLowerCase()))].sort();
                        const exceptions = new Set(configuration.native_package_exceptions.map(name => name.trim().toLowerCase()));
                        const selectedNames = configuration.exclude_native
                            ? packageNames.filter(name => exceptions.has(name))
                            : packageNames;
                        return <fieldset key={projectId} className="mt-3 min-w-0">
                            <legend className={nativeGroups.length > 1 ? "max-w-full break-words text-[13px] font-semibold text-neutral-100" : "sr-only"}>{nativeGroups.length > 1 ? projectLabel(projectId) : "Package selection"}</legend>
                            <div className="mt-1 flex flex-wrap items-center justify-between gap-2">
                                <span className="text-[13px] text-neutral-400" aria-live="polite">{selectedNames.length} of {packageNames.length} selected</span>
                                <div className="flex gap-4">
                                    <button type="button" disabled={!configuration.exclude_native}
                                        onClick={() => onNativeConfigurationChange(projectId, { ...configuration, exclude_native: false })}
                                        className={linkButtonClass}>Select all</button>
                                    <button type="button" disabled={selectedNames.length === 0}
                                        onClick={() => onNativeConfigurationChange(projectId, { ...configuration, exclude_native: true, native_package_exceptions: [] })}
                                        className={linkButtonClass}>Unselect all</button>
                                </div>
                            </div>
                            <ul aria-label="Native packages" className={`${dialogPanelClass} mt-3 max-h-48 space-y-0.5 overflow-y-auto px-4 py-2`}>
                                {packageNames.map(name => {
                                    const selected = selectedNames.includes(name);
                                    return <li key={name}>
                                        <label className="flex min-w-0 cursor-pointer items-center gap-3 py-1 font-mono text-[13px] text-neutral-200 hover:text-white">
                                            <input type="checkbox" className={checkClass}
                                                checked={selected}
                                                onChange={event => onNativeConfigurationChange(projectId, {
                                                    ...configuration,
                                                    exclude_native: true,
                                                    native_package_exceptions: event.target.checked
                                                        ? [...selectedNames, name]
                                                        : selectedNames.filter(value => value !== name),
                                                })} />
                                            <span className="min-w-0 break-all">{name}</span>
                                        </label>
                                    </li>;
                                })}
                            </ul>
                        </fieldset>;
                    })}
                </section>
            </>}

            {step === 4 && <>
                <h3 className={dialogHeadingClass}>Refresh data</h3>
                <p className={dialogTextClass}>Optionally refresh data for vulnerabilities found by this scan.</p>
                <div className="mt-4 grid grid-cols-2 gap-3">
                    {([
                        ["complete", "Complete refresh", "Refresh every source applicable to the selected scans."],
                        ["custom", "Custom refresh", "Choose which applicable sources to refresh."],
                    ] as const).map(([mode, label, description]) => (
                        <label key={mode} className={choiceCardClass(refreshMode === mode)}>
                            <input type="radio" name="refresh-mode" checked={refreshMode === mode} onChange={() => onRefreshModeChange(mode)} className={`${checkClass} mt-0.5`} />
                            <span className="flex flex-col"><span className="text-[14px] font-semibold text-neutral-50">{label}</span><span className="mt-0.5 text-[13px] text-neutral-300">{description}</span></span>
                        </label>
                    ))}
                </div>
                {availableRefreshTypes.size === 0 && <p className="mt-4 text-[13px] text-neutral-400">The selected scans do not produce CVEs that can be refreshed.</p>}
                {refreshMode === "custom" && availableRefreshTypes.size > 0 && <div className="mt-3 grid grid-cols-1 gap-3">
                    {refreshTypes.filter(({ key }) => availableRefreshTypes.has(key)).map(({ key, label, description }) => (
                        <label key={key} className={choiceCardClass(selectedRefreshTypes.has(key))}>
                            <input type="checkbox" checked={selectedRefreshTypes.has(key)} onChange={() => onToggleRefreshType(key)} className={`${checkClass} mt-0.5`} />
                            <span className="flex flex-col"><span className="text-[14px] font-semibold text-neutral-50">{label}</span><span className="mt-0.5 text-[13px] text-neutral-300">{description}</span></span>
                        </label>
                    ))}
                </div>}
            </>}

            {step === reviewStep && <>
                <h3 className={dialogHeadingClass}>Review and launch</h3>
                <p className={dialogTextClass}>Check the launch configuration before starting the scan queue.</p>
                <div className="mt-4 space-y-3">
                    {reviewRow("Scans", "Edit scans", 1, scanTypes.filter(({ key }) => selectedScanTypes.has(key)).map(({ label }) => label).join(", "))}
                    {reviewRow("Context variants", "Edit context variants", 2, variants.filter(variant => selectedVariantIds.has(variant.id)).map(variant => variant.name).join(", "))}
                    {reviewRow("Package filters", "Edit package filters", 3, <>
                        <p>Kernel companions: {excludeKernel ? "Excluded" : "Included"}</p>
                        {nativeGroups.map(projectId => {
                            const configuration = nativeConfigurations[projectId];
                            return <p key={projectId} className="mt-0.5">
                                {nativeGroups.length > 1 && <>{projectLabel(projectId)}: </>}
                                Native packages to scan: {configuration.exclude_native ? configuration.native_package_exceptions.join(", ") || "None" : "All"}
                            </p>;
                        })}
                    </>)}
                    {reviewRow("Vulnerability data refresh", "Edit vulnerability data refresh", 4, refreshTypes.filter(({ key }) => effectiveRefreshTypes.has(key)).map(({ label }) => label).join(", ") || "No refresh selected")}
                </div>
            </>}
        </ModalShell>
    );
}
