import { useState, useEffect, useRef } from "react";
import { AlertTriangle, ArrowLeftRight, Check, Copy, Info, LoaderCircle } from "lucide-react";
import Variants from "../handlers/variant";
import type {
    Variant,
    CopyMatchMode,
    CopyCondition,
    CopyAssessmentsPreview,
    CopyAssessmentsPreviewGroup,
    CopyAssessmentsPreviewCandidate,
    CopyAssessmentsPreviewUnsupported,
    CopyAssessmentsSelection,
} from "../handlers/variant";
import CopyAssessmentsReviewModal from "../components/CopyAssessmentsReviewModal";
import { SettingsCard, StepHeading } from "../components/SettingsParts";
import { choiceCardClass, fieldLabelClass, outlineButtonClass, primaryButtonClass, selectClass } from "../helpers/overviewStyles";

type Props = {
    /** Project currently selected in the global selector; drives the variant lists. */
    projectId?: string;
    onDataChanged?: (message?: string) => void;
};

type CopyRoute = "within" | "between";

function Transfer({ projectId, onDataChanged }: Readonly<Props>) {
    // ---- Unmount guard for async operations ----
    const unmountedRef = useRef(false);
    useEffect(() => {
        unmountedRef.current = false;
        return () => { unmountedRef.current = true; };
    }, []);

    // The active project comes from the global project/variant selector.
    const customProjectId = projectId ?? "";

    // ---- Copy Custom Assessments state ----
    const [customProjectVariants, setCustomProjectVariants] = useState<Variant[]>([]);
    const [copyRoute, setCopyRoute] = useState<CopyRoute>("within");
    const [copySourceId, setCopySourceId] = useState<string>("");
    const [copyTargetId, setCopyTargetId] = useState<string>("");
    const [copyMatchMode, setCopyMatchMode] = useState<CopyMatchMode>("ignore_version");
    const [copyVersionPrecision, setCopyVersionPrecision] = useState<number>(1);
    const [copyCondition, setCopyCondition] = useState<CopyCondition>("no_custom");
    const [copyBusy, setCopyBusy] = useState(false);
    const [copyMsg, setCopyMsg] = useState<string | null>(null);
    const [copyPreviewBusy, setCopyPreviewBusy] = useState(false);
    const [copyPreviewError, setCopyPreviewError] = useState<string | null>(null);
    const [copyPreview, setCopyPreview] = useState<CopyAssessmentsPreview | null>(null);
    const [copyPreviewUnavailableMsg, setCopyPreviewUnavailableMsg] = useState<string | null>(null);
    const [copyReviewOpen, setCopyReviewOpen] = useState(false);
    const [copyReviewGroups, setCopyReviewGroups] = useState<CopyAssessmentsPreviewGroup[]>([]);
    const [reviewKey, setReviewKey] = useState(0);
    const copyWithinVariant = copyRoute === "within";
    const copySelectionReady = Boolean(
        copySourceId && copyTargetId && (copyWithinVariant || copySourceId !== copyTargetId)
    );

    // ---- Handlers ----
    const handleCopyFromReview = async (selections: CopyAssessmentsSelection[]) => {
        setCopyReviewOpen(false);
        if (!copySelectionReady || copyBusy) return;
        setCopyBusy(true);
        setCopyMsg(null);
        try {
            const result = await Variants.copyAssessments(
                copySourceId,
                copyTargetId,
                copyMatchMode,
                copyVersionPrecision,
                selections,
                copyCondition,
            );
            setCopyMsg(result.message);
            onDataChanged?.("Copying assessments...");
        } catch (e: any) {
            setCopyMsg(e.message);
        } finally {
            setCopyBusy(false);
        }
    };

    const handleOpenReview = () => {
        if (!copyPreview) return;
        let groups: CopyAssessmentsPreviewGroup[];
        if (copyPreview.mode === "exact") {
            // Convert flat entries to groups — one candidate per group, all pre-selected
            groups = (copyPreview.entries ?? []).map(
                (entry): CopyAssessmentsPreviewGroup => ({
                    source_assessment_id: entry.source_assessment_id,
                    source_finding_id:    entry.source_finding_id,
                    vulnerability_id:     entry.vulnerability_id,
                    source_package:       entry.source_package,
                    assessment_details:   entry.assessment_details,
                    candidates: [{
                        target_finding_id:  entry.target_finding_id,
                        target_package:     entry.target_package,
                        already_has_custom: entry.already_has_custom ?? false,
                        selected:           entry.selected ?? !(entry.already_has_custom ?? false),
                    } satisfies CopyAssessmentsPreviewCandidate],
                })
            );
        } else {
            groups = copyPreview.groups ?? [];
        }
        setCopyReviewGroups(groups);
        setReviewKey((k) => k + 1);
        setCopyReviewOpen(true);
    };

    // ---- Effects ----
    useEffect(() => {
        // Reset any in-progress selection whenever the active project changes.
        setCopySourceId("");
        setCopyTargetId("");
        setCopyMsg(null);
        setCopyPreview(null);
        setCopyPreviewError(null);
        setCopyPreviewUnavailableMsg(null);
        setCopyPreviewBusy(false);
        if (!customProjectId) {
            setCustomProjectVariants([]);
            return;
        }
        Variants.list(customProjectId)
            .then(setCustomProjectVariants)
            .catch(() => setCustomProjectVariants([]));
    }, [customProjectId]);

    useEffect(() => {
        if (!customProjectId || !copySelectionReady) {
            setCopyPreview(null);
            setCopyPreviewError(null);
            setCopyPreviewUnavailableMsg(null);
            setCopyPreviewBusy(false);
            return;
        }

        let cancelled = false;
        setCopyPreviewBusy(true);
        setCopyPreviewError(null);
        setCopyPreviewUnavailableMsg(null);

        Variants.previewCopyAssessments(copySourceId, copyTargetId, copyMatchMode, copyVersionPrecision, copyCondition)
            .then((data) => {
                if (cancelled || unmountedRef.current) return;
                if ((data as CopyAssessmentsPreviewUnsupported).unsupported) {
                    setCopyPreview(null);
                    setCopyPreviewUnavailableMsg(data.message);
                    return;
                }
                setCopyPreview(data as CopyAssessmentsPreview);
            })
            .catch((e: any) => {
                if (cancelled || unmountedRef.current) return;
                setCopyPreview(null);
                setCopyPreviewUnavailableMsg(null);
                setCopyPreviewError(e?.message || "Failed to generate preview.");
            })
            .finally(() => {
                if (cancelled || unmountedRef.current) return;
                setCopyPreviewBusy(false);
            });

        return () => { cancelled = true; };
    }, [customProjectId, copySelectionReady, copySourceId, copyTargetId, copyMatchMode, copyVersionPrecision, copyCondition]);

    const choiceDisabled = !customProjectId || copyBusy;
    const choiceClass = (selected: boolean) =>
        `${choiceCardClass(selected)} !p-3.5 ${choiceDisabled ? "!cursor-not-allowed opacity-60" : ""}`;
    const radioClass = "mt-0.5 h-4 w-4 shrink-0 accent-cyan-600";
    const choiceText = (label: string, desc: string, example?: string) => (
        <span className="flex min-w-0 flex-col">
            <span className="text-[14px] font-semibold text-neutral-50">{label}</span>
            <span className="text-[13px] leading-5 text-neutral-300">
                {desc}
                {example && <> <span className="whitespace-nowrap font-mono text-[12px] text-neutral-200">(e.g. {example})</span></>}
            </span>
        </span>
    );

    return (
        <div className="w-full">
            <div className="w-full space-y-6">
                {/* ======== Copy Custom Assessments ======== */}
                <SettingsCard
                    icon={<Copy size={18} strokeWidth={2} />}
                    title="Copy Custom Assessments"
                    headingId="transfer-heading-copy"
                    disabled={!customProjectId}
                    className={!customProjectId ? "opacity-50" : ""}
                >
                    <div className="space-y-6">
                        <p className="text-[14px] text-neutral-300">
                            Copy custom assessments between matching packages within a variant or across two variants.
                        </p>

                        {!customProjectId && (
                            <p className="flex items-center gap-2 text-[14px] text-amber-300">
                                <AlertTriangle size={16} aria-hidden="true" />
                                Select a project or variant from the selector above to copy assessments.
                            </p>
                        )}

                        <div>
                            <StepHeading step={1}>I want to copy…</StepHeading>
                            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                                {([
                                    { value: "within", label: "Within the same variant", desc: "Copy assessments from previous package versions within a variant." },
                                    { value: "between", label: "Between two variants", desc: "Copy assessments from a source variant to a target variant." },
                                ] as { value: CopyRoute; label: string; desc: string }[]).map(({ value, label, desc }) => (
                                    <label key={value} className={choiceClass(copyRoute === value)}>
                                        <input
                                            type="radio"
                                            name="copy-route"
                                            value={value}
                                            checked={copyRoute === value}
                                            disabled={choiceDisabled}
                                            onChange={() => {
                                                setCopyRoute(value);
                                                setCopySourceId("");
                                                setCopyTargetId("");
                                                setCopyMatchMode(value === "within" ? "ignore_version" : "exact");
                                                setCopyVersionPrecision(1);
                                                setCopyMsg(null);
                                                setCopyPreview(null);
                                                setCopyPreviewError(null);
                                                setCopyPreviewUnavailableMsg(null);
                                            }}
                                            className={radioClass}
                                        />
                                        {choiceText(label, desc)}
                                    </label>
                                ))}
                            </div>

                            {copyWithinVariant ? (
                                <div className="mt-4">
                                    <label htmlFor="copy-variant-select" className={fieldLabelClass}>Variant</label>
                                    <select
                                        id="copy-variant-select"
                                        value={copySourceId}
                                        onChange={(e) => {
                                            setCopySourceId(e.target.value);
                                            setCopyTargetId(e.target.value);
                                            setCopyMsg(null);
                                            setCopyPreviewError(null);
                                            setCopyPreviewUnavailableMsg(null);
                                        }}
                                        className={selectClass}
                                        disabled={!customProjectId}
                                    >
                                        <option value="">— select a variant —</option>
                                        {customProjectVariants.map((v) => (
                                            <option key={v.id} value={v.id}>{v.name}</option>
                                        ))}
                                    </select>
                                </div>
                            ) : (
                                <div className="mt-4 grid grid-cols-1 items-end gap-3 md:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
                                    <div>
                                        <label htmlFor="copy-source-select" className={fieldLabelClass}>Source</label>
                                        <select
                                            id="copy-source-select"
                                            value={copySourceId}
                                            onChange={(e) => {
                                                setCopySourceId(e.target.value);
                                                setCopyMsg(null);
                                                setCopyPreviewError(null);
                                                setCopyPreviewUnavailableMsg(null);
                                            }}
                                            className={selectClass}
                                            disabled={!customProjectId}
                                        >
                                            <option value="">— select a variant —</option>
                                            {customProjectVariants.filter((v) => v.id !== copyTargetId).map((v) => (
                                                <option key={v.id} value={v.id}>{v.name}</option>
                                            ))}
                                        </select>
                                    </div>
                                    <button
                                        type="button"
                                        onClick={() => {
                                            if (!customProjectId || copyBusy) return;
                                            setCopySourceId(copyTargetId);
                                            setCopyTargetId(copySourceId);
                                            setCopyMsg(null);
                                            setCopyPreviewError(null);
                                            setCopyPreviewUnavailableMsg(null);
                                        }}
                                        disabled={!customProjectId || copyBusy || !copySourceId || !copyTargetId}
                                        className={outlineButtonClass}
                                        title="Swap source and target variants"
                                        aria-label="Swap source and target variants"
                                    >
                                        <ArrowLeftRight size={16} aria-hidden="true" />
                                        Swap
                                    </button>
                                    <div>
                                        <label htmlFor="copy-target-select" className={fieldLabelClass}>Target</label>
                                        <select
                                            id="copy-target-select"
                                            value={copyTargetId}
                                            onChange={(e) => {
                                                setCopyTargetId(e.target.value);
                                                setCopyMsg(null);
                                                setCopyPreviewError(null);
                                                setCopyPreviewUnavailableMsg(null);
                                            }}
                                            className={selectClass}
                                            disabled={!customProjectId}
                                        >
                                            <option value="">— select a variant —</option>
                                            {customProjectVariants.filter((v) => v.id !== copySourceId).map((v) => (
                                                <option key={v.id} value={v.id}>{v.name}</option>
                                            ))}
                                        </select>
                                    </div>
                                </div>
                            )}
                        </div>

                        {/* ---- Copy condition ---- */}
                        <div>
                            <StepHeading step={2}>Conditions to copy assessments</StepHeading>
                            <div className="grid grid-cols-1 gap-3">
                                {([
                                    { value: "no_custom",        label: "Target has no custom assessment",                    desc: "Only copy onto target findings that have no custom assessment yet." },
                                    { value: "different_status", label: "Target has a different status",                      desc: "Also copy when the target already has a custom assessment with a different status." },
                                    { value: "different_value",  label: "Target differs in any value",                       desc: "Also copy when the target's custom assessment differs in status, justification, workaround or any other value." },
                                ] as { value: CopyCondition; label: string; desc: string }[]).map(({ value, label, desc }) => (
                                    <label key={value} className={choiceClass(copyCondition === value)}>
                                        <input
                                            type="radio"
                                            name="copy-condition"
                                            value={value}
                                            checked={copyCondition === value}
                                            disabled={choiceDisabled}
                                            onChange={() => {
                                                setCopyCondition(value);
                                                setCopyMsg(null);
                                                setCopyPreviewError(null);
                                                setCopyPreviewUnavailableMsg(null);
                                            }}
                                            className={radioClass}
                                        />
                                        {choiceText(label, desc)}
                                    </label>
                                ))}
                            </div>
                        </div>

                        {/* ---- Matching mode ---- */}
                        <div>
                            <StepHeading step={3}>How should packages be matched?</StepHeading>
                            <div className={`grid grid-cols-1 gap-3 sm:grid-cols-2 ${copyWithinVariant ? "lg:grid-cols-3" : "lg:grid-cols-4"}`}>
                                {([
                                    { value: "exact",                precision: 1, label: "Same Versions",                 desc: "Package name and full version must match", example: "6.5.1 \u2192 6.5.1" },
                                    { value: "ignore_minor_version", precision: 2, label: "Same Major and Minor Versions", desc: "Major and minor must match; patch may differ", example: "6.5.1 \u2192 6.5.9" },
                                    { value: "ignore_minor_version", precision: 1, label: "Same Major Versions",           desc: "Major must match; minor and patch may differ", example: "6.5.1 \u2192 6.9.0" },
                                    { value: "ignore_version",       precision: 1, label: "Any Versions",                  desc: "Same name; version is ignored", example: "6.5.1 \u2192 7.0.0" },
                                ] as { value: CopyMatchMode; precision: number; label: string; desc: string; example: string }[])
                                    .filter(({ value }) => !copyWithinVariant || value !== "exact")
                                    .map(({ value, precision, label, desc, example }) => {
                                    const selected = copyMatchMode === value && (value === "ignore_minor_version" ? copyVersionPrecision === precision : true);
                                    return (
                                    <label key={label} className={choiceClass(selected)}>
                                        <input
                                            type="radio"
                                            name="copy-match-mode"
                                            value={label}
                                            checked={selected}
                                            disabled={choiceDisabled}
                                            onChange={() => {
                                                setCopyMatchMode(value);
                                                setCopyVersionPrecision(precision);
                                                setCopyMsg(null);
                                                setCopyPreviewError(null);
                                                setCopyPreviewUnavailableMsg(null);
                                            }}
                                            className={radioClass}
                                        />
                                        {choiceText(label, desc, example)}
                                    </label>
                                    );
                                })}
                            </div>
                        </div>

                        {/* ---- Preview summary + action ---- */}
                        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-white/10 pt-5">
                            <div className="min-w-0 flex-1 space-y-1.5 text-[14px]">
                                {copyPreviewBusy && (
                                    <p className="flex items-center gap-2 text-neutral-300">
                                        <LoaderCircle size={16} className="animate-spin" aria-hidden="true" />
                                        Computing preview…
                                    </p>
                                )}
                                {!copyPreviewBusy && copyPreview && (
                                    <p className="flex items-center gap-2 text-cyan-200">
                                        <Info size={16} className="shrink-0" aria-hidden="true" />
                                        {copyPreview.message}
                                    </p>
                                )}
                                {copyPreviewError && (
                                    <p className="flex items-center gap-2 text-red-300">
                                        <AlertTriangle size={16} className="shrink-0" aria-hidden="true" />
                                        {copyPreviewError}
                                    </p>
                                )}
                                {copyPreviewUnavailableMsg && (
                                    <p className="flex items-center gap-2 text-amber-300">
                                        <AlertTriangle size={16} className="shrink-0" aria-hidden="true" />
                                        {copyPreviewUnavailableMsg}
                                    </p>
                                )}
                                {copyMsg && (
                                    <span role="alert" className="flex items-center gap-2 text-cyan-200">
                                        <Check size={16} className="shrink-0" aria-hidden="true" />
                                        {copyMsg}
                                    </span>
                                )}
                            </div>
                            <button
                                onClick={handleOpenReview}
                                disabled={
                                    !customProjectId || !copySelectionReady || copyBusy ||
                                    copyPreviewBusy || !!copyPreviewError || !!copyPreviewUnavailableMsg || !copyPreview
                                }
                                className={primaryButtonClass}
                            >
                                {(copyBusy || copyPreviewBusy)
                                    ? <LoaderCircle size={16} className="animate-spin" aria-hidden="true" />
                                    : <Copy size={16} aria-hidden="true" />}
                                {copyPreviewBusy ? "Loading preview…" : "Preview & Copy"}
                            </button>
                        </div>
                    </div>
                </SettingsCard>
            </div>

            {/* ======== Review popup ======== */}
            <CopyAssessmentsReviewModal
                key={reviewKey}
                isOpen={copyReviewOpen}
                groups={copyReviewGroups}
                previewMessage={copyPreview?.message}
                onConfirm={handleCopyFromReview}
                onCancel={() => setCopyReviewOpen(false)}
            />
        </div>
    );
}

export default Transfer;
