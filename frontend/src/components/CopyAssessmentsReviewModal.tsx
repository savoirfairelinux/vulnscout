import { useReducer, useCallback } from "react";
import React from "react";
import { ChevronDown, ChevronRight, Copy } from "lucide-react";
import type {
    CopyAssessmentsPreviewGroup,
    CopyAssessmentsPreviewCandidate,
    CopyAssessmentsSelection,
    CopyAssessmentsAssessmentDetails,
} from "../handlers/variant";
import ModalShell, { ModalActions, ModalButton } from "./ModalShell";
import { StatusPill } from "./ReviewParts";
import { iconButtonClass, selectClass } from "../helpers/overviewStyles";
import { reviewCheckboxClass } from "../helpers/reviewStyles";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type RowState = {
    /** Whether the row checkbox is checked (will be included in copy). */
    selected: boolean;
    /** Index into `candidates` for the chosen target finding. */
    candidateIndex: number;
    /** Whether the assessment-details sub-row is visible. */
    expanded: boolean;
};

type ModalState = {
    /** Per-group row state, keyed by groupKey. */
    rows: Record<string, RowState>;
};

type Action =
    | { type: "TOGGLE"; rowKey: string }
    | { type: "TOGGLE_EXPAND"; rowKey: string }
    | { type: "SET_CANDIDATE"; rowKey: string; index: number }
    | { type: "SELECT_ALL" }
    | { type: "DESELECT_ALL" };

/** Row identity: one preview group per (source assessment, source finding).
 *
 * One assessment covering several packages yields one group per package, so
 * source_assessment_id alone is not unique. */
function groupKey(g: CopyAssessmentsPreviewGroup): string {
    return `${g.source_assessment_id}::${g.source_finding_id}`;
}

function buildInitialState(groups: CopyAssessmentsPreviewGroup[]): ModalState {
    const rows: Record<string, RowState> = {};
    for (const g of groups) {
        const defaultIndex = g.candidates.findIndex((c) => c.selected);
        rows[groupKey(g)] = {
            selected: defaultIndex >= 0,
            candidateIndex: Math.max(0, defaultIndex),
            expanded: true,
        };
    }
    return { rows };
}

function reducer(state: ModalState, action: Action): ModalState {
    switch (action.type) {
        case "TOGGLE": {
            const prev = state.rows[action.rowKey];
            if (!prev) return state;
            return {
                ...state,
                rows: { ...state.rows, [action.rowKey]: { ...prev, selected: !prev.selected } },
            };
        }
        case "TOGGLE_EXPAND": {
            const prev = state.rows[action.rowKey];
            if (!prev) return state;
            return {
                ...state,
                rows: { ...state.rows, [action.rowKey]: { ...prev, expanded: !prev.expanded } },
            };
        }
        case "SET_CANDIDATE": {
            const prev = state.rows[action.rowKey];
            if (!prev) return state;
            return {
                ...state,
                rows: {
                    ...state.rows,
                    [action.rowKey]: {
                        ...prev,
                        candidateIndex: action.index,
                        selected: true,
                    },
                },
            };
        }
        case "SELECT_ALL": {
            const next = { ...state.rows };
            for (const id of Object.keys(next)) {
                if (next[id]) next[id] = { ...next[id], selected: true };
            }
            return { ...state, rows: next };
        }
        case "DESELECT_ALL": {
            const next = { ...state.rows };
            for (const id of Object.keys(next)) {
                if (next[id]) next[id] = { ...next[id], selected: false };
            }
            return { ...state, rows: next };
        }
        default:
            return state;
    }
}

// ---------------------------------------------------------------------------
// Assessment-detail badge helpers
// ---------------------------------------------------------------------------

function AssessmentDetailRow({ details }: Readonly<{ details: CopyAssessmentsAssessmentDetails }>) {
    const fields: { label: string; value: string | null | undefined }[] = [
        { label: "Justification",    value: details.justification },
        { label: "Notes",            value: details.status_notes },
        { label: "Impact",           value: details.impact_statement },
        { label: "Workaround",       value: details.workaround },
        { label: "Responses",        value: details.responses?.length ? details.responses.join(", ") : null },
    ];
    const populated = fields.filter((f) => f.value);
    return (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-[13px]">
            <span>
                <span className="text-neutral-400">Status: </span>
                <StatusPill status={details.simplified_status || details.status || "—"} />
            </span>
            {populated.map(({ label, value }) => (
                <span key={label}>
                    <span className="text-neutral-400">{label}: </span>
                    <span className="text-neutral-100">{value}</span>
                </span>
            ))}
            {populated.length === 0 && !details.simplified_status && (
                <span className="italic text-neutral-500">No additional details.</span>
            )}
        </div>
    );
}

// ---------------------------------------------------------------------------
// Props
// ---------------------------------------------------------------------------

type Props = {
    isOpen: boolean;
    groups: CopyAssessmentsPreviewGroup[];
    /** Summary message from the preview response (e.g. "3 assessments to copy"). */
    previewMessage?: string;
    /** Called with the final selections when the user confirms. */
    onConfirm: (selections: CopyAssessmentsSelection[]) => void;
    onCancel: () => void;
};

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

function CopyAssessmentsReviewModal({ isOpen, groups, previewMessage, onConfirm, onCancel }: Readonly<Props>) {
    const [state, dispatch] = useReducer(reducer, groups, buildInitialState);

    const handleConfirm = useCallback(() => {
        const selections: CopyAssessmentsSelection[] = [];
        for (const g of groups) {
            const rowState = state.rows[groupKey(g)];
            if (!rowState?.selected) continue;
            // Skip groups the copy condition disallows entirely.
            if (!g.candidates.some((c) => c.selected)) continue;
            const candidate: CopyAssessmentsPreviewCandidate | undefined =
                g.candidates[rowState.candidateIndex];
            if (!candidate) continue;
            selections.push({
                source_assessment_id: g.source_assessment_id,
                target_finding_id: candidate.target_finding_id,
            });
        }
        onConfirm(selections);
    }, [groups, state, onConfirm]);

    if (!isOpen) return null;

    const selectableCount = groups.filter((g) => {
        const rowState = state.rows[groupKey(g)];
        return rowState?.selected && g.candidates.some((c) => c.selected);
    }).length;

    const totalSelectable = groups.filter((g) => {
        const rowState = state.rows[groupKey(g)];
        // Has at least one candidate the copy condition allows
        return g.candidates.some((c) => c.selected) && rowState !== undefined;
    }).length;

    const footer = (
        <div className="flex items-center justify-between gap-3">
            <p className="text-[13px] text-neutral-400">
                {selectableCount === 0
                    ? "Nothing selected — confirm to copy nothing."
                    : `${selectableCount} assessment${selectableCount !== 1 ? "s" : ""} will be copied.`}
            </p>
            <ModalActions>
                <ModalButton
                    onClick={onCancel}
                >
                    Cancel
                </ModalButton>
                <ModalButton
                    variant="primary"
                    onClick={handleConfirm}
                >
                    <Copy className="h-4 w-4" aria-hidden="true" />
                    Confirm Copy
                </ModalButton>
            </ModalActions>
        </div>
    );

    return (
        <ModalShell
            isOpen={isOpen}
            title="Review Copy Alignments"
            subtitle={previewMessage}
            icon={<Copy className="h-5 w-5 text-sfl-link" aria-hidden="true" />}
            onClose={onCancel}
            closeLabel="Close"
            testId="copy-review-modal-backdrop"
            size="wide"
            contentClassName="flex min-h-0 flex-1 flex-col p-0 md:p-0"
            footer={footer}
        >
            {/* Toolbar */}
            <div className="flex items-center gap-4 border-b border-white/10 bg-white/[0.02] px-5 py-2.5">
                <span className="text-[13px] tabular-nums text-neutral-300">
                    {selectableCount} of {totalSelectable} selected
                </span>
                <button
                    type="button"
                    onClick={() => dispatch({ type: "SELECT_ALL" })}
                    className="rounded text-[13px] font-semibold text-sfl-link hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                >
                    Select all
                </button>
                <button
                    type="button"
                    onClick={() => dispatch({ type: "DESELECT_ALL" })}
                    className="rounded text-[13px] font-semibold text-neutral-300 hover:text-neutral-50 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                >
                    Deselect all
                </button>
            </div>

            {/* Table */}
            <div className="flex-1 overflow-auto">
                {groups.length === 0 ? (
                    <p className="px-5 py-10 text-center text-[14px] text-neutral-400">
                        No alignments found for the selected options.
                    </p>
                ) : (
                    <table className="min-w-full text-[14px] text-neutral-100">
                        <thead className="sticky top-0 z-10 bg-zinc-800 text-[11px] font-semibold uppercase tracking-[0.06em] text-neutral-300">
                            <tr>
                                <th className="px-4 py-2.5 text-left w-10">Copy</th>
                                <th className="px-4 py-2.5 text-left">Vulnerability</th>
                                <th className="px-4 py-2.5 text-left">Source package</th>
                                <th className="px-4 py-2.5 text-left">Target package</th>
                                <th className="px-4 py-2 w-8" />
                            </tr>
                        </thead>
                        <tbody>
                            {groups.map((g) => {
                                    const rowState = state.rows[groupKey(g)];
                                const candidateIndex = rowState?.candidateIndex ?? 0;
                                const currentCandidate = g.candidates[candidateIndex];
                                const isChecked = rowState?.selected ?? false;
                                const isDisabled = g.candidates.every((c) => !c.selected);
                                const isExpanded = rowState?.expanded ?? false;

                                return (
                                    <React.Fragment key={groupKey(g)}>
                                    <tr
                                        className={[
                                            "border-t border-white/[0.06] transition-colors",
                                            isDisabled ? "opacity-50" : "hover:bg-white/[0.04]",
                                        ].join(" ")}
                                    >
                                        {/* Checkbox */}
                                        <td className="px-4 py-3">
                                            <input
                                                type="checkbox"
                                                checked={isChecked && !isDisabled}
                                                disabled={isDisabled}
                                                onChange={() => dispatch({ type: "TOGGLE", rowKey: groupKey(g) })}
                                                className={reviewCheckboxClass}
                                                aria-label={`Include ${g.vulnerability_id} for ${g.source_package}`}
                                            />
                                        </td>

                                        {/* Vulnerability ID */}
                                        <td className="whitespace-nowrap px-4 py-3 font-mono text-[13px] text-sfl-link">
                                            {g.vulnerability_id}
                                        </td>

                                        {/* Source package */}
                                        <td className="whitespace-nowrap px-4 py-3 font-mono text-[13px] text-neutral-200">
                                            {g.source_package || "—"}
                                        </td>

                                        {/* Target package — dropdown if multiple candidates */}
                                        <td className="px-4 py-3">
                                            {g.candidates.length === 1 ? (
                                                <span className={[
                                                    "font-mono text-[13px]",
                                                    currentCandidate?.already_has_custom
                                                        ? "text-amber-300"
                                                        : "text-neutral-200",
                                                ].join(" ")}>
                                                    {currentCandidate?.target_package || "—"}
                                                    {currentCandidate?.already_has_custom && (
                                                        <span className="ml-1.5 font-sans text-[12px] text-amber-400">(already assessed)</span>
                                                    )}
                                                </span>
                                            ) : (
                                                <select
                                                    value={candidateIndex}
                                                    onChange={(e) =>
                                                        dispatch({
                                                            type: "SET_CANDIDATE",
                                                            rowKey: groupKey(g),
                                                            index: Number(e.target.value),
                                                        })
                                                    }
                                                    disabled={isDisabled}
                                                    className={`${selectClass} font-mono text-[13px]`}
                                                    aria-label={`Target for ${g.vulnerability_id} for ${g.source_package}`}
                                                >
                                                    {g.candidates.map((c, i) => (
                                                        <option key={c.target_finding_id} value={i}>
                                                            {c.target_package || "—"}
                                                            {c.already_has_custom ? " (already assessed)" : ""}
                                                        </option>
                                                    ))}
                                                </select>
                                            )}
                                        </td>

                                        {/* Expand / collapse details */}
                                        <td className="px-2 py-2 text-center">
                                            <button
                                                type="button"
                                                onClick={() => dispatch({ type: "TOGGLE_EXPAND", rowKey: groupKey(g) })}
                                                className={iconButtonClass}
                                                aria-label={`${isExpanded ? "Collapse" : "Expand"} details for ${g.vulnerability_id} for ${g.source_package}`}
                                                aria-expanded={isExpanded}
                                            >
                                                {isExpanded
                                                    ? <ChevronDown className="h-4 w-4" aria-hidden="true" />
                                                    : <ChevronRight className="h-4 w-4" aria-hidden="true" />}
                                            </button>
                                        </td>
                                    </tr>

                                    {/* Assessment details sub-row */}
                                    {isExpanded && (
                                        <tr
                                            key={`${groupKey(g)}-details`}
                                            className="border-b border-white/[0.06] bg-white/[0.03]"
                                        >
                                            <td colSpan={5} className="px-8 pb-3 pt-2">
                                                {g.assessment_details
                                                    ? <AssessmentDetailRow details={g.assessment_details} />
                                                    : <span className="text-[13px] italic text-neutral-500">No details available.</span>
                                                }
                                            </td>
                                        </tr>
                                    )}
                                    </React.Fragment>
                                );
                            })}
                        </tbody>
                    </table>
                )}
            </div>

        </ModalShell>
    );
}

export default CopyAssessmentsReviewModal;
