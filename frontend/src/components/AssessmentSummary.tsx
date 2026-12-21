import type { ReactNode } from "react";
import { StatusPill } from "./ReviewParts";
import { chipClass, monoChipClass } from "../helpers/dialogStyles";
import { emptyCellClass } from "../helpers/reviewStyles";
import { vulnDetailLabelClass } from "../helpers/vulnModalStyles";

export type AssessmentSummaryProps = {
    status: string;
    justification: string;
    impact: string;
    notes: string;
    workaround: string;
    /** Variant display names. */
    variants: string[];
    /** Target package ids. */
    packages: string[];
    date: string;
    /** AI review verdict summary; omitted when the assessment has no review. */
    aiReview?: string;
};

const Empty = () => <span className={emptyCellClass}>—</span>;

function FreeText({ value }: Readonly<{ value: string }>) {
    return value
        ? <p className="whitespace-pre-wrap text-[14px] text-neutral-100 [overflow-wrap:anywhere]">{value}</p>
        : <Empty />;
}

function Chips({ values, className }: Readonly<{ values: string[]; className: string }>) {
    if (values.length === 0) return <Empty />;
    return (
        <ul className="flex flex-wrap gap-1.5">
            {values.map(value => (
                <li key={value} className={`${className} max-w-full [overflow-wrap:anywhere]`}>{value}</li>
            ))}
        </ul>
    );
}

/** Read-only view of an assessment: every field the review table clamps, in full. */
export default function AssessmentSummary({
    status, justification, impact, notes, workaround, variants, packages, date, aiReview,
}: Readonly<AssessmentSummaryProps>) {
    const rows: Array<{ label: string; value: ReactNode }> = [
        { label: "Status", value: <StatusPill status={status} /> },
        {
            label: "Justification",
            value: justification
                ? <span className="text-[14px] text-neutral-100">{justification.replace(/_/g, " ")}</span>
                : <Empty />,
        },
        { label: "Impact", value: <FreeText value={impact} /> },
        { label: "Notes", value: <FreeText value={notes} /> },
        { label: "Workaround", value: <FreeText value={workaround} /> },
        { label: "Variants", value: <Chips values={variants} className={chipClass} /> },
        { label: "Targets", value: <Chips values={packages} className={monoChipClass} /> },
        { label: "Assessment date", value: <span className="text-[14px] tabular-nums text-neutral-100">{date}</span> },
    ];
    if (aiReview) rows.push({ label: "AI review", value: <span className="text-[14px] text-neutral-100">{aiReview}</span> });
    return (
        <dl className="grid grid-cols-[max-content_minmax(0,1fr)] items-start gap-x-8 gap-y-4 leading-6">
            {rows.map(({ label, value }) => (
                <div key={label} className="contents">
                    <dt className={vulnDetailLabelClass}>{label}</dt>
                    <dd className="min-w-0">{value}</dd>
                </div>
            ))}
        </dl>
    );
}
