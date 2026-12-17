import { Fragment } from "react";
import type { ReactNode } from "react";
import { Check, Clock, TriangleAlert } from "lucide-react";
import { SCANNER_COLORS } from "../helpers/overviewStyles";

/** Unknown or missing sources use the Grype colours, the historical default scanner. */
function colorsFor(source?: string | null) {
    return (source && SCANNER_COLORS[source]) || SCANNER_COLORS.grype;
}

/** Timeline marker for a single-scanner scan: a square in the scanner colour. */
export function ScannerMarker({ source }: Readonly<{ source?: string | null }>) {
    return (
        <span className="flex h-6 w-6 items-center justify-center rounded-md border border-white/20 bg-neutral-800">
            <span className={`h-3.5 w-3.5 rounded-[3px] ${colorsFor(source).marker}`} />
        </span>
    );
}

/** Timeline marker for an SBOM import: a cyan dot. */
export function ImportMarker() {
    return (
        <span className="flex h-6 w-6 items-center justify-center rounded-full border border-cyan-700 bg-neutral-800">
            <span className={`h-3.5 w-3.5 rounded-full ${SCANNER_COLORS.sbom.marker}`} />
        </span>
    );
}

/** Timeline marker for a grouped run: a 2×2 grid of the scanner colours. */
export function RunMarker({ sources }: Readonly<{ sources: (string | null | undefined)[] }>) {
    return (
        <span className="grid grid-cols-2 gap-0.5 rounded-[3px] bg-neutral-800 p-0.5">
            {sources.map((source, index) => (
                <span key={`${source}-${index}`} className={`h-2 w-2 rounded-[2px] ${colorsFor(source).marker}`} />
            ))}
        </span>
    );
}

/** Scanner visibility toggle in the page toolbar: solid when shown, outlined and struck through when hidden. */
export function ScannerToggle({ source, pressed, onClick, title, children }: Readonly<{
    source: string; pressed: boolean; onClick: () => void; title: string; children: ReactNode;
}>) {
    return (
        <button
            type="button"
            aria-pressed={pressed}
            title={title}
            onClick={onClick}
            className={[
                "inline-flex h-8 items-center rounded-full border px-3 text-[13px] font-semibold transition-colors",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-sky-800",
                pressed
                    ? `border-transparent ${SCANNER_COLORS[source].solid} hover:brightness-110`
                    : "border-white/25 text-sky-100 line-through hover:bg-white/10",
            ].join(" ")}
        >
            {children}
        </button>
    );
}

export type ChangeTone = "added" | "removed" | "upgraded" | "neutral";

export type ChangeSegment = { count: number; label: string; tone: ChangeTone };

export type ChangeLineData = { label: string; segments: ChangeSegment[] };

const CHANGE_TONES: Record<ChangeTone, string> = {
    added: "text-green-400",
    removed: "text-red-400",
    upgraded: "text-yellow-300",
    neutral: "text-neutral-300",
};

/** A line is worth showing when something was added, removed or upgraded. */
function hasChange(line: ChangeLineData): boolean {
    return line.segments.some(segment => segment.tone !== "neutral" && segment.count !== 0);
}

export function ChangeLine({ label, segments }: Readonly<ChangeLineData>) {
    return (
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 text-[14px]">
            <span className="text-neutral-100">{label}</span>
            <span className="ml-auto text-right tabular-nums">
                {segments.map((segment, index) => (
                    <Fragment key={segment.label}>
                        {index > 0 && <span aria-hidden="true" className="text-neutral-400"> · </span>}
                        <span className={CHANGE_TONES[segment.tone]}><span>{segment.count.toLocaleString()}</span> {segment.label}</span>
                    </Fragment>
                ))}
            </span>
        </div>
    );
}

/** Change lines that carry a change, or a reassuring "nothing new" line. */
export function ChangeSummary({ lines }: Readonly<{ lines: ChangeLineData[] }>) {
    const relevant = lines.filter(hasChange);
    if (relevant.length === 0) {
        return (
            <p className="mt-3 flex items-center gap-2 text-[14px] text-neutral-200">
                <Check aria-hidden="true" size={16} strokeWidth={2.5} className="text-green-400" />
                No new findings discovered.
            </p>
        );
    }
    return (
        <div className="mt-3 space-y-1.5">
            {relevant.map(line => <ChangeLine key={line.label} {...line} />)}
        </div>
    );
}

/** Empty or error state below the toolbar: icon tile and a single message. */
export function HistoryEmptyState({ children, tone = "neutral" }: Readonly<{ children: ReactNode; tone?: "neutral" | "error" }>) {
    return (
        <div className="flex flex-col items-center justify-center gap-5 py-40 text-center">
            <span className={[
                "flex h-14 w-14 items-center justify-center rounded-2xl",
                tone === "error" ? "bg-red-500/15 text-red-300" : "bg-cyan-500/10 text-cyan-300",
            ].join(" ")}>
                {tone === "error" ? <TriangleAlert aria-hidden="true" size={22} /> : <Clock aria-hidden="true" size={22} />}
            </span>
            <p className={`text-[18px] font-semibold ${tone === "error" ? "text-red-300" : "text-neutral-100"}`}>{children}</p>
        </div>
    );
}
