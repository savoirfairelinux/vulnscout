import { forwardRef } from "react";
import type { ReactNode } from "react";

const focusRing = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800";

type SearchFieldProps = {
    id: string;
    label: string;
    value: string;
    onChange: (value: string) => void;
    onSearch: () => void;
    placeholder: string;
    /** Full search hint, shown as the field's tooltip when the placeholder is shortened. */
    hint?: string;
    /** Accessible name of the apply button shown as the leading icon. */
    ariaLabel: string;
    icon: ReactNode;
    ariaInvalid?: boolean;
    mono?: boolean;
    inputType?: "search" | "text";
    className?: string;
};

/** 36px toolbar field that applies on Enter or on its leading icon button; the label is for screen readers only. */
export const PackagesSearchField = forwardRef<HTMLInputElement, Readonly<SearchFieldProps>>(function PackagesSearchField({
    id, label, value, onChange, onSearch, placeholder, hint, ariaLabel, icon, ariaInvalid = false, mono = false, inputType = "search", className = "",
}, ref) {
    return (
        <div className={`relative flex h-9 items-center ${className}`}>
            <label htmlFor={id} className="sr-only">{label}</label>
            <input
                id={id}
                ref={ref}
                value={value}
                onChange={event => onChange(event.target.value)}
                onKeyDown={event => {
                    if (event.key === "Enter") {
                        event.preventDefault();
                        onSearch();
                    }
                }}
                type={inputType}
                aria-invalid={ariaInvalid}
                placeholder={placeholder}
                title={hint}
                className={[
                    "h-9 w-full rounded-[10px] border bg-transparent pl-10 pr-3 text-neutral-100 placeholder-neutral-400 transition-colors",
                    mono ? "font-mono text-[13px]" : "text-[14px]",
                    ariaInvalid ? "border-red-500" : "border-white/15 hover:border-white/25",
                    "focus:outline-none focus-visible:border-sfl-light focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800",
                ].join(" ")}
            />
            <button
                type="button"
                aria-label={ariaLabel}
                title={ariaLabel}
                onClick={onSearch}
                className={`absolute left-1.5 inline-flex h-7 w-7 items-center justify-center rounded-md text-neutral-400 hover:bg-white/10 hover:text-neutral-100 ${focusRing}`}
            >
                {icon}
            </button>
        </div>
    );
});

const SEVERITY_BAR_LEVELS = [
    { key: "critical", label: "critical", color: "bg-red-500" },
    { key: "high", label: "high", color: "bg-orange-600" },
    { key: "medium", label: "medium", color: "bg-yellow-500" },
    { key: "low", label: "low", color: "bg-yellow-300" },
    { key: "unknown", label: "unknown", color: "bg-gray-400" },
] as const;

export type SeverityBreakdown = Record<(typeof SEVERITY_BAR_LEVELS)[number]["key"], number>;

/** Thin stacked bar of a package's vulnerabilities by severity; its length grows with `count` up to `scaleMax`. */
export function PackagesSeverityBar({ breakdown, count, scaleMax }: Readonly<{ breakdown: SeverityBreakdown; count: number; scaleMax: number }>) {
    const total = SEVERITY_BAR_LEVELS.reduce((sum, level) => sum + breakdown[level.key], 0);
    if (total === 0 || count === 0) return null;
    const summary = SEVERITY_BAR_LEVELS
        .filter(level => breakdown[level.key] > 0)
        .map(level => `${breakdown[level.key]} ${level.label}`)
        .join(", ");
    // Log scale: one package with hundreds of findings would otherwise flatten every other bar.
    const fill = Math.min(100, Math.max(6, (Math.log1p(count) / Math.log1p(Math.max(scaleMax, count))) * 100));
    return (
        <span role="img" aria-label={`By severity: ${summary}`} title={summary}
            className="flex h-1.5 w-24 shrink-0 overflow-hidden rounded-full bg-white/10">
            <span className="flex h-full" style={{ width: `${fill}%` }}>
                {SEVERITY_BAR_LEVELS.filter(level => breakdown[level.key] > 0).map(level => (
                    <span key={level.key} className={`h-full ${level.color}`} style={{ width: `${(breakdown[level.key] / total) * 100}%` }} />
                ))}
            </span>
        </span>
    );
}
