import { forwardRef } from "react";
import type { ReactNode } from "react";
import { Search } from "lucide-react";
import { Badge } from "./HistoryWidgets";
import { emptyStateClass, tabClass, tabCountClass } from "../helpers/overviewStyles";
import { statusTone } from "../helpers/reviewStyles";

type SearchFieldProps = {
    id: string;
    label: string;
    value: string;
    onChange: (value: string) => void;
    onSearch: () => void | Promise<void>;
    placeholder: string;
    /** Full search hint, shown as the field's tooltip when the placeholder is shortened. */
    hint?: string;
    ariaLabel: string;
    className?: string;
};

/** Search input with the explicit search button drawn as a leading magnifier. */
export const ReviewSearchField = forwardRef<HTMLInputElement, Readonly<SearchFieldProps>>(function ReviewSearchField({
    id, label, value, onChange, onSearch, placeholder, hint, ariaLabel, className = "",
}, ref) {
    const applySearch = () => void onSearch();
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
                        applySearch();
                    }
                }}
                type="search"
                placeholder={placeholder}
                title={hint}
                className={[
                    "h-9 w-full rounded-[10px] border border-white/15 bg-transparent pl-10 pr-3 text-[14px] text-neutral-100 placeholder-neutral-400 transition-colors hover:border-white/25",
                    "focus:outline-none focus-visible:border-sfl-light focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800",
                ].join(" ")}
            />
            <button
                type="button"
                aria-label={ariaLabel}
                title={ariaLabel}
                onClick={applySearch}
                className="absolute left-1.5 inline-flex h-7 w-7 items-center justify-center rounded-md text-neutral-400 hover:bg-white/10 hover:text-neutral-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
            >
                <Search aria-hidden="true" size={16} />
            </button>
        </div>
    );
});

/** Underline tab with an optional count chip. The label sits in its own span so it stays findable by text. */
export function ReviewTabButton({ active, onClick, label, count }: Readonly<{ active: boolean; onClick: () => void; label: string; count?: number }>) {
    return (
        <button type="button" aria-pressed={active} className={tabClass(active)} onClick={onClick}>
            <span>{label}</span>
            {count !== undefined && count > 0 && <span className={tabCountClass(active)}>{count}</span>}
        </button>
    );
}

/** Dot plus word status pill. */
export function StatusPill({ status }: Readonly<{ status: string }>) {
    const tone = statusTone(status);
    return <Badge className={tone.pill} dot={tone.dot}>{status}</Badge>;
}

/** Empty tab: the fact first, then where the content comes from. */
export function ReviewEmptyState({ title, children }: Readonly<{ title: string; children?: ReactNode }>) {
    return (
        <div className={emptyStateClass}>
            <p className="text-[15px] font-medium text-neutral-100">{title}</p>
            {children && <p className="mt-1.5 text-[13px] text-neutral-400">{children}</p>}
        </div>
    );
}

/** Centered spinner with its status text. */
export function ReviewSpinner({ label, className = "" }: Readonly<{ label?: string; className?: string }>) {
    return (
        <div className={`flex flex-col items-center gap-3 text-neutral-300 ${className}`}>
            <div aria-hidden="true" className="h-9 w-9 animate-spin rounded-full border-[3px] border-sfl-light border-t-transparent" />
            {label && <span className="text-[13px] font-semibold">{label}</span>}
        </div>
    );
}
