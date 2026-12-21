import { forwardRef } from 'react';
import { Search } from 'lucide-react';

type Props = {
    id: string;
    label: string;
    value: string;
    onChange: (value: string) => void;
    onSearch: () => void | Promise<void>;
    placeholder: string;
    /** Full search hint, shown as the field's tooltip when the placeholder is shortened. */
    hint?: string;
    ariaLabel: string;
    loading?: boolean;
    ariaInvalid?: boolean;
    labelClassName?: string;
    inputClassName?: string;
    inputType?: 'search' | 'text';
    /** "refreshed" renders a 36px field with the search button as its leading icon; "classic" keeps the blue toolbar look. */
    appearance?: 'classic' | 'refreshed';
    /** Refreshed look only: width and layout classes of the field wrapper. */
    className?: string;
    /** Refreshed look only: key cap shown at the end of the field (e.g. "/"). */
    shortcutHint?: string;
};

const ExplicitSearchInput = forwardRef<HTMLInputElement, Readonly<Props>>(function ExplicitSearchInput({
    id,
    label,
    value,
    onChange,
    onSearch,
    placeholder,
    hint,
    ariaLabel,
    loading = false,
    ariaInvalid = false,
    labelClassName,
    inputClassName = 'py-1 px-2 bg-sky-900 focus:bg-sky-950 min-w-[250px] grow max-w-[800px]',
    inputType = 'search',
    appearance = 'classic',
    className = '',
    shortcutHint,
}, ref) {
    const applySearch = () => void onSearch();
    const input = (refreshedClassName?: string) => (
        <input
            id={id}
            ref={ref}
            value={value}
            onChange={event => onChange(event.target.value)}
            onKeyDown={event => {
                if (event.key === 'Enter') {
                    event.preventDefault();
                    applySearch();
                }
            }}
            type={inputType}
            aria-invalid={ariaInvalid}
            className={refreshedClassName ?? inputClassName}
            placeholder={placeholder}
            title={hint}
        />
    );

    if (appearance === 'refreshed') {
        return (
            <div className={`relative flex h-9 items-center ${className}`.trim()}>
                <label htmlFor={id} className="sr-only">{label}</label>
                {input([
                    'h-9 w-full rounded-[10px] border bg-transparent pl-10 text-[14px] text-neutral-100 placeholder-neutral-400 transition-colors',
                    shortcutHint ? 'pr-10' : 'pr-3',
                    ariaInvalid ? 'border-red-500' : 'border-white/15 hover:border-white/25',
                    'focus:outline-none focus-visible:border-sfl-light focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800',
                ].join(' '))}
                <button
                    type="button"
                    aria-label={ariaLabel}
                    title={ariaLabel}
                    disabled={loading}
                    onClick={applySearch}
                    className="absolute left-1.5 inline-flex h-7 w-7 items-center justify-center rounded-md text-neutral-400 hover:bg-white/10 hover:text-neutral-100 disabled:cursor-wait disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                >
                    <Search aria-hidden="true" size={16} className={loading ? 'animate-pulse' : undefined} />
                </button>
                {shortcutHint && (
                    <kbd aria-hidden="true" className="pointer-events-none absolute right-2 inline-flex h-6 min-w-6 items-center justify-center rounded-md border border-white/20 px-1.5 font-mono text-[12px] text-neutral-300">
                        {shortcutHint}
                    </kbd>
                )}
            </div>
        );
    }

    return <>
        <label htmlFor={id} className={labelClassName}>{label}</label>
        {input()}
        <button
            type="button"
            aria-label={ariaLabel}
            title={ariaLabel}
            disabled={loading}
            onClick={applySearch}
            className="py-1 px-3 rounded bg-cyan-700 hover:bg-cyan-600 disabled:cursor-wait disabled:opacity-60"
        >
            <Search aria-hidden="true" size={14} className={loading ? 'animate-pulse' : undefined} />
        </button>
    </>;
});

export default ExplicitSearchInput;
