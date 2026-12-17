import { useState, useEffect, useMemo, useRef } from "react";
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faCaretDown } from '@fortawesome/free-solid-svg-icons';
import { ChevronDown } from 'lucide-react';

type Props = {
    label: string;
    options: string[];
    selected: string[];
    setSelected: (values: string[]) => void;
    parentRef?: React.RefObject<HTMLElement>;
    CustomFilterComponent?: React.ComponentType<any>;
    customFilterName?: string;
    showCustomFilterComponent?: boolean;
    setShowCustomFilterComponent?: (show: boolean) => void;
    /** Render a search input at the top of the dropdown to narrow the option list */
    searchable?: boolean;
    /** Format an option value for display; checkbox values stay raw */
    formatLabel?: (value: string) => string;
    /**
     * Show separate controls to select or deselect the currently visible options.
     */
    showSelectAll?: boolean;
    /** "refreshed" follows the new style guide filter buttons; "classic" keeps the blue toolbar look. */
    appearance?: 'classic' | 'refreshed';
    /** Refreshed look only: number shown in the badge; defaults to the selected count, 0 hides it. */
    activeCount?: number;
};

const refreshedFocusRing = 'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800';

function FilterOption({ label, options, selected, setSelected, parentRef, CustomFilterComponent, customFilterName = 'custom', showCustomFilterComponent, setShowCustomFilterComponent, searchable = false, formatLabel, showSelectAll = false, appearance = 'classic', activeCount }: Readonly<Props>) {
    const refreshed = appearance === 'refreshed';
    const [isOpen, setIsOpen] = useState(false);
    const [maxHeight, setMaxHeight] = useState<string>('500px'); 
    const [optionSearch, setOptionSearch] = useState('');
    const dropdownRef = useRef<HTMLDivElement>(null);
    const selectedSet = useMemo(() => new Set(selected), [selected]);
    const isActive = selected.length > 0 || showCustomFilterComponent;
    const refreshedCount = activeCount ?? selected.length + (showCustomFilterComponent ? 1 : 0);

    const displayLabel = (value: string) => formatLabel ? formatLabel(value) : value;

    const isSearchActive = searchable && optionSearch.trim() !== '';
    const visibleOptions = isSearchActive
        ? options.filter(option => {
            const needle = optionSearch.trim().toLowerCase();
            return option.toLowerCase().includes(needle) || displayLabel(option).toLowerCase().includes(needle);
        })
        : options;

    const toggleOption = (value: string) => {
        if (selectedSet.has(value)) {
            setSelected(selected.filter(item => item !== value));
        } else {
            setSelected([...selected, value]);
        }
    };

    const selectVisible = () => {
        setSelected([...new Set([...selected, ...visibleOptions])]);
        setShowCustomFilterComponent?.(false);
    };

    const deselectVisible = () => {
        const visibleSet = new Set(visibleOptions);
        setSelected(selected.filter(item => !visibleSet.has(item)));
        setShowCustomFilterComponent?.(false);
    };

    useEffect(() => {
        const handleClickOutside = (event: MouseEvent) => {
            if (
                dropdownRef.current &&
                !dropdownRef.current.contains(event.target as Node)
            ) {
                setIsOpen(false);
            }
        };

        if (isOpen) {
            document.addEventListener("mousedown", handleClickOutside);
        }
        return () => {
            document.removeEventListener("mousedown", handleClickOutside);
        };
    }, [isOpen]);

    useEffect(() => {
        if (parentRef?.current) {
            const parentHeight = parentRef.current.offsetHeight;
            setMaxHeight(`${parentHeight * 0.6}px`); // 60% of parent height
        }
    }, [parentRef, isOpen]);

    // Reset the option search whenever the dropdown closes
    useEffect(() => {
        if (!isOpen) setOptionSearch('');
    }, [isOpen]);

    return (
        <div ref={dropdownRef} className={`${refreshed ? '' : 'ml-4 '}relative inline-block text-left`}>
            {refreshed ? (
                <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => setIsOpen(!isOpen)}
                    className={[
                        'inline-flex h-9 items-center gap-2 rounded-[10px] border px-3 text-[14px] font-medium text-neutral-100 transition-colors',
                        refreshedCount > 0 ? 'border-cyan-600 bg-cyan-500/10 hover:bg-cyan-500/20' : 'border-white/15 hover:bg-white/10',
                        isOpen ? 'bg-white/10' : '',
                        refreshedFocusRing,
                    ].join(' ')}
                >
                    {label}
                    {refreshedCount > 0 && (
                        <span className="inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-cyan-700 px-1.5 text-[12px] font-semibold text-white">
                            {refreshedCount}
                        </span>
                    )}
                    <ChevronDown aria-hidden="true" size={15} className={`text-neutral-400 transition-transform ${isOpen ? 'rotate-180' : ''}`} />
                </button>
            ) : (
            <button
                onClick={() => setIsOpen(!isOpen)}
                className={`py-1 px-2 rounded flex items-center gap-1 border ${
                    isOpen ? 'bg-sky-950' : 'bg-sky-900'
                } ${
                    isActive ? 'border-cyan-400' : 'border-transparent'
                } text-white hover:bg-sky-950`}
            >
                {label}
                <FontAwesomeIcon icon={faCaretDown} />
            </button>
            )}

            {isOpen && (
                <div 
                    className={refreshed
                        ? `absolute left-0 mt-2 ${searchable ? 'w-72' : 'w-56'} rounded-[10px] border border-white/10 bg-zinc-800 text-[14px] text-neutral-100 shadow-[0_8px_24px_-8px_rgba(0,0,0,0.6)] z-50`
                        : `absolute mt-1 ${searchable ? 'w-72' : 'w-48'} bg-sky-900 text-white border border-sky-800 rounded-md shadow-lg z-50`}
                    style={{ maxHeight, overflowY: 'auto' }} // <-- dynamic max-height
                >
                    <div className="p-2 space-y-1">
                        {searchable && (
                            <input
                                type="search"
                                value={optionSearch}
                                onChange={(event) => setOptionSearch(event.target.value)}
                                placeholder={`Search ${label.toLowerCase()}...`}
                                aria-label={`Search ${label.toLowerCase()}`}
                                className={refreshed
                                    ? `w-full mb-1 h-8 px-2 rounded-lg border border-white/15 bg-neutral-800 placeholder-neutral-400 text-[13px] ${refreshedFocusRing}`
                                    : 'w-full mb-1 py-1 px-2 rounded bg-sky-800 focus:bg-sky-950 placeholder-gray-400 text-sm'}
                            />
                        )}
                        {showSelectAll && visibleOptions.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                                <button type="button" onClick={selectVisible} className={`py-1 px-2 rounded text-sm font-medium text-cyan-300 ${refreshed ? 'hover:bg-white/10' : 'hover:bg-sky-800'}`}>
                                    Select all{isSearchActive && ' matching'}
                                </button>
                                <button type="button" onClick={deselectVisible} className={`py-1 px-2 rounded text-sm font-medium text-cyan-300 ${refreshed ? 'hover:bg-white/10' : 'hover:bg-sky-800'}`}>
                                    Deselect all{isSearchActive && ' matching'}
                                </button>
                            </div>
                        )}
                        {visibleOptions.map(option => (
                            <label key={option} className={refreshed ? 'flex items-center gap-2 rounded-md px-1.5 py-1 hover:bg-white/5' : 'flex items-center space-x-2'}>
                                <input
                                    type="checkbox"
                                    checked={selectedSet.has(option)}
                                    onChange={() => {
                                        toggleOption(option)
                                        setShowCustomFilterComponent?.(false); // Uncheck custom when any option is toggled
                                    }}
                                    className={refreshed ? 'h-4 w-4 accent-cyan-600' : 'form-checkbox text-sky-500 bg-sky-800 border-sky-600 focus:ring-0'}
                                />
                                <span>{displayLabel(option)}</span>
                            </label>
                        ))}
                        {searchable && visibleOptions.length === 0 && (
                            <span className="text-xs text-gray-400 italic">No match found</span>
                        )}
                        {CustomFilterComponent && 
                            <label key={`custom-filter-${customFilterName}`} className="flex items-center space-x-2">
                                <input
                                    type="checkbox"
                                    id={`custom-filter-checkbox-${customFilterName}`}
                                    checked={showCustomFilterComponent}
                                    onChange={() => {
                                        setShowCustomFilterComponent?.(!showCustomFilterComponent)
                                        if(!showCustomFilterComponent){
                                            setSelected([]); // Clear other options when custom is selected
                                        }
                                    }}
                                    className="form-checkbox text-sky-500 bg-sky-800 border-sky-600 focus:ring-0"
                                />
                                <span>{customFilterName}</span>
                            </label>
                        }
                        {(CustomFilterComponent && showCustomFilterComponent) && <CustomFilterComponent />}
                    </div>
                </div>
            )}
        </div>
    );
}

export default FilterOption;
