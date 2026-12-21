import { createPortal } from 'react-dom'
import { getCoreRowModel, getSortedRowModel, getFilteredRowModel, getPaginationRowModel, useReactTable, flexRender, Row, RowData, RowSelectionState, OnChangeFn, SortingState, PaginationState } from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faArrowUpShortWide, faArrowDownWideShort, faSort, faCircleQuestion } from "@fortawesome/free-solid-svg-icons";
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, CircleHelp } from 'lucide-react';
import { CSSProperties, ReactNode, useMemo, useRef, useState, useEffect, useCallback, useLayoutEffect, useId } from "react";
import Fuse from 'fuse.js';
import { useLocalStorageState } from '../handlers/localStorage';

declare module '@tanstack/react-table' {
    interface ColumnDefBase<TData extends RowData, TValue = unknown> {
        HintText?: ReactNode | ((data: TData, value: TValue) => ReactNode);
        HintAriaLabel?: string;
        /** Width in px below `sm`, where the header label is hidden and the cells should render icon-only. */
        compactSize?: number;
    }
}

// These cells pad themselves so the whole cell stays clickable.
const unpaddedCellColumnIds = new Set(['id', 'dependencies', 'source_files', 'compiler_flags']);
const leftPinnedColumnIds = new Set(['select-checkbox']);
const rightPinnedColumnIds = new Set(['actions', 'ai-actions']);

type PinnedShadows = { left: boolean; right: boolean };

function isPinnedColumn(columnId: string): boolean {
    return leftPinnedColumnIds.has(columnId) || rightPinnedColumnIds.has(columnId);
}

function getCompactSize(columnDef: unknown): number | undefined {
    return (columnDef as { compactSize?: number }).compactSize;
}

const compactColumnClassName = 'max-sm:!w-[var(--compact-width)] max-sm:!min-w-[var(--compact-width)] max-sm:px-2';

// Pinned columns keep their width and cast a shadow only while other columns scroll beneath them.
function columnLayoutClassName(columnId: string, pinnedBackground: string, shadows: PinnedShadows): string {
    if (leftPinnedColumnIds.has(columnId)) {
        return `flex-none sticky left-0 z-10 ${pinnedBackground} ${shadows.left ? 'shadow-[6px_0_8px_-4px_rgba(0,0,0,0.6)]' : ''}`;
    }
    if (rightPinnedColumnIds.has(columnId)) {
        return `flex-none sticky right-0 z-10 ${pinnedBackground} ${shadows.right ? 'shadow-[-6px_0_8px_-4px_rgba(0,0,0,0.6)]' : ''}`;
    }
    return 'flex-auto';
}

function bodyCellClassName(column: { id: string, columnDef: unknown }, shadows: PinnedShadows, refreshed = false): string {
    const columnId = column.id;
    const compact = getCompactSize(column.columnDef) === undefined ? '' : ` ${compactColumnClassName}`;
    if (refreshed) {
        const padding = refreshedUnpaddedCellColumnIds.has(columnId) ? 'p-0' : 'px-4 py-[14px]';
        return `${padding} flex items-center text-left ${columnLayoutClassName(columnId, 'bg-inherit', shadows)}${compact}`;
    }
    const padding = unpaddedCellColumnIds.has(columnId) ? 'p-0' : 'p-4';
    return `${padding} border border-slate-500 ${columnLayoutClassName(columnId, 'bg-inherit', shadows)}${compact}`;
}

// The refreshed look keeps only whole-cell actions unpadded; links and buttons sit inside padded cells.
const refreshedUnpaddedCellColumnIds = new Set(['id', 'compiler_flags']);
const refreshedFocusRing = 'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-slate-800';
const refreshedPagerButton = `inline-flex h-8 min-w-8 items-center justify-center rounded-lg px-2 text-[13px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${refreshedFocusRing}`;

function horizontalChrome(element: Element): number {
    const style = window.getComputedStyle(element);
    return ['paddingLeft', 'paddingRight', 'borderLeftWidth', 'borderRightWidth']
        .reduce((total, property) => total + (parseFloat(style[property as keyof CSSStyleDeclaration] as string) || 0), 0);
}

/* tslint:disable:no-explicit-any */
type Props<DataType> = {

    columns: any[];
    data: DataType[];
    search?: string;
    fuseKeys?: string[];
    hoverField?: string;
    hoverIdField?: string;
    estimateRowHeight?: number;
    tableHeight?: string;
    selected?: RowSelectionState;
    updateSelected?: OnChangeFn<RowSelectionState>;
    hasPagination?: boolean;
    clampPageOnFilter?: boolean;
    onFilteredDataChange?: (filteredData: DataType[]) => void;
    onFocusedRowChange?: (rowIndex: number | null) => void;
    onHoverData?: (item: DataType) => Promise<DataType | null | undefined>;
    persistenceKey?: string;
    /**
     * Values checked by the `only:<term>` search operator. When provided, a row
     * is kept only if EVERY string returned here satisfies the (optionally
     * negated with `-`) substring condition. Used to scope the operator to a
     * specific field, e.g. a vulnerability's SBOM-affected packages.
     */
    forAllValues?: (item: DataType) => string[];
    /** "refreshed" follows the new style guide (left-aligned, no grid lines, numbered pager); "classic" keeps the current look. */
    appearance?: 'classic' | 'refreshed';
    /** Refreshed look only: plural noun used in the footer range ("1–25 of 412 packages"). */
    rowNoun?: string;
};
/* tslint:enable:no-explicit-any */

function getColumnHint(columnDef: unknown): ReactNode | undefined {
    return (columnDef as { HintText?: ReactNode }).HintText;
}

function getColumnHintAriaLabel(columnDef: unknown, columnId: string): string {
    return (columnDef as { HintAriaLabel?: string }).HintAriaLabel ?? `Show hint for ${columnId}`;
}

function TableGeneric<DataType> ({
    columns,
    data,
    search,
    fuseKeys = ['id'],
    hoverField = undefined,
    hoverIdField = undefined,
    estimateRowHeight = 66,
    tableHeight = 'calc(100dvh - 44px - 64px - 48px - 16px)',
    selected = undefined,
    updateSelected = () => {},
    hasPagination = true,
    clampPageOnFilter = false,
    onFilteredDataChange,
    onFocusedRowChange,
    onHoverData,
    forAllValues,
    persistenceKey,
    appearance = 'classic',
    rowNoun = 'rows'
}: Readonly<Props<DataType>>) {
    const refreshed = appearance === 'refreshed'
    const pageSizeSelectId = useId()
    const [pagination, setPagination] = useLocalStorageState<PaginationState>(
        persistenceKey ? `${persistenceKey}.pagination` : null,
        { pageIndex: 0, pageSize: 50 }
    )
    const pageIndex = pagination.pageIndex
    const itemsPerPage = pagination.pageSize
    const [sorting, setSorting] = useLocalStorageState<SortingState>(
        persistenceKey ? `${persistenceKey}.sorting` : null,
        []
    )
    const [focusedRowIndex, setFocusedRowIndex] = useState<number | null>(null)
    const [hintColumnId, setHintColumnId] = useState<string | null>(null)
    const rowRefs = useRef<Map<number, HTMLTableRowElement>>(new Map())
    const [tooltipInfo, setTooltipInfo] = useState<{ original: DataType; id: string; rect: DOMRect } | null>(null)
    const hideTooltipTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
    const tooltipRequestId = useRef(0)

    const fuse = useMemo(() => {
        return new Fuse(data as readonly DataType[], {
            keys: fuseKeys,
            includeScore: true,
            ignoreLocation: true,
            useExtendedSearch: true,
            shouldSort: true,
            minMatchCharLength: 2,
        });
    }, [fuseKeys, data]);

    const forAllValuesRef = useRef(forAllValues);
    forAllValuesRef.current = forAllValues;

    const filteredData = useMemo(() => {
        const buildFuseQuery = (raw: string) => {
            // FuseJS search query example: https://www.fusejs.io/api/query.html#use-with-extended-searching
            const buildTermClause = (term: string) => {
                const isNegated = term.startsWith('-');
                const bare = isNegated ? term.slice(1) : term;
                const value = isNegated ? `!${bare}` : `'${bare}`; // exact (non-fuzzy) match

                if (fuseKeys.length === 1) {
                    return { [fuseKeys[0]]: value };
                }

                if (isNegated) {
                    return { $and: fuseKeys.map(key => ({ [key]: value })) };
                }
                return { $or: fuseKeys.map(key => ({ [key]: value })) };
            };

            // Split by | to support OR syntax (e.g. "openssl | libssl")
            const orGroups = raw.split('|').map(group => group.trim()).filter(Boolean);

            if (orGroups.length === 1) {
                const terms = orGroups[0].split(/\s+/).filter(Boolean);
                return { $and: terms.map(buildTermClause) };
            }

            return {
                $or: orGroups.map(group => {
                    const terms = group.split(/\s+/).filter(Boolean);
                    return { $and: terms.map(buildTermClause) };
                })
            };
        };

        // Extract `only:<text>` clauses when the consumer opts in via
        // forAllValues.
        const forAll = forAllValuesRef.current;
        let effectiveSearch = search ?? '';
        const onlyClauses: RegExp[] = [];
        if (forAll && effectiveSearch) {
            const residual: string[] = [];
            for (const token of effectiveSearch.split(/\s+/)) {
                const match = /^only:(.+)$/i.exec(token);
                if (match) {
                    try {
                        onlyClauses.push(new RegExp(match[1], 'i'));
                    } catch {
                        // Invalid regex — fall back to matching the literal text.
                        onlyClauses.push(new RegExp(match[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'));
                    }
                } else if (token) {
                    residual.push(token);
                }
            }
            effectiveSearch = residual.join(' ');
        }

        let result: DataType[];
        if (effectiveSearch && effectiveSearch.length > 2) {
            result = fuse.search(buildFuseQuery(effectiveSearch)).map(searchResult => searchResult.item);
        } else {
            result = data;
        }

        if (onlyClauses.length > 0 && forAll) {
            result = result.filter(item => {
                const values = forAll(item);
                if (values.length === 0) return false; // nothing affected → cannot satisfy "every"
                return onlyClauses.every(regex => values.every(value => regex.test(value)));
            });
        }

        return result;
    }, [search, fuse, data, fuseKeys]);

    const paginationSizes = useMemo(() => {
        const total = filteredData.length;

        const roundToNearest100 = (n: number) => Math.round(n / 100) * 100;

        const divisions = [
            roundToNearest100(total / 2),
            roundToNearest100(total / 4),
            roundToNearest100(total / 8)
        ].filter(n => n > 0);

        const uniqueSorted = Array.from(new Set([total, ...divisions, 50]))
            .filter(n => n > 0)
            .sort((a, b) => a - b);

        return uniqueSorted;
    }, [filteredData.length]);

    const pageCount = Math.ceil(filteredData.length / itemsPerPage)
    const lastPageIndex = Math.max(0, pageCount - 1)
    useEffect(() => {
        if (clampPageOnFilter && pageIndex > lastPageIndex) {
            setPagination(prev => ({ ...prev, pageIndex: lastPageIndex }))
        }
    }, [clampPageOnFilter, pageIndex, lastPageIndex, setPagination])

    const table = useReactTable({
        columns,
        data: filteredData,
        getCoreRowModel: getCoreRowModel(),
        getSortedRowModel: getSortedRowModel(),
        getFilteredRowModel: getFilteredRowModel(),
        getPaginationRowModel: getPaginationRowModel(),
        autoResetPageIndex: false,
        enableRowSelection: selected !== undefined,
        enableMultiRowSelection: selected !== undefined,
        // @ts-expect-error: Row ID might not always be present in the data
        getRowId: row => row?.id,
        onRowSelectionChange: updateSelected,
        onSortingChange: setSorting,
        onPaginationChange: setPagination,
        state: { rowSelection: selected ?? {}, sorting, pagination }
    });

    // Notify parent component with the fully filtered + sorted rows (across all
    // pages, in the exact order the table displays them). Consumers that rely on
    // row order — e.g. modal/keyboard navigation — must see the same order the
    // table renders. Derived from the table's own sorted row model so it can
    // never diverge from what is displayed. Depends only on data + sorting (not
    // on the columns array, which would create a render loop with parents that
    // rebuild columns from this callback's result).
    const sortedOriginals = useMemo(
        () => table.getSortedRowModel().rows.map(row => row.original),
        // eslint-disable-next-line react-hooks/exhaustive-deps
        [table, filteredData, sorting]
    );

    useEffect(() => {
        if (onFilteredDataChange) {
            onFilteredDataChange(sortedOriginals);
        }
    }, [sortedOriginals, onFilteredDataChange]);

    const { rows } = table.getRowModel()
    //The virtualizer needs to know the scrollable container element
    const tableContainerRef = useRef<HTMLDivElement>(null)

    // Only use virtualization if tableHeight is not 'auto'
    const useVirtualization = tableHeight !== 'auto'

    // Columns grow to fit their header on one line, so titles are never wrapped or clipped.
    const headerContentRefs = useRef(new Map<string, HTMLElement>())
    const [headerMinWidths, setHeaderMinWidths] = useState<Record<string, number>>({})
    const visibleColumns = table.getVisibleLeafColumns()
    const visibleColumnKey = visibleColumns.map(column => column.id).join('|')
    const measureHeaders = useCallback(() => {
        const next: Record<string, number> = {}
        headerContentRefs.current.forEach((element, columnId) => {
            const cell = element.closest('th')
            if (cell) next[columnId] = Math.ceil(element.getBoundingClientRect().width + horizontalChrome(cell))
        })
        setHeaderMinWidths(current => {
            const keys = Object.keys(next)
            return keys.length === Object.keys(current).length && keys.every(key => current[key] === next[key]) ? current : next
        })
    }, [])
    useLayoutEffect(() => {
        measureHeaders()
        if (typeof ResizeObserver === 'undefined') return
        const observer = new ResizeObserver(measureHeaders)
        headerContentRefs.current.forEach(element => observer.observe(element))
        return () => observer.disconnect()
    }, [measureHeaders, visibleColumnKey])
    const columnWidth = (column: { id: string, getSize: () => number }) => Math.max(column.getSize(), headerMinWidths[column.id] ?? 0)
    const columnStyle = (column: { id: string, getSize: () => number, columnDef: unknown }): CSSProperties => {
        const width = columnWidth(column)
        const compactSize = getCompactSize(column.columnDef)
        return compactSize === undefined
            ? { width, minWidth: width }
            : { width, minWidth: width, '--compact-width': `${compactSize}px` } as CSSProperties
    }
    const tableMinWidth = visibleColumns.reduce((total, column) => total + columnWidth(column), 0)

    const [pinnedShadows, setPinnedShadows] = useState<PinnedShadows>({ left: false, right: false })
    const updatePinnedShadows = useCallback(() => {
        const container = tableContainerRef.current
        if (!container) return
        const left = container.scrollLeft > 0
        const right = container.scrollLeft + container.clientWidth < container.scrollWidth - 1
        setPinnedShadows(current => current.left === left && current.right === right ? current : { left, right })
    }, [])
    useEffect(() => {
        const container = tableContainerRef.current
        if (!container) return
        container.addEventListener('scroll', updatePinnedShadows, { passive: true })
        window.addEventListener('resize', updatePinnedShadows)
        const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(updatePinnedShadows)
        observer?.observe(container)
        return () => {
            container.removeEventListener('scroll', updatePinnedShadows)
            window.removeEventListener('resize', updatePinnedShadows)
            observer?.disconnect()
        }
    }, [updatePinnedShadows])
    useEffect(updatePinnedShadows, [updatePinnedShadows, tableMinWidth, rows.length])

    const rowVirtualizer = useVirtualizer({
        count: rows.length,
        estimateSize: () => estimateRowHeight, //estimate row height for accurate scrollbar dragging
        getScrollElement: () => tableContainerRef.current,
        //measure dynamic row height, except in firefox because it measures table border height incorrectly
        measureElement:
          typeof window !== 'undefined' &&
          navigator.userAgent.indexOf('Firefox') === -1
            ? element => element?.getBoundingClientRect().height
            : undefined,
        overscan: 5,
        enabled: useVirtualization,
    })

    // Reset focused row when data changes
    useEffect(() => {
        setFocusedRowIndex(null)
        if (onFocusedRowChange) {
            onFocusedRowChange(null)
        }
    }, [filteredData, onFocusedRowChange])

    // Focus row after scrolling in virtualized mode to make sure the rows are rendered before focus is applied
    useEffect(() => {
        if (focusedRowIndex !== null && useVirtualization) {
            // Use setTimeout to ensure the row is rendered after scroll
            const timer = setTimeout(() => {
                const rowElement = rowRefs.current.get(focusedRowIndex)
                if (rowElement && document.activeElement !== rowElement) {
                    rowElement.focus({ preventScroll: true })
                }
            }, 50)
            return () => clearTimeout(timer)
        }
    }, [focusedRowIndex, useVirtualization])

    useEffect(() => {
        return () => { if (hideTooltipTimer.current) clearTimeout(hideTooltipTimer.current) }
    }, [])

    useEffect(() => {
        const closeHintOnOutsideClick = (event: MouseEvent) => {
            const target = event.target as Element;
            if (!target.closest('[data-column-hint]')) {
                setHintColumnId(null);
            }
        };

        if (hintColumnId !== null) {
            document.addEventListener('mousedown', closeHintOnOutsideClick);
        }

        return () => document.removeEventListener('mousedown', closeHintOnOutsideClick);
    }, [hintColumnId])

    async function showTooltip(e: React.MouseEvent<HTMLTableRowElement>, rowOriginal: DataType, rowId: string) {
        if (hoverField === undefined) return
        if (hideTooltipTimer.current) clearTimeout(hideTooltipTimer.current)
        const rect = e.currentTarget.getBoundingClientRect()
        const requestId = ++tooltipRequestId.current
        setTooltipInfo({ original: rowOriginal, id: rowId, rect })
        if (onHoverData) {
            try {
                const resolved = await onHoverData(rowOriginal)
                if (resolved && tooltipRequestId.current === requestId) {
                    setTooltipInfo({ original: resolved, id: rowId, rect })
                }
            } catch {
                // Keep the tooltip open with its fallback when details cannot load.
            }
        }
    }

    function hideTooltip() {
        tooltipRequestId.current++
        hideTooltipTimer.current = setTimeout(() => setTooltipInfo(null), 100)
    }

    function ctrl_click (event: React.MouseEvent, row: Row<DataType>) {
        if (event.ctrlKey || event.metaKey) {
            row.getToggleSelectedHandler()(event)
        }
    }

    const handleKeyDown = useCallback((event: React.KeyboardEvent, rowIndex: number) => {
        const focusRow = (targetIndex: number) => {
            setFocusedRowIndex(targetIndex)
            if (onFocusedRowChange) {
                onFocusedRowChange(targetIndex)
            }
            if (useVirtualization) {
                // Scroll to the target row in virtualized mode
                rowVirtualizer.scrollToIndex(targetIndex, { align: 'center' })
            } else {
                // Directly focus in non-virtualized mode
                const rowElement = rowRefs.current.get(targetIndex)
                rowElement?.focus()
                // Scroll into view if needed
                rowElement?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
            }
        }

        switch (event.key) {
            case 'ArrowDown':
                event.preventDefault()
                if (rowIndex < rows.length - 1) {
                    focusRow(rowIndex + 1)
                }
                break
            case 'ArrowUp':
                event.preventDefault()
                if (rowIndex > 0) {
                    focusRow(rowIndex - 1)
                }
                break
            case 'Home':
                event.preventDefault()
                focusRow(0)
                break
            case 'End':
                event.preventDefault()
                focusRow(rows.length - 1)
                break
        }
    }, [rows.length, useVirtualization, rowVirtualizer, onFocusedRowChange])

    function getPageNumbers(current: number, total: number): (number | string)[] {
        const delta = 2
        const range: (number | string)[] = []
        const rangeWithDots: (number | string)[] = []
        let left = current - delta
        let right = current + delta + 1

        for (let i = 0; i < total; i++) {
            if (i === 0 || i === total - 1 || (i >= left && i < right)) {
                range.push(i)
            }
        }

        let l: number | null = null
        for (let i of range) {
            if (l !== null && typeof i === 'number' && i - l > 1) {
                rangeWithDots.push('...')
            }
            rangeWithDots.push(i)
            if (typeof i === 'number') l = i
        }

        return rangeWithDots
    }

    return (
        <>
        <div
            className={refreshed ? "flex flex-col overflow-hidden rounded-[14px] border border-white/[0.06] bg-[#2a2a2e]" : "flex flex-col"}
            // The refreshed frame shrinks to its rows so the rounded border hugs short tables.
            style={refreshed
                ? (tableHeight === 'auto' ? {} : { maxHeight: tableHeight })
                : { height: tableHeight === 'auto' ? 'auto' : tableHeight }}
        >
            <div className={`relative ${refreshed ? 'min-h-0 ' : ''}${tableHeight === 'auto' ? 'overflow-x-auto' : 'overflow-auto'}`} ref={tableContainerRef}>
                <table className={refreshed ? "w-full text-[14px] text-neutral-100 grid" : "rounded-md border-collapse border border-slate-500 w-full text-white grid"} style={{ minWidth: tableMinWidth }}>
                    <thead className="grid sticky top-0 z-20">
                        {table.getHeaderGroups().map(headerGroup => (
                            <tr key={headerGroup.id} className="bg-slate-700 flex w-full">
                            {headerGroup.headers.map(header => {
                                const hintText = getColumnHint(header.column.columnDef);
                                const hintAriaLabel = getColumnHintAriaLabel(header.column.columnDef, header.column.id);
                                const sortDirection = header.column.getIsSorted();
                                return (
                                <th
                                    key={header.id}
                                    className={[
                                        refreshed
                                            ? `px-4 py-3 text-left text-[11px] font-semibold uppercase tracking-[0.07em] text-neutral-200 ${isPinnedColumn(header.column.id) ? '' : 'relative '}${columnLayoutClassName(header.column.id, 'bg-slate-700', pinnedShadows)}`
                                            : `p-4 border border-slate-600 ${isPinnedColumn(header.column.id) ? '' : 'relative '}${columnLayoutClassName(header.column.id, 'bg-slate-700', pinnedShadows)}`,
                                        header.column.getCanSort() ? 'cursor-pointer select-none' : '',
                                        getCompactSize(header.column.columnDef) === undefined ? '' : compactColumnClassName
                                    ].join(' ')}
                                    style={columnStyle(header.column)}
                                    aria-sort={refreshed && sortDirection ? (sortDirection === 'asc' ? 'ascending' : 'descending') : undefined}
                                    onClick={header.column.getToggleSortingHandler()}
                                >
                                    <div
                                        ref={element => {
                                            if (element) headerContentRefs.current.set(header.column.id, element)
                                            else headerContentRefs.current.delete(header.column.id)
                                        }}
                                        className={refreshed
                                            ? "relative flex w-max items-center gap-1.5 whitespace-nowrap"
                                            : "relative mx-auto flex w-max items-center justify-center gap-1 whitespace-nowrap"}
                                    >
                                        {header.isPlaceholder
                                            ? null
                                            : getCompactSize(header.column.columnDef) === undefined
                                                ? flexRender(header.column.columnDef.header, header.getContext())
                                                : <span className="max-sm:sr-only">{flexRender(header.column.columnDef.header, header.getContext())}</span>}
                                        {hintText && (
                                            <button
                                                type="button"
                                                aria-label={hintAriaLabel}
                                                title="Show column hint"
                                                data-column-hint
                                                className={refreshed
                                                    ? `rounded text-neutral-400 hover:text-neutral-100 transition-colors ${refreshedFocusRing}`
                                                    : "text-sky-300 hover:text-sky-100 transition-colors"}
                                                onClick={(event) => {
                                                    event.stopPropagation();
                                                    setHintColumnId(current => current === header.column.id ? null : header.column.id);
                                                }}
                                            >
                                                {refreshed
                                                    ? <CircleHelp aria-hidden="true" size={13} strokeWidth={2} />
                                                    : <FontAwesomeIcon icon={faCircleQuestion} />}
                                            </button>
                                        )}
                                        {refreshed
                                            ? (header.column.getCanSort() && sortDirection
                                                ? (sortDirection === 'asc'
                                                    ? <ArrowUp aria-hidden="true" size={13} strokeWidth={2.5} className="text-cyan-400" />
                                                    : <ArrowDown aria-hidden="true" size={13} strokeWidth={2.5} className="text-cyan-400" />)
                                                : null)
                                        : header.column.getCanSort()
                                            ? (header.column.getIsSorted() === false
                                                ? <FontAwesomeIcon icon={faSort} />
                                                : (header.column.getIsSorted() === 'asc'
                                                    ? <FontAwesomeIcon icon={faArrowUpShortWide} />
                                                    : <FontAwesomeIcon icon={faArrowDownWideShort} />
                                                )
                                            )
                                            : null}
                                        {hintText && hintColumnId === header.column.id && (
                                            <div
                                                role="tooltip"
                                                data-column-hint
                                                className={refreshed
                                                    ? `absolute top-full mt-2 ${rightPinnedColumnIds.has(header.column.id) ? 'right-0' : 'left-0'} z-50 w-[360px] whitespace-normal rounded-[10px] border border-white/10 bg-zinc-800 p-3 text-left text-[13px] font-normal normal-case tracking-normal text-neutral-100 shadow-[0_8px_24px_-8px_rgba(0,0,0,0.6)]`
                                                    : "absolute top-full mt-1 right-0 bg-sky-900 border border-sky-700 rounded-lg shadow-lg p-3 z-50 w-[360px] whitespace-normal text-sm text-left"}
                                                onClick={(event) => event.stopPropagation()}
                                            >
                                                {hintText}
                                            </div>
                                        )}
                                    </div>
                                </th>
                                );
                            })}
                            </tr>
                        ))}
                    </thead>
                    <tbody className={`relative grid ${useVirtualization ? '' : 'auto-rows-auto'}`} style={useVirtualization ? {height: `${rowVirtualizer.getTotalSize()}px`} : {}}>

                        {useVirtualization ? (
                            rowVirtualizer.getVirtualItems().map(virtualRow => {
                                const row: Row<DataType> = rows[virtualRow.index]
                                return [
                                    <tr
                                    data-index={virtualRow.index} //needed for dynamic row height measurement
                                    ref={node => {
                                        rowVirtualizer.measureElement(node)
                                        if (node) {
                                            rowRefs.current.set(virtualRow.index, node)
                                        } else {
                                            rowRefs.current.delete(virtualRow.index)
                                        }
                                    }} //measure dynamic row height
                                    key={row.id}
                                    tabIndex={0}
                                    className={refreshed ? [
                                        "flex absolute w-full row-with-hover-effect border-b border-white/[0.06] outline-none",
                                        row.getIsSelected() ? 'selected bg-cyan-950' : 'bg-[#2a2a2e]',
                                        "hover:bg-[#323237]",
                                        focusedRowIndex === virtualRow.index ? 'ring-2 ring-sfl-light ring-inset' : ''
                                    ].join(' ') : [
                                        "flex absolute w-full row-with-hover-effect",
                                        row.getIsSelected() ? 'selected bg-gray-700' : 'bg-slate-600',
                                        "hover:bg-slate-800",
                                        focusedRowIndex === virtualRow.index ? 'ring-2 ring-blue-600 ring-inset' : ''
                                    ].join(' ')}
                                    onClick={(e) => ctrl_click(e, row)}
                                    onFocus={() => setFocusedRowIndex(virtualRow.index)}
                                    onKeyDown={(e) => handleKeyDown(e, virtualRow.index)}
                                    onMouseEnter={(e) => showTooltip(e, row.original, row.id)}
                                    onMouseLeave={hideTooltip}
                                    style={{
                                        transform: `translateY(${virtualRow.start}px)`, //this should always be a `style` as it changes on scroll
                                    }}
                                    >
                                        {row.getVisibleCells().map(cell => {
                                            return (
                                            <td
                                                key={cell.id}
                                                className={bodyCellClassName(cell.column, pinnedShadows, refreshed)}
                                                style={columnStyle(cell.column)}
                                            >
                                                {flexRender(
                                                    cell.column.columnDef.cell,
                                                    cell.getContext()
                                                )}
                                            </td>)
                                        })}
                                    </tr>
                                ]
                            })
                        ) : (
                            rows.map((row, rowIndex) => [
                                <tr
                                key={row.id}
                                ref={node => {
                                    if (node) {
                                        rowRefs.current.set(rowIndex, node)
                                    } else {
                                        rowRefs.current.delete(rowIndex)
                                    }
                                }}
                                tabIndex={0}
                                className={refreshed ? [
                                    "flex w-full row-with-hover-effect border-b border-white/[0.06] outline-none",
                                    row.getIsSelected() ? 'selected bg-cyan-950' : 'bg-[#2a2a2e]',
                                    "hover:bg-[#323237]",
                                    focusedRowIndex === rowIndex ? 'ring-2 ring-sfl-light ring-inset' : ''
                                ].join(' ') : [
                                    "flex w-full row-with-hover-effect",
                                    row.getIsSelected() ? 'selected bg-gray-700' : 'bg-slate-600',
                                    "hover:bg-slate-800",
                                    focusedRowIndex === rowIndex ? 'ring-2 ring-blue-400 ring-inset' : ''
                                ].join(' ')}
                                onClick={(e) => ctrl_click(e, row)}
                                onFocus={() => setFocusedRowIndex(rowIndex)}
                                onKeyDown={(e) => handleKeyDown(e, rowIndex)}
                                onMouseEnter={(e) => showTooltip(e, row.original, row.id)}
                                onMouseLeave={hideTooltip}
                                >
                                    {row.getVisibleCells().map(cell => {
                                        return (
                                        <td
                                            key={cell.id}
                                            className={bodyCellClassName(cell.column, pinnedShadows, refreshed)}
                                            style={columnStyle(cell.column)}
                                        >
                                            {flexRender(
                                                cell.column.columnDef.cell,
                                                cell.getContext()
                                            )}
                                        </td>)
                                    })}
                                </tr>
                            ])
                        )}
                    </tbody>
                </table>
            </div>

        {hasPagination && refreshed &&
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] bg-slate-800 px-4 py-2.5 text-[13px] text-neutral-300">
                <div className="flex items-center gap-3">
                    <label htmlFor={pageSizeSelectId}>Rows per page</label>
                    <select
                        id={pageSizeSelectId}
                        value={itemsPerPage}
                        onChange={(e) => {
                            setPagination({ pageIndex: 0, pageSize: Number(e.target.value) })
                            updateSelected({})
                        }}
                        className={`h-8 rounded-lg border border-white/15 bg-slate-800 px-2 text-neutral-100 ${refreshedFocusRing}`}
                    >
                        {paginationSizes.map(size => (
                            <option key={size} value={size}>
                                {size === filteredData.length ? `${size} (All)` : size}
                            </option>
                        ))}
                    </select>
                    <span aria-hidden="true" className="text-neutral-500">·</span>
                    <span>
                        {filteredData.length === 0 ? 0 : pageIndex * itemsPerPage + 1}–{Math.min((pageIndex + 1) * itemsPerPage, filteredData.length)}
                        {' of '}<strong className="font-semibold text-neutral-100">{filteredData.length}</strong> {rowNoun}
                    </span>
                </div>
                <nav aria-label="Pagination" className="flex items-center gap-1">
                    <button
                        type="button"
                        aria-label="Previous page"
                        title="Previous page"
                        className={`${refreshedPagerButton} text-neutral-300 hover:bg-white/10`}
                        disabled={pageIndex === 0}
                        onClick={() => setPagination(prev => ({ ...prev, pageIndex: Math.max(prev.pageIndex - 1, 0) }))}
                    >
                        <ChevronLeft aria-hidden="true" size={16} />
                    </button>
                    {getPageNumbers(pageIndex, pageCount).map((p, i) =>
                        typeof p === 'string' ? (
                            <span key={i} aria-hidden="true" className="px-1 text-neutral-400">…</span>
                        ) : (
                            <button
                                key={i}
                                type="button"
                                aria-label={`Page ${p + 1}`}
                                aria-current={p === pageIndex ? 'page' : undefined}
                                className={`${refreshedPagerButton} ${p === pageIndex ? 'bg-cyan-800 text-white' : 'text-neutral-200 hover:bg-white/10'}`}
                                onClick={() => setPagination(prev => ({ ...prev, pageIndex: p }))}
                            >
                                {p + 1}
                            </button>
                        )
                    )}
                    <button
                        type="button"
                        aria-label="Next page"
                        title="Next page"
                        className={`${refreshedPagerButton} text-neutral-300 hover:bg-white/10`}
                        disabled={pageIndex + 1 >= pageCount}
                        onClick={() => setPagination(prev => ({ ...prev, pageIndex: prev.pageIndex + 1 }))}
                    >
                        <ChevronRight aria-hidden="true" size={16} />
                    </button>
                </nav>
            </div>
        }
        {hasPagination && !refreshed &&
            <div className="rounded-b-md flex justify-between items-center py-4 px-4 text-white bg-slate-800 border-t border-slate-600 text-sm">
            <div className="flex items-center gap-2">
                <span>
                {filteredData.length === 0 ? 0 : pageIndex * itemsPerPage + 1}-
                {Math.min((pageIndex + 1) * itemsPerPage, filteredData.length)} / {filteredData.length}
                </span>
                <span>- Results per page:</span>
                <select
                value={itemsPerPage}
                onChange={(e) => {
                    setPagination({ pageIndex: 0, pageSize: Number(e.target.value) })
                    updateSelected({})
                }}
                className="bg-slate-700 text-white border border-slate-500 rounded px-2 py-1"
                >
                {paginationSizes.map(size => (
                    <option key={size} value={size}>
                    {size === filteredData.length ? `${size} (All)` : size}
                    </option>
                ))}
                </select>
            </div>

            <div className="flex flex-wrap justify-end items-center gap-2">
                <button
                className="px-2 py-1 bg-slate-600 rounded disabled:opacity-50"
                disabled={pageIndex === 0}
                onClick={() => setPagination(prev => ({ ...prev, pageIndex: 0 }))}
                >
                First
                </button>
                <button
                className="px-2 py-1 bg-slate-600 rounded disabled:opacity-50"
                disabled={pageIndex === 0}
                onClick={() => setPagination(prev => ({ ...prev, pageIndex: Math.max(prev.pageIndex - 1, 0) }))}
                >
                Previous
                </button>
                {getPageNumbers(pageIndex, pageCount).map((p, i) =>
                typeof p === 'string' ? (
                    <span key={i} className="px-2">...</span>
                ) : (
                    <button
                    key={i}
                    className={[
                        'px-2 py-1 rounded',
                        p === pageIndex ? 'bg-blue-600' : 'bg-slate-600'
                    ].join(' ')}
                    onClick={() => setPagination(prev => ({ ...prev, pageIndex: p }))}
                    >
                    {p + 1}
                    </button>
                )
                )}
                <button
                className="px-2 py-1 bg-slate-600 rounded disabled:opacity-50"
                disabled={pageIndex + 1 >= pageCount}
                onClick={() => setPagination(prev => ({ ...prev, pageIndex: prev.pageIndex + 1 }))}
                >
                Next
                </button>
                <button
                className="px-2 py-1 bg-slate-600 rounded disabled:opacity-50"
                disabled={pageIndex + 1 >= pageCount}
                onClick={() => setPagination(prev => ({ ...prev, pageIndex: pageCount - 1 }))}
                >
                Last
                </button>
            </div>
            </div>
        }

        </div>

        {hoverField && tooltipInfo && createPortal(
            <div
                role="tooltip"
                className="fixed z-50 bg-gray-800 p-2 px-8 xl:px-32 2xl:px-64 text-center pointer-events-none text-white flex flex-col"
                style={{
                    ...(tooltipInfo.rect.top > window.innerHeight / 2
                        ? { bottom: window.innerHeight - tooltipInfo.rect.top }
                        : { top: tooltipInfo.rect.bottom }),
                    left: tooltipInfo.rect.left + tooltipInfo.rect.width / 2,
                    width: tooltipInfo.rect.width,
                    transform: 'translateX(-50%)',
                    maxWidth: '943px',
                    maxHeight: '300px',
                }}
            >
                <div style={{ overflow: 'hidden', whiteSpace: 'pre-line', display: '-webkit-box', WebkitBoxOrient: 'vertical', WebkitLineClamp: 12 }}>
                    {(tooltipInfo.original as any)?.[hoverField]?.length > 0
                        ? (tooltipInfo.original as any)?.[hoverField]?.map((a: any, index: number) => (
                            <span key={index}>
                                <b className='mb-2'>{(((a?.title as string) ?? 'Description').replace(/\b\w/g, (c: string) => c.toUpperCase()))} of {hoverIdField ? (tooltipInfo.original as any)?.[hoverIdField] ?? tooltipInfo.id : tooltipInfo.id}</b><br/>
                                {a?.content ?? "N/A"}
                                {index < (tooltipInfo.original as any)?.[hoverField]?.length - 1 ? '\n---\n' : ''}
                            </span>
                        ))
                        : (tooltipInfo.original as any)?.details_loaded === false
                            ? "Loading description..."
                            : "No description was provided"
                    }
                </div>
                <p className="text-xs text-gray-400 mt-1 italic">Click the CVE to see more</p>
            </div>,
            document.body
        )}
        </>
    );
}

export default TableGeneric;
