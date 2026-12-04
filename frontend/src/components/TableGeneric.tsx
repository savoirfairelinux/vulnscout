import { createPortal } from 'react-dom'
import { getCoreRowModel, getSortedRowModel, getFilteredRowModel, getPaginationRowModel, useReactTable, flexRender, Row, RowData, RowSelectionState, OnChangeFn, SortingState, PaginationState } from '@tanstack/react-table'
import { defaultRangeExtractor, useVirtualizer } from '@tanstack/react-virtual';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faArrowUpShortWide, faArrowDownWideShort, faSort, faCircleQuestion } from "@fortawesome/free-solid-svg-icons";
import { ReactNode, useMemo, useRef, useState, useEffect, useCallback, useLayoutEffect, useId } from "react";
import Fuse from 'fuse.js';
import { useLocalStorageState } from '../handlers/localStorage';
import { announce } from '../helpers/announce';

declare module '@tanstack/react-table' {
    interface ColumnDefBase<TData extends RowData, TValue = unknown> {
        HintText?: ReactNode | ((data: TData, value: TValue) => ReactNode);
        HintAriaLabel?: string;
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

function bodyCellClassName(columnId: string, shadows: PinnedShadows): string {
    const padding = unpaddedCellColumnIds.has(columnId) ? 'p-0' : 'p-4';
    return `${padding} border border-slate-500 ${columnLayoutClassName(columnId, 'bg-inherit', shadows)}`;
}

const FOCUSABLE = 'a[href], button, input, select, textarea, [tabindex]';
const ROVING_ATTR = 'data-roving-tabindex';

// Rows use a roving tab stop: only the active row, and the controls inside it, are in the Tab order.
// Controls in other rows stay clickable but are skipped by Tab, so the table is one stop on the way
// to pagination instead of one or more stops per row.
function syncRowTabStops(row: HTMLElement, active: boolean) {
    row.querySelectorAll<HTMLElement>(FOCUSABLE).forEach(element => {
        const saved = element.getAttribute(ROVING_ATTR);
        if (active) {
            if (saved === null) return;
            if (saved === '') element.removeAttribute('tabindex');
            else element.setAttribute('tabindex', saved);
            element.removeAttribute(ROVING_ATTR);
        } else if (saved === null) {
            element.setAttribute(ROVING_ATTR, element.getAttribute('tabindex') ?? '');
            element.setAttribute('tabindex', '-1');
        }
    });
}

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
    /** Accessible name of the table, also used in result announcements (e.g. "Vulnerabilities"). */
    caption?: string;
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
};
/* tslint:enable:no-explicit-any */

function getColumnHint(columnDef: unknown): ReactNode | undefined {
    return (columnDef as { HintText?: ReactNode }).HintText;
}

function getColumnHintAriaLabel(columnDef: unknown, columnId: string): string {
    return (columnDef as { HintAriaLabel?: string }).HintAriaLabel ?? `${columnId} help`;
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
    caption,
    clampPageOnFilter = false,
    onFilteredDataChange,
    onFocusedRowChange,
    onHoverData,
    forAllValues,
    persistenceKey
}: Readonly<Props<DataType>>) {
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
    const tableId = useId()
    const headerLabelId = (columnId: string) => `${tableId}-${columnId}-label`
    const rowDescriptionId = `${tableId}-row-description`
    const [hintColumnId, setHintColumnId] = useState<string | null>(null)
    const rowRefs = useRef<Map<number, HTMLTableRowElement>>(new Map())
    const [tooltipInfo, setTooltipInfo] = useState<{ original: DataType; id: string; rect: DOMRect } | null>(null)
    const hideTooltipTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
    const tooltipRequestId = useRef(0)
    const hoveredRowId = useRef<string | null>(null)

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

    const resultCount = filteredData.length
    const firstShown = resultCount === 0 ? 0 : pageIndex * itemsPerPage + 1
    const lastShown = Math.min((pageIndex + 1) * itemsPerPage, resultCount)
    const announcedState = useRef<string | null>(null)
    useEffect(() => {
        if (!hasPagination) return
        const sort = sorting[0]
        const state = JSON.stringify([firstShown, lastShown, resultCount, sort?.id, sort?.desc])
        const previous = announcedState.current
        announcedState.current = state
        // Nothing is announced for the initial render, only for changes the user makes afterwards.
        if (previous === null || previous === state) return
        const timer = setTimeout(() => {
            const range = firstShown === lastShown ? `${firstShown}` : `${firstShown}–${lastShown}`
            const results = `${caption ?? 'Results'}: ${resultCount === 0 ? 'none found' : `${range} of ${resultCount.toLocaleString()}`}`
            const [, , , previousSortId, previousSortDesc] = JSON.parse(previous)
            const sortChanged = sort !== undefined && (sort.id !== previousSortId || sort.desc !== previousSortDesc)
            const sortLabel = sortChanged ? document.getElementById(headerLabelId(sort.id))?.textContent?.trim() : undefined
            const sortedBy = sortLabel ? `Sorted by ${sortLabel}, ${sort.desc ? 'descending' : 'ascending'}. ` : ''
            announce(`${sortedBy}${results}`)
        }, 400)
        return () => clearTimeout(timer)
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [hasPagination, firstShown, lastShown, resultCount, sorting, caption])

    const { rows } = table.getRowModel()
    const activeRowIndex = rows.length === 0 ? null : Math.min(focusedRowIndex ?? 0, rows.length - 1)
    const activeRowIndexRef = useRef(activeRowIndex)
    activeRowIndexRef.current = activeRowIndex
    // Set when arrow keys move to a row that must be focused once the virtualizer renders it.
    const pendingRowFocus = useRef<number | null>(null)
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
        // Keep the active row, and the row that still holds focus while keyboard navigation scrolls to the
        // next one, rendered while scrolled away, so focus is never dropped to the page.
        rangeExtractor: range => {
            const indexes = defaultRangeExtractor(range)
            const focusedRow = document.activeElement?.closest<HTMLElement>('tr[data-index]')
            const focused = focusedRow && tableContainerRef.current?.contains(focusedRow) ? Number(focusedRow.dataset.index) : null
            const kept = [activeRowIndexRef.current, focused].filter((index): index is number => index !== null && !indexes.includes(index))
            return kept.length ? [...new Set([...indexes, ...kept])].sort((a, b) => a - b) : indexes
        },
    })

    useLayoutEffect(() => {
        rowRefs.current.forEach((row, index) => syncRowTabStops(row, index === activeRowIndex))
    })

    // Reset focused row when data changes
    useEffect(() => {
        setFocusedRowIndex(null)
        if (onFocusedRowChange) {
            onFocusedRowChange(null)
        }
    }, [filteredData, onFocusedRowChange])

    // Focus row after scrolling in virtualized mode to make sure the rows are rendered before focus is applied.
    // Only rows reached with the keyboard are focused here, so a click on a control inside a row keeps focus.
    useEffect(() => {
        if (focusedRowIndex !== null && useVirtualization && pendingRowFocus.current === focusedRowIndex) {
            // Use setTimeout to ensure the row is rendered after scroll
            const timer = setTimeout(() => {
                pendingRowFocus.current = null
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

    async function showTooltip(rowElement: HTMLTableRowElement, rowOriginal: DataType, rowId: string) {
        if (hoverField === undefined) return
        if (hideTooltipTimer.current) clearTimeout(hideTooltipTimer.current)
        const rect = rowElement.getBoundingClientRect()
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

    // The row description shows on hover and on keyboard focus of the row itself,
    // and stays while either one holds.
    const rowDescriptionHandlers = (rowIndex: number, rowOriginal: DataType, rowId: string) => ({
        onFocus: (e: React.FocusEvent<HTMLTableRowElement>) => {
            setFocusedRowIndex(rowIndex)
            if (e.target === e.currentTarget) showTooltip(e.currentTarget, rowOriginal, rowId)
        },
        onBlur: (e: React.FocusEvent<HTMLTableRowElement>) => {
            if (e.target === e.currentTarget && hoveredRowId.current !== rowId) hideTooltip()
        },
        onMouseEnter: (e: React.MouseEvent<HTMLTableRowElement>) => {
            hoveredRowId.current = rowId
            showTooltip(e.currentTarget, rowOriginal, rowId)
        },
        onMouseLeave: (e: React.MouseEvent<HTMLTableRowElement>) => {
            hoveredRowId.current = null
            if (document.activeElement !== e.currentTarget) hideTooltip()
        },
        'aria-describedby': hoverField && tooltipInfo?.id === rowId ? rowDescriptionId : undefined,
    })

    function ctrl_click (event: React.MouseEvent, row: Row<DataType>) {
        if (event.ctrlKey || event.metaKey) {
            row.getToggleSelectedHandler()(event)
        }
    }

    const handleKeyDown = useCallback((event: React.KeyboardEvent, focusedIndex: number) => {
        // Repeated keys can arrive before the previous target row has taken focus; continue from that target.
        const rowIndex = pendingRowFocus.current ?? focusedIndex
        const focusRow = (targetIndex: number) => {
            setFocusedRowIndex(targetIndex)
            if (onFocusedRowChange) {
                onFocusedRowChange(targetIndex)
            }
            if (useVirtualization) {
                // Scroll to the target row in virtualized mode
                pendingRowFocus.current = targetIndex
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
        <div className="flex flex-col" style={{ height: tableHeight === 'auto' ? 'auto' : tableHeight }}>
            <div className={`relative ${tableHeight === 'auto' ? 'overflow-x-auto' : 'overflow-auto'}`} ref={tableContainerRef}>
                <span id={`${tableId}-sort-by`} hidden>Sort by</span>
                {/* Explicit roles: the grid and flex layout below can drop native table semantics in some browsers. */}
                <table role="table" className="rounded-md border-collapse border border-slate-500 w-full text-white grid" style={{ minWidth: tableMinWidth }}>
                    {caption && <caption className="sr-only">{caption}</caption>}
                    <thead role="rowgroup" className="grid sticky top-0 z-20">
                        {table.getHeaderGroups().map(headerGroup => (
                            <tr key={headerGroup.id} role="row" className="bg-slate-700 flex w-full">
                            {headerGroup.headers.map(header => {
                                const hintText = getColumnHint(header.column.columnDef);
                                const hintAriaLabel = getColumnHintAriaLabel(header.column.columnDef, header.column.id);
                                return (
                                <th
                                    key={header.id}
                                    role="columnheader"
                                    // Named by its label alone, so help and sort controls are not repeated for every cell.
                                    aria-labelledby={headerLabelId(header.column.id)}
                                    aria-sort={header.column.getIsSorted() === 'asc' ? 'ascending' : header.column.getIsSorted() === 'desc' ? 'descending' : undefined}
                                    className={[
                                        `p-4 border border-slate-600 ${isPinnedColumn(header.column.id) ? '' : 'relative '}${columnLayoutClassName(header.column.id, 'bg-slate-700', pinnedShadows)}`,
                                        header.column.getCanSort() ? 'cursor-pointer select-none' : ''
                                    ].join(' ')}
                                    style={{width: columnWidth(header.column), minWidth: columnWidth(header.column)}}
                                    onClick={header.column.getToggleSortingHandler()}
                                >
                                    <div
                                        ref={element => {
                                            if (element) headerContentRefs.current.set(header.column.id, element)
                                            else headerContentRefs.current.delete(header.column.id)
                                        }}
                                        className="relative mx-auto flex w-max items-center justify-center gap-1 whitespace-nowrap"
                                    >
                                        {(() => {
                                            const label = <span id={headerLabelId(header.column.id)}>
                                                {header.isPlaceholder ? null : flexRender(header.column.columnDef.header, header.getContext())}
                                            </span>
                                            if (!header.column.getCanSort()) return label
                                            // The click bubbles to the header cell, which sorts for mouse users too.
                                            return <button type="button" aria-labelledby={`${tableId}-sort-by ${headerLabelId(header.column.id)}`} className="flex items-center gap-1 rounded focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyan-300">
                                                {label}
                                                <FontAwesomeIcon aria-hidden="true" icon={header.column.getIsSorted() === 'asc' ? faArrowUpShortWide : header.column.getIsSorted() === 'desc' ? faArrowDownWideShort : faSort} />
                                            </button>
                                        })()}
                                        {hintText && (
                                            <button
                                                type="button"
                                                aria-label={hintAriaLabel}
                                                title="Show column hint"
                                                data-column-hint
                                                className="inline-flex min-h-[24px] min-w-[24px] items-center justify-center text-sky-300 hover:text-sky-100 transition-colors"
                                                onClick={(event) => {
                                                    event.stopPropagation();
                                                    setHintColumnId(current => current === header.column.id ? null : header.column.id);
                                                }}
                                            >
                                                <FontAwesomeIcon icon={faCircleQuestion} />
                                            </button>
                                        )}
                                        {hintText && hintColumnId === header.column.id && (
                                            <div
                                                role="tooltip"
                                                data-column-hint
                                                className="absolute top-full mt-1 right-0 bg-sky-900 border border-sky-700 rounded-lg shadow-lg p-3 z-50 w-[360px] whitespace-normal text-sm text-left"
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
                    <tbody role="rowgroup" className={`relative grid ${useVirtualization ? '' : 'auto-rows-auto'}`} style={useVirtualization ? {height: `${rowVirtualizer.getTotalSize()}px`} : {}}>

                        {useVirtualization ? (
                            rowVirtualizer.getVirtualItems().map(virtualRow => {
                                const row: Row<DataType> = rows[virtualRow.index]
                                return [
                                    <tr
                                    role="row"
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
                                    tabIndex={virtualRow.index === activeRowIndex ? 0 : -1}
                                    className={[
                                        "flex absolute w-full row-with-hover-effect",
                                        row.getIsSelected() ? 'selected bg-gray-700' : 'bg-slate-600',
                                        "hover:bg-slate-800",
                                        focusedRowIndex === virtualRow.index ? 'ring-2 ring-blue-600 ring-inset' : ''
                                    ].join(' ')}
                                    onClick={(e) => ctrl_click(e, row)}
                                    {...rowDescriptionHandlers(virtualRow.index, row.original, row.id)}
                                    onKeyDown={(e) => handleKeyDown(e, virtualRow.index)}
                                    style={{
                                        transform: `translateY(${virtualRow.start}px)`, //this should always be a `style` as it changes on scroll
                                    }}
                                    >
                                        {row.getVisibleCells().map(cell => {
                                            return (
                                            <td
                                                key={cell.id}
                                                role="cell"
                                                className={bodyCellClassName(cell.column.id, pinnedShadows)}
                                                style={{
                                                    width: columnWidth(cell.column),
                                                    minWidth: columnWidth(cell.column),
                                                }}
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
                                role="row"
                                data-index={rowIndex}
                                ref={node => {
                                    if (node) {
                                        rowRefs.current.set(rowIndex, node)
                                    } else {
                                        rowRefs.current.delete(rowIndex)
                                    }
                                }}
                                tabIndex={rowIndex === activeRowIndex ? 0 : -1}
                                className={[
                                    "flex w-full row-with-hover-effect",
                                    row.getIsSelected() ? 'selected bg-gray-700' : 'bg-slate-600',
                                    "hover:bg-slate-800",
                                    focusedRowIndex === rowIndex ? 'ring-2 ring-blue-400 ring-inset' : ''
                                ].join(' ')}
                                onClick={(e) => ctrl_click(e, row)}
                                {...rowDescriptionHandlers(rowIndex, row.original, row.id)}
                                onKeyDown={(e) => handleKeyDown(e, rowIndex)}
                                >
                                    {row.getVisibleCells().map(cell => {
                                        return (
                                        <td
                                            key={cell.id}
                                            role="cell"
                                            className={bodyCellClassName(cell.column.id, pinnedShadows)}
                                            style={{
                                                width: columnWidth(cell.column),
                                                minWidth: columnWidth(cell.column),
                                            }}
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

        {hasPagination &&
            <div className="rounded-b-md flex justify-between items-center py-4 px-4 text-white bg-slate-800 border-t border-slate-600 text-sm">
            <div className="flex items-center gap-2">
                <span>
                {firstShown}-{lastShown} / {resultCount}
                </span>
                <span>- Results per page:</span>
                <select
                value={itemsPerPage}
                onChange={(e) => {
                    setPagination({ pageIndex: 0, pageSize: Number(e.target.value) })
                    updateSelected({})
                }}
                aria-label="Results per page"
                className="bg-slate-700 text-white border border-slate-500 rounded px-2 py-1"
                >
                {paginationSizes.map(size => (
                    <option key={size} value={size}>
                    {size === filteredData.length ? `${size} (All)` : size}
                    </option>
                ))}
                </select>
            </div>

            <div role="group" aria-label="Pagination" className="flex flex-wrap justify-end items-center gap-2">
                <button
                type="button"
                className="px-2 py-1 bg-slate-600 rounded disabled:opacity-50"
                disabled={pageIndex === 0}
                onClick={() => setPagination(prev => ({ ...prev, pageIndex: 0 }))}
                >
                First
                </button>
                <button
                type="button"
                className="px-2 py-1 bg-slate-600 rounded disabled:opacity-50"
                disabled={pageIndex === 0}
                onClick={() => setPagination(prev => ({ ...prev, pageIndex: Math.max(prev.pageIndex - 1, 0) }))}
                >
                Previous
                </button>
                {getPageNumbers(pageIndex, pageCount).map((p, i) =>
                typeof p === 'string' ? (
                    <span key={i} aria-hidden="true" className="px-2">...</span>
                ) : (
                    <button
                    key={i}
                    type="button"
                    aria-label={`Page ${p + 1}`}
                    aria-current={p === pageIndex ? 'page' : undefined}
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
                type="button"
                className="px-2 py-1 bg-slate-600 rounded disabled:opacity-50"
                disabled={pageIndex + 1 >= pageCount}
                onClick={() => setPagination(prev => ({ ...prev, pageIndex: prev.pageIndex + 1 }))}
                >
                Next
                </button>
                <button
                type="button"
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
                id={rowDescriptionId}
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
                <p aria-hidden="true" className="text-xs text-gray-400 mt-1 italic">Click the CVE to see more</p>
            </div>,
            document.body
        )}
        </>
    );
}

export default TableGeneric;
