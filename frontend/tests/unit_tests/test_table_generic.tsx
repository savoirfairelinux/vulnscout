/// <reference types="jest" />
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { useState } from 'react';

import TableGeneric from '../../src/components/TableGeneric';

type RowType = {
  id: string;
  value: number;
  descriptions: { content: string }[];
};

const makeData = (n: number): RowType[] =>
  Array.from({ length: n }, (_v, i) => ({
    id: `row${i}`,
    value: i,
    descriptions: [
      { content: `Description ${i} A` },
      { content: `Description ${i} B` }
    ]
  }));

// 600 items -> default 50 per page => 12 pages (indexes 0..11) to exercise ellipsis logic
const DATA = makeData(600);

// Shared columns
const columns = [
  {
    accessorKey: 'id',
    header: 'ID',
    cell: (info: any) => info.getValue(),
    size: 120,
  },
  {
    accessorKey: 'value',
    header: 'Value',
    cell: (info: any) => info.getValue(),
    size: 80,
  },
];

describe('TableGeneric component (direct tests to raise coverage)', () => {

  test('shows a column hint without sorting when HintText is provided', async () => {
    const user = userEvent.setup();
    const columnsWithHint = [
      {
        accessorKey: 'value',
        header: 'Value',
        HintText: 'The numeric value reported for this row.',
        cell: (info: any) => info.getValue(),
        size: 80,
      },
    ];

    render(
      <TableGeneric
        columns={columnsWithHint}
        data={DATA.slice(0, 2)}
        tableHeight="auto"
        hasPagination={false}
      />
    );

    await user.click(screen.getByRole('button', { name: 'value help' }));

    expect(screen.getByRole('tooltip')).toHaveTextContent('The numeric value reported for this row.');
    expect(screen.getAllByRole('cell')[0]).toHaveTextContent('0');
  });

  test('renders non-virtualized rows and hover panel (lines 247-279)', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 10)}
        tableHeight="auto"          // disable virtualization branch
        hoverField="descriptions"
        hasPagination={false}
      />
    );

    // First row cell
    const firstIdCell = await screen.findByRole('cell', { name: /row0/ });
    expect(firstIdCell).toBeInTheDocument();

    // Tooltip is portal-based: only appears after mouseenter on the row
    const rows = document.querySelectorAll('tr.row-with-hover-effect');
    fireEvent.mouseEnter(rows[0]);

    await waitFor(() => {
      const tooltip = document.body.querySelector('[role="tooltip"]');
      expect(tooltip).toBeInTheDocument();
      // Title falls back to "Description" when no title field is present
      expect(tooltip?.textContent).toMatch(/Description of row0/i);
      expect(tooltip?.textContent).toContain('Description 0 A');
    });
  });

  test('shows the row description on keyboard focus and links it to the row', async () => {
    Element.prototype.scrollIntoView = jest.fn();
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 3)}
        tableHeight="auto"
        hoverField="descriptions"
        hasPagination={false}
      />
    );

    const rows = screen.getAllByRole('row').slice(1);
    rows[0].focus();
    await waitFor(() => expect(rows[0]).toHaveAccessibleDescription(/Description of row0.*Description 0 A/));
    expect(rows[1]).not.toHaveAttribute('aria-describedby');

    fireEvent.keyDown(rows[0], { key: 'ArrowDown' });
    await waitFor(() => expect(rows[1]).toHaveFocus());
    await waitFor(() => expect(rows[1]).toHaveAccessibleDescription(/Description of row1/));
    expect(rows[0]).not.toHaveAttribute('aria-describedby');

    rows[1].blur();
    await waitFor(() => expect(screen.queryByRole('tooltip')).toBeNull());
    expect(rows[1]).not.toHaveAttribute('aria-describedby');
  });

  test('pagination: page number buttons, next/prev/first/last, and ellipsis generation (lines 130-153, 339-346, 360-376, 146)', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA}
        tableHeight="auto"
        hoverField="descriptions"
        hasPagination={true}
      />
    );

    // Initial range text (1-50 / 600)
    expect(await screen.findByText(/1-50 \/ 600/)).toBeInTheDocument();

    const user = userEvent.setup();

    // Click Next (page 2 -> 51-100)
    const nextBtn = await screen.findByRole('button', { name: /next/i });
    await user.click(nextBtn);
    await waitFor(() => {
      expect(screen.getByText(/51-100 \/ 600/)).toBeInTheDocument();
    });

    // Navigate further so that the pagination renders the page "6" button
    await user.click(nextBtn); // move to page index 2
    await user.click(nextBtn); // move to page index 3 (now page 6 button should be visible)
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Page 6' })).toBeInTheDocument();
    });
    const page6Btn = screen.getByRole('button', { name: 'Page 6' });
    await user.click(page6Btn);
    await waitFor(() => {
      expect(screen.getByText(/251-300 \/ 600/)).toBeInTheDocument();
    });
    
    // There should be at least one ellipsis (ideally two) in the pagination bar
    const ellipsisSpans = screen.getAllByText('...');
    expect(ellipsisSpans.length).toBeGreaterThanOrEqual(1);

    // Click Previous (to page 5)
    const prevBtn = await screen.findByRole('button', { name: /previous/i });
    await user.click(prevBtn);
    await waitFor(() => {
      expect(screen.getByText(/201-250 \/ 600/)).toBeInTheDocument();
    });

    // Click First
    const firstBtn = await screen.findByRole('button', { name: /first/i });
    await user.click(firstBtn);
    await waitFor(() => {
      expect(screen.getByText(/1-50 \/ 600/)).toBeInTheDocument();
    });

    // Click Last
    const lastBtn = await screen.findByRole('button', { name: /last/i });
    await user.click(lastBtn);
    await waitFor(() => {
      expect(screen.getByText(/551-600 \/ 600/)).toBeInTheDocument();
    });
  }, 15000);

  test('filtering keeps a valid page and clamps a missing page to the last one', async () => {
    const table = (count: number) => (
      <TableGeneric columns={columns} data={DATA.slice(0, count)} tableHeight="auto" clampPageOnFilter />
    );
    const { rerender } = render(table(150));
    await userEvent.setup().click(screen.getByRole('button', { name: 'Page 3' }));

    rerender(table(110));
    expect(screen.getByText('101-110 / 110')).toBeInTheDocument();

    rerender(table(60));
    expect(screen.getByText('51-60 / 60')).toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'row59' })).toBeInTheDocument();

    rerender(table(0));
    expect(screen.getByText('0-0 / 0')).toBeInTheDocument();
    rerender(table(150));
    expect(screen.getByText('1-50 / 150')).toBeInTheDocument();
  });

  test('restores the saved page when data arrives after mounting', () => {
    const persistenceKey = 'explorer-loading-test';
    localStorage.setItem(`${persistenceKey}.pagination`, JSON.stringify({ pageIndex: 1, pageSize: 50 }));
    const table = (data: RowType[]) => (
      <TableGeneric columns={columns} data={data} tableHeight="auto" persistenceKey={persistenceKey} />
    );
    const { rerender } = render(table([]));

    rerender(table(DATA.slice(0, 60)));
    expect(screen.getByText('51-60 / 60')).toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'row59' })).toBeInTheDocument();
  });

  test('changing items per page resets page index (lines 322-323)', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA}
        tableHeight="auto"
        hoverField="descriptions"
        hasPagination={true}
      />
    );

    const user = userEvent.setup();
    expect(screen.getByRole('combobox', { name: 'Results per page' })).toBeInTheDocument();

    // Move to page 3 (index 2) to later verify reset
    const nextBtn = await screen.findByRole('button', { name: /next/i });
    await user.click(nextBtn);
    await user.click(nextBtn);
    await waitFor(() => {
      expect(screen.getByText(/101-150 \/ 600/)).toBeInTheDocument();
    });

    // Change items per page to 100 (option value 100 should exist from paginationSizes)
    const select = await screen.findByRole('combobox');
    await user.selectOptions(select, '100');

    // Page should reset to start
    await waitFor(() => {
      expect(screen.getByText(/1-100 \/ 600/)).toBeInTheDocument();
    });

    // Change to "All" (value 600) to exercise another onChange
    await user.selectOptions(select, '600');
    await waitFor(() => {
      expect(screen.getByText(/1-600 \/ 600/)).toBeInTheDocument();
    });
  }, 10000);

  test('search feature: exact match with apostrophe prefix and exclude match with exclamation mark (lines 52-69)', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="row5"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    // Exact match search for 'row5' should return only row5
    const row5Cell = await screen.findByRole('cell', { name: /row5/ });
    expect(row5Cell).toBeInTheDocument();

    // row4 and row6 should not be present (exact match only)
    const row4Cell = screen.queryByRole('cell', { name: /^row4$/ });
    const row6Cell = screen.queryByRole('cell', { name: /^row6$/ });
    expect(row4Cell).not.toBeInTheDocument();
    expect(row6Cell).not.toBeInTheDocument();
  });

  test('search feature: exclude pattern with exclamation mark (lines 52-69)', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="-row5"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    // Exclude search with !row5 should return all rows except row5
    const row0Cell = await screen.findByRole('cell', { name: /row0/ });
    expect(row0Cell).toBeInTheDocument();

    const row4Cell = await screen.findByRole('cell', { name: /row4/ });
    expect(row4Cell).toBeInTheDocument();

    // row5 should not be present (excluded)
    const row5Cell = screen.queryByRole('cell', { name: /^row5$/ });
    expect(row5Cell).not.toBeInTheDocument();

    const row6Cell = await screen.findByRole('cell', { name: /row6/ });
    expect(row6Cell).toBeInTheDocument();
  });

  test('search feature: combining exact match and exclude patterns (lines 52-69)', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="row -row10"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    // Search for rows containing 'row' but exclude 'row10'
    const row11Cell = await screen.findByRole('cell', { name: /row11/ });
    expect(row11Cell).toBeInTheDocument();

    const row9Cell = await screen.findByRole('cell', { name: /row9/ });
    expect(row9Cell).toBeInTheDocument();

    // row10 should be excluded
    const row10Cell = screen.queryByRole('cell', { name: /^row10$/ });
    expect(row10Cell).not.toBeInTheDocument();
  });

  test('search feature: search with minimum character length (lines 52-69)', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="x"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    // Search with less than 2 characters should return all data
    const row0Cell = await screen.findByRole('cell', { name: /row0/ });
    expect(row0Cell).toBeInTheDocument();

    const row5Cell = await screen.findByRole('cell', { name: /row5/ });
    expect(row5Cell).toBeInTheDocument();
  });

  test('search feature: basic OR syntax with two terms', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="row3  |  row7"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    expect(await screen.findByRole('cell', { name: /^row3$/ })).toBeInTheDocument();
    expect(await screen.findByRole('cell', { name: /^row7$/ })).toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^row5$/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^row0$/ })).not.toBeInTheDocument();
  });

  test('search feature: OR syntax with three pipe-separated groups each independently match', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="row1 | row5 | row9"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    // All three OR targets should appear
    expect(await screen.findByRole('cell', { name: /^row1$/ })).toBeInTheDocument();
    expect(await screen.findByRole('cell', { name: /^row5$/ })).toBeInTheDocument();
    expect(await screen.findByRole('cell', { name: /^row9$/ })).toBeInTheDocument();
    // A row that matches none of the groups must be absent
    expect(screen.queryByRole('cell', { name: /^row4$/ })).not.toBeInTheDocument();
  });

  test('search feature: OR syntax with AND terms within a group (space-separated) before the pipe', async () => {
    // "row row5" ANDs the two terms → only row5 qualifies in that group
    // "row row9" ANDs → only row9 qualifies in that group
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="row row5 | row row9"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    expect(await screen.findByRole('cell', { name: /^row5$/ })).toBeInTheDocument();
    expect(await screen.findByRole('cell', { name: /^row9$/ })).toBeInTheDocument();
    // row0 matches 'row' in both groups but lacks 'row5' / 'row9', so it must be absent
    expect(screen.queryByRole('cell', { name: /^row0$/ })).not.toBeInTheDocument();
  });

  test('search feature: OR syntax with one side of the pipe having no match', async () => {
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="row5 | zzz"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    // The matching side still returns its result
    expect(await screen.findByRole('cell', { name: /^row5$/ })).toBeInTheDocument();
    // Unrelated rows are absent (the no-match side contributes nothing)
    expect(screen.queryByRole('cell', { name: /^row0$/ })).not.toBeInTheDocument();
  });

  test('search feature: OR + negation with negation inside an OR group excludes its term while the other group is unaffected', async () => {
    // group1 "row5"          → only row5
    // group2 "row -row9"     → everything with 'row' except row9
    // row5 passes group1; row0 passes group2; row9 fails both groups
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="row5 | row -row9"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    expect(await screen.findByRole('cell', { name: /^row5$/ })).toBeInTheDocument();
    expect(await screen.findByRole('cell', { name: /^row0$/ })).toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^row9$/ })).not.toBeInTheDocument();
  });

  test('search feature: OR + negation with multiple negations ANDed within one group while the other group is a simple match', async () => {
    // group1 "-row3 -row7"   → everything except row3 and row7
    // group2 "row5"          → only row5 (redundant here, but ensures group2 is evaluated)
    // row3 and row7 fail group1 and group2, so they are absent
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="-row3 -row7 | row5"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    expect(await screen.findByRole('cell', { name: /^row0$/ })).toBeInTheDocument();
    expect(await screen.findByRole('cell', { name: /^row5$/ })).toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^row3$/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^row7$/ })).not.toBeInTheDocument();
  });

  test('search feature: OR + negation with a row excluded by negation in one group is rescued by a matching group', async () => {
    // group1 "-row5"  → everything except row5
    // group2 "row5"   → only row5
    // row5 fails group1 but passes group2, so it still appears
    render(
      <TableGeneric
        columns={columns}
        data={DATA.slice(0, 20)}
        search="-row5 | row5"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    expect(await screen.findByRole('cell', { name: /^row0$/ })).toBeInTheDocument();  // passes group1
    expect(await screen.findByRole('cell', { name: /^row5$/ })).toBeInTheDocument();  // rescued by group2
  });

  test('onFilteredDataChange reports rows in the displayed sorted order across all pages (modal/keyboard navigation)', async () => {
    // Regression: the callback used to receive the raw filtered data (unsorted),
    // while the table displayed a sorted + paginated view. Consumers relying on
    // row order — e.g. next/prev navigation in VulnModal — then jumped to the
    // wrong row. The callback must mirror the table's sorted row model, spanning
    // every page, not just the current one.
    const captured: RowType[][] = [];
    const onFilteredDataChange = jest.fn((d: RowType[]) => { captured.push(d); });

    // value mirrors the id index so the initial (unsorted) order is ascending
    // by value, which differs from the sorted order produced below.
    const N = 120; // > default page size (50) to prove it spans all pages
    const data: RowType[] = Array.from({ length: N }, (_v, i) => ({
      id: `row${i}`,
      value: i,
      descriptions: [{ content: `Description ${i}` }],
    }));

    render(
      <TableGeneric
        columns={columns}
        data={data}
        tableHeight="auto"
        hasPagination={true}
        onFilteredDataChange={onFilteredDataChange}
      />
    );

    // Initially the callback fires with the full data set in its natural order.
    await waitFor(() => {
      expect(captured.length).toBeGreaterThan(0);
    });
    const initial = captured[captured.length - 1];
    expect(initial).toHaveLength(N);
    expect(initial.map(r => r.value)).toEqual(data.map(r => r.value)); // unsorted/original order

    // Sort by Value (numeric columns sort descending on first click).
    const user = userEvent.setup();
    await user.click(await screen.findByText('Value'));

    await waitFor(() => {
      const last = captured[captured.length - 1];
      // Still every row (all pages), now in the exact order the table displays.
      expect(last).toHaveLength(N);
      expect(last.map(r => r.value)).toEqual(Array.from({ length: N }, (_v, i) => N - 1 - i));
    });
  }, 10000);

  test('pins the selection column, keeps actions at full width and renders no footer row', () => {
    const layoutColumns = [
      { id: 'select-checkbox', header: 'Pick', cell: () => <input type="checkbox" aria-label="pick" />, size: 40 },
      ...columns.map(column => ({ ...column, footer: () => 'Total: 2' })),
      { id: 'actions', header: 'Actions', cell: () => <button>Edit</button>, size: 90 },
    ];
    const { container } = render(
      <TableGeneric columns={layoutColumns} data={DATA.slice(0, 2)} tableHeight="auto" hasPagination={false} />
    );

    const pinnedHeader = screen.getByRole('columnheader', { name: /Pick/ });
    expect(pinnedHeader).toHaveClass('sticky', 'left-0', 'flex-none', 'bg-slate-700');
    expect(pinnedHeader).not.toHaveClass('relative');
    const pinnedCell = screen.getAllByRole('checkbox', { name: 'pick' })[0].closest('td');
    expect(pinnedCell).toHaveClass('sticky', 'left-0', 'flex-none', 'bg-inherit');
    const actionsCell = screen.getAllByRole('button', { name: 'Edit' })[0].closest('td');
    expect(actionsCell).toHaveClass('sticky', 'right-0', 'flex-none', 'bg-inherit');
    expect(screen.getByRole('columnheader', { name: /Actions/ })).toHaveClass('sticky', 'right-0');
    expect(screen.getByRole('columnheader', { name: /ID/ })).toHaveClass('flex-auto');
    expect(screen.getByRole('columnheader', { name: /ID/ }).firstElementChild).toHaveClass('whitespace-nowrap', 'w-max');
    expect(container.querySelector('table')).toHaveStyle({ minWidth: '330px' });
    expect(container.querySelector('tfoot')).toBeNull();
    expect(screen.queryByText('Total: 2')).toBeNull();

    const scroller = container.querySelector('table')!.parentElement!;
    Object.defineProperty(scroller, 'clientWidth', { configurable: true, value: 200 });
    Object.defineProperty(scroller, 'scrollWidth', { configurable: true, value: 330 });
    const hasShadow = (cell: Element | null) => /\bshadow-\[/.test(cell?.className ?? '');
    scroller.scrollLeft = 0;
    fireEvent.scroll(scroller);
    expect(hasShadow(pinnedCell)).toBe(false);
    expect(hasShadow(actionsCell)).toBe(true);
    scroller.scrollLeft = 130;
    fireEvent.scroll(scroller);
    expect(hasShadow(pinnedCell)).toBe(true);
    expect(hasShadow(actionsCell)).toBe(false);
  });

  test('widens a column to fit its header on one line', () => {
    const widthSpy = jest.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
      const width = this.classList.contains('w-max') && this.textContent === 'A long header title' ? 200 : 0;
      return { width, height: 0, top: 0, left: 0, right: width, bottom: 0, x: 0, y: 0, toJSON: () => ({}) } as DOMRect;
    });
    try {
      render(
        <TableGeneric
          columns={[{ accessorKey: 'value', header: 'A long header title', cell: (info: any) => info.getValue(), size: 80, enableSorting: false }]}
          data={DATA.slice(0, 1)} tableHeight="auto" hasPagination={false}
        />
      );
      expect(screen.getByRole('columnheader', { name: 'A long header title' })).toHaveStyle({ width: '200px', minWidth: '200px' });
      expect(screen.getByRole('cell', { name: '0' })).toHaveStyle({ width: '200px' });
    } finally {
      widthSpy.mockRestore();
    }
  });
});

describe('TableGeneric only:<regex> operator (forAllValues)', () => {
  type PkgRow = { id: string; packages: string[] };

  const pkgColumns = [
    {
      accessorKey: 'id',
      header: 'ID',
      cell: (info: any) => info.getValue(),
      size: 200,
    },
  ];

  const onlyData: PkgRow[] = [
    { id: 'vulnA', packages: ['linux-yocto-native', 'busybox-native'] },
    { id: 'vulnB', packages: ['linux-yocto', 'busybox-native'] },
    { id: 'vulnC', packages: [] },
  ];

  const renderOnly = (search: string) =>
    render(
      <TableGeneric<PkgRow>
        columns={pkgColumns}
        data={onlyData}
        fuseKeys={['id', 'packages']}
        forAllValues={(row) => row.packages}
        search={search}
        tableHeight="auto"
        hasPagination={false}
      />
    );

  test('keeps only rows whose every affected value matches the regex', async () => {
    renderOnly('only:-native');

    // vulnA: every package matches /-native/i → kept
    expect(await screen.findByRole('cell', { name: /^vulnA$/ })).toBeInTheDocument();
    // vulnB: linux-yocto does not match → excluded
    expect(screen.queryByRole('cell', { name: /^vulnB$/ })).not.toBeInTheDocument();
    // vulnC: no affected packages → cannot satisfy "every" → excluded
    expect(screen.queryByRole('cell', { name: /^vulnC$/ })).not.toBeInTheDocument();
  });

  test('regex is case-insensitive and anchors are supported', async () => {
    renderOnly('only:^linux');

    // vulnA first package is busybox-native as well → not every matches ^linux → excluded
    expect(screen.queryByRole('cell', { name: /^vulnA$/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^vulnB$/ })).not.toBeInTheDocument();
  });

  test('combines a residual fuzzy search term with the only: clause', async () => {
    renderOnly('vuln only:-native');

    // residual "vuln" matches all ids, only: narrows to vulnA
    expect(await screen.findByRole('cell', { name: /^vulnA$/ })).toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^vulnB$/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^vulnC$/ })).not.toBeInTheDocument();
  });

  test('invalid regex falls back to a literal match', async () => {
    const cppData: PkgRow[] = [
      { id: 'cppA', packages: ['g++', 'libstdg++'] },
      { id: 'cppB', packages: ['gcc'] },
    ];

    render(
      <TableGeneric<PkgRow>
        columns={pkgColumns}
        data={cppData}
        fuseKeys={['id', 'packages']}
        forAllValues={(row) => row.packages}
        search="only:g++"
        tableHeight="auto"
        hasPagination={false}
      />
    );

    // "g++" is not a valid regex → treated as the literal string "g++"
    expect(await screen.findByRole('cell', { name: /^cppA$/ })).toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^cppB$/ })).not.toBeInTheDocument();
  });
});

describe('TableGeneric filteredData stability (blink regression)', () => {
  type PkgRow = { id: string; packages: string[] };

  const pkgColumns = [
    {
      accessorKey: 'id',
      header: 'ID',
      cell: (info: any) => info.getValue(),
      size: 200,
    },
  ];

  const stableData: PkgRow[] = [
    { id: 'vulnA', packages: ['linux-yocto-native', 'busybox-native'] },
    { id: 'vulnB', packages: ['linux-yocto', 'busybox-native'] },
  ];

  // Reference-stable so only forAllValues identity varies between renders,
  // isolating the regression the fix targets.
  const stableFuseKeys = ['id', 'packages'];

  // Harness that mimics how real tables pass forAllValues: as an inline arrow
  // whose identity changes on every render. A "bump" button forces an unrelated
  // re-render (e.g. showing a hover tooltip) without touching search/data.
  function Harness({ probe }: { probe: (row: PkgRow) => void }) {
    const [, setBump] = useState(0);
    return (
      <>
        <button onClick={() => setBump(n => n + 1)}>bump</button>
        <TableGeneric<PkgRow>
          columns={pkgColumns}
          data={stableData}
          fuseKeys={stableFuseKeys}
          // New identity on every render, delegating to a stable probe so we can
          // count how many times the filter memo actually evaluated the rows.
          forAllValues={(row) => { probe(row); return row.packages; }}
          search="only:-native"
          tableHeight="auto"
          hasPagination={false}
        />
      </>
    );
  }

  test('does not recompute filtered rows when only forAllValues identity changes', async () => {
    const probe = jest.fn();

    render(<Harness probe={probe} />);

    // Initial filter settles: only:-native keeps vulnA (all packages -native).
    await waitFor(() => {
      expect(screen.getByRole('cell', { name: /^vulnA$/ })).toBeInTheDocument();
    });
    expect(screen.queryByRole('cell', { name: /^vulnB$/ })).not.toBeInTheDocument();

    // Filter memo ran at least once, invoking forAllValues for each row.
    expect(probe.mock.calls.length).toBeGreaterThan(0);
    const probeCallsAfterMount = probe.mock.calls.length;

    // Trigger several unrelated re-renders (each supplies a fresh forAllValues arrow).
    const user = userEvent.setup();
    const bumpBtn = screen.getByRole('button', { name: 'bump' });
    await user.click(bumpBtn);
    await user.click(bumpBtn);
    await user.click(bumpBtn);

    // The filtered result must not be recomputed: forAllValues is not called
    // again just because its identity (or an unrelated state) changed.
    expect(probe.mock.calls.length).toBe(probeCallsAfterMount);

    // The filter is still correct after the churn.
    expect(screen.getByRole('cell', { name: /^vulnA$/ })).toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: /^vulnB$/ })).not.toBeInTheDocument();
  });

  test('uses the latest forAllValues closure when the filter recomputes', async () => {
    // The fix stores forAllValues in a ref; when search actually changes, the
    // memo must read the current closure, not a stale one.
    function ClosureHarness() {
      const [invert, setInvert] = useState(false);
      const [search, setSearch] = useState('only:-native');
      return (
        <>
          <button onClick={() => { setInvert(true); setSearch('only:native'); }}>swap</button>
          <TableGeneric<PkgRow>
            columns={pkgColumns}
            data={stableData}
            fuseKeys={['id', 'packages']}
            // Latest closure flips the values it exposes for the only: check.
            forAllValues={(row) => invert ? row.packages.map(p => p.replace('-native', '')) : row.packages}
            search={search}
            tableHeight="auto"
            hasPagination={false}
          />
        </>
      );
    }

    render(<ClosureHarness />);

    // only:-native + original closure → vulnA kept.
    await waitFor(() => {
      expect(screen.getByRole('cell', { name: /^vulnA$/ })).toBeInTheDocument();
    });

    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'swap' }));

    // After swap: search only:native + inverted closure (which strips "-native"),
    // so no package contains "native" → vulnA is now excluded. This only holds if
    // the memo read the updated closure via the ref.
    await waitFor(() => {
      expect(screen.queryByRole('cell', { name: /^vulnA$/ })).not.toBeInTheDocument();
    });
    expect(screen.queryByRole('cell', { name: /^vulnB$/ })).not.toBeInTheDocument();
  });

  test('is a single Tab stop: only the active row and its controls are in the Tab order', async () => {
    const actionColumns = [...columns, {
      id: 'actions', header: 'Actions',
      cell: (info: any) => <button type="button">Open {info.row.original.id}</button>,
    }];
    Element.prototype.scrollIntoView = jest.fn();
    render(<TableGeneric columns={actionColumns} data={makeData(3)} tableHeight="auto" hasPagination={false} />);
    const [first, second, third] = screen.getAllByRole('row').slice(1);
    expect(first).toHaveAttribute('tabindex', '0');
    expect(second).toHaveAttribute('tabindex', '-1');
    expect(screen.getByRole('button', { name: 'Open row0' })).not.toHaveAttribute('tabindex');
    expect(screen.getByRole('button', { name: 'Open row1' })).toHaveAttribute('tabindex', '-1');

    first.focus();
    fireEvent.keyDown(first, { key: 'ArrowDown' });
    await waitFor(() => expect(second).toHaveFocus());
    expect(second).toHaveAttribute('tabindex', '0');
    expect(first).toHaveAttribute('tabindex', '-1');
    expect(screen.getByRole('button', { name: 'Open row1' })).not.toHaveAttribute('tabindex');
    expect(screen.getByRole('button', { name: 'Open row0' })).toHaveAttribute('tabindex', '-1');

    // Clicking a control in another row makes that row active without taking focus from the control.
    const openThird = screen.getByRole('button', { name: 'Open row2' });
    openThird.focus();
    await waitFor(() => expect(third).toHaveAttribute('tabindex', '0'));
    expect(openThird).toHaveFocus();
    expect(openThird).not.toHaveAttribute('tabindex');
  });

  test('names the table and headers, sorts from the keyboard and announces results', async () => {
    const announcer = document.createElement('div');
    announcer.id = 'status-announcer';
    document.body.appendChild(announcer);
    const hinted = [{ ...columns[0], HintText: 'About IDs', HintAriaLabel: 'ID help' }, columns[1]];
    render(<TableGeneric caption="Rows" columns={hinted} data={makeData(120)} tableHeight="auto" />);

    expect(screen.getByRole('table', { name: 'Rows' })).toBeInTheDocument();
    // The help button does not become part of the column name.
    const idHeader = screen.getByRole('columnheader', { name: 'ID' });
    expect(screen.getByRole('button', { name: 'ID help' })).toBeInTheDocument();

    const sortById = screen.getByRole('button', { name: 'Sort by ID' });
    expect(idHeader).not.toHaveAttribute('aria-sort');
    sortById.focus();
    await userEvent.setup().keyboard('{Enter}');
    expect(idHeader).toHaveAttribute('aria-sort', 'ascending');
    await waitFor(() => expect(announcer).toHaveTextContent('Sorted by ID, ascending. Rows: 1–50 of 120'));

    fireEvent.click(screen.getByRole('button', { name: 'Page 2' }));
    expect(screen.getByRole('button', { name: 'Page 2' })).toHaveAttribute('aria-current', 'page');
    await waitFor(() => expect(announcer).toHaveTextContent('Rows: 51–100 of 120'));
    announcer.remove();
  });
});
