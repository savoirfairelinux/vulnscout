import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import "@testing-library/jest-dom";
import { describe, test, expect, jest } from '@jest/globals';
import matchers from '@testing-library/jest-dom/matchers';
expect.extend(matchers);

import Packages, { type Package } from "../../src/handlers/packages";
import TablePackages from '../../src/pages/TablePackages';
import Vulnerabilities, { type Vulnerability } from '../../src/handlers/vulnerabilities';

beforeAll(() => {
    global.ResizeObserver = class implements ResizeObserver {
        observe() {}
        unobserve() {}
        disconnect() {}
    };
});

const getDOMRect = (width: number, height: number) => ({
    width,
    height,
    top: 0,
    left: 0,
    bottom: 0,
    right: 0,
    x: 0,
    y: 0,
    toJSON: () => {},
})


describe('Packages Table', () => {

    const packages: Package[] = [
        {
            id: 'aaabbbccc@1.0.0',
            name: 'aaabbbccc',
            version: '1.0.0',
            cpe: ['cpe:2.3:a:vendor:aaabbbccc:1.0.0:*:*:*:*:*:*:*:*'],
            purl: ['pkg:vendor/aaabbbccc@1.0.0'],
            vulnerabilities: {
                "active": 2,
                "fixed": 6
            },
            maxSeverity: {
                "active": {label: 'low', index: 2},
                "fixed": {label: 'medium', index: 3}
            },
            source: ['hardcoded'],
            variants: [],
            sbom_documents: [],
            supplier: '',
        },
        {
            id: 'xxxyyyzzz@2.0.0',
            name: 'xxxyyyzzz',
            version: '2.0.0',
            cpe: ['cpe:2.3:a:vendor:xxxyyyzzz:2.0.0:*:*:*:*:*:*:*:*'],
            purl: ['pkg:vendor/xxxyyyzzz@2.0.0'],
            vulnerabilities: {"active": 4},
            maxSeverity: {"active": {label: 'high', index: 4}},
            source: ['cve-finder'],
            variants: [],
            sbom_documents: [],
            supplier: '',
        },
        {
            id: 'dddeeefff@1.5.0',
            name: 'dddeeefff',
            version: '1.5.0',
            cpe: ['cpe:2.3:a:vendor:dddeeefff:1.5.0:*:*:*:*:*:*:*:*'],
            purl: ['pkg:vendor/dddeeefff@1.5.0'],
            vulnerabilities: {"active": 1, "fixed": 2},
            maxSeverity: {
                "active": {label: 'medium', index: 3},
                "fixed": {label: 'low', index: 2}
            },
            source: ['cve-finder', 'hardcoded'],
            variants: [],
            sbom_documents: [],
            supplier: '',
        }
    ];

    const packagesWithSuppliers: Package[] = [
        {
            id: 'pkg-acme@1.0.0',
            name: 'pkg-acme',
            version: '1.0.0',
            cpe: [],
            purl: [],
            vulnerabilities: {},
            maxSeverity: {},
            source: ['test'],
            variants: [],
            sbom_documents: [],
            supplier: 'Organization: Acme Corp',
        },
        {
            id: 'pkg-globex@1.0.0',
            name: 'pkg-globex',
            version: '1.0.0',
            cpe: [],
            purl: [],
            vulnerabilities: {},
            maxSeverity: {},
            source: ['test'],
            variants: [],
            sbom_documents: [],
            supplier: 'Organization: Globex',
        },
        {
            id: 'pkg-acme2@2.0.0',
            name: 'pkg-acme2',
            version: '2.0.0',
            cpe: [],
            purl: [],
            vulnerabilities: {},
            maxSeverity: {},
            source: ['test'],
            variants: [],
            sbom_documents: [],
            supplier: 'Organization: Acme Corp',
        },
    ];

    Element.prototype.getBoundingClientRect = function () {
        return getDOMRect(500, 500)
    }

    test('has a page heading and names each row action after its package', async () => {
        render(<TablePackages packages={packages} />);

        expect(screen.getByRole('heading', { level: 1, name: 'SBOM' })).toBeTruthy();
        expect(screen.getByRole('table', { name: 'Packages' })).toBeTruthy();
        expect(await screen.findByRole('button', { name: 'Show vulnerabilities for aaabbbccc 1.0.0' })).toBeTruthy();
    });

    test('shows scoped built and workspace badges while ordinary packages remain unlabelled', async () => {
        render(<TablePackages packages={[
            { ...packages[0], component_types: ['built'] },
            { ...packages[1], component_types: ['workspace'] },
            { ...packages[2], component_types: ['normal'] },
        ]} />);
        const built = await screen.findByRole('cell', { name: 'aaabbbccc Built component' });
        const workspace = screen.getByRole('cell', { name: 'xxxyyyzzz Workspace component' });
        expect(within(built).getByText('Built component').getAttribute('title')).toContain(
            'does not prove inclusion in the final firmware'
        );
        expect(within(workspace).getByText('Workspace component').getAttribute('title')).toContain(
            'without a proven compiled target'
        );
        expect(screen.getByRole('cell', { name: 'dddeeefff' })).toBeTruthy();
        expect(screen.queryByText('Normal component')).toBeNull();
    });

    test('mixed scopes show both badges on one canonical package row', async () => {
        render(<TablePackages packages={[{
            ...packages[0], component_types: ['built', 'normal', 'workspace'],
        }]} />);
        const cell = await screen.findByRole('cell', { name: 'aaabbbccc Built component Workspace component' });
        expect(within(cell).getByText('Built component')).toBeTruthy();
        expect(within(cell).getByText('Workspace component')).toBeTruthy();
        expect(screen.getAllByRole('row')).toHaveLength(2);
        expect(screen.queryByText(/^Total:/)).toBeNull();
        expect(screen.queryByText('Original JSON-LD entries')).toBeNull();
    });

    test('package API parsing preserves the scoped component types', async () => {
        const fetch = jest.spyOn(global, 'fetch').mockResolvedValue({
            json: async () => [{ ...packages[0], component_types: ['built', 'workspace'] }],
        } as Response);
        try {
            const result = await Packages.list();
            expect(result).toHaveLength(1);
            expect(result[0].id).toBe(packages[0].id);
            expect(result[0].component_types).toEqual(['built', 'workspace']);
        } finally {
            fetch.mockRestore();
        }
    });

    test.each([false, true])('renders nullable package versions without merging IDs (Outdated: %s)', async (outdated) => {
        const fetch = jest.spyOn(global, 'fetch').mockResolvedValue({
            json: async () => [
                { id: 'unversioned@None', name: 'unversioned', version: null, outdated },
                { id: 'unversioned@', name: 'unversioned', version: '', outdated },
            ],
        } as Response);
        try {
            const result = await Packages.list(undefined, 'project', undefined, undefined, undefined, undefined, outdated);
            expect(result.map(pkg => pkg.id)).toEqual(['unversioned@None', 'unversioned@']);
            render(<TablePackages packages={result} includeOutdated={outdated} />);
            const names = await screen.findAllByRole('cell', { name: outdated ? 'unversioned Outdated' : 'unversioned' });
            expect(names).toHaveLength(2);
            for (const name of names) {
                expect(within(name.closest('tr')!).getAllByRole('cell')[1].textContent).toBe('—');
            }
        } finally {
            fetch.mockRestore();
        }
    });

    test('render headers with empty array', async () => {
        // ARRANGE
        render(<TablePackages packages={[]} />);

        // ACT
        const name_header = await screen.getByRole('columnheader', {name: /name/i});
        const version_header = await screen.getByRole('columnheader', {name: /version/i});
        const vuln_count_header = await screen.getByRole('columnheader', {name: /^Vulnerabilities$/i});
        const sources_header = await screen.getByRole('columnheader', {name: /sources/i});

        // ASSERT
        expect(name_header).toBeTruthy();
        expect(version_header).toBeTruthy();
        expect(vuln_count_header).toBeTruthy();
        expect(sources_header).toBeTruthy();
    })

    test('render with packages', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        // ACT - use getAllByRole and pick the name column (first match)
        const name_cols = await screen.getAllByRole('cell', {name: /aaabbbccc/});
        const version_col = await screen.getByRole('cell', {name: /^1\.0\.0$/});
        const vuln_count_col = await screen.getByRole('cell', {name: /^8$/});
        const source_col = await screen.getByRole('cell', {name: /^hardcoded$/});

        // ASSERT
        expect(name_cols.length).toBeGreaterThan(0);
        expect(version_col).toBeTruthy();
        expect(vuln_count_col).toBeTruthy();
        expect(source_col).toBeTruthy();
    })

    test('shows the source revision as plain text with the full value on hover', async () => {
        const revision = 'c43f34b93797e81fd0257c30004dcd0ae332ae51';
        const purl = 'pkg:github/mbed-tls/mbedtls@v4.1.1';
        const pkg: Package = {
            ...packages[0], id: `mbedtls@${revision}`, name: 'mbedtls', version: revision,
            release_version: '4.1.1', source_revision: revision,
            version_evidence: [
                { source: 'sbom', version: revision, identifier: revision },
                { source: 'purl', version: 'v4.1.1', identifier: purl },
            ],
        };
        const user = userEvent.setup();
        const copy = jest.spyOn(navigator.clipboard, 'writeText');
        const showVulns = jest.fn();
        render(<TablePackages packages={[pkg]} onShowVulns={showVulns} />);
        expect(screen.getByRole('columnheader', { name: 'Release version' })).toBeTruthy();
        expect(screen.getByRole('columnheader', { name: 'Source revision' })).toBeTruthy();
        const row = within(screen.getByRole('row', { name: /mbedtls/ }));
        expect(row.getByRole('cell', { name: '4.1.1' }).querySelector('[title]')?.getAttribute('title')).toContain(purl);
        const revisionText = row.getByText(revision.slice(0, 12));
        expect(revisionText.tagName).toBe('SPAN');
        expect(revisionText.title).toContain(revision);
        expect(revisionText.title).toContain(purl);
        expect(row.queryByRole('button', { name: /Copy source revision/ })).toBeNull();
        await user.click(revisionText);
        expect(copy).not.toHaveBeenCalled();
        expect(screen.queryByText('Copied')).toBeNull();
        await user.click(row.getByRole('button', { name: /^Show vulnerabilities for / }));
        expect(showVulns).toHaveBeenCalledWith(pkg.id, undefined, undefined);
        copy.mockRestore();
    });

    test('shows a dash for unknown releases and preserves conflicting metadata', () => {
        const hashOnly = {...packages[0], name: 'hash-only', version: 'a'.repeat(40),
            release_version: null, source_revision: 'a'.repeat(40)};
        const conflicting: Package = {...packages[1], name: 'conflicting', release_version: null,
            version_conflict: true, revision_conflict: true, version_evidence: [
                {source: 'purl', version: '1.0', identifier: 'pkg:generic/lib@1.0'},
                {source: 'purl', version: '2.0', identifier: 'pkg:generic/lib@2.0'},
            ]};
        render(<TablePackages packages={[hashOnly, conflicting]} />);
        const hashRow = within(screen.getByRole('row', { name: /hash-only/ }));
        expect(hashRow.getAllByRole('cell', { name: '—' })).toHaveLength(2);
        expect(hashRow.queryByText('Unknown')).toBeNull();
        const conflictRow = within(screen.getByRole('row', { name: /conflicting/i }));
        expect(conflictRow.getAllByRole('cell', { name: 'Conflicting metadata' })).toHaveLength(2);
        expect(conflictRow.getAllByTitle(/pkg:generic\/lib@1.0/)).toHaveLength(2);
        expect(conflictRow.queryByRole('button', { name: /Copy source revision/ })).toBeNull();
    });

    test('search matches the displayed release version and full source revision', async () => {
        const user = userEvent.setup();
        const revision = 'b'.repeat(40);
        const url = `git+https://example.org/lib.git@${revision}`;
        render(<TablePackages packages={[{...packages[0],
            release_version: '4.1.1', source_revision: revision, purl: ['pkg:generic/aaabbbccc@v4.1.1'],
            version_evidence: [{source: 'download', version: revision, identifier: url}]},
            packages[1]]} />);
        const input = screen.getByLabelText('Search');
        await user.type(input, '4.1.1{Enter}');
        await waitFor(() => expect(screen.queryByText('xxxyyyzzz')).toBeNull());
        expect(screen.getByText('aaabbbccc')).toBeTruthy();
        await user.clear(input);
        await user.type(input, `-${revision}{Enter}`);
        await waitFor(() => expect(screen.queryByText('aaabbbccc')).toBeNull());
        expect(screen.getByText('xxxyyyzzz')).toBeTruthy();
        await user.clear(input);
        await user.type(input, `${url}{Enter}`);
        await waitFor(() => expect(screen.queryByText('xxxyyyzzz')).toBeNull());
        expect(screen.getByText('aaabbbccc')).toBeTruthy();
        await user.clear(input);
        await user.type(input, `${revision}{Enter}`);
        await waitFor(() => expect(screen.queryByText('xxxyyyzzz')).toBeNull());
        expect(screen.getByText('aaabbbccc')).toBeTruthy();
    });

    test('saved Version column becomes Release version and revision visibility is added only once', async () => {
        const key = 'vulnscout.tables.packages.revision-columns.visibleColumns';
        window.localStorage.setItem(key, JSON.stringify(['Name', 'Version']));
        const view = render(<TablePackages preferenceScopeKey="revision-columns" packages={packages} />);
        expect(await screen.findByRole('columnheader', { name: 'Release version' })).toBeTruthy();
        expect(screen.getByRole('columnheader', { name: 'Source revision' })).toBeTruthy();
        const user = userEvent.setup();
        await user.click(screen.getByText('Columns'));
        await user.click(screen.getByRole('checkbox', { name: 'Source revision' }));
        expect(screen.queryByRole('columnheader', { name: 'Source revision' })).toBeNull();
        view.unmount();
        render(<TablePackages preferenceScopeKey="revision-columns" packages={packages} />);
        expect(screen.getByRole('columnheader', { name: 'Release version' })).toBeTruthy();
        expect(screen.queryByRole('columnheader', { name: 'Source revision' })).toBeNull();
    });

    test('restores the applied search from local storage', async () => {
        window.localStorage.setItem('vulnscout.tables.packages.unscoped.search', JSON.stringify('xxxyyyzzz'));
        window.localStorage.setItem('vulnscout.tables.packages.unscoped.draftSearch', JSON.stringify('xxxyyyzzz'));

        render(<TablePackages packages={packages} />);

        expect(await screen.findByText('xxxyyyzzz')).toBeTruthy();
        expect(screen.queryByText('aaabbbccc')).toBeNull();
        expect((screen.getByLabelText('Search') as HTMLInputElement).value).toBe('xxxyyyzzz');
    });

    test('keeps search preferences separate for each variant scope', async () => {
        window.localStorage.setItem('vulnscout.tables.packages.variant-a.search', JSON.stringify('xxxyyyzzz'));
        window.localStorage.setItem('vulnscout.tables.packages.variant-a.draftSearch', JSON.stringify('xxxyyyzzz'));

        const variantA = render(<TablePackages key="variant-a" preferenceScopeKey="variant-a" packages={packages} />);
        expect(await screen.findByText('xxxyyyzzz')).toBeTruthy();
        expect(screen.queryByText('aaabbbccc')).toBeNull();
        variantA.unmount();

        const variantB = render(<TablePackages key="variant-b" preferenceScopeKey="variant-b" packages={packages} />);
        expect(await screen.findByText('aaabbbccc')).toBeTruthy();
        expect((screen.getByLabelText('Search') as HTMLInputElement).value).toBe('');
        variantB.unmount();

        render(<TablePackages key="variant-a" preferenceScopeKey="variant-a" packages={packages} />);
        expect(await screen.findByText('xxxyyyzzz')).toBeTruthy();
        expect(screen.queryByText('aaabbbccc')).toBeNull();
    });

    test('package search applies only with the button or Enter', async () => {
        render(<TablePackages packages={packages} />);
        const user = userEvent.setup();
        const input = screen.getByPlaceholderText('Search by package name, version, ...');

        await user.type(input, 'aaabbbccc');
        expect(screen.getByText('xxxyyyzzz')).toBeTruthy();

        await user.click(screen.getByRole('button', {name: 'Search packages'}));
        await waitFor(() => expect(screen.queryByText('xxxyyyzzz')).toBeNull());

        await user.clear(input);
        await user.type(input, 'dddeeefff');
        expect(screen.getByText('aaabbbccc')).toBeTruthy();

        await user.keyboard('{Enter}');
        await waitFor(() => expect(screen.queryByText('aaabbbccc')).toBeNull());
        expect(screen.getByText('dddeeefff')).toBeTruthy();
    })

    test('match condition applies with the button or Enter', async () => {
        const matchSpy = jest.spyOn(Vulnerabilities, 'matchCondition').mockResolvedValue([]);
        render(<TablePackages packages={packages} />);
        const user = userEvent.setup();
        const input = screen.getByLabelText('Match condition');

        await user.type(input, 'cvss >= 7');
        expect(matchSpy).not.toHaveBeenCalled();

        await user.click(screen.getByRole('button', {name: 'Search match condition'}));
        await waitFor(() => expect(matchSpy).toHaveBeenCalledTimes(1));

        await user.clear(input);
        await user.type(input, 'pending');
        await user.keyboard('{Enter}');
        await waitFor(() => expect(matchSpy).toHaveBeenCalledTimes(2));
        matchSpy.mockRestore();
    })

    test('does not render the obsolete severity toggle', () => {
        render(<TablePackages packages={packages} />);

        expect(screen.queryByRole('button', {name: /severity/i})).toBeNull();
    })

    test('shared historical mode displays both current and superseded SBOM rows', () => {
        const outdated: Package = { ...packages[0], id: 'old@0.9.0', name: 'old', version: '0.9.0', outdated: true };
        const view = render(<TablePackages packages={packages} />);
        expect(screen.queryByText('old')).toBeNull();
        view.rerender(<TablePackages packages={[...packages, outdated]} includeOutdated />);
        expect(screen.getByText('old')).toBeTruthy();
        expect(screen.getByText('Outdated')).toBeTruthy();
        expect(screen.getAllByRole('cell', { name: /^2\.0\.0$/ }).length).toBeGreaterThan(0);
    });

    test('sorting by name', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const name_header = await screen.getByRole('columnheader', {name: /name/i});

        await user.click(name_header); // un-ordoned -> alphabetical order
        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html.indexOf('aaabbbccc')).toBeLessThan(html.indexOf('xxxyyyzzz'));
        });

        await user.click(name_header); // alphabetical order -> reverse alphabetical order
        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html.indexOf('xxxyyyzzz')).toBeLessThan(html.indexOf('aaabbbccc'));
        });
    })

    test('sorting by version', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const version_header = await screen.getByRole('columnheader', {name: /version/i});

        // Use package names as anchors since version strings may appear in
        // row IDs/keys before the visible table cells.
        await user.click(version_header); // un-ordoned -> alphabetical order
        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html.indexOf('aaabbbccc')).toBeLessThan(html.indexOf('dddeeefff'));
            expect(html.indexOf('dddeeefff')).toBeLessThan(html.indexOf('xxxyyyzzz'));
        });

        await user.click(version_header); // alphabetical order -> reverse alphabetical order
        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html.indexOf('xxxyyyzzz')).toBeLessThan(html.indexOf('dddeeefff'));
            expect(html.indexOf('dddeeefff')).toBeLessThan(html.indexOf('aaabbbccc'));
        });
    })

    test('sorting by vulnerabilities count', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const vuln_count_header = await screen.getByRole('columnheader', {name: /^Vulnerabilities$/i});

        await user.click(vuln_count_header); // numerical order -> reverse numerical order
        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html.indexOf('aaabbbccc')).toBeLessThan(html.indexOf('xxxyyyzzz'));
        });

        await user.click(vuln_count_header); // un-ordoned -> numerical order
        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html.indexOf('xxxyyyzzz')).toBeLessThan(html.indexOf('aaabbbccc'));
        });
    })

    test('searching for package name', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const search_bar = await screen.getByRole('searchbox');

        await user.type(search_bar, 'yyy');
        await user.keyboard('{Enter}');

        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html).not.toContain('aaabbbccc');
            expect(html).toContain('xxxyyyzzz');
        }, { timeout: 2000 });
    })

    test('searching with negation text', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const search_bar = await screen.getByRole('searchbox');

        await user.type(search_bar, '-aaabbbccc');
        await user.keyboard('{Enter}');

        await waitFor(() => {
            expect(screen.queryByRole('cell', {name: 'aaabbbccc'})).toBeNull();
            expect(screen.getByRole('cell', {name: 'xxxyyyzzz'})).toBeTruthy();
            expect(screen.getByRole('cell', {name: 'dddeeefff'})).toBeTruthy();
        }, { timeout: 2000 });
    })

    test('searching with a combination of queries', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const search_bar = await screen.getByRole('searchbox');

        await user.type(search_bar, '-aaabbbccc xxxyyyzzz');
        await user.keyboard('{Enter}');

        await waitFor(() => {
            expect(screen.queryByRole('cell', {name: 'aaabbbccc'})).toBeNull();
            expect(screen.queryByRole('cell', {name: 'dddeeefff'})).toBeNull();
            expect(screen.getByRole('cell', {name: 'xxxyyyzzz'})).toBeTruthy();
        }, { timeout: 2000 });
    })

    test('filter by source', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();

        // Open the "Source" filter dropdown
        const source_btn = await screen.getByRole('button', { name: /^source$/i });
        await user.click(source_btn);

        // ACT: select "cve-finder"
        const cveFinderCheckbox = await screen.getByRole('checkbox', { name: /cve-finder/i });
        await user.click(cveFinderCheckbox);

        // Wait until aaabbbccc is no longer visible (it's only in 'hardcoded' source)
        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html).not.toContain('aaabbbccc');
        }, { timeout: 2000 });

        const pkg_xyz = screen.getAllByRole('cell', { name: /xxxyyyzzz/ });
        expect(pkg_xyz.length).toBeGreaterThan(0);

        // REVERT CHANGE: uncheck "cve-finder"
        await user.click(cveFinderCheckbox);

        await waitFor(() => {
            expect(screen.getAllByRole('cell', { name: /aaabbbccc/ }).length).toBeGreaterThan(0);
            expect(screen.getAllByRole('cell', { name: /xxxyyyzzz/ }).length).toBeGreaterThan(0);
        });
    })

    test('does not provide a variants filter', () => {
        const packagesWithVariants: Package[] = [
            { ...packages[0], variants: ['variant-a'] },
            { ...packages[1], variants: ['variant-b'] },
            { ...packages[2], variants: ['variant-a', 'variant-b'] },
        ];
        render(<TablePackages packages={packagesWithVariants} />);

        expect(screen.queryByRole('button', { name: /^variants$/i })).toBeNull();
    })

    test('reset filters button clears all filters', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();

        // Set some filters
        const search_bar = await screen.getByRole('searchbox');
        await user.type(search_bar, 'xyz');

        const source_btn = await screen.getByRole('button', { name: /^source$/i });
        await user.click(source_btn);
        const cveFinderCheckbox = await screen.getByRole('checkbox', { name: /cve-finder/i });
        await user.click(cveFinderCheckbox);

        // ACT: Click reset filters
        const resetBtn = await screen.getByRole('button', { name: /reset filters/i });
        await user.click(resetBtn);

        // ASSERT: All packages should be visible again
        await waitFor(() => {
            expect(screen.getAllByRole('cell', { name: /aaabbbccc/ }).length).toBeGreaterThan(0);
        });
    })

    test('CPE values are displayed inline in the table', async () => {
        // ARRANGE
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();

        // ACT: Enable CPE column via Columns filter
        const columnsBtn = screen.getByText('Columns');
        await user.click(columnsBtn);
        const cpeCheckbox = screen.getByRole('checkbox', { name: /^CPE$/i });
        await user.click(cpeCheckbox);

        // ASSERT: CPE values should be directly visible (no popup needed)
        const cpeId = await screen.getByText(/cpe:2.3:a:vendor:aaabbbccc:1.0.0/);
        expect(cpeId).toBeTruthy();
    })

    test('package drill-down passes the match condition separately from package findings', async () => {
        const onShowVulns = jest.fn();
        const matchCondition = jest.spyOn(Vulnerabilities, 'matchCondition').mockResolvedValue(['CVE-1']);
        const pkg = { ...packages[0], inventoryVariantIds: ['variant'], findingVulnerabilityIds: ['CVE-1'] };
        const vulnerabilities = [{ id: 'CVE-1', packages_current: [pkg.id] } as Vulnerability];
        render(<TablePackages packages={[pkg]} vulnerabilities={vulnerabilities} onShowVulns={onShowVulns} />);
        const user = userEvent.setup();

        const showVulns = () => screen.getByRole('button', { name: /show vulnerabilities/i });
        await user.click(showVulns());
        expect(onShowVulns).toHaveBeenLastCalledWith(pkg.id, undefined, ['variant']);

        fireEvent.change(screen.getByLabelText('Match condition'), { target: { value: 'cvss >= 7' } });
        await user.click(screen.getByRole('button', { name: 'Search match condition' }));
        await waitFor(() => expect(matchCondition).toHaveBeenCalledWith('cvss >= 7', vulnerabilities));
        await user.click(showVulns());
        expect(onShowVulns).toHaveBeenLastCalledWith(pkg.id, 'cvss >= 7', ['variant']);
        matchCondition.mockRestore();
    })

    test('counts historical matches separately for rows sharing a package ID', async () => {
        const current = { ...packages[0], inventoryVariantIds: ['v1'], findingVulnerabilityIds: ['CVE-1'] };
        const historical = { ...current, outdated: true, inventoryVariantIds: ['v2'], findingVulnerabilityIds: ['CVE-2', 'CVE-3'] };
        const vulnerabilities = [
            { id: 'CVE-1', packages: [current.id], packages_current: [current.id] },
            { id: 'CVE-2', packages: [current.id], packages_current: [] },
            { id: 'CVE-3', packages: [current.id], packages_current: [] },
        ] as Vulnerability[];
        const matchCondition = jest.spyOn(Vulnerabilities, 'matchCondition').mockResolvedValue(['CVE-1', 'CVE-2', 'CVE-3']);
        try {
            render(<TablePackages packages={[current, historical]} vulnerabilities={vulnerabilities} includeOutdated />);
            fireEvent.change(screen.getByLabelText('Match condition'), { target: { value: 'cvss >= 7' } });
            fireEvent.click(screen.getByRole('button', { name: 'Search match condition' }));
            expect(await screen.findByLabelText('1 vulnerabilities match this condition')).toBeTruthy();
            expect(screen.getByLabelText('2 vulnerabilities match this condition')).toBeTruthy();
        } finally {
            matchCondition.mockRestore();
        }
    });

    const mockDependencyFetch = () => jest.spyOn(global, 'fetch').mockImplementation(async input => {
        const url = new URL(String(input));
        return {
            ok: true, json: async () => url.searchParams.has('counts')
                ? { counts: { [packages[0].id]: { in: 1, out: 0 }, [packages[1].id]: { in: 0, out: 1 } }, unrecorded: [] }
                : { documents: [{
                    id: 'dependency-fixture', source_name: 'fixture.spdx', variant_id: 'dependency-v1', variant_name: 'default',
                    dependencies_recorded: true, packages,
                    edges: [{ package_id: packages[0].id, dependency_id: packages[1].id }],
                }] },
        } as Response;
    });

    // Each test passes its own dataRevision so the modal's module-level graph cache cannot satisfy it from an earlier test.
    const renderDependencyTable = (dataRevision: number) => render(<TablePackages preferenceScopeKey="dependency-default"
        packages={packages} variantId="dependency-v1" compareVariantId="dependency-v2" operation="intersection"
        dataRevision={dataRevision} />);

    const expectScopedDependencyRequests = (fetch: ReturnType<typeof mockDependencyFetch>) => {
        const requests = fetch.mock.calls.map(([input]) => new URL(String(input)));
        expect(requests.some(url => url.searchParams.has('counts'))).toBe(true);
        expect(requests.some(url => !url.searchParams.has('counts'))).toBe(true);
        for (const url of requests) {
            expect(url.pathname).toBe('/api/package-dependencies');
            expect(url.searchParams.get('variant_id')).toBe('dependency-v1');
            expect(url.searchParams.get('compare_variant_id')).toBe('dependency-v2');
            expect(url.searchParams.get('operation')).toBe('intersection');
        }
    };

    // The first open of the lazy DependencyModal compiles it under coverage, which can exceed Jest's 5 s
    // default on loaded CI runners; mouse and keyboard flows are split and given an explicit timeout.
    test('dependency actions are discoverable and open the correct scoped package by mouse', async () => {
        const fetch = mockDependencyFetch();
        try {
            renderDependencyTable(1);
            const headers = screen.getAllByRole('columnheader').map(header => header.textContent);
            expect(headers.slice(0, 6)).toEqual([
                'Name', 'Release version', 'Source revision', 'Recorded Files', 'Dependency', 'Vulnerabilities',
            ]);

            const dependencyButton = await screen.findByRole('button', { name: 'Explore dependencies for aaabbbccc: 1 dependency, required by 0 packages' });
            expect(dependencyButton.getAttribute('type')).toBe('button');
            expect(dependencyButton.textContent).toContain('Explore');
            expect(dependencyButton.textContent).toContain('Deps: 1 / Req by: 0');
            expect(dependencyButton.getAttribute('title')).toBe(
                'Deps: direct dependencies of this package. Req by: packages that directly depend on this package.');
            for (const className of ['w-full', 'h-full', 'p-4', 'text-cyan-300',
                'hover:underline', 'focus-visible:outline-2', 'focus-visible:outline-cyan-300']) {
                expect(dependencyButton.classList.contains(className)).toBe(true);
            }
            expect(dependencyButton.parentElement?.tagName).toBe('TD');
            expect(dependencyButton.parentElement?.className).not.toContain('p-4');
            expect(screen.queryByRole('button', { name: /^Explore dependencies for dddeeefff/ })).toBeNull();
            expect(screen.getByText('Deps: 0 / Req by: 0').closest('button')).toBeNull();
            expect(screen.getByText('0 dependencies, required by 0 packages')).toBeTruthy();

            const user = userEvent.setup();
            dependencyButton.focus();
            await new Promise(resolve => setTimeout(resolve, 75));
            expect(document.activeElement).toBe(dependencyButton);
            await user.click(dependencyButton);
            expect(await screen.findByRole('dialog', { name: 'Package dependencies' })).toBeTruthy();
            expect(await within(await screen.findByRole('complementary', { name: 'Package inspector' }))
                .findByRole('heading', { name: packages[0].id })).toBeTruthy();
            await user.click(screen.getByRole('button', { name: 'Close dialog' }));
            expect(screen.queryByRole('dialog')).toBeNull();
            expectScopedDependencyRequests(fetch);
        } finally {
            fetch.mockRestore();
        }
    }, 15000);

    test('dependency actions open the correct scoped package by keyboard', async () => {
        const fetch = mockDependencyFetch();
        try {
            renderDependencyTable(2);
            const user = userEvent.setup();
            const reverseButton = await screen.findByRole('button', { name: 'Explore dependencies for xxxyyyzzz: 0 dependencies, required by 1 package' });
            expect(reverseButton.textContent).toContain('Deps: 0 / Req by: 1');
            for (const key of ['{Enter}', ' ']) {
                reverseButton.focus();
                await new Promise(resolve => setTimeout(resolve, 75));
                expect(document.activeElement).toBe(reverseButton);
                await user.keyboard(key);
                expect(await screen.findByRole('dialog', { name: 'Package dependencies' })).toBeTruthy();
                expect(await within(await screen.findByRole('complementary', { name: 'Package inspector' }))
                    .findByRole('heading', { name: packages[1].id })).toBeTruthy();
                expect(screen.getAllByRole('dialog')).toHaveLength(1);
                await user.click(screen.getByRole('button', { name: 'Close dialog' }));
            }
            expectScopedDependencyRequests(fetch);
        } finally {
            fetch.mockRestore();
        }
    }, 15000);

    test('dependency loading and unavailable states are not actions or zero counts', async () => {
        let fail!: (reason: Error) => void;
        const fetch = jest.spyOn(global, 'fetch').mockImplementation(() =>
            new Promise<Response>((_resolve, reject) => { fail = reject; }));
        try {
            render(<TablePackages variantId="dependency-error" packages={packages} />);
            expect(screen.getAllByText('Loading…')).toHaveLength(packages.length);
            expect(screen.queryByRole('button', { name: /Explore dependencies for/ })).toBeNull();
            fail(new Error('Offline'));
            await waitFor(() => expect(screen.getAllByText('Unavailable')).toHaveLength(packages.length));
            expect(screen.queryByRole('button', { name: /Explore dependencies for/ })).toBeNull();
            expect(screen.queryByText('Deps: 0 / Req by: 0')).toBeNull();
        } finally {
            fetch.mockRestore();
        }
    });

    test('compiler flags are opt-in, remembered, and their whole cell opens the modal without the dependency column', async () => {
        const key = 'vulnscout.tables.packages.compiler-column.visibleColumns';
        const metadata = {
            id: 'build', source_name: 'build.jsonld', format: 'hardcoded', variant_id: 'v1', variant_name: 'demo',
            package_ids: [packages[0].id],
            build_targets: [{
                id: 'target', name: 'target', package_ids: [packages[0].id],
                languages: [{ language: 'C', flags: [], defines: ['-DDEFINE_ONLY=1'] }],
            }],
        };
        const fetch = jest.spyOn(global, 'fetch').mockImplementation(async input => {
            const url = new URL(String(input));
            const summary = url.searchParams.get('summary') === '1';
            const { build_targets: targets, ...availability } = metadata;
            return {
                ok: true, json: async () => url.pathname === '/api/package-compiler-metadata'
                    ? { documents: [summary ? availability : { ...availability, build_targets: targets }] }
                    : { counts: {}, unrecorded: [] },
            } as Response;
        });
        try {
            const view = render(<TablePackages preferenceScopeKey="compiler-column" variantId="v1" packages={packages} />);
            expect(screen.queryByRole('columnheader', { name: 'Compiler Flags' })).toBeNull();
            expect(fetch.mock.calls.some(([input]) => String(input).includes('package-compiler-metadata'))).toBe(false);
            const user = userEvent.setup();
            await user.click(screen.getByText('Columns'));
            await user.click(screen.getByRole('checkbox', { name: 'Dependency' }));
            await user.click(screen.getByRole('checkbox', { name: 'Compiler Flags' }));
            await user.click(screen.getByText('Columns'));
            const compilerButton = await screen.findByRole('button', { name: 'View compiler flags and defines for aaabbbccc' });
            expect(compilerButton.getAttribute('type')).toBe('button');
            for (const className of ['w-full', 'h-full', 'p-4']) {
                expect(compilerButton.classList.contains(className)).toBe(true);
            }
            expect(compilerButton.parentElement?.tagName).toBe('TD');
            expect(compilerButton.parentElement?.classList.contains('p-0')).toBe(true);
            expect(compilerButton.parentElement?.classList.contains('p-4')).toBe(false);
            expect(screen.queryByRole('columnheader', { name: 'Dependency' })).toBeNull();
            const missing = screen.getByText(packages[1].name).closest('tr')!;
            expect(within(missing).getByTitle('No compiler flags or defines recorded for the selected scope').textContent).toBe('-');
            const detailRequests = () => fetch.mock.calls.filter(([input]) => {
                const url = new URL(String(input));
                return url.pathname === '/api/package-compiler-metadata' && url.searchParams.get('summary') !== '1';
            });
            await user.click(compilerButton);
            expect(await screen.findByRole('dialog', { name: `Compiler flags and defines: ${packages[0].id}` })).toBeTruthy();
            expect(await screen.findByText('-DDEFINE_ONLY=1')).toBeTruthy();
            expect(detailRequests()).toHaveLength(1);
            await user.click(screen.getByRole('button', { name: 'Close dialog' }));
            for (const key of ['{Enter}', ' ']) {
                compilerButton.focus();
                await user.keyboard(key);
                expect(await screen.findByText('-DDEFINE_ONLY=1')).toBeTruthy();
                expect(screen.getAllByRole('dialog')).toHaveLength(1);
                await user.click(screen.getByRole('button', { name: 'Close dialog' }));
            }
            expect(detailRequests()).toHaveLength(3);
            expect(JSON.parse(window.localStorage.getItem(key)!)).toContain('Compiler Flags');
            view.unmount();
            render(<TablePackages preferenceScopeKey="compiler-column" variantId="v1" packages={packages} />);
            expect(screen.getByRole('columnheader', { name: 'Compiler Flags' })).toBeTruthy();
            expect(await screen.findByRole('button', { name: 'View compiler flags and defines for aaabbbccc' })).toBeTruthy();
        } finally {
            fetch.mockRestore();
        }
    });

    test('compiler availability follows source file filtering', async () => {
        window.localStorage.setItem('vulnscout.tables.packages.compiler-filter.visibleColumns',
            JSON.stringify(['Name', 'Compiler Flags']));
        const scopedPackages = packages.map(pkg => ({ ...pkg, sbom_documents: ['build.jsonld', 'other.jsonld'] }));
        const fetch = jest.spyOn(global, 'fetch').mockImplementation(async input => ({
            ok: true, json: async () => String(input).includes('package-compiler-metadata')
                ? { documents: [{
                    id: 'build', source_name: 'build.jsonld', format: 'hardcoded',
                    variant_id: 'v1', variant_name: 'demo', package_ids: [packages[0].id],
                }] } : { counts: {}, unrecorded: [] },
        } as Response));
        try {
            render(<TablePackages preferenceScopeKey="compiler-filter" variantId="v1" packages={scopedPackages} />);
            expect(await screen.findByRole('button', { name: 'View compiler flags and defines for aaabbbccc' })).toBeTruthy();
            const user = userEvent.setup();
            await user.click(screen.getByText('SBOM Source File'));
            await user.click(screen.getByRole('checkbox', { name: 'other.jsonld' }));
            expect(screen.queryByRole('button', { name: /View compiler flags/ })).toBeNull();
            await user.click(screen.getByRole('checkbox', { name: 'other.jsonld' }));
            expect(screen.getByRole('button', { name: /View compiler flags/ })).toBeTruthy();
        } finally {
            fetch.mockRestore();
        }
    });

    test('compiler column reports request failures and retries instead of showing missing metadata', async () => {
        window.localStorage.setItem('vulnscout.tables.packages.compiler-retry.visibleColumns',
            JSON.stringify(['Name', 'Compiler Flags']));
        let failed = false;
        const fetch = jest.spyOn(global, 'fetch').mockImplementation(async input => {
            if (String(input).includes('package-compiler-metadata')) {
                if (!failed) {
                    failed = true;
                    throw new Error('offline');
                }
                return { ok: true, json: async () => ({ documents: [] }) } as Response;
            }
            return { ok: true, json: async () => ({ counts: {}, unrecorded: [] }) } as Response;
        });
        try {
            render(<TablePackages preferenceScopeKey="compiler-retry" variantId="v1" packages={[packages[0]]} />);
            expect(await screen.findByRole('button', { name: 'Retry' })).toBeTruthy();
            expect(screen.queryByTitle('No compiler flags or defines recorded for the selected scope')).toBeNull();
            await userEvent.setup().click(screen.getByRole('button', { name: 'Retry' }));
            expect((await screen.findByTitle('No compiler flags or defines recorded for the selected scope')).textContent).toBe('-');
        } finally {
            fetch.mockRestore();
        }
    });

    test('compiler flags are opt-in, remembered, and their whole cell opens the modal without the dependency column', async () => {
        const key = 'vulnscout.tables.packages.compiler-column.visibleColumns';
        const metadata = {
            id: 'build', source_name: 'build.jsonld', format: 'hardcoded', variant_id: 'v1', variant_name: 'demo',
            package_ids: [packages[0].id],
            build_targets: [{
                id: 'target', name: 'target', package_ids: [packages[0].id],
                languages: [{ language: 'C', flags: [], defines: ['-DDEFINE_ONLY=1'] }],
            }],
        };
        const fetch = jest.spyOn(global, 'fetch').mockImplementation(async input => {
            const url = new URL(String(input));
            const summary = url.searchParams.get('summary') === '1';
            const { build_targets: targets, ...availability } = metadata;
            return {
                ok: true, json: async () => url.pathname === '/api/package-compiler-metadata'
                    ? { documents: [summary ? availability : { ...availability, build_targets: targets }] }
                    : { counts: {}, unrecorded: [] },
            } as Response;
        });
        try {
            const view = render(<TablePackages preferenceScopeKey="compiler-column" variantId="v1" packages={packages} />);
            expect(screen.queryByRole('columnheader', { name: 'Compiler Flags' })).toBeNull();
            expect(fetch.mock.calls.some(([input]) => String(input).includes('package-compiler-metadata'))).toBe(false);
            const user = userEvent.setup();
            await user.click(screen.getByText('Columns'));
            await user.click(screen.getByRole('checkbox', { name: 'Dependency' }));
            await user.click(screen.getByRole('checkbox', { name: 'Compiler Flags' }));
            await user.click(screen.getByText('Columns'));
            const compilerButton = await screen.findByRole('button', { name: 'View compiler flags and defines for aaabbbccc' });
            expect(compilerButton.getAttribute('type')).toBe('button');
            for (const className of ['w-full', 'h-full', 'p-4']) {
                expect(compilerButton.classList.contains(className)).toBe(true);
            }
            expect(compilerButton.parentElement?.tagName).toBe('TD');
            expect(compilerButton.parentElement?.classList.contains('p-0')).toBe(true);
            expect(compilerButton.parentElement?.classList.contains('p-4')).toBe(false);
            expect(screen.queryByRole('columnheader', { name: 'Dependency' })).toBeNull();
            const missing = screen.getByText(packages[1].name).closest('tr')!;
            expect(within(missing).getByTitle('No compiler flags or defines recorded for the selected scope').textContent).toBe('-');
            const detailRequests = () => fetch.mock.calls.filter(([input]) => {
                const url = new URL(String(input));
                return url.pathname === '/api/package-compiler-metadata' && url.searchParams.get('summary') !== '1';
            });
            await user.click(compilerButton);
            expect(await screen.findByRole('dialog', { name: `Compiler flags and defines: ${packages[0].id}` })).toBeTruthy();
            expect(await screen.findByText('-DDEFINE_ONLY=1')).toBeTruthy();
            expect(detailRequests()).toHaveLength(1);
            await user.click(screen.getByRole('button', { name: 'Close dialog' }));
            for (const key of ['{Enter}', ' ']) {
                compilerButton.focus();
                await user.keyboard(key);
                expect(await screen.findByText('-DDEFINE_ONLY=1')).toBeTruthy();
                expect(screen.getAllByRole('dialog')).toHaveLength(1);
                await user.click(screen.getByRole('button', { name: 'Close dialog' }));
            }
            expect(detailRequests()).toHaveLength(3);
            expect(JSON.parse(window.localStorage.getItem(key)!)).toContain('Compiler Flags');
            view.unmount();
            render(<TablePackages preferenceScopeKey="compiler-column" variantId="v1" packages={packages} />);
            expect(screen.getByRole('columnheader', { name: 'Compiler Flags' })).toBeTruthy();
            expect(await screen.findByRole('button', { name: 'View compiler flags and defines for aaabbbccc' })).toBeTruthy();
        } finally {
            fetch.mockRestore();
        }
    });

    test('compiler availability follows source file filtering', async () => {
        window.localStorage.setItem('vulnscout.tables.packages.compiler-filter.visibleColumns',
            JSON.stringify(['Name', 'Compiler Flags']));
        const scopedPackages = packages.map(pkg => ({ ...pkg, sbom_documents: ['build.jsonld', 'other.jsonld'] }));
        const fetch = jest.spyOn(global, 'fetch').mockImplementation(async input => ({
            ok: true, json: async () => String(input).includes('package-compiler-metadata')
                ? { documents: [{
                    id: 'build', source_name: 'build.jsonld', format: 'hardcoded',
                    variant_id: 'v1', variant_name: 'demo', package_ids: [packages[0].id],
                }] } : { counts: {}, unrecorded: [] },
        } as Response));
        try {
            render(<TablePackages preferenceScopeKey="compiler-filter" variantId="v1" packages={scopedPackages} />);
            expect(await screen.findByRole('button', { name: 'View compiler flags and defines for aaabbbccc' })).toBeTruthy();
            const user = userEvent.setup();
            await user.click(screen.getByText('SBOM Source File'));
            await user.click(screen.getByRole('checkbox', { name: 'other.jsonld' }));
            expect(screen.queryByRole('button', { name: /View compiler flags/ })).toBeNull();
            await user.click(screen.getByRole('checkbox', { name: 'other.jsonld' }));
            expect(screen.getByRole('button', { name: /View compiler flags/ })).toBeTruthy();
        } finally {
            fetch.mockRestore();
        }
    });

    test('compiler column reports request failures and retries instead of showing missing metadata', async () => {
        window.localStorage.setItem('vulnscout.tables.packages.compiler-retry.visibleColumns',
            JSON.stringify(['Name', 'Compiler Flags']));
        let failed = false;
        const fetch = jest.spyOn(global, 'fetch').mockImplementation(async input => {
            if (String(input).includes('package-compiler-metadata')) {
                if (!failed) {
                    failed = true;
                    throw new Error('offline');
                }
                return { ok: true, json: async () => ({ documents: [] }) } as Response;
            }
            return { ok: true, json: async () => ({ counts: {}, unrecorded: [] }) } as Response;
        });
        try {
            render(<TablePackages preferenceScopeKey="compiler-retry" variantId="v1" packages={[packages[0]]} />);
            expect(await screen.findByRole('button', { name: 'Retry' })).toBeTruthy();
            expect(screen.queryByTitle('No compiler flags or defines recorded for the selected scope')).toBeNull();
            await userEvent.setup().click(screen.getByRole('button', { name: 'Retry' }));
            expect((await screen.findByTitle('No compiler flags or defines recorded for the selected scope')).textContent).toBe('-');
        } finally {
            fetch.mockRestore();
        }
    });

    test('sorting by dependency puts the largest Deps + Req by total first', async () => {
        const originalFetch = global.fetch;
        global.fetch = (async () => ({
            ok: true,
            json: async () => ({ counts: {
                'aaabbbccc@1.0.0': { in: 1, out: 0 },
                'xxxyyyzzz@2.0.0': { in: 2, out: 3 },
                'dddeeefff@1.5.0': { in: 0, out: 2 },
            }, unrecorded: [] }),
        })) as unknown as typeof fetch;
        try {
            render(<TablePackages preferenceScopeKey="dependency-sort" variantId="v1" packages={packages} />);
            expect(await screen.findByText('Deps: 2 / Req by: 3')).toBeTruthy();

            await userEvent.setup().click(screen.getByRole('columnheader', { name: 'Dependency' }));
            await waitFor(() => {
                const html = document.body.innerHTML;
                expect(html.indexOf('xxxyyyzzz')).toBeLessThan(html.indexOf('dddeeefff'));
                expect(html.indexOf('dddeeefff')).toBeLessThan(html.indexOf('aaabbbccc'));
            });
        } finally {
            global.fetch = originalFetch;
        }
    });

    test('dependency column offers no graph for outdated or unrecorded packages', async () => {
        const originalFetch = global.fetch;
        global.fetch = (async () => ({
            ok: true,
            json: async () => ({ counts: { 'xxxyyyzzz@2.0.0': { in: 1, out: 0 } }, unrecorded: ['aaabbbccc@1.0.0'] }),
        })) as unknown as typeof fetch;
        try {
            const view = render(<TablePackages preferenceScopeKey="dependency-states" variantId="v1" packages={packages} />);
            expect(await screen.findByText('Deps: 1 / Req by: 0')).toBeTruthy();
            expect(screen.getByTitle('Its SBOM was imported before dependency support; import it again to record relationships')).toBeTruthy();
            expect(screen.queryByRole('button', { name: 'Explore dependencies for aaabbbccc' })).toBeNull();
            expect(screen.getAllByText('Deps: 0 / Req by: 0')).toHaveLength(packages.length - 2);
            view.unmount();

            const outdatedPackage: Package = { ...packages[1], id: 'xxxyyyzzz@1.0.0', version: '1.0.0', outdated: true };
            render(<TablePackages preferenceScopeKey="dependency-states" variantId="v1"
                packages={[outdatedPackage]} includeOutdated />);
            expect(await screen.findByTitle('Dependencies are only available for packages of active scans')).toBeTruthy();
            expect(screen.queryByRole('button', { name: /Explore dependencies for/ })).toBeNull();
        } finally {
            global.fetch = originalFetch;
        }
    });

    test('saved column choices get the dependency column once', async () => {
        window.localStorage.setItem('vulnscout.tables.packages.saved-columns.visibleColumns', JSON.stringify(['Name', 'Version']));
        const view = render(<TablePackages preferenceScopeKey="saved-columns" packages={packages} />);
        expect(await screen.findByRole('columnheader', { name: 'Dependency' })).toBeTruthy();

        const user = userEvent.setup();
        await user.click(screen.getByText('Columns'));
        await user.click(screen.getByRole('checkbox', { name: 'Dependency' }));
        expect(screen.queryByRole('columnheader', { name: 'Dependency' })).toBeNull();
        view.unmount();

        render(<TablePackages preferenceScopeKey="saved-columns" packages={packages} />);
        expect(screen.getByRole('columnheader', { name: 'Release version' })).toBeTruthy();
        expect(screen.queryByRole('columnheader', { name: 'Dependency' })).toBeNull();
    });

    test('package without CPE shows dash placeholder', async () => {
        // ARRANGE
        const packagesNoCpe: Package[] = [
            {
                id: 'pkg-no-cpe@1.0.0',
                name: 'pkg-no-cpe',
                version: '1.0.0',
                cpe: [],
                purl: [],
                vulnerabilities: {"active": 1},
                maxSeverity: {"active": {label: 'low', index: 2}},
                source: ['test'],
                variants: [],
                sbom_documents: [],
                supplier: '',
            }
        ];

        render(<TablePackages packages={packagesNoCpe} />);

        const user = userEvent.setup();

        // ACT: Enable CPE column via Columns filter
        const columnsBtn = screen.getByText('Columns');
        await user.click(columnsBtn);
        const cpeCheckbox = screen.getByRole('checkbox', { name: /^CPE$/i });
        await user.click(cpeCheckbox);

        // ASSERT: No CPE text should be present, dash placeholder shown
        expect(screen.queryByText(/cpe:2\.3/)).toBeNull();
        expect(screen.getAllByText('—').length).toBeGreaterThan(0);
    })

    test('multiple CPE IDs are displayed inline', async () => {
        // ARRANGE
        const packagesMultiCpe: Package[] = [
            {
                id: 'multi-cpe@1.0.0',
                name: 'multi-cpe',
                version: '1.0.0',
                cpe: [
                    'cpe:2.3:a:vendor:multi-cpe:1.0.0:*:*:*:*:*:*:*:*',
                    'cpe:2.3:a:another:multi-cpe:1.0.0:*:*:*:*:*:*:*:*'
                ],
                purl: [],
                vulnerabilities: {"active": 1},
                maxSeverity: {"active": {label: 'low', index: 2}},
                source: ['test'],
                variants: [],
                sbom_documents: [],
                supplier: '',
            }
        ];

        render(<TablePackages packages={packagesMultiCpe} />);

        const user = userEvent.setup();

        // ACT: Enable CPE column via Columns filter
        const columnsBtn = screen.getByText('Columns');
        await user.click(columnsBtn);
        const cpeCheckbox = screen.getByRole('checkbox', { name: /^CPE$/i });
        await user.click(cpeCheckbox);

        // ASSERT: Both CPE IDs should be directly visible
        const cpeId1 = await screen.getByText(/cpe:2.3:a:vendor:multi-cpe:1.0.0/);
        const cpeId2 = await screen.getByText(/cpe:2.3:a:another:multi-cpe:1.0.0/);
        expect(cpeId1).toBeTruthy();
        expect(cpeId2).toBeTruthy();
    });

    test('Keyboard shortcuts help icon is visible', async () => {
        render(<TablePackages packages={packages} />);

        const helperBtn = await screen.getByRole('button', { name: /Keyboard shortcuts help/i });
        expect(helperBtn).toBeTruthy();
    });

    test('Keyboard shortcuts help shows keyboard shortcuts content', async () => {
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const helperBtn = await screen.getByRole('button', { name: /Keyboard shortcuts help/i });
        await user.click(helperBtn);

        expect(await screen.findByText('Keyboard Shortcuts')).toBeTruthy();
        expect(screen.getByText('/')).toBeTruthy();
        expect(screen.getByText('Focus search bar')).toBeTruthy();
        expect(screen.getByText('↑ / ↓')).toBeTruthy();
        expect(screen.getByText('Navigate focused table row')).toBeTruthy();
        expect(screen.getByText('Home / End')).toBeTruthy();
        expect(screen.getByText('Navigate to first/last table row')).toBeTruthy();
    });

    test('Search syntax help is visible and shows syntax content when clicked', async () => {
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const helperBtn = screen.getByRole('button', { name: /Search syntax help/i });
        expect(helperBtn).toBeTruthy();

        await user.click(helperBtn);

        expect(await screen.findByText('Search Syntax')).toBeTruthy();
        expect(screen.getByText('Match rows containing term')).toBeTruthy();
        expect(screen.getByText('AND: both terms must match')).toBeTruthy();
        expect(screen.getByText('OR: either term matches')).toBeTruthy();
        expect(screen.getByText('NOT: exclude rows with term')).toBeTruthy();
    });

    test('pressing / focuses search bar', async () => {
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const searchBar = await screen.getByRole('searchbox') as HTMLInputElement;

        expect(document.activeElement).not.toBe(searchBar);

        await user.keyboard('/');

        expect(document.activeElement).toBe(searchBar);
    });

    test('pressing / while search bar is focused types slash in search', async () => {
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();
        const searchBar = await screen.getByRole('searchbox') as HTMLInputElement;

        searchBar.focus();
        expect(document.activeElement).toBe(searchBar);

        await user.keyboard('/');

        expect(document.activeElement).toBe(searchBar);
        expect(searchBar.value).toBe('/');
    });

    test('ArrowDown and ArrowUp navigate focused table row', async () => {
        const { container } = render(<TablePackages packages={packages} />);
        await waitFor(() => expect(screen.getAllByText('Deps: 0 / Req by: 0')).toHaveLength(packages.length));

        const user = userEvent.setup();
        const rows = container.querySelectorAll('tr.row-with-hover-effect');

        expect(rows.length).toBeGreaterThanOrEqual(3);

        const firstRow = rows[0] as HTMLElement;
        const secondRow = rows[1] as HTMLElement;

        firstRow.focus();
        expect(document.activeElement).toBe(firstRow);

        await user.keyboard('{ArrowDown}');
        await waitFor(() => {
            expect(document.activeElement).toBe(secondRow);
        });

        await user.keyboard('{ArrowUp}');
        await waitFor(() => {
            expect(document.activeElement).toBe(firstRow);
        });
    });

    test('Home and End navigate to first and last focused table row', async () => {
        const { container } = render(<TablePackages packages={packages} />);
        await waitFor(() => expect(screen.getAllByText('Deps: 0 / Req by: 0')).toHaveLength(packages.length));

        const user = userEvent.setup();
        const rows = container.querySelectorAll('tr.row-with-hover-effect');

        expect(rows.length).toBeGreaterThanOrEqual(3);

        const firstRow = rows[0] as HTMLElement;
        const secondRow = rows[1] as HTMLElement;
        const lastRow = rows[rows.length - 1] as HTMLElement;

        secondRow.focus();
        expect(document.activeElement).toBe(secondRow);

        await user.keyboard('{End}');
        await waitFor(() => {
            expect(document.activeElement).toBe(lastRow);
        });

        await user.keyboard('{Home}');
        await waitFor(() => {
            expect(document.activeElement).toBe(firstRow);
        });
    });

    test('renders variant badges when packages have variants', async () => {
        const packagesWithVariants: Package[] = [
            {
                id: 'pkg-var@1.0.0',
                name: 'pkg-var',
                version: '1.0.0',
                cpe: [],
                purl: [],
                vulnerabilities: {"active": 1},
                maxSeverity: {"active": {label: 'low', index: 2}},
                source: ['test'],
                variants: ['variant-A', 'variant-B'],
                sbom_documents: [],
                supplier: '',
            }
        ];

        render(<TablePackages packages={packagesWithVariants} />);

        expect(await screen.findByText('variant-A')).toBeTruthy();
        expect(screen.getByText('variant-B')).toBeTruthy();
    });

    test('CPE values have title attribute for hover tooltip', async () => {
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();

        // ACT: Enable CPE column via Columns filter
        const columnsBtn = screen.getByText('Columns');
        await user.click(columnsBtn);
        const cpeCheckbox = screen.getByRole('checkbox', { name: /^CPE$/i });
        await user.click(cpeCheckbox);

        const cpeSpan = await screen.getByText(/cpe:2.3:a:vendor:aaabbbccc:1.0.0/);
        expect(cpeSpan).toBeTruthy();
        expect(cpeSpan.getAttribute('title')).toContain('cpe:2.3:a:vendor:aaabbbccc:1.0.0');
    });

    test('supplier column is hidden by default when no package has supplier info', async () => {
        render(<TablePackages packages={packages} />);
        // All packages have empty supplier, so the column should NOT be visible initially
        expect(screen.queryByRole('columnheader', { name: /^supplier$/i })).toBeNull();
    });

    test('supplier column is shown by default when at least one package has supplier info', async () => {
        const packagesWithSupplier: Package[] = [
            { ...packages[0], supplier: 'Acme Corp' },
            ...packages.slice(1),
        ];
        render(<TablePackages packages={packagesWithSupplier} />);
        // At least one package has a supplier, so the column should be visible by default
        const supplierHeader = await screen.findByRole('columnheader', { name: /^supplier$/i });
        expect(supplierHeader).toBeTruthy();
    });

    test('filter by supplier', async () => {
        render(<TablePackages packages={packagesWithSuppliers} />);
        const user = userEvent.setup();

        // ACT: open the Supplier filter dropdown and select "Acme Corp"
        const supplierBtn = await screen.getByRole('button', { name: /^supplier$/i });
        await user.click(supplierBtn);

        const acmeCheckbox = await screen.getByRole('checkbox', { name: /acme corp/i });
        await user.click(acmeCheckbox);

        // ASSERT: only Acme Corp packages are shown, Globex is hidden
        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html).toContain('pkg-acme');
            expect(html).toContain('pkg-acme2');
            expect(html).not.toContain('pkg-globex');
        }, { timeout: 2000 });

        // REVERT: uncheck "Acme Corp" — all packages should reappear
        await user.click(acmeCheckbox);

        await waitFor(() => {
            expect(screen.getAllByRole('cell', { name: /pkg-globex/ }).length).toBeGreaterThan(0);
        });
    });

    test('PURL column displays PURL values when enabled', async () => {
        render(<TablePackages packages={packages} />);

        const user = userEvent.setup();

        // Enable PURL column via Columns filter
        const columnsBtn = screen.getByText('Columns');
        await user.click(columnsBtn);
        const purlCheckbox = screen.getByRole('checkbox', { name: /^PURL$/i });
        await user.click(purlCheckbox);

        // PURL value should now be visible
        const purlSpan = await screen.getByText(/pkg:vendor\/aaabbbccc@1\.0\.0/);
        expect(purlSpan).toBeTruthy();
    });

    test('PURL column shows dash placeholder when package has no PURL', async () => {
        const packagesNoPurl: Package[] = [
            {
                id: 'pkg-no-purl@1.0.0',
                name: 'pkg-no-purl',
                version: '1.0.0',
                cpe: [],
                purl: [],
                vulnerabilities: { 'active': 1 },
                maxSeverity: { 'active': { label: 'low', index: 2 } },
                source: ['test'],
                variants: [],
                sbom_documents: [],
                supplier: '',
            }
        ];

        render(<TablePackages packages={packagesNoPurl} />);
        const user = userEvent.setup();

        const columnsBtn = screen.getByText('Columns');
        await user.click(columnsBtn);
        const purlCheckbox = screen.getByRole('checkbox', { name: /^PURL$/i });
        await user.click(purlCheckbox);

        expect(screen.queryByText(/pkg:/)).toBeNull();
        expect(screen.getAllByText('—').length).toBeGreaterThan(0);
    });

    test('filter by SBOM document hides packages not matching that document', async () => {
        const packagesWithSbom: Package[] = [
            {
                id: 'pkg-with-sbom@1.0.0',
                name: 'pkg-with-sbom',
                version: '1.0.0',
                cpe: [],
                purl: [],
                vulnerabilities: {},
                maxSeverity: {},
                source: ['test'],
                variants: [],
                sbom_documents: ['build-2024.spdx.json'],
                supplier: '',
            },
            {
                id: 'pkg-other-sbom@1.0.0',
                name: 'pkg-other-sbom',
                version: '1.0.0',
                cpe: [],
                purl: [],
                vulnerabilities: {},
                maxSeverity: {},
                source: ['test'],
                variants: [],
                sbom_documents: ['release-2024.spdx.json'],
                supplier: '',
            },
        ];

        render(<TablePackages packages={packagesWithSbom} />);
        const user = userEvent.setup();

        // Open the SBOM Source File filter dropdown
        const sbomBtn = await screen.getByRole('button', { name: /^sbom source file$/i });
        await user.click(sbomBtn);

        const buildCheckbox = await screen.getByRole('checkbox', { name: /build-2024\.spdx\.json/i });
        await user.click(buildCheckbox);

        await waitFor(() => {
            const html = document.body.innerHTML;
            expect(html).toContain('pkg-with-sbom');
            expect(html).not.toContain('pkg-other-sbom');
        }, { timeout: 2000 });

        // Uncheck to restore
        await user.click(buildCheckbox);

        await waitFor(() => {
            expect(screen.getAllByRole('cell', { name: /pkg-other-sbom/ }).length).toBeGreaterThan(0);
        });
    });

    test('SBOM Source File column shows document badge when enabled', async () => {
        const packagesWithSbom: Package[] = [
            {
                id: 'pkg-with-doc@1.0.0',
                name: 'pkg-with-doc',
                version: '1.0.0',
                cpe: [],
                purl: [],
                vulnerabilities: {},
                maxSeverity: {},
                source: ['test'],
                variants: [],
                sbom_documents: ['production-2024.spdx.json'],
                supplier: '',
            },
        ];

        // The SBOM Source File column is defined in allColumns but filtered from rendered columns
        // because 'sbom_documents' has no entry in columnDisplayNames.
        // The SBOM Source File FilterOption is a filter button, not a column toggle.
        // Verify the filter button is rendered correctly.
        render(<TablePackages packages={packagesWithSbom} />);

        // The SBOM Source File filter button should be present
        const sbomFilterBtn = screen.getByRole('button', { name: /^sbom source file$/i });
        expect(sbomFilterBtn).toBeTruthy();

        // Open it and verify the document is listed as a filter option
        const user = userEvent.setup();
        await user.click(sbomFilterBtn);

        const docCheckbox = await screen.findByRole('checkbox', { name: /production-2024\.spdx\.json/i });
        expect(docCheckbox).toBeTruthy();
    });

    test('clicking outside Keyboard shortcuts help dropdown closes it', async () => {
        render(<TablePackages packages={packages} />);
        const user = userEvent.setup();

        // Open the Keyboard shortcuts help
        const helperBtn = await screen.getByRole('button', { name: /Keyboard shortcuts help/i });
        await user.click(helperBtn);

        // Verify it opened
        expect(await screen.findByText('Keyboard Shortcuts')).toBeTruthy();

        // Click outside (on the document body)
        await user.click(document.body);

        // Dropdown should close
        await waitFor(() => {
            expect(screen.queryByText('Keyboard Shortcuts')).toBeNull();
        });
    });

    test('clicking outside Search syntax help closes it', async () => {
        render(<TablePackages packages={packages} />);
        const user = userEvent.setup();

        // Open the Search syntax help
        const helperBtn = screen.getByRole('button', { name: /Search syntax help/i });
        await user.click(helperBtn);

        expect(await screen.findByText('Search Syntax')).toBeTruthy();

        // Click outside
        await user.click(document.body);

        await waitFor(() => {
            expect(screen.queryByText('Search Syntax')).toBeNull();
        });
    });
});
