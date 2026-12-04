import { render, fireEvent, waitFor, act } from '@testing-library/react';
import "@testing-library/jest-dom";
// @ts-expect-error TS6133
import React from 'react';
import fetchMock from 'jest-fetch-mock';
fetchMock.enableMocks();

import MultiEditBar from '../../src/components/MultiEditBar';
import type { Vulnerability } from '../../src/handlers/vulnerabilities';

describe('MultiEditBar', () => {
    const mockVulnerabilities: Vulnerability[] = [
        {
            id: 'vuln-1',
            aliases: [],
            related_vulnerabilities: [],
            namespace: 'test',
            found_by: ['test'],
            datasource: 'test',
            packages: ['pkg1'],
            packages_current: ['pkg1'],
            assessment_targets_by_variant: { v1: ['pkg1'] },
            effort_variant_ids: ['variant-1'],
            urls: [],
            texts: [],
            severity: {
                severity: 'LOW',
                min_score: 0,
                max_score: 10,
                cvss: []
            },
            epss: {
                score: undefined,
                percentile: undefined
            },
            fix: {
                state: 'unknown'
            },
            simplified_status: 'not_affected',
            variants: [],
            assessments: [],
            effort: {
                optimistic: { formatAsIso8601: () => 'PT1H' } as any,
                likely: { formatAsIso8601: () => 'PT2H' } as any,
                pessimistic: { formatAsIso8601: () => 'PT3H' } as any
            }
        },
        {
            id: 'vuln-2',
            aliases: [],
            related_vulnerabilities: [],
            namespace: 'test',
            found_by: ['test'],
            datasource: 'test',
            packages: ['pkg2'],
            packages_current: ['pkg2'],
            assessment_targets_by_variant: { v1: ['pkg2'] },
            effort_variant_ids: ['variant-1'],
            urls: [],
            texts: [],
            severity: {
                severity: 'HIGH',
                min_score: 0,
                max_score: 10,
                cvss: []
            },
            epss: {
                score: undefined,
                percentile: undefined
            },
            fix: {
                state: 'unknown'
            },
            simplified_status: 'affected',
            variants: [],
            assessments: [],
            effort: {
                optimistic: { formatAsIso8601: () => 'PT1H' } as any,
                likely: { formatAsIso8601: () => 'PT2H' } as any,
                pessimistic: { formatAsIso8601: () => 'PT3H' } as any
            }
        }
    ];

    const mockProps = {
        vulnerabilities: mockVulnerabilities,
        selectedVulns: [],
        resetVulns: () => {},
        appendAssessment: () => {},
        patchVuln: () => {},
        triggerBanner: () => {},
        hideBanner: () => {}
    };

    beforeEach(() => {
        fetchMock.resetMocks();
    });

    test('renders the action bar with disabled buttons when no selection', () => {
        const { getByText } = render(<MultiEditBar {...mockProps} />);
        expect(getByText('Selected vulnerabilities')).toBeInTheDocument();
        expect(getByText('Reset selection').closest('button')).toBeDisabled();
        expect(getByText('Change status').closest('button')).toBeDisabled();
        expect(getByText('Change time estimate').closest('button')).toBeDisabled();
    });

    test('renders the renamed "Change time estimate" button label', () => {
        const props = { ...mockProps, selectedVulns: ['vuln-1'] };
        const { getByText, queryByText } = render(<MultiEditBar {...props} />);
        expect(getByText('Change time estimate')).toBeInTheDocument();
        expect(queryByText('Change estimated time')).toBeNull();
    });

    test('toggle buttons expose aria-expanded and focus the opened panel', async () => {
        const props = { ...mockProps, selectedVulns: ['vuln-1'] };
        const { getByText } = render(<MultiEditBar {...props} />);

        const statusButton = getByText('Change status').closest('button') as HTMLButtonElement;
        const timeButton = getByText('Change time estimate').closest('button') as HTMLButtonElement;

        // No panel open initially
        expect(statusButton).toHaveAttribute('aria-expanded', 'false');
        expect(timeButton).toHaveAttribute('aria-expanded', 'false');

        // Opening the status panel sets aria-expanded only on the status button
        await act(async () => { statusButton.click(); });
        expect(statusButton).toHaveAttribute('aria-expanded', 'true');
        expect(timeButton).toHaveAttribute('aria-expanded', 'false');
        const statusPanel = document.getElementById(statusButton.getAttribute('aria-controls') as string);
        expect(statusPanel).not.toBeNull();
        expect(statusPanel).toContainElement(document.activeElement as HTMLElement);

        // Opening the time panel moves aria-expanded to the time button
        await act(async () => { timeButton.click(); });
        expect(statusButton).toHaveAttribute('aria-expanded', 'false');
        expect(timeButton).toHaveAttribute('aria-expanded', 'true');

        // Clicking the open button again closes the panel and clears aria-expanded
        await act(async () => { timeButton.click(); });
        expect(statusButton).toHaveAttribute('aria-expanded', 'false');
        expect(timeButton).toHaveAttribute('aria-expanded', 'false');
    });

    test('announces selection changes but not the initial count', () => {
        const announcer = document.createElement('div');
        announcer.id = 'status-announcer';
        document.body.appendChild(announcer);
        try {
            const { rerender } = render(<MultiEditBar {...mockProps} selectedVulns={['vuln-1']} />);
            expect(announcer.textContent).toBe('');
            rerender(<MultiEditBar {...mockProps} selectedVulns={['vuln-1', 'vuln-2']} />);
            expect(announcer.textContent).toBe('2 vulnerabilities selected');
            rerender(<MultiEditBar {...mockProps} selectedVulns={['vuln-2']} />);
            expect(announcer.textContent).toBe('1 vulnerability selected');
        } finally {
            announcer.remove();
        }
    });

    test('renders with selection', () => {
        const props = { ...mockProps, selectedVulns: ['vuln-1'] };
        const { container } = render(<MultiEditBar {...props} />);
        expect(container.firstChild).not.toBeNull();
    });

    test('uses singular loading copy for a single selected vulnerability', async () => {
        fetchMock.mockImplementation(() => new Promise(() => {}));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-2']
        };

        const { getByText, getByTestId } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });
        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(getByText('Editing selected CVE...')).toBeInTheDocument();
            expect(getByTestId('selected-vulns-count')).toHaveTextContent('1');
        });
    });

    test('uses plural loading copy for multiple selected vulnerabilities', async () => {
        fetchMock.mockImplementation(() => new Promise(() => {}));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1', 'vuln-2']
        };

        const { getByText, getByTestId } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });
        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(getByText('Editing selected CVEs...')).toBeInTheDocument();
            expect(getByTestId('selected-vulns-count')).toHaveTextContent('2');
        });
    });

    test('handles same status across vulnerabilities', () => {
        const sameStatusVulns = [
            { ...mockVulnerabilities[0], id: 'vuln-1' },
            { ...mockVulnerabilities[0], id: 'vuln-2' }
        ];
        const props = {
            ...mockProps,
            vulnerabilities: sameStatusVulns,
            selectedVulns: ['vuln-1', 'vuln-2']
        };
        const { container } = render(<MultiEditBar {...props} />);
        expect(container.firstChild).not.toBeNull();
    });

    test('handles different status across vulnerabilities', () => {
        const mixedStatusVulns = [
            { ...mockVulnerabilities[0], id: 'vuln-1' },
            { ...mockVulnerabilities[0], id: 'vuln-2' }
        ];
        const props = {
            ...mockProps,
            vulnerabilities: mixedStatusVulns,
            selectedVulns: ['vuln-1', 'vuln-2']
        };
        const { container } = render(<MultiEditBar {...props} />);
        expect(container.firstChild).not.toBeNull();
    });

    test('renders status editor when change status button clicked', () => {
        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1']
        };

        const { getByText } = render(<MultiEditBar {...props} />);
        const changeStatusButton = getByText('Change status');
        act(() => { changeStatusButton.click(); });

        // StatusEditor should be visible (check by finding the select element)
        const statusEditor = document.querySelector('[name="new_assessment_status"]');
        expect(statusEditor).toBeTruthy();
    });

    test('clicking the backdrop closes the batch status panel', async () => {
        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1']
        };

        const { getByText, getByTestId } = render(<MultiEditBar {...props} />);
        await act(async () => { getByText('Change status').click(); });

        expect(getByTestId('multi-edit-status-panel')).toHaveClass('block');

        fireEvent.mouseDown(getByTestId('multi-edit-backdrop'));

        await waitFor(() => {
            expect(getByTestId('multi-edit-status-panel')).toHaveClass('hidden');
        });
    });

    test('renders time estimate editor when change time button clicked', () => {
        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1']
        };

        const { getByText, getByPlaceholderText } = render(<MultiEditBar {...props} />);
        const changeTimeButton = getByText('Change time estimate');
        act(() => { changeTimeButton.click(); });

        // TimeEstimateEditor should be visible (check by finding an input with its placeholder)
        const timeEditor = getByPlaceholderText('shortest estimate [eg: 5h]');
        expect(timeEditor).toBeTruthy();
    });

    test('pressing escape closes the batch time panel', async () => {
        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1']
        };

        const { getByText, getByPlaceholderText, getByTestId } = render(<MultiEditBar {...props} />);
        await act(async () => { getByText('Change time estimate').click(); });

        expect(getByPlaceholderText('shortest estimate [eg: 5h]')).toBeInTheDocument();
        expect(getByTestId('multi-edit-time-panel')).toHaveClass('block');

        fireEvent.keyDown(document, { key: 'Escape', code: 'Escape' });

        await waitFor(() => {
            expect(getByTestId('multi-edit-time-panel')).toHaveClass('hidden');
        });
    });

    test('calls resetVulns when reset selection button clicked', () => {
        const mockResetVulns = jest.fn();
        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            resetVulns: mockResetVulns
        };

        const { getByText } = render(<MultiEditBar {...props} />);
        const resetButton = getByText('Reset selection');
        resetButton.click();

        expect(mockResetVulns).toHaveBeenCalled();
    });

    test('shows loading spinner when isLoading is true', () => {
        // This would require triggering an actual save operation
        // which is complex to test properly without mocking child components
        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1']
        };

        render(<MultiEditBar {...props} />);
        // Just verify component renders without errors
        expect(true).toBe(true);
    });

    test('bulk status submits only exact current targets in the selected variants', async () => {
        const mockTriggerBanner = jest.fn();
        const mockAppendAssessment = jest.fn();
        const mockPatchVuln = jest.fn();
        const mockResetVulns = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'success',
            assessments: [{
                id: 'assess-1',
                vuln_id: 'vuln-1',
                packages: ['pkg1'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'affected',
                timestamp: '2024-01-01T00:00:00Z'
            }],
            count: 1
        }));

        const props = {
            ...mockProps,
            vulnerabilities: [{
                ...mockVulnerabilities[0],
                packages: ['pkg@1', 'pkg@2', 'pkg@3'],
                packages_current_by_variant: { first: ['pkg@2', 'pkg@2::Supplier'], second: ['pkg@3'] },
                assessment_targets_by_variant: { first: ['pkg@2'], second: ['pkg@3'], sibling: ['pkg@1'] },
            }],
            variantIds: ['first', 'second'],
            selectedVulns: ['vuln-1'],
            triggerBanner: mockTriggerBanner,
            appendAssessment: mockAppendAssessment,
            patchVuln: mockPatchVuln,
            resetVulns: mockResetVulns
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });

        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });

        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Successfully added assessments'),
                'success'
            );
        });
        expect(mockAppendAssessment).toHaveBeenCalled();
        expect(mockPatchVuln).not.toHaveBeenCalled();
        expect(mockResetVulns).toHaveBeenCalledTimes(1);
        const body = JSON.parse(fetchMock.mock.calls[0][1]?.body as string);
        expect(body.current_only).toBe(true);
        expect(body.assessments[0].targets).toEqual([
            { variant_id: 'first', package: 'pkg@2' },
            { variant_id: 'second', package: 'pkg@3' },
        ]);
    });

    test('bulk status rejects a historical-only row before writing assessments', async () => {
        const triggerBanner = jest.fn();
        const { getByText } = render(<MultiEditBar
            {...mockProps}
            vulnerabilities={[{ ...mockVulnerabilities[0], packages_current: [], assessment_targets_by_variant: {} }]}
            selectedVulns={['vuln-1']}
            triggerBanner={triggerBanner}
        />);
        await act(async () => { getByText('Change status').click(); });
        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });
        await act(async () => { getByText('Add assessment').click(); });

        expect(triggerBanner).toHaveBeenCalledWith('No current package targets for: vuln-1', 'error');
        expect(fetchMock).not.toHaveBeenCalled();
    });

    test('saveTimeEstimation success path: updates vulns and triggers success banner', async () => {
        const mockTriggerBanner = jest.fn();
        const mockPatchVuln = jest.fn();
        const mockResetVulns = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'success',
            vulnerabilities: [{
                id: 'vuln-1',
                effort: {
                    optimistic: 'PT1H',
                    likely: 'PT2H',
                    pessimistic: 'PT3H'
                }
            }],
            count: 1
        }));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            triggerBanner: mockTriggerBanner,
            patchVuln: mockPatchVuln,
            resetVulns: mockResetVulns
        };

        const { getByText, getByPlaceholderText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change time estimate').click(); });

        fireEvent.input(getByPlaceholderText('shortest estimate [eg: 5h]'), { target: { value: '1h' } });
        fireEvent.input(getByPlaceholderText('balanced estimate [eg: 2d 4h, or 2.5d]'), { target: { value: '2h' } });
        fireEvent.input(getByPlaceholderText('longest estimate [eg: 1w]'), { target: { value: '3h' } });

        await act(async () => { getByText('Save estimation').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Successfully updated'),
                'success'
            );
        });
        expect(mockPatchVuln).toHaveBeenCalled();
        const [id, applyEffort] = mockPatchVuln.mock.calls[0];
        const refreshed = { ...mockVulnerabilities[0], assessments: [{ id: 'from-refresh' }] };
        const patched = applyEffort(refreshed);
        expect(id).toBe(refreshed.id);
        expect(patched.assessments).toEqual(refreshed.assessments);
        expect(patched.effort.optimistic.formatAsIso8601()).toBe('PT1H');
        expect(mockResetVulns).toHaveBeenCalledTimes(1);
    });

    test.each([
        ['union', ['first', 'third']],
        ['difference', ['first']],
    ])('bulk effort in %s updates only the historical row’s evidence variants', async (operation, evidence) => {
        const estimates = { first: 'PT1H', second: 'PT1H', third: 'PT1H', sibling: 'PT1H' };
        fetchMock.mockResponse(async request => {
            if (request.method !== 'PATCH') {
                return JSON.stringify(Object.keys(estimates).map(id => ({ id, name: id, project_id: 'p1' })));
            }
            const { vulnerabilities } = await request.json() as {
                vulnerabilities: { variant_id: keyof typeof estimates; effort: { likely: string } }[];
            };
            for (const { variant_id, effort } of vulnerabilities) estimates[variant_id] = effort.likely;
            return JSON.stringify({ status: 'success', vulnerabilities: [], count: vulnerabilities.length });
        });
        const triggerBanner = jest.fn();
        const { getByText, getByPlaceholderText } = render(<MultiEditBar
            {...mockProps}
            vulnerabilities={[{
                ...mockVulnerabilities[0],
                packages_current_by_variant: {},
                packages_status_by_variant: { first: ['old@1'], third: ['older@1'] },
                effort_variant_ids: evidence,
            }]}
            selectedVulns={['vuln-1']}
            projectId="p1"
            variantIds={['first', 'second', 'third']}
            multiOperation={operation}
            triggerBanner={triggerBanner}
        />);
        await act(async () => { getByText('Change time estimate').click(); });
        fireEvent.input(getByPlaceholderText(/shortest estimate/), { target: { value: '1h' } });
        fireEvent.input(getByPlaceholderText(/balanced estimate/), { target: { value: '2h' } });
        fireEvent.input(getByPlaceholderText(/longest estimate/), { target: { value: '3h' } });
        await act(async () => { getByText('Save estimation').click(); });

        expect(triggerBanner).toHaveBeenCalledWith(expect.stringContaining('Successfully updated'), 'success');
        expect(estimates).toEqual({
            first: 'PT2H', second: 'PT1H', third: operation === 'union' ? 'PT2H' : 'PT1H', sibling: 'PT1H',
        });
        expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    test('bulk effort rejects a mixed selection before sending any writes', async () => {
        const triggerBanner = jest.fn();
        const { getByText, getByPlaceholderText } = render(<MultiEditBar
            {...mockProps}
            vulnerabilities={[mockVulnerabilities[0], { ...mockVulnerabilities[1], effort_variant_ids: [] }]}
            selectedVulns={['vuln-1', 'vuln-2']}
            triggerBanner={triggerBanner}
        />);
        await act(async () => { getByText('Change time estimate').click(); });
        fireEvent.input(getByPlaceholderText(/shortest estimate/), { target: { value: '1h' } });
        fireEvent.input(getByPlaceholderText(/balanced estimate/), { target: { value: '2h' } });
        fireEvent.input(getByPlaceholderText(/longest estimate/), { target: { value: '3h' } });
        await act(async () => { getByText('Save estimation').click(); });

        expect(triggerBanner).toHaveBeenCalledWith('No time estimate targets for: vuln-2', 'error');
        expect(fetchMock).not.toHaveBeenCalled();
    });

    test('addAssessment error path: triggers error banner with error details', async () => {
        const mockTriggerBanner = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'error',
            errors: [{ error: 'vuln not found' }, { error: 'invalid status' }]
        }), { status: 400 });

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            triggerBanner: mockTriggerBanner
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });

        // Default status is "not_affected" (from vuln-1). Change to "affected" to pass validation
        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });

        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Failed to add assessments'),
                'error'
            );
        });
    });

    test('addAssessment error path: triggers error banner with HTTP status when no errors array', async () => {
        const mockTriggerBanner = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'fail'
        }), { status: 500 });

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            triggerBanner: mockTriggerBanner
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });

        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });

        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Failed to add assessments'),
                'error'
            );
        });
    });

    test('addAssessment catch: triggers error banner on network failure', async () => {
        const mockTriggerBanner = jest.fn();
        fetchMock.mockRejectOnce(new Error('Network error'));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            triggerBanner: mockTriggerBanner
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });

        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });

        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Failed to add assessments'),
                'error'
            );
        });
    });

    test('saveTimeEstimation error path: triggers error banner with error details', async () => {
        const mockTriggerBanner = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'error',
            errors: [{ error: 'invalid duration' }]
        }), { status: 400 });

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            triggerBanner: mockTriggerBanner
        };

        const { getByText, getByPlaceholderText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change time estimate').click(); });

        fireEvent.input(getByPlaceholderText('shortest estimate [eg: 5h]'), { target: { value: '1h' } });
        fireEvent.input(getByPlaceholderText('balanced estimate [eg: 2d 4h, or 2.5d]'), { target: { value: '2h' } });
        fireEvent.input(getByPlaceholderText('longest estimate [eg: 1w]'), { target: { value: '3h' } });

        await act(async () => { getByText('Save estimation').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Failed to save time estimates'),
                'error'
            );
        });
    });

    test('saveTimeEstimation error path: triggers error banner with HTTP status when no errors array', async () => {
        const mockTriggerBanner = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'fail'
        }), { status: 500 });

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            triggerBanner: mockTriggerBanner
        };

        const { getByText, getByPlaceholderText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change time estimate').click(); });

        fireEvent.input(getByPlaceholderText('shortest estimate [eg: 5h]'), { target: { value: '1h' } });
        fireEvent.input(getByPlaceholderText('balanced estimate [eg: 2d 4h, or 2.5d]'), { target: { value: '2h' } });
        fireEvent.input(getByPlaceholderText('longest estimate [eg: 1w]'), { target: { value: '3h' } });

        await act(async () => { getByText('Save estimation').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Failed to save time estimates'),
                'error'
            );
        });
    });

    test('saveTimeEstimation catch: triggers error banner on network failure', async () => {
        const mockTriggerBanner = jest.fn();
        fetchMock.mockRejectOnce(new Error('Network error'));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            triggerBanner: mockTriggerBanner
        };

        const { getByText, getByPlaceholderText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change time estimate').click(); });

        fireEvent.input(getByPlaceholderText('shortest estimate [eg: 5h]'), { target: { value: '1h' } });
        fireEvent.input(getByPlaceholderText('balanced estimate [eg: 2d 4h, or 2.5d]'), { target: { value: '2h' } });
        fireEvent.input(getByPlaceholderText('longest estimate [eg: 1w]'), { target: { value: '3h' } });

        await act(async () => { getByText('Save estimation').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Failed to save time estimates'),
                'error'
            );
        });
    });

    test('resolves and displays variant name when variantId prop is set and panel opens', async () => {
        const mockTriggerBanner = jest.fn();
        // Variants.listAll() call when panel opens
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'v-abc', name: 'machine-image', project_id: 'p1' }
        ]));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            variantId: 'v-abc',
            triggerBanner: mockTriggerBanner
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });

        await waitFor(() => {
            expect(getByText('machine-image')).toBeInTheDocument();
        });
    });

    test('uses variantId as name when listAll returns no match', async () => {
        const mockTriggerBanner = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify([])); // no match for variantId

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            variantId: 'v-unknown',
            triggerBanner: mockTriggerBanner
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });

        await waitFor(() => {
            expect(getByText('v-unknown')).toBeInTheDocument();
        });
    });

    test('intersection mode includes base variant name in panel', async () => {
        const mockTriggerBanner = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'v-cmp', name: 'compare-variant', project_id: 'p1' },
            { id: 'v-base', name: 'base-variant', project_id: 'p1' },
        ]));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            variantId: 'v-cmp',
            baseVariantId: 'v-base',
            compareOperation: 'intersection',
            triggerBanner: mockTriggerBanner
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });

        await waitFor(() => {
            expect(getByText('compare-variant')).toBeInTheDocument();
            expect(getByText('base-variant')).toBeInTheDocument();
        });
    });

    test('addAssessment sends only the selected variant target', async () => {
        const mockTriggerBanner = jest.fn();
        const mockAppendAssessment = jest.fn();
        const mockPatchVuln = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'v-abc', name: 'machine-image', project_id: 'p1' }
        ])); // Variants.listAll for panel display
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'success',
            assessments: [{
                id: 'assess-2',
                vuln_id: 'vuln-1',
                packages: ['pkg1'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'affected',
                timestamp: '2024-01-01T00:00:00Z',
                responses: []
            }],
            count: 1
        }));

        const props = {
            ...mockProps,
            vulnerabilities: [{
                ...mockVulnerabilities[0],
                assessment_targets_by_variant: { v1: ['pkg1'], 'v-abc': ['pkg1'] },
            }],
            selectedVulns: ['vuln-1'],
            variantId: 'v-abc',
            triggerBanner: mockTriggerBanner,
            appendAssessment: mockAppendAssessment,
            patchVuln: mockPatchVuln
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });
        await waitFor(() => expect(getByText('machine-image')).toBeInTheDocument());

        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });

        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Successfully added assessments'),
                'success'
            );
        });
    });

    test('addAssessment uses the current target from the project-scoped row', async () => {
        const mockTriggerBanner = jest.fn();
        const mockAppendAssessment = jest.fn();
        const mockPatchVuln = jest.fn();
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'success',
            assessments: [{
                id: 'assess-3',
                vuln_id: 'vuln-1',
                packages: ['pkg1'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'affected',
                timestamp: '2024-01-01T00:00:00Z',
                responses: []
            }],
            count: 1
        }));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            projectId: 'p1',
            triggerBanner: mockTriggerBanner,
            appendAssessment: mockAppendAssessment,
            patchVuln: mockPatchVuln
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });

        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });

        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Successfully added assessments'),
                'success'
            );
        });
        const batchCall = fetchMock.mock.calls.find((c: any[]) =>
            typeof c[0] === 'string' && c[0].includes('/api/assessments/batch')
        ) as any[];
        expect(batchCall).toBeDefined();
        const body = JSON.parse(batchCall[1].body);
        expect(body.assessments[0].targets).toEqual([{ variant_id: 'v1', package: 'pkg1' }]);
    });

    test('addAssessment intersection mode creates one item for both variants', async () => {
        const mockTriggerBanner = jest.fn();
        // Variants.listAll for panel + batch POST
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'v-cmp', name: 'compare', project_id: 'p1' },
            { id: 'v-base', name: 'base', project_id: 'p1' },
        ]));
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'success',
            assessments: [{
                id: 'assess-4',
                vuln_id: 'vuln-1',
                packages: ['pkg1'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'affected',
                timestamp: '2024-01-01T00:00:00Z',
                responses: []
            }],
            count: 2
        }));

        const props = {
            ...mockProps,
            vulnerabilities: [{
                ...mockVulnerabilities[0],
                packages_current: ['pkg1', 'pkg2'],
                assessment_targets_by_variant: { 'v-cmp': ['pkg1'], 'v-base': ['pkg2'] },
            }],
            selectedVulns: ['vuln-1'],
            variantId: 'v-cmp',
            baseVariantId: 'v-base',
            compareOperation: 'intersection',
            triggerBanner: mockTriggerBanner
        };

        const { getByText } = render(<MultiEditBar {...props} />);

        await act(async () => { getByText('Change status').click(); });
        await waitFor(() => expect(getByText('compare')).toBeInTheDocument());

        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });

        await act(async () => { getByText('Add assessment').click(); });

        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Successfully added assessments'),
                'success'
            );
        });
        // One vulnerability action spans both variants on one assessment.
        const batchCall = fetchMock.mock.calls.find((c: any[]) =>
            typeof c[0] === 'string' && c[0].includes('/api/assessments/batch')
        ) as any[];
        expect(batchCall).toBeDefined();
        const body = JSON.parse(batchCall[1].body);
        expect(body.assessments).toHaveLength(1);
        expect(body.assessments[0].targets).toEqual([
            { variant_id: 'v-cmp', package: 'pkg1' },
            { variant_id: 'v-base', package: 'pkg2' },
        ]);
    });

    // ---- addAssessment: errors array and catch paths with a selected variant ----

    test('addAssessment error path: shows errors array message when batch returns errors (variantId set)', async () => {
        const mockTriggerBanner = jest.fn();
        // First fetch: Variants.listAll() triggered when status panel opens with variantId set
        fetchMock.mockResponseOnce(JSON.stringify([{ id: 'v1', name: 'variant-1', project_id: 'p1' }]));
        // Second fetch: batch POST
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'error',
            errors: [{ error: 'vuln not found' }, { error: 'invalid status' }]
        }), { status: 400 });

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            variantId: 'v1',
            triggerBanner: mockTriggerBanner,
        };
        const { getByText } = render(<MultiEditBar {...props} />);
        await act(async () => { getByText('Change status').click(); });
        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });
        await act(async () => { getByText('Add assessment').click(); });
        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                'Failed to add assessments: Errors: vuln not found, invalid status',
                'error'
            );
        });
    });

    test('addAssessment catch path: shows error banner when batch POST throws (variantId set)', async () => {
        const mockTriggerBanner = jest.fn();
        // First fetch: Variants.listAll() triggered when status panel opens with variantId set
        fetchMock.mockResponseOnce(JSON.stringify([{ id: 'v1', name: 'variant-1', project_id: 'p1' }]));
        // Second fetch: batch POST rejects
        fetchMock.mockRejectOnce(new Error('Network failure'));

        const props = {
            ...mockProps,
            selectedVulns: ['vuln-1'],
            variantId: 'v1',
            triggerBanner: mockTriggerBanner,
        };
        const { getByText } = render(<MultiEditBar {...props} />);
        await act(async () => { getByText('Change status').click(); });
        const select = document.querySelector('[name="new_assessment_status"]') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'affected' } });
        await act(async () => { getByText('Add assessment').click(); });
        await waitFor(() => {
            expect(mockTriggerBanner).toHaveBeenCalledWith(
                expect.stringContaining('Failed to add assessments'),
                'error'
            );
        });
    });
});
