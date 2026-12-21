import fetchMock from 'jest-fetch-mock';
fetchMock.enableMocks();

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
// @ts-expect-error TS6133
import React from 'react';
import Exports from '../../src/pages/Exports';
import ExportWizard from '../../src/components/ExportWizard';
import { __reset, __setEventSourceFactory } from '../../src/handlers/operationStore';

class TestEventSource {
    static current: TestEventSource;
    private handlers = new Map<string, (event: MessageEvent) => void>();
    constructor() { TestEventSource.current = this; }
    addEventListener(type: string, handler: EventListenerOrEventListenerObject) {
        this.handlers.set(type, handler as (event: MessageEvent) => void);
    }
    close() {}
    send(type: string, data: unknown) {
        act(() => this.handlers.get(type)?.({ data: JSON.stringify(data), lastEventId: 'epoch:1' } as MessageEvent));
    }
}

const documents = [
    { id: 'summary.adoc', category: ['built-in'], extension: 'adoc | pdf' },
    { id: 'assets/lolcat.jpg', category: ['custom'], extension: 'jpg' },
    { id: 'SPDX 2.3', category: ['sbom'], extension: 'json | xml' },
    { id: 'CycloneDX 1.6', category: ['sbom'], extension: 'json' },
    { id: 'logo.png', category: ['assets'], extension: 'png' },
];

function loadProject() {
    fetchMock
        .mockResponseOnce(JSON.stringify(documents))
        .mockResponseOnce(JSON.stringify([{ id: 'project-1', name: 'Demo Project' }]))
        .mockResponseOnce(JSON.stringify([
            { id: 'variant-1', name: 'alpha', project_id: 'project-1' },
            { id: 'variant-2', name: 'beta', project_id: 'project-1' },
        ]));
}

describe('Exports Page', () => {
    let restoreStream: () => void;
    beforeEach(() => {
        fetchMock.resetMocks();
        restoreStream = __setEventSourceFactory(() => new TestEventSource() as unknown as EventSource);
    });
    afterEach(() => {
        __reset();
        restoreStream();
    });

    test('shows the in-page wizard and Settings management reminder', async () => {
        fetchMock
            .mockResponseOnce(JSON.stringify(documents))
            .mockResponseOnce(JSON.stringify([]));

        render(<Exports />);

        expect(await screen.findByRole('heading', { name: 'Export' })).toBeInTheDocument();
        // The wizard sits directly in the page: a heading, not an extra region landmark.
        expect(screen.getByRole('heading', { name: 'Generate export', level: 2 })).toBeInTheDocument();
        expect(screen.queryByRole('region')).not.toBeInTheDocument();
        expect(screen.getByText(/Settings > Custom reports & assets/i)).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /upload a custom report or asset/i })).not.toBeInTheDocument();
    });

    test('shows report layout with export type before document selection', async () => {
        loadProject();
        render(<Exports projectId="project-1" variantId="variant-1" variantIds={['variant-1']} />);

        expect(await screen.findByText(/choose the variants to export/i)).toHaveTextContent('Demo Project');
        expect(screen.getByText('Scope').closest('li')).toHaveAttribute('aria-current', 'step');
        const variantGroup = screen.getByRole('group', { name: 'Variants (2 of 2 selected)' });
        const alpha = within(variantGroup).getByRole('checkbox', { name: 'alpha' });
        const beta = within(variantGroup).getByRole('checkbox', { name: 'beta' });
        expect(alpha).toBeChecked();
        expect(beta).toBeChecked();
        fireEvent.click(beta);

        fireEvent.click(screen.getByRole('button', { name: 'Next' }));
        expect(screen.getByText('Export type').closest('li')).toHaveAttribute('aria-current', 'step');
        expect(screen.queryByRole('radio', { name: /^Vulnerability history/i })).not.toBeInTheDocument();
        const reports = within(screen.getByRole('radiogroup', { name: 'What do you want to export?' }))
            .getByRole('radio', { name: 'Reports' });
        expect(reports).toHaveAccessibleDescription(/^Built-in and custom reports/);
        fireEvent.click(reports);
        expect(screen.getByRole('heading', { name: 'Output layout' })).toBeInTheDocument();
        expect(within(screen.getByRole('radiogroup', { name: 'Output layout' })).getAllByRole('radio')).toHaveLength(2);
        fireEvent.click(screen.getByRole('radio', { name: /one report per variant and template/i }));
        expect(screen.getByRole('radio', { name: /one combined report per template/i })).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Next' }));

        expect(screen.getByRole('button', { name: 'All reports' })).toHaveAttribute('aria-pressed', 'true');
        expect(screen.queryByRole('checkbox', { name: /logo\.png/i })).not.toBeInTheDocument();
        expect(screen.queryByRole('checkbox', { name: /lolcat\.jpg/i })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Custom assets' })).not.toBeInTheDocument();
        const summary = screen.getByRole('group', { name: 'summary.adoc formats' });
        const adoc = within(summary).getByRole('checkbox', { name: /^adoc$/i });
        const pdf = within(summary).getByRole('checkbox', { name: /^pdf$/i });
        expect(adoc).toBeDisabled();
        expect(pdf).toBeDisabled();
        const includeSummary = screen.getByRole('checkbox', { name: 'summary.adoc' });
        fireEvent.click(includeSummary);
        expect(adoc).toBeEnabled();
        expect(pdf).toBeEnabled();
        fireEvent.click(adoc);
        expect(screen.queryByRole('checkbox', { name: /cyclonedx/i })).not.toBeInTheDocument();

        fetchMock
            .mockResponseOnce(JSON.stringify({ op_id: 'export:job-1' }), { status: 202 })
            .mockResponseOnce('zip-content', {
            headers: {
                'Content-Type': 'application/zip',
                'Content-Disposition': 'attachment; filename="Demo_Project_by_variant_export.zip"',
            },
            });
        const createObjectURL = jest.fn(() => 'blob:export');
        const revokeObjectURL = jest.fn();
        Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: createObjectURL });
        Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: revokeObjectURL });
        const click = jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

        fireEvent.click(screen.getByRole('button', { name: /download export/i }));

        await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
            expect.stringContaining('/api/documents/export'),
            expect.objectContaining({ method: 'POST' }),
        ));
        const exportRequest = fetchMock.mock.calls.find(([, request]) => request?.method === 'POST');
        expect(JSON.parse(String(exportRequest?.[1]?.body))).toEqual({
            async: true,
            project_id: 'project-1',
            variant_ids: ['variant-1'],
            mode: 'per_variant',
            documents: [
                { name: 'summary.adoc', extension: 'adoc' },
            ],
        });
        TestEventSource.current.send('operation', { op_id: 'export:job-1', kind: 'export', status: 'done' });
        await waitFor(() => expect(click).toHaveBeenCalled());
        expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith('/api/documents/export/export%3Ajob-1'))).toBe(false);

        expect(createObjectURL).toHaveBeenCalled();
        expect(revokeObjectURL).toHaveBeenCalledWith('blob:export');
        delete (URL as Partial<typeof URL>).createObjectURL;
        delete (URL as Partial<typeof URL>).revokeObjectURL;
        click.mockRestore();
    });

    test('uses a compact one-variant-per-line Project scope layout', async () => {
        loadProject();
        render(<Exports projectId="project-1" />);

        await screen.findByRole('checkbox', { name: 'alpha' });
        expect(screen.getByTestId('export-variant-grid')).toHaveClass(
            'grid-cols-1', 'max-h-56',
        );
        expect(screen.getByTestId('export-variant-grid')).not.toHaveClass(
            'sm:grid-cols-2', 'xl:grid-cols-3',
        );
        expect(screen.getByRole('checkbox', { name: 'alpha' }).closest('label')).toHaveClass(
            'border-cyan-500', 'bg-cyan-950/40',
        );
        const region = screen.getByTestId('modal-backdrop').firstElementChild;
        expect(region).not.toHaveClass('[&_.text-sm]:!text-lg');
        expect(region).toHaveClass('border-neutral-700', 'bg-neutral-900');
        expect(screen.getByRole('button', { name: 'Next' })).toBeInTheDocument();
    });

    test('focuses each step heading after wizard navigation', async () => {
        loadProject();
        render(<Exports projectId="project-1" />);

        await screen.findByRole('checkbox', { name: 'alpha' });
        fireEvent.click(screen.getByRole('button', { name: 'Next' }));
        expect(screen.getByRole('heading', { name: 'What do you want to export?' })).toHaveFocus();

        fireEvent.click(screen.getByRole('radio', { name: /^Reports/i }));
        fireEvent.click(screen.getByRole('button', { name: 'Next' }));
        expect(screen.getByRole('heading', { name: 'Select reports' })).toHaveFocus();

        fireEvent.click(screen.getByRole('button', { name: 'Back' }));
        expect(screen.getByRole('heading', { name: 'What do you want to export?' })).toHaveFocus();
    });

    test('skips layout and forces per-variant ZIP for SBOM exports', async () => {
        loadProject();
        render(<Exports projectId="project-1" />);

        await screen.findByRole('checkbox', { name: 'alpha' });
        fireEvent.click(screen.getByRole('button', { name: 'Next' }));
        fireEvent.click(screen.getByRole('radio', { name: /^SBOM files/i }));
        fireEvent.click(screen.getByRole('button', { name: 'Next' }));

        expect(screen.getByRole('heading', { name: 'Select SBOM files' })).toBeInTheDocument();
        expect(screen.queryByRole('radio', { name: /One combined report per template/i })).not.toBeInTheDocument();
        expect(screen.queryByRole('checkbox', { name: /summary\.adoc/i })).not.toBeInTheDocument();
        const spdx = screen.getByRole('group', { name: 'SPDX 2.3 formats' });
        const spdxJson = within(spdx).getByRole('checkbox', { name: /json/i });
        const spdxXml = within(spdx).getByRole('checkbox', { name: /xml/i });
        expect(spdxJson).toBeDisabled();
        expect(spdxXml).toBeDisabled();
        fireEvent.click(screen.getByRole('checkbox', { name: 'SPDX 2.3' }));
        expect(spdxJson).toBeEnabled();
        expect(spdxXml).toBeEnabled();
        fireEvent.click(spdxXml);
        expect(spdxXml).toBeChecked();
        fireEvent.click(screen.getByRole('checkbox', { name: 'SPDX 2.3' }));
        expect(spdxXml).toBeDisabled();
        expect(spdxXml).not.toBeChecked();
        fireEvent.click(screen.getByRole('checkbox', { name: 'SPDX 2.3' }));
        fireEvent.click(spdxXml);

        const cycloneDx = screen.getByRole('group', { name: 'CycloneDX 1.6 formats' });
        fireEvent.click(screen.getByRole('checkbox', { name: 'CycloneDX 1.6' }));
        const cycloneDxJson = within(cycloneDx).getByRole('checkbox', { name: /json/i });
        expect(cycloneDxJson).toBeChecked();
        expect(cycloneDxJson).toBeDisabled();

        fetchMock
            .mockResponseOnce(JSON.stringify({ op_id: 'export:job-2' }), { status: 202 })
            .mockResponseOnce('zip-content', {
                headers: { 'Content-Type': 'application/zip' },
            });
        Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: jest.fn(() => 'blob:sbom') });
        Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: jest.fn() });
        const click = jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

        fireEvent.click(screen.getByRole('button', { name: /download export/i }));

        await waitFor(() => expect(fetchMock.mock.calls.some(([, options]) => options?.method === 'POST')).toBe(true));
        TestEventSource.current.send('operation', { op_id: 'export:job-2', kind: 'export', status: 'done' });
        await waitFor(() => expect(click).toHaveBeenCalled());
        const exportRequest = fetchMock.mock.calls.find(([, request]) => request?.method === 'POST');
        expect(JSON.parse(String(exportRequest?.[1]?.body))).toEqual({
            async: true,
            project_id: 'project-1',
            variant_ids: ['variant-1', 'variant-2'],
            mode: 'per_variant',
            documents: [
                { name: 'SPDX 2.3', extension: 'xml' },
                { name: 'CycloneDX 1.6', extension: 'json' },
            ],
        });

        delete (URL as Partial<typeof URL>).createObjectURL;
        delete (URL as Partial<typeof URL>).revokeObjectURL;
        click.mockRestore();
    });

    test('requires at least one selected variant', async () => {
        loadProject();
        render(<Exports projectId="project-1" />);

        await screen.findByRole('checkbox', { name: 'alpha' });
        fireEvent.click(screen.getByRole('button', { name: 'Clear' }));

        expect(screen.getByText(/0 of 2 selected/i)).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
        fireEvent.click(screen.getByRole('button', { name: 'Select all' }));
        expect(screen.getByText(/2 of 2 selected/i)).toBeInTheDocument();
    });

    test('selects and clears all reports visible in a category', async () => {
        loadProject();
        render(<Exports projectId="project-1" />);

        await screen.findByRole('checkbox', { name: 'alpha' });
        fireEvent.click(screen.getByRole('button', { name: 'Next' }));
        fireEvent.click(screen.getByRole('radio', { name: /^Reports/i }));
        fireEvent.click(screen.getByRole('button', { name: 'Next' }));

        fireEvent.click(screen.getByRole('button', { name: 'Built-in reports' }));
        fireEvent.click(screen.getByRole('button', { name: 'Select visible' }));
        expect(screen.getByText('2 selected')).toBeInTheDocument();
        expect(screen.getByRole('checkbox', { name: 'summary.adoc' })).toBeChecked();

        fireEvent.click(screen.getByRole('button', { name: 'Clear visible' }));
        expect(screen.getByText('0 selected')).toBeInTheDocument();
        expect(screen.getByRole('checkbox', { name: 'summary.adoc' })).not.toBeChecked();
    });

    test('requires a navbar project selection', async () => {
        fetchMock
            .mockResponseOnce(JSON.stringify(documents))
            .mockResponseOnce(JSON.stringify([]));
        render(<Exports />);

        expect(await screen.findByText(/select a project from the navigation bar/i)).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
    });

    test('ignores variants returned for an earlier project', async () => {
        let resolveFirst: (value: Response) => void = () => undefined;
        fetchMock
            .mockResponseOnce(JSON.stringify(documents))
            .mockResponseOnce(JSON.stringify([
                { id: 'project-1', name: 'First' },
                { id: 'project-2', name: 'Second' },
            ]))
            .mockImplementationOnce(() => new Promise<Response>(resolve => { resolveFirst = resolve; }))
            .mockResponseOnce(JSON.stringify([
                { id: 'variant-2', name: 'second variant', project_id: 'project-2' },
            ]));
        const { rerender } = render(<Exports projectId="project-1" />);
        rerender(<Exports projectId="project-2" />);

        expect(await screen.findByRole('checkbox', { name: 'second variant' })).toBeInTheDocument();
        resolveFirst(new Response(JSON.stringify([
            { id: 'variant-1', name: 'first variant', project_id: 'project-1' },
        ]), { status: 200 }));

        await waitFor(() => expect(screen.queryByRole('checkbox', { name: 'first variant' })).not.toBeInTheDocument());
    });

    describe('vulnerability history exports', () => {
        beforeEach(() => {
            Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: jest.fn(() => 'blob:history') });
            Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: jest.fn() });
            jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
        });
        afterEach(() => {
            delete (URL as Partial<typeof URL>).createObjectURL;
            delete (URL as Partial<typeof URL>).revokeObjectURL;
            jest.restoreAllMocks();
        });

        async function openHistory(singleVariant = false) {
            render(<ExportWizard
                isOpen
                historyOnly
                project={{ id: 'project-1', name: 'Demo Project' }}
                variants={[
                    { id: 'variant-1', name: 'alpha', project_id: 'project-1' },
                    { id: 'variant-2', name: 'beta', project_id: 'project-1' },
                ]}
                documents={[]}
            />);
            await screen.findByRole('checkbox', { name: 'alpha' });
            if (singleVariant) fireEvent.click(screen.getByRole('checkbox', { name: 'beta' }));
            fireEvent.click(screen.getByRole('button', { name: 'Next' }));
            expect(screen.getByRole('heading', { name: 'Export vulnerability history' })).toHaveFocus();
        }

        test.each(['json', 'csv'])('downloads %s directly for the chosen variants and time window', async format => {
            await openHistory(true);
            fireEvent.change(screen.getByLabelText('Since (required)'), { target: { value: '2026-10-01T12:30' } });
            fireEvent.change(screen.getByLabelText('Until (optional)'), { target: { value: '2026-10-02T12:30' } });
            fireEvent.change(screen.getByLabelText('History format'), { target: { value: format } });
            fireEvent.change(screen.getByLabelText('History source'), { target: { value: 'epss' } });
            fetchMock.mockResponseOnce(format === 'json' ? '{"history":[],"total":0}' : '"vuln_id","field"\n', {
                headers: { 'Content-Type': format === 'json' ? 'application/json' : 'text/csv' },
            });
            fireEvent.click(screen.getByRole('button', { name: 'Download history' }));
            expect(screen.getByRole('button', { name: 'Preparing export...' })).toBeDisabled();
            expect(screen.getByLabelText('Since (required)')).toBeDisabled();
            expect(await screen.findByText('History download started.')).toBeInTheDocument();
            const call = fetchMock.mock.calls.find(([url]) => String(url).includes('/history/export?'));
            const params = new URL(String(call?.[0])).searchParams;
            expect(params.get('project_id')).toBe('project-1');
            expect(params.getAll('variant_id')).toEqual(['variant-1']);
            expect(params.get('since')).toBe(new Date('2026-10-01T12:30').toISOString());
            expect(params.get('until')).toBe(new Date('2026-10-02T12:30').toISOString());
            expect(params.get('source')).toBe('epss');
            expect(params.get('format')).toBe(format);
            expect(fetchMock.mock.calls.some(([, options]) => options?.method === 'POST')).toBe(false);
            expect(URL.createObjectURL).toHaveBeenCalled();
            expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:history');
            expect(HTMLAnchorElement.prototype.click).toHaveBeenCalled();
        });

        test('downloads each vulnerability latest refresh without dates', async () => {
            await openHistory();
            fireEvent.change(screen.getByLabelText('History source'), { target: { value: 'sbom' } });
            fireEvent.click(screen.getByRole('radio', { name: /^Latest refresh/i }));
            expect(screen.queryByLabelText('Since (required)')).not.toBeInTheDocument();
            expect(screen.getByLabelText('History source')).toHaveValue('');
            expect(screen.queryByRole('option', { name: 'SBOM import' })).not.toBeInTheDocument();
            fireEvent.change(screen.getByLabelText('History source'), { target: { value: 'nvd' } });
            fetchMock.mockResponseOnce('{"history":[],"total":0}');
            fireEvent.click(screen.getByRole('button', { name: 'Download history' }));
            await screen.findByText('History download started.');
            const call = fetchMock.mock.calls.find(([url]) => String(url).includes('/history/export?'));
            const params = new URL(String(call?.[0])).searchParams;
            expect(params.get('last_refresh')).toBe('true');
            expect(params.has('since')).toBe(false);
            expect(params.get('source')).toBe('nvd');
            fireEvent.click(screen.getByRole('radio', { name: /^Time window/i }));
            expect(screen.getByRole('button', { name: 'Download history' })).toBeDisabled();
            expect(screen.getByLabelText('History source')).toHaveValue('nvd');
        });

        test('requires a start and rejects an equal or earlier end', async () => {
            await openHistory();
            const download = screen.getByRole('button', { name: 'Download history' });
            expect(download).toBeDisabled();
            fireEvent.change(screen.getByLabelText('Since (required)'), { target: { value: '2026-10-02T12:30' } });
            expect(download).toBeEnabled();
            fireEvent.change(screen.getByLabelText('Until (optional)'), { target: { value: '2026-10-02T12:30' } });
            expect(download).toBeDisabled();
            expect(screen.getByRole('alert')).toHaveTextContent('Until must be later than Since.');
            fireEvent.change(screen.getByLabelText('Until (optional)'), { target: { value: '2026-10-01T12:30' } });
            expect(download).toBeDisabled();
            expect(URL.createObjectURL).not.toHaveBeenCalled();
        });

        test('exports all selected variants with optional bounds and source omitted', async () => {
            await openHistory();
            fireEvent.change(screen.getByLabelText('Since (required)'), { target: { value: '2026-10-01T12:30' } });
            fetchMock.mockResponseOnce('{"history":[],"total":0}');
            fireEvent.click(screen.getByRole('button', { name: 'Download history' }));
            await screen.findByText('History download started.');
            const call = fetchMock.mock.calls.find(([url]) => String(url).includes('/history/export?'));
            const params = new URL(String(call?.[0])).searchParams;
            expect(params.getAll('variant_id')).toEqual(['variant-1', 'variant-2']);
            expect(params.has('until')).toBe(false);
            expect(params.has('source')).toBe(false);
        });

        test('shows API failures and allows retry without reporting a download', async () => {
            await openHistory();
            fireEvent.change(screen.getByLabelText('Since (required)'), { target: { value: '2026-10-01T12:30' } });
            fetchMock.mockResponseOnce('{"error":"Project not found"}', {
                status: 404, headers: { 'Content-Type': 'application/json' },
            });
            fireEvent.click(screen.getByRole('button', { name: 'Download history' }));
            expect(await screen.findByRole('alert')).toHaveTextContent('Project not found');
            expect(screen.queryByText('History download started.')).not.toBeInTheDocument();
            expect(screen.getByRole('button', { name: 'Download history' })).toBeEnabled();
            expect(URL.createObjectURL).not.toHaveBeenCalled();
            fetchMock.mockResponseOnce('{"history":[],"total":0}');
            fireEvent.click(screen.getByRole('button', { name: 'Download history' }));
            expect(await screen.findByText('History download started.')).toBeInTheDocument();
            expect(screen.queryByRole('alert')).not.toBeInTheDocument();
        });

        test('preserves options when navigating back to the scope step', async () => {
            await openHistory();
            fireEvent.change(screen.getByLabelText('Since (required)'), { target: { value: '2026-10-01T12:30' } });
            fireEvent.click(screen.getByRole('button', { name: 'Back' }));
            fireEvent.click(screen.getByRole('button', { name: 'Next' }));
            expect(screen.getByRole('heading', { name: 'Export vulnerability history' })).toHaveFocus();
            expect(screen.getByLabelText('Since (required)')).toHaveValue('2026-10-01T12:30');
        });

        test('shows network failures and re-enables the form', async () => {
            await openHistory();
            fireEvent.change(screen.getByLabelText('Since (required)'), { target: { value: '2026-10-01T12:30' } });
            fetchMock.mockRejectOnce(new Error('Network unavailable'));
            fireEvent.click(screen.getByRole('button', { name: 'Download history' }));
            expect(await screen.findByRole('alert')).toHaveTextContent('Network unavailable');
            expect(screen.getByRole('button', { name: 'Download history' })).toBeEnabled();
            expect(screen.getByLabelText('Since (required)')).toBeEnabled();
            expect(URL.createObjectURL).not.toHaveBeenCalled();
        });
    });
});
