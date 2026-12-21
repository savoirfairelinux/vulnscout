import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';

import ScanHistory from '../../src/pages/ScanHistory';
import ScansHandler from '../../src/handlers/scans';
import Vulnerabilities from '../../src/handlers/vulnerabilities';
import Variants from '../../src/handlers/variant';
import type { GlobalResult, Scan, ScanDiff } from '../../src/handlers/scans';
import { downloadJson } from '../../src/helpers/exportJson';
import Operations from '../../src/handlers/operations';
import Projects from '../../src/handlers/project';
import { __reset, __setEventSourceFactory } from '../../src/handlers/operationStore';
import type { Operation } from '../../src/types/operation';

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

jest.mock('../../src/handlers/scans', () => ({
    __esModule: true,
    default: {
        list: jest.fn(),
        getDiff: jest.fn(),
        getGlobalResult: jest.fn(),
        setDescription: jest.fn(),
        deleteScan: jest.fn(),
        importExport: jest.fn(),
    },
}));
jest.mock('../../src/handlers/variant', () => ({
    __esModule: true,
    default: {
        list: jest.fn(),
        listAll: jest.fn(),
    },
}));
jest.mock('../../src/helpers/useDocUrl', () => ({ useDocUrl: () => '#' }));
jest.mock('../../src/helpers/exportJson', () => ({
    downloadJson: jest.fn(),
}));
jest.mock('../../src/components/RunScansWizard', () => ({
    __esModule: true,
    default: ({ isOpen, variants, onClose, onToggleVariant, onToggleScanType,
        onToggleRefreshType, onRefreshModeChange, onSelectAllVariants,
        onSelectNoVariants, onExcludeKernelChange, nativeConfigurations, configurationLoading,
        onNativeConfigurationChange, configurationError, launchError, onLaunch }: any) => (
        isOpen ? <div>
            <div data-testid="wizard-variants">{variants.map((variant: any) => variant.name).join(',')}</div>
            {configurationError && <p role="alert">{configurationError}</p>}
            {launchError && <p role="alert">{launchError}</p>}
            {variants.map((variant: any) => <button key={variant.id} onClick={() => onToggleVariant(variant.id)}>wizard-toggle-{variant.id}</button>)}
            <button onClick={onClose}>wizard-close</button>
            <button onClick={() => onToggleVariant(variants[0]?.id)}>wizard-toggle-variant</button>
            <button onClick={() => onToggleScanType('grype')}>wizard-toggle-scan</button>
            <button onClick={() => onToggleRefreshType('nvd')}>wizard-toggle-refresh</button>
            <button onClick={() => onToggleRefreshType('invalid')}>wizard-toggle-invalid-refresh</button>
            <button onClick={() => onRefreshModeChange('custom')}>wizard-custom-refresh</button>
            <button onClick={onSelectAllVariants}>wizard-select-all</button>
            <button onClick={onSelectNoVariants}>wizard-select-none</button>
            <button onClick={() => onExcludeKernelChange(false)}>wizard-include-kernel</button>
            <button disabled={configurationLoading} onClick={() => onNativeConfigurationChange(variants[0].project_id, {
                ...nativeConfigurations[variants[0].project_id], exclude_native: false,
            })}>wizard-include-native</button>
            <button disabled={configurationLoading} onClick={() => onNativeConfigurationChange(variants[0].project_id, {
                ...nativeConfigurations[variants[0].project_id], exclude_native: true, native_package_exceptions: [],
            })}>wizard-unselect-native</button>
            <button onClick={onLaunch}>wizard-launch</button>
        </div> : null
    ),
}));

const mockList = ScansHandler.list as jest.MockedFunction<typeof ScansHandler.list>;
const mockVariantsList = Variants.list as jest.MockedFunction<typeof Variants.list>;
const mockGetDiff = ScansHandler.getDiff as jest.MockedFunction<typeof ScansHandler.getDiff>;
const mockGetGlobalResult = ScansHandler.getGlobalResult as jest.MockedFunction<typeof ScansHandler.getGlobalResult>;
const mockSetDescription = ScansHandler.setDescription as jest.MockedFunction<typeof ScansHandler.setDescription>;
const mockDeleteScan = ScansHandler.deleteScan as jest.MockedFunction<typeof ScansHandler.deleteScan>;
const mockImportExport = ScansHandler.importExport as jest.MockedFunction<typeof ScansHandler.importExport>;
const mockDownloadJson = downloadJson as jest.MockedFunction<typeof downloadJson>;

const scan = (id: string, variantId: string): Scan => ({
    id,
    description: `${id} history`,
    scan_type: 'sbom',
    scan_source: null,
    timestamp: '2026-09-17T00:00:00Z',
    variant_id: variantId,
    variant_name: variantId.toUpperCase(),
    project_name: 'Project',
    finding_count: 0,
    package_count: 0,
    vuln_count: 0,
    is_first: true,
} as Scan);

const finding = {
    finding_id: 'finding-1', package_name: 'openssl', package_version: '3.0',
    package_supplier: 'Organization: ACME', package_id: 'package-1',
    vulnerability_id: 'CVE-2026-0001', origin: 'nvd',
};
const pkg = {
    package_id: 'package-1', package_name: 'openssl', package_version: '3.0',
    package_supplier: 'Organization: ACME',
};
const assessment = {
    vulnerability_id: 'CVE-2026-0001', status: 'affected',
    simplified_status: 'Exploitable', justification: '', impact_statement: 'impact',
    status_notes: 'note',
};
const richDiff: ScanDiff = {
    scan_id: 'scan-1', scan_type: 'sbom', previous_scan_id: 'scan-0', is_first: false,
    finding_count: 3, package_count: 4, vuln_count: 3,
    findings_added: [finding], findings_removed: [{...finding, finding_id: 'finding-2'}],
    findings_upgraded: [{
        vulnerability_id: finding.vulnerability_id, package_name: finding.package_name,
        old_version: '2.0', new_version: '3.0', package_supplier: finding.package_supplier,
        origin: 'nvd',
    }],
    findings_unchanged: [{...finding, finding_id: 'finding-3'}],
    packages_added: [pkg], packages_removed: [{...pkg, package_id: 'package-2'}],
    packages_upgraded: [{
        package_name: 'openssl', old_version: '2.0', new_version: '3.0',
        old_package_id: 'old', new_package_id: 'new', package_supplier: pkg.package_supplier,
    }],
    packages_unchanged: [{...pkg, package_id: 'package-3'}],
    vulns_added: ['CVE-2026-0001'], vulns_removed: ['CVE-2026-0002'],
    vulns_unchanged: ['CVE-2026-0003'], assessment_count: 3,
    assessments_added: [assessment], assessments_removed: [{...assessment, vulnerability_id: 'CVE-2026-0002'}],
    assessments_unchanged: [{...assessment, vulnerability_id: 'CVE-2026-0003'}],
    newly_detected_findings: 1, newly_detected_vulns: 1,
    newly_detected_findings_list: [finding], newly_detected_vulns_list: ['CVE-2026-0004'],
    newly_detected_assessments_list: [assessment], all_findings: [finding],
    all_vulns: ['CVE-2026-0001'],
};
const globalResult: GlobalResult = {
    scan_id: 'scan-1', scan_type: 'sbom', package_count: 1, finding_count: 1,
    vuln_count: 1, assessment_count: 1,
    packages: [{...pkg, sources: ['sbom']}],
    findings: [{...finding, sources: ['nvd']}],
    vulnerabilities: [{vulnerability_id: 'CVE-2026-0001', sources: ['nvd']}],
    assessments: [assessment],
};

describe('ScanHistory selected variant scope', () => {
    let restoreStream: () => void;

    beforeEach(() => {
        restoreStream = __setEventSourceFactory(() => new TestEventSource() as unknown as EventSource);
        jest.clearAllMocks();
        jest.spyOn(Projects, 'saveScanConfigurations').mockResolvedValue(undefined);
        (global.fetch as jest.Mock | undefined)?.mockRestore?.();
        mockVariantsList.mockResolvedValue([
            {id: 'v1', name: 'V1', project_id: 'project'},
            {id: 'v2', name: 'V2', project_id: 'project'},
            {id: 'v3', name: 'V3', project_id: 'project'},
        ]);
        mockGetDiff.mockResolvedValue(richDiff);
        mockGetGlobalResult.mockResolvedValue(globalResult);
        mockSetDescription.mockResolvedValue(true);
        mockDeleteScan.mockResolvedValue({ok: true});
        mockImportExport.mockResolvedValue({
            ok: true,
            result: {
                scan_id: 'imported-scan',
                imported_count: 1,
                skipped_count: 0,
                package_count: 1,
                finding_count: 1,
                vulnerability_count: 1,
                assessment_count: 1,
                format: 'diff',
                is_first: false,
                scans: [],
            },
        });
    });

    afterEach(() => {
        __reset();
        restoreStream();
        jest.restoreAllMocks();
    });

    test('submits selected scans and deferred refreshes together and waits for the full batch', async () => {
        const configuration = jest.spyOn(Projects, 'scanConfiguration').mockResolvedValue({
            exclude_native: true,
            native_package_exceptions: ['gcc-native', 'g++-native', 'cmake-native'],
            native_packages: [],
        });
        mockList.mockResolvedValue([]);
        const listVulnerabilities = jest.spyOn(Vulnerabilities, 'list').mockResolvedValue([]);
        const enqueue = jest.spyOn(Operations, 'enqueue').mockResolvedValue({
            ok: true, queueId: 'q-1', operations: [
                { op_id: 'scan:grype:v1' }, { op_id: 'scan:nvd:v1' }, { op_id: 'refresh:epss' },
            ] as Operation[],
        });
        const onScanComplete = jest.fn();
        render(<ScanHistory projectId="project" variantIds={['v1']} onScanComplete={onScanComplete} />);
        fireEvent.click(await screen.findByRole('button', { name: 'Run Scans' }));
        await screen.findByTestId('wizard-variants');
        await waitFor(() => expect(configuration).toHaveBeenCalled());
        fireEvent.click(screen.getByText('wizard-launch'));

        await waitFor(() => expect(enqueue).toHaveBeenCalled());
        expect(enqueue.mock.calls[0][0]).toEqual(expect.arrayContaining([
            expect.objectContaining({ kind: 'scan', source: 'grype', variant_ids: ['v1'], options: expect.objectContaining({
                exclude_native: true, native_package_exceptions: ['gcc-native', 'g++-native', 'cmake-native'],
            }) }),
            expect.objectContaining({ kind: 'refresh', source: 'epss', variant_ids: ['v1'] }),
        ]));
        expect(listVulnerabilities).toHaveBeenCalled();

        const completed = (opId: string, kind: 'scan' | 'refresh') => ({
            op_id: opId, kind, queue_id: 'q-1', status: 'done',
        });
        TestEventSource.current.send('snapshot', { seq: 1, operations: [completed('scan:grype:v1', 'scan')] });
        expect(onScanComplete).not.toHaveBeenCalled();
        TestEventSource.current.send('operation', completed('scan:nvd:v1', 'scan'));
        expect(onScanComplete).not.toHaveBeenCalled();
        TestEventSource.current.send('operation', completed('refresh:epss', 'refresh'));
        await waitFor(() => expect(onScanComplete).toHaveBeenCalled());
    });

    test.each([
        ['wizard-include-native', false, ['gcc-native', 'g++-native', 'cmake-native']],
        ['wizard-unselect-native', true, []],
    ] as const)('persists %s and applies it to scan jobs', async (button, excludeNative, exceptions) => {
        const initial = {
            exclude_native: true,
            native_package_exceptions: ['gcc-native', 'g++-native', 'cmake-native'],
            native_packages: ['make-native'],
        };
        const configuration = jest.spyOn(Projects, 'scanConfiguration').mockResolvedValue(initial);
        mockList.mockResolvedValue([]);
        jest.spyOn(Vulnerabilities, 'list').mockResolvedValue([]);
        const enqueue = jest.spyOn(Operations, 'enqueue').mockResolvedValue({
            ok: true, queueId: 'native-q', operations: [{ op_id: 'native-scan' }] as Operation[],
        });
        const onScanComplete = jest.fn();
        render(<ScanHistory projectId="project" variantIds={['v1']} onScanComplete={onScanComplete} />);
        fireEvent.click(await screen.findByRole('button', { name: 'Run Scans' }));
        await waitFor(() => expect(configuration).toHaveBeenCalled());
        await waitFor(() => expect(screen.getByText(button)).toBeEnabled());
        fireEvent.click(screen.getByText(button));
        fireEvent.click(screen.getByText('wizard-launch'));
        await waitFor(() => expect(enqueue).toHaveBeenCalled());
        expect(Projects.saveScanConfigurations).toHaveBeenLastCalledWith({
            project: { ...initial, exclude_native: excludeNative, native_package_exceptions: exceptions },
        });
        const jobs = enqueue.mock.calls[0][0].filter(job => job.kind === 'scan');
        expect(jobs.length).toBeGreaterThan(0);
        for (const job of jobs) expect(job.options).toEqual(expect.objectContaining({
            exclude_native: excludeNative, native_package_exceptions: exceptions,
        }));
        TestEventSource.current.send('operation', {
            op_id: 'native-scan', kind: 'scan', queue_id: 'native-q', status: 'done',
        });
        await waitFor(() => expect(onScanComplete).toHaveBeenCalled());
    });

    test('an unselected project load failure does not prevent healthy scans or discard edits', async () => {
        const initial = { exclude_native: true, native_package_exceptions: [], native_packages: [] };
        const configuration = jest.spyOn(Projects, 'scanConfiguration').mockImplementation(async id => {
            if (id === 'broken') throw new Error('Unreadable project preferences');
            return initial;
        });
        (Variants.listAll as jest.Mock).mockResolvedValue([
            { id: 'v1', name: 'Healthy', project_id: 'healthy' },
            { id: 'v2', name: 'Broken', project_id: 'broken' },
        ]);
        mockList.mockResolvedValue([scan('s1', 'v1')]);
        jest.spyOn(Vulnerabilities, 'list').mockResolvedValue([]);
        const enqueue = jest.spyOn(Operations, 'enqueue').mockResolvedValue({
            ok: true, queueId: 'healthy-q', operations: [{ op_id: 'healthy-scan' }] as Operation[],
        });
        render(<ScanHistory />);
        fireEvent.click(await screen.findByRole('button', { name: 'Run Scans' }));
        await screen.findByText('Unreadable project preferences');
        fireEvent.click(screen.getByText('wizard-include-native'));
        fireEvent.click(screen.getByText('wizard-toggle-v2'));
        await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
        await waitFor(() => expect(screen.getByText('wizard-include-native')).toBeEnabled());
        fireEvent.click(screen.getByText('wizard-launch'));
        await waitFor(() => expect(enqueue).toHaveBeenCalled());
        expect(Projects.saveScanConfigurations).toHaveBeenLastCalledWith({
            healthy: { ...initial, exclude_native: false },
        });
        expect(configuration.mock.calls.filter(([id]) => id === 'healthy')).toHaveLength(1);
        expect(enqueue.mock.calls[0][0].filter(job => job.kind === 'scan').every(job => job.variant_ids?.join() === 'v1')).toBe(true);
    });

    test('a failed atomic save stays in the wizard and can be retried without queuing scans', async () => {
        const initial = { exclude_native: true, native_package_exceptions: [], native_packages: [] };
        jest.spyOn(Projects, 'scanConfiguration').mockResolvedValue(initial);
        (Projects.saveScanConfigurations as jest.Mock).mockRejectedValueOnce(new Error('Save failed; retry'));
        mockList.mockResolvedValue([]);
        jest.spyOn(Vulnerabilities, 'list').mockResolvedValue([]);
        const enqueue = jest.spyOn(Operations, 'enqueue').mockResolvedValue({
            ok: true, queueId: 'retry-q', operations: [{ op_id: 'retry-scan' }] as Operation[],
        });
        (Variants.listAll as jest.Mock).mockResolvedValue([{ id: 'v1', name: 'V1', project_id: 'project' }]);
        render(<ScanHistory projectId="project" variantId="v1" />);
        fireEvent.click(await screen.findByRole('button', { name: 'Run Scans' }));
        await waitFor(() => expect(screen.getByText('wizard-include-native')).toBeEnabled());
        fireEvent.click(screen.getByText('wizard-include-native'));
        fireEvent.click(screen.getByText('wizard-launch'));
        expect(await screen.findByRole('alert')).toHaveTextContent('Save failed; retry');
        expect(screen.getByTestId('wizard-variants')).toBeVisible();
        expect(enqueue).not.toHaveBeenCalled();
        fireEvent.click(screen.getByText('wizard-launch'));
        await waitFor(() => expect(enqueue).toHaveBeenCalled());
        expect(Projects.saveScanConfigurations).toHaveBeenCalledTimes(2);
        expect(Projects.saveScanConfigurations).toHaveBeenLastCalledWith({
            project: { ...initial, exclude_native: false },
        });
    });

    test('switching from three variants to two drops stale history and wizard choices', async () => {
        let resolveThree!: (scans: Scan[]) => void;
        const threeVariantRequest = new Promise<Scan[]>(resolve => { resolveThree = resolve; });
        mockList.mockImplementation((_variantId, _projectId, variantIds) => {
            if (variantIds?.length === 3) return threeVariantRequest;
            return Promise.resolve([scan('v1-scan', 'v1'), scan('v2-scan', 'v2')]);
        });

        const view = render(
            <ScanHistory projectId="project" variantIds={['v1', 'v2', 'v3']} />
        );
        view.rerender(
            <ScanHistory projectId="project" variantIds={['v1', 'v2']} />
        );

        await waitFor(() => expect(screen.getByText('v1-scan history')).toBeInTheDocument());
        expect(screen.getByText('v2-scan history')).toBeInTheDocument();

        await act(async () => {
            resolveThree([
                scan('v1-scan', 'v1'),
                scan('v2-scan', 'v2'),
                scan('v3-scan', 'v3'),
            ]);
        });
        expect(screen.queryByText('v3-scan history')).not.toBeInTheDocument();

        fireEvent.click(screen.getByRole('button', {name: 'Run Scans'}));
        await waitFor(() => expect(screen.getByTestId('wizard-variants')).toHaveTextContent('V1,V2'));
        expect(screen.getByTestId('wizard-variants')).not.toHaveTextContent('V3');
    });

    test('an old-scope completion refresh cannot restore deselected history', async () => {
        let resolveOldRefresh!: (scans: Scan[]) => void;
        const oldRefresh = new Promise<Scan[]>(resolve => { resolveOldRefresh = resolve; });
        let threeVariantCalls = 0;
        mockList.mockImplementation((_variantId, _projectId, scopedVariantIds) => {
            if (scopedVariantIds?.length === 3) {
                threeVariantCalls += 1;
                if (threeVariantCalls === 1) {
                    return Promise.resolve([scan('initial-v3', 'v3')]);
                }
                return oldRefresh;
            }
            return Promise.resolve([scan('current-v1', 'v1'), scan('current-v2', 'v2')]);
        });

        const view = render(
            <ScanHistory projectId="project" variantIds={['v1', 'v2', 'v3']} />
        );
        await screen.findByText('initial-v3 history');
        TestEventSource.current.send('snapshot', { seq: 1, operations: [
            { op_id: 'scan:grype:v1', kind: 'scan', status: 'running' },
        ] });
        TestEventSource.current.send('operation', { op_id: 'scan:grype:v1', kind: 'scan', status: 'done' });
        await waitFor(() => expect(threeVariantCalls).toBe(2));

        view.rerender(
            <ScanHistory projectId="project" variantIds={['v1', 'v2']} />
        );
        await screen.findByText('current-v1 history');

        await act(async () => {
            resolveOldRefresh([scan('stale-refresh-v3', 'v3')]);
        });
        expect(screen.queryByText('stale-refresh-v3 history')).not.toBeInTheDocument();
        expect(screen.getByText('current-v2 history')).toBeInTheDocument();
    });

    test('a completion refresh superseding the initial load clears loading', async () => {
        let resolveInitial!: (scans: Scan[]) => void;
        const initialRequest = new Promise<Scan[]>(resolve => { resolveInitial = resolve; });
        let calls = 0;
        mockList.mockImplementation(() => {
            calls += 1;
            return calls === 1
                ? initialRequest
                : Promise.resolve([scan('refreshed-v1', 'v1')]);
        });

        render(<ScanHistory projectId="project" variantIds={['v1']} />);
        expect(await screen.findByText('Loading scan history…')).toBeInTheDocument();
        TestEventSource.current.send('snapshot', { seq: 1, operations: [
            { op_id: 'scan:grype:v1', kind: 'scan', status: 'running' },
        ] });
        TestEventSource.current.send('operation', { op_id: 'scan:grype:v1', kind: 'scan', status: 'done' });

        expect(await screen.findByText('refreshed-v1 history')).toBeInTheDocument();
        expect(screen.queryByText('Loading scan history…')).not.toBeInTheDocument();

        await act(async () => resolveInitial([scan('stale-initial', 'v1')]));
        expect(screen.queryByText('stale-initial history')).not.toBeInTheDocument();
    });

    test('out-of-order variant responses cannot restore out-of-scope wizard choices', async () => {
        let resolveOldVariants!: (variants: Array<{id: string; name: string; project_id: string}>) => void;
        const oldVariants = new Promise<Array<{id: string; name: string; project_id: string}>>(
            resolve => { resolveOldVariants = resolve; }
        );
        let variantCalls = 0;
        mockVariantsList.mockImplementation(() => {
            variantCalls += 1;
            if (variantCalls === 1) return oldVariants;
            return Promise.resolve([
                {id: 'v1', name: 'V1', project_id: 'project'},
                {id: 'v2', name: 'V2', project_id: 'project'},
                {id: 'v3', name: 'V3', project_id: 'project'},
            ]);
        });
        mockList.mockResolvedValue([scan('current-v1', 'v1')]);

        const view = render(
            <ScanHistory projectId="project" variantIds={['v1', 'v2', 'v3']} />
        );
        view.rerender(
            <ScanHistory projectId="project" variantIds={['v1', 'v2']} />
        );
        await waitFor(() => expect(variantCalls).toBe(2));

        await act(async () => {
            resolveOldVariants([
                {id: 'v1', name: 'V1', project_id: 'project'},
                {id: 'v2', name: 'V2', project_id: 'project'},
                {id: 'v3', name: 'V3', project_id: 'project'},
            ]);
        });

        fireEvent.click(await screen.findByRole('button', {name: 'Run Scans'}));
        await waitFor(() => expect(screen.getByTestId('wizard-variants')).toHaveTextContent('V1,V2'));
        expect(screen.getByTestId('wizard-variants')).not.toHaveTextContent('V3');
    });

    test('scope change immediately disables and closes stale wizard choices', async () => {
        let resolveNarrowVariants!: (variants: Array<{id: string; name: string; project_id: string}>) => void;
        const narrowVariants = new Promise<Array<{id: string; name: string; project_id: string}>>(
            resolve => { resolveNarrowVariants = resolve; }
        );
        let variantCalls = 0;
        mockVariantsList.mockImplementation(() => {
            variantCalls += 1;
            if (variantCalls === 1) {
                return Promise.resolve([
                    {id: 'v1', name: 'V1', project_id: 'project'},
                    {id: 'v2', name: 'V2', project_id: 'project'},
                    {id: 'v3', name: 'V3', project_id: 'project'},
                ]);
            }
            return narrowVariants;
        });
        mockList.mockResolvedValue([scan('current-v1', 'v1')]);

        const view = render(
            <ScanHistory projectId="project" variantIds={['v1', 'v2', 'v3']} />
        );
        const runScans = await screen.findByRole('button', {name: 'Run Scans'});
        await waitFor(() => expect(runScans).toBeEnabled());
        fireEvent.click(runScans);
        expect(await screen.findByTestId('wizard-variants')).toHaveTextContent('V1,V2,V3');

        view.rerender(
            <ScanHistory projectId="project" variantIds={['v1', 'v2']} />
        );

        await waitFor(() => expect(screen.getByRole('button', {name: 'Run Scans'})).toBeDisabled());
        expect(screen.queryByTestId('wizard-variants')).not.toBeInTheDocument();

        await act(async () => {
            resolveNarrowVariants([
                {id: 'v1', name: 'V1', project_id: 'project'},
                {id: 'v2', name: 'V2', project_id: 'project'},
                {id: 'v3', name: 'V3', project_id: 'project'},
            ]);
        });

        await waitFor(() => expect(screen.getByRole('button', {name: 'Run Scans'})).toBeEnabled());
        fireEvent.click(screen.getByRole('button', {name: 'Run Scans'}));
        expect(await screen.findByTestId('wizard-variants')).toHaveTextContent('V1,V2');
        expect(screen.getByTestId('wizard-variants')).not.toHaveTextContent('V3');
    });

    test('browses and filters active scan result sections', async () => {
        mockList.mockResolvedValue([{...scan('scan-1', 'v1'), is_first: false}]);
        render(<ScanHistory projectId="project" variantIds={['v1']} />);

        fireEvent.click(await screen.findByRole('button', {name: 'View Scan Result'}));
        expect(await screen.findByText('Scan Result — Active Items')).toBeInTheDocument();
        expect(screen.getByText('openssl')).toBeInTheDocument();

        const resultModal = screen.getByTestId('scan-result-modal-backdrop');
        const resultFilter = resultModal.querySelector<HTMLInputElement>('input[type="text"]');
        expect(resultFilter).not.toBeNull();
        expect(resultFilter).toHaveAttribute('placeholder', 'Filter…');
        fireEvent.change(resultFilter!, {target: {value: 'missing'}});
        expect(screen.queryByText('openssl')).not.toBeInTheDocument();
        fireEvent.change(resultFilter!, {target: {value: ''}});
        fireEvent.click(screen.getByRole('button', {name: /Findings/}));
        expect(screen.getByText('CVE-2026-0001')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', {name: /Vulnerabilities/}));
        expect(screen.getByText('CVE-2026-0001')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', {name: /Assessments/}));
        expect(screen.getByText('Exploitable')).toBeInTheDocument();
        expect(screen.queryByText('Active assessments')).not.toBeInTheDocument();
        expect(resultModal.querySelectorAll('input[type="text"]')).toHaveLength(1);
        fireEvent.click(screen.getByRole('button', {name: 'Close modal'}));
        expect(screen.queryByText('Scan Result — Active Items')).not.toBeInTheDocument();
    });

    test('browses every SBOM diff section and filters detail tables', async () => {
        mockList.mockResolvedValue([{...scan('scan-1', 'v1'), is_first: false}]);
        render(<ScanHistory projectId="project" variantIds={['v1']} />);

        fireEvent.click(await screen.findByRole('button', {name: 'View Scan Diff'}));
        expect(await screen.findByTestId('scan-diff-modal-backdrop')).toBeInTheDocument();
        expect(screen.getByRole('heading', {name: 'Added packages 1'})).toBeInTheDocument();
        expect(screen.queryByRole('heading', {name: 'Removed packages 1'})).not.toBeInTheDocument();
        const packageGroups = screen.getByRole('group', {name: 'Package changes'});
        expect(within(packageGroups).getByRole('button', {name: 'Added 1'})).toHaveAttribute('aria-pressed', 'true');
        fireEvent.click(within(packageGroups).getByRole('button', {name: 'Upgraded 1'}));
        expect(within(packageGroups).getByRole('button', {name: 'Upgraded 1'})).toHaveAttribute('aria-pressed', 'true');
        expect(screen.getByRole('heading', {name: 'Upgraded packages 1'})).toBeInTheDocument();
        expect(screen.queryByRole('heading', {name: 'Added packages 1'})).not.toBeInTheDocument();

        fireEvent.click(screen.getByRole('button', {name: /Findings/}));
        // The sub-tab resets to the first non-empty group when the top tab changes.
        expect(screen.getByRole('heading', {name: 'Added findings 1'})).toBeInTheDocument();
        const findingGroups = screen.getByRole('group', {name: 'Finding changes'});
        fireEvent.click(within(findingGroups).getByRole('button', {name: 'Upgraded 1'}));
        expect(screen.getByRole('heading', {name: 'Findings on upgraded packages 1'})).toBeInTheDocument();
        const diffModal = screen.getByTestId('scan-diff-modal-backdrop');
        const filters = diffModal.querySelectorAll<HTMLInputElement>('input[type="text"]');
        expect(filters).toHaveLength(1);
        expect(filters[0]).toHaveAttribute('placeholder', 'Filter…');
        fireEvent.change(filters[0], {target: {value: 'does-not-match'}});
        fireEvent.change(filters[0], {target: {value: ''}});
        fireEvent.click(screen.getByRole('button', {name: /Vulnerabilities/}));
        fireEvent.click(within(screen.getByRole('group', {name: 'Vulnerability changes'})).getByRole('button', {name: 'Removed 1'}));
        expect(screen.getByRole('heading', {name: 'Removed vulnerabilities 1'})).toBeInTheDocument();
        expect(screen.queryByRole('heading', {name: 'New vulnerabilities 1'})).not.toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', {name: /Assessments/}));
        fireEvent.click(within(screen.getByRole('group', {name: 'Assessment changes'})).getByRole('button', {name: 'Removed 1'}));
        expect(screen.getByRole('heading', {name: 'Removed assessments 1'})).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', {name: 'Close modal'}));
        expect(screen.queryByTestId('scan-diff-modal-backdrop')).not.toBeInTheDocument();
    });

    test('shows SBOM assessment removals when no assessments remain active', async () => {
        mockList.mockResolvedValue([{
            ...scan('scan-1', 'v1'),
            is_first: false,
            assessments_added: 0,
            assessments_removed: 2,
            assessments_unchanged: 0,
            assessment_count: 0,
        }]);
        render(<ScanHistory projectId="project" variantIds={['v1']} />);

        const scanCard = (await screen.findByText('Import SBOM')).closest('.group\\/card') as HTMLElement;
        const assessmentRow = within(scanCard).getByText('Assessments').parentElement;
        expect(assessmentRow).toHaveTextContent('0 detected');
        expect(assessmentRow).toHaveTextContent('0 new');
        expect(assessmentRow).toHaveTextContent('2 no longer present');
        expect(assessmentRow).toHaveTextContent('0 still present');
    });

    test('lists only changed lines and says so when a scan found nothing new', async () => {
        mockList.mockResolvedValue([
            {...scan('sbom-scan', 'v1'), is_first: false, packages_added: 2, packages_unchanged: 5},
            {
                ...scan('quiet-tool', 'v1'), scan_type: 'tool', scan_source: 'osv', is_first: false,
                newly_detected_vulns: 0, newly_detected_findings: 0, newly_detected_assessments: 0,
            },
        ]);
        render(<ScanHistory projectId="project" variantIds={['v1']} />);

        const sbomCard = (await screen.findByText('Import SBOM')).closest('.group\\/card') as HTMLElement;
        expect(within(sbomCard).getByText('Packages').parentElement).toHaveTextContent('2 new');
        expect(within(sbomCard).queryByText('Vulnerability matches')).not.toBeInTheDocument();
        const toolCard = screen.getByText('OSV Scan').closest('.group\\/card') as HTMLElement;
        expect(within(toolCard).getByText('No new findings discovered.')).toBeInTheDocument();
    });

    test('renders tool scan and detail error branches', async () => {
        mockList.mockResolvedValue([{
            ...scan('tool-scan', 'v1'), scan_type: 'tool', scan_source: 'grype',
            is_first: true, newly_detected_findings: 1, newly_detected_vulns: 1,
        }]);
        mockGetGlobalResult.mockResolvedValueOnce(null);
        mockGetDiff.mockResolvedValueOnce({...richDiff, scan_type: 'tool'});
        render(<ScanHistory projectId="project" variantIds={['v1']} />);

        fireEvent.click(await screen.findByRole('button', {name: 'View Scan Result'}));
        expect(await screen.findByText('Failed to load scan result.')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', {name: 'Close modal'}));

        fireEvent.click(screen.getByRole('button', {name: 'View Scan Diff'}));
        expect(await screen.findByText('Tool scan diff details')).toBeInTheDocument();
        expect(screen.getByRole('heading', {name: 'All findings 1'})).toBeInTheDocument();
        expect(screen.queryByRole('group', {name: 'Finding changes'})).not.toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', {name: /New Discovered/}));
        expect(screen.getByRole('heading', {name: 'New findings discovered 1'})).toBeInTheDocument();
        fireEvent.click(within(screen.getByRole('group', {name: 'New discoveries'})).getByRole('button', {name: 'New vulnerabilities 1'}));
        expect(screen.getByRole('heading', {name: 'New vulnerabilities discovered 1'})).toBeInTheDocument();
        expect(screen.queryByRole('heading', {name: 'New findings discovered 1'})).not.toBeInTheDocument();
    });

    test('exercises simple timeline, wizard, description, delete, and import controls', async () => {
        mockList.mockResolvedValue([
            {...scan('scan-1', 'v1'), is_first: false, description: 'before'},
            {...scan('scan-2', 'v1'), is_first: false, scan_type: 'tool', scan_source: 'osv'},
            {...scan('scan-3', 'v1'), is_first: false, scan_type: 'tool', scan_source: 'nvd'},
            {...scan('scan-4', 'v1'), is_first: false, scan_type: 'tool', scan_source: 'scc'},
        ]);
        const {container} = render(<ScanHistory projectId="project" variantIds={['v1']} />);
        await screen.findByText('before');

        for (const title of [
            'Showing all scans', 'Grype scans visible', 'OSV scans visible',
            'NVD scans visible', 'sbom-cve-check scans visible',
        ]) fireEvent.click(screen.getByTitle(title));
        fireEvent.click(screen.getByTitle('Showing only scans with changes'));

        fireEvent.click(screen.getByRole('button', {name: 'Run Scans'}));
        for (const label of [
            'wizard-toggle-variant', 'wizard-toggle-scan', 'wizard-toggle-refresh',
            'wizard-toggle-invalid-refresh', 'wizard-custom-refresh', 'wizard-select-none',
            'wizard-select-all', 'wizard-include-kernel', 'wizard-include-native',
        ]) fireEvent.click(screen.getByText(label));
        fireEvent.click(screen.getByText('wizard-close'));
        fireEvent.click(screen.getByRole('button', {name: 'Run Scans'}));
        fireEvent.click(screen.getByText('wizard-close'));

        fireEvent.click(screen.getAllByTitle('Edit description')[0]);
        let descriptionInput = container.querySelector<HTMLInputElement>('input[placeholder="Add a description…"]');
        expect(descriptionInput).not.toBeNull();
        fireEvent.change(descriptionInput!, {target: {value: 'after'}});
        fireEvent.keyDown(descriptionInput!, {key: 'Escape'});
        fireEvent.click(screen.getAllByTitle('Edit description')[0]);
        descriptionInput = container.querySelector<HTMLInputElement>('input[placeholder="Add a description…"]');
        fireEvent.change(descriptionInput!, {target: {value: 'after'}});
        fireEvent.keyDown(descriptionInput!, {key: 'Enter'});
        await waitFor(() => expect(mockSetDescription).toHaveBeenCalledWith('scan-1', 'after'));

        fireEvent.click(screen.getAllByTitle('Delete scan')[0]);
        fireEvent.click(await screen.findByRole('button', {name: 'Cancel'}));
        fireEvent.click(screen.getAllByTitle('Delete scan')[0]);
        fireEvent.click(await screen.findByRole('button', {name: 'Yes, delete'}));
        await waitFor(() => expect(mockDeleteScan).toHaveBeenCalled());

        const importFile = new File(['{}'], 'scan.json', {type: 'application/json'});
        Object.defineProperty(importFile, 'text', {value: jest.fn().mockResolvedValue('{}')});
        fireEvent.change(screen.getByLabelText('Choose exported scan data'), {
            target: {files: [importFile]},
        });
        await waitFor(() => expect(mockImportExport).toHaveBeenCalled());
        expect(await screen.findByText(/Imported 1 scan diff/)).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', {name: 'Dismiss'}));
        expect(screen.queryByText(/Imported 1 scan diff/)).not.toBeInTheDocument();
    });

    test('exports per-scan results and all diffs and dismisses export menus', async () => {
        mockList.mockResolvedValue([{...scan('scan-1', 'v1'), is_first: false}]);
        const fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({
            ok: true,
            headers: new Headers({'Content-Disposition': 'attachment; filename="export.json"'}),
            json: async () => ({exported: true}),
        } as Response);
        render(<ScanHistory projectId="project" variantIds={['v1']} />);
        await screen.findByText('scan-1 history');

        const exportScan = screen.getByTitle('Export scan');
        fireEvent.click(exportScan);
        expect(screen.getByText('Export Diff')).toBeInTheDocument();
        fireEvent.mouseDown(document.body);
        expect(screen.queryByText('Export Diff')).not.toBeInTheDocument();

        fireEvent.click(exportScan);
        fireEvent.click(screen.getByText('Export Diff'));
        await waitFor(() => expect(mockDownloadJson).toHaveBeenCalledWith({exported: true}, 'export.json'));

        fireEvent.click(exportScan);
        fireEvent.click(screen.getByText('Export Scan Result'));
        await waitFor(() => expect(fetchSpy).toHaveBeenCalledWith(
            expect.stringContaining('/api/scans/scan-1/export-result'),
            expect.objectContaining({mode: 'cors'}),
        ));

        fireEvent.click(screen.getByTitle('Export all scan diffs'));
        await waitFor(() => expect(fetchSpy).toHaveBeenCalledWith(
            expect.stringContaining('/api/scans/export?type=diff&project_id=project'),
            expect.objectContaining({mode: 'cors'}),
        ));
        fetchSpy.mockRestore();
    });

    describe('scan runs', () => {
        const run = {
            id: 'q-run', scan_ids: ['grype-step', 'nvd-step'], sources: ['grype', 'nvd'],
            vuln_count: 21, finding_count: 22, assessment_count: 23,
            newly_detected_vulns: 17, newly_detected_findings: 18, newly_detected_assessments: 19,
        };
        const step = (id: string, source: string, overrides: Partial<Scan> = {}): Scan => ({
            ...scan(id, 'v1'), scan_type: 'tool', scan_source: source, is_first: false,
            run_id: 'q-run', run, newly_detected_vulns: 0, ...overrides,
        } as Scan);
        const history = (): Scan[] => [
            {...scan('sbom-scan', 'v1'), is_first: true},
            step('grype-step', 'grype', {timestamp: '2026-09-17T01:00:00Z', newly_detected_vulns: 3}),
            step('nvd-step', 'nvd', {timestamp: '2026-09-17T01:05:00Z', global_vuln_count: 99}),
            {
                ...scan('osv-solo', 'v1'), scan_type: 'tool', scan_source: 'osv', is_first: false,
                run_id: 'q-solo', run: null, newly_detected_vulns: 1,
            } as Scan,
        ];

        test('opens one source-attributed diff for a grouped run', async () => {
            mockList.mockResolvedValue(history());
            const assessmentFor = (assessmentId: string, packageId: string, packageName: string) => ({
                ...assessment,
                assessment_id: assessmentId,
                targets: [{
                    variant_id: 'v1', finding_id: `finding-${packageId}`, package_id: packageId,
                    package_name: packageName, package_version: '1.0', package_supplier: '',
                }],
            });
            const firstTargetAssessment = assessmentFor('assessment-one', 'pkg-1', 'openssl');
            const secondTargetAssessment = assessmentFor('assessment-two', 'pkg-2', 'zlib');
            mockGetDiff
                .mockResolvedValueOnce({
                    ...richDiff,
                    newly_detected_assessments_list: [firstTargetAssessment, secondTargetAssessment],
                    all_findings: [finding], all_vulns: ['CVE-2026-0001'],
                })
                .mockResolvedValueOnce({
                    ...richDiff,
                    newly_detected_findings_list: [],
                    newly_detected_vulns_list: [],
                    newly_detected_assessments_list: [firstTargetAssessment],
                    all_findings: [finding],
                    all_vulns: ['CVE-2026-0001'],
                });
            render(<ScanHistory projectId="project" variantIds={['v1']} />);

            expect(await screen.findByText(/Scan run · 2 scanners/)).toBeInTheDocument();
            expect(screen.getAllByText(/Scan run · /)).toHaveLength(1);
            const runCard = screen.getByText(/Scan run · 2 scanners/).closest('.group\\/card') as HTMLElement;
            expect(within(runCard).getByText('Grype Scan')).toBeInTheDocument();
            expect(within(runCard).getByText('NVD CPE Scan')).toBeInTheDocument();
            const actionButtons = within(runCard).getAllByRole('button').filter(button =>
                ['View Scan Result', 'View Scan Diff'].includes(button.textContent?.trim() ?? '')
            );
            expect(actionButtons).toHaveLength(2);
            actionButtons.forEach(button => expect(button).toHaveClass('h-9'));
            expect(within(runCard).getByRole('button', {name: 'View Scan Result'})).toHaveClass('bg-cyan-800');
            expect(within(runCard).getByText('Changes since previous scan').parentElement)
                .toContainElement(within(runCard).getByRole('button', {name: 'View Scan Diff'}));
            expect(screen.getByText('OSV Scan')).toBeInTheDocument();
            // Grouped steps are only shown inside the run card, never as their own cards.
            expect(screen.getAllByText('Grype Scan')).toHaveLength(1);
            expect(screen.getAllByText('NVD CPE Scan')).toHaveLength(1);
            ['99', '21', '17', '22', '18', '23', '19'].forEach(count =>
                expect(screen.getByText(count)).toBeInTheDocument());
            fireEvent.click(within(runCard).getByRole('button', {name: 'View Scan Diff'}));
            const runDiffModal = await screen.findByTestId('scan-run-diff-modal-backdrop');
            expect(within(runDiffModal).getByRole('heading', {name: 'Scan diff details'})).toBeInTheDocument();
            await waitFor(() => expect(mockGetDiff).toHaveBeenCalledWith('grype-step'));
            expect(mockGetDiff).toHaveBeenCalledWith('nvd-step');
            expect(screen.getByRole('columnheader', {name: 'Source'})).toBeInTheDocument();
            expect(screen.getAllByText('Grype, NVD CPE')).toHaveLength(1);
            fireEvent.click(within(runDiffModal).getByRole('button', {name: /Assessments/}));
            expect(within(runDiffModal).getByText('openssl@1.0')).toBeInTheDocument();
            expect(within(runDiffModal).getByText('zlib@1.0')).toBeInTheDocument();
            const assessmentRows = within(runDiffModal).getAllByRole('row');
            expect(assessmentRows).toHaveLength(3);
            expect(within(assessmentRows[1]).getByText('Grype, NVD CPE')).toBeInTheDocument();
            expect(within(assessmentRows[2]).getByText('Grype')).toBeInTheDocument();
            fireEvent.click(await screen.findByRole('button', {name: 'Close modal'}));

            fireEvent.click(within(runCard).getByRole('button', {name: 'View Scan Result'}));
            await waitFor(() => expect(mockGetGlobalResult).toHaveBeenCalledWith('nvd-step'));
        });

        test('keeps removal-only runs visible and saves one note across scanner steps', async () => {
            mockList.mockResolvedValue(history().map(entry => {
                const unchangedRun = entry.run ? {...entry, run: {
                    ...entry.run, newly_detected_vulns: 0,
                    newly_detected_findings: 0, newly_detected_assessments: 0,
                }} : entry;
                if (entry.id === 'grype-step') return {
                    ...unchangedRun, description: 'Grype note', newly_detected_vulns: 0,
                    vulns_removed: 2, findings_removed: 4,
                };
                if (entry.id === 'nvd-step') return {...unchangedRun, description: 'NVD note'};
                return unchangedRun;
            }));
            render(<ScanHistory projectId="project" variantIds={['v1']} />);

            const runCard = (await screen.findByText(/Scan run · 2 scanners/)).closest('.group\\/card') as HTMLElement;
            fireEvent.click(screen.getByTitle('Showing all scans'));
            expect(runCard).toBeInTheDocument();
            expect(within(runCard).getByText('Grype note')).toBeInTheDocument();
            expect(within(runCard).getByText('Scan note')).toBeInTheDocument();
            expect(within(runCard).queryByText('NVD note')).not.toBeInTheDocument();
            fireEvent.click(within(runCard).getByTitle('Edit scan run note'));
            fireEvent.change(within(runCard).getByPlaceholderText('Add a description…'), {
                target: {value: 'NVD updated'},
            });
            fireEvent.click(within(runCard).getByTitle('Save scan note'));
            await waitFor(() => expect(within(runCard).getByText('NVD updated')).toBeInTheDocument());
            expect(mockSetDescription).toHaveBeenCalledWith('grype-step', 'NVD updated');
            expect(mockSetDescription).toHaveBeenCalledWith('nvd-step', 'NVD updated');
        });

        test('keeps a run while one of its scanners is visible', async () => {
            mockList.mockResolvedValue(history());
            render(<ScanHistory projectId="project" variantIds={['v1']} />);
            await screen.findByText(/Scan run · 2 scanners/);

            fireEvent.click(screen.getByTitle('Grype scans visible'));
            const runCard = screen.getByText(/Scan run · 2 scanners/).closest('.group\\/card') as HTMLElement;
            expect(runCard).toBeInTheDocument();

            fireEvent.click(screen.getByTitle('NVD scans visible'));
            expect(screen.queryByText(/Scan run · /)).not.toBeInTheDocument();
        });

        test('hide vulnerability scan filter hides scanners but preserves SBOM imports', async () => {
            mockList.mockResolvedValue(history());
            render(<ScanHistory projectId="project" variantIds={['v1']} />);
            await screen.findByText(/Scan run · 2 scanners/);

            const hideScans = screen.getByRole('button', {name: /Hide Vulnerability Scan/});
            fireEvent.click(hideScans);

            expect(hideScans).toHaveAttribute('aria-pressed', 'true');
            expect(screen.getByText('Import SBOM')).toBeInTheDocument();
            expect(screen.queryByText(/Scan run · /)).not.toBeInTheDocument();
            expect(screen.queryByText('OSV Scan')).not.toBeInTheDocument();

            fireEvent.click(hideScans);
            expect(screen.getByText(/Scan run · 2 scanners/)).toBeInTheDocument();
        });

        test('hides a run without changes only when every step is empty', async () => {
            const quiet = history().map(entry => entry.run ? {...entry, newly_detected_vulns: 0} : entry);
            mockList.mockResolvedValue(quiet);
            render(<ScanHistory projectId="project" variantIds={['v1']} />);
            await screen.findByText(/Scan run · 2 scanners/);

            fireEvent.click(screen.getByTitle('Showing all scans'));

            expect(screen.queryByText(/Scan run · /)).not.toBeInTheDocument();
            expect(screen.getByText('OSV Scan')).toBeInTheDocument();
        });

        test('hide empty scans hides first-source detections that add nothing new', async () => {
            const duplicateOnly = history().map(entry => entry.scan_type === 'tool'
                ? {...entry, is_first: true, newly_detected_findings: 0, newly_detected_vulns: 0, newly_detected_assessments: 0}
                : entry);
            mockList.mockResolvedValue(duplicateOnly);
            render(<ScanHistory projectId="project" variantIds={['v1']} />);
            await screen.findByText(/Scan run · 2 scanners/);

            fireEvent.click(screen.getByTitle('Showing all scans'));

            expect(screen.queryByText(/Scan run · /)).not.toBeInTheDocument();
            expect(screen.queryByText('OSV Scan')).not.toBeInTheDocument();
            expect(screen.getByText('Import SBOM')).toBeInTheDocument();
        });

        test('ignores changes from hidden scanners when hiding empty runs', async () => {
            mockList.mockResolvedValue(history());
            render(<ScanHistory projectId="project" variantIds={['v1']} />);
            await screen.findByText(/Scan run · 2 scanners/);

            fireEvent.click(screen.getByTitle('Showing all scans'));
            expect(screen.getByText(/Scan run · 2 scanners/)).toBeInTheDocument();

            fireEvent.click(screen.getByTitle('Grype scans visible'));
            expect(screen.queryByText(/Scan run · /)).not.toBeInTheDocument();
        });

        test('deletes every scan of a run after confirmation', async () => {
            mockList.mockResolvedValue(history());
            const onScanComplete = jest.fn();
            render(<ScanHistory projectId="project" variantIds={['v1']} onScanComplete={onScanComplete} />);
            await screen.findByText(/Scan run · 2 scanners/);

            fireEvent.click(screen.getByTitle('Delete scan run'));
            expect(await screen.findByText('Delete Scan Run')).toBeInTheDocument();
            expect(screen.getByText(/Its 2 scans/)).toBeInTheDocument();
            fireEvent.click(screen.getByRole('button', {name: 'Yes, delete'}));

            await waitFor(() => expect(onScanComplete).toHaveBeenCalled());
            expect(mockDeleteScan.mock.calls.map(([scanId]) => scanId)).toEqual(['grype-step', 'nvd-step']);
            await waitFor(() => expect(screen.queryByText('Delete Scan Run')).not.toBeInTheDocument());
        });

        test('retries only the scans a failed run deletion left behind', async () => {
            mockList.mockResolvedValue(history());
            mockDeleteScan.mockResolvedValueOnce({ok: true}).mockResolvedValueOnce({ok: false, error: 'locked'});
            const onScanComplete = jest.fn();
            render(<ScanHistory projectId="project" variantIds={['v1']} onScanComplete={onScanComplete} />);
            await screen.findByText(/Scan run · 2 scanners/);

            fireEvent.click(screen.getByTitle('Delete scan run'));
            fireEvent.click(await screen.findByRole('button', {name: 'Yes, delete'}));

            await waitFor(() => expect(onScanComplete).toHaveBeenCalled());
            expect(await screen.findByText(/Deletion failed \(locked\); 1 of 2 scans deleted\./)).toBeInTheDocument();
            expect(screen.getByText('Delete Scan')).toBeInTheDocument();

            fireEvent.click(screen.getByRole('button', {name: 'Yes, delete'}));
            await waitFor(() => expect(screen.queryByText('Delete Scan')).not.toBeInTheDocument());
            expect(mockDeleteScan.mock.calls.map(([scanId]) => scanId)).toEqual(['grype-step', 'nvd-step', 'nvd-step']);
        });

        test('reports a run deletion whose request never reached the server', async () => {
            mockList.mockResolvedValue(history());
            mockDeleteScan.mockRejectedValueOnce(new TypeError('Failed to fetch'));
            const onScanComplete = jest.fn();
            render(<ScanHistory projectId="project" variantIds={['v1']} onScanComplete={onScanComplete} />);
            await screen.findByText(/Scan run · 2 scanners/);

            fireEvent.click(screen.getByTitle('Delete scan run'));
            fireEvent.click(await screen.findByRole('button', {name: 'Yes, delete'}));

            expect(await screen.findByText(/Deletion failed \(request failed\); 0 of 2 scans deleted\./)).toBeInTheDocument();
            expect(screen.getByText('Delete Scan Run')).toBeInTheDocument();
            expect(onScanComplete).not.toHaveBeenCalled();

            fireEvent.click(screen.getByRole('button', {name: 'Cancel'}));
            fireEvent.click(screen.getByTitle('Delete scan run'));
            expect(await screen.findByText(/^Are you sure you want to delete this scan run\?/)).toBeInTheDocument();
        });

        test('exports the run result and each scanner diff', async () => {
            mockList.mockResolvedValue(history());
            const fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({
                ok: true,
                headers: new Headers(),
                json: async () => ({exported: true}),
            } as Response);
            render(<ScanHistory projectId="project" variantIds={['v1']} />);
            await screen.findByText(/Scan run · 2 scanners/);

            fireEvent.click(screen.getByTitle('Export scan run'));
            fireEvent.click(screen.getByText('Export Grype Diff'));
            await waitFor(() => expect(fetchSpy).toHaveBeenCalledWith(
                expect.stringContaining('/api/scans/grype-step/export-diff'),
                expect.objectContaining({mode: 'cors'}),
            ));
            await waitFor(() => expect(screen.queryByText('Exporting…')).not.toBeInTheDocument());

            fireEvent.click(screen.getByTitle('Export scan run'));
            fireEvent.click(screen.getByText('Export Scan Result'));
            await waitFor(() => expect(fetchSpy).toHaveBeenCalledWith(
                expect.stringContaining('/api/scans/nvd-step/export-result'),
                expect.objectContaining({mode: 'cors'}),
            ));
            fetchSpy.mockRestore();
        });
    });
});
