import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import type { ComponentProps } from 'react';
import { MemoryRouter, Link, Routes, Route, useLocation } from 'react-router-dom';

import Explorer from '../../src/pages/Explorer';
import { ROUTES } from '../../src/routes';
import type { TabKey } from '../../src/routes';
import Config from '../../src/handlers/config';
import Projects from '../../src/handlers/project';
import Variants from '../../src/handlers/variant';
import Packages, { type Package } from '../../src/handlers/packages';
import Vulnerabilities, { type Vulnerability } from '../../src/handlers/vulnerabilities';
import Assessments from '../../src/handlers/assessments';
import { __reset, __setEventSourceFactory } from '../../src/handlers/operationStore';
import type { Operation } from '../../src/types/operation';
import { UnsavedGuardProvider, useUnsavedGuard } from '../../src/hooks/useUnsavedGuard';
import RefreshRuns from '../../src/handlers/refreshRuns';
import type { RefreshRunMetadata } from '../../src/handlers/refreshRuns';
import Operations from '../../src/handlers/operations';
import VulnerabilityHistory from '../../src/handlers/vulnerabilityHistory';
import Iso8601Duration from '../../src/handlers/iso8601duration';
import { AGENT_WRITE_EVENT } from '../../src/types/agent';
import NavigationBar from '../../src/components/NavigationBar';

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

jest.mock('../../src/handlers/config', () => ({
    __esModule: true,
    default: {
        get: jest.fn(),
        getFrontendScope: jest.fn(),
        clearFrontendScope: jest.fn(),
        setFrontendScope: jest.fn(),
        isFrontendScopeAvailable: jest.fn((scope, projectIds, variantIds) =>
            projectIds.includes(scope.project_id) && scope.variant_ids.every((variantId: string) => variantIds.includes(variantId)),
        ),
    },
}));

jest.mock('../../src/handlers/project', () => ({
    __esModule: true,
    default: { list: jest.fn() },
}));

jest.mock('../../src/handlers/variant', () => ({
    __esModule: true,
    default: { list: jest.fn(), listAll: jest.fn() },
}));


jest.mock('../../src/handlers/packages', () => ({
    __esModule: true,
    default: {
        list: jest.fn(),
        enrich_with_vulns: jest.fn(() => []),
    },
}));

jest.mock('../../src/handlers/vulnerabilities', () => ({
    __esModule: true,
    default: {
        list: jest.fn(),
        enrich_with_assessments: jest.fn(() => []),
        matchCondition: jest.fn(),
        calculate_cvss_from_vector: jest.fn(() => ({ score: 7.5 })),
        append_assessment: jest.fn((vulnerabilities) => vulnerabilities),
        append_cvss: jest.fn((vulnerabilities) => vulnerabilities),
    },
}));

jest.mock('../../src/handlers/assessments', () => ({
    __esModule: true,
    default: { list: jest.fn() },
    removeDuplicateAssessments: jest.fn((lists: unknown[][]) => lists.flat()),
    STATUS_VEX_TO_GRAPH: {},
}));

jest.mock('../../src/handlers/refreshRuns', () => ({
    __esModule: true,
    default: {
        latest: jest.fn(() => Promise.resolve(null)),
        detail: jest.fn(() => Promise.resolve(null)),
        metadata: jest.fn(() => Promise.resolve(null)),
        list: jest.fn(() => Promise.resolve({ runs: [], total: 0, limit: 20, offset: 0 })),
    },
}));

jest.mock('../../src/components/NavigationBar', () => ({
    __esModule: true,
    default: jest.fn(({ defaultProject, defaultScope, onApply, onOpenOperationQueue, trackedScanCount, finishedScanCount, activeScanCount }: ComponentProps<typeof NavigationBar>) => (
        <div>
            <button onClick={() => { void Promise.resolve(onApply('p2', 'v9', '', '', [], '', false, false)).then(result => {
                document.body.dataset.applyResult = String(result);
            }); }}>apply other scope</button>
            <button onClick={() => { void onApply('p2', 'v9', 'v10', 'difference', [], '', false, false); }}>apply compare scope</button>
            <span data-testid="default-project">{defaultProject?.id ?? ''}</span>
            <span data-testid="frontend-scope">{defaultScope?.project_id ?? ''}</span>
            <span data-testid="operation-counts">{`${finishedScanCount}/${trackedScanCount}/${activeScanCount}`}</span>
            {(['metrics', 'packages', 'vulnerabilities', 'scans', 'refresh', 'review', 'exports', 'ai', 'settings'] as TabKey[]).map(tab => (
                <Link key={tab} to={ROUTES[tab]}>{tab}</Link>
            ))}
            <button onClick={onOpenOperationQueue}>progress</button>
        </div>
    )),
}));

jest.mock('../../src/components/MessageBanner', () => ({
    __esModule: true,
    default: ({ message, isVisible }: { message: string; isVisible: boolean }) =>
        isVisible ? <div role="alert">{message}</div> : null,
}));

jest.mock('../../src/components/VersionDisplay', () => ({ __esModule: true, default: () => null }));
jest.mock('../../src/components/OperationQueueModal', () => ({
    __esModule: true,
    default: ({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) => isOpen ? <button onClick={onClose}>close progress</button> : null,
}));
jest.mock('../../src/pages/Metrics', () => ({
    __esModule: true,
    default: ({ goToVulnsTabWithFilter, includeOutdated }: {
        goToVulnsTabWithFilter: (type: 'Severity', value: string) => void; includeOutdated: boolean;
    }) => (
        <div>
            <span data-testid="metrics-evidence-mode">{includeOutdated ? 'historical' : 'current'}</span>
            <button onClick={() => goToVulnsTabWithFilter('Severity', 'high')}>filter vulnerabilities</button>
        </div>
    ),
}));
jest.mock('../../src/pages/TablePackages', () => ({
    __esModule: true,
    default: ({ onShowVulns, includeOutdated }: {
        onShowVulns: (packageId: string, condition?: string, packageVariantIds?: string[]) => void; includeOutdated: boolean;
    }) => (
        <div>
            <span data-testid="package-evidence-mode">{includeOutdated ? 'historical' : 'current'}</span>
            <button onClick={() => onShowVulns('pkg-1')}>show package vulnerabilities</button>
            <button onClick={() => onShowVulns('pkg-1', 'cvss >= 7')}>show package matches</button>
            <button onClick={() => onShowVulns('pkg-1', undefined, ['v10'])}>show variant package</button>
        </div>
    ),
}));
// The real table writes the filter props it sees on mount into persisted
// (localStorage-backed) selections, so what matters is the filter present on
// the *first* render of each mount, not only the latest props. `mountFilters`
// records that, letting tests assert a stale filter is never applied.
const mockSaveAssessment = jest.fn<Promise<{ id: string }>, []>();
jest.mock('../../src/pages/TableVulnerabilities', () => {
    const { useEffect } = jest.requireActual<typeof import('react')>('react');
    const mountFilters: Array<{ label?: string; value?: string }> = [];
    return {
        __esModule: true,
        mountFilters,
        default: ({ appendAssessment, appendCVSS, patchVuln, filterLabel, filterValue, filterVulnerabilityIds, vulnerabilities, includeOutdated }: {
            appendAssessment: (assessment: { id: string }) => void;
            appendCVSS: (id: string, vector: string) => void;
            patchVuln: (id: string, vulnerability: { id: string }) => void;
            filterLabel?: string;
            filterValue?: string;
            filterVulnerabilityIds?: string[];
            vulnerabilities: Array<{ id: string }>;
            includeOutdated: boolean;
        }) => {
            useEffect(() => {
                mountFilters.push({ label: filterLabel, value: filterValue });
                // eslint-disable-next-line react-hooks/exhaustive-deps
            }, []);
            return <div>
                <span data-testid="vuln-filter-label">{filterLabel ?? ''}</span>
                <span data-testid="vuln-filter-value">{filterValue ?? ''}</span>
                <span data-testid="drilled-finding-ids">{filterVulnerabilityIds?.join(',')}</span>
                <span data-testid="vulnerability-ids">{vulnerabilities.map(v => v.id).join(',')}</span>
                <span data-testid="vulnerability-evidence-mode">{includeOutdated ? 'historical' : 'current'}</span>
                <button onClick={() => appendAssessment({ id: 'assessment-1' })}>append assessment</button>
                <button onClick={() => void mockSaveAssessment().then(appendAssessment)}>save assessment</button>
                <button onClick={() => void mockSaveAssessment().then(row => patchVuln(row.id, row))}>save full row</button>
                <button onClick={() => appendCVSS('CVE-1', 'CVSS:3.1/test')}>append cvss</button>
                <button onClick={() => patchVuln('CVE-1', { id: 'CVE-1' })}>patch vulnerability</button>
            </div>;
        },
    };
});

const { mountFilters } = jest.requireMock<{ mountFilters: Array<{ label?: string; value?: string }> }>(
    '../../src/pages/TableVulnerabilities',
);
jest.mock('../../src/pages/ScanHistory', () => ({
    __esModule: true,
    default: ({ onScanComplete, variantIds }: { onScanComplete: () => void; variantIds?: string[] }) => <div>
        <span data-testid="scan-history-variant-ids">{variantIds?.join(',') ?? ''}</span>
        <button onClick={onScanComplete}>scan complete</button>
    </div>,
}));
jest.mock('../../src/pages/Review', () => ({
    __esModule: true,
    default: ({ onAssessmentChanged }: { onAssessmentChanged: (mutation: { type: 'delete'; vulnId: string; ids: string[] }) => void }) => (
        <button onClick={() => onAssessmentChanged({ type: 'delete', vulnId: 'CVE-1', ids: [] })}>assessment changed</button>
    ),
}));
jest.mock('../../src/pages/Settings', () => {
    const { useLocation } = jest.requireActual<typeof import('react-router-dom')>('react-router-dom');
    function MockSettings({ onDataChanged, onLoadingMessage, projectId }: {
        onDataChanged: (message: string) => void;
        onLoadingMessage: (message: string) => void;
        projectId?: string;
    }) {
        const location = useLocation();
        return <div>
        <span data-testid="settings-path">{location.pathname}</span>
        <span data-testid="settings-state">{JSON.stringify(location.state)}</span>
        <span data-testid="settings-project-id">{projectId}</span>
        <button onClick={() => onDataChanged('Saving')}>settings changed</button>
        <button onClick={() => onLoadingMessage('Loading settings')}>settings loading</button>
        <button onClick={() => onLoadingMessage('')}>settings loaded</button>
    </div>;
    }
    return { __esModule: true, default: MockSettings };
});
jest.mock('../../src/pages/Transfer', () => ({ __esModule: true, default: () => null }));
jest.mock('../../src/pages/Exports', () => ({ __esModule: true, default: () => <div>exports page</div> }));
jest.mock('../../src/pages/AIContext', () => {
    const { useUnsavedGuard: useGuard } = jest.requireActual<typeof import('../../src/hooks/useUnsavedGuard')>(
        '../../src/hooks/useUnsavedGuard',
    );
    function MockAIContext({ scope }: { scope: { projectId?: string; variantIds?: string[] } }) {
        const { registerGuard } = useGuard();
        return <div>
            ai context page
            <span data-testid="ai-scope">{JSON.stringify(scope)}</span>
            <button onClick={() => registerGuard({ label: 'Variant 1', save: async () => true })}>make dirty</button>
        </div>;
    }
    return { __esModule: true, default: MockAIContext };
});
const { default: RealNavigationBar } = jest.requireActual<typeof import('../../src/components/NavigationBar')>(
    '../../src/components/NavigationBar',
);
const mockNavigationBar = jest.mocked(NavigationBar);
const originalNavigationMock = mockNavigationBar.getMockImplementation()!;

function renderExplorerWithSelector(path: string) {
    mockNavigationBar.mockImplementation(props => <RealNavigationBar {...props} />);
    return render(<MemoryRouter initialEntries={[path]}><UnsavedGuardProvider><Explorer /></UnsavedGuardProvider></MemoryRouter>);
}

function openScopeSelector(name = 'Default Project') {
    fireEvent.click(screen.getByRole('button', { name: new RegExp(`^Project: ${name},`) }));
}

function evidenceButton(name: 'Current' | 'Ever observed') {
    return within(screen.getByRole('group', { name: 'Evidence mode' })).getByRole('button', { name });
}

async function applySelection() {
    const apply = screen.getByRole('button', { name: 'Apply' });
    await waitFor(() => expect(apply).toBeEnabled());
    fireEvent.click(apply);
    await waitFor(() => expect(apply).not.toBeInTheDocument());
}

const mockConfigGet = Config.get as jest.MockedFunction<typeof Config.get>;
const mockGetFrontendScope = Config.getFrontendScope as jest.MockedFunction<typeof Config.getFrontendScope>;
const mockClearFrontendScope = Config.clearFrontendScope as jest.MockedFunction<typeof Config.clearFrontendScope>;
const mockProjectsList = Projects.list as jest.MockedFunction<typeof Projects.list>;
const mockVariantsList = Variants.list as jest.MockedFunction<typeof Variants.list>;
const mockVariantsListAll = Variants.listAll as jest.MockedFunction<typeof Variants.listAll>;
const mockPackagesList = Packages.list as jest.MockedFunction<typeof Packages.list>;
const mockVulnerabilitiesList = Vulnerabilities.list as jest.MockedFunction<typeof Vulnerabilities.list>;
const mockAssessmentsList = Assessments.list as jest.MockedFunction<typeof Assessments.list>;

const SERVER_CONFIG = {
    project: { id: 'default-project', name: 'Default Project' },
    variant: { id: 'default-variant', name: 'Default Variant' },
    product_name: '',
    author_name: 'vulnscout',
    client_name: '',
    contact_email: '',
    grype_memlimit: '',
};
const defaultVariants = [{ id: 'default-variant', name: 'Default Variant', project_id: 'default-project' }];

const savedScope = (projectId: string, variantIds: string[]) => ({
    project_id: projectId,
    mode: 'select' as const,
    variant_ids: variantIds,
    compare_base_id: '',
    compare_operation: 'difference' as const,
    compare_variant_id: '',
});

const refreshOperation = (source: 'epss' | 'euvd', status: Operation['status'], queueId = 'refresh-batch'): Operation => ({
    op_id: `refresh:${source}`, kind: 'refresh', source, label: source,
    lane: 'pipeline', scope: null, status, queue_id: queueId,
    position: source === 'epss' ? 1 : 2, options: {}, cancellable: true,
    progress: { current: 0, total: 2, message: status },
    logs: [], error: null, result: null,
    created_at: '2026-10-30T12:00:00Z', started_at: '2026-10-30T12:00:00Z', finished_at: null,
});

describe('Explorer saved-scope validation', () => {
    let restoreStream: () => void;
    beforeEach(() => {
        restoreStream = __setEventSourceFactory(() => new TestEventSource() as unknown as EventSource);
        mockConfigGet.mockResolvedValue(SERVER_CONFIG);
        mockPackagesList.mockResolvedValue([]);
        mockVulnerabilitiesList.mockResolvedValue([]);
        mockAssessmentsList.mockResolvedValue([]);
        mockVariantsListAll.mockResolvedValue([]);
    });

    afterEach(() => {
        mockNavigationBar.mockImplementation(originalNavigationMock);
        __reset();
        restoreStream();
        jest.restoreAllMocks();
        jest.clearAllMocks();
        mountFilters.length = 0;
    });

    test('shows and opens server operations from an SSE snapshot in a fresh tab', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'default-project', name: 'Default Project' }]);
        mockVariantsListAll.mockResolvedValue([{ id: 'default-variant', project_id: 'default-project', name: 'Default Variant' }]);
        render(<Explorer />, { wrapper: MemoryRouter });
        expect(screen.getByTestId('operation-counts')).toHaveTextContent('0/0/0');

        TestEventSource.current.send('snapshot', { seq: 1, operations: [
            { op_id: 'scan:grype:v1', kind: 'scan', status: 'queued' },
            { op_id: 'refresh:nvd', kind: 'refresh', status: 'done' },
        ] as Operation[] });

        expect(screen.getByTestId('operation-counts')).toHaveTextContent('1/2/1');
        expect(screen.getByRole('button', { name: 'close progress' })).toBeInTheDocument();
    });

    test('counts every step of one batch as a single queue entry', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'default-project', name: 'Default Project' }]);
        mockVariantsListAll.mockResolvedValue([{ id: 'default-variant', project_id: 'default-project', name: 'Default Variant' }]);
        render(<Explorer />, { wrapper: MemoryRouter });

        TestEventSource.current.send('snapshot', { seq: 1, operations: [
            { op_id: 'scan:grype:v1', kind: 'scan', status: 'done', queue_id: 'q-1' },
            { op_id: 'scan:nvd:v1', kind: 'scan', status: 'running', queue_id: 'q-1' },
            { op_id: 'refresh:epss', kind: 'refresh', status: 'queued', queue_id: 'q-1' },
            { op_id: 'upload:1', kind: 'upload', status: 'done', queue_id: null },
        ] as Operation[] });

        expect(screen.getByTestId('operation-counts')).toHaveTextContent('1/2/1');
    });

    test('clears a stale project scope and silently falls back to the default scope', async () => {
        mockGetFrontendScope.mockReturnValue(savedScope('deleted-project', ['old-variant']));
        mockProjectsList.mockResolvedValue([{ id: 'other-project', name: 'Other Project' }]);

        render(<Explorer />, { wrapper: MemoryRouter });

        await waitFor(() => {
            expect(mockClearFrontendScope).toHaveBeenCalledTimes(1);
            expect(screen.getByTestId('default-project')).toHaveTextContent('default-project');
            expect(screen.getByTestId('frontend-scope')).toBeEmptyDOMElement();
        });
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    }, 15_000);

    test('clears a scope whose saved variant is no longer available', async () => {
        mockGetFrontendScope.mockReturnValue(savedScope('existing-project', ['deleted-variant']));
        mockProjectsList.mockResolvedValue([{ id: 'existing-project', name: 'Existing Project' }]);
        mockVariantsList.mockResolvedValue([{ id: 'current-variant', name: 'Current Variant', project_id: 'existing-project' }]);

        render(<Explorer />, { wrapper: MemoryRouter });

        await waitFor(() => {
            expect(mockClearFrontendScope).toHaveBeenCalledTimes(1);
            expect(screen.getByTestId('frontend-scope')).toBeEmptyDOMElement();
        });
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });

    test('keeps a saved scope when an empty projects response cannot confirm its absence', async () => {
        const scope = savedScope('saved-project', ['saved-variant']);
        mockGetFrontendScope.mockReturnValue(scope);
        mockProjectsList.mockResolvedValue([]);

        render(<Explorer />, { wrapper: MemoryRouter });

        await waitFor(() => {
            expect(screen.getByTestId('default-project')).toHaveTextContent('default-project');
            expect(screen.getByTestId('frontend-scope')).toHaveTextContent('saved-project');
        });
        expect(mockClearFrontendScope).not.toHaveBeenCalled();
        expect(mockVariantsList).not.toHaveBeenCalled();
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });

    test('uses the server default when scope validation fails', async () => {
        mockGetFrontendScope.mockReturnValue(savedScope('saved-project', ['saved-variant']));
        mockProjectsList.mockRejectedValue(new Error('Temporary network failure'));

        render(<Explorer />, { wrapper: MemoryRouter });

        await waitFor(() => {
            expect(screen.getByTestId('default-project')).toHaveTextContent('default-project');
            expect(screen.getByTestId('frontend-scope')).toBeEmptyDOMElement();
            expect(mockPackagesList).toHaveBeenCalledWith('default-variant', undefined, undefined, undefined, undefined, undefined, false, expect.any(AbortSignal));
        });
        expect(mockClearFrontendScope).not.toHaveBeenCalled();
    });

    test('reloads data after an operation started by another tab finishes', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockVulnerabilitiesList).toHaveBeenCalled());
        const initialCalls = mockVulnerabilitiesList.mock.calls.length;
        TestEventSource.current.send('snapshot', { seq: 1, operations: [
            { op_id: 'scan:grype:variant-1', kind: 'scan', status: 'running' },
        ] });
        TestEventSource.current.send('operation', {
            op_id: 'scan:grype:variant-1', kind: 'scan', status: 'done',
        });
        await waitFor(() => expect(mockVulnerabilitiesList.mock.calls.length).toBeGreaterThan(initialCalls));
    });

    test('keeps the explicit project for a restored single variant in both evidence modes', async () => {
        mockGetFrontendScope.mockReturnValue(savedScope('saved-project', ['saved-variant']));
        mockProjectsList.mockResolvedValue([{ id: 'saved-project', name: 'Saved Project' }]);
        mockVariantsList.mockResolvedValue([
            { id: 'saved-variant', name: 'Saved Variant', project_id: 'saved-project' },
            { id: 'other-variant', name: 'Other Variant', project_id: 'saved-project' },
        ]);
        renderExplorerWithSelector(ROUTES.vulnerabilities);

        const scope = ['saved-variant', 'saved-project', undefined, undefined, undefined, undefined];
        await waitFor(() => expect(mockPackagesList).toHaveBeenLastCalledWith(...scope, false, expect.any(AbortSignal)));
        expect(mockVulnerabilitiesList).toHaveBeenLastCalledWith(...scope, expect.any(AbortSignal));

        expect(screen.queryByRole('group', { name: 'Evidence mode' })).not.toBeInTheDocument();
        openScopeSelector('Saved Project');
        const draftVariant = await screen.findByRole('checkbox', { name: 'Other Variant' });
        const historical = evidenceButton('Ever observed');
        expect(draftVariant.compareDocumentPosition(historical)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
        expect(historical.compareDocumentPosition(screen.getByRole('button', { name: 'Apply' })))
            .toBe(Node.DOCUMENT_POSITION_FOLLOWING);
        const readsBeforeDraft = mockPackagesList.mock.calls.length;
        fireEvent.click(draftVariant);
        fireEvent.click(historical);
        expect(historical).toHaveAttribute('aria-pressed', 'true');
        expect(mockPackagesList).toHaveBeenCalledTimes(readsBeforeDraft);
        expect(screen.getByTestId('vulnerability-evidence-mode')).toHaveTextContent('current');
        expect(draftVariant).toBeChecked();

        fireEvent.keyDown(document, { key: 'Escape' });
        expect(screen.queryByRole('group', { name: 'Evidence mode' })).not.toBeInTheDocument();
        openScopeSelector('Saved Project');
        expect(screen.getByRole('checkbox', { name: 'Other Variant' })).not.toBeChecked();
        expect(evidenceButton('Current')).toHaveAttribute('aria-pressed', 'true');
        fireEvent.click(evidenceButton('Ever observed'));
        await applySelection();
        expect(mockPackagesList).toHaveBeenLastCalledWith(...scope, true, expect.any(AbortSignal));
        expect(mockVulnerabilitiesList).toHaveBeenLastCalledWith(...scope, expect.any(AbortSignal), true);
        expect(Config.setFrontendScope).not.toHaveBeenCalled();
        expect(screen.getByTestId('vulnerability-evidence-mode')).toHaveTextContent('historical');
        openScopeSelector('Saved Project');
        expect(evidenceButton('Ever observed')).toHaveAttribute('aria-pressed', 'true');
    });

    test('applies comparison and evidence together from Scans and carries them across evidence tabs', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'p2', name: 'Compared Project' }]);
        const variants = [
            { id: 'v9', name: 'Base variant', project_id: 'p2' },
            { id: 'v10', name: 'Compared variant', project_id: 'p2' },
        ];
        mockVariantsList.mockImplementation(async projectId => projectId === 'p2' ? variants : []);
        mockVariantsListAll.mockResolvedValue(variants);
        renderExplorerWithSelector(ROUTES.scans);
        const current = () => evidenceButton('Current');
        const everObserved = () => evidenceButton('Ever observed');
        await screen.findByRole('button', { name: /^Project: Default Project,/ });
        openScopeSelector();
        expect(current()).toHaveAttribute('aria-pressed', 'true');
        expect(everObserved()).toHaveAttribute('aria-pressed', 'false');
        await screen.findByRole('option', { name: 'Compared Project' });
        fireEvent.change(screen.getByRole('combobox'), { target: { value: 'p2' } });
        fireEvent.click(screen.getByRole('radio', { name: 'Compare variants' }));
        const swap = screen.getByRole('button', { name: 'Swap variants' });
        expect(swap.compareDocumentPosition(everObserved())).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
        const readsBeforeDraft = mockPackagesList.mock.calls.length;
        fireEvent.click(everObserved());
        expect(mockPackagesList).toHaveBeenCalledTimes(readsBeforeDraft);
        const apply = screen.getByRole('button', { name: 'Apply' });
        await waitFor(() => expect(apply).toBeEnabled());
        let finishFirstLoad!: (packages: Package[]) => void;
        mockPackagesList.mockImplementationOnce(() => new Promise(resolve => { finishFirstLoad = resolve; }));
        fireEvent.click(apply);
        const firstLoad = mockPackagesList.mock.calls.at(-1)!;
        expect(firstLoad).toEqual(['v9', 'p2', 'v10', 'difference', undefined, undefined, true, expect.any(AbortSignal)]);
        fireEvent.click(screen.getByRole('button', { name: 'scan complete' }));
        expect(firstLoad[7]?.aborted).toBe(true);
        await waitFor(() => expect(apply).not.toBeInTheDocument());
        await act(async () => finishFirstLoad([]));
        expect(mockPackagesList).toHaveBeenCalledTimes(readsBeforeDraft + 2);
        expect(mockVulnerabilitiesList).toHaveBeenLastCalledWith(
            'v9', 'p2', 'v10', 'difference', undefined, undefined, expect.any(AbortSignal), true,
        );
        expect(mockPackagesList).toHaveBeenLastCalledWith(
            'v9', 'p2', 'v10', 'difference', undefined, undefined, true, expect.any(AbortSignal),
        );
        fireEvent.click(screen.getByRole('link', { name: 'SBOM' }));
        expect(screen.getByTestId('package-evidence-mode')).toHaveTextContent('historical');
        openScopeSelector('Compared Project');
        expect(everObserved()).toHaveAttribute('aria-pressed', 'true');
        fireEvent.keyDown(document, { key: 'Escape' });
        fireEvent.click(screen.getByRole('link', { name: /VulnScout/ }));
        expect(screen.getByTestId('metrics-evidence-mode')).toHaveTextContent('historical');
        fireEvent.click(screen.getByRole('button', { name: 'filter vulnerabilities' }));
        expect(screen.getByTestId('vuln-filter-label')).toHaveTextContent('Severity');
        expect(screen.getByTestId('vulnerability-evidence-mode')).toHaveTextContent('historical');
        openScopeSelector('Compared Project');
        expect(everObserved()).toHaveAttribute('aria-pressed', 'true');
        fireEvent.click(current());
        expect(screen.getByTestId('vulnerability-evidence-mode')).toHaveTextContent('historical');
        await applySelection();
        expect(screen.getByTestId('vulnerability-evidence-mode')).toHaveTextContent('current');
        expect(screen.getByTestId('vuln-filter-label')).toHaveTextContent('Severity');
    });

    test('keeps the previous scope and evidence if a combined Apply fails to load', async () => {
        jest.spyOn(console, 'error').mockImplementation(() => {});
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([
            SERVER_CONFIG.project, { id: 'p2', name: 'Other Project' },
        ]);
        mockVariantsList.mockImplementation(async projectId => projectId === 'p2'
            ? [{ id: 'v9', name: 'Other Variant', project_id: 'p2' }]
            : defaultVariants);
        renderExplorerWithSelector(ROUTES.vulnerabilities);
        await screen.findByRole('button', { name: /^Project: Default Project,/ });
        openScopeSelector();
        fireEvent.change(screen.getByRole('combobox'), { target: { value: 'p2' } });
        await screen.findByRole('checkbox', { name: 'Other Variant' });
        fireEvent.click(evidenceButton('Ever observed'));

        let rejectPackages!: (error: Error) => void;
        mockPackagesList.mockImplementationOnce(() => new Promise((_resolve, reject) => { rejectPackages = reject; }));
        const apply = screen.getByRole('button', { name: 'Apply' });
        await waitFor(() => expect(apply).toBeEnabled());
        fireEvent.click(apply);
        expect(apply).toBeDisabled();
        expect(Config.setFrontendScope).not.toHaveBeenCalled();
        expect(screen.getByTestId('vulnerability-evidence-mode')).toHaveTextContent('current');
        expect(screen.getByRole('button', { name: /^Project: Default Project,/ })).toBeVisible();
        await act(async () => rejectPackages(new Error('Unavailable')));
        expect(screen.getByRole('alert')).toHaveTextContent('Failed to load historical evidence');
        expect(apply).toBeEnabled();
        expect(evidenceButton('Ever observed')).toHaveAttribute('aria-pressed', 'true');
        expect(screen.getByTestId('vulnerability-evidence-mode')).toHaveTextContent('current');
        expect(Config.setFrontendScope).not.toHaveBeenCalled();

        fireEvent.keyDown(document, { key: 'Escape' });
        openScopeSelector();
        expect(evidenceButton('Current')).toHaveAttribute('aria-pressed', 'true');
        expect(screen.getByRole('combobox')).toHaveValue('default-project');
        await screen.findByRole('checkbox', { name: 'Default Variant' });
    });

    test('retains the evidence draft when the unsaved-changes guard rejects Apply', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([SERVER_CONFIG.project]);
        mockVariantsList.mockResolvedValue(defaultVariants);
        renderExplorerWithSelector(ROUTES.ai);
        await screen.findByRole('button', { name: /^Project: Default Project,/ });
        fireEvent.click(screen.getByRole('button', { name: 'make dirty' }));
        openScopeSelector();
        fireEvent.click(evidenceButton('Ever observed'));
        const apply = screen.getByRole('button', { name: 'Apply' });
        await waitFor(() => expect(apply).toBeEnabled());
        const readsBeforeDraft = mockPackagesList.mock.calls.length;
        fireEvent.click(apply);
        fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
        await waitFor(() => expect(apply).toBeEnabled());
        expect(evidenceButton('Ever observed')).toHaveAttribute('aria-pressed', 'true');
        expect(mockPackagesList).toHaveBeenCalledTimes(readsBeforeDraft);
        expect(aiScope()).toEqual({ projectId: 'default-project', revision: 0 });

        fireEvent.keyDown(document, { key: 'Escape' });
        openScopeSelector();
        expect(evidenceButton('Current')).toHaveAttribute('aria-pressed', 'true');
    });

    test.each(['scans', 'refresh', 'review', 'ai', 'exports', 'settings'] as const)(
        'shows evidence mode in the same selector position on %s',
        async tab => {
            mockGetFrontendScope.mockReturnValue(null);
            renderExplorerWithSelector(ROUTES[tab]);
            await screen.findByRole('button', { name: /^Project: Default Project,/ });
            openScopeSelector();
            const variants = screen.getByRole('radio', { name: 'Select Variants' });
            const current = evidenceButton('Current');
            expect(current).toBeVisible();
            expect(current).toHaveAttribute('aria-pressed', 'true');
            expect(variants.compareDocumentPosition(current)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
            expect(current.compareDocumentPosition(screen.getByRole('button', { name: 'Apply' })))
                .toBe(Node.DOCUMENT_POSITION_FOLLOWING);
        },
    );

    test.each([
        ['show package vulnerabilities', 'CVE-1,CVE-2', 'CVE-1,CVE-2,CVE-3,CVE-4'],
        ['show package matches', 'CVE-1', 'CVE-1,CVE-3'],
    ])('recomputes %s when the evidence mode changes', async (button, currentIds, historicalIds) => {
        mockGetFrontendScope.mockReturnValue(null);
        mockVariantsList.mockResolvedValue(defaultVariants);
        mockPackagesList.mockImplementation(async (...args) => [{
            id: 'pkg-1',
            findingVulnerabilityIds: args[6] ? ['CVE-1', 'CVE-2', 'CVE-3', 'CVE-4'] : ['CVE-1', 'CVE-2'],
        } as Package]);
        const evidence = [['CVE-1', 8], ['CVE-2', 5], ['CVE-3', 9], ['CVE-4', 6], ['CVE-5', 9]]
            .map(([id, score]) => ({ id, severity: { max_score: score } } as Vulnerability));
        mockVulnerabilitiesList.mockImplementation(async (...args) => args[7] ? evidence : evidence.slice(0, 2));
        const vulnerabilityEnrichment = jest.mocked(Vulnerabilities.enrich_with_assessments)
            .mockImplementation(rows => rows);
        const evaluate = jest.mocked(Vulnerabilities.matchCondition).mockImplementation(async (condition, rows) => {
            expect(condition).toBe('cvss >= 7');
            return rows.filter(row => row.severity.max_score >= 7).map(row => row.id);
        });
        const enrichment = jest.spyOn(Packages, 'enrich_with_vulns').mockImplementation(rows => rows);
        try {
            renderExplorerWithSelector(ROUTES.packages);
            await screen.findByRole('button', { name: /^Project: Default Project,/ });
            fireEvent.click(screen.getByRole('button', { name: button }));
            expect(screen.getByTestId('vuln-filter-value')).toHaveTextContent('pkg-1');
            const ids = () => screen.getByTestId('drilled-finding-ids').textContent;
            await waitFor(() => expect(ids()).toBe(currentIds));
            openScopeSelector();
            fireEvent.click(evidenceButton('Ever observed'));
            await applySelection();
            await waitFor(() => expect(ids()).toBe(historicalIds));
            openScopeSelector();
            fireEvent.click(evidenceButton('Current'));
            await applySelection();
            await waitFor(() => expect(ids()).toBe(currentIds));
            if (button === 'show package matches') {
                expect(evaluate.mock.calls.map(([, rows]) => rows.map(row => row.id))).toEqual([
                    ['CVE-1', 'CVE-2'],
                    ['CVE-1', 'CVE-2', 'CVE-3', 'CVE-4'],
                    ['CVE-1', 'CVE-2'],
                ]);
            } else {
                expect(evaluate).not.toHaveBeenCalled();
            }
        } finally {
            enrichment.mockImplementation(() => []);
            vulnerabilityEnrichment.mockImplementation(() => []);
        }
    });

    test('keeps the clicked package membership when identical rows share a package ID', async () => {
        const packages = [
            { id: 'pkg-1', inventoryVariantIds: ['v9'], findingVulnerabilityIds: ['CVE-1'] },
            { id: 'pkg-1', inventoryVariantIds: ['v10'], findingVulnerabilityIds: ['CVE-2'], outdated: true },
        ] as Package[];
        const evidence = [
            { id: 'CVE-1', packages_current_by_variant: { v9: ['pkg-1'] } },
            { id: 'CVE-2', packages_status_by_variant: { v10: ['pkg-1'] } },
        ] as unknown as Vulnerability[];
        mockPackagesList.mockImplementation(async (...args) => args[6] ? packages : packages.slice(0, 1));
        mockVulnerabilitiesList.mockImplementation(async (...args) => args[7] ? evidence : evidence.slice(0, 1));
        const pkgEnrichment = jest.mocked(Packages.enrich_with_vulns).mockImplementation(rows => rows);
        const vulnEnrichment = jest.mocked(Vulnerabilities.enrich_with_assessments).mockImplementation(rows => rows);
        try {
            mockGetFrontendScope.mockReturnValue(null);
            mockVariantsList.mockResolvedValue(defaultVariants);
            renderExplorerWithSelector(ROUTES.packages);
            await screen.findByRole('button', { name: /^Project: Default Project,/ });
            openScopeSelector();
            const historical = evidenceButton('Ever observed');
            fireEvent.click(historical);
            await applySelection();
            fireEvent.click(screen.getByRole('button', { name: 'show variant package' }));
            expect(screen.getByTestId('drilled-finding-ids')).toHaveTextContent(/^CVE-2$/);
            openScopeSelector();
            const current = evidenceButton('Current');
            fireEvent.click(current);
            await applySelection();
            expect(screen.getByTestId('drilled-finding-ids')).toBeEmptyDOMElement();
        } finally {
            pkgEnrichment.mockImplementation(() => []);
            vulnEnrichment.mockImplementation(() => []);
        }
    });

    test.each(['done', 'error', 'cancelled'] as const)(
        'waits for the whole refresh batch when the first provider is %s',
        async status => {
            mockGetFrontendScope.mockReturnValue(null);
            render(<MemoryRouter initialEntries={['/refresh']}><Explorer /></MemoryRouter>);
            await screen.findByText(/No refresh has been recorded/);
            await waitFor(() => expect(screen.queryByText('Loading Data...')).not.toBeInTheDocument());
            const handlers = [mockPackagesList, mockVulnerabilitiesList, mockAssessmentsList, RefreshRuns.list as jest.Mock];
            const initialCalls = handlers.map(handler => handler.mock.calls.length);
            const expectReloads = (count: number) => handlers.forEach((handler, index) =>
                expect(handler).toHaveBeenCalledTimes(initialCalls[index] + count));
            const epss = refreshOperation('epss', status);
            const euvd = refreshOperation('euvd', 'done');
            TestEventSource.current.send('snapshot', { seq: 1, operations: [
                { ...epss, status: 'running' }, { ...euvd, status: 'queued' },
            ] });

            await act(async () => TestEventSource.current.send('operation', epss));
            expectReloads(0);
            expect(screen.queryByText('Loading Data...')).not.toBeInTheDocument();
            expect(screen.queryByText(/EPSS refresh (complete|failed|cancelled)/i)).not.toBeInTheDocument();
            await act(async () => TestEventSource.current.send('operation', { ...euvd, status: 'running' }));
            expectReloads(0);

            TestEventSource.current.send('operation', euvd);
            await waitFor(() => expectReloads(1));
            await act(async () => {
                TestEventSource.current.send('operation', euvd);
                TestEventSource.current.send('snapshot', { seq: 2, operations: [epss, euvd] });
            });
            expectReloads(1);

            await act(async () => TestEventSource.current.send('operation',
                refreshOperation('epss', 'running', 'next-refresh-batch')));
            expectReloads(1);
            TestEventSource.current.send('operation', refreshOperation('epss', 'done', 'next-refresh-batch'));
            await waitFor(() => expectReloads(2));
            TestEventSource.current.send('operation', refreshOperation('epss', 'done', 'fast-refresh-batch'));
            await waitFor(() => expectReloads(3));
        },
    );

    test('reloads once after a locally launched EPSS and EUVD batch finishes', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        const duration = new Iso8601Duration(undefined);
        mockVulnerabilitiesList.mockResolvedValue([{
            id: 'CVE-2024-1111', aliases: [], related_vulnerabilities: [], namespace: 'cve',
            found_by: [], datasource: 'nvd', packages: [], packages_current: [], variants: [],
            urls: [], texts: [], assessments: [], simplified_status: 'Pending Assessment',
            severity: { severity: 'UNKNOWN', min_score: 0, max_score: 0, cvss: [] },
            epss: { score: undefined, percentile: undefined }, fix: { state: 'unknown' },
            effort: { optimistic: duration, likely: duration, pessimistic: duration },
        }]);
        (Vulnerabilities.enrich_with_assessments as jest.Mock).mockImplementationOnce(vulnerabilities => vulnerabilities);
        const epss = refreshOperation('epss', 'queued');
        const euvd = refreshOperation('euvd', 'queued');
        const enqueue = jest.spyOn(Operations, 'enqueue');
        jest.spyOn(global, 'fetch').mockResolvedValue({
            status: 202,
            json: async () => ({ queue_id: 'refresh-batch', operations: [epss, euvd] }),
        } as Response);
        const summary = jest.spyOn(VulnerabilityHistory, 'changesSince').mockResolvedValue({
            since: epss.created_at, total: 0, vulnerabilities: 0, fields: {},
        });
        const run: RefreshRunMetadata = {
            run_id: 'refresh-batch', scope: { project_id: null, variant_id: null },
            sources: ['epss', 'euvd'], source_status: { epss: 'complete', euvd: 'complete' },
            status: 'complete', started_at: epss.created_at, finished_at: epss.created_at,
            summary: { refreshed_vulnerabilities: 1, no_record_vulnerabilities: 0,
                total_changes: 0, changed_vulnerabilities: 0, first_enrichments: 0 },
        };
        jest.mocked(RefreshRuns.metadata).mockResolvedValueOnce(run);
        render(<MemoryRouter initialEntries={['/refresh']}><Explorer /></MemoryRouter>);
        await screen.findByText(/No refresh has been recorded/);
        await waitFor(() => expect(screen.getByTestId('refresh-dropdown-toggle')).toBeEnabled());
        const handlers = [mockPackagesList, mockVulnerabilitiesList, mockAssessmentsList, RefreshRuns.list as jest.Mock];
        fireEvent.click(screen.getByTestId('refresh-dropdown-toggle'));
        fireEvent.click(screen.getByRole('radio', { name: 'Custom refresh' }));
        fireEvent.click(screen.getByRole('checkbox', { name: /NVD/ }));
        fireEvent.click(screen.getByRole('button', { name: 'Start' }));
        await screen.findByText('Vulnerability data refresh added to the operation queue');
        expect(enqueue.mock.calls[0][0].map(job => job.source)).toEqual(['epss', 'euvd']);
        expect(screen.getByTestId('operation-counts')).toHaveTextContent('0/1/1');
        expect(screen.getByRole('button', { name: 'close progress' })).toBeInTheDocument();
        const initialCalls = handlers.map(handler => handler.mock.calls.length);
        TestEventSource.current.send('snapshot', { seq: 1, operations: [epss, euvd] });
        await act(async () => TestEventSource.current.send('operation', { ...epss, status: 'done' }));
        handlers.forEach((handler, index) => expect(handler).toHaveBeenCalledTimes(initialCalls[index]));
        expect(summary).not.toHaveBeenCalled();
        expect(RefreshRuns.metadata).not.toHaveBeenCalled();

        TestEventSource.current.send('operation', { ...euvd, status: 'done' });
        await waitFor(() => expect(summary).toHaveBeenCalledTimes(1));
        expect(RefreshRuns.metadata).toHaveBeenCalledTimes(1);
        expect(RefreshRuns.metadata).toHaveBeenCalledWith(run.run_id, expect.any(Object));
        await waitFor(() => handlers.forEach((handler, index) =>
            expect(handler).toHaveBeenCalledTimes(initialCalls[index] + 1)));
    });

    test('shows running operations from SSE even when variant lookup fails', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockVariantsListAll.mockRejectedValue(new Error('variants unavailable'));
        render(<Explorer />, { wrapper: MemoryRouter });
        TestEventSource.current.send('snapshot', { seq: 1, operations: [
            { op_id: 'scan:grype:variant-1', kind: 'scan', status: 'running' },
        ] });
        expect(screen.getByTestId('operation-counts')).toHaveTextContent('0/1/1');
    });

    test('opens the add project settings view when no projects exist', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([]);
        mockVariantsListAll.mockResolvedValue([]);

        render(<Explorer />, { wrapper: MemoryRouter });

        expect(await screen.findByTestId('setup-required-popup')).toBeInTheDocument();
        expect(screen.getByText('Add your first project')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Go to settings' }));

        expect(screen.getByTestId('settings-path')).toHaveTextContent(/^\/settings$/);
        expect(screen.getByTestId('settings-state')).toHaveTextContent('"openNewProject":true');
    });

    test('opens the existing project in settings when it has no variants', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'project-1', name: 'Project 1' }]);
        mockVariantsListAll.mockResolvedValue([]);

        render(<Explorer />, { wrapper: MemoryRouter });

        expect(await screen.findByTestId('setup-required-popup')).toBeInTheDocument();
        expect(screen.getByText('Add a project variant')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Go to settings' }));

        expect(screen.getByTestId('settings-path')).toHaveTextContent(/^\/settings\/projects\/project-1$/);
        expect(screen.getByTestId('settings-state')).not.toHaveTextContent('openNewProject');
    });

    test('keeps metrics visible when projects and variants exist', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'project-1', name: 'Project 1' }]);
        mockVariantsListAll.mockResolvedValue([
            { id: 'variant-1', name: 'Variant 1', project_id: 'project-1' },
        ]);

        render(<Explorer />, { wrapper: MemoryRouter });

        await waitFor(() => expect(mockProjectsList).toHaveBeenCalled());
        expect(screen.queryByTestId('setup-required-popup')).not.toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'filter vulnerabilities' })).toBeInTheDocument();
    });

    test('reports ready once after the first load and announces only later loads', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'project-1', name: 'Project 1' }]);
        mockVariantsListAll.mockResolvedValue([{ id: 'variant-1', name: 'Variant 1', project_id: 'project-1' }]);
        const announcer = document.createElement('div');
        announcer.id = 'status-announcer';
        document.body.appendChild(announcer);
        const onReady = jest.fn();

        render(<MemoryRouter initialEntries={['/scans']}><Explorer onReady={onReady} /></MemoryRouter>);

        // The startup loading screen covers the first load, so it is not announced.
        expect(announcer).toBeEmptyDOMElement();
        await waitFor(() => expect(onReady).toHaveBeenCalledTimes(1));

        fireEvent.click(screen.getByRole('button', { name: 'scan complete' }));
        expect(announcer).toHaveTextContent('Loading data...');
        await waitFor(() => expect(announcer).toBeEmptyDOMElement());
        expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(2);
        expect(onReady).toHaveBeenCalledTimes(1);
        announcer.remove();
    });

    test('moves focus to the main landmark when the user goes to another page', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'project-1', name: 'Project 1' }]);
        mockVariantsListAll.mockResolvedValue([{ id: 'variant-1', name: 'Variant 1', project_id: 'project-1' }]);
        const onReady = jest.fn();
        render(<MemoryRouter initialEntries={['/scans']}><Explorer onReady={onReady} /></MemoryRouter>);
        await waitFor(() => expect(onReady).toHaveBeenCalled());

        const scans = screen.getByRole('link', { name: 'scans' });
        scans.focus();
        fireEvent.click(scans);
        expect(scans).toHaveFocus();

        const settings = screen.getByRole('link', { name: 'settings' });
        settings.focus();
        fireEvent.click(settings);
        expect(screen.getByRole('main', { name: 'Settings' })).toHaveFocus();
    });

    test('shows a retryable setup error when projects cannot be loaded', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList
            .mockRejectedValueOnce(new Error('Temporary network failure'))
            .mockResolvedValue([{ id: 'project-1', name: 'Project 1' }]);
        mockVariantsListAll.mockResolvedValue([
            { id: 'variant-1', name: 'Variant 1', project_id: 'project-1' },
        ]);

        render(<Explorer />, { wrapper: MemoryRouter });

        expect(await screen.findByText('Unable to check setup')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
        await waitFor(() => expect(screen.queryByTestId('setup-required-popup')).not.toBeInTheDocument());
    });

    test('ignores an older setup response that resolves after a newer check', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        let resolveOlder: (projects: Array<{ id: string; name: string }>) => void = () => undefined;
        const older = new Promise<Array<{ id: string; name: string }>>(resolve => { resolveOlder = resolve; });
        mockProjectsList
            .mockResolvedValueOnce([{ id: 'project-1', name: 'Project 1' }])
            .mockReturnValueOnce(older)
            .mockResolvedValueOnce([{ id: 'project-1', name: 'Project 1' }]);
        mockVariantsListAll
            .mockResolvedValueOnce([])
            .mockResolvedValueOnce([{ id: 'variant-1', name: 'Variant 1', project_id: 'project-1' }])
            .mockResolvedValueOnce([])
            .mockResolvedValueOnce([{ id: 'variant-1', name: 'Variant 1', project_id: 'project-1' }]);

        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockProjectsList).toHaveBeenCalled());
        fireEvent.click(screen.getByRole('link', { name: 'settings' }));
        fireEvent.click(screen.getByRole('button', { name: 'settings changed' }));
        fireEvent.click(screen.getByRole('button', { name: 'settings changed' }));
        await waitFor(() => expect(mockProjectsList).toHaveBeenCalledTimes(3));
        resolveOlder([{ id: 'project-1', name: 'Project 1' }]);

        await waitFor(() => expect(screen.queryByTestId('setup-required-popup')).not.toBeInTheDocument());
    });

    test('wires navigation and data update callbacks', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([]);

        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockPackagesList).toHaveBeenCalled());

        fireEvent.click(screen.getByRole('button', { name: 'progress' }));
        fireEvent.click(screen.getByRole('button', { name: 'close progress' }));
        fireEvent.click(screen.getByRole('button', { name: 'filter vulnerabilities' }));
        fireEvent.click(screen.getByRole('button', { name: 'append assessment' }));
        fireEvent.click(screen.getByRole('button', { name: 'append cvss' }));
        fireEvent.click(screen.getByRole('button', { name: 'patch vulnerability' }));
        fireEvent.click(screen.getByRole('link', { name: 'refresh' }));
        expect(screen.getByTestId('refresh-dropdown-toggle')).toBeInTheDocument();
        const refresh = {
            op_id: 'refresh:nvd', kind: 'refresh', source: 'nvd', status: 'running',
            created_at: '2026-10-30T12:00:00Z', started_at: '2026-10-30T12:00:00Z',
            progress: { current: 1, total: 2, message: 'Refreshing' },
        };
        TestEventSource.current.send('operation', refresh);
        const before = mockVulnerabilitiesList.mock.calls.length;
        TestEventSource.current.send('operation', { ...refresh, status: 'done', progress: { current: 2, total: 2, message: 'Complete' } });
        await waitFor(() => expect(mockVulnerabilitiesList.mock.calls.length).toBeGreaterThan(before));

        fireEvent.click(screen.getByRole('link', { name: 'packages' }));
        fireEvent.click(screen.getByRole('button', { name: 'show package vulnerabilities' }));
        fireEvent.click(screen.getByRole('link', { name: 'scans' }));
        fireEvent.click(screen.getByRole('button', { name: 'scan complete' }));
        fireEvent.click(screen.getByRole('link', { name: 'review' }));
        fireEvent.click(screen.getByRole('button', { name: 'assessment changed' }));
        fireEvent.click(screen.getByRole('link', { name: 'settings' }));
        fireEvent.click(screen.getByRole('button', { name: 'settings changed' }));
        fireEvent.click(screen.getByRole('button', { name: 'settings loading' }));
        fireEvent.click(screen.getByRole('button', { name: 'settings loaded' }));

        await waitFor(() => expect(mockConfigGet).toHaveBeenCalledTimes(2));
    });

    test('passes a selected variant subset to scan history', async () => {
        mockGetFrontendScope.mockReturnValue(savedScope('saved-project', ['v1', 'v2']));
        mockProjectsList.mockResolvedValue([{id: 'saved-project', name: 'Saved Project'}]);
        mockVariantsList.mockResolvedValue([
            {id: 'v1', name: 'V1', project_id: 'saved-project'},
            {id: 'v2', name: 'V2', project_id: 'saved-project'},
            {id: 'v3', name: 'V3', project_id: 'saved-project'},
        ]);

        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockPackagesList).toHaveBeenCalledWith(
            undefined, 'saved-project', undefined, undefined, ['v1', 'v2'], 'union', false, expect.any(AbortSignal),
        ));
        fireEvent.click(screen.getByRole('link', {name: 'scans'}));

        expect(screen.getByTestId('scan-history-variant-ids')).toHaveTextContent('v1,v2');
    });

    test('renders settings sub-routes with the current project', async () => {
        mockGetFrontendScope.mockReturnValue(savedScope('saved-project', ['v1']));
        mockProjectsList.mockResolvedValue([{ id: 'saved-project', name: 'Saved Project' }]);
        mockVariantsList.mockResolvedValue([{ id: 'v1', name: 'V1', project_id: 'saved-project' }]);

        render(<Explorer />, { wrapper: ({ children }) => (
            <MemoryRouter initialEntries={['/settings/other-project/other-variant']}>{children}</MemoryRouter>
        ) });

        expect(screen.getByTestId('settings-path')).toHaveTextContent('/settings/other-project/other-variant');
        await waitFor(() => expect(screen.getByTestId('settings-project-id')).toHaveTextContent('saved-project'));
    });

    test('routes to the export and AI context pages', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([]);

        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockPackagesList).toHaveBeenCalled());

        fireEvent.click(screen.getByRole('link', { name: 'exports' }));
        expect(screen.getByText('exports page')).toBeInTheDocument();

        fireEvent.click(screen.getByRole('link', { name: 'ai' }));
        expect(screen.getByText('ai context page')).toBeInTheDocument();
    });

    test('an unknown URL shows the 404 page', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([]);

        render(<Explorer />, { wrapper: ({ children }) => (
            <MemoryRouter initialEntries={['/does-not-exist']}>{children}</MemoryRouter>
        ) });
        await waitFor(() => expect(mockPackagesList).toHaveBeenCalled());

        expect(screen.getByRole('heading', { name: '404' })).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'filter vulnerabilities' })).not.toBeInTheDocument();
    });

    test('a filter applied via goToVulnsTabWithFilter survives the navigation, but a plain nav-bar click to Vulnerabilities resets it', async () => {
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([]);

        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockPackagesList).toHaveBeenCalled());

        fireEvent.click(screen.getByRole('button', { name: 'filter vulnerabilities' }));
        expect(screen.getByTestId('vuln-filter-label')).toHaveTextContent('Severity');
        expect(screen.getByTestId('vuln-filter-value')).toHaveTextContent('high');

        fireEvent.click(screen.getByRole('link', { name: 'packages' }));
        fireEvent.click(screen.getByRole('link', { name: 'vulnerabilities' }));

        expect(screen.getByTestId('vuln-filter-label')).toBeEmptyDOMElement();
        expect(screen.getByTestId('vuln-filter-value')).toBeEmptyDOMElement();
    });

    test('the vulnerabilities table never mounts with a filter left over from an earlier visit', async () => {
        // Arrange: arrive on the vulnerabilities page carrying a filter
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([]);

        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockPackagesList).toHaveBeenCalled());

        fireEvent.click(screen.getByRole('button', { name: 'filter vulnerabilities' }));
        expect(mountFilters).toEqual([{ label: 'Severity', value: 'high' }]);

        // Act: leave the page, then come back through a plain nav-bar link
        fireEvent.click(screen.getByRole('link', { name: 'metrics' }));
        fireEvent.click(screen.getByRole('link', { name: 'vulnerabilities' }));

        // Assert: the fresh mount saw no filter at all, so the table cannot
        // persist the old selection before the props are cleared
        expect(mountFilters).toEqual([
            { label: 'Severity', value: 'high' },
            { label: undefined, value: undefined },
        ]);
    });

    test('the 404 page is not treated as the dashboard', async () => {
        // Arrange: no project exists, which would open the setup-required modal
        // on the dashboard route
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([]);

        // Act
        render(<Explorer />, { wrapper: ({ children }) => (
            <MemoryRouter initialEntries={['/does-not-exist']}>{children}</MemoryRouter>
        ) });
        await waitFor(() => expect(mockPackagesList).toHaveBeenCalled());

        // Assert
        expect(screen.getByRole('heading', { name: '404' })).toBeInTheDocument();
        expect(screen.queryByTestId('setup-required-popup')).not.toBeInTheDocument();
        expect(screen.getByRole('main')).toHaveAttribute('aria-label', 'Page not found');
    });
});

const aiScope = () => JSON.parse(screen.getByTestId('ai-scope').textContent ?? '{}');

describe('Explorer unsaved-changes guard', () => {
    let restoreStream: () => void;
    beforeEach(() => {
        restoreStream = __setEventSourceFactory(() => new TestEventSource() as unknown as EventSource);
        mockConfigGet.mockResolvedValue(SERVER_CONFIG);
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([]);
        mockVariantsList.mockResolvedValue([]);
        mockPackagesList.mockResolvedValue([]);
        mockVulnerabilitiesList.mockResolvedValue([]);
        mockAssessmentsList.mockResolvedValue([]);
        mockVariantsListAll.mockResolvedValue([]);
    });

    afterEach(() => {
        __reset();
        restoreStream();
        jest.clearAllMocks();
        delete document.body.dataset.applyResult;
    });

    test('without a saved scope the AI context covers the whole project; cancelling the unsaved prompt keeps the previous scope applied', async () => {
        render(<Explorer />, { wrapper: ({ children }) => (
            <MemoryRouter initialEntries={[ROUTES.ai]}><UnsavedGuardProvider>{children}</UnsavedGuardProvider></MemoryRouter>
        ) });
        await waitFor(() => expect(screen.getByTestId('default-project')).toHaveTextContent('default-project'));
        await waitFor(() => expect(aiScope()).toEqual({ projectId: 'default-project', revision: 0 }));
        const scopeBefore = screen.getByTestId('ai-scope').textContent;
        const loadsBefore = mockPackagesList.mock.calls.length;
        fireEvent.click(screen.getByRole('button', { name: 'make dirty' }));

        fireEvent.click(screen.getByRole('button', { name: 'apply other scope' }));
        fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }));

        await waitFor(() => expect(document.body.dataset.applyResult).toBe('false'));
        expect(screen.getByTestId('ai-scope').textContent).toBe(scopeBefore);
        expect(Config.setFrontendScope).not.toHaveBeenCalled();
        expect(mockPackagesList.mock.calls.length).toBe(loadsBefore);

        fireEvent.click(screen.getByRole('button', { name: 'apply other scope' }));
        fireEvent.click(await screen.findByRole('button', { name: 'Discard' }));
        await waitFor(() => expect(aiScope()).toEqual({ projectId: 'p2', variantIds: ['v9'], revision: 1 }));
        expect(document.body.dataset.applyResult).toBe('true');
        expect(Config.setFrontendScope).toHaveBeenCalledTimes(1);

        // Re-applying the identical scope still counts as a new scope.
        fireEvent.click(screen.getByRole('button', { name: 'apply other scope' }));
        fireEvent.click(await screen.findByRole('button', { name: 'Discard' }));
        await waitFor(() => expect(aiScope()).toEqual({ projectId: 'p2', variantIds: ['v9'], revision: 2 }));
    });

    test.each([
        ['multi-select', savedScope('saved-project', ['v1', 'v2']), ['v1', 'v2']],
        ['single variant', savedScope('saved-project', ['v2']), ['v2']],
        ['compare', {
            project_id: 'saved-project', mode: 'compare' as const, variant_ids: [],
            compare_base_id: 'v1', compare_operation: 'difference' as const, compare_variant_id: 'v2',
        }, ['v1', 'v2']],
    ])('AI context scope follows a saved %s scope', async (_label, scope, variantIds) => {
        mockGetFrontendScope.mockReturnValue(scope);
        mockProjectsList.mockResolvedValue([{ id: 'saved-project', name: 'Saved Project' }]);
        mockVariantsList.mockResolvedValue([
            { id: 'v1', name: 'V1', project_id: 'saved-project' },
            { id: 'v2', name: 'V2', project_id: 'saved-project' },
        ]);
        render(<Explorer />, { wrapper: ({ children }) => (
            <MemoryRouter initialEntries={[ROUTES.ai]}><UnsavedGuardProvider>{children}</UnsavedGuardProvider></MemoryRouter>
        ) });

        await waitFor(() => expect(aiScope()).toEqual({ projectId: 'saved-project', variantIds, revision: 0 }));
    });

    test('AI context scope covers every variant for a saved whole-project selection', async () => {
        mockGetFrontendScope.mockReturnValue(savedScope('saved-project', []));
        mockProjectsList.mockResolvedValue([{ id: 'saved-project', name: 'Saved Project' }]);
        mockVariantsList.mockResolvedValue([
            { id: 'v1', name: 'V1', project_id: 'saved-project' },
            { id: 'v2', name: 'V2', project_id: 'saved-project' },
        ]);
        render(<Explorer />, { wrapper: ({ children }) => (
            <MemoryRouter initialEntries={[ROUTES.ai]}><UnsavedGuardProvider>{children}</UnsavedGuardProvider></MemoryRouter>
        ) });

        await waitFor(() => expect(aiScope()).toEqual({ projectId: 'saved-project', revision: 0 }));
    });

    test('nav link click with unsaved edits prompts before navigating', async () => {
        function Dirty() {
            const { registerGuard } = useUnsavedGuard();
            return <button onClick={() => registerGuard({ label: 'Project A', save: async () => true })}>make dirty</button>;
        }
        function Where() {
            return <span data-testid="path">{useLocation().pathname}</span>;
        }
        render(
            <MemoryRouter initialEntries={[ROUTES.ai]}>
                <UnsavedGuardProvider>
                    <RealNavigationBar onApply={jest.fn()} isAgentOpen={false} onToggleAgent={jest.fn()} />
                    <Routes><Route path="*" element={<><Dirty /><Where /></>} /></Routes>
                </UnsavedGuardProvider>
            </MemoryRouter>,
        );
        fireEvent.click(screen.getByRole('button', { name: 'make dirty' }));

        fireEvent.click(screen.getByRole('link', { name: /Vulnerabilities/ }));
        const dialog = await screen.findByRole('alertdialog', { name: 'Unsaved changes' });
        expect(dialog).toHaveTextContent('You have unsaved changes in Project A.');
        expect(screen.getByTestId('path')).toHaveTextContent(ROUTES.ai);
        fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
        await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
        expect(screen.getByTestId('path')).toHaveTextContent(ROUTES.ai);

        fireEvent.click(screen.getByRole('link', { name: /Vulnerabilities/ }));
        fireEvent.click(await screen.findByRole('button', { name: 'Discard' }));
        await waitFor(() => expect(screen.getByTestId('path')).toHaveTextContent(ROUTES.vulnerabilities));
    });

    test.each([
        ['ctrl-click', { ctrlKey: true }],
        ['cmd-click', { metaKey: true }],
        ['shift-click', { shiftKey: true }],
        ['alt-click', { altKey: true }],
        ['middle click', { button: 1 }],
    ])('a %s on a nav link is left to the browser despite unsaved edits', (_label, init) => {
        function Dirty() {
            const { registerGuard } = useUnsavedGuard();
            return <button onClick={() => registerGuard({ label: 'Project A', save: async () => true })}>make dirty</button>;
        }
        render(
            <MemoryRouter initialEntries={[ROUTES.ai]}>
                <UnsavedGuardProvider>
                    <RealNavigationBar onApply={jest.fn()} isAgentOpen={false} onToggleAgent={jest.fn()} />
                    <Dirty />
                </UnsavedGuardProvider>
            </MemoryRouter>,
        );
        fireEvent.click(screen.getByRole('button', { name: 'make dirty' }));

        const notPrevented = fireEvent.click(screen.getByRole('link', { name: /Vulnerabilities/ }), init);

        expect(notPrevented).toBe(true);
        expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    });
});

describe('Explorer refresh run identity', () => {
    let restoreStream: () => void;
    beforeEach(() => {
        restoreStream = __setEventSourceFactory(() => new TestEventSource() as unknown as EventSource);
        mockConfigGet.mockResolvedValue(SERVER_CONFIG);
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'default-project', name: 'Default Project' }]);
        mockVariantsListAll.mockResolvedValue([]);
        mockPackagesList.mockResolvedValue([]);
        mockVulnerabilitiesList.mockResolvedValue([]);
        mockAssessmentsList.mockResolvedValue([]);
    });

    afterEach(() => {
        __reset();
        restoreStream();
        jest.clearAllMocks();
    });

    test('changing scope on /refresh?run=A keeps run A instead of substituting the latest run', async () => {
        function Where() {
            const location = useLocation();
            return <span data-testid="location">{`${location.pathname}${location.search}`}</span>;
        }
        render(<Explorer />, { wrapper: ({ children }) => (
            <MemoryRouter initialEntries={[`${ROUTES.refresh}?run=A`]}>{children}<Where /></MemoryRouter>
        ) });
        await waitFor(() => expect(RefreshRuns.detail).toHaveBeenCalledWith(
            'A', { project_id: 'default-project', variant_id: 'default-variant' }, expect.anything(),
        ));

        fireEvent.click(screen.getByRole('button', { name: 'apply other scope' }));

        await waitFor(() => expect(RefreshRuns.detail).toHaveBeenCalledWith(
            'A', { project_id: 'p2', variant_id: 'v9' }, expect.anything(),
        ));
        expect(screen.getByTestId('location')).toHaveTextContent(`${ROUTES.refresh}?run=A`);
        expect(RefreshRuns.latest).not.toHaveBeenCalled();
        await waitFor(() => expect(screen.getByText(/Requested refresh run is unavailable in this scope/)).toBeInTheDocument());
    });
});

describe('Explorer agent write reloads', () => {
    let restoreStream: () => void;
    beforeEach(() => {
        restoreStream = __setEventSourceFactory(() => new TestEventSource() as unknown as EventSource);
        mockConfigGet.mockResolvedValue(SERVER_CONFIG);
        mockGetFrontendScope.mockReturnValue(null);
        mockProjectsList.mockResolvedValue([{ id: 'default-project', name: 'Default Project' }]);
        mockVariantsListAll.mockResolvedValue([{ id: 'default-variant', project_id: 'default-project', name: 'Default Variant' }]);
        mockPackagesList.mockResolvedValue([]);
        mockVulnerabilitiesList.mockResolvedValue([]);
        mockAssessmentsList.mockResolvedValue([]);
    });

    afterEach(() => {
        __reset();
        restoreStream();
        jest.clearAllMocks();
    });

    const announceWrite = () => act(() => {
        window.dispatchEvent(new CustomEvent(AGENT_WRITE_EVENT, { detail: { tool: 'write_assessment', tools: ['write_assessment'] } }));
    });
    const abortable = (signals: AbortSignal[]) => (...args: Parameters<typeof Vulnerabilities.list>) => {
        const signal = args[6]!;
        signals.push(signal);
        return new Promise<never>((_, reject) => signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError'))));
    };

    test('an agent write arriving during a reload is deferred into one rerun instead of an overlapping reload', async () => {
        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        let finish: (value: []) => void = () => undefined;
        mockVulnerabilitiesList.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));

        announceWrite();
        announceWrite();
        announceWrite();
        expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(2);
        expect(mockVulnerabilitiesList.mock.calls[1][6]!.aborted).toBe(false);

        await act(async () => finish([]));
        await waitFor(() => expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(3));
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(3));
        expect(mockVulnerabilitiesList.mock.calls[1][6]!.aborted).toBe(false);
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });

    test('a queued write still refreshes its scope after a local edit retry fails', async () => {
        render(<MemoryRouter initialEntries={[ROUTES.vulnerabilities]}><Explorer /></MemoryRouter>);
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        let finish!: (value: []) => void;
        mockVulnerabilitiesList.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
        mockVulnerabilitiesList.mockRejectedValueOnce(new Error('retry failed'));
        mockVulnerabilitiesList.mockResolvedValueOnce([{ id: 'CVE-recovered' }] as Awaited<ReturnType<typeof Vulnerabilities.list>>);
        (Vulnerabilities.enrich_with_assessments as jest.Mock).mockImplementationOnce(rows => rows);
        const reportError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
        try {
            announceWrite();
            announceWrite();
            fireEvent.click(screen.getByRole('button', { name: 'append assessment' }));
            await act(async () => finish([]));
            await waitFor(() => expect(screen.getByTestId('vulnerability-ids')).toHaveTextContent('CVE-recovered'));
            expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(4);
        } finally {
            reportError.mockRestore();
        }
    });

    test('agent writes refresh without blocking navigation or vulnerability work and install the new data', async () => {
        render(<MemoryRouter initialEntries={[ROUTES.vulnerabilities]}><Explorer /></MemoryRouter>);
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        type ListedVulnerabilities = Awaited<ReturnType<typeof Vulnerabilities.list>>;
        let finish: (value: ListedVulnerabilities) => void = () => undefined;
        mockVulnerabilitiesList.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
        (Vulnerabilities.enrich_with_assessments as jest.Mock).mockImplementationOnce(vulnerabilities => vulnerabilities);

        announceWrite();
        expect(screen.queryByText('Loading data...')).not.toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'append assessment' }));
        fireEvent.click(screen.getByRole('link', { name: 'packages' }));
        expect(screen.getByRole('button', { name: 'show package vulnerabilities' })).toBeInTheDocument();

        // The edit invalidates the first snapshot; the retry supplies fresh data.
        mockVulnerabilitiesList.mockResolvedValueOnce([{ id: 'CVE-fresh' }] as ListedVulnerabilities);
        await act(async () => finish([{ id: 'CVE-stale' }] as ListedVulnerabilities));
        await waitFor(() => expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(3));
        fireEvent.click(screen.getByRole('link', { name: 'vulnerabilities' }));
        await waitFor(() => expect(screen.getByTestId('vulnerability-ids')).toHaveTextContent('CVE-fresh'));
        expect(screen.queryByText('Loading data...')).not.toBeInTheDocument();
    });

    test.each([false, true])('a pending save uses refreshed data only in its original scope (switch: %s)', async switchScope => {
        render(<MemoryRouter initialEntries={[ROUTES.vulnerabilities]}><Explorer /></MemoryRouter>);
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        let finish!: (value: { id: string }) => void;
        mockSaveAssessment.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
        fireEvent.click(screen.getByRole('button', { name: 'save assessment' }));
        expect(mockSaveAssessment).toHaveBeenCalledTimes(1);
        type ListedVulnerabilities = Awaited<ReturnType<typeof Vulnerabilities.list>>;
        mockVulnerabilitiesList.mockResolvedValueOnce([{ id: 'CVE-fresh' }] as ListedVulnerabilities);
        (Vulnerabilities.enrich_with_assessments as jest.Mock).mockImplementationOnce(rows => rows);
        if (switchScope) fireEvent.click(screen.getByRole('button', { name: 'apply other scope' }));
        else announceWrite();
        await waitFor(() => expect(screen.getByTestId('vulnerability-ids')).toHaveTextContent('CVE-fresh'));

        await act(async () => finish({ id: 'local-assessment' }));
        if (switchScope) expect(Vulnerabilities.append_assessment).not.toHaveBeenCalled();
        else expect(Vulnerabilities.append_assessment).toHaveBeenCalledWith([{ id: 'CVE-fresh' }], { id: 'local-assessment' });
        expect(screen.getByTestId('vulnerability-ids')).toHaveTextContent('CVE-fresh');
    });

    test('a full row saved across a refresh reloads the scope instead of replacing the fresh row', async () => {
        render(<MemoryRouter initialEntries={[ROUTES.vulnerabilities]}><Explorer /></MemoryRouter>);
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        let finish!: (row: { id: string }) => void;
        mockSaveAssessment.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
        fireEvent.click(screen.getByRole('button', { name: 'save full row' }));
        announceWrite();
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(2));
        await act(async () => finish({ id: 'CVE-1' }));
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(3));
        expect(screen.queryByText('Loading data...')).not.toBeInTheDocument();
    });

    test('scope changes still block until their data is loaded after a background refresh', async () => {
        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        const signals: AbortSignal[] = [];
        mockVulnerabilitiesList.mockImplementationOnce(abortable(signals));
        let finish: (value: []) => void = () => undefined;
        mockVulnerabilitiesList.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));

        announceWrite();
        expect(screen.queryByText('Loading data...')).not.toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'apply other scope' }));
        expect(signals[0].aborted).toBe(true);
        expect(screen.getByText('Loading data...')).toBeInTheDocument();
        await act(async () => finish([]));
        await waitFor(() => expect(screen.queryByText('Loading data...')).not.toBeInTheDocument());
    });

    test('an agent write does not unblock an initial foreground load prematurely', async () => {
        let finishInitial: (value: []) => void = () => undefined;
        let finishRefresh: (value: []) => void = () => undefined;
        mockVulnerabilitiesList.mockImplementationOnce(() => new Promise(resolve => { finishInitial = resolve; }));
        mockVulnerabilitiesList.mockImplementationOnce(() => new Promise(resolve => { finishRefresh = resolve; }));
        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(1));

        announceWrite();
        await act(async () => finishInitial([]));
        expect(screen.getByText('Loading data...')).toBeInTheDocument();
        await act(async () => finishRefresh([]));
        await waitFor(() => expect(screen.queryByText('Loading data...')).not.toBeInTheDocument());
    });

    test.each([
        [ROUTES.vulnerabilities, 'append cvss'],
        [ROUTES.vulnerabilities, 'patch vulnerability'],
        [ROUTES.review, 'assessment changed'],
    ])('retries a background snapshot after a local %s / %s mutation', async (route, button) => {
        render(<MemoryRouter initialEntries={[route]}><Explorer /></MemoryRouter>);
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        let finish: (value: []) => void = () => undefined;
        mockVulnerabilitiesList.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));

        announceWrite();
        fireEvent.click(screen.getByRole('button', { name: button }));
        await act(async () => finish([]));
        await waitFor(() => expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(3));
        expect(screen.queryByText('Loading data...')).not.toBeInTheDocument();
    });

    test('a scope change aborts the agent reload in flight without reporting a load failure', async () => {
        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        const signals: AbortSignal[] = [];
        mockVulnerabilitiesList.mockImplementationOnce(abortable(signals));

        announceWrite();
        expect(signals).toHaveLength(1);
        fireEvent.click(screen.getByRole('button', { name: 'apply other scope' }));

        expect(signals[0].aborted).toBe(true);
        expect(mockPackagesList.mock.calls[1][7]!.aborted).toBe(true);
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledWith('v9', 'p2', expect.any(AbortSignal)));
        await act(async () => { await Promise.resolve(); });
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
        // The aborted agent reload does not queue another one.
        expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(3);
    });

    test.each([false, true])('a queued write only replaces a scope load if announced after it starts (%s)', async (writeAfterScopeChange) => {
        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        const signals: AbortSignal[] = [];
        let finishScopeLoad: (value: []) => void = () => undefined;
        mockVulnerabilitiesList.mockImplementationOnce(abortable(signals));
        mockVulnerabilitiesList.mockImplementationOnce(() => new Promise(resolve => { finishScopeLoad = resolve; }));

        announceWrite();
        announceWrite();
        fireEvent.click(screen.getByRole('button', { name: 'apply other scope' }));
        if (writeAfterScopeChange) announceWrite();
        await act(async () => { await Promise.resolve(); });

        expect(mockVulnerabilitiesList).toHaveBeenCalledTimes(writeAfterScopeChange ? 4 : 3);
        expect(mockVulnerabilitiesList.mock.calls[2][6]!.aborted).toBe(writeAfterScopeChange);
        await act(async () => finishScopeLoad([]));
    });

    test('an assessment load failure aborts sibling requests and reports the failure', async () => {
        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        const reportError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
        const siblingAborted = jest.fn();
        mockAssessmentsList.mockRejectedValueOnce(new Error('assessment request failed'));
        mockAssessmentsList.mockImplementationOnce((_variant, _project, signal) => new Promise((_, reject) => {
            signal!.addEventListener('abort', () => {
                siblingAborted();
                reject(new DOMException('Aborted', 'AbortError'));
            });
        }));

        fireEvent.click(screen.getByRole('button', { name: 'apply compare scope' }));

        expect(await screen.findByRole('alert')).toHaveTextContent('Failed to load data');
        expect(siblingAborted).toHaveBeenCalledTimes(1);
        reportError.mockRestore();
    });

    test('a failed reload still reports the failure', async () => {
        render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        mockVulnerabilitiesList.mockRejectedValueOnce(new Error('server error'));
        jest.spyOn(console, 'error').mockImplementation(() => undefined);

        announceWrite();

        expect(await screen.findByRole('alert')).toHaveTextContent('Failed to load data');
    });

    test('unmounting aborts the reload in flight', async () => {
        const { unmount } = render(<Explorer />, { wrapper: MemoryRouter });
        await waitFor(() => expect(mockAssessmentsList).toHaveBeenCalledTimes(1));
        const signals: AbortSignal[] = [];
        mockVulnerabilitiesList.mockImplementationOnce(abortable(signals));
        announceWrite();

        unmount();

        expect(signals[0].aborted).toBe(true);
    });
});
