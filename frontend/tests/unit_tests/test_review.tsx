import fetchMock from 'jest-fetch-mock';
fetchMock.enableMocks();

import { render, screen, waitFor, fireEvent, within, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import "@testing-library/jest-dom";
// @ts-expect-error TS6133
import React from 'react';

import AgentChat from '../../src/components/AgentChat';
import * as agentStore from '../../src/handlers/agentQueue';

import type { AgentAction, AgentRequestRecord } from '../../src/types/agent';

const { getAgentQueue } = agentStore;
let openedBefore = 0;
const chatOpenings = () => agentStore.getAgentChatRequest().nonce - openedBefore;

/** A stand-in for the backend AI queue: its stream, the requests it holds and the queue routes. */
let streams: Array<Map<string, (event: MessageEvent) => void>> = [];
let records: AgentRequestRecord[] = [];
let paused: { code: string; reason: string } | null = null;
type Posted = { conversation: string; source: string; context: Record<string, unknown>; actions: AgentAction[] };
let posted: Posted[] = [];
let routes: string[] = [];
/** The queue's answer to a POST: an error message (for every POST, or as computed for this one) or acceptance. */
let queueError: string | ((body: Posted) => string | undefined) | undefined;
const conversationOf = (item: AgentRequestRecord) => ({
    id: item.conversation_id, title: `Review ${item.title}`, kind: 'action', profile: null, archived: false,
    created_at: 1, last_used: 1, message_count: 0, usage: { cost: null, input_tokens: null, output_tokens: null }, live: null,
});
const publish = () => act(() => {
    let position = 0;
    records = records.map(item => ({ ...item, position: item.status === 'queued' ? ++position : null }));
    const data = JSON.stringify({ paused, requests: records, history: [], conversations: records.map(conversationOf) });
    streams.forEach(handlers => handlers.get('queue')?.({ data, lastEventId: '' } as MessageEvent));
});
const accept = (body: Posted) => {
    const created: AgentRequestRecord[] = [];
    const skipped: Array<{ key: string; request_id: string }> = [];
    for (const action of body.actions) {
        if (action.kind !== 'review') throw new Error('unexpected action');
        const key = `review:${action.assessment_id}`;
        const held = records.find(item => item.key === key);
        if (held) {
            skipped.push({ key, request_id: held.id });
            continue;
        }
        const id = `req-${action.assessment_id}-${posted.length}`;
        created.push({
            id, key, kind: 'review', lane: 'action', conversation_id: `conv-${id}`, source: body.source,
            title: `assessment ${action.assessment_id.slice(0, 8)}`, detail: '', model: 'auto', status: 'queued', error: null,
            error_code: null, position: null, created_at: 1, started_at: null, finished_at: null,
            context: body.context as AgentRequestRecord['context'], text: `Review ${action.assessment_id}`, vuln_id: null,
            assessment_id: action.assessment_id, timeout: 900, result: null,
        });
    }
    records = [...records, ...created];
    publish();
    return { requests: created.map(item => ({ id: item.id, key: item.key, conversation_id: item.conversation_id })), skipped };
};
const setReview = (id: string, status: AgentRequestRecord['status'], error: string | null = null) => {
    records = records.map(item => item.assessment_id === id ? { ...item, status, error } : item);
    publish();
};
const dropReviews = (...ids: string[]) => {
    records = records.filter(item => !ids.includes(item.assessment_id ?? ''));
    publish();
};
const queuedKeys = () => getAgentQueue().map(action => action.key);
/** Route the agent API to the fake backend queue, everything else to the current network mock. */
const serveAgentQueue = (agent: (path: string) => unknown = () => ({})) => {
    const serve = fetchMock.getMockImplementation()!;
    const json = (data: unknown, status = 200) => ({
        ok: status < 400, status, headers: { get: () => 'application/json' }, json: async () => data,
    }) as unknown as Response;
    fetchMock.mockImplementation(async (input, init) => {
        const path = String(input instanceof Request ? input.url : input);
        if (!path.startsWith('/api/agent')) return serve(input, init);
        if (path === '/api/agent/queue' && init?.method === 'POST') {
            const body = JSON.parse(String(init.body)) as Posted;
            posted.push(body);
            const error = typeof queueError === 'function' ? queueError(body) : queueError;
            return error ? json({ error }, 400) : json(accept(body), 202);
        }
        if (path.startsWith('/api/agent/queue')) {
            routes.push(`${init?.method} ${path}`);
            return json({});
        }
        return json(agent(path));
    });
};

jest.mock('../../src/components/TableGeneric', () => {
    const ReactMock = require('react');
    return {
        __esModule: true,
        default: ({ data, columns, search, onFilteredDataChange, selected, updateSelected, hoverField }: any) => {
            const val = (row: any, col: any) => (col.accessorKey ? row[col.accessorKey] : undefined);
            // Simulate TableGeneric emitting its filtered+sorted rows in display
            // order. The real component applies the text search internally; here
            // we approximate it with a substring match on vuln_id/id so tests can
            // assert that modal navigation follows the *displayed* rows, not the
            // pre-search `filteredAssessments` list.
            const displayedForNav = (typeof search === 'string' && search.length >= 1)
                ? data.filter((row: any) =>
                    String(row.vuln_id ?? row.id ?? '').toLowerCase().includes(search.toLowerCase()))
                : data;
            ReactMock.useEffect(() => {
                onFilteredDataChange?.(displayedForNav);
            }, [onFilteredDataChange, displayedForNav]);
            const selection = selected ?? {};
            const updateSelection = (next: Record<string, boolean>) => updateSelected?.(next);
            const isSelected = (row: any) => Boolean(selection[row.id]);
            const rowFor = (row: any) => ({
                original: row,
                getIsSelected: () => isSelected(row),
                getCanSelect: () => true,
                getToggleSelectedHandler: () => () => {
                    const next = { ...selection };
                    if (isSelected(row)) delete next[row.id];
                    else next[row.id] = true;
                    updateSelection(next);
                },
            });
            const selectedOnPage = displayedForNav.filter(isSelected);
            const allPageSelected = displayedForNav.length > 0 && selectedOnPage.length === displayedForNav.length;
            const table = {
                getIsAllPageRowsSelected: () => allPageSelected,
                getIsSomePageRowsSelected: () => selectedOnPage.length > 0 && !allPageSelected,
                getToggleAllPageRowsSelectedHandler: () => () => {
                    const next = { ...selection };
                    for (const row of displayedForNav) {
                        if (allPageSelected) delete next[row.id];
                        else next[row.id] = true;
                    }
                    updateSelection(next);
                },
            };
            return (
                <table data-testid="mock-table" data-search={search ?? ''}>
                    <thead>
                        <tr>
                            {columns.map((col: any, ci: number) => (
                                <th key={ci}>{typeof col.header === 'function' ? col.header({ column: col, table }) : col.header}</th>
                            ))}
                        </tr>
                    </thead>
                    <tbody>
                        {data.map((row: any, i: number) => (
                            <tr key={i} data-testid="mock-table-row"
                                title={row[hoverField]?.map((text: { content: string }) => text.content).join('\n')}
                                // Like TableGeneric, a ctrl/meta-click anywhere on a row toggles its selection.
                                onClick={(event: any) => {
                                    if (event.ctrlKey || event.metaKey) rowFor(row).getToggleSelectedHandler()();
                                }}>
                                {columns.map((col: any, ci: number) => (
                                    <td key={ci}>
                                        {col.cell ? col.cell({ row: rowFor(row), getValue: () => val(row, col) }) : null}
                                    </td>
                                ))}
                            </tr>
                        ))}
                    </tbody>
                </table>
            );
        },
    };
});

// The vulnerability modal is not exercised here; keep it inert but observable,
// and expose its callbacks so we can test the dismiss and no-op handler paths.
// Also surface the Previous/Next navigation props (vulnerabilities/currentIndex/
// onNavigate) so tests can assert on Review's nav wiring without re-testing
// VulnModal's own navigation UI (covered in test_vuln_modal.tsx).
jest.mock('../../src/components/VulnModal', () => ({
    __esModule: true,
    default: ({ vuln, projectId, variantId, onClose, appendAssessment, appendCVSS, patchVuln, vulnerabilities, currentIndex, onNavigate }: any) => (
        <div data-testid="vuln-modal" data-project-id={projectId} data-variant-id={variantId}>
            <div data-testid="vuln-modal-vuln-id">{vuln?.id}</div>
            <button onClick={() => { appendAssessment(); appendCVSS(); patchVuln(); }}>
                invoke-vuln-modal-callbacks
            </button>
            <button onClick={onClose}>close-vuln-modal</button>
            {vulnerabilities !== undefined && currentIndex !== undefined && (
                <div data-testid="vuln-modal-nav-info">
                    {`nav ${currentIndex} of ${vulnerabilities.length}`}
                </div>
            )}
            {onNavigate && (
                <>
                    <button onClick={() => onNavigate((currentIndex ?? 0) - 1)}>nav-prev</button>
                    <button onClick={() => onNavigate((currentIndex ?? 0) + 1)}>nav-next</button>
                </>
            )}
        </div>
    ),
}));

// Keep the real filename/timestamp helpers but stub the download so jsdom does
// not need URL.createObjectURL.
jest.mock('../../src/helpers/exportJson', () => ({
    __esModule: true,
    ...jest.requireActual('../../src/helpers/exportJson'),
    downloadJson: jest.fn(),
    downloadBlob: jest.fn(),
}));

import Review from '../../src/pages/Review';
import { downloadJson } from '../../src/helpers/exportJson';
import Assessments, { STATUS_VEX_TO_GRAPH } from '../../src/handlers/assessments';
import { AGENT_WRITE_EVENT } from '../../src/types/agent';

const mockedDownloadJson = downloadJson as jest.MockedFunction<typeof downloadJson>;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/**
 * Simulate the server's `/api/reviews/assessments` endpoint (backed by
 * `annotate_targets()`): one assessment in, one entry out — a "group" is now
 * just an assessment, so there is no bucketing left to do. Each entry's
 * `targets` are taken from the fixture's own `targets` array when it
 * provides one (multi-target fixtures), else derived from its flat
 * `packages`/`variant_id`. `vuln_texts` is looked up from whichever fixture
 * (across both the custom and AI lists) carries it for that vuln_id,
 * mirroring how the real route enriches assessments from the Vulnerability
 * model rather than from the assessment row itself.
 */
function toAssessments(list: any[], vulnTextsMap: Record<string, unknown[]>): any[] {
    return list.map((a: any) => {
        const targets = a.targets ?? (a.packages ?? []).map((pkg: string) => ({
            variant_id: a.variant_id ?? null,
            package: pkg,
            outdated: Boolean(a.outdated) || Boolean((a.superseded_map?.[pkg] ?? []).length),
        }));
        return {
            id: a.id,
            approval_fingerprint: a.approval_fingerprint,
            vuln_id: a.vuln_id,
            status: a.status,
            simplified_status: STATUS_VEX_TO_GRAPH[a.status] ?? `[invalid status] ${a.status}`,
            justification: a.justification ?? '',
            impact_statement: a.impact_statement ?? '',
            status_notes: a.status_notes ?? '',
            workaround: a.workaround ?? '',
            responses: a.responses ?? [],
            origin: a.origin ?? 'custom',
            timestamp: a.timestamp,
            ...(a.context_outdated ? { context_outdated: true } : {}),
            targets,
            vuln_texts: a.vuln_texts ?? vulnTextsMap[a.vuln_id] ?? [],
        };
    }).sort((a, b) => String(b.timestamp || '').localeCompare(String(a.timestamp || '')));
}

function buildVulnTextsMap(allItems: any[]): Record<string, unknown[]> {
    const map: Record<string, unknown[]> = {};
    for (const item of allItems) {
        if (item.vuln_id && !map[item.vuln_id] && item.vuln_texts) {
            map[item.vuln_id] = item.vuln_texts;
        }
    }
    return map;
}

const VARIANTS = [
    { id: 'v1', name: 'Variant Alpha', project_id: 'proj1' },
    { id: 'v2', name: 'Variant Beta', project_id: 'proj1' },
];

const PROJECTS = [{ id: 'proj1', name: 'Project One' }];

const RICH_PKG = 'pkgA@1.0.0::Organization: ACME Corp (info@acme.com)';

/** One custom assessment on a single package/variant. */
const makeAssessment = (id: string, variantId: string) => ({
    id,
    vuln_id: 'CVE-2020-1111',
    packages: ['pkgA@1.0.0'],
    variant_id: variantId,
    status: 'affected',
    status_notes: 'shared note',
    timestamp: '2024-01-01T00:00:00Z',
    origin: 'custom',
    responses: [],
});

/** One assessment covering several (variant, package) targets directly —
 *  what a real multi-target assessment row looks like, since a "group" is
 *  now just an assessment with more than one target. */
const makeMultiTargetAssessment = (
    id: string,
    vulnId: string,
    targets: Array<{ variantId: string; pkg: string; outdated?: boolean }>,
    extra: Record<string, unknown> = {},
) => ({
    id,
    vuln_id: vulnId,
    packages: [...new Set(targets.map(t => t.pkg))],
    status: 'affected',
    status_notes: 'shared note',
    timestamp: '2024-01-01T00:00:00Z',
    origin: 'custom',
    responses: [],
    targets: targets.map(t => ({
        variant_id: t.variantId, package: t.pkg, outdated: Boolean(t.outdated),
    })),
    ...extra,
});

/** A fully-populated assessment exercising every column's "value present" branch. */
const RICH_ASSESSMENT = {
    id: 'r1',
    vuln_id: 'CVE-2020-2222',
    packages: [RICH_PKG],
    variant_id: 'v1',
    status: 'not_affected',
    justification: 'code_not_reachable',
    impact_statement: 'no user impact',
    status_notes: 'reviewed carefully',
    workaround: 'apply upstream patch',
    timestamp: '2024-02-02T10:00:00Z',
    origin: 'custom',
    responses: [],
    vuln_texts: [{ title: 'description', content: 'a description' }],
};

/** An assessment with no packages/variant/details — exercises the "—" branches. */
const BARE_ASSESSMENT = {
    id: 'b1',
    vuln_id: 'CVE-2020-9999',
    packages: [],
    variant_id: undefined,
    status: 'affected',
    timestamp: '2024-03-03T00:00:00Z',
    origin: 'custom',
    responses: [],
};

const TIME_ESTIMATES = [
    {
        id: 'te-1',
        vuln_id: 'CVE-2020-3333', variant_id: 'v1',
        optimistic: 1, likely: 2, pessimistic: 4,
        optimistic_iso: 'PT1H', likely_iso: 'PT2H', pessimistic_iso: 'PT4H',
        vuln_texts: [{ title: 'description', content: 'te desc' }],
    },
    {
        id: 'te-2',
        vuln_id: 'CVE-2020-4444', variant_id: undefined,
        optimistic: 0, likely: 0, pessimistic: 0,
        optimistic_iso: 'PT0H', likely_iso: 'PT0H', pessimistic_iso: 'PT0H',
    },
];

const CUSTOM_CVSS = [
    { id: 'cvss-a', vuln_id: 'CVE-A', variant_id: 'v1', version: '3.1', vector_string: 'CVSS:3.1/AV:N', base_score: 9.5, author: 'alice', origin: 'custom', vuln_texts: [{ title: 'description', content: 'c' }] },
    { id: 'cvss-b', vuln_id: 'CVE-B', variant_id: undefined, version: '3.1', vector_string: 'CVSS:3.1/AV:L', base_score: 7.5, author: 'bob', origin: 'custom' },
    { id: 'cvss-c', vuln_id: 'CVE-C', variant_id: 'v1', version: '3.1', vector_string: 'CVSS:3.1/AV:A', base_score: 5.0, author: 'carol', origin: 'custom' },
    { id: 'cvss-d', vuln_id: 'CVE-D', variant_id: 'v1', version: '3.1', vector_string: 'CVSS:3.1/AV:P', base_score: 2.0, author: 'dan', origin: 'custom' },
    { id: 'cvss-e', vuln_id: 'CVE-E', variant_id: 'v1', version: '3.1', vector_string: 'CVSS:3.1/AV:N', base_score: 0, author: 'eve', origin: 'custom' },
    // Non-custom score is filtered out of the Custom CVSS tab.
    { id: 'cvss-f', vuln_id: 'CVE-F', variant_id: 'v1', version: '3.1', vector_string: 'x', base_score: 3, author: 'nvd', origin: 'nvd' },
];

type NetworkOpts = {
    te?: unknown[];
    cvss?: unknown[];
    aiReviewList?: unknown[];
    variants?: unknown[];
    projects?: unknown[];
    packages?: unknown[];
    packagesByVariant?: Record<string, unknown[]>;
    packagesGate?: Promise<void>;
    variantsGate?: Promise<void>;
    allVariantsGate?: Promise<void>;
    variantsOk?: boolean;
    mutationOk?: boolean;
    approvalError?: string;
    exportOk?: boolean;
    importResult?: Record<string, unknown>;
    vulnDetail?: unknown;
    vulnOk?: boolean;
    /** Keyed by assessment id — served from the AI-review-verdict endpoint. */
    reviews?: Record<string, unknown>;
    reviewsOk?: boolean;
    assessmentDetails?: Record<string, unknown>;
};

/**
 * Route every fetch the Review page makes. GET endpoints return the provided
 * review list / variants / projects; mutations (PUT / DELETE / POST) return a
 * 200 by default so the page treats them as successful.
 */
function mockNetwork(reviewList: unknown[] = [], opts: NetworkOpts = {}): void {
    const {
        te = [], cvss = [], aiReviewList = [],
        variants = VARIANTS, projects = PROJECTS,
        // Every variant ships the shared package by default so the editor's
        // package/variant compatibility gate does not disable the checkboxes.
        packages = [{ name: 'pkgA', version: '1.0.0' }], packagesByVariant, packagesGate,
        variantsGate, allVariantsGate, variantsOk = true,
        mutationOk = true, exportOk = true,
        importResult = {
            status: 'success', assessments_imported: 2, assessments_skipped: 1,
            cvss_imported: 1, time_estimates_imported: 1, errors: [],
        },
        vulnDetail = { id: 'CVE-2020-1111', version: '4.0', base_score: 5 },
        vulnOk = true,
        reviews = {},
        assessmentDetails = {},
    } = opts;

    fetchMock.resetMocks();
    fetchMock.mockResponse(async (req) => {
        const url = req.url;
        const method = req.method;
        if (method === 'GET') {
            if (url.includes('/api/reviews/assessments')) {
                const origin = new URL(url).searchParams.get('origin');
                const source = origin === 'ai' ? aiReviewList : reviewList;
                const vulnTextsMap = buildVulnTextsMap([...reviewList, ...aiReviewList]);
                return JSON.stringify(toAssessments(source, vulnTextsMap));
            }
            if (url.includes('/api/assessments/review/time-estimates')) return JSON.stringify(te);
            if (url.includes('/api/assessments/review/custom-cvss')) return JSON.stringify(cvss);
            if (url.includes('/api/assessments/review/export-custom-data')) {
                return exportOk
                    ? JSON.stringify({ version: 1, assessments: [] })
                    : { status: 500, body: JSON.stringify({}) };
            }
            if (url.includes('/api/assessments/review/export')) {
                return exportOk
                    ? JSON.stringify({ '@context': 'https://openvex.dev/ns/v0.2.0', statements: [] })
                    : { status: 500, body: JSON.stringify({}) };
            }
            if (url.includes('/api/assessment-reviews')) {
                return opts.reviewsOk === false ? { status: 503, body: '' } : JSON.stringify(reviews);
            }
            if (url.includes('/api/assessments/review/ai')) return JSON.stringify(aiReviewList);
            if (url.includes('/api/assessments/review')) return JSON.stringify(reviewList);
            const assessmentId = /\/api\/assessments\/([^/]+)$/.exec(url)?.[1];
            if (assessmentId) {
                if (assessmentId in assessmentDetails) return JSON.stringify(assessmentDetails[assessmentId]);
                const assessment = toAssessments([...reviewList, ...aiReviewList], {})
                    .find(item => item.id === decodeURIComponent(assessmentId));
                return JSON.stringify(assessment ?? {});
            }
            if (/\/api\/vulnerabilities\/[^/]+\/assessments/.test(url)) return JSON.stringify([]);
            if (/\/api\/vulnerabilities\/[^/]+\/variants/.test(url)) {
                if (variantsGate) await variantsGate;
                return variantsOk
                    ? JSON.stringify(variants)
                    : {status: 500, body: JSON.stringify({error: 'variant lookup failed'})};
            }
            if (url.includes('/api/packages')) {
                if (packagesGate) await packagesGate;
                const variant = new URL(url).searchParams.get('variant_id');
                return JSON.stringify((variant && packagesByVariant?.[variant]) ?? packages);
            }
            if (url.includes('/api/vulnerabilities/')) {
                return vulnOk
                    ? JSON.stringify(vulnDetail)
                    : { status: 500, body: JSON.stringify({}) };
            }
            if (url.includes('/api/variants')) {
                if (allVariantsGate) await allVariantsGate;
                return JSON.stringify(variants);
            }
            if (url.includes('/api/projects')) return JSON.stringify(projects);
            if (url.includes('/api/version')) return JSON.stringify({ version: 'unknown' });
            return JSON.stringify([]);
        }
        // Mutations (PUT / DELETE / POST)
        if (url.includes('/api/assessments/review/import-custom-data')) return JSON.stringify(importResult);
        if (url.includes('/api/assessments/review/import')) return JSON.stringify({ status: 'success' });
        if (url.includes('/api/assessments/review/export-update')) return JSON.stringify({ version: 1, assessments: [] });
        if (url.endsWith('/approve') && opts.approvalError) {
            return { status: 400, body: JSON.stringify({ error: opts.approvalError }) };
        }
        if (!mutationOk) return { status: 500, body: JSON.stringify({ status: 'error' }) };
        return JSON.stringify({ status: 'success' });
    });
}

const openEditor = async (user: ReturnType<typeof userEvent.setup>) => {
    const editBtn = await screen.findByTitle('Edit assessment');
    await user.click(editBtn);
    await screen.findByText('Apply to exact targets:');
};

const variantCheckbox = (name: string): HTMLInputElement =>
    screen.getByRole('checkbox', { name: `${name} / pkgA@1.0.0` }) as HTMLInputElement;

const putCalls = () =>
    fetchMock.mock.calls.filter(c => (c[1] as any)?.method === 'PUT');
const deleteCalls = () =>
    fetchMock.mock.calls.filter(c => (c[1] as any)?.method === 'DELETE');
const postCalls = () =>
    fetchMock.mock.calls.filter(c => (c[1] as any)?.method === 'POST');
const reconcileCalls = () =>
    postCalls().filter(c => String(c[0]).includes('/api/assessments/') && String(c[0]).endsWith('/reconcile'));

const fileInput = (): HTMLInputElement =>
    document.querySelector('input[type="file"]') as HTMLInputElement;

let restoreEventSource = () => {};
beforeEach(() => {
    agentStore.__resetAgentQueue();
    streams = [];
    records = [];
    paused = null;
    posted = [];
    routes = [];
    queueError = undefined;
    restoreEventSource = agentStore.__setEventSourceFactory(() => {
        const handlers = new Map<string, (event: MessageEvent) => void>();
        streams.push(handlers);
        return { addEventListener: (type: string, handler: (event: MessageEvent) => void) => handlers.set(type, handler),
            close: () => undefined, onerror: null } as unknown as EventSource;
    });
    mockedDownloadJson.mockClear();
    openedBefore = agentStore.getAgentChatRequest().nonce;
});
afterEach(() => restoreEventSource());

describe('Review — bulk AI reviews', () => {
    const network = (...args: Parameters<typeof mockNetwork>) => {
        mockNetwork(...args);
        serveAgentQueue();
    };

    test.each([
        { projectId: 'proj1' },
        { variantId: 'v1' },
        {},
    ])('queues a review of each selected user assessment, which the backend scopes, %j', async scope => {
        const multi = makeMultiTargetAssessment('multi', 'CVE-MULTI', [
            { variantId: 'v1', pkg: 'pkgA@1' },
            { variantId: 'v2', pkg: 'pkgB@2' },
        ]);
        network([
            multi,
            { ...makeAssessment('scan', 'v1'), origin: 'scan' },
            { ...makeAssessment('pending', 'v1'), origin: 'ai' },
            { ...makeAssessment('unselected', 'v1'), vuln_id: 'CVE-UNSELECTED' },
        ]);
        render(<Review {...scope} />);
        const user = userEvent.setup();
        expect(screen.queryByRole('button', { name: /Review selected with AI/ })).not.toBeInTheDocument();
        const checkboxes = await screen.findAllByTitle('Select');
        await user.click(checkboxes[0]);
        await user.click(checkboxes[1]);
        await user.click(checkboxes[2]);
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (1)' }));

        await waitFor(() => expect(posted).toHaveLength(1));
        expect(posted[0]).toEqual({
            conversation: 'per-action', source: 'Review',
            context: { page: 'review', ...('projectId' in scope ? { projectId: 'proj1' } : {}), view: { section: 'assessments' } },
            actions: [{ kind: 'review', assessment_id: 'multi' }],
        });
        await waitFor(() => expect(chatOpenings()).toBe(1));
        expect(agentStore.getAgentChatRequest().taskId).toBe(getAgentQueue()[0].id);
        expect(screen.getByText('Delete selected (3)')).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Review selected with AI (queued, position 1)' })).toHaveTextContent('Queued · #1');
    });

    test('select-all queues each review once; running or queued reviews are not posted again', async () => {
        network([makeAssessment('a1', 'v1'), makeAssessment('a2', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findAllByTitle('Select');
        await user.click(screen.getByTitle('Select all'));
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (2)' }));
        await waitFor(() => expect(queuedKeys()).toEqual(['review:a1', 'review:a2']));
        expect(posted[0].actions).toEqual([{ kind: 'review', assessment_id: 'a1' }, { kind: 'review', assessment_id: 'a2' }]);
        // Queued reviews are not queued again; the button opens them in the agent chat instead.
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (queued, position 1)' }));
        expect(posted).toHaveLength(1);
        expect(agentStore.getAgentChatRequest().taskId).toBe(getAgentQueue()[0].id);
        setReview('a1', 'running');
        expect(screen.getByRole('button', { name: 'Review selected with AI (running)' })).toHaveTextContent('Running…');
        dropReviews('a1');
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (1)' }));
        await waitFor(() => expect(queuedKeys()).toEqual(['review:a2', 'review:a1']));
        expect(posted[1].actions).toEqual([{ kind: 'review', assessment_id: 'a1' }]);
    });

    test('does not open the chat when the backend rejects the reviews', async () => {
        network([makeAssessment('a1', 'v1'), makeAssessment('a2', 'v1')]);
        queueError = 'Assessment a2 targets more than one project.';
        render(<Review variantId="v1" />);
        const user = userEvent.setup();
        await screen.findAllByTitle('Select');
        await user.click(screen.getByTitle('Select all'));
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (2)' }));
        expect(await screen.findByText(/Unable to queue AI reviews: Error: Assessment a2 targets more than one project/)).toBeInTheDocument();
        expect(getAgentQueue()).toEqual([]);
        expect(chatOpenings()).toBe(0);
        expect(screen.getByRole('button', { name: 'Review selected with AI (2)' })).toBeEnabled();
        expect(screen.getByText('Delete selected (2)')).toBeInTheDocument();
    });

    test('queues a selection over the backend limit in batches and reports a later batch failing', async () => {
        const limit = jest.replaceProperty(agentStore as { ACTIONS_PER_REQUEST: number }, 'ACTIONS_PER_REQUEST', 2);
        try {
            network([makeAssessment('a0', 'v1'), makeAssessment('a1', 'v1'), makeAssessment('a2', 'v1')]);
            queueError = body => body.actions.length === 1 ? 'The web server is busy.' : undefined;
            render(<Review variantId="v1" />);
            const user = userEvent.setup();
            await screen.findAllByTitle('Select');
            await user.click(screen.getByTitle('Select all'));
            await user.click(screen.getByRole('button', { name: 'Review selected with AI (3)' }));
            expect(await screen.findByText(
                'Queued 2 of 3 AI reviews; the rest failed: Error: The web server is busy.',
            )).toBeInTheDocument();
            expect(posted.map(body => body.actions)).toEqual([
                [{ kind: 'review', assessment_id: 'a0' }, { kind: 'review', assessment_id: 'a1' }],
                [{ kind: 'review', assessment_id: 'a2' }],
            ]);
            expect(agentStore.getAgentChatRequest().taskId).toBe('req-a0-1');
            expect(chatOpenings()).toBe(1);
        } finally {
            limit.restore();
        }
    });

    test('reviews removed from the queue, here or in another tab, can be queued again without altering selection', async () => {
        network([makeAssessment('a1', 'v1'), makeAssessment('a2', 'v1')]);
        render(<Review />);
        const user = userEvent.setup();
        await screen.findAllByTitle('Select');
        await user.click(screen.getByTitle('Select all'));
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (2)' }));
        await waitFor(() => expect(queuedKeys()).toHaveLength(2));
        dropReviews('a1');
        expect(queuedKeys()).toEqual(['review:a2']);
        expect(screen.getByRole('button', { name: 'Review selected with AI (1)' })).toBeEnabled();
        dropReviews('a2');
        expect(getAgentQueue()).toEqual([]);
        expect(screen.getByRole('button', { name: 'Review selected with AI (2)' })).toBeEnabled();
        expect(screen.getByText('Delete selected (2)')).toBeInTheDocument();
    });

    test('opens the main agent chat instead of rendering a review chat', async () => {
        network([makeAssessment('a1', 'v1')]);
        render(<Review />);
        const user = userEvent.setup();
        await user.click((await screen.findAllByTitle('Select'))[0]);
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (1)' }));
        await waitFor(() => expect(chatOpenings()).toBe(1));
        // Each selected assessment is reviewed in its own conversation.
        expect(agentStore.getAgentConversation(getAgentQueue()[0].conversationId).title).toBe('Review assessment a1');
        expect(screen.queryByRole('complementary')).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'AI review chat' })).not.toBeInTheDocument();
        expect(screen.queryByRole('log', { name: 'Agent conversation' })).not.toBeInTheDocument();
        expect(screen.getByText('Delete selected (1)')).toBeInTheDocument();
    });

    test('a failed review links to its request until it is removed', async () => {
        network([makeAssessment('a1', 'v1'), makeAssessment('a2', 'v1')]);
        render(<Review />);
        const user = userEvent.setup();
        await screen.findAllByTitle('Select');
        await user.click(screen.getByTitle('Select all'));
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (2)' }));
        await waitFor(() => expect(queuedKeys()).toHaveLength(2));
        setReview('a1', 'failed', 'Review provider unavailable');
        expect(screen.getByRole('button', { name: 'Review selected with AI (failed)' })).toHaveTextContent('Failed · view');
        dropReviews('a1');
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (1)' }));
        await waitFor(() => expect(queuedKeys()).toEqual(['review:a2', 'review:a1']));
        expect(screen.getByText('Delete selected (2)')).toBeInTheDocument();
    });

    test('switching scope keeps queued requests and does not queue the same review twice', async () => {
        network([makeAssessment('a1', 'v1')]);
        const { rerender, unmount } = render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await user.click((await screen.findAllByTitle('Select'))[0]);
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (1)' }));
        await waitFor(() => expect(getAgentQueue()).toHaveLength(1));
        rerender(<Review variantId="v1" />);
        expect(await screen.findByRole('button', { name: 'Review selected with AI (queued, position 1)' })).toBeInTheDocument();
        unmount();
        expect(posted).toHaveLength(1);
        expect(routes).toEqual([]);
    });

    test('does not expose bulk review in the pending AI, time estimate or CVSS tabs', async () => {
        network([makeAssessment('a1', 'v1')], {
            aiReviewList: [{ ...makeAssessment('ai1', 'v1'), origin: 'ai' }],
            te: TIME_ESTIMATES, cvss: CUSTOM_CVSS,
        });
        render(<Review />);
        const user = userEvent.setup();
        await screen.findAllByTitle('Select');
        for (const tab of ['AI assessments', 'Time Estimates', 'Custom CVSS']) {
            await user.click(screen.getByRole('button', { name: new RegExp(`^${tab}`, 'i') }));
            await user.click(screen.getAllByTitle('Select')[0]);
            expect(screen.queryByRole('button', { name: /Review selected with AI/ })).not.toBeInTheDocument();
        }
    });

    test('refreshes reviews after an agent write without losing the queue or selection', async () => {
        network([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await user.click((await screen.findAllByTitle('Select'))[0]);
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (1)' }));
        await waitFor(() => expect(getAgentQueue()).toHaveLength(1));
        const requestsBefore = fetchMock.mock.calls.length;
        act(() => { window.dispatchEvent(new CustomEvent(AGENT_WRITE_EVENT, { detail: { tool: 'write_assessment_review' } })); });
        await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(requestsBefore));
        expect(getAgentQueue()).toHaveLength(1);
        expect(screen.getByText('Delete selected (1)')).toBeInTheDocument();
    });

    test('waits for all Review reads before replaying a queued write after an assessment list fails', async () => {
        network([makeAssessment('a1', 'v1')]);
        queueError = 'Queue is unavailable.';
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await user.click((await screen.findAllByTitle('Select'))[0]);
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (1)' }));
        const mutationMessage = await screen.findByText(/Unable to queue AI reviews: Error: Queue is unavailable/);

        let releaseAiList!: () => void;
        let releaseReviews!: () => void;
        const aiList = new Promise<void>(resolve => { releaseAiList = resolve; });
        const reviews = new Promise<void>(resolve => { releaseReviews = resolve; });
        const respond = async (request: Request) => {
            const url = new URL(request.url);
            if (url.pathname === '/api/assessment-reviews') {
                await reviews;
                return '{}';
            }
            if (url.searchParams.get('origin') === 'ai') {
                await aiList;
                return '[]';
            }
            return { status: 500, body: 'Assessment list unavailable' };
        };
        fetchMock.mockResponseOnce(respond).mockResponseOnce(respond).mockResponseOnce(respond);
        const requestsBefore = fetchMock.mock.calls.length;
        const announce = () => window.dispatchEvent(new CustomEvent(AGENT_WRITE_EVENT, { detail: { tool: 'write_assessment_review' } }));
        await act(async () => { announce(); announce(); });
        expect(fetchMock).toHaveBeenCalledTimes(requestsBefore + 3);

        await act(async () => { releaseAiList(); });
        expect(fetchMock).toHaveBeenCalledTimes(requestsBefore + 3);

        let finishRecovery!: () => void;
        const recovery = new Promise<void>(resolve => { finishRecovery = resolve; });
        fetchMock.mockResponseOnce(async () => { await recovery; return '[]'; });
        await act(async () => { releaseReviews(); });
        const warning = await screen.findByText('Failed to refresh review data after an AI write.');
        expect(screen.getByText('Delete selected (1)')).toBeInTheDocument();
        await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(requestsBefore + 6));
        await act(async () => { finishRecovery(); });
        expect(warning).not.toBeInTheDocument();
        expect(mutationMessage).toBeInTheDocument();
    });

    test('refreshes a new variant without waiting for or applying old variant reads', async () => {
        network([makeAssessment('a1', 'v1')]);
        const { rerender } = render(<Review variantId="v1" />);
        await screen.findAllByTitle('Select');
        let release!: () => void;
        const pending = new Promise<void>(resolve => { release = resolve; });
        const stale = async (request: Request) => {
            await pending;
            return request.url.includes('/assessment-reviews') ? '{}' : '[]';
        };
        fetchMock.mockResponseOnce(stale).mockResponseOnce(stale).mockResponseOnce(stale);
        const announce = () => window.dispatchEvent(new CustomEvent(AGENT_WRITE_EVENT));
        await act(async () => { announce(); announce(); });
        rerender(<Review variantId="v2" />);
        await screen.findAllByTitle('Select');
        const before = fetchMock.mock.calls.length;
        await act(async () => { announce(); });
        expect(fetchMock).toHaveBeenCalledTimes(before + 3);
        await act(async () => { release(); });
        expect(screen.getAllByTitle('Select')).not.toHaveLength(0);
        expect(fetchMock).toHaveBeenCalledTimes(before + 3);
    });

    test('the agent chat follows the backend queue: running, failed elsewhere, retry, and paused', async () => {
        mockNetwork([makeAssessment('a1', 'v1'), makeAssessment('a2', 'v1'), makeAssessment('a3', 'v1')]);
        serveAgentQueue(path => path.endsWith('/models') ? { models: [{ id: 'auto', name: 'Auto' }] } : {
            authenticated: true, configured: true, provider: 'local', login: null, messages: [],
            model: 'auto', usage: { cost: null, input_tokens: null, output_tokens: null },
        });
        render(<><Review variantId="v1" /><AgentChat context={{ page: 'review' }} onClose={() => {}} /></>);
        const user = userEvent.setup();
        await screen.findAllByTitle('Select');
        await user.click(screen.getByTitle('Select all'));
        await user.click(screen.getByRole('button', { name: 'Review selected with AI (3)' }));
        await waitFor(() => expect(queuedKeys()).toHaveLength(3));
        setReview('a1', 'running');
        expect(screen.getByRole('button', { name: 'Review selected with AI (running)' })).toBeInTheDocument();
        // The chat stays on the first review while another one fails.
        await screen.findByRole('heading', { name: /Review assessment a1/ });
        setReview('a1', 'done');
        dropReviews('a1');
        setReview('a2', 'failed', 'Review provider unavailable');
        expect(await screen.findByText('AI request failed: assessment a2.')).toBeInTheDocument();
        expect(screen.getByRole('textbox', { name: 'Message the agent' })).toBeEnabled();
        expect(screen.getByRole('button', { name: 'Review selected with AI (1)' })).toBeEnabled();
        await user.click(screen.getByRole('button', { name: 'View' }));
        expect(screen.getByRole('heading', { name: /Review assessment a2/ })).toBeInTheDocument();
        expect(screen.getByRole('alert')).toHaveTextContent('Review provider unavailable');
        await user.click(screen.getByRole('button', { name: 'Retry failed action' }));
        expect(routes).toEqual([`POST /api/agent/queue/requests/${getAgentQueue()[0].id}/retry`]);
        setReview('a2', 'queued');
        await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());

        paused = { code: 'not_ready', reason: 'Sign in to the model provider.' };
        publish();
        expect(screen.getByText('AI queue paused: Sign in to the model provider.')).toBeInTheDocument();
        expect(screen.getByRole('button', { name: /^AI queue \(2\), paused$/ })).toBeInTheDocument();
    });
});

describe('Review — editing "Apply to variants"', () => {
    test('Escape asks before discarding an in-progress assessment edit', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        await user.click(variantCheckbox('Variant Beta'));
        await user.keyboard('{Escape}');

        expect(screen.getByText('Discard assessment changes?')).toBeInTheDocument();
        expect(screen.getByText('Apply to exact targets:')).toBeInTheDocument();

        await user.click(screen.getByRole('button', { name: 'Keep editing' }));
        expect(screen.queryByText('Discard assessment changes?')).not.toBeInTheDocument();
        expect(screen.getByText('Apply to exact targets:')).toBeInTheDocument();
    });

    test('adding a variant waits for confirmation of the shared Notes and saves the reviewed draft once', async () => {
        const originalNotes = 'Only Variant Alpha: the update path relates to R1 and T2.';
        const revisedNotes = '  The update path was verified on both targets.  ';
        mockNetwork([{ ...makeAssessment('a1', 'v1'), status_notes: originalNotes }]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        const confirmationName = 'Do these Notes apply to the new targets?';

        await openEditor(user);

        // Alpha is pre-selected (the row's current variant); Beta is not.
        expect(variantCheckbox('Variant Alpha').checked).toBe(true);
        expect(variantCheckbox('Variant Beta').checked).toBe(false);

        await user.click(variantCheckbox('Variant Beta'));
        await user.click(screen.getByText('Save Changes'));
        const dialog = screen.getByRole('dialog', { name: confirmationName });
        const editor = screen.getByPlaceholderText(/Free text notes/).closest('[role="dialog"]');
        expect(editor?.closest('[inert]')).not.toBeNull();
        expect(dialog).toHaveFocus();
        await user.tab({ shift: true });
        expect(within(dialog).getByRole('button', { name: 'Confirm and save' })).toHaveFocus();
        await user.tab({ shift: true });
        expect(within(dialog).getByRole('button', { name: 'Back to edit' })).toHaveFocus();
        expect(reconcileCalls()).toHaveLength(0);

        await user.keyboard('{Enter}');
        expect(screen.queryByRole('dialog', { name: confirmationName })).not.toBeInTheDocument();
        expect(editor?.closest('[inert]')).toBeNull();
        expect(screen.getByText('Save Changes')).toHaveFocus();
        expect(reconcileCalls()).toHaveLength(0);
        expect(variantCheckbox('Variant Beta')).toBeChecked();
        const notes = screen.getByPlaceholderText(/Free text notes/);
        expect(notes).toHaveValue(originalNotes);
        await user.clear(notes);
        await user.type(notes, revisedNotes);

        await user.click(screen.getByText('Save Changes'));
        const confirmation = screen.getByRole('dialog', { name: confirmationName });
        expect(reconcileCalls()).toHaveLength(0);
        await user.dblClick(within(confirmation).getByRole('button', { name: 'Confirm and save' }));
        await screen.findByText('Assessment updated successfully!');
        expect(reconcileCalls()).toHaveLength(1);

        const body = JSON.parse((reconcileCalls()[0][1] as any).body);
        expect(body.status_notes).toBe(revisedNotes);
        expect(body.variant_ids).toEqual(['v1', 'v2']);
        expect(body.packages).toEqual(['pkgA@1.0.0']);
        expect(body.targets).toEqual([
            { package: 'pkgA@1.0.0', variant_id: 'v1' },
            { package: 'pkgA@1.0.0', variant_id: 'v2' },
        ]);
        expect(body.update_timestamp).toBe(false);
        expect(body.timestamp).toBe('2024-01-01T00:00:00Z');
        expect(putCalls()).toHaveLength(0);
        expect(deleteCalls()).toHaveLength(0);
    });

    test('adding a package to an existing variant also requires confirmation without filling other pairs', async () => {
        mockNetwork([
            makeMultiTargetAssessment('a1', 'CVE-2020-1111', [
                { variantId: 'v1', pkg: 'pkgA@1.0.0' },
                { variantId: 'v2', pkg: 'pkgB@2.0.0' },
            ]),
        ], {
            packagesByVariant: {
                v1: [{ name: 'pkgA', version: '1.0.0' }, { name: 'pkgB', version: '2.0.0' }],
                v2: [{ name: 'pkgA', version: '1.0.0' }, { name: 'pkgB', version: '2.0.0' }],
            },
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        await user.click(screen.getByRole('checkbox', { name: 'Variant Alpha / pkgB@2.0.0' }));
        await user.click(screen.getByText('Save Changes'));
        const confirmation = screen.getByRole('dialog', { name: 'Do these Notes apply to the new targets?' });
        expect(reconcileCalls()).toHaveLength(0);
        await user.click(within(confirmation).getByRole('button', { name: 'Confirm and save' }));
        await screen.findByText('Assessment updated successfully!');

        expect(reconcileCalls()).toHaveLength(1);
        const body = JSON.parse((reconcileCalls()[0][1] as any).body);
        expect(body.targets).toEqual([
            { variant_id: 'v1', package: 'pkgA@1.0.0' },
            { variant_id: 'v1', package: 'pkgB@2.0.0' },
            { variant_id: 'v2', package: 'pkgB@2.0.0' },
        ]);
    });

    test('adding a target with whitespace-only Notes saves without confirmation', async () => {
        mockNetwork([{ ...makeAssessment('a1', 'v1'), status_notes: '  \n  ' }]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        await user.click(variantCheckbox('Variant Beta'));
        await user.click(screen.getByText('Save Changes'));
        await screen.findByText('Assessment updated successfully!');

        expect(reconcileCalls()).toHaveLength(1);
        expect(screen.queryByRole('dialog', { name: 'Do these Notes apply to the new targets?' })).not.toBeInTheDocument();
    });

    test('unchecking one target of a multi-target assessment reconciles without deleting its row', async () => {
        mockNetwork([makeMultiTargetAssessment('a1', 'CVE-2020-1111', [
            { variantId: 'v1', pkg: 'pkgA@1.0.0' },
            { variantId: 'v2', pkg: 'pkgA@1.0.0' },
        ])]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);

        // Both variants start selected.
        expect(variantCheckbox('Variant Alpha').checked).toBe(true);
        expect(variantCheckbox('Variant Beta').checked).toBe(true);

        await user.click(variantCheckbox('Variant Beta'));
        await user.click(screen.getByText('Save Changes'));

        await waitFor(() => {
            expect(reconcileCalls()).toHaveLength(1);
        });

        const body = JSON.parse((reconcileCalls()[0][1] as any).body);
        expect(body.variant_ids).toEqual(['v1']);
        expect(body.targets).toEqual([
            { package: 'pkgA@1.0.0', variant_id: 'v1' },
        ]);
        expect(putCalls()).toHaveLength(0);
        expect(deleteCalls()).toHaveLength(0);
    });

    test('editing only the Notes reconciles exactly once without confirmation', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        await user.type(screen.getByPlaceholderText(/Free text notes/), ' revised');
        await user.click(screen.getByText('Save Changes'));

        await waitFor(() => {
            expect(reconcileCalls()).toHaveLength(1);
        });

        const body = JSON.parse((reconcileCalls()[0][1] as any).body);
        expect(body.status_notes).toBe('shared note revised');
        expect(putCalls()).toHaveLength(0);
        expect(deleteCalls()).toHaveLength(0);
    });

    test('edits sparse disjoint targets with the exact compatibility matrix', async () => {
        mockNetwork([
            makeMultiTargetAssessment('a1', 'CVE-2020-1111', [
                {variantId: 'v1', pkg: 'pkgA@1.0.0'},
                {variantId: 'v2', pkg: 'pkgB@2.0.0'},
            ]),
        ], {
            packages: [
                {name: 'pkgA', version: '1.0.0'},
                {name: 'pkgB', version: '2.0.0'},
            ],
            packagesByVariant: {
                v1: [{name: 'pkgA', version: '1.0.0'}],
                v2: [{name: 'pkgB', version: '2.0.0'}],
            },
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        expect(screen.getByRole('checkbox', {name: 'Variant Alpha / pkgA@1.0.0'})).toBeChecked();
        expect(screen.getByRole('checkbox', {name: 'Variant Beta / pkgB@2.0.0'})).toBeChecked();
        expect(screen.getByRole('checkbox', {name: 'Variant Alpha / pkgB@2.0.0'})).toBeDisabled();
        expect(screen.getByRole('checkbox', {name: 'Variant Beta / pkgA@1.0.0'})).toBeDisabled();

        await user.click(screen.getByText('Save Changes'));
        await waitFor(() => expect(reconcileCalls()).toHaveLength(1));
        const body = JSON.parse((reconcileCalls()[0][1] as any).body);
        expect(body.targets).toEqual([
            {variant_id: 'v1', package: 'pkgA@1.0.0'},
            {variant_id: 'v2', package: 'pkgB@2.0.0'},
        ]);
    });

    test('removing every target requires deletion confirmation', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        await user.click(variantCheckbox('Variant Alpha'));
        await user.click(screen.getByText('Save Changes'));

        expect(await screen.findByText(/No targets remain/)).toBeInTheDocument();
        expect(reconcileCalls()).toHaveLength(0);

        await user.click(screen.getByRole('button', {name: 'Keep editing'}));
        expect(screen.getByText('Apply to exact targets:')).toBeInTheDocument();
        expect(reconcileCalls()).toHaveLength(0);

        await user.click(screen.getByText('Save Changes'));
        await user.click(await screen.findByRole('button', {name: 'Yes, delete'}));
        await waitFor(() => expect(reconcileCalls()).toHaveLength(1));
        const body = JSON.parse((reconcileCalls()[0][1] as any).body);
        expect(body.variant_ids).toEqual([]);
        expect(body.targets).toEqual([]);
        expect(deleteCalls()).toHaveLength(0);
    });

    test('compatibility loading does not flash an error banner', async () => {
        let releasePackages!: () => void;
        const packagesGate = new Promise<void>(resolve => { releasePackages = resolve; });
        mockNetwork([makeAssessment('a1', 'v1')], {packagesGate});
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByTitle('Edit assessment'));
        expect(await screen.findByText('Checking for previous package versions…')).toBeInTheDocument();
        expect(screen.queryByText(/Target compatibility is unavailable/)).not.toBeInTheDocument();

        await act(async () => releasePackages());
        expect(await screen.findByText('Apply to exact targets:')).toBeInTheDocument();
        expect(screen.queryByText(/Target compatibility is unavailable/)).not.toBeInTheDocument();
    });

    test('saving before variants resolve cannot expand sparse targets', async () => {
        let releaseVariants!: () => void;
        const variantsGate = new Promise<void>(resolve => { releaseVariants = resolve; });
        mockNetwork([
            makeMultiTargetAssessment('a1', 'CVE-2020-1111', [
                {variantId: 'v1', pkg: 'pkgA@1.0.0'},
                {variantId: 'v2', pkg: 'pkgB@2.0.0'},
            ]),
        ], {
            variantsGate,
            packages: [
                {name: 'pkgA', version: '1.0.0'},
                {name: 'pkgB', version: '2.0.0'},
            ],
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByTitle('Edit assessment'));
        await user.click(screen.getByText('Save Changes'));

        expect(await screen.findByText('Target compatibility is still loading')).toBeInTheDocument();
        expect(reconcileCalls()).toHaveLength(0);

        await act(async () => releaseVariants());
        await screen.findByText('Apply to exact targets:');
    });

    test('saving after variant lookup fails cannot expand sparse targets', async () => {
        mockNetwork([
            makeMultiTargetAssessment('a1', 'CVE-2020-1111', [
                {variantId: 'v1', pkg: 'pkgA@1.0.0'},
                {variantId: 'v2', pkg: 'pkgB@2.0.0'},
            ]),
        ], {variantsOk: false});
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByTitle('Edit assessment'));
        expect(await screen.findByText('Target compatibility is unavailable. Try again.')).toBeInTheDocument();
        await user.click(screen.getByText('Save Changes'));

        expect(reconcileCalls()).toHaveLength(0);
        expect(screen.getAllByText('Target compatibility is unavailable. Try again.').length).toBeGreaterThan(0);
    });

    test('a successful edit reports success and notifies the parent', async () => {
        const onChanged = jest.fn();
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" onAssessmentChanged={onChanged} />);
        const user = userEvent.setup();

        await openEditor(user);
        await user.click(screen.getByText('Save Changes'));

        await screen.findByText('Assessment updated successfully!');
        expect(onChanged).toHaveBeenCalledWith(expect.objectContaining({ type: 'update', vulnId: 'CVE-2020-1111' }));
        expect(fetchMock.mock.calls.filter(([url, init]) =>
            String(url).includes('/api/assessment-reviews')
            && (!init?.method || init.method === 'GET')
        )).toHaveLength(2);
    });

    test('a failed edit reports an error', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { mutationOk: false });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        await user.click(screen.getByText('Save Changes'));

        await screen.findByText('Failed to update assessment.');
    });

    test('pressing Escape closes the editor without saving', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        fireEvent.keyDown(document, { key: 'Escape' });

        await waitFor(() => {
            expect(screen.queryByText('Apply to exact targets:')).not.toBeInTheDocument();
        });
    });

    test('clicking the modal backdrop closes the editor', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openEditor(user);
        fireEvent.mouseDown(screen.getByTestId('modal-backdrop'));

        await waitFor(() => {
            expect(screen.queryByText('Apply to exact targets:')).not.toBeInTheDocument();
        });
    });
});

// ===========================================================================
// Loading & error states
// ===========================================================================

describe('Review — loading and error states', () => {
    test('shows a loading spinner before data resolves', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        expect(screen.getByText('Loading assessments...')).toBeInTheDocument();
        await screen.findByTitle('Edit assessment');
    });

    test('shows an error message when the review list fails to load', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse(async (req) => {
            const url = req.url;
            if (url.includes('/api/assessments/review/time-estimates')) return JSON.stringify([]);
            if (url.includes('/api/assessments/review/custom-cvss')) return JSON.stringify([]);
            if (url.includes('/api/reviews/assessments')) return { status: 500, body: 'boom' };
            if (url.includes('/api/variants')) return JSON.stringify(VARIANTS);
            if (url.includes('/api/projects')) return JSON.stringify(PROJECTS);
            return JSON.stringify([]);
        });
        render(<Review projectId="proj1" />);
        await screen.findByText('Failed to load review data');
    });
});

// ===========================================================================
// Rendering columns & tabs
// ===========================================================================

describe('Review — rendering columns and tabs', () => {
    test('renders populated and empty assessment columns', async () => {
        mockNetwork([RICH_ASSESSMENT, BARE_ASSESSMENT]);
        render(<Review projectId="proj1" />);

        expect(await screen.findByText('pkgA@1.0.0')).toBeInTheDocument();
        expect(screen.getByText('ACME Corp')).toBeInTheDocument();
        expect(screen.getByText('Not affected')).toBeInTheDocument();
        expect(screen.getByText('code not reachable')).toBeInTheDocument();
        expect(screen.getByText('no user impact')).toBeInTheDocument();
        expect(screen.getByText('reviewed carefully')).toBeInTheDocument();
        expect(screen.getByText('apply upstream patch')).toBeInTheDocument();
        expect(screen.getAllByText('Variant Alpha').length).toBeGreaterThan(0);
        // Empty-value placeholders from the bare row
        expect(screen.getAllByText('—').length).toBeGreaterThan(0);
    });

    test('shows outdated on the affected variant instead of the status', async () => {
        mockNetwork([makeMultiTargetAssessment('a1', 'CVE-2020-1111', [
            { variantId: 'v1', pkg: 'pkgA@1.0.0', outdated: true },
            { variantId: 'v2', pkg: 'pkgA@1.0.0', outdated: false },
        ])]);
        render(<Review projectId="proj1" />);

        const outdatedBadges = await screen.findAllByText('Outdated');
        const outdated = outdatedBadges.find(element =>
            element.classList.contains('tracking-wide')
        );
        expect(outdated?.parentElement).toHaveTextContent(/Variant Alpha.*Outdated/);
        expect(screen.getByText('Variant Beta').closest('span')).not.toHaveTextContent('Outdated');
        expect(screen.getByText('Exploitable').closest('td')).not.toHaveTextContent('Outdated');
    });

    test('orders the tabs Assessments, AI Assessments, Time Estimates, Custom CVSS', async () => {
        mockNetwork([]);
        render(<Review projectId="proj1" />);
        await screen.findByText('No handmade assessments found');

        const tabs = screen.getAllByRole('button', { pressed: undefined })
            .filter(button => button.hasAttribute('aria-pressed'))
            .map(button => button.textContent);
        expect(tabs).toEqual(['Assessments', 'AI Assessments', 'Time Estimates', 'Custom CVSS']);
    });

    test('shows the assessments empty state when there are none', async () => {
        mockNetwork([]);
        render(<Review projectId="proj1" />);
        await screen.findByText('No handmade assessments found');
    });

    test('switches to the Time Estimates tab and renders its columns', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { te: TIME_ESTIMATES });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('Time Estimates'));

        expect(await screen.findByText('CVE-2020-3333')).toBeInTheDocument();
        expect(screen.getByText('1h')).toBeInTheDocument();
        expect(screen.getByText('2h')).toBeInTheDocument();
        expect(screen.getByText('4h')).toBeInTheDocument();
    });

    test('shows the time-estimates empty state', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { te: [] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('Time Estimates'));
        await screen.findByText('No time estimates found');
    });

    test('switches to the Custom CVSS tab and renders its score colors', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { cvss: CUSTOM_CVSS });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        // Only the 5 custom-origin scores are shown (the nvd one is filtered out).
        await user.click(screen.getByText('Custom CVSS'));

        expect(await screen.findByText('9.5')).toBeInTheDocument();
        expect(screen.getByText('7.5')).toBeInTheDocument();
        expect(screen.getByText('5.0')).toBeInTheDocument();
        expect(screen.getByText('2.0')).toBeInTheDocument();
        expect(screen.getByText('0.0')).toBeInTheDocument();
        expect(screen.getByText('alice')).toBeInTheDocument();
    });

    test('shows the custom-cvss empty state', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { cvss: [] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('Custom CVSS'));
        await screen.findByText('No custom CVSS scores found');
    });
});

// ===========================================================================
// AI Assessments tab
// ===========================================================================

describe('Review — AI Assessments tab', () => {
    test('switches to the AI Assessments tab and renders pending rows with actions', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));

        expect(await screen.findByTitle('Approve AI suggestion')).toBeInTheDocument();
        expect(screen.getByTitle('Reject AI suggestion')).toBeInTheDocument();
    });

    test('flags AI assessments generated before the variant context changed', async () => {
        mockNetwork([], {
            aiReviewList: [
                { ...makeAssessment('ai1', 'v1'), context_outdated: true },
                makeAssessment('ai2', 'v1'),
            ],
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('AI Assessments'));
        await screen.findAllByTitle('Approve AI suggestion');

        expect(screen.getAllByTitle(/Context outdated/)).toHaveLength(1);
    });

    test('hides the AI review filter on the AI Assessments tab but shows it on Assessments', async () => {
        // AI-origin assessments are never reviewed (the feature is gated to
        // origin === "custom"), so the "AI review" filter is a no-op there;
        // it should not render on that tab. "Outdated" has no such
        // restriction and keeps rendering on both tabs.
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        expect(screen.getByRole('button', { name: /AI review/ })).toBeInTheDocument();
        expect(screen.getByRole('combobox', { name: 'Outdated' })).toHaveDisplayValue('All');

        await user.click(screen.getByText('AI Assessments'));
        await screen.findByTitle('Approve AI suggestion');

        expect(screen.queryByRole('button', { name: /AI review/ })).not.toBeInTheDocument();
        expect(screen.getByRole('combobox', { name: 'Outdated' })).toHaveDisplayValue('All');
    });

    test('shows the AI assessments empty state when there are none pending', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));

        await screen.findByText('No AI-generated assessments found');
    });

    test('approving a pending AI row calls the approve endpoint with its own id', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));
        await user.click(await screen.findByTitle('Approve AI suggestion'));

        await screen.findByText('AI assessment approved!');
        expect(postCalls().some(c => String(c[0]).includes('/api/assessments/ai1/approve'))).toBe(true);
    });

    test('editing a pending AI row shows Notes but leaves stored risk links untouched', async () => {
        const comment = 'For v1 / pkgA@1.0.0, the update path relates to risk R1 and threat T2.';
        mockNetwork([makeAssessment('a1', 'v1')], {
            aiReviewList: [{
                ...makeAssessment('ai1', 'v1'), origin: 'ai', approval_fingerprint: 'original',
                status_notes: comment,
                targets: [{
                    variant_id: 'v1', package: 'pkgA@1.0.0',
                    risk_links: [{ risk_id: 'R1', threat_id: 'T2', risk_description: 'Saved risk description' }],
                }],
            }],
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));
        expect(await screen.findByText(comment)).toBeVisible();
        expect(screen.queryByRole('columnheader', { name: /Modeled risk links/i })).not.toBeInTheDocument();
        expect(screen.queryByText(/Saved risk description/)).not.toBeInTheDocument();
        await user.click(await screen.findByTitle('Edit AI suggestion'));

        const notes = await screen.findByPlaceholderText(/Free text notes/);
        expect(notes).toHaveValue(comment);
        expect(within(screen.getByRole('dialog')).queryByText('Modeled risk links by target')).not.toBeInTheDocument();
        const editor = within(notes.closest('fieldset')!);
        expect(editor.getByText('affected')).toBeVisible();
        expect(editor.queryByRole('combobox')).not.toBeInTheDocument();
        await user.type(notes, ' Reviewed.');
        await user.click(screen.getByRole('button', { name: 'Confirm and approve' }));

        await screen.findByText('AI assessment approved!');
        const approveCalls = postCalls().filter(c => String(c[0]).includes('/api/assessments/ai1/approve'));
        expect(approveCalls).toHaveLength(1);
        expect(JSON.parse(String((approveCalls[0][1] as RequestInit).body))).toEqual({
            status_notes: `${comment} Reviewed.`,
            expected_fingerprint: 'original',
        });
        expect(screen.queryByRole('button', { name: 'Confirm and approve' })).not.toBeInTheDocument();
    });

    test('explains how to recover when a hidden stale risk link blocks approval', async () => {
        mockNetwork([], {
            aiReviewList: [makeAssessment('ai1', 'v1')],
            approvalError: 'Stale modeled risk link for pkgA@1.0.0 (v1): correct or remove it before approval',
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('AI Assessments'));
        await user.click(await screen.findByTitle('Edit AI suggestion'));
        await user.click(screen.getByRole('button', { name: 'Confirm and approve' }));

        const editor = within(screen.getByRole('dialog'));
        expect(await editor.findByText(/rerun the AI assessment with the current threat model/i)).toBeVisible();
        expect(editor.getByText(/otherwise, review and correct the saved link through the assessment API/i)).toBeVisible();
        expect(editor.getByPlaceholderText(/Free text notes/)).toHaveValue('shared note');
    });

    test('shows missing rationale inside the AI editor until the reviewer corrects it', async () => {
        mockNetwork([], { aiReviewList: [{
            ...makeAssessment('ai1', 'v1'), status: 'not_affected',
            justification: 'code_not_reachable', impact_statement: 'Original reason',
        }] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await user.click(await screen.findByText('AI Assessments'));
        await user.click(await screen.findByTitle('Edit AI suggestion'));
        const editor = within(screen.getByRole('dialog'));
        const justification = editor.getByRole('combobox');
        await user.selectOptions(justification, 'none');
        const impact = editor.getByPlaceholderText(/Why this vulnerability is not exploitable/i);
        await user.clear(impact);
        await user.type(impact, '   ');
        await user.click(editor.getByRole('button', { name: 'Confirm and approve' }));

        expect(editor.getByRole('alert')).toHaveTextContent(/provide a justification or an impact statement/i);
        expect(postCalls().some(c => String(c[0]).includes('/approve'))).toBe(false);
        await user.selectOptions(justification, 'code_not_reachable');
        expect(editor.queryByRole('alert')).not.toBeInTheDocument();
    });

    test('a failed refresh and an older response cannot restore approved row actions', async () => {
        const pending = { ...makeAssessment('ai1', 'v1'), simplified_status: 'Exploitable' };
        mockNetwork([], { aiReviewList: [pending] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await user.click(await screen.findByText('AI Assessments'));
        await user.click(await screen.findByTitle('Edit AI suggestion'));
        let finish!: () => void;
        const gate = new Promise<void>(resolve => { finish = resolve; });
        const list = jest.spyOn(Assessments, 'listForReview')
            .mockResolvedValueOnce([])
            .mockImplementationOnce(async () => { await gate; return [pending]; })
            .mockRejectedValue(new Error('refresh failed'));
        try {
            await act(async () => { window.dispatchEvent(new Event(AGENT_WRITE_EVENT)); });
            await user.click(screen.getByRole('button', { name: 'Confirm and approve' }));
            await screen.findByText('AI assessment approved!');
            expect(screen.queryByTitle('Approve AI suggestion')).not.toBeInTheDocument();
            await act(async () => finish());
            expect(screen.queryByTitle('Edit AI suggestion')).not.toBeInTheDocument();
            expect(screen.queryByTitle('Reject AI suggestion')).not.toBeInTheDocument();
        } finally {
            finish();
            list.mockRestore();
        }
    });

    test.each(['project', 'variant'])('late approval refresh cannot replace the next %s list', async change => {
        mockNetwork([], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        const { rerender } = render(<Review projectId="proj1" variantId="v1" />);
        const user = userEvent.setup();
        await user.click(await screen.findByText('AI Assessments'));
        await user.click(await screen.findByTitle('Edit AI suggestion'));
        const old = { ...makeAssessment('old', 'v1'), simplified_status: 'Exploitable', vuln_id: 'CVE-OLD' };
        const next = { ...old, id: 'next', vuln_id: 'CVE-NEXT' };
        let finish!: () => void;
        const gate = new Promise<void>(resolve => { finish = resolve; });
        const list = jest.spyOn(Assessments, 'listForReview').mockImplementation(async (variant, project, origin) => {
            if (variant === 'v1' && project === 'proj1') {
                await gate;
                return origin === 'ai' ? [old] : [];
            }
            return origin === 'ai' ? [next] : [];
        });
        try {
            await user.click(screen.getByRole('button', { name: 'Confirm and approve' }));
            await waitFor(() => expect(list).toHaveBeenCalledWith('v1', 'proj1', 'ai'));
            rerender(<Review projectId={change === 'project' ? 'proj2' : 'proj1'}
                variantId={change === 'variant' ? 'v2' : 'v1'} />);
            await screen.findByText('CVE-NEXT');
            await act(async () => finish());
            expect(screen.getByText('CVE-NEXT')).toBeInTheDocument();
            expect(screen.queryByText('CVE-OLD')).not.toBeInTheDocument();
            expect(screen.queryByText('AI assessment approved!')).not.toBeInTheDocument();
        } finally {
            list.mockRestore();
        }
    });

    test('a refresh that wins the new scope load uses its own tooltip for a shared CVE', async () => {
        const row = (id: string, content: string) => ({
            ...makeAssessment(id, 'v1'), simplified_status: 'Exploitable',
            vuln_texts: [{ title: 'observation', content }],
        });
        mockNetwork([], { aiReviewList: [row('a', 'Project A observation')] });
        const { rerender } = render(<Review projectId="proj1" />);
        await userEvent.setup().click(await screen.findByText('AI Assessments'));
        await screen.findByTitle('Project A observation');

        let finish!: () => void;
        const gate = new Promise<void>(resolve => { finish = resolve; });
        const list = jest.spyOn(Assessments, 'listForReview')
            .mockResolvedValueOnce([])
            .mockImplementationOnce(async () => { await gate; return [row('b', 'Initial B observation')]; })
            .mockResolvedValueOnce([])
            .mockResolvedValueOnce([row('b', 'Refreshed B observation')]);
        try {
            rerender(<Review projectId="proj2" />);
            await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
            await act(async () => { window.dispatchEvent(new Event(AGENT_WRITE_EVENT)); });
            expect(list).toHaveBeenCalledTimes(4);
            await act(async () => finish());
            expect(await screen.findByTitle('Refreshed B observation')).toBeInTheDocument();
            expect(screen.queryByTitle('Project A observation')).not.toBeInTheDocument();
        } finally {
            finish();
            list.mockRestore();
        }
    });

    test('a failed background refresh does not supersede the initial load of the next scope', async () => {
        mockNetwork([], { aiReviewList: [{ ...makeAssessment('old', 'v1'), vuln_id: 'CVE-OLD' }] });
        const { rerender } = render(<Review projectId="proj1" />);
        await userEvent.setup().click(await screen.findByText('AI Assessments'));
        await screen.findByText('CVE-OLD');

        let finish!: () => void;
        const gate = new Promise<void>(resolve => { finish = resolve; });
        const next = { ...makeAssessment('next', 'v2'), vuln_id: 'CVE-NEXT', simplified_status: 'Exploitable' };
        const list = jest.spyOn(Assessments, 'listForReview')
            .mockResolvedValueOnce([])
            .mockImplementationOnce(async () => { await gate; return [next]; })
            .mockRejectedValue(new Error('refresh failed'));
        try {
            rerender(<Review projectId="proj2" />);
            await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
            await act(async () => { window.dispatchEvent(new Event(AGENT_WRITE_EVENT)); });
            expect(list).toHaveBeenCalledTimes(4);
            await act(async () => finish());
            expect(await screen.findByText('CVE-NEXT')).toBeInTheDocument();
            expect(screen.queryByText('CVE-OLD')).not.toBeInTheDocument();
        } finally {
            list.mockRestore();
        }
    });

    test('cancelling a pending AI row edit discards it without approving', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));
        await user.click(await screen.findByTitle('Edit AI suggestion'));
        await user.type(await screen.findByPlaceholderText(/Free text notes/), ' changed');
        await user.click(screen.getByRole('button', { name: 'Cancel changes' }));

        expect(screen.queryByPlaceholderText(/Free text notes/)).not.toBeInTheDocument();
        expect(screen.getByTitle('Approve AI suggestion')).toBeInTheDocument();
        expect(postCalls().some(c => String(c[0]).includes('/approve'))).toBe(false);
    });

    test('Escape and Close protect a dirty AI draft until discard is confirmed', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await user.click(await screen.findByText('AI Assessments'));
        await user.click(await screen.findByTitle('Edit AI suggestion'));
        const notes = await screen.findByPlaceholderText(/Free text notes/);
        await user.type(notes, ' changed');

        await user.keyboard('{Escape}');
        await user.click(screen.getByRole('button', { name: 'Keep editing' }));
        expect(notes).toHaveValue('shared note changed');

        await user.click(screen.getByRole('button', { name: 'Close AI assessment editor' }));
        await user.click(screen.getByRole('button', { name: 'Discard changes' }));
        expect(notes).not.toBeInTheDocument();
        expect(postCalls().some(c => String(c[0]).includes('/approve'))).toBe(false);
    });

    test('a failed edited approval keeps the AI row editor open with the error', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')], mutationOk: false });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));
        await user.click(await screen.findByTitle('Edit AI suggestion'));
        const notes = await screen.findByPlaceholderText(/Free text notes/);
        await user.clear(notes);
        await user.type(notes, 'Edited message');
        await user.click(screen.getByRole('button', { name: 'Confirm and approve' }));

        expect(await screen.findByText('Failed to approve AI assessment: HTTP 500')).toBeInTheDocument();
        expect(screen.getByPlaceholderText(/Free text notes/)).toHaveValue('Edited message');
        expect(screen.getByRole('button', { name: 'Confirm and approve' })).toBeEnabled();
    });

    test('rejecting a pending AI row calls the reject endpoint with its own id', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));
        await user.click(await screen.findByTitle('Reject AI suggestion'));

        await screen.findByText('AI assessment rejected.');
        expect(postCalls().some(c => String(c[0]).includes('/api/assessments/ai1/reject'))).toBe(true);
    });

    test('reports an error when approving a pending AI row fails', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')], mutationOk: false });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));
        await user.click(await screen.findByTitle('Approve AI suggestion'));

        await screen.findByText(/Failed to approve AI assessment/);
    });

    test('reports an error when rejecting a pending AI row fails', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')], mutationOk: false });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));
        await user.click(await screen.findByTitle('Reject AI suggestion'));

        await screen.findByText(/Failed to reject AI assessment/);
    });
});

// ===========================================================================
// Vulnerability modal
// ===========================================================================

describe('Review — vulnerability modal', () => {
    test('clicking a vulnerability id opens the modal', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        const idCell = (await screen.findAllByTitle('Click to view details'))[0];
        await user.click(idCell);

        await screen.findByTestId('vuln-modal');
    });

    test('the modal can be dismissed', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click((await screen.findAllByTitle('Click to view details'))[0]);
        await user.click(await screen.findByText('close-vuln-modal'));

        await waitFor(() => {
            expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument();
        });
    });

    test('the modal read-only callbacks are inert', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click((await screen.findAllByTitle('Click to view details'))[0]);
        // Invoking the no-op append/patch callbacks must not throw or dismiss.
        await user.click(await screen.findByText('invoke-vuln-modal-callbacks'));
        expect(screen.getByTestId('vuln-modal')).toBeInTheDocument();
    });

    test('clicking a time-estimate vulnerability id opens the modal', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { te: TIME_ESTIMATES });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('Time Estimates'));
        const idCell = (await screen.findAllByTitle('Click to view details'))[0];
        await user.click(idCell);

        await screen.findByTestId('vuln-modal');
    });

    test('clicking a custom-cvss vulnerability id opens the modal', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { cvss: CUSTOM_CVSS });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('Custom CVSS'));
        const idCell = (await screen.findAllByTitle('Click to view details'))[0];
        await user.click(idCell);

        await screen.findByTestId('vuln-modal');
    });

    test('a failed vulnerability fetch does not open the modal', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { vulnOk: false });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click((await screen.findAllByTitle('Click to view details'))[0]);
        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                expect.stringContaining('/api/vulnerabilities/CVE-2020-1111'),
                expect.anything(),
            );
        });
        expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument();
    });
});

// ===========================================================================
// Assessments tab Previous/Next navigation (commit 144be635)
// ===========================================================================

// Two rows sharing the same vuln_id but differing in status/justification,
// each its own assessment — exercising the vuln_id dedup in the display-order
// navigation list. A third row uses a different vuln_id entirely.
// Timestamps are ordered newest-first to match `toAssessments`' sort
// (mirroring the real assessment listing, which returns rows newest first),
// so the raw array order above already equals the rendered table order.
const NAV_DUP_A = {
    id: 'nav-a', vuln_id: 'CVE-NAV-1', packages: ['pkgA@1.0.0'], variant_id: 'v1',
    status: 'affected', status_notes: 'note-a', timestamp: '2024-01-03T00:00:00Z',
    origin: 'custom', responses: [],
};
const NAV_DUP_B = {
    id: 'nav-b', vuln_id: 'CVE-NAV-1', packages: ['pkgA@1.0.0'], variant_id: 'v2',
    status: 'not_affected', justification: 'code_not_reachable', status_notes: 'note-b',
    timestamp: '2024-01-02T00:00:00Z', origin: 'custom', responses: [],
};
const NAV_OTHER = {
    id: 'nav-c', vuln_id: 'CVE-NAV-2', packages: ['pkgA@1.0.0'], variant_id: 'v1',
    status: 'affected', status_notes: 'note-c', timestamp: '2024-01-01T00:00:00Z',
    origin: 'custom', responses: [],
};

/**
 * Same routing as mockNetwork, but resolves `/api/vulnerabilities/<id>` (and
 * its `/assessments` sibling) per requested id, so navigating between
 * distinct vulnerabilities can be observed via `vuln-modal-vuln-id`.
 */
function mockNetworkWithVulnById(
    reviewList: unknown[],
    opts: { te?: unknown[]; cvss?: unknown[] } = {},
): void {
    const { te = [], cvss = [] } = opts;
    fetchMock.resetMocks();
    fetchMock.mockResponse(async (req) => {
        const url = req.url;
        if (url.includes('/api/reviews/assessments')) {
            const origin = new URL(url).searchParams.get('origin');
            const vulnTextsMap = buildVulnTextsMap(reviewList);
            return JSON.stringify(toAssessments(origin === 'ai' ? [] : reviewList, vulnTextsMap));
        }
        if (url.includes('/api/assessments/review/time-estimates')) return JSON.stringify(te);
        if (url.includes('/api/assessments/review/custom-cvss')) return JSON.stringify(cvss);
        if (url.includes('/api/assessments/review')) return JSON.stringify(reviewList);
        const assessMatch = url.match(/\/api\/vulnerabilities\/([^/]+)\/assessments/);
        if (assessMatch) return JSON.stringify([]);
        const variantsMatch = url.match(/\/api\/vulnerabilities\/([^/]+)\/variants/);
        if (variantsMatch) return JSON.stringify(VARIANTS);
        const vulnMatch = url.match(/\/api\/vulnerabilities\/([^/]+)$/);
        if (vulnMatch) {
            const id = decodeURIComponent(vulnMatch[1]);
            return JSON.stringify({ id, version: '4.0', base_score: 5 });
        }
        if (url.includes('/api/packages')) return JSON.stringify([{ name: 'pkgA', version: '1.0.0' }]);
        if (url.includes('/api/variants')) return JSON.stringify(VARIANTS);
        if (url.includes('/api/projects')) return JSON.stringify(PROJECTS);
        if (url.includes('/api/version')) return JSON.stringify({ version: 'unknown' });
        return JSON.stringify([]);
    });
}

const openAssessmentsModal = async (
    user: ReturnType<typeof userEvent.setup>,
    rowIndex: number,
) => {
    const idCell = (await screen.findAllByTitle('Click to view details'))[rowIndex];
    await user.click(idCell);
    await screen.findByTestId('vuln-modal');
};

describe('Review — modal scope', () => {
    const variants = [
        ...VARIANTS,
        { id: 'v3', name: 'Variant Gamma', project_id: 'proj2' },
        { id: 'v4', name: 'Variant Delta', project_id: 'proj2' },
    ];
    const projects = [...PROJECTS, { id: 'proj2', name: 'Project Two' }];

    test.each([false, true])('preserves project/all-variants scope (delayed variants: %s)', async delayed => {
        let releaseVariants!: () => void;
        const allVariantsGate = new Promise<void>(resolve => { releaseVariants = resolve; });
        mockNetwork([makeAssessment('a1', 'v3')], {
            variants, projects, allVariantsGate: delayed ? allVariantsGate : undefined,
        });
        render(<Review projectId="proj2" />);
        const user = userEvent.setup();

        if (!delayed) await screen.findByText('Variant Gamma');
        await openAssessmentsModal(user, 0);
        expect(screen.getByTestId('vuln-modal')).toHaveAttribute('data-project-id', 'proj2');
        expect(screen.getByTestId('vuln-modal')).not.toHaveAttribute('data-variant-id');

        if (delayed) {
            expect(screen.queryByText('Variant Gamma')).not.toBeInTheDocument();
            await act(async () => { releaseVariants(); });
            await screen.findByText('Variant Gamma');
            expect(screen.getByTestId('vuln-modal')).toHaveAttribute('data-project-id', 'proj2');
            expect(screen.getByTestId('vuln-modal')).not.toHaveAttribute('data-variant-id');
        }
    });

    test.each([false, true])('derives project scope from only the selected variant (delayed variants: %s)', async delayed => {
        let releaseVariants!: () => void;
        const allVariantsGate = new Promise<void>(resolve => { releaseVariants = resolve; });
        mockNetwork([makeAssessment('a1', 'v3')], {
            variants, projects, allVariantsGate: delayed ? allVariantsGate : undefined,
        });
        render(<Review variantId="v3" />);
        const user = userEvent.setup();

        if (!delayed) await screen.findByText('Variant Gamma');
        await openAssessmentsModal(user, 0);
        expect(screen.getByTestId('vuln-modal')).toHaveAttribute('data-variant-id', 'v3');
        if (delayed) {
            expect(screen.queryByText('Variant Gamma')).not.toBeInTheDocument();
            expect(screen.getByTestId('vuln-modal')).not.toHaveAttribute('data-project-id');
            await act(async () => { releaseVariants(); });
            await screen.findByText('Variant Gamma');
        }
        expect(screen.getByTestId('vuln-modal')).toHaveAttribute('data-project-id', 'proj2');
        expect(screen.getByTestId('vuln-modal')).toHaveAttribute('data-variant-id', 'v3');
    });
});

/**
 * Like mockNetworkWithVulnById, but the single-vulnerability GET for any id in
 * `deferGates` blocks until its gate promise resolves. Lets tests hold a modal
 * navigation fetch pending while they close/reopen the modal, exercising the
 * request-generation guard against stale responses.
 */
function mockNetworkWithDeferredVuln(
    reviewList: unknown[],
    deferGates: Record<string, Promise<void>>,
): void {
    fetchMock.resetMocks();
    fetchMock.mockResponse(async (req) => {
        const url = req.url;
        if (url.includes('/api/reviews/assessments')) {
            const origin = new URL(url).searchParams.get('origin');
            const vulnTextsMap = buildVulnTextsMap(reviewList);
            return JSON.stringify(toAssessments(origin === 'ai' ? [] : reviewList, vulnTextsMap));
        }
        if (url.includes('/api/assessments/review/time-estimates')) return JSON.stringify([]);
        if (url.includes('/api/assessments/review/custom-cvss')) return JSON.stringify([]);
        if (url.includes('/api/assessments/review')) return JSON.stringify(reviewList);
        const assessMatch = url.match(/\/api\/vulnerabilities\/([^/]+)\/assessments/);
        if (assessMatch) return JSON.stringify([]);
        const variantsMatch = url.match(/\/api\/vulnerabilities\/([^/]+)\/variants/);
        if (variantsMatch) return JSON.stringify(VARIANTS);
        const vulnMatch = url.match(/\/api\/vulnerabilities\/([^/]+)$/);
        if (vulnMatch) {
            const id = decodeURIComponent(vulnMatch[1]);
            if (id in deferGates) await deferGates[id];
            return JSON.stringify({ id, version: '4.0', base_score: 5 });
        }
        if (url.includes('/api/packages')) return JSON.stringify([{ name: 'pkgA', version: '1.0.0' }]);
        if (url.includes('/api/variants')) return JSON.stringify(VARIANTS);
        if (url.includes('/api/projects')) return JSON.stringify(PROJECTS);
        if (url.includes('/api/version')) return JSON.stringify({ version: 'unknown' });
        return JSON.stringify([]);
    });
}

const searchAssessments = (value: string) => {
    const input = screen.getByRole('searchbox', { name: 'Search' });
    fireEvent.change(input, { target: { value } });
    fireEvent.keyDown(input, { key: 'Enter' });
};

describe('Review — Assessments tab navigation', () => {
    test('dedupes repeated vuln_ids and computes index among distinct ids', async () => {
        mockNetworkWithVulnById([NAV_DUP_A, NAV_DUP_B, NAV_OTHER]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        // Row 1 is the second occurrence of CVE-NAV-1; its distinct index is
        // still 0 (not 1), and there are only 2 distinct vuln ids total.
        await openAssessmentsModal(user, 1);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');

        await user.click(screen.getByText('close-vuln-modal'));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());

        // Row 2 is the distinct second vuln id, so its index is 1.
        await openAssessmentsModal(user, 2);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 1 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-2');
    });

    test('all three tabs (Assessments, Time Estimates, Custom CVSS) pass navigation props', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { te: TIME_ESTIMATES, cvss: CUSTOM_CVSS });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openAssessmentsModal(user, 0);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toBeInTheDocument();
        await user.click(screen.getByText('close-vuln-modal'));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());

        await user.click(screen.getByText('Time Estimates'));
        const teIdCell = (await screen.findAllByTitle('Click to view details'))[0];
        await user.click(teIdCell);
        await screen.findByTestId('vuln-modal');
        expect(screen.getByTestId('vuln-modal-nav-info')).toBeInTheDocument();
        await user.click(screen.getByText('close-vuln-modal'));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());

        await user.click(screen.getByText('Custom CVSS'));
        const cvssIdCell = (await screen.findAllByTitle('Click to view details'))[0];
        await user.click(cvssIdCell);
        await screen.findByTestId('vuln-modal');
        expect(screen.getByTestId('vuln-modal-nav-info')).toBeInTheDocument();
    });

    test('clicking Next fetches and displays the next distinct vulnerability', async () => {
        mockNetworkWithVulnById([NAV_DUP_A, NAV_DUP_B, NAV_OTHER]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openAssessmentsModal(user, 0);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');

        await user.click(screen.getByText('nav-next'));

        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                expect.stringContaining('/api/vulnerabilities/CVE-NAV-2'),
                expect.anything(),
            );
        });
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 1 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-2');
    });

    test('navigating past the last vulnerability is a no-op', async () => {
        mockNetworkWithVulnById([NAV_DUP_A, NAV_OTHER]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openAssessmentsModal(user, 1);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 1 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-2');

        fetchMock.mockClear();
        await user.click(screen.getByText('nav-next'));

        // Out of bounds (index 2 >= length 2): no fetch, modal stays put.
        await waitFor(() => {
            expect(fetchMock.mock.calls.filter(c => String(c[0]).includes('/api/vulnerabilities/CVE-NAV'))).toHaveLength(0);
        });
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-2');
        expect(screen.getByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 1 of 2');
    });

    test('navigating before the first vulnerability is a no-op', async () => {
        mockNetworkWithVulnById([NAV_DUP_A, NAV_OTHER]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openAssessmentsModal(user, 0);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');

        fetchMock.mockClear();
        await user.click(screen.getByText('nav-prev'));

        // Out of bounds (index -1 < 0): no fetch, modal stays on the first vuln.
        await waitFor(() => {
            expect(fetchMock.mock.calls.filter(c => String(c[0]).includes('/api/vulnerabilities/CVE-NAV'))).toHaveLength(0);
        });
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');
        expect(screen.getByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
    });

    test('filtering the Assessments tab narrows the navigation id list', async () => {
        mockNetworkWithVulnById([NAV_DUP_A, NAV_DUP_B, NAV_OTHER]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        // Filter down to "Not affected" rows only: this keeps NAV_DUP_B (CVE-NAV-1)
        // and drops NAV_DUP_A and NAV_OTHER, leaving a single distinct vuln id.
        await screen.findAllByTitle('Click to view details');
        await user.click(screen.getByRole('button', { name: /Status/ }));
        await user.click(screen.getByRole('checkbox', { name: 'Not affected' }));

        await openAssessmentsModal(user, 0);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 1');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');
    });

    // Bug B: the navigation list must follow the table's displayed rows (which
    // include the text-search state), not the pre-search `filteredAssessments`.
    const SEARCH_A1 = { ...NAV_DUP_A, id: 'srch-a1', vuln_id: 'CVE-AAA-1' };
    const SEARCH_B2 = { ...NAV_OTHER, id: 'srch-b2', vuln_id: 'CVE-BBB-2' };
    const SEARCH_A3 = { ...NAV_OTHER, id: 'srch-a3', vuln_id: 'CVE-AAA-3' };

    test('search narrows the navigation list to the displayed rows', async () => {
        mockNetworkWithVulnById([SEARCH_A1, SEARCH_B2, SEARCH_A3]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findAllByTitle('Click to view details');
        // Search "AAA" hides CVE-BBB-2, leaving two distinct displayed ids.
        searchAssessments('AAA');
        await waitFor(() => {
            expect(screen.getByTestId('mock-table')).toHaveAttribute('data-search', 'AAA');
        });

        // Open the first displayed AAA row: nav context spans only the 2 visible
        // ids, not all 3 assessments.
        await openAssessmentsModal(user, 0);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-AAA-1');
    });

    test('Next skips search-hidden vulnerabilities and follows display order', async () => {
        mockNetworkWithVulnById([SEARCH_A1, SEARCH_B2, SEARCH_A3]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findAllByTitle('Click to view details');
        searchAssessments('AAA');
        await waitFor(() => {
            expect(screen.getByTestId('mock-table')).toHaveAttribute('data-search', 'AAA');
        });

        await openAssessmentsModal(user, 0);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');

        // Next must jump to CVE-AAA-3 (the next *visible* row), skipping the
        // search-hidden CVE-BBB-2 that sits between them in the raw list.
        await user.click(screen.getByText('nav-next'));
        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                expect.stringContaining('/api/vulnerabilities/CVE-AAA-3'),
                expect.anything(),
            );
        });
        expect(fetchMock).not.toHaveBeenCalledWith(
            expect.stringContaining('/api/vulnerabilities/CVE-BBB-2'),
            expect.anything(),
        );
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 1 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-AAA-3');
    });

    // Bug C: asynchronous navigation must not apply stale results. Closing the
    // modal (or starting a newer request) invalidates any in-flight fetch.
    test('closing the modal while a navigation fetch is pending does not reopen it', async () => {
        let release: () => void = () => {};
        const gate = new Promise<void>((res) => { release = res; });
        mockNetworkWithDeferredVuln([NAV_DUP_A, NAV_OTHER], { 'CVE-NAV-2': gate });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openAssessmentsModal(user, 0);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');

        // Start navigating to CVE-NAV-2; its fetch is held pending.
        await user.click(screen.getByText('nav-next'));
        // Close before the fetch resolves.
        await user.click(screen.getByText('close-vuln-modal'));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());

        // Releasing the stale fetch must not reopen the modal.
        release();
        await new Promise((r) => setTimeout(r, 0));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());
    });

    test('a stale navigation response does not override a newer selection', async () => {
        let release: () => void = () => {};
        const gate = new Promise<void>((res) => { release = res; });
        mockNetworkWithDeferredVuln([NAV_DUP_A, NAV_OTHER], { 'CVE-NAV-2': gate });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await openAssessmentsModal(user, 0);
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');

        // Navigate to CVE-NAV-2 (held pending), then close and reopen CVE-NAV-1.
        await user.click(screen.getByText('nav-next'));
        await user.click(screen.getByText('close-vuln-modal'));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());
        await openAssessmentsModal(user, 0);
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');

        // The late CVE-NAV-2 response must be discarded, leaving CVE-NAV-1 shown.
        release();
        await new Promise((r) => setTimeout(r, 0));
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');
    });

    test('a stale modal-open fetch is discarded when a newer vuln is opened', async () => {
        let release: () => void = () => {};
        const gate = new Promise<void>((res) => { release = res; });
        mockNetworkWithDeferredVuln([NAV_DUP_A, NAV_OTHER], { 'CVE-NAV-1': gate });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        // Click CVE-NAV-1 (row 0); its open fetch is held pending, so no modal yet.
        const cells = await screen.findAllByTitle('Click to view details');
        await user.click(cells[0]);
        expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument();

        // Open CVE-NAV-2 (row 1, not gated); its newer generation supersedes the
        // still-pending CVE-NAV-1 open.
        await user.click(cells[1]);
        await screen.findByTestId('vuln-modal');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-2');

        // Releasing the stale CVE-NAV-1 open must not replace the shown vuln.
        release();
        await new Promise((r) => setTimeout(r, 0));
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-2');
    });
});

describe('Review — Time Estimates & Custom CVSS tab navigation', () => {
    const TE_NAV = [
        { vuln_id: 'CVE-TE-1', variant_id: 'v1', optimistic: 1, likely: 2, pessimistic: 4 },
        { vuln_id: 'CVE-TE-1', variant_id: 'v2', optimistic: 1, likely: 2, pessimistic: 4 },
        { vuln_id: 'CVE-TE-2', variant_id: 'v1', optimistic: 1, likely: 2, pessimistic: 4 },
    ];
    const CVSS_NAV = [
        { vuln_id: 'CVE-CV-1', variant_id: 'v1', version: '3.1', vector_string: 'x', base_score: 5, author: 'alice', origin: 'custom' },
        { vuln_id: 'CVE-CV-1', variant_id: 'v2', version: '3.1', vector_string: 'x', base_score: 5, author: 'bob', origin: 'custom' },
        { vuln_id: 'CVE-CV-2', variant_id: 'v1', version: '3.1', vector_string: 'x', base_score: 5, author: 'carol', origin: 'custom' },
    ];

    test('Time Estimates tab: Next navigates across the distinct displayed vulns', async () => {
        mockNetworkWithVulnById([], { te: TE_NAV });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('Time Estimates'));
        const cells = await screen.findAllByTitle('Click to view details');
        await user.click(cells[0]);
        await screen.findByTestId('vuln-modal');
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-TE-1');

        await user.click(screen.getByText('nav-next'));
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 1 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-TE-2');
    });

    test('Time Estimates tab: duplicate vuln rows collapse to one nav entry', async () => {
        mockNetworkWithVulnById([], { te: TE_NAV });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('Time Estimates'));
        const cells = await screen.findAllByTitle('Click to view details');
        // Row 1 is the second occurrence of CVE-TE-1; its distinct index is still
        // 0 and only 2 distinct vuln ids exist.
        await user.click(cells[1]);
        await screen.findByTestId('vuln-modal');
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-TE-1');
    });

    test('Custom CVSS tab: Next navigates across the distinct displayed vulns', async () => {
        mockNetworkWithVulnById([], { cvss: CVSS_NAV });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('Custom CVSS'));
        const cells = await screen.findAllByTitle('Click to view details');
        await user.click(cells[0]);
        await screen.findByTestId('vuln-modal');
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-CV-1');

        await user.click(screen.getByText('nav-next'));
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 1 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-CV-2');
    });

    test('switching tabs and back rebuilds the navigation list for the active tab', async () => {
        mockNetworkWithVulnById([NAV_DUP_A, NAV_OTHER], { te: TE_NAV });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        // Start on the Assessments tab: nav spans the assessment vuln ids.
        await openAssessmentsModal(user, 0);
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');
        await user.click(screen.getByText('close-vuln-modal'));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());

        // Move to Time Estimates: the shared ref now tracks the TE vuln ids.
        await user.click(await screen.findByText('Time Estimates'));
        let cells = await screen.findAllByTitle('Click to view details');
        await user.click(cells[0]);
        await screen.findByTestId('vuln-modal');
        expect(await screen.findByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-TE-1');
        await user.click(screen.getByText('close-vuln-modal'));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());

        // Back to Assessments: nav must again span the assessment vuln ids.
        await user.click(screen.getByRole('button', { name: /^Assessments/ }));
        cells = await screen.findAllByTitle('Click to view details');
        await user.click(cells[0]);
        await screen.findByTestId('vuln-modal');
        expect(await screen.findByTestId('vuln-modal-nav-info')).toHaveTextContent('nav 0 of 2');
        expect(screen.getByTestId('vuln-modal-vuln-id')).toHaveTextContent('CVE-NAV-1');
    });
});

// ===========================================================================
// Filters, search & keyboard
// ===========================================================================

describe('Review — filters, search and keyboard', () => {
    test('does not provide a variants filter', async () => {
        mockNetwork([makeAssessment('a1', 'v1'), makeAssessment('a2', 'v2')]);
        render(<Review projectId="proj1" />);

        await screen.findAllByText('CVE-2020-1111');
        expect(screen.queryByRole('button', { name: /^variants$/i })).toBeNull();
    });

    test('Outdated includes rows with mixed current and outdated assessments', async () => {
        const mixedRow = makeMultiTargetAssessment('mixed-1', 'CVE-2020-MIXED', [
            { variantId: 'v1', pkg: 'pkgA@1.0.0', outdated: true },
            { variantId: 'v1', pkg: 'pkgC@1.0.0', outdated: false },
            { variantId: 'v2', pkg: 'pkgB@1.0.0', outdated: false },
        ]);
        mockNetwork([mixedRow, makeAssessment('current', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2020-MIXED');
        await user.selectOptions(screen.getByRole('combobox', { name: 'Outdated' }), 'Outdated');

        await waitFor(() => {
            expect(screen.queryByText('CVE-2020-1111')).not.toBeInTheDocument();
        });
        expect(screen.getByText('CVE-2020-MIXED')).toBeInTheDocument();
        expect(screen.getByText('Partly outdated')).toBeVisible();
        expect(screen.queryByText(/^Outdated$/, { selector: 'span' })).not.toBeInTheDocument();
        // Variant pills truncate long names, so the full name lives in the tooltip.
        expect(screen.getByTitle(/^Variant Alpha — Assessed findings are missing/)).toBeInTheDocument();
        expect(screen.getByTitle('Variant Beta')).toBeInTheDocument();
    });

    test('Outdated on the AI Assessments tab includes rows whose context is outdated', async () => {
        mockNetwork([], {
            aiReviewList: [
                { ...makeAssessment('ai1', 'v1'), vuln_id: 'CVE-CTX-OUTDATED', context_outdated: true },
            ],
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('AI Assessments'));
        await screen.findByText('CVE-CTX-OUTDATED');
        await user.selectOptions(screen.getByRole('combobox', { name: 'Outdated' }), 'Outdated');

        expect(screen.getByText('CVE-CTX-OUTDATED')).toBeInTheDocument();
    });

    test('Not outdated hides rows with any outdated assessment', async () => {
        const mixedRow = makeMultiTargetAssessment('mixed-1', 'CVE-2020-MIXED', [
            { variantId: 'v1', pkg: 'pkgA@1.0.0', outdated: true },
            { variantId: 'v2', pkg: 'pkgB@1.0.0', outdated: false },
        ]);
        mockNetwork([mixedRow, makeAssessment('current', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2020-MIXED');
        expect(screen.getByText('CVE-2020-1111')).toBeInTheDocument();
        await user.selectOptions(screen.getByRole('combobox', { name: 'Outdated' }), 'Not outdated');

        await waitFor(() => {
            expect(screen.queryByText('CVE-2020-MIXED')).not.toBeInTheDocument();
        });
        expect(screen.getByText('CVE-2020-1111')).toBeInTheDocument();
    });

    test('switching outdated modes updates the visible rows', async () => {
        const outdatedRow = makeMultiTargetAssessment('old-1', 'CVE-2020-OLD', [
            { variantId: 'v1', pkg: 'pkgA@1.0.0', outdated: true },
        ]);
        mockNetwork([outdatedRow, makeAssessment('current', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2020-OLD');
        const selector = screen.getByRole('combobox', { name: 'Outdated' });
        expect(selector).toHaveClass('border-white/15');
        await user.selectOptions(selector, 'Outdated');
        expect(selector).toHaveClass('border-sfl-light');
        await waitFor(() => {
            expect(screen.queryByText('CVE-2020-1111')).not.toBeInTheDocument();
        });

        await user.selectOptions(selector, 'Not outdated');
        expect(selector).toHaveClass('border-sfl-light');
        await screen.findByText('CVE-2020-1111');
        expect(screen.queryByText('CVE-2020-OLD')).not.toBeInTheDocument();

        await user.selectOptions(selector, 'All');
        expect(selector).toHaveClass('border-white/15');
        await screen.findByText('CVE-2020-OLD');
        expect(screen.getByText('CVE-2020-1111')).toBeInTheDocument();
    });

    test('Not outdated on the AI Assessments tab hides rows whose context is outdated', async () => {
        mockNetwork([], {
            aiReviewList: [
                { ...makeAssessment('ai1', 'v1'), vuln_id: 'CVE-CTX-OUTDATED', context_outdated: true },
                { ...makeAssessment('ai2', 'v1'), vuln_id: 'CVE-CTX-CURRENT' },
            ],
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('AI Assessments'));
        await screen.findByText('CVE-CTX-OUTDATED');
        await user.selectOptions(screen.getByRole('combobox', { name: 'Outdated' }), 'Not outdated');

        await waitFor(() => {
            expect(screen.queryByText('CVE-CTX-OUTDATED')).not.toBeInTheDocument();
        });
        expect(screen.getByText('CVE-CTX-CURRENT')).toBeInTheDocument();
    });

    test('reset filters restores the outdated selector to All', async () => {
        const outdatedRow = makeMultiTargetAssessment('old-1', 'CVE-2020-OLD', [
            { variantId: 'v1', pkg: 'pkgA@1.0.0', outdated: true },
        ]);
        mockNetwork([outdatedRow, makeAssessment('current', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2020-OLD');
        await user.selectOptions(screen.getByRole('combobox', { name: 'Outdated' }), 'Not outdated');
        await waitFor(() => {
            expect(screen.queryByText('CVE-2020-OLD')).not.toBeInTheDocument();
        });

        await user.click(screen.getByText('Reset Filters'));
        await screen.findByText('CVE-2020-OLD');
        expect(screen.getByRole('combobox', { name: 'Outdated' })).toHaveDisplayValue('All');
    });

    test('filtering by status hides non-matching rows', async () => {
        mockNetwork([RICH_ASSESSMENT, makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2020-2222');
        expect(screen.getByText('CVE-2020-1111')).toBeInTheDocument();

        await user.click(screen.getByRole('button', { name: /Status/ }));
        await user.click(screen.getByRole('checkbox', { name: 'Not affected' }));

        await waitFor(() => {
            expect(screen.queryByText('CVE-2020-1111')).not.toBeInTheDocument();
        });
        expect(screen.getByText('CVE-2020-2222')).toBeInTheDocument();
    });

    test('filtering by justification hides non-matching rows', async () => {
        mockNetwork([RICH_ASSESSMENT, makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2020-2222');
        await user.click(screen.getByRole('button', { name: /Justification/ }));
        await user.click(screen.getByRole('checkbox', { name: 'code not reachable' }));

        await waitFor(() => {
            expect(screen.queryByText('CVE-2020-1111')).not.toBeInTheDocument();
        });
    });

    test('filtering by supplier hides non-matching rows', async () => {
        mockNetwork([RICH_ASSESSMENT, makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2020-2222');
        await user.click(screen.getByRole('button', { name: /Supplier/ }));
        await user.click(screen.getByRole('checkbox', { name: 'ACME Corp' }));

        await waitFor(() => {
            expect(screen.queryByText('CVE-2020-1111')).not.toBeInTheDocument();
        });
    });

    test('reset filters restores every row', async () => {
        mockNetwork([RICH_ASSESSMENT, makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2020-2222');
        await user.click(screen.getByRole('button', { name: /Status/ }));
        await user.click(screen.getByRole('checkbox', { name: 'Not affected' }));
        await waitFor(() => {
            expect(screen.queryByText('CVE-2020-1111')).not.toBeInTheDocument();
        });

        await user.click(screen.getByText('Reset Filters'));
        await screen.findByText('CVE-2020-1111');
    });

    test('search applies only with the button or Enter', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        await screen.findByTitle('Edit assessment');
        const user = userEvent.setup();

        const input = screen.getByRole('searchbox', { name: 'Search' });
        await user.type(input, 'pkg');
        expect(screen.getByTestId('mock-table')).toHaveAttribute('data-search', '');

        await user.click(screen.getByRole('button', {name: 'Search reviews'}));
        await waitFor(() => {
            expect(screen.getByTestId('mock-table')).toHaveAttribute('data-search', 'pkg');
        });

        await user.clear(input);
        await user.type(input, 'p');
        expect(screen.getByTestId('mock-table')).toHaveAttribute('data-search', 'pkg');

        await user.keyboard('{Enter}');
        await waitFor(() => {
            expect(screen.getByTestId('mock-table')).toHaveAttribute('data-search', 'p');
        });
    });

    test('the "/" shortcut focuses the search input', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        await screen.findByTitle('Edit assessment');

        const input = screen.getByRole('searchbox', { name: 'Search' });
        expect(input).toHaveAccessibleDescription('Search by vulnerability, package, status, ...');
        expect(input).not.toHaveFocus();
        fireEvent.keyDown(document, { key: '/' });
        expect(input).toHaveFocus();
    });

    test('the keyboard shortcut helper opens and closes on outside click', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByLabelText('shortcut helper'));
        expect(await screen.findByText('Keyboard Shortcuts')).toBeInTheDocument();

        fireEvent.mouseDown(document.body);
        await waitFor(() => {
            expect(screen.queryByText('Keyboard Shortcuts')).not.toBeInTheDocument();
        });
    });

    test('the search syntax helper opens and closes on outside click', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByLabelText('search syntax helper'));
        expect(await screen.findByText('Search Syntax')).toBeInTheDocument();

        fireEvent.mouseDown(document.body);
        await waitFor(() => {
            expect(screen.queryByText('Search Syntax')).not.toBeInTheDocument();
        });
    });
});

// ===========================================================================
// Delete flow
// ===========================================================================

describe('Review — deleting an assessment', () => {
    const selectFirstTableRow = async (user: ReturnType<typeof userEvent.setup>) => {
        await user.click((await screen.findAllByTitle('Select'))[0]);
        await user.click(screen.getByText(/Delete selected \(1\)/));
        await user.click(screen.getByText('Yes, delete'));
    };

    test('bulk deletion removes selected handmade assessments', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await selectFirstTableRow(user);

        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                expect.stringContaining('/api/assessments/a1'),
                expect.objectContaining({ method: 'DELETE' }),
            );
        });
    });

    test('bulk deletion rejects selected AI assessments', async () => {
        mockNetwork([], { aiReviewList: [makeAssessment('ai-1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('AI Assessments'));
        await selectFirstTableRow(user);

        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                expect.stringContaining('/api/assessments/ai-1/reject'),
                expect.objectContaining({ method: 'POST' }),
            );
        });
        expect(fetchMock).not.toHaveBeenCalledWith(
            expect.stringContaining('/api/assessments/ai-1/group'),
            expect.anything(),
        );
    });

    test('bulk deletion removes selected time estimates', async () => {
        mockNetwork([], { te: TIME_ESTIMATES });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('Time Estimates'));
        await selectFirstTableRow(user);

        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                expect.stringContaining('/api/assessments/review/time-estimates'),
                expect.objectContaining({ method: 'DELETE', body: JSON.stringify({ ids: ['te-1'] }) }),
            );
        });
    });

    test('bulk deletion removes selected custom CVSS scores', async () => {
        mockNetwork([], { cvss: CUSTOM_CVSS });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('Custom CVSS'));
        await selectFirstTableRow(user);

        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                expect.stringContaining('/api/assessments/review/custom-cvss'),
                expect.objectContaining({ method: 'DELETE', body: JSON.stringify({ ids: ['cvss-a'] }) }),
            );
        });
    });

    test('confirming the delete dialog removes the assessment', async () => {
        const onChanged = jest.fn();
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" onAssessmentChanged={onChanged} />);
        const user = userEvent.setup();

        await user.click(await screen.findByTitle('Delete assessment'));
        await user.click(await screen.findByText('Yes, delete'));

        await screen.findByText('Assessment deleted successfully!');
        expect(fetchMock).toHaveBeenCalledWith(
            expect.stringContaining('/api/assessments/a1'),
            expect.objectContaining({ method: 'DELETE' })
        );
        expect(onChanged).toHaveBeenCalledWith(expect.objectContaining({ type: 'delete', vulnId: 'CVE-2020-1111' }));
    });

    test('reports an error when the delete request fails', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { mutationOk: false });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByTitle('Delete assessment'));
        await user.click(await screen.findByText('Yes, delete'));

        await screen.findByText('Failed to delete assessment.');
    });

    test('cancelling the delete dialog keeps the assessment', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByTitle('Delete assessment'));
        await user.click(await screen.findByText('Cancel'));

        await waitFor(() => {
            expect(deleteCalls()).toHaveLength(0);
        });
    });
});

// ===========================================================================
// Copying assessment ids
// ===========================================================================

describe('Review — copying assessment ids', () => {
    /** Replace the clipboard userEvent installs so writes are observable. */
    const stubClipboard = (writeText: jest.Mock) => {
        Object.defineProperty(navigator, 'clipboard', {
            value: { writeText },
            configurable: true,
        });
    };

    test('copies the assessment id of a single-target row', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        const writeText = jest.fn().mockResolvedValue(undefined);
        stubClipboard(writeText);

        await user.click(await screen.findByTitle('Copy assessment id'));

        expect(writeText).toHaveBeenCalledWith('a1');
    });

    test('copies the assessment id when the row is multi-target', async () => {
        mockNetwork([makeMultiTargetAssessment('g1', 'CVE-2020-1111', [
            { variantId: 'v1', pkg: 'pkgA@1.0.0' },
            { variantId: 'v2', pkg: 'pkgA@1.0.0' },
        ])]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        const writeText = jest.fn().mockResolvedValue(undefined);
        stubClipboard(writeText);

        await user.click(await screen.findByTitle('Copy multi-target id'));

        expect(writeText).toHaveBeenCalledWith('g1');
    });

    test('confirms the copy on the button itself, then reverts', async () => {
        jest.useFakeTimers();
        try {
            mockNetwork([makeAssessment('a1', 'v1')]);
            render(<Review projectId="proj1" />);
            const user = userEvent.setup({ advanceTimers: jest.advanceTimersByTime });
            const writeText = jest.fn().mockResolvedValue(undefined);
            stubClipboard(writeText);

            await user.click(await screen.findByTitle('Copy assessment id'));

            await screen.findByRole('status');
            // The confirmation replaces the icon in place: nothing is added
            // beside the button, so the neighbouring actions never reflow.
            const button = screen.getByTitle('Copy assessment id');
            expect(button.querySelector('svg.lucide-check')).toBeInTheDocument();
            expect(button.querySelector('svg.lucide-copy')).not.toBeInTheDocument();

            await act(async () => { jest.advanceTimersByTime(2000); });
            await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
            expect(screen.getByTitle('Copy assessment id').querySelector('svg.lucide-copy')).toBeInTheDocument();
        } finally {
            jest.useRealTimers();
        }
    });

    test('stays quiet when the browser denies clipboard access', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        const writeText = jest.fn().mockRejectedValue(new Error('denied'));
        stubClipboard(writeText);

        await user.click(await screen.findByTitle('Copy assessment id'));

        expect(screen.queryByRole('status')).not.toBeInTheDocument();
    });

    test('copies ids from the AI assessments tab too', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        const writeText = jest.fn().mockResolvedValue(undefined);
        stubClipboard(writeText);

        await screen.findByTitle('Edit assessment');
        await user.click(screen.getByText('AI Assessments'));
        await user.click(await screen.findByTitle('Copy assessment id'));

        expect(writeText).toHaveBeenCalledWith('ai1');
    });

    test('copying from the vulnerability cell neither opens the vulnerability modal nor selects the row', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        const writeText = jest.fn().mockResolvedValue(undefined);
        stubClipboard(writeText);

        const copy = await screen.findByTitle('Copy assessment id');
        const idText = screen.getByTitle('Click to view details');
        expect(copy.closest('td')).toContainElement(idText);
        // The id text beside the button does open the modal.
        await user.click(idText);
        await user.click(await screen.findByText('close-vuln-modal'));
        await waitFor(() => expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument());

        // A modified click must stay on the button rather than reach the row's selection toggle.
        await user.keyboard('{Control>}');
        await user.click(copy);
        await user.keyboard('{/Control}');

        expect(writeText).toHaveBeenCalledWith('a1');
        await screen.findByRole('status');
        expect(screen.queryByTestId('vuln-modal')).not.toBeInTheDocument();
        expect(within(copy.closest('tr')!).getByRole('checkbox')).not.toBeChecked();
    });
});

// ===========================================================================
// Read-only assessment view
// ===========================================================================

describe('Review — viewing assessments', () => {
    const longImpact = 'unbroken'.repeat(40);

    test('View opens a read-only summary with the full text', async () => {
        mockNetwork([{ ...RICH_ASSESSMENT, impact_statement: longImpact }]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByRole('button', { name: 'View assessment' }));

        const view = within(screen.getByRole('dialog', { name: 'CVE-2020-2222' }));
        expect(view.getByText(longImpact)).toBeInTheDocument();
        expect(view.getByText('reviewed carefully')).toBeInTheDocument();
        expect(view.getByText('apply upstream patch')).toBeInTheDocument();
        expect(view.getByText('code not reachable')).toBeInTheDocument();
        expect(view.getByText('Variant Alpha')).toBeInTheDocument();
        expect(view.queryByRole('textbox')).not.toBeInTheDocument();
        expect(view.queryByRole('button', { name: /save/i })).not.toBeInTheDocument();
    });

    test('Edit from the view opens the assessment editor', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByRole('button', { name: 'View assessment' }));
        await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Edit' }));

        expect(screen.getAllByRole('dialog')).toHaveLength(1);
        expect(screen.getByRole('button', { name: 'Close assessment editor' })).toBeInTheDocument();
        expect(screen.getByText('Save Changes')).toBeInTheDocument();
    });

    test('Edit from the AI assessment view opens the AI editor', async () => {
        mockNetwork([], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await user.click(await screen.findByText('AI Assessments'));
        await user.click(await screen.findByRole('button', { name: 'View assessment' }));
        expect(within(screen.getByRole('dialog')).getByText('shared note')).toBeInTheDocument();
        await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Edit' }));

        expect(screen.getAllByRole('dialog')).toHaveLength(1);
        expect(screen.getByRole('button', { name: 'Confirm and approve' })).toBeInTheDocument();
    });

    test.each(['custom', 'ai'] as const)('the %s view follows a background refresh and closes once the assessment is gone', async origin => {
        const viewed = { ...makeAssessment('a1', 'v1'), origin };
        // mockNetwork serves these arrays by reference, so mutating them changes the next refresh.
        const listed: unknown[] = [viewed];
        mockNetwork(origin === 'custom' ? listed : [], { aiReviewList: origin === 'ai' ? listed : [] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        if (origin === 'ai') await user.click(await screen.findByText('AI Assessments'));
        await user.click(await screen.findByRole('button', { name: 'View assessment' }));
        expect(within(screen.getByRole('dialog')).getByText('shared note')).toBeInTheDocument();

        listed[0] = { ...viewed, status_notes: 'refreshed note' };
        await act(async () => { window.dispatchEvent(new Event(AGENT_WRITE_EVENT)); });
        await waitFor(() => expect(within(screen.getByRole('dialog')).getByText('refreshed note')).toBeInTheDocument());
        expect(screen.queryByText('shared note')).not.toBeInTheDocument();

        listed.length = 0;
        await act(async () => { window.dispatchEvent(new Event(AGENT_WRITE_EVENT)); });
        await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    });
});

// ===========================================================================
// Import / export
// ===========================================================================

describe('Review — import and export', () => {
    test('shows Import before Export on the Assessments and AI Assessments tabs', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { aiReviewList: [makeAssessment('ai1', 'v1')] });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        const transferActions = () => screen.getAllByRole('button')
            .map(button => button.textContent?.trim())
            .filter(label => label === 'Export' || label === 'Import');

        await screen.findByTitle('Edit assessment');
        expect(transferActions()).toEqual(['Import', 'Export']);

        await user.click(screen.getByText('AI Assessments'));
        expect(transferActions()).toEqual(['Import', 'Export']);
    });

    test('exports selected variants as VulnScout JSON', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Export'));
        const dialog = screen.getByRole('dialog');
        await user.click(within(dialog).getByRole('checkbox', { name: 'Variant Beta' }));
        await user.click(within(dialog).getByRole('button', { name: 'Export' }));
        await waitFor(() => {
            expect(mockedDownloadJson).toHaveBeenCalled();
        });
        const exportCall = fetchMock.mock.calls.find(call => String(call[0]).includes('/api/assessments/review/export-custom-data'));
        expect(String(exportCall?.[0])).toContain('variant_id=v1');
        expect(String(exportCall?.[0])).not.toContain('variant_id=v2');
        expect(mockedDownloadJson.mock.calls[0][1]).toContain('custom_data_Variant_Alpha_');
    });

    test('VulnScout JSON export defaults to the current variant', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review variantId="v1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Export'));
        await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Export' }));
        await waitFor(() => {
            expect(mockedDownloadJson).toHaveBeenCalled();
        });
        const exportCall = fetchMock.mock.calls.find(call => String(call[0]).includes('/api/assessments/review/export-custom-data'));
        expect(String(exportCall?.[0])).toContain('variant_id=v1');
    });

    test('exports one selected variant as an OpenVEX JSON document', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Export'));
        const dialog = screen.getByRole('dialog');
        await user.click(within(dialog).getByRole('radio', { name: /OpenVEX/ }));
        await user.click(within(dialog).getByRole('radio', { name: 'Variant Beta' }));
        await user.click(within(dialog).getByRole('button', { name: 'Export' }));

        await waitFor(() => expect(mockedDownloadJson).toHaveBeenCalled());
        const exportCall = fetchMock.mock.calls.find(call => String(call[0]).includes('/api/assessments/review/export?'));
        expect(String(exportCall?.[0])).toContain('variant_id=v2');
        expect(String(exportCall?.[0])).not.toContain('variant_id=v1');
        expect(mockedDownloadJson.mock.calls[0][1]).toContain('review_openvex_Variant_Beta_');
        expect(mockedDownloadJson.mock.calls[0][1]).toContain('.json');
    });

    test('auto-detects and updates an existing export with a generated filename', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Export'));
        const dialog = screen.getByRole('dialog');
        await user.click(within(dialog).getByRole('radio', { name: /^Append\/update existing file/ }));
        const file = new File(
            [JSON.stringify({ version: 1, assessments: [], ai_assessments: [], cvss: [], time_estimates: [] })],
            'tracked-review.json',
            { type: 'application/json' },
        );
        await user.upload(within(dialog).getByLabelText('Existing export file'), file);
        await within(dialog).findByText(/Detected VulnScout JSON/);
        await user.click(within(dialog).getByRole('checkbox', { name: 'Variant Beta' }));
        await user.click(within(dialog).getByRole('button', { name: 'Update export' }));

        await waitFor(() => expect(mockedDownloadJson).toHaveBeenCalledWith(expect.anything(), expect.stringMatching(/^custom_data_Variant_Alpha_\d{8}_\d{6}\.json$/)));
        const updateCall = fetchMock.mock.calls.find(call => String(call[0]).includes('/api/assessments/review/export-update'));
        const body = (updateCall?.[1] as RequestInit).body as FormData;
        expect(updateCall?.[1]).toMatchObject({ method: 'POST' });
        expect(body.get('project_id')).toBe('proj1');
        expect(body.getAll('variant_id')).toEqual(['v1']);
        expect((body.get('file') as File).name).toBe('tracked-review.json');
    });

    test('reports unsupported existing export files before submission', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Export'));
        const dialog = screen.getByRole('dialog');
        await user.click(within(dialog).getByRole('radio', { name: /^Append\/update existing file/ }));
        await user.upload(
            within(dialog).getByLabelText('Existing export file'),
            new File([JSON.stringify({ foo: 'bar' })], 'unsupported.json', { type: 'application/json' }),
        );

        expect(await within(dialog).findByRole('alert')).toHaveTextContent('Unsupported export format');
        expect(within(dialog).getByRole('button', { name: 'Update export' })).toBeDisabled();
        expect(fetchMock.mock.calls.some(call => String(call[0]).includes('/export-update'))).toBe(false);
    });

    test('ignores an earlier existing export file that finishes reading last', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        const reads: Array<{ reader: FileReader; file: Blob }> = [];
        const readSpy = jest.spyOn(FileReader.prototype, 'readAsText').mockImplementation(function (this: FileReader, file: Blob) {
            reads.push({ reader: this, file });
        });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Export'));
        const dialog = screen.getByRole('dialog');
        await user.click(within(dialog).getByRole('radio', { name: /^Append\/update existing file/ }));
        const input = within(dialog).getByLabelText('Existing export file');
        await user.upload(input, new File(['first'], 'first.json', { type: 'application/json' }));
        await user.upload(input, new File(['second'], 'second.json', { type: 'application/json' }));

        Object.defineProperty(reads[1].reader, 'result', { value: JSON.stringify({ version: 1, assessments: [] }) });
        reads[1].reader.onload?.(new ProgressEvent('load') as ProgressEvent<FileReader>);
        Object.defineProperty(reads[0].reader, 'result', { value: JSON.stringify({ '@context': 'https://openvex.dev/ns/v0.2.0', statements: [] }) });
        reads[0].reader.onload?.(new ProgressEvent('load') as ProgressEvent<FileReader>);

        expect(await within(dialog).findByText(/Detected VulnScout JSON/)).toBeInTheDocument();
        expect(within(dialog).queryByText(/Detected OpenVEX/)).not.toBeInTheDocument();
        readSpy.mockRestore();
    });

    test('reports an error when export fails', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { exportOk: false });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Export'));
        await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Export' }));
        await screen.findByText('Failed to export review data.');
        expect(mockedDownloadJson).not.toHaveBeenCalled();
    });

    test('the message banner can be dismissed', async () => {
        mockNetwork([makeAssessment('a1', 'v1')], { exportOk: false });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Export'));
        await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Export' }));
        await screen.findByText('Failed to export review data.');

        await user.click(screen.getByRole('button', { name: 'Dismiss' }));
        await waitFor(() => {
            expect(screen.queryByText('Failed to export review data.')).not.toBeInTheDocument();
        });
    });

    test('importing VulnScout JSON has no variant selector and reports a summary', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Import'));
        const dialog = screen.getByRole('dialog');
        expect(within(dialog).queryByText('Variant')).not.toBeInTheDocument();
        expect(within(dialog).getByRole('radio', { name: /Use original timestamps from file/ })).toBeChecked();
        await user.click(within(dialog).getByRole('radio', { name: /Use current system time/ }));
        await user.click(within(dialog).getByRole('button', { name: 'Choose file' }));

        const file = new File(
            [JSON.stringify({ version: '1', assessments: [{ id: 'x' }] })],
            'custom.json',
            { type: 'application/json' },
        );
        fireEvent.change(fileInput(), { target: { files: [file] } });

        await screen.findByText(/Imported:/);
        const importCall = postCalls().find(call => String(call[0]).includes('/api/assessments/review/import-custom-data'));
        const importPayload = JSON.parse(String((importCall?.[1] as RequestInit).body));
        expect(importPayload.timestamp_policy).toBe('current');
        expect(importPayload.project_id).toBe('proj1');
    });

    test('rejects unsupported VulnScout JSON versions before submission', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Import'));
        await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Choose file' }));
        fireEvent.change(fileInput(), {
            target: { files: [new File([JSON.stringify({ version: 3, assessments: [] })], 'future.json')] },
        });

        expect(await screen.findByText(/Unsupported VulnScout JSON version: 3/)).toBeInTheDocument();
        expect(postCalls().some(call => String(call[0]).includes('/import-custom-data'))).toBe(false);
    });

    test('imports OpenVEX into one selected variant without using the filename', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('Edit assessment');

        await user.click(screen.getByText('Import'));
        const dialog = screen.getByRole('dialog');
        await user.click(within(dialog).getByRole('radio', { name: /OpenVEX/ }));
        await user.click(within(dialog).getByRole('radio', { name: 'Variant Beta' }));
        await user.click(within(dialog).getByRole('button', { name: 'Choose file' }));

        const file = new File(
            [JSON.stringify({ '@context': 'https://openvex.dev/ns/v0.2.0', statements: [] })],
            'does-not-match-a-variant.json',
            { type: 'application/json' },
        );
        fireEvent.change(fileInput(), { target: { files: [file] } });

        await screen.findByText('Assessments imported successfully!');
        const importCalls = postCalls().filter(call => String(call[0]).endsWith('/api/assessments/review/import'));
        expect(importCalls).toHaveLength(1);
        const targetedVariantIds = importCalls.map(call => ((call[1] as RequestInit).body as FormData).get('variant_id'));
        expect(targetedVariantIds).toEqual(['v2']);
        expect(((importCalls[0][1] as RequestInit).body as FormData).get('timestamp_policy')).toBe('original');
    });

    test('file selection accepts JSON only', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        await screen.findByTitle('Edit assessment');

        expect(fileInput()).toHaveAttribute('accept', '.json,application/json');
    });

    test('rejects a JSON file with an unrecognised format', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        await screen.findByTitle('Edit assessment');

        const file = new File([JSON.stringify({ foo: 'bar' })], 'unknown.json', { type: 'application/json' });
        fireEvent.change(fileInput(), { target: { files: [file] } });

        await screen.findByText('Invalid file format. Expected a VulnScout custom data export.');
    });

    test('reports a parse error for an invalid JSON file', async () => {
        mockNetwork([makeAssessment('a1', 'v1')]);
        render(<Review projectId="proj1" />);
        await screen.findByTitle('Edit assessment');

        const file = new File(['not valid json {'], 'broken.json', { type: 'application/json' });
        fireEvent.change(fileInput(), { target: { files: [file] } });

        await screen.findByText('Import failed — invalid file');
    });
});

describe('Review page AI review column', () => {
    // What used to be two same-content assessment records sharing a group_id
    // is now one assessment spanning two (variant, package) targets.
    const multiTargetAssessment = makeMultiTargetAssessment('assess-1', 'CVE-2024-0001', [
        { variantId: 'v1', pkg: 'pkgA@1.0.0' },
        { variantId: 'v2', pkg: 'pkgA@1.0.0' },
    ], { status: 'not_affected' });

    const differsReview = {
        id: 'r1',
        assessment_id: 'assess-1',
        variant_id: 'v1',
        package: 'pkgA@1.0.0',
        status: 'affected',
        status_notes: '',
        justification: '',
        impact_statement: '',
        workaround: '',
        responses: [],
        rationale: 'in rootfs',
        timestamp: '2026-08-06T10:00:00Z',
        verdict: 'differs' as const,
        is_stale: false,
    };

    test('the assessment view shows the AI review summary', async () => {
        mockNetwork([multiTargetAssessment], { reviews: { 'assess-1': [differsReview] } });
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();
        await screen.findByTitle('1 differ · 1 not reviewed');

        await user.click(screen.getByRole('button', { name: 'View assessment' }));

        expect(within(screen.getByRole('dialog')).getByText('1 differ · 1 not reviewed')).toBeInTheDocument();
    });

    test('renders one row per server-side assessment', async () => {
        // Arrange
        mockNetwork([multiTargetAssessment]);

        // Act
        render(<Review projectId="proj1" />);

        // Assert
        expect(await screen.findAllByText('CVE-2024-0001')).toHaveLength(1);
    });

    test('flags a multi-target assessment whose targets are only partly reviewed', async () => {
        // Arrange: two targets (v1, v2), a review on just v1.
        mockNetwork([multiTargetAssessment], { reviews: { 'assess-1': [differsReview] } });

        // Act
        render(<Review projectId="proj1" />);

        // Assert
        expect(await screen.findByTitle('1 differ · 1 not reviewed')).toBeInTheDocument();
    });

    test('centres the verdict flags in the cell', async () => {
        mockNetwork([multiTargetAssessment], { reviews: { 'assess-1': [differsReview] } });

        render(<Review projectId="proj1" />);

        const flags = await screen.findByTitle('1 differ · 1 not reviewed');
        expect(flags.parentElement).toHaveClass('justify-center');
    });

    test('keeps verdicts when only their AI refresh fails and installs the recovered verdicts', async () => {
        const opts: NetworkOpts = { reviews: { 'assess-1': [differsReview] } };
        mockNetwork([multiTargetAssessment], opts);
        render(<Review projectId="proj1" />);
        await screen.findByTitle('1 differ · 1 not reviewed');

        const announce = () => window.dispatchEvent(new CustomEvent(AGENT_WRITE_EVENT));
        opts.reviewsOk = false;
        await act(async () => { announce(); });
        const warning = await screen.findByText('Failed to refresh review data after an AI write.');
        expect(screen.getByTitle('1 differ · 1 not reviewed')).toBeInTheDocument();

        mockNetwork([multiTargetAssessment], { reviews: { 'assess-1': [{ ...differsReview, verdict: 'agrees' }] } });
        await act(async () => { announce(); });
        expect(await screen.findByTitle('1 agree · 1 not reviewed')).toBeInTheDocument();
        expect(warning).not.toBeInTheDocument();
    });

    test('renders a dash for assessments with no review', async () => {
        mockNetwork([multiTargetAssessment]);

        render(<Review projectId="proj1" />);

        expect(await screen.findByTitle(/not reviewed/i)).toBeInTheDocument();
    });
});

describe('Review — AI review filter', () => {
    /** One custom assessment on its own row, keyed by its own vuln id so each
     *  verdict is identifiable in the table. */
    const assessment = (id: string, vulnId: string) => ({
        id, vuln_id: vulnId, status: 'not_affected',
        origin: 'custom', packages: ['pkgA@1.0.0'], timestamp: '2024-01-01T00:00:00Z', responses: [],
        targets: [{ variant_id: 'v1', package: 'pkgA@1.0.0' }],
    });

    const review = (assessmentId: string, verdict: 'agrees' | 'differs', isStale = false) => ({
        id: `rev-${assessmentId}`,
        assessment_id: assessmentId,
        variant_id: 'v1',
        package: 'pkgA@1.0.0',
        status: 'affected',
        status_notes: '',
        justification: '',
        impact_statement: '',
        workaround: '',
        responses: [],
        rationale: 'because',
        timestamp: '2026-08-06T10:00:00Z',
        verdict,
        is_stale: isStale,
    });

    const ASSESSMENTS = [
        assessment('ag-1', 'CVE-2024-AGREE'),
        assessment('df-1', 'CVE-2024-DIFFER'),
        assessment('st-1', 'CVE-2024-STALE'),
        assessment('no-1', 'CVE-2024-NONE'),
    ];

    const REVIEWS = {
        'ag-1': [review('ag-1', 'agrees')],
        'df-1': [review('df-1', 'differs')],
        'st-1': [review('st-1', 'agrees', true)],
    };

    /** Render the page with the four verdicts present and open the filter. */
    const openFilter = async (user: ReturnType<typeof userEvent.setup>) => {
        mockNetwork(ASSESSMENTS, { reviews: REVIEWS });
        render(<Review projectId="proj1" />);
        await screen.findByText('CVE-2024-AGREE');
        await user.click(screen.getByRole('button', { name: /AI review/ }));
    };

    const expectOnly = async (vulnId: string) => {
        await waitFor(() => {
            expect(screen.getAllByText(/^CVE-2024-/)).toHaveLength(1);
        });
        expect(screen.getByText(vulnId)).toBeInTheDocument();
    };

    test('sits between the Justification and Supplier filters', async () => {
        mockNetwork(ASSESSMENTS, { reviews: REVIEWS });
        render(<Review projectId="proj1" />);

        await screen.findByText('CVE-2024-AGREE');
        const filters = screen.getAllByRole('button')
            .map(b => b.textContent?.trim())
            .filter(text => text === 'Status' || text === 'Justification' || text === 'AI review');
        expect(filters).toEqual(['Status', 'Justification', 'AI review']);
    });

    test('filters to rows whose review agreed', async () => {
        const user = userEvent.setup();
        await openFilter(user);

        await user.click(screen.getByRole('checkbox', { name: 'AI review agreed' }));

        await expectOnly('CVE-2024-AGREE');
    });

    test('filters to rows whose review differed', async () => {
        const user = userEvent.setup();
        await openFilter(user);

        await user.click(screen.getByRole('checkbox', { name: 'AI review differed' }));

        await expectOnly('CVE-2024-DIFFER');
    });

    test('filters to rows whose review went stale, whatever it concluded', async () => {
        // The stale row's review agreed, but it was written against an
        // assessment that has since changed, so it belongs to "stale" only.
        const user = userEvent.setup();
        await openFilter(user);

        await user.click(screen.getByRole('checkbox', { name: 'AI review stale' }));

        await expectOnly('CVE-2024-STALE');
    });

    test('filters to rows with no review at all', async () => {
        const user = userEvent.setup();
        await openFilter(user);

        await user.click(screen.getByRole('checkbox', { name: 'No AI review' }));

        await expectOnly('CVE-2024-NONE');
    });

    test('selecting several options keeps rows matching any of them', async () => {
        const user = userEvent.setup();
        await openFilter(user);

        await user.click(screen.getByRole('checkbox', { name: 'AI review agreed' }));
        await user.click(screen.getByRole('checkbox', { name: 'AI review differed' }));

        await waitFor(() => {
            expect(screen.queryByText('CVE-2024-NONE')).not.toBeInTheDocument();
        });
        expect(screen.getByText('CVE-2024-AGREE')).toBeInTheDocument();
        expect(screen.getByText('CVE-2024-DIFFER')).toBeInTheDocument();
        expect(screen.queryByText('CVE-2024-STALE')).not.toBeInTheDocument();
    });

    test('matches every target-level state on a partially reviewed row', async () => {
        const mixed = {
            ...assessment('mixed-1', 'CVE-2024-MIXED'),
            packages: ['pkgA@1.0.0', 'pkgB@2.0.0'],
            targets: [
                {variant_id: 'v1', package: 'pkgA@1.0.0'},
                {variant_id: 'v2', package: 'pkgB@2.0.0'},
            ],
        };
        const mixedReview = review('mixed-1', 'differs');
        mockNetwork([mixed], {reviews: {'mixed-1': [mixedReview]}});
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2024-MIXED');
        await user.click(screen.getByRole('button', {name: /AI review/}));
        await user.click(screen.getByRole('checkbox', {name: 'No AI review'}));
        expect(screen.getByText('CVE-2024-MIXED')).toBeInTheDocument();

        await user.click(screen.getByRole('checkbox', {name: 'No AI review'}));
        await user.click(screen.getByRole('checkbox', {name: 'AI review differed'}));
        expect(screen.getByText('CVE-2024-MIXED')).toBeInTheDocument();
    });

    test('matches agreement when another target differs', async () => {
        const mixed = {
            ...assessment('mixed-2', 'CVE-2024-MIXED-VERDICTS'),
            packages: ['pkgA@1.0.0', 'pkgB@2.0.0'],
            targets: [
                {variant_id: 'v1', package: 'pkgA@1.0.0'},
                {variant_id: 'v2', package: 'pkgB@2.0.0'},
            ],
        };
        const agreeing = review('mixed-2', 'agrees');
        const differing = {
            ...review('mixed-2', 'differs'),
            id: 'rev-mixed-2-v2',
            variant_id: 'v2',
            package: 'pkgB@2.0.0',
        };
        mockNetwork([mixed], {reviews: {'mixed-2': [agreeing, differing]}});
        render(<Review projectId="proj1" />);
        const user = userEvent.setup();

        await screen.findByText('CVE-2024-MIXED-VERDICTS');
        await user.click(screen.getByRole('button', {name: /AI review/}));
        await user.click(screen.getByRole('checkbox', {name: 'AI review agreed'}));

        expect(screen.getByText('CVE-2024-MIXED-VERDICTS')).toBeInTheDocument();
    });

    test('reset filters clears the AI review selection', async () => {
        const user = userEvent.setup();
        await openFilter(user);

        await user.click(screen.getByRole('checkbox', { name: 'AI review agreed' }));
        await expectOnly('CVE-2024-AGREE');

        await user.click(screen.getByText('Reset Filters'));

        await waitFor(() => {
            expect(screen.getAllByText(/^CVE-2024-/)).toHaveLength(4);
        });
    });
});
