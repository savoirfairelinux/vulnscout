// Copyright (C) 2026 Savoir-faire Linux, Inc.
// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertTriangle, ChevronLeft, ChevronRight, Filter, Loader2, RefreshCw, X } from 'lucide-react';
import RefreshRuns, { incompleteSources } from '../handlers/refreshRuns';
import type { RefreshChange, RefreshCoverage, RefreshFilters, RefreshRun, RefreshRunList, RefreshRunMetadata } from '../handlers/refreshRuns';
import { describeChange, fieldLabel, formatHistoryValue, sourceLabel } from '../handlers/vulnerabilityHistory';
import { ROUTES } from '../routes';
import RefreshControls from '../components/RefreshControls';
import RefreshHistoryExport from '../components/RefreshHistoryExport';
import ModalShell, { ModalActions, ModalButton } from '../components/ModalShell';
import Vulnerabilities, { type Vulnerability } from '../handlers/vulnerabilities';
import { Badge, HistoryCard, Overline, StatBlock, StatRow, TimelineItem, ToolbarToggle } from '../components/HistoryWidgets';
import type { BadgeTone } from '../components/HistoryWidgets';
import { fieldLabelClass, outlineButtonClass, primaryButtonClass, selectClass, tabClass, tabCountClass, tabListClass } from '../helpers/overviewStyles';
import { dialogRowClass, dialogTableClass, dialogTableWrapClass, dialogThClass, dialogTheadClass, smallOutlineButtonClass, statusDotClass, statusPillClass } from '../helpers/dialogStyles';

type Props = {
    projectId?: string; variantId?: string; dataRevision?: number; comparisonScope?: boolean;
    vulnerabilities?: Vulnerability[]; onRefreshComplete?: () => void;
    baseVariantId?: string; compareOperation?: string; variantIds?: string[]; multiOperation?: string;
};
const PAGE_SIZE = 25;
const RUN_PAGE_SIZE = 20;
const OUTCOME_TONES: Partial<Record<RefreshCoverage['status'], 'green' | 'amber' | 'red' | 'cyan' | 'neutral'>> = {
    complete: 'green', failed: 'red', skipped: 'amber', cancelled: 'amber', pending: 'cyan',
};
const REFRESH_TYPES: Record<string, { label: string; tone: BadgeTone }> = {
    full: { label: 'Full refresh', tone: 'cyan' },
    individual: { label: 'Individual refresh', tone: 'rose' },
};
const RUN_COVERAGE: Record<RefreshRunMetadata['status'], { label: string; tone: BadgeTone; dot: string; marker: string }> = {
    running: { label: 'In progress', tone: 'cyan', dot: 'bg-cyan-400 animate-pulse', marker: 'bg-cyan-400 animate-pulse ring-4 ring-cyan-400/25' },
    incomplete: { label: 'Partial coverage', tone: 'amber', dot: 'bg-amber-400', marker: 'bg-amber-500' },
    complete: { label: 'Complete coverage', tone: 'green', dot: 'bg-emerald-400', marker: 'bg-cyan-400' },
};

function StateMessage({ icon, title, children, role }: Readonly<{ icon: ReactNode; title: string; children?: ReactNode; role: 'status' | 'alert' }>) {
    return <div role={role} className="flex flex-col items-center justify-center gap-3 py-24 text-center">
        <span aria-hidden="true" className="mb-2 flex h-14 w-14 items-center justify-center rounded-[14px] bg-cyan-950/60 text-cyan-300">{icon}</span>
        <p className="text-[18px] font-semibold text-neutral-100">{title}</p>
        {children}
    </div>;
}

function cardDate(iso: string): string {
    const date = new Date(iso);
    return `${date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })} · ${
        date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}`;
}

function formatDate(iso: string): string {
    return new Date(iso).toLocaleString(undefined, {
        year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', timeZoneName: 'short',
    });
}

function counts(coverage: RefreshCoverage[]) {
    const distinct = (statuses?: RefreshCoverage['status'][]) =>
        new Set(coverage.filter(row => !statuses || statuses.includes(row.status)).map(row => row.vuln_id)).size;
    return {
        Targeted: distinct(), Checked: distinct(['complete']), 'No record': distinct(['no_record']), Skipped: distinct(['skipped']),
        Failed: distinct(['failed']), Cancelled: distinct(['cancelled']), Pending: distinct(['pending']),
    };
}

function coverageStatus(status: RefreshRunMetadata['status']) {
    if (status === 'running') return 'In progress';
    return status === 'incomplete' ? 'Incomplete coverage' : 'Coverage complete';
}

function coverageWarning(run: RefreshRunMetadata) {
    const providers = incompleteSources(run).map(sourceLabel).join(', ');
    return `Run finished with incomplete coverage${providers ? ` for ${providers}` : ''}.`;
}

function changeLabel(change: RefreshChange): string {
    if (change.kind === 'first_enrichment') return 'First enrichment (addition)';
    if (change.change_type === 'removal') return 'Confirmed removal';
    if (change.change_type === 'addition') return 'Addition';
    if (Array.isArray(change.before) && Array.isArray(change.after)) return 'Modified collection (confirmed additions/removals)';
    return 'Modification';
}

function valueText(field: string, value: unknown): string {
    if (value === null) return 'No value';
    if (typeof value === 'object' && !Array.isArray(value) && !field.startsWith('cvss:')) return JSON.stringify(value, null, 2);
    return formatHistoryValue(field, value);
}

export default function RefreshOverview({ projectId, variantId, dataRevision = 0, comparisonScope = false,
    vulnerabilities = [], onRefreshComplete, baseVariantId, compareOperation, variantIds, multiOperation }: Readonly<Props>) {
    const [params, setParams] = useSearchParams();
    const runId = params.get('run') || undefined;
    const [reload, setReload] = useState(0);
    const [listReload, setListReload] = useState(0);
    const [run, setRun] = useState<RefreshRun | null>(null);
    const [page, setPage] = useState<RefreshRun | null>(null);
    const [runList, setRunList] = useState<RefreshRunList | null>(null);
    const [listOffset, setListOffset] = useState(0);
    const [hideIndividual, setHideIndividual] = useState(false);
    const [offset, setOffset] = useState(0);
    const [source, setSource] = useState('');
    const [changeType, setChangeType] = useState<'' | 'first_enrichment' | 'addition' | 'modification' | 'removal'>('');
    const [error, setError] = useState('');
    const [listError, setListError] = useState('');
    const [pageError, setPageError] = useState('');
    const [loading, setLoading] = useState(true);
    const [pageLoading, setPageLoading] = useState(false);
    const [section, setSection] = useState<'overview' | 'coverage' | 'changes'>('changes');
    const [showAllCoverage, setShowAllCoverage] = useState(false);
    const [dismissedBanner, setDismissedBanner] = useState('');

    useEffect(() => { setListOffset(0); }, [projectId, variantId]);
    useEffect(() => {
        setSection('changes');
        setShowAllCoverage(false);
    }, [runId, projectId, variantId]);

    useEffect(() => {
        if (comparisonScope) return;
        const controller = new AbortController();
        setRun(null);
        setPage(null);
        setError('');
        setLoading(true);
        setOffset(0);
        setSource('');
        setChangeType('');
        const scope = { project_id: projectId, variant_id: variantId };
        const request = runId ? RefreshRuns.detail(runId, scope, controller.signal) : RefreshRuns.latest(scope, controller.signal);
        request.then(result => {
            if (!controller.signal.aborted) setRun(result);
        }).catch(reason => {
            if (!controller.signal.aborted) setError(String(reason));
        }).finally(() => {
            if (!controller.signal.aborted) setLoading(false);
        });
        return () => controller.abort();
    }, [runId, projectId, variantId, reload, dataRevision, comparisonScope]);

    useEffect(() => {
        if (comparisonScope) return;
        const controller = new AbortController();
        setRunList(null);
        setListError('');
        RefreshRuns.list({ project_id: projectId, variant_id: variantId, limit: RUN_PAGE_SIZE, offset: listOffset,
            hide_individual: hideIndividual || undefined }, controller.signal)
            .then(result => { if (!controller.signal.aborted) setRunList(result); })
            .catch(reason => { if (!controller.signal.aborted) setListError(String(reason)); });
        return () => controller.abort();
    }, [projectId, variantId, listOffset, listReload, dataRevision, comparisonScope, hideIndividual]);

    useEffect(() => {
        if (!run || run.run_id !== runId || comparisonScope) return;
        const controller = new AbortController();
        setPage(null);
        setPageError('');
        setPageLoading(true);
        const filters: RefreshFilters = {
            project_id: projectId, variant_id: variantId, source,
            kind: changeType === 'first_enrichment' ? 'first_enrichment' : undefined,
            change_type: changeType && changeType !== 'first_enrichment' ? changeType : undefined,
            offset, limit: PAGE_SIZE,
        };
        RefreshRuns.detail(run.run_id, filters, controller.signal)
            .then(result => {
                if (!controller.signal.aborted) {
                    if (!result) setPageError('This refresh run is no longer available. No other run has been substituted.');
                    setPage(result);
                }
            }).catch(reason => { if (!controller.signal.aborted) setPageError(String(reason)); })
            .finally(() => { if (!controller.signal.aborted) setPageLoading(false); });
        return () => controller.abort();
    }, [run, runId, projectId, variantId, source, changeType, offset, comparisonScope]);

    const summary = run ? counts(run.coverage) : null;
    const sourceNames = run ? [...new Set([...run.sources, ...Object.keys(run.source_status), ...run.coverage.map(row => row.source)])] : [];
    const incomplete = run?.status === 'incomplete';
    const shownCoverage = section === 'coverage' && incomplete && !showAllCoverage
        ? run.coverage.filter(row => row.status !== 'complete') : run?.coverage ?? [];
    const closeResult = () => setParams(previous => {
        const next = new URLSearchParams(previous);
        next.delete('run');
        return next;
    });
    const sectionTabClass = (tab: typeof section) => tabClass(section === tab);

    // The timeline and the selected result load independently, so each retries on its own.
    const retryButton = (retry: () => void) => <button type="button"
        className="py-1 px-2 rounded text-sm font-semibold text-white bg-sky-900 hover:bg-sky-950 transition-colors"
        onClick={retry}>Retry</button>;
    const retryList = () => setListReload(value => value + 1);
    const retryResult = () => setReload(value => value + 1);

    const refreshControls = <RefreshControls vulnerabilities={vulnerabilities} projectId={projectId}
        variantId={comparisonScope ? undefined : variantId}
        getRefreshVulnerabilities={() => Vulnerabilities.list(variantId, projectId, baseVariantId, compareOperation, variantIds, multiOperation)}
        onRefreshComplete={onRefreshComplete} appearance="refreshed" title="Refresh History"
        toolbar={!comparisonScope && <ToolbarToggle pressed={hideIndividual}
            title={hideIndividual ? 'Individual refreshes hidden' : 'Individual refreshes visible'}
            icon={<Filter aria-hidden="true" size={15} strokeWidth={2} />}
            onClick={() => {
                setListOffset(0);
                setHideIndividual(value => !value);
            }}>Hide individual refreshes</ToolbarToggle>}
        toolbarActions={!comparisonScope && <RefreshHistoryExport projectId={projectId} />} />;

    if (comparisonScope) return <section className="w-full px-6 py-6 space-y-4 text-neutral-200" aria-label="Refresh changes">
        {refreshControls}
        <p role="alert">Refresh results require one project or one variant. Select all variants of a project or a single variant, rather than a variant comparison. No broader scope has been loaded.</p>
    </section>;

    const latestRun = listOffset === 0 ? runList?.runs[0] : undefined;
    const showCoverageBanner = latestRun?.status === 'incomplete' && dismissedBanner !== latestRun.run_id;
    const pageRetry = (retry: () => void) => <button type="button" className={outlineButtonClass} onClick={retry}>Retry</button>;

    return <section className="w-full px-6 py-6 space-y-4 text-neutral-200" aria-label="Refresh changes">
        {refreshControls}
        {showCoverageBanner && <div className="flex items-center gap-3 rounded-[14px] bg-amber-800 px-4 py-3 text-[14px] font-medium text-white">
            <AlertTriangle aria-hidden="true" size={18} strokeWidth={2} className="shrink-0" />
            <p className="min-w-0 flex-1">The last refresh did not reach every target. Open the refresh result and select Coverage for details.</p>
            <button type="button" aria-label="Dismiss" title="Dismiss"
                className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-white/90 hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-amber-800"
                onClick={() => setDismissedBanner(latestRun.run_id)}>
                <X aria-hidden="true" size={16} strokeWidth={2} />
            </button>
        </div>}
        <div className="space-y-2">
            {listError && <div role="alert" className="flex flex-col items-center justify-center gap-3 py-16 text-center">
                <span aria-hidden="true" className="mb-2 flex h-14 w-14 items-center justify-center rounded-[14px] bg-cyan-950/60 text-cyan-300">
                    <AlertTriangle size={26} strokeWidth={1.75} />
                </span>
                <p className="text-[18px] font-semibold text-neutral-100">{listError}</p>
                {pageRetry(retryList)}
            </div>}
            {!runList && !listError && <p role="status" className="flex items-center justify-center gap-2 py-16 text-[14px] text-neutral-300">
                <Loader2 aria-hidden="true" size={18} className="animate-spin text-cyan-300" />Loading refresh runs…
            </p>}
            {runList && <ul aria-label="Refresh runs">
                {runList.runs.map((item, index) => {
                    const coverage = RUN_COVERAGE[item.status] ?? RUN_COVERAGE.complete;
                    const type = REFRESH_TYPES[item.refresh_type ?? ''];
                    const sourceNames = item.sources.map(sourceLabel).join(', ');
                    const selected = runId === item.run_id;
                    return <TimelineItem key={item.run_id} first={index === 0} last={index === runList.runs.length - 1}
                        marker={<span className={`block h-4 w-4 rounded-full ring-4 ring-neutral-800 ${coverage.marker}`} />}>
                        <HistoryCard selected={selected} label={`Refresh run ${formatDate(item.started_at)} · ${sourceNames}`}>
                            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                                <h2 className="text-[15px] font-semibold text-neutral-50">
                                    <time dateTime={item.started_at} title={formatDate(item.started_at)}>{cardDate(item.started_at)}</time>
                                    <span className="sr-only"> · {sourceNames || 'No sources'}</span>
                                </h2>
                                <Badge tone={type?.tone ?? 'gray'}>{type?.label ?? 'Refresh type unknown'}</Badge>
                                <span title={item.status === 'incomplete' ? coverageWarning(item) : undefined}>
                                    <Badge tone={coverage.tone} dot={coverage.dot}>
                                        {coverage.label}
                                        {item.status === 'incomplete' && <span className="sr-only">: {coverageWarning(item)}</span>}
                                    </Badge>
                                </span>
                                {item.sources.map(name => <span key={name} title={sourceLabel(name)}>
                                    <Badge>{name.toUpperCase()}</Badge>
                                </span>)}
                                <button type="button" aria-pressed={selected} className={`${primaryButtonClass} ml-auto`}
                                    onClick={() => setParams(previous => {
                                        const next = new URLSearchParams(previous);
                                        next.set('run', item.run_id);
                                        return next;
                                    })}>View Refresh Result</button>
                            </div>
                            <div className="mt-4 border-t border-white/10 pt-4">
                                <Overline>Refresh result</Overline>
                                <StatRow>
                                    <StatBlock value={item.summary.refreshed_vulnerabilities} label="vulnerabilities refreshed" />
                                    <StatBlock value={item.summary.changed_vulnerabilities} label="vulnerabilities changed" />
                                    <StatBlock value={item.summary.total_changes} label="field changes" />
                                </StatRow>
                                {item.summary.first_enrichments > 0 && <p className="mt-3 text-[14px] text-neutral-300">
                                    {item.summary.first_enrichments.toLocaleString()} values enriched for the first time: additions without a previous baseline.
                                </p>}
                                {item.status === 'running'
                                    && <p className="mt-3 text-[14px] text-cyan-300">Refresh in progress · only committed changes are counted.</p>}
                            </div>
                        </HistoryCard>
                    </TimelineItem>;
                })}
            </ul>}
            {runList && runList.total > RUN_PAGE_SIZE && <nav aria-label="Run pages" className="flex items-center justify-center gap-3 pt-2">
                <button type="button" className={outlineButtonClass} disabled={listOffset === 0} onClick={() => setListOffset(value => Math.max(0, value - RUN_PAGE_SIZE))}>
                    <ChevronLeft aria-hidden="true" size={16} strokeWidth={2} />Previous runs
                </button>
                <span className="sr-only">{listOffset + 1}–{Math.min(listOffset + RUN_PAGE_SIZE, runList.total)} of {runList.total} runs</span>
                <button type="button" className={outlineButtonClass} disabled={listOffset + RUN_PAGE_SIZE >= runList.total} onClick={() => setListOffset(value => value + RUN_PAGE_SIZE)}>
                    <ChevronRight aria-hidden="true" size={16} strokeWidth={2} />Next runs
                </button>
            </nav>}
        </div>
        {!runId && <>
            {loading && runList && <p role="status" className="flex items-center justify-center gap-2 py-4 text-[14px] text-neutral-300">
                <Loader2 aria-hidden="true" size={18} className="animate-spin text-cyan-300" />Loading refresh results…
            </p>}
            {loading && !runList && <p role="status" className="sr-only">Loading refresh results…</p>}
            {error && <StateMessage role="alert" icon={<AlertTriangle size={26} strokeWidth={1.75} />} title={error}>
                {pageRetry(retryResult)}
            </StateMessage>}
            {!loading && !error && !run && <StateMessage role="status" icon={<RefreshCw size={26} strokeWidth={1.75} />}
                title="No refresh has been recorded in this scope.">
                <p className="text-[14px] text-neutral-400">Run Refresh Vulnerability Data to begin.</p>
            </StateMessage>}
        </>}
        {runId && <ModalShell isOpen title="Refresh Result" size="fullscreen" onClose={closeResult}
            subtitle={run?.run_id === runId ? `${formatDate(run.started_at)} · ${run.sources.map(sourceLabel).join(', ')} · ${coverageStatus(run.status)}` : undefined}
            testId="refresh-result-modal-backdrop"
            contentClassName="flex min-h-0 flex-1 flex-col p-0 md:p-0"
            footer={<ModalActions><ModalButton onClick={closeResult}>Close</ModalButton></ModalActions>}>
            {run?.run_id === runId && <nav aria-label="Refresh result sections" className={`${tabListClass} mx-6 mt-4 shrink-0`}>
                <button type="button" className={sectionTabClass('changes')} aria-pressed={section === 'changes'} onClick={() => setSection('changes')}>
                    Changes <span className={tabCountClass(section === 'changes')}>{run.summary.total_changes.toLocaleString()}</span>
                </button>
                <button type="button" className={sectionTabClass('coverage')} aria-pressed={section === 'coverage'} onClick={() => setSection('coverage')}>
                    Coverage <span className={tabCountClass(section === 'coverage')}>{summary?.Targeted.toLocaleString()}</span>
                </button>
                <button type="button" className={sectionTabClass('overview')} aria-pressed={section === 'overview'} onClick={() => setSection('overview')}>Overview</button>
            </nav>}
            <div className={`min-h-0 flex-1 overflow-auto px-6 py-5 text-[14px] text-neutral-200 ${section === 'coverage' ? 'flex flex-col gap-4' : 'space-y-4'}`}>
            {loading && <p role="status" className="flex items-center gap-2 text-neutral-300"><Loader2 aria-hidden="true" size={16} className="animate-spin text-cyan-300" />Loading refresh results…</p>}
            {error && <div role="alert" className="flex items-center gap-3 rounded-[10px] border border-red-500/40 bg-red-950/40 px-4 py-2.5 text-[13px] text-red-200">
                <p>{error}</p>
                {retryButton(retryResult)}
            </div>}
            {!loading && !error && !run && <p role="status" className="text-neutral-300">Requested refresh run is unavailable in this scope. No other run has been substituted.</p>}
            {run?.run_id === runId && <>
            {run.status === 'running' && <p role="status" className="flex shrink-0 items-center gap-2 text-[13px] text-cyan-200"><Loader2 aria-hidden="true" size={15} className="animate-spin" />Refresh in progress. Only committed changes are shown.</p>}
            {incomplete && <p role="alert" className="shrink-0 rounded-[10px] border border-amber-500/40 bg-amber-950/30 px-4 py-2.5 text-[13px] text-amber-200">{coverageWarning(run)} Coverage gaps do not imply unchanged data or removals.{section !== 'coverage' && ' Select Coverage to see provider outcomes.'}</p>}
            {run.summary.first_enrichments > 0 && <p role="status" className="shrink-0 text-[13px] text-neutral-300">First enrichment: {run.summary.first_enrichments} values had no recorded previous value. No baseline exists for those fields. These are additions, not modifications.</p>}
            {section === 'overview' && <>
                <StatRow>
                    <StatBlock value={summary?.Targeted} label="Vulnerabilities targeted" />
                    <StatBlock value={run.summary.changed_vulnerabilities} label="Vulnerabilities changed" />
                    <StatBlock value={run.summary.total_changes} label="Field changes" />
                </StatRow>
                <div className={dialogTableWrapClass}>
                    <table aria-label="Refresh metadata" className={dialogTableClass}>
                        <thead className={dialogTheadClass}><tr><th className={dialogThClass}>Property</th><th className={dialogThClass}>Value</th></tr></thead>
                        <tbody>
                            <tr className={dialogRowClass}><th scope="row" className="px-4 py-2.5 font-semibold text-neutral-300">Status</th><td className="px-4 py-2.5">{coverageStatus(run.status)}</td></tr>
                            <tr className={dialogRowClass}><th scope="row" className="px-4 py-2.5 font-semibold text-neutral-300">Sources</th><td className="px-4 py-2.5">{run.sources.map(sourceLabel).join(', ') || 'None'}</td></tr>
                            <tr className={dialogRowClass}><th scope="row" className="px-4 py-2.5 font-semibold text-neutral-300">Started</th><td className="px-4 py-2.5"><time dateTime={run.started_at}>{formatDate(run.started_at)}</time></td></tr>
                            <tr className={dialogRowClass}><th scope="row" className="px-4 py-2.5 font-semibold text-neutral-300">Finished</th><td className="px-4 py-2.5">{run.finished_at ? <time dateTime={run.finished_at}>{formatDate(run.finished_at)}</time> : 'Not finished'}</td></tr>
                        </tbody>
                    </table>
                </div>
                <div className={dialogTableWrapClass}>
                    <table aria-label="Distinct vulnerability counts" className={dialogTableClass}>
                        <thead className={dialogTheadClass}><tr><th className={dialogThClass}>Category</th><th className={dialogThClass}>Vulnerabilities</th></tr></thead>
                        <tbody>{Object.entries({ ...summary, Changed: run.summary.changed_vulnerabilities }).map(([label, count]) =>
                            <tr key={label} className={dialogRowClass}><th scope="row" className="px-4 py-2.5 font-semibold text-neutral-300">{label}</th><td className="px-4 py-2.5 tabular-nums">{count}</td></tr>)}</tbody>
                    </table>
                </div>
                <p className="text-[13px] text-neutral-400">Each vulnerability is counted once per category. A vulnerability may appear in several categories if providers have different outcomes.</p>
            </>}
            {section === 'coverage' && <>
                <h3 className="shrink-0 text-[15px] font-semibold text-neutral-50">Per-source coverage and gaps</h3>
                <p className="shrink-0 text-[13px] text-neutral-400">No record means a successful lookup returned no data for that identifier. This and explicit unsupported identifiers are not coverage gaps or removals. Unverified skips and failures still leave gaps.</p>
                <div className={`${dialogTableWrapClass} max-h-80 shrink-0`}>
                    <table aria-label="Provider coverage" className={dialogTableClass}>
                        <thead className={dialogTheadClass}><tr>
                            {['Source', 'Status', 'Targeted', 'Checked', 'No record', 'Skipped', 'Failed', 'Cancelled', 'Pending'].map(label => <th key={label} scope="col" className={dialogThClass}>{label}</th>)}
                        </tr></thead>
                        <tbody>{sourceNames.map(name => {
                            const outcomes = counts(run.coverage.filter(row => row.source === name));
                            const status = run.source_status[name] ?? 'pending';
                            return <tr key={name} className={dialogRowClass}>
                                <th scope="row" className="px-4 py-2.5 font-semibold text-neutral-300">{sourceLabel(name)}</th>
                                <td className="px-4 py-2.5">{status === 'incomplete' ? <div>
                                    <span className={statusPillClass('amber')}><span aria-hidden="true" className={statusDotClass('amber')} />Incomplete coverage</span>
                                    {outcomes.Targeted === outcomes.Checked + outcomes['No record'] && <p className="mt-1 text-[12px] text-amber-200">Check operation logs; no unresolved target is recorded in this scope.</p>}
                                </div> : <span className={statusPillClass(status === 'complete' ? 'green' : 'neutral')}><span aria-hidden="true" className={statusDotClass(status === 'complete' ? 'green' : 'neutral')} />{status}</span>}
                                </td>
                                {Object.entries(outcomes).map(([label, count]) => <td key={label} className="px-4 py-2.5 tabular-nums">{count}</td>)}
                            </tr>;
                        })}</tbody>
                    </table>
                </div>
                {incomplete && run.coverage.length > 0 && <button type="button" className={`${smallOutlineButtonClass} shrink-0 self-start`}
                    onClick={() => setShowAllCoverage(value => !value)}>
                    {showAllCoverage ? 'Show unchecked outcomes only' : 'Show all target outcomes'}
                </button>}
                {!shownCoverage.length ? <p className="shrink-0 text-[13px] text-neutral-400">{run.coverage.length ? 'No unchecked targets recorded in this scope.' : 'No targeted vulnerabilities recorded.'}</p>
                    : <div className="flex min-h-32 flex-1 flex-col overflow-hidden rounded-[12px] border border-white/10 bg-zinc-800/70">
                    {incomplete && !showAllCoverage && <p className="shrink-0 border-b border-white/[0.06] px-4 py-2.5 text-[13px] text-neutral-400">Showing unchecked targets and recorded reasons.</p>}
                    <div className="min-h-0 flex-1 overflow-auto" role="region" aria-label="Target outcomes" tabIndex={0}>
                        <table aria-label="Vulnerability coverage" className={dialogTableClass}>
                            <thead className={dialogTheadClass}><tr>
                                {['Vulnerability', 'Source', 'Outcome', 'Reason'].map(label => <th key={label} scope="col" className={dialogThClass}>{label}</th>)}
                            </tr></thead>
                            <tbody>{shownCoverage.map((row, index) => <tr key={`${row.source}-${row.vuln_id}-${index}`} className={dialogRowClass}>
                                <td className="px-4 py-2.5 font-mono text-[12px] text-sfl-link">{row.vuln_id}</td>
                                <td className="px-4 py-2.5">{sourceLabel(row.source)}</td>
                                <td className="px-4 py-2.5"><span className={statusPillClass(OUTCOME_TONES[row.status] ?? 'neutral')}>
                                    <span aria-hidden="true" className={statusDotClass(OUTCOME_TONES[row.status] ?? 'neutral')} />{row.status === 'no_record' ? 'No record' : row.status}
                                </span></td>
                                <td className="px-4 py-2.5 break-words">{row.error ?? '—'}</td>
                            </tr>)}</tbody>
                        </table>
                    </div>
                </div>}
            </>}
            {section === 'changes' && <>
            <div className="flex flex-wrap items-end gap-4">
                <label className="flex flex-col"><span className={fieldLabelClass}>Source</span><select className={`${selectClass} w-48`} value={source} onChange={event => { setSource(event.target.value); setOffset(0); }}>
                    <option value="">All sources</option>
                    {sourceNames.map(name => <option key={name} value={name}>{sourceLabel(name)}</option>)}
                </select></label>
                <label className="flex flex-col"><span className={fieldLabelClass}>Change type</span><select className={`${selectClass} w-56`} value={changeType} onChange={event => { setChangeType(event.target.value as typeof changeType); setOffset(0); }}>
                    <option value="">All changes</option>
                    <option value="first_enrichment">First enrichment</option>
                    <option value="addition">Additions</option>
                    <option value="modification">Modifications</option>
                    <option value="removal">Confirmed removals</option>
                </select></label>
            </div>
            {pageLoading && <p role="status" className="flex items-center gap-2 text-[13px] text-neutral-300"><Loader2 aria-hidden="true" size={15} className="animate-spin text-cyan-300" />Loading changes…</p>}
            {pageError && <p role="alert" className="rounded-[10px] border border-red-500/40 bg-red-950/40 px-3 py-2 text-[13px] text-red-200">{pageError}</p>}
            {page && <>
                {page.total === 0 && <p role="status" className="text-neutral-300">{source || changeType
                    ? 'No changes match these filters.'
                    : run.status === 'complete' && run.coverage.length === 0
                        ? 'No vulnerabilities were targeted in this scope. No comparison baseline is available.'
                    : run.status === 'complete' && summary?.['No record']
                        ? summary.Checked === 0
                            ? 'No provider records were returned. No comparison baseline is available.'
                            : 'No changes were recorded for returned records. Lookups that returned no record cannot be compared.'
                    : run.status === 'complete' && summary?.Checked === 0
                        ? 'No provider checks were performed in this scope. No comparison baseline is available.'
                    : run.status === 'complete'
                        ? 'Refresh complete: zero changes. Checked data is unchanged.'
                        : 'No committed changes recorded yet. Coverage is incomplete. Unchanged data cannot be concluded.'}</p>}
                <p className="text-[13px] text-neutral-400">{page.total} field changes match. A CVE may continue on the next page. Missing provider responses are never treated as removals.</p>
                {page.changes.length > 0 && <div className={`${dialogTableWrapClass} max-h-[60vh]`}>
                    <table aria-label="Refresh changes" className={`${dialogTableClass} min-w-[72rem]`}>
                        <thead className={dialogTheadClass}><tr>
                            {['Vulnerability', 'Field', 'Source', 'Change', 'Before', 'After', 'Changed', 'Packages'].map(label => <th key={label} scope="col" className={dialogThClass}>{label}</th>)}
                        </tr></thead>
                        <tbody>{page.changes.map((change, index) => <tr key={`${offset}-${change.vuln_id}-${change.source}-${change.field}-${index}`} className={dialogRowClass}>
                            <td className="px-4 py-2.5 align-top font-mono"><Link className="text-[12px] text-sfl-link hover:underline" aria-label={`Open ${change.vuln_id} vulnerability`}
                                to={ROUTES.vulnerabilities} state={{ vulnFilter: { label: 'Vulnerability', value: change.vuln_id, vulnerabilityIds: [change.vuln_id] } }}>{change.vuln_id}</Link></td>
                            <td className="px-4 py-2.5 align-top">{fieldLabel(change.field)}</td>
                            <td className="px-4 py-2.5 align-top">{sourceLabel(change.source)}</td>
                            <td className="px-4 py-2.5 align-top">{changeLabel(change)}
                                {describeChange(change.field, change.before, change.after) && <p className="mt-1 text-[12px] text-neutral-400">{describeChange(change.field, change.before, change.after)}</p>}
                            </td>
                            {[change.before, change.after].map((value, valueIndex) => <td key={valueIndex} className="px-4 py-2.5 align-top">
                                <pre className="min-w-48 max-w-sm max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-[8px] bg-neutral-950/70 p-2 font-mono text-[12px] text-neutral-200 [overflow-wrap:anywhere]">{valueText(change.field, value)}</pre>
                            </td>)}
                            <td className="px-4 py-2.5 align-top"><time dateTime={change.changed_at}>{formatDate(change.changed_at)}</time></td>
                            <td className="px-4 py-2.5 align-top"><ul aria-label="Relevant packages" className="space-y-1">
                                {change.packages.map(pkg => <li key={`${pkg.package_id}-${pkg.variant_id}`}>
                                    <Link className="break-all font-mono text-[12px] text-sfl-link hover:underline" to={ROUTES.vulnerabilities}
                                        state={{ vulnFilter: { label: 'Package', value: pkg.package, vulnerabilityIds: [change.vuln_id] } }}>{pkg.name}@{pkg.version}</Link>
                                </li>)}
                            </ul></td>
                        </tr>)}</tbody>
                    </table>
                </div>}
                {page.total > 0 && <nav aria-label="Change pages" className="flex items-center gap-3 text-[13px] text-neutral-300">
                    <button type="button" className={smallOutlineButtonClass} disabled={offset === 0} onClick={() => setOffset(value => Math.max(0, value - PAGE_SIZE))}>Previous changes</button>
                    <span>{offset + 1}–{Math.min(offset + PAGE_SIZE, page.total)} of {page.total} changes</span>
                    <button type="button" className={smallOutlineButtonClass} disabled={offset + PAGE_SIZE >= page.total} onClick={() => setOffset(value => value + PAGE_SIZE)}>Next changes</button>
                </nav>}
            </>}
            </>}
            </>}
            </div>
        </ModalShell>}
    </section>;
}
