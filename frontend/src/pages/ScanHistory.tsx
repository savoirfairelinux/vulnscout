import { useEffect, useRef, useState, useCallback, useSyncExternalStore } from "react";
import ScansHandler from "../handlers/scans";
import type { Scan, ScanDiff, FindingDiffEntry, FindingUpgradeEntry, PackageDiffEntry, PackageUpgradeEntry, AssessmentDiffEntry, GlobalResult } from "../handlers/scans";
import Operations from "../handlers/operations";
import { subscribe as operationSubscribe, getSnapshot as getOperations, waitForQueue } from "../handlers/operationStore";
import type { ScanSource } from "../types/operation";
import { isActive } from "../types/operation";
import type { RefreshType } from "../helpers/refreshSources";
import { useDocUrl } from "../helpers/useDocUrl";
import { extractSupplierName } from "../helpers/pkgId";
import { formatSourceName } from "../helpers/sourceNames";
import { downloadJson } from "../helpers/exportJson";
import { Book, Check, Crosshair, Download, Filter, LoaderCircle, PencilLine, Plus, Trash2, Upload, X } from "lucide-react";
import { SCANNER_COLORS, iconButtonClass, outlineButtonClass, primaryButtonClass, toolbarButtonClass, toolbarPrimaryButtonClass } from "../helpers/overviewStyles";
import { Badge, HistoryCard, Overline, PageToolbar, StatBlock, StatRow, TimelineItem, ToolbarToggle } from "../components/HistoryWidgets";
import { ChangeSummary, HistoryEmptyState, ImportMarker, RunMarker, ScannerMarker, ScannerToggle } from "../components/ScanCards";
import type { ChangeLineData } from "../components/ScanCards";
import ConfirmationModal from "../components/ConfirmationModal";
import MessageBanner from "../components/MessageBanner";
import RunScansWizard from "../components/RunScansWizard";
import { refreshSourcesForScans } from "../helpers/refreshSources";
import { groupScanRuns } from "../helpers/scanRuns";
import type { ScanTimelineEntry } from "../helpers/scanRuns";
import Variants from "../handlers/variant";
import type { Variant } from "../handlers/variant";
import Projects from "../handlers/project";
import type { ScanConfiguration } from "../handlers/project";
import Vulnerabilities from "../handlers/vulnerabilities";
import ModalShell, { ModalActions, ModalButton } from "../components/ModalShell";
import type { AgentViewContext } from "../types/agent";

type Props = {
    onAgentContextChange?: (context: AgentViewContext) => void;
    variantId?: string;
    projectId?: string;
    variantIds?: string[];
    onScanComplete?: () => void;
};

async function downloadFromEndpoint(path: string, fallbackFilename: string): Promise<void> {
    const url = new URL(import.meta.env.VITE_API_URL + path, window.location.href);
    const resp = await fetch(url.toString(), { mode: 'cors' });
    if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        throw new Error(body.error || `Export failed (${resp.status})`);
    }
    const disposition = resp.headers.get('Content-Disposition');
    const match = disposition?.match(/filename="?([^"]+)"?/);
    const filename = match?.[1] ?? fallbackFilename;
    const data = await resp.json();
    downloadJson(data, filename);
}

function formatDate(iso: string): string {
    const d = new Date(iso);
    return d.toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
    }) + ' · ' + d.toLocaleTimeString(undefined, {
        hour: '2-digit',
        minute: '2-digit',
    });
}

function formatFullDate(iso: string): string {
    const d = new Date(iso);
    return d.toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
    }) + ' ' + d.toLocaleTimeString(undefined, {
        hour: '2-digit',
        minute: '2-digit',
        timeZoneName: 'short',
    });
}

const SCANNER_LABELS: Record<string, string> = {
    grype: 'Grype',
    osv: 'OSV',
    nvd: 'NVD CPE',
    scc: 'sbom-cve-check',
};

/** Unknown or missing sources are shown as Grype, the historical default scanner. */
function scannerKey(source?: string | null): string {
    return source && SCANNER_LABELS[source] ? source : 'grype';
}

const TOOLBAR_TOGGLE_ACTIVE = "border-white/40 bg-white/15 hover:bg-white/20";

function scanHasChanges(s: Scan): boolean {
    if ((s.scan_type || 'sbom') === 'tool') {
        return (s.newly_detected_findings ?? 0) > 0
            || (s.newly_detected_vulns ?? 0) > 0
            || (s.newly_detected_assessments ?? 0) > 0
            || (s.findings_removed ?? 0) > 0
            || (s.vulns_removed ?? 0) > 0;
    }
    return s.is_first
        || (s.findings_added ?? 0) !== 0
        || (s.findings_removed ?? 0) !== 0
        || (s.findings_upgraded ?? 0) !== 0
        || (s.packages_added ?? 0) !== 0
        || (s.packages_removed ?? 0) !== 0
        || (s.packages_upgraded ?? 0) !== 0
        || (s.vulns_added ?? 0) !== 0
        || (s.vulns_removed ?? 0) !== 0
        || (s.newly_detected_findings ?? 0) !== 0
        || (s.newly_detected_vulns ?? 0) !== 0;
}

// ---------------------------------------------------------------------------
// Diff detail modal
// ---------------------------------------------------------------------------

function FindingDiffTable({ entries, label, colorClass }: {
    entries: FindingDiffEntry[];
    label: string;
    colorClass: string;
}) {
    const [filter, setFilter] = useState('');
    const hasOrigin = entries.some(e => e.origin);
    const hasSources = entries.some(e => e.sources?.length);
    const filtered = filter
        ? entries.filter(e =>
            e.package_name.toLowerCase().includes(filter.toLowerCase()) ||
            e.package_version.toLowerCase().includes(filter.toLowerCase()) ||
            e.vulnerability_id.toLowerCase().includes(filter.toLowerCase()) ||
            (e.origin || '').toLowerCase().includes(filter.toLowerCase()) ||
            (e.sources || []).some(source => source.toLowerCase().includes(filter.toLowerCase())) ||
            extractSupplierName(e.package_supplier || '').toLowerCase().includes(filter.toLowerCase())
        )
        : entries;

    return (
        <div className="mb-6">
            <div className="flex items-center justify-between mb-2 gap-3">
                <h3 className={["font-bold text-base", colorClass].join(' ')}>
                    {label} ({entries.length})
                </h3>
                <input
                    type="text"
                    placeholder="Filter…"
                    value={filter}
                    onChange={e => setFilter(e.target.value)}
                    className="text-xs px-2 py-1 rounded border border-gray-600 bg-gray-800 text-gray-200 w-48"
                />
            </div>
            {entries.length === 0 ? (
                <p className="text-sm text-gray-400 italic">None</p>
            ) : (
                <div className="overflow-auto max-h-48 rounded border border-gray-600">
                    <table className="w-full text-xs text-left">
                        <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                            <tr>
                                <th className="px-3 py-2">Package</th>
                                <th className="px-3 py-2">Version</th>
                                <th className="px-3 py-2">Supplier</th>
                                <th className="px-3 py-2">Vulnerability</th>
                                {(hasSources || hasOrigin) && <th className="px-3 py-2">{hasSources ? 'Source' : 'Origin'}</th>}
                            </tr>
                        </thead>
                        <tbody>
                            {filtered.map((e) => (
                                <tr key={e.finding_id} className="border-t border-gray-600 hover:bg-gray-600/40">
                                    <td className="px-3 py-1.5 font-mono">{e.package_name}</td>
                                    <td className="px-3 py-1.5 font-mono text-gray-400">{e.package_version}</td>
                                    <td className="px-3 py-1.5 text-gray-400">{extractSupplierName(e.package_supplier || '') || '—'}</td>
                                    <td className="px-3 py-1.5 font-mono">{e.vulnerability_id}</td>
                                    {(hasSources || hasOrigin) && <td className="px-3 py-1.5 text-gray-400">{hasSources ? e.sources?.join(', ') : e.origin ?? ''}</td>}
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}

function FindingUpgradeDiffTable({ entries, label, colorClass }: {
    entries: FindingUpgradeEntry[];
    label: string;
    colorClass: string;
}) {
    const [filter, setFilter] = useState('');
    const hasOrigin = entries.some(e => !!e.origin);
    const filtered = filter
        ? entries.filter(e =>
            e.package_name.toLowerCase().includes(filter.toLowerCase()) ||
            e.vulnerability_id.toLowerCase().includes(filter.toLowerCase()) ||
            e.old_version.toLowerCase().includes(filter.toLowerCase()) ||
            e.new_version.toLowerCase().includes(filter.toLowerCase()) ||
            (e.origin || '').toLowerCase().includes(filter.toLowerCase()) ||
            extractSupplierName(e.package_supplier || '').toLowerCase().includes(filter.toLowerCase())
        )
        : entries;

    return (
        <div className="mb-6">
            <div className="flex items-center justify-between mb-2 gap-3">
                <h3 className={["font-bold text-base", colorClass].join(' ')}>
                    {label} ({entries.length})
                </h3>
                <input
                    type="text"
                    placeholder="Filter…"
                    value={filter}
                    onChange={e => setFilter(e.target.value)}
                    className="text-xs px-2 py-1 rounded border border-gray-600 bg-gray-800 text-gray-200 w-48"
                />
            </div>
            {entries.length === 0 ? (
                <p className="text-sm text-gray-400 italic">None</p>
            ) : (
                <div className="overflow-auto max-h-48 rounded border border-gray-600">
                    <table className="w-full text-xs text-left">
                        <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                            <tr>
                                <th className="px-3 py-2">Package</th>
                                <th className="px-3 py-2">Old Version</th>
                                <th className="px-3 py-2">New Version</th>
                                <th className="px-3 py-2">Supplier</th>
                                <th className="px-3 py-2">Vulnerability</th>
                                {hasOrigin && <th className="px-3 py-2">Origin</th>}
                            </tr>
                        </thead>
                        <tbody>
                            {filtered.map((e, i) => (
                                <tr key={e.vulnerability_id + e.package_name + i} className="border-t border-gray-600 hover:bg-gray-600/40">
                                    <td className="px-3 py-1.5 font-mono">{e.package_name}</td>
                                    <td className="px-3 py-1.5 font-mono text-red-400">{e.old_version}</td>
                                    <td className="px-3 py-1.5 font-mono text-green-400">{e.new_version}</td>
                                    <td className="px-3 py-1.5 text-gray-400">{extractSupplierName(e.package_supplier || '') || '—'}</td>
                                    <td className="px-3 py-1.5 font-mono">{e.vulnerability_id}</td>
                                    {hasOrigin && <td className="px-3 py-1.5 text-gray-400">{e.origin ?? ''}</td>}
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}

function PackageDiffTable({ entries, label, colorClass }: {
    entries: PackageDiffEntry[];
    label: string;
    colorClass: string;
}) {
    const [filter, setFilter] = useState('');
    const filtered = filter
        ? entries.filter(e =>
            e.package_name.toLowerCase().includes(filter.toLowerCase()) ||
            e.package_version.toLowerCase().includes(filter.toLowerCase()) ||
            extractSupplierName(e.package_supplier || '').toLowerCase().includes(filter.toLowerCase())
        )
        : entries;

    return (
        <div className="mb-6">
            <div className="flex items-center justify-between mb-2 gap-3">
                <h3 className={["font-bold text-base", colorClass].join(' ')}>
                    {label} ({entries.length})
                </h3>
                {entries.length > 10 && (
                    <input
                        type="text"
                        placeholder="Filter…"
                        value={filter}
                        onChange={e => setFilter(e.target.value)}
                        className="text-xs px-2 py-1 rounded border border-gray-600 bg-gray-800 text-gray-200 w-48"
                    />
                )}
            </div>
            {entries.length === 0 ? (
                <p className="text-sm text-gray-400 italic">None</p>
            ) : (
                <div className="overflow-auto max-h-48 rounded border border-gray-600">
                    <table className="w-full text-xs text-left">
                        <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                            <tr>
                                <th className="px-3 py-2">Package</th>
                                <th className="px-3 py-2">Version</th>
                                <th className="px-3 py-2">Supplier</th>
                            </tr>
                        </thead>
                        <tbody>
                            {filtered.map((e) => (
                                <tr key={e.package_id} className="border-t border-gray-600 hover:bg-gray-600/40">
                                    <td className="px-3 py-1.5 font-mono">{e.package_name}</td>
                                    <td className="px-3 py-1.5 font-mono text-gray-400">{e.package_version}</td>
                                    <td className="px-3 py-1.5 text-gray-400">{extractSupplierName(e.package_supplier || '') || '—'}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}

function PackageUpgradeDiffTable({ entries, label, colorClass }: {
    entries: PackageUpgradeEntry[];
    label: string;
    colorClass: string;
}) {
    const [filter, setFilter] = useState('');
    const filtered = filter
        ? entries.filter(e =>
            e.package_name.toLowerCase().includes(filter.toLowerCase()) ||
            e.old_version.toLowerCase().includes(filter.toLowerCase()) ||
            e.new_version.toLowerCase().includes(filter.toLowerCase()) ||
            extractSupplierName(e.package_supplier || '').toLowerCase().includes(filter.toLowerCase())
        )
        : entries;

    return (
        <div className="mb-6">
            <div className="flex items-center justify-between mb-2 gap-3">
                <h3 className={["font-bold text-base", colorClass].join(' ')}>
                    {label} ({entries.length})
                </h3>
                {entries.length > 10 && (
                    <input
                        type="text"
                        placeholder="Filter…"
                        value={filter}
                        onChange={e => setFilter(e.target.value)}
                        className="text-xs px-2 py-1 rounded border border-gray-600 bg-gray-800 text-gray-200 w-48"
                    />
                )}
            </div>
            {entries.length === 0 ? (
                <p className="text-sm text-gray-400 italic">None</p>
            ) : (
                <div className="overflow-auto max-h-48 rounded border border-gray-600">
                    <table className="w-full text-xs text-left">
                        <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                            <tr>
                                <th className="px-3 py-2">Package</th>
                                <th className="px-3 py-2">Old Version</th>
                                <th className="px-3 py-2">New Version</th>
                                <th className="px-3 py-2">Supplier</th>
                            </tr>
                        </thead>
                        <tbody>
                            {filtered.map((e) => (
                                <tr key={e.old_package_id + e.new_package_id} className="border-t border-gray-600 hover:bg-gray-600/40">
                                    <td className="px-3 py-1.5 font-mono">{e.package_name}</td>
                                    <td className="px-3 py-1.5 font-mono text-red-400">{e.old_version}</td>
                                    <td className="px-3 py-1.5 font-mono text-green-400">{e.new_version}</td>
                                    <td className="px-3 py-1.5 text-gray-400">{extractSupplierName(e.package_supplier || '') || '—'}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}

function AssessmentDiffTable({ entries, label, colorClass = "text-white" }: {
    entries: AssessmentDiffEntry[];
    label: string;
    colorClass?: string;
}) {
    const [filter, setFilter] = useState('');
    const hasSources = entries.some(e => e.sources?.length);
    const filtered = filter
        ? entries.filter(e =>
            e.vulnerability_id.toLowerCase().includes(filter.toLowerCase()) ||
            e.status.toLowerCase().includes(filter.toLowerCase()) ||
            e.simplified_status.toLowerCase().includes(filter.toLowerCase()) ||
            e.justification.toLowerCase().includes(filter.toLowerCase()) ||
            e.impact_statement.toLowerCase().includes(filter.toLowerCase()) ||
            e.status_notes.toLowerCase().includes(filter.toLowerCase())
            || (e.targets || []).some(target =>
                target.package_name.toLowerCase().includes(filter.toLowerCase()) ||
                target.package_version.toLowerCase().includes(filter.toLowerCase()) ||
                target.variant_id.toLowerCase().includes(filter.toLowerCase())
            )
            || (e.sources || []).some(source => source.toLowerCase().includes(filter.toLowerCase()))
        )
        : entries;
    const hasTargets = entries.some(entry => entry.targets?.length);

    return (
        <div className="mb-6">
            <div className="flex items-center justify-between mb-2 gap-3">
                <h3 className={["font-bold text-base", colorClass].join(' ')}>
                    {label} ({entries.length})
                </h3>
                <input
                    type="text"
                    placeholder="Filter…"
                    value={filter}
                    onChange={e => setFilter(e.target.value)}
                    className="text-xs px-2 py-1 rounded border border-gray-600 bg-gray-800 text-gray-200 w-48"
                />
            </div>
            {entries.length === 0 ? (
                <p className="text-sm text-gray-400 italic">None</p>
            ) : (
                    <div className="overflow-auto max-h-[70vh] rounded border border-gray-600">
                    <table className="w-full text-xs text-left">
                        <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                            <tr>
                                <th className="px-3 py-2">Vulnerability</th>
                                {hasTargets && <th className="px-3 py-2">Target</th>}
                                <th className="px-3 py-2">Status</th>
                                <th className="px-3 py-2">Justification</th>
                                <th className="px-3 py-2">Impact</th>
                                <th className="px-3 py-2">Notes</th>
                                {hasSources && <th className="px-3 py-2">Source</th>}
                            </tr>
                        </thead>
                        <tbody>
                            {filtered.map((e, i) => (
                                <tr key={e.assessment_id ?? `${e.vulnerability_id}:${i}`} className="border-t border-gray-600 hover:bg-gray-600/40">
                                    <td className="px-3 py-1.5 font-mono">{e.vulnerability_id}</td>
                                    {hasTargets && (
                                        <td className="px-3 py-1.5 text-gray-400">
                                            <div className="flex flex-col gap-1">
                                                {(e.targets ?? []).map(target => (
                                                    <span
                                                        key={`${target.variant_id}:${target.finding_id}`}
                                                        title={`Variant ${target.variant_id}; finding ${target.finding_id}`}
                                                    >
                                                        {target.package_name}@{target.package_version}
                                                        {target.package_supplier ? ` (${extractSupplierName(target.package_supplier)})` : ''}
                                                    </span>
                                                ))}
                                            </div>
                                        </td>
                                    )}
                                    <td className="px-3 py-1.5">{e.simplified_status}</td>
                                    <td className="px-3 py-1.5 text-gray-400">{e.justification || '—'}</td>
                                    <td className="px-3 py-1.5 text-gray-400 max-w-xs truncate" title={e.impact_statement}>{e.impact_statement || '—'}</td>
                                    <td className="px-3 py-1.5 text-gray-400 max-w-xs truncate" title={e.status_notes}>{e.status_notes || '—'}</td>
                                    {hasSources && <td className="px-3 py-1.5 text-gray-400">{e.sources?.join(', ') || '—'}</td>}
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}

function VulnDiffList({ vulns, label, colorClass, originMap, sourceLabel = 'Origin' }: {
    vulns: string[];
    label: string;
    colorClass: string;
    originMap?: Record<string, string[]>;
    sourceLabel?: string;
}) {
    const [filter, setFilter] = useState('');
    const hasOrigin = !!originMap && Object.keys(originMap).length > 0;
    const filtered = filter
        ? vulns.filter(v =>
            v.toLowerCase().includes(filter.toLowerCase()) ||
            (originMap?.[v] || []).some(o => o.toLowerCase().includes(filter.toLowerCase()))
        )
        : vulns;

    return (
        <div className="mb-6">
            <div className="flex items-center justify-between mb-2 gap-3">
                <h3 className={["font-bold text-base", colorClass].join(' ')}>
                    {label} ({vulns.length})
                </h3>
                {vulns.length > 10 && (
                    <input
                        type="text"
                        placeholder="Filter…"
                        value={filter}
                        onChange={e => setFilter(e.target.value)}
                        className="text-xs px-2 py-1 rounded border border-gray-600 bg-gray-800 text-gray-200 w-48"
                    />
                )}
            </div>
            {vulns.length === 0 ? (
                <p className="text-sm text-gray-400 italic">None</p>
            ) : (
                <div className="overflow-auto max-h-64 rounded border border-gray-600">
                    <table className="w-full text-xs text-left">
                        <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                            <tr>
                                <th className="px-3 py-2">CVE / Vulnerability ID</th>
                                {hasOrigin && <th className="px-3 py-2">{sourceLabel}</th>}
                            </tr>
                        </thead>
                        <tbody>
                            {filtered.map((v) => (
                                <tr key={v} className="border-t border-gray-600 hover:bg-gray-600/40">
                                    <td className="px-3 py-1.5 font-mono">{v}</td>
                                    {hasOrigin && <td className="px-3 py-1.5 text-gray-400">{(originMap?.[v] || []).map(formatSourceName).join(', ')}</td>}
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}

type Section = 'packages' | 'findings' | 'vulnerabilities' | 'assessments' | 'newly_detected';
type GlobalSection = 'packages' | 'findings' | 'vulnerabilities' | 'assessments';

// ---------------------------------------------------------------------------
// Scan Result modal — shows active items (SBOM ∪ Tool scan) with source
// ---------------------------------------------------------------------------

function GlobalResultModal({ scanId, onClose }: { scanId: string; onClose: () => void }) {
    const [data, setData] = useState<GlobalResult | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [section, setSection] = useState<GlobalSection>('packages');
    const [filter, setFilter] = useState('');

    useEffect(() => {
        ScansHandler.getGlobalResult(scanId)
            .then(d => {
                if (d) setData(d);
                else setError("Failed to load scan result.");
                setLoading(false);
            })
            .catch(() => { setError("Failed to load scan result."); setLoading(false); });
    }, [scanId]);

    const tabCls = (s: GlobalSection) =>
        ["px-4 py-2 text-sm font-semibold border-b-2 transition-colors",
         section === s ? "border-cyan-500 text-cyan-400" : "border-transparent text-gray-400 hover:text-gray-200",
        ].join(' ');

    const lc = filter.toLowerCase();
    const filteredPkgs = data ? (lc ? data.packages.filter(p => p.package_name.toLowerCase().includes(lc) || p.package_version.toLowerCase().includes(lc) || p.sources.some(s => s.toLowerCase().includes(lc)) || extractSupplierName(p.package_supplier || '').toLowerCase().includes(lc)) : data.packages) : [];
    const filteredFindings = data ? (lc ? data.findings.filter(f => f.package_name.toLowerCase().includes(lc) || f.vulnerability_id.toLowerCase().includes(lc) || f.sources.some(s => s.toLowerCase().includes(lc)) || extractSupplierName(f.package_supplier || '').toLowerCase().includes(lc)) : data.findings) : [];
    const filteredVulns = data ? (lc ? data.vulnerabilities.filter(v => v.vulnerability_id.toLowerCase().includes(lc) || v.sources.some(s => s.toLowerCase().includes(lc))) : data.vulnerabilities) : [];
    const filteredAssessments = data ? (lc ? (data.assessments || []).filter(a => a.vulnerability_id.toLowerCase().includes(lc) || a.status.toLowerCase().includes(lc) || a.justification.toLowerCase().includes(lc) || a.impact_statement.toLowerCase().includes(lc) || a.status_notes.toLowerCase().includes(lc)) : (data.assessments || [])) : [];

    return (
        <ModalShell
            isOpen={true}
            title="Scan Result — Active Items"
            size="fullscreen"
            onClose={onClose}
            testId="scan-result-modal-backdrop"
            contentClassName="flex min-h-0 flex-1 flex-col p-0 md:p-0"
            footer={
                <ModalActions><ModalButton onClick={onClose}>Close</ModalButton></ModalActions>
            }
        >
            {/* Tab bar */}
            {data && (
                <div className="flex border-b dark:border-gray-600 px-4 flex-wrap items-center">
                    <button className={tabCls('packages')} onClick={() => setSection('packages')}>
                        Packages
                        <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-cyan-900/40 text-cyan-300">
                            {data.package_count.toLocaleString()}
                        </span>
                    </button>
                    <button className={tabCls('findings')} onClick={() => setSection('findings')}>
                        Findings
                        <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-cyan-900/40 text-cyan-300">
                            {data.finding_count.toLocaleString()}
                        </span>
                    </button>
                    <button className={tabCls('vulnerabilities')} onClick={() => setSection('vulnerabilities')}>
                        Vulnerabilities
                        <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-cyan-900/40 text-cyan-300">
                            {data.vuln_count.toLocaleString()}
                        </span>
                    </button>
                    <button className={tabCls('assessments')} onClick={() => setSection('assessments')}>
                        Assessments
                        <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-cyan-900/40 text-cyan-300">
                            {(data.assessment_count ?? 0).toLocaleString()}
                        </span>
                    </button>
                    <div className="ml-auto">
                        <input
                            type="text"
                            placeholder="Filter…"
                            value={filter}
                            onChange={e => setFilter(e.target.value)}
                            className="text-xs px-2 py-1 rounded border border-gray-600 bg-gray-800 text-gray-200 w-48"
                        />
                    </div>
                </div>
            )}

            {/* Body */}
            <div className="p-4 md:p-5 space-y-4 text-gray-300 flex-1 overflow-auto">
                {loading && <p className="text-gray-400">Loading…</p>}
                {error && <p className="text-red-400">{error}</p>}

                {data && section === 'packages' && (
                    <div className="overflow-auto max-h-[70vh] rounded border border-gray-600">
                        <table className="w-full text-xs text-left">
                            <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                                <tr>
                                    <th className="px-3 py-2">Package</th>
                                    <th className="px-3 py-2">Version</th>
                                    <th className="px-3 py-2">Supplier</th>
                                    <th className="px-3 py-2">Source</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filteredPkgs.map(p => (
                                    <tr key={p.package_id} className="border-t border-gray-600 hover:bg-gray-600/40">
                                        <td className="px-3 py-1.5 font-mono">{p.package_name}</td>
                                        <td className="px-3 py-1.5 font-mono text-gray-400">{p.package_version}</td>
                                        <td className="px-3 py-1.5 text-gray-400">{extractSupplierName(p.package_supplier || '') || '—'}</td>
                                        <td className="px-3 py-1.5 text-gray-400">{p.sources.map(formatSourceName).join(', ')}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}

                {data && section === 'findings' && (
                    <div className="overflow-auto max-h-[70vh] rounded border border-gray-600">
                        <table className="w-full text-xs text-left">
                            <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                                <tr>
                                    <th className="px-3 py-2">Package</th>
                                    <th className="px-3 py-2">Version</th>
                                    <th className="px-3 py-2">Supplier</th>
                                    <th className="px-3 py-2">Vulnerability</th>
                                    <th className="px-3 py-2">Source</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filteredFindings.map(f => (
                                    <tr key={f.finding_id} className="border-t border-gray-600 hover:bg-gray-600/40">
                                        <td className="px-3 py-1.5 font-mono">{f.package_name}</td>
                                        <td className="px-3 py-1.5 font-mono text-gray-400">{f.package_version}</td>
                                        <td className="px-3 py-1.5 text-gray-400">{extractSupplierName(f.package_supplier || '') || '—'}</td>
                                        <td className="px-3 py-1.5 font-mono">{f.vulnerability_id}</td>
                                        <td className="px-3 py-1.5 text-gray-400">{f.sources.map(formatSourceName).join(', ')}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}

                {data && section === 'vulnerabilities' && (
                    <div className="overflow-auto max-h-[70vh] rounded border border-gray-600">
                        <table className="w-full text-xs text-left">
                            <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                                <tr>
                                    <th className="px-3 py-2">Vulnerability</th>
                                    <th className="px-3 py-2">Source</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filteredVulns.map(v => (
                                    <tr key={v.vulnerability_id} className="border-t border-gray-600 hover:bg-gray-600/40">
                                        <td className="px-3 py-1.5 font-mono">{v.vulnerability_id}</td>
                                        <td className="px-3 py-1.5 text-gray-400">{v.sources.map(formatSourceName).join(', ')}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}

                {data && section === 'assessments' && (
                    <div className="overflow-auto max-h-[70vh] rounded border border-gray-600">
                        <table className="w-full text-xs text-left">
                            <thead className="sticky top-0 bg-gray-800 text-gray-300 uppercase">
                                <tr>
                                    <th className="px-3 py-2">Vulnerability</th>
                                    <th className="px-3 py-2">Status</th>
                                    <th className="px-3 py-2">Justification</th>
                                    <th className="px-3 py-2">Impact</th>
                                    <th className="px-3 py-2">Notes</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filteredAssessments.map((assessment, index) => (
                                    <tr key={`${assessment.vulnerability_id}:${index}`} className="border-t border-gray-600 hover:bg-gray-600/40">
                                        <td className="px-3 py-1.5 font-mono">{assessment.vulnerability_id}</td>
                                        <td className="px-3 py-1.5">{assessment.simplified_status}</td>
                                        <td className="px-3 py-1.5 text-gray-400">{assessment.justification || '—'}</td>
                                        <td className="px-3 py-1.5 text-gray-400 max-w-xs truncate" title={assessment.impact_statement}>{assessment.impact_statement || '—'}</td>
                                        <td className="px-3 py-1.5 text-gray-400 max-w-xs truncate" title={assessment.status_notes}>{assessment.status_notes || '—'}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>

        </ModalShell>
    );
}

function DiffModal({ scanId, scanType, onClose }: { scanId: string; scanType: string; onClose: () => void }) {
    const [diff, setDiff] = useState<ScanDiff | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const isToolScan = scanType === 'tool';
    const [section, setSection] = useState<Section>(isToolScan ? 'findings' : 'packages');

    useEffect(() => {
        ScansHandler.getDiff(scanId)
            .then(data => {
                if (data) setDiff(data);
                else setError("Failed to load diff details.");
                setLoading(false);
            })
            .catch(() => {
                setError("Failed to load diff details.");
                setLoading(false);
            });
    }, [scanId]);

    const tabCls = (s: Section) =>
        [
            "px-4 py-2 text-sm font-semibold border-b-2 transition-colors",
            section === s
                ? "border-blue-500 text-blue-400"
                : "border-transparent text-gray-400 hover:text-gray-200",
        ].join(' ');

    return (
        <ModalShell
            isOpen={true}
            title={isToolScan ? 'Tool scan diff details' : 'Scan diff details'}
            size="fullscreen"
            onClose={onClose}
            testId="scan-diff-modal-backdrop"
            contentClassName="flex min-h-0 flex-1 flex-col p-0 md:p-0"
            footer={
                <ModalActions><ModalButton onClick={onClose}>Close</ModalButton></ModalActions>
            }
        >
            {/* Tab bar */}
            {diff && (
                <div className="flex border-b dark:border-gray-600 px-4 flex-wrap">
                    {!isToolScan && (
                    <button className={tabCls('packages')} onClick={() => setSection('packages')}>
                        Packages
                        {diff.is_first ? (
                            <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-blue-900/40 text-blue-300">
                                {diff.package_count.toLocaleString()}
                            </span>
                        ) : (
                            <>
                                <span className={`ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${diff.packages_added.length > 0 ? 'bg-green-900/40 text-green-300' : 'bg-gray-600 text-gray-400'}`}>
                                    +{diff.packages_added.length.toLocaleString()}
                                </span>
                                <span className={`ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${diff.packages_removed.length > 0 ? 'bg-red-900/40 text-red-300' : 'bg-gray-600 text-gray-400'}`}>
                                    −{diff.packages_removed.length.toLocaleString()}
                                </span>
                                <span className={`ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${diff.packages_upgraded.length > 0 ? 'bg-yellow-900/40 text-yellow-300' : 'bg-gray-600 text-gray-400'}`}>
                                    ↑{diff.packages_upgraded.length.toLocaleString()}
                                </span>
                                <span className="ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-gray-600 text-gray-400">
                                    ={diff.packages_unchanged.length.toLocaleString()}
                                </span>
                            </>
                        )}
                    </button>
                    )}
                    <button className={tabCls('findings')} onClick={() => setSection('findings')}>
                        Findings
                        {(diff.is_first || isToolScan) ? (
                            <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-blue-900/40 text-blue-300">
                                {diff.finding_count.toLocaleString()}
                            </span>
                        ) : (
                            <>
                                <span className={`ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${diff.findings_added.length > 0 ? 'bg-green-900/40 text-green-300' : 'bg-gray-600 text-gray-400'}`}>
                                    +{diff.findings_added.length.toLocaleString()}
                                </span>
                                <span className={`ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${diff.findings_removed.length > 0 ? 'bg-red-900/40 text-red-300' : 'bg-gray-600 text-gray-400'}`}>
                                    −{diff.findings_removed.length.toLocaleString()}
                                </span>
                                <span className={`ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${diff.findings_upgraded.length > 0 ? 'bg-yellow-900/40 text-yellow-300' : 'bg-gray-600 text-gray-400'}`}>
                                    ↑{diff.findings_upgraded.length.toLocaleString()}
                                </span>
                                <span className="ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-gray-600 text-gray-400">
                                    ={diff.findings_unchanged.length.toLocaleString()}
                                </span>
                            </>
                        )}
                    </button>
                    <button className={tabCls('vulnerabilities')} onClick={() => setSection('vulnerabilities')}>
                        Vulnerabilities
                        {(diff.is_first || isToolScan) ? (
                            <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-blue-900/40 text-blue-300">
                                {diff.vuln_count.toLocaleString()}
                            </span>
                        ) : (
                            <>
                                <span className={`ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${diff.vulns_added.length > 0 ? 'bg-green-900/40 text-green-300' : 'bg-gray-600 text-gray-400'}`}>
                                    +{diff.vulns_added.length.toLocaleString()}
                                </span>
                                <span className={`ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${diff.vulns_removed.length > 0 ? 'bg-red-900/40 text-red-300' : 'bg-gray-600 text-gray-400'}`}>
                                    −{diff.vulns_removed.length.toLocaleString()}
                                </span>
                                <span className="ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-gray-600 text-gray-400">
                                    ={diff.vulns_unchanged.length.toLocaleString()}
                                </span>
                            </>
                        )}
                    </button>
                    <button className={tabCls('assessments')} onClick={() => setSection('assessments')}>
                        Assessments
                        {diff.is_first ? (
                            <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-blue-900/40 text-blue-300">
                                {(diff.assessment_count ?? 0).toLocaleString()}
                            </span>
                        ) : (
                            <>
                                <span className={`ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${(Array.isArray(diff.assessments_added) ? diff.assessments_added.length : 0) > 0 ? 'bg-green-900/40 text-green-300' : 'bg-gray-600 text-gray-400'}`}>
                                    +{(Array.isArray(diff.assessments_added) ? diff.assessments_added.length : 0).toLocaleString()}
                                </span>
                                <span className={`ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold ${(Array.isArray(diff.assessments_removed) ? diff.assessments_removed.length : 0) > 0 ? 'bg-red-900/40 text-red-300' : 'bg-gray-600 text-gray-400'}`}>
                                    −{(Array.isArray(diff.assessments_removed) ? diff.assessments_removed.length : 0).toLocaleString()}
                                </span>
                                <span className="ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-gray-600 text-gray-400">
                                    ={(Array.isArray(diff.assessments_unchanged) ? diff.assessments_unchanged.length : 0).toLocaleString()}
                                </span>
                            </>
                        )}
                    </button>
                    {isToolScan && diff.newly_detected_findings != null && (
                    <button className={tabCls('newly_detected')} onClick={() => setSection('newly_detected')}>
                        New Discovered
                        <span className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-green-900/40 text-green-300">
                            {(diff.newly_detected_findings ?? 0).toLocaleString()} findings
                        </span>
                        <span className="ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-green-900/40 text-green-300">
                            {(diff.newly_detected_vulns ?? 0).toLocaleString()} vulns
                        </span>
                        <span className="ml-1 inline-flex items-center px-1.5 py-0.5 rounded-full text-xs font-bold bg-green-900/40 text-green-300">
                            {(diff.newly_detected_assessments_list ?? []).length.toLocaleString()} assessments
                        </span>
                    </button>
                    )}
                </div>
            )}

            {/* Body */}
            <div className="p-4 md:p-5 space-y-4 text-gray-300 flex-1 overflow-auto">
                {loading && <p className="text-gray-400">Loading…</p>}
                {error && <p className="text-red-400">{error}</p>}
                {diff && section === 'packages' && (
                    <>
                        {diff.is_first && (
                            <p className="text-sm text-gray-400 mb-4 italic">
                                This is the first scan — all {diff.package_count.toLocaleString()} packages are new.
                            </p>
                        )}
                        <PackageDiffTable
                            entries={diff.packages_added}
                            label={diff.is_first ? "All packages" : "Added packages"}
                            colorClass={diff.is_first ? "text-cyan-400" : "text-green-400"}
                        />
                        {!diff.is_first && (
                            <PackageDiffTable
                                entries={diff.packages_removed}
                                label="Removed packages"
                                colorClass="text-red-400"
                            />
                        )}
                        {!diff.is_first && (
                            <PackageUpgradeDiffTable
                                entries={diff.packages_upgraded}
                                label="Upgraded packages"
                                colorClass="text-yellow-400"
                            />
                        )}
                        {!diff.is_first && (
                            <PackageDiffTable
                                entries={diff.packages_unchanged}
                                label="Unchanged packages"
                                colorClass="text-gray-400"
                            />
                        )}
                    </>
                )}
                {diff && section === 'findings' && (
                    <>
                        {(diff.is_first || isToolScan) ? (
                            <>
                                <p className="text-sm text-gray-400 mb-4 italic">
                                    {diff.is_first
                                        ? `This is the first scan — all ${diff.finding_count.toLocaleString()} findings are listed below.`
                                        : `All ${diff.finding_count.toLocaleString()} findings detected by this scan.`}
                                </p>
                                <FindingDiffTable
                                    entries={diff.all_findings ?? diff.findings_added}
                                    label="All findings"
                                    colorClass="text-cyan-400"
                                />
                            </>
                        ) : (
                            <>
                                <FindingDiffTable
                                    entries={diff.findings_added}
                                    label="Added findings"
                                    colorClass="text-green-400"
                                />
                                <FindingDiffTable
                                    entries={diff.findings_removed}
                                    label="Removed findings"
                                    colorClass="text-red-400"
                                />
                                {diff.findings_upgraded.length > 0 && (
                                    <FindingUpgradeDiffTable
                                        entries={diff.findings_upgraded}
                                        label="Findings on upgraded packages"
                                        colorClass="text-yellow-400"
                                    />
                                )}
                                <FindingDiffTable
                                    entries={diff.findings_unchanged}
                                    label="Unchanged findings"
                                    colorClass="text-gray-400"
                                />
                            </>
                        )}
                    </>
                )}
                {diff && section === 'vulnerabilities' && (
                    <>
                        {(diff.is_first || isToolScan) ? (
                            <>
                                <p className="text-sm text-gray-400 mb-4 italic">
                                    {diff.is_first
                                        ? `This is the first scan — all ${diff.vuln_count.toLocaleString()} vulnerabilities are listed below.`
                                        : `All ${diff.vuln_count.toLocaleString()} vulnerabilities detected by this scan.`}
                                </p>
                                <VulnDiffList
                                    vulns={diff.all_vulns ?? diff.vulns_added}
                                    label="All vulnerabilities"
                                    colorClass="text-cyan-400"
                                />
                            </>
                        ) : (
                            <>
                                <VulnDiffList
                                    vulns={diff.vulns_added}
                                    label="New vulnerabilities"
                                    colorClass="text-green-400"
                                />
                                {(() => {
                                    const originMap: Record<string, string[]> = {};
                                    for (const f of diff.findings_removed) {
                                        if (f.origin) {
                                            const origins = originMap[f.vulnerability_id] || [];
                                            if (!origins.includes(f.origin)) origins.push(f.origin);
                                            originMap[f.vulnerability_id] = origins;
                                        }
                                    }
                                    return (
                                        <VulnDiffList
                                            vulns={diff.vulns_removed}
                                            label="Removed vulnerabilities"
                                            colorClass="text-red-400"
                                            originMap={originMap}
                                        />
                                    );
                                })()}
                                <VulnDiffList
                                    vulns={diff.vulns_unchanged}
                                    label="Unchanged vulnerabilities"
                                    colorClass="text-gray-400"
                                />
                            </>
                        )}
                    </>
                )}
                {diff && section === 'assessments' && (
                    <>
                        <p className="text-sm text-gray-400 mb-4 italic">
                            {diff.is_first
                                ? `This is the first scan — all ${(diff.assessment_count ?? 0).toLocaleString()} assessments were created during this import.`
                                : `${(Array.isArray(diff.assessments_added) ? diff.assessments_added.length : 0).toLocaleString()} new, ${(Array.isArray(diff.assessments_removed) ? diff.assessments_removed.length : 0).toLocaleString()} removed, ${(Array.isArray(diff.assessments_unchanged) ? diff.assessments_unchanged.length : 0).toLocaleString()} unchanged assessment(s).`
                            }
                        </p>
                        <AssessmentDiffTable
                            entries={Array.isArray(diff.assessments_added) ? diff.assessments_added : []}
                            label={diff.is_first ? "All assessments" : "New assessments"}
                            colorClass={diff.is_first ? "text-cyan-400" : "text-green-400"}
                        />
                        {!diff.is_first && (
                            <AssessmentDiffTable
                                entries={Array.isArray(diff.assessments_removed) ? diff.assessments_removed : []}
                                label="Removed assessments"
                                colorClass="text-red-400"
                            />
                        )}
                        {!diff.is_first && (
                            <AssessmentDiffTable
                                entries={Array.isArray(diff.assessments_unchanged) ? diff.assessments_unchanged : []}
                                label="Unchanged assessments"
                                colorClass="text-gray-400"
                            />
                        )}
                    </>
                )}
                {diff && section === 'newly_detected' && isToolScan && (
                    <>
                        <p className="text-sm text-gray-400 mb-4 italic">
                            Findings and vulnerabilities discovered by the tool scan that were <strong className="text-purple-300">not previously known</strong> — they are new items not found in the SBOM or any earlier tool scan.
                        </p>
                        {diff.newly_detected_findings_list && diff.newly_detected_findings_list.length > 0 ? (
                            <FindingDiffTable
                                entries={diff.newly_detected_findings_list}
                                label="New findings discovered"
                                colorClass="text-green-400"
                            />
                        ) : (
                            <p className="text-sm text-gray-400 italic mb-4">No new findings discovered.</p>
                        )}
                        {diff.newly_detected_vulns_list && diff.newly_detected_vulns_list.length > 0 ? (
                            <VulnDiffList
                                vulns={diff.newly_detected_vulns_list}
                                label="New vulnerabilities discovered"
                                colorClass="text-green-400"
                            />
                        ) : (
                            <p className="text-sm text-gray-400 italic">No new vulnerabilities discovered.</p>
                        )}
                        {diff.newly_detected_assessments_list && diff.newly_detected_assessments_list.length > 0 ? (
                            <AssessmentDiffTable
                                entries={diff.newly_detected_assessments_list}
                                label="New assessments discovered"
                                colorClass="text-green-400"
                            />
                        ) : (
                            <p className="text-sm text-gray-400 italic">No new assessments discovered.</p>
                        )}
                    </>
                )}
            </div>

        </ModalShell>
    );
}

type RunDiffResult = {
    findings: FindingDiffEntry[];
    vulnerabilities: string[];
    vulnerabilitySources: Record<string, string[]>;
    assessments: AssessmentDiffEntry[];
};

function ScanRunDiffModal({ steps, onClose }: { steps: Scan[]; onClose: () => void }) {
    const [result, setResult] = useState<RunDiffResult | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [section, setSection] = useState<'findings' | 'vulnerabilities' | 'assessments'>('findings');

    useEffect(() => {
        let cancelled = false;
        Promise.all(steps.map(async step => ({step, diff: await ScansHandler.getDiff(step.id)})))
            .then(items => {
                if (cancelled) return;
                if (items.some(item => !item.diff)) {
                    setError('Failed to load scan run diff details.');
                    setLoading(false);
                    return;
                }
                const runNewFindingIds = new Set(
                    items.flatMap(({diff}) => diff?.newly_detected_findings_list?.map(finding => finding.finding_id) ?? []),
                );
                const runNewVulnerabilityIds = new Set(
                    items.flatMap(({diff}) => diff?.newly_detected_vulns_list ?? []),
                );
                const findingMap = new Map<string, FindingDiffEntry>();
                const vulnerabilitySources = new Map<string, Set<string>>();
                const assessmentMap = new Map<string, AssessmentDiffEntry>();
                items.forEach(({step, diff}) => {
                    if (!diff) return;
                    const source = SCANNER_LABELS[step.scan_source ?? ''] ?? formatSourceName(step.scan_source ?? 'Vulnerability Scan');
                    (diff.all_findings ?? diff.newly_detected_findings_list ?? []).forEach(finding => {
                        const key = finding.finding_id || `${finding.package_id}:${finding.vulnerability_id}`;
                        if (!runNewFindingIds.has(key)) return;
                        const existing = findingMap.get(key);
                        const sources = new Set(existing?.sources ?? []);
                        sources.add(source);
                        findingMap.set(key, {...(existing ?? finding), sources: [...sources].sort()});
                    });
                    (diff.all_vulns ?? diff.newly_detected_vulns_list ?? []).forEach(vulnerabilityId => {
                        if (!runNewVulnerabilityIds.has(vulnerabilityId)) return;
                        const sources = vulnerabilitySources.get(vulnerabilityId) ?? new Set<string>();
                        sources.add(source);
                        vulnerabilitySources.set(vulnerabilityId, sources);
                    });
                    (diff.newly_detected_assessments_list ?? []).forEach(assessment => {
                        const targetKey = (target: NonNullable<AssessmentDiffEntry['targets']>[number]) =>
                            `${target.variant_id}:${target.finding_id}`;
                        const key = assessment.assessment_id
                            ?? `${step.id}:${assessment.vulnerability_id}:${(assessment.targets ?? []).map(targetKey).sort().join(',')}`;
                        const existing = assessmentMap.get(key);
                        const sources = new Set(existing?.sources ?? []);
                        sources.add(source);
                        const targets = new Map(
                            [...(existing?.targets ?? []), ...(assessment.targets ?? [])]
                                .map(target => [targetKey(target), target]),
                        );
                        assessmentMap.set(key, {
                            ...(existing ?? assessment),
                            sources: [...sources].sort(),
                            targets: [...targets.values()].sort((left, right) =>
                                `${left.package_name}@${left.package_version}`.localeCompare(`${right.package_name}@${right.package_version}`)
                            ),
                        });
                    });
                });
                setResult({
                    findings: [...findingMap.values()].sort((a, b) => a.vulnerability_id.localeCompare(b.vulnerability_id)),
                    vulnerabilities: [...vulnerabilitySources.keys()].sort(),
                    vulnerabilitySources: Object.fromEntries(
                        [...vulnerabilitySources.entries()].map(([id, sources]) => [id, [...sources].sort()]),
                    ),
                    assessments: [...assessmentMap.values()].sort((a, b) => a.vulnerability_id.localeCompare(b.vulnerability_id)),
                });
                setLoading(false);
            })
            .catch(() => {
                if (!cancelled) {
                    setError('Failed to load scan run diff details.');
                    setLoading(false);
                }
            });
        return () => { cancelled = true; };
    }, [steps]);

    const tabCls = (tab: typeof section) => [
        'px-4 py-2 text-sm font-semibold border-b-2 transition-colors',
        section === tab ? 'border-cyan-500 text-cyan-400' : 'border-transparent text-gray-400 hover:text-gray-200',
    ].join(' ');

    return (
        <ModalShell
            isOpen={true}
            title="Scan diff details"
            size="fullscreen"
            onClose={onClose}
            testId="scan-run-diff-modal-backdrop"
            contentClassName="flex min-h-0 flex-1 flex-col p-0 md:p-0"
            footer={<ModalActions><ModalButton onClick={onClose}>Close</ModalButton></ModalActions>}
        >
            {result && (
                <div className="flex border-b dark:border-gray-600 px-4 flex-wrap">
                    <button className={tabCls('findings')} onClick={() => setSection('findings')}>Findings <span className="ml-2 rounded-full bg-cyan-900/40 px-1.5 py-0.5 text-xs text-cyan-300">{result.findings.length.toLocaleString()}</span></button>
                    <button className={tabCls('vulnerabilities')} onClick={() => setSection('vulnerabilities')}>Vulnerabilities <span className="ml-2 rounded-full bg-cyan-900/40 px-1.5 py-0.5 text-xs text-cyan-300">{result.vulnerabilities.length.toLocaleString()}</span></button>
                    <button className={tabCls('assessments')} onClick={() => setSection('assessments')}>Assessments <span className="ml-2 rounded-full bg-cyan-900/40 px-1.5 py-0.5 text-xs text-cyan-300">{result.assessments.length.toLocaleString()}</span></button>
                </div>
            )}
            <div className="p-4 md:p-5 text-gray-300 flex-1 overflow-auto">
                {loading && <p className="text-gray-400">Loading…</p>}
                {error && <p className="text-red-400">{error}</p>}
                {result && section === 'findings' && <FindingDiffTable entries={result.findings} label="New findings" colorClass="text-green-400" />}
                {result && section === 'vulnerabilities' && <VulnDiffList vulns={result.vulnerabilities} label="New vulnerabilities" colorClass="text-green-400" originMap={result.vulnerabilitySources} sourceLabel="Source" />}
                {result && section === 'assessments' && <AssessmentDiffTable entries={result.assessments} label="New assessments" colorClass="text-green-400" />}
            </div>
        </ModalShell>
    );
}



// ---------------------------------------------------------------------------
// Main page
// ---------------------------------------------------------------------------

function ScanHistory({ variantId, projectId, variantIds, onScanComplete, onAgentContextChange }: Readonly<Props>) {
    const docUrl = useDocUrl("interactive-mode.html#scan-history");
    const [scans, setScans] = useState<Scan[]>([]);
    const [loading, setLoading] = useState(true);
    const loadingRef = useRef(true);
    const [error, setError] = useState<string | null>(null);
    const [openDiffId, setOpenDiffId] = useState<string | null>(null);
    const [openDiffType, setOpenDiffType] = useState<string>('sbom');
    const [openRunDiffSteps, setOpenRunDiffSteps] = useState<Scan[] | null>(null);
    const [openGlobalId, setOpenGlobalId] = useState<string | null>(null);
    const [editingDescId, setEditingDescId] = useState<string | null>(null);
    const [editingDescValue, setEditingDescValue] = useState<string>('');
    const [deletingIds, setDeletingIds] = useState<string[] | null>(null);
    const [deleteError, setDeleteError] = useState<string | null>(null);
    const [hideEmptyScans, setHideEmptyScans] = useState(false);
    const [hideVulnerabilityScans, setHideVulnerabilityScans] = useState(false);
    const [showGrype, setShowGrype] = useState(true);
    const [showOsv, setShowOsv] = useState(true);
    const [showNvd, setShowNvd] = useState(true);
    const [showScc, setShowScc] = useState(true);

    // Import state
    const [importing, setImporting] = useState(false);
    const [importNotice, setImportNotice] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);
    const importInputRef = useRef<HTMLInputElement>(null);

    // Export state
    const [exportMenuScanId, setExportMenuScanId] = useState<string | null>(null);
    const [exportingScanId, setExportingScanId] = useState<string | null>(null);
    const [exportingAll, setExportingAll] = useState(false);
    const exportMenuRef = useRef<HTMLDivElement>(null);

    // Scan wizard state
    const [scanWizardOpen, setScanWizardOpen] = useState(false);
    const [allVariants, setAllVariants] = useState<Variant[]>([]);
    const [selectedVariantIds, setSelectedVariantIds] = useState<Set<string>>(new Set());
    const [loadedVariantScopeKey, setLoadedVariantScopeKey] = useState<string | null>(null);
    const [selectedScanTypes, setSelectedScanTypes] = useState<Set<string>>(new Set(['grype', 'nvd', 'osv', 'scc']));
    const [selectedRefreshTypes, setSelectedRefreshTypes] = useState<Set<RefreshType>>(new Set());
    const [refreshMode, setRefreshMode] = useState<'complete' | 'custom'>('complete');
    const [excludeKernel, setExcludeKernel] = useState(true);
    const [nativeConfigurations, setNativeConfigurations] = useState<Record<string, ScanConfiguration>>({});
    const excludeNative = Object.values(nativeConfigurations).every(configuration => configuration.exclude_native);
    const [configurationLoading, setConfigurationLoading] = useState(false);
    const [configurationError, setConfigurationError] = useState<string | null>(null);
    const [launchError, setLaunchError] = useState<string | null>(null);
    const loadedConfigurationProjects = useRef(new Set<string>());
    const scanRequestRef = useRef<{ generation: number; controller?: AbortController }>({
        generation: 0,
    });

    const operationEntries = useSyncExternalStore(operationSubscribe, getOperations);
    const observedScanStatuses = useRef(new Map<string, string>());

    const requestScans = useCallback((showLoading: boolean) => {
        scanRequestRef.current.controller?.abort();
        const controller = new AbortController();
        const generation = scanRequestRef.current.generation + 1;
        scanRequestRef.current = {generation, controller};
        const ownsLoadingState = showLoading || loadingRef.current;
        if (ownsLoadingState) {
            loadingRef.current = true;
            setLoading(true);
            setError(null);
        }
        ScansHandler.list(variantId, projectId, variantIds, controller.signal)
            .then((data) => {
                if (controller.signal.aborted || scanRequestRef.current.generation !== generation) return;
                setScans([...data].reverse());
                if (ownsLoadingState) {
                    loadingRef.current = false;
                    setLoading(false);
                }
            })
            .catch((err) => {
                if (controller.signal.aborted || scanRequestRef.current.generation !== generation) return;
                if (ownsLoadingState) {
                    loadingRef.current = false;
                    setError("Failed to load scan history.");
                    setLoading(false);
                }
                if (err instanceof DOMException && err.name === 'AbortError') return;
            });
    }, [variantId, projectId, variantIds]);

    const refreshScans = useCallback(() => requestScans(false), [requestScans]);

    async function saveDescription(scanId: string) {
        const ok = await ScansHandler.setDescription(scanId, editingDescValue);
        if (ok) {
            setScans(prev => prev.map(s => s.id === scanId ? { ...s, description: editingDescValue } : s));
            setEditingDescId(null);
        }
    }

    async function saveRunDescription(steps: Scan[]) {
        const results = await Promise.all(steps.map(step => ScansHandler.setDescription(step.id, editingDescValue)));
        if (results.every(Boolean)) {
            const stepIds = new Set(steps.map(step => step.id));
            setScans(prev => prev.map(scan => stepIds.has(scan.id) ? {...scan, description: editingDescValue} : scan));
            setEditingDescId(null);
        } else {
            setError('Failed to save the scan run note.');
        }
    }

    async function handleDeleteScans(scanIds: string[]) {
        const remaining = [...scanIds];
        let failure: string | null = null;
        while (remaining.length > 0 && failure === null) {
            const result = await ScansHandler.deleteScan(remaining[0])
                .catch(() => ({ ok: false, error: 'request failed' }));
            if (result.ok) remaining.shift();
            else failure = result.error ?? 'request failed';
        }
        const deleted = scanIds.length - remaining.length;
        setDeletingIds(remaining.length > 0 ? remaining : null);
        setDeleteError(failure === null ? null
            : `Deletion failed (${failure}); ${deleted} of ${scanIds.length} scan${scanIds.length === 1 ? '' : 's'} deleted.`);
        if (deleted > 0) {
            refreshScans();
            onScanComplete?.();
        }
    }

    function openDeletion(scanIds: string[]) {
        setDeleteError(null);
        setDeletingIds(scanIds);
    }

    // -- Per-scan export --
    async function handleExportScanDiff(scan: Scan) {
        setExportingScanId(scan.id);
        setExportMenuScanId(null);
        try {
            await downloadFromEndpoint(`/api/scans/${scan.id}/export-diff`, 'scan_diff.json');
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to export scan diff.');
        } finally {
            setExportingScanId(null);
        }
    }

    async function handleExportScanResult(scan: Scan) {
        setExportingScanId(scan.id);
        setExportMenuScanId(null);
        try {
            await downloadFromEndpoint(`/api/scans/${scan.id}/export-result`, 'scan_total.json');
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to export scan result.');
        } finally {
            setExportingScanId(null);
        }
    }

    /**
     * Read the selected export files and import them in a single request.
     *
     * Each file holds either one export object or an array of them (as the
     * Export All download does). They are flattened into one payload so the
     * server imports the whole selection atomically: either every scan lands
     * or none does, which is what makes a failed import safe to retry.
     */
    async function handleImportFile(event: React.ChangeEvent<HTMLInputElement>) {
        const files = Array.from(event.target.files ?? []);
        if (files.length === 0) return;
        setImporting(true);
        setImportNotice(null);
        try {
            const exports: unknown[] = [];
            for (const file of files) {
                let parsed: unknown;
                try {
                    parsed = JSON.parse(await file.text());
                } catch (err) {
                    const reason = err instanceof SyntaxError
                        ? 'it is not valid JSON'
                        : 'it could not be read';
                    setImportNotice({
                        tone: 'error',
                        text: `Import failed: "${file.name}" was skipped because ${reason}.`,
                    });
                    return;
                }
                if (Array.isArray(parsed)) exports.push(...parsed);
                else exports.push(parsed);
            }
            if (exports.length === 0) {
                setImportNotice({
                    tone: 'error',
                    text: 'Import failed: the selected file contains no scan exports.',
                });
                return;
            }

            const response = await ScansHandler.importExport(exports);
            if (!response.ok) {
                setImportNotice({ tone: 'error', text: response.error });
                return;
            }
            const { result } = response;
            const scanLabel = result.imported_count === 1
                ? (result.format === 'diff' ? '1 scan diff' : '1 full scan result')
                : `${result.imported_count.toLocaleString()} scans`;
            const parts = [
                `${result.package_count.toLocaleString()} packages`,
                `${result.finding_count.toLocaleString()} findings`,
            ];
            if (result.assessment_count > 0) {
                parts.push(`${result.assessment_count.toLocaleString()} assessments`);
            }
            const skipped = result.skipped_count > 0
                ? ` Skipped ${result.skipped_count.toLocaleString()} already imported scan${result.skipped_count === 1 ? '' : 's'}.`
                : '';
            setImportNotice({
                tone: 'success',
                text: `Imported ${scanLabel} with ${parts.join(', ')}.${skipped}`,
            });
            refreshScans();
            onScanComplete?.();
        } catch {
            setImportNotice({
                tone: 'error',
                text: 'Import failed while reading the selected files.',
            });
        } finally {
            event.target.value = '';
            setImporting(false);
        }
    }

    // Derive the effective variant IDs to scan: explicit prop or unique IDs from loaded scans
    const effectiveVariantIds: string[] = variantId
        ? [variantId]
        : variantIds?.length
            ? variantIds
        : [...new Set(scans.map(s => s.variant_id))];
    const variantScopeKey = JSON.stringify([
        variantId ?? null,
        projectId ?? null,
        [...(variantIds ?? [])].sort(),
    ]);
    const explicitVariantScope = variantId
        ? new Set([variantId])
        : variantIds?.length
            ? new Set(variantIds)
            : null;
    const wizardVariants = explicitVariantScope
        ? allVariants.filter(variant => explicitVariantScope.has(variant.id))
        : allVariants;
    const wizardSelectedVariantIds = new Set(
        [...selectedVariantIds].filter(id =>
            explicitVariantScope === null || explicitVariantScope.has(id)
        )
    );
    const variantsReady = loadedVariantScopeKey === variantScopeKey;
    const configurationProjectIdsKey = JSON.stringify([...new Set(
        wizardVariants.filter(variant => wizardSelectedVariantIds.has(variant.id)).map(variant => variant.project_id)
    )].sort());

    useEffect(() => {
        if (!scanWizardOpen) {
            loadedConfigurationProjects.current.clear();
            setNativeConfigurations({});
            setConfigurationError(null);
            setLaunchError(null);
            return;
        }
        if (!variantsReady) return;
        const controller = new AbortController();
        setConfigurationLoading(true);
        setConfigurationError(null);
        const projectIds: string[] = JSON.parse(configurationProjectIdsKey);
        Promise.all(projectIds.filter(id => !loadedConfigurationProjects.current.has(id)).map(async id => {
            const configuration = await Projects.scanConfiguration(id, undefined, controller.signal);
            if (!controller.signal.aborted) {
                loadedConfigurationProjects.current.add(id);
                setNativeConfigurations(previous => ({ ...previous, [id]: configuration }));
            }
        }))
            .catch(error => {
                if (!controller.signal.aborted) setConfigurationError(error instanceof Error ? error.message : 'Failed to load scan configuration.');
            })
            .finally(() => {
                if (!controller.signal.aborted) setConfigurationLoading(false);
            });
        return () => controller.abort();
    }, [scanWizardOpen, variantsReady, configurationProjectIdsKey]);

    useEffect(() => {
        const previous = observedScanStatuses.current;
        const scans = operationEntries.filter(operation => operation.kind === 'scan');
        observedScanStatuses.current = new Map(scans.map(operation => [operation.op_id, operation.status]));
        if (scans.some(operation =>
            ['done', 'error', 'cancelled'].includes(operation.status)
            && previous.get(operation.op_id) !== operation.status)) refreshScans();
    }, [operationEntries, refreshScans]);

    // Fetch variants scoped to the current view for the scan menu
    useEffect(() => {
        let cancelled = false;
        const controller = new AbortController();
        setScanWizardOpen(false);
        setAllVariants([]);
        setSelectedVariantIds(new Set());
        setLoadedVariantScopeKey(null);
        const selectedVariantIdSet = new Set(variantIds ?? []);
        const fetchVariants = variantId
            // Single variant selected → fetch all and filter to just that one
            ? Variants.listAll(controller.signal).then(vs => vs.filter(v => v.id === variantId))
            : projectId
                // Project selected → only that project's variants
                ? Variants.list(projectId, controller.signal).then(vs => selectedVariantIdSet.size > 0
                    ? vs.filter(v => selectedVariantIdSet.has(v.id))
                    : vs)
                // No scope → all variants
                : Variants.listAll(controller.signal).then(vs => selectedVariantIdSet.size > 0
                    ? vs.filter(v => selectedVariantIdSet.has(v.id))
                    : vs);

        fetchVariants.then(vs => {
            if (cancelled) return;
            setAllVariants(vs);
            setSelectedVariantIds(new Set(vs.map(v => v.id)));
            setLoadedVariantScopeKey(variantScopeKey);
        }).catch(() => {
            if (cancelled) return;
            setAllVariants([]);
            setSelectedVariantIds(new Set());
            setLoadedVariantScopeKey(variantScopeKey);
        });
        return () => {
            cancelled = true;
            controller.abort();
        };
    }, [variantId, projectId, variantIds, variantScopeKey]);

    // Close export menus on outside click
    useEffect(() => {
        function handleClickOutside(e: MouseEvent) {
            if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
                setExportMenuScanId(null);
            }
        }
        if (exportMenuScanId) {
            document.addEventListener('mousedown', handleClickOutside);
            return () => document.removeEventListener('mousedown', handleClickOutside);
        }
    }, [exportMenuScanId]);

    function toggleVariant(vid: string) {
        setSelectedVariantIds(prev => {
            const next = new Set(prev);
            if (next.has(vid)) next.delete(vid); else next.add(vid);
            return next;
        });
    }

    function toggleScanType(t: string) {
        setSelectedScanTypes(prev => {
            const next = new Set(prev);
            if (next.has(t)) next.delete(t); else next.add(t);
            return next;
        });
    }

    function toggleRefreshType(t: string) {
        if (t !== 'nvd' && t !== 'epss' && t !== 'euvd') return;
        setSelectedRefreshTypes(prev => {
            const next = new Set(prev);
            if (next.has(t)) next.delete(t); else next.add(t);
            return next;
        });
    }

    async function runSelectedScans() {
        if (!variantsReady || configurationLoading || configurationError) return;
        const variants = wizardVariants
            .filter(v => wizardSelectedVariantIds.has(v.id));
        if (variants.length === 0 || selectedScanTypes.size === 0) return;
        const projectIds = [...new Set(variants.map(variant => variant.project_id))];
        setConfigurationLoading(true);
        setLaunchError(null);
        try {
            const configurations = Object.fromEntries(projectIds.map(id => {
                const configuration = nativeConfigurations[id];
                if (!configuration) throw new Error('Project scan configuration is not loaded.');
                return [id, configuration];
            }));
            await Projects.saveScanConfigurations(configurations);
        } catch (error) {
            setLaunchError(error instanceof Error ? error.message : 'Failed to save scan preferences. Please retry.');
            return;
        } finally {
            setConfigurationLoading(false);
        }
        setScanWizardOpen(false);
        const applicableRefreshTypes = refreshSourcesForScans(selectedScanTypes);
        const refreshTypes = (refreshMode === 'complete' ? [...applicableRefreshTypes] : [...selectedRefreshTypes])
            .filter(type => applicableRefreshTypes.has(type));
        const targetVariantIds = variants.map(variant => variant.id);
        const loadSelectedVulnerabilities = () => targetVariantIds.length > 1
            ? Vulnerabilities.list(undefined, projectId, undefined, undefined, targetVariantIds, 'union')
            : Vulnerabilities.list(targetVariantIds[0], projectId);
        const existingVulnerabilityIds = new Set(refreshTypes.length === 0 ? [] : (
            await loadSelectedVulnerabilities().catch(() => [])
        ).map(vulnerability => vulnerability.id));
        const scanSources: ScanSource[] = ['grype', 'nvd', 'osv', 'scc'];
        const jobs = [
            ...scanSources.filter(source => selectedScanTypes.has(source)).flatMap(source => projectIds.map(id => {
                const configuration = nativeConfigurations[id];
                return Operations.scanJob(source, variants.filter(variant => variant.project_id === id).map(variant => variant.id), {
                    excludeKernel,
                    excludeNative: configuration.exclude_native,
                    nativePackageExceptions: configuration.native_package_exceptions,
                });
            })),
            ...refreshTypes.map(source => Operations.deferredRefreshJob(
                source, targetVariantIds, [...existingVulnerabilityIds],
            )),
        ];
        const result = await Operations.enqueue(jobs);
        if (!result.ok) throw new Error(result.error);
        await waitForQueue(result.queueId, result.operations.map(operation => operation.op_id));
        refreshScans();
        onScanComplete?.();
    }

    function handleRunSelectedScans() {
        runSelectedScans().catch(err => setError(err instanceof Error ? err.message : 'Failed to run the selected scans.'));
    }

    useEffect(() => {
        requestScans(true);
        return () => {
            scanRequestRef.current.generation += 1;
            scanRequestRef.current.controller?.abort();
        };
    }, [requestScans]);

    // Build the scan-trigger button (always visible when there are variant(s) to scan)
    const canTriggerScan = effectiveVariantIds.length > 0 || variantId;
    const allRunning = operationEntries.some(operation => operation.kind === 'scan' && isActive(operation));

    // Apply scan-source visibility filters
    const sourceVisible = (s: Scan) => {
        if ((s.scan_type || 'sbom') !== 'tool') return true; // always show SBOM
        if (hideVulnerabilityScans) return false;
        const src = s.scan_source || 'grype';
        if (src === 'grype' && !showGrype) return false;
        if (src === 'osv' && !showOsv) return false;
        if (src === 'nvd' && !showNvd) return false;
        if (src === 'scc' && !showScc) return false;
        return true;
    };

    // "Hide empty scans" drops scans without changes; a run stays whole while one of its visible steps changed something.
    const timeline = groupScanRuns(scans).filter(entry => entry.kind === 'scan'
        ? (!hideEmptyScans || scanHasChanges(entry.scan)) && sourceVisible(entry.scan)
        : entry.steps.some(sourceVisible)
            && (!hideEmptyScans || entry.steps.some(step => sourceVisible(step) && scanHasChanges(step))));

    // Keep agent context aligned with the individual scans represented by the
    // currently visible timeline, including steps grouped into a single card.
    const filteredScans = scans.filter(scan =>
        sourceVisible(scan) && (!hideEmptyScans || scanHasChanges(scan))
    );
    const visibleScanIds = filteredScans.map(scan => scan.id).join(',');
    const selectedScanTypesKey = [...selectedScanTypes].sort().join(',');
    const selectedRefreshTypesKey = [...selectedRefreshTypes].sort().join(',');
    useEffect(() => {
        onAgentContextChange?.({
            section: openDiffId ? `scan diff: ${openDiffType}` : openGlobalId ? 'global result' : 'scan history',
            openScanId: openDiffId ?? openGlobalId ?? undefined,
            visibleScanIds: visibleScanIds ? visibleScanIds.split(',') : [],
            selectedScanTypes: selectedScanTypesKey ? selectedScanTypesKey.split(',') : [],
            selectedRefreshTypes: selectedRefreshTypesKey ? selectedRefreshTypesKey.split(',') : [],
            refreshMode, hideEmptyScans, excludeKernel, excludeNative,
        });
    }, [visibleScanIds, selectedScanTypesKey, selectedRefreshTypesKey, refreshMode, hideEmptyScans, excludeKernel, excludeNative, openDiffId, openDiffType, openGlobalId, onAgentContextChange]);

    // -- Export All (grouped by project/variant) --
    async function handleExportAll() {
        setExportingAll(true);
        try {
            const params = new URLSearchParams({ type: 'diff' });
            if (variantId) params.set('variant_id', variantId);
            else if (projectId) params.set('project_id', projectId);
            await downloadFromEndpoint(`/api/scans/export?${params}`, 'scans_diff.json');
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to export scans.');
        } finally {
            setExportingAll(false);
        }
    }

    const deletingRun = (deletingIds?.length ?? 0) > 1;

    const toolbarIconLinkClass = [
        "inline-flex h-9 w-9 items-center justify-center rounded-[10px] text-white transition-colors hover:bg-white/10",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-sky-800",
    ].join(' ');
    const cardFocusRing = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-700";
    const noteInputClass = `h-8 min-w-0 flex-1 rounded-lg border border-white/15 bg-neutral-800 px-2.5 text-[14px] text-neutral-100 placeholder-neutral-500 ${cardFocusRing}`;

    const renderScope = (scan: Scan) => (
        <p className="text-[14px] text-neutral-300">
            {scan.project_name && <><span>{scan.project_name}</span><span className="mx-1">/</span></>}
            <span>{scan.variant_name ?? scan.variant_id}</span>
        </p>
    );

    const renderDate = (iso: string) => (
        <time dateTime={iso} title={formatFullDate(iso)}>{formatDate(iso)}</time>
    );

    const renderExportMenu = (menuKey: string, title: string, exporting: boolean, items: { key: string; label: string; onClick: () => void }[]) => (
        <div className="relative" ref={exportMenuScanId === menuKey ? exportMenuRef : undefined}>
            <button
                type="button"
                onClick={() => setExportMenuScanId(exportMenuScanId === menuKey ? null : menuKey)}
                disabled={exporting}
                title={title}
                aria-label={title}
                aria-haspopup="true"
                aria-expanded={exportMenuScanId === menuKey}
                className={`${iconButtonClass} ${exporting ? 'cursor-wait text-cyan-300' : ''}`}
            >
                <Download aria-hidden="true" size={17} />
            </button>
            {exportMenuScanId === menuKey && (
                <div className="absolute right-0 top-full z-50 mt-1 w-56 rounded-[10px] border border-white/10 bg-neutral-900 p-1.5 shadow-xl">
                    {items.map(item => (
                        <button
                            key={item.key}
                            type="button"
                            onClick={item.onClick}
                            className="w-full rounded-md px-3 py-1.5 text-left text-[13px] text-neutral-200 transition-colors hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                        >
                            {item.label}
                        </button>
                    ))}
                </div>
            )}
        </div>
    );

    const renderDeleteButton = (title: string, onClick: () => void) => (
        <button type="button" onClick={onClick} title={title} aria-label={title} className={`${iconButtonClass} hover:text-red-400`}>
            <Trash2 aria-hidden="true" size={17} />
        </button>
    );

    const renderNote = ({ editorId, note, editTitle, saveTitle, onSave }: {
        editorId: string; note: string; editTitle: string; saveTitle: string; onSave: () => void;
    }) => (
        <div className="mt-3 flex min-h-8 min-w-0 items-center gap-2 text-[14px]">
            <span className="shrink-0 font-semibold text-neutral-100">Scan note</span>
            {editingDescId === editorId ? (
                <>
                    <input
                        autoFocus
                        type="text"
                        aria-label="Scan note"
                        value={editingDescValue}
                        onChange={event => setEditingDescValue(event.target.value)}
                        onKeyDown={event => {
                            if (event.key === 'Enter') onSave();
                            if (event.key === 'Escape') setEditingDescId(null);
                        }}
                        placeholder="Add a description…"
                        className={noteInputClass}
                    />
                    <button type="button" onClick={onSave} title={saveTitle} aria-label={saveTitle} className={`${iconButtonClass} text-green-400 hover:text-green-300`}>
                        <Check aria-hidden="true" size={17} />
                    </button>
                    <button type="button" onClick={() => setEditingDescId(null)} title="Cancel" aria-label="Cancel" className={iconButtonClass}>
                        <X aria-hidden="true" size={17} />
                    </button>
                </>
            ) : (
                <>
                    <span className={`min-w-0 break-words ${note ? 'text-neutral-200' : 'text-neutral-400'}`}>{note || 'No note'}</span>
                    <button
                        type="button"
                        onClick={() => { setEditingDescId(editorId); setEditingDescValue(note); }}
                        title={editTitle}
                        aria-label={editTitle}
                        className={iconButtonClass}
                    >
                        <PencilLine aria-hidden="true" size={16} />
                    </button>
                </>
            )}
        </div>
    );

    const renderStats = (packages?: number | null, vulns?: number | null, findings?: number | null, assessments?: number | null) => (
        <StatRow>
            <StatBlock value={packages ?? 0} label="packages" />
            <StatBlock value={vulns ?? 0} label="unique vulnerabilities" />
            <StatBlock value={findings ?? 0} label="vulnerability matches" />
            <StatBlock value={assessments ?? 0} label="assessments" />
        </StatRow>
    );

    const renderChanges = (onViewDiff: () => void, lines: ChangeLineData[]) => (
        <div className="min-w-0 lg:border-l lg:border-white/10 lg:pl-6">
            <div className="flex min-h-9 items-center justify-between gap-3">
                <Overline>Changes since previous scan</Overline>
                <button type="button" onClick={onViewDiff} className={outlineButtonClass}>View Scan Diff</button>
            </div>
            <ChangeSummary lines={lines} />
        </div>
    );

    const detectedAndNew = (label: string, detected: number, added: number): ChangeLineData => ({
        label,
        segments: [
            { count: detected, label: 'detected', tone: 'neutral' },
            { count: added, label: 'new', tone: 'added' },
        ],
    });

    const sbomChangeLine = (label: string, detected: number, added: number, removed: number, unchanged: number, upgraded?: number): ChangeLineData => ({
        label,
        segments: [
            { count: detected, label: 'detected', tone: 'neutral' },
            { count: added, label: 'new', tone: 'added' },
            { count: removed, label: 'no longer present', tone: 'removed' },
            ...(upgraded === undefined ? [] : [{ count: upgraded, label: 'upgraded', tone: 'upgraded' as const }]),
            { count: unchanged, label: 'still present', tone: 'neutral' },
        ],
    });

    const scanChangeLines = (scan: Scan): ChangeLineData[] => (scan.scan_type || 'sbom') === 'tool' ? [
        detectedAndNew('Unique vulnerabilities', scan.vuln_count ?? 0, scan.newly_detected_vulns ?? 0),
        detectedAndNew('Vulnerability matches', scan.finding_count ?? 0, scan.newly_detected_findings ?? 0),
        detectedAndNew('Assessments', scan.assessment_count ?? 0, scan.newly_detected_assessments ?? 0),
    ] : [
        sbomChangeLine('Packages', scan.package_count ?? 0, scan.packages_added ?? 0, scan.packages_removed ?? 0, scan.packages_unchanged ?? 0, scan.packages_upgraded ?? 0),
        sbomChangeLine('Unique vulnerabilities', scan.vuln_count ?? 0, scan.vulns_added ?? 0, scan.vulns_removed ?? 0, scan.vulns_unchanged ?? 0),
        sbomChangeLine('Vulnerability matches', scan.finding_count ?? 0, scan.findings_added ?? 0, scan.findings_removed ?? 0, scan.findings_unchanged ?? 0, scan.findings_upgraded ?? 0),
        sbomChangeLine('Assessments', scan.assessment_count ?? 0, scan.assessments_added ?? 0, scan.assessments_removed ?? 0, scan.assessments_unchanged ?? 0),
    ];

    const renderRun = (entry: Extract<ScanTimelineEntry, { kind: 'run' }>) => {
        const { key, run, steps } = entry;
        const latest = steps[steps.length - 1];
        const exporting = steps.some(step => step.id === exportingScanId);
        const runSources = [...new Set(steps.map(step => scannerKey(step.scan_source)))];
        const runNote = steps.find(step => step.description?.trim())?.description ?? '';

        return (
            <HistoryCard className="group/card">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                    <h2 className="flex flex-wrap items-center gap-x-3 gap-y-2 text-[15px] font-semibold text-neutral-50">
                        {renderDate(steps[0].timestamp)}
                        <span className="font-bold">Scan run · {steps.length} scanners</span>
                        {runSources.map(source => (
                            <Badge key={source} className={SCANNER_COLORS[source].tint}>{SCANNER_LABELS[source]} Scan</Badge>
                        ))}
                    </h2>
                    {renderScope(latest)}
                    <div className="ml-auto flex items-center gap-1">
                        <button type="button" onClick={() => setOpenGlobalId(latest.id)} className={`${primaryButtonClass} mr-2`}>
                            View Scan Result
                        </button>
                        {renderExportMenu(key, 'Export scan run', exporting, [
                            { key: 'result', label: 'Export Scan Result', onClick: () => handleExportScanResult(latest) },
                            ...steps.map(step => ({
                                key: step.id,
                                label: `Export ${SCANNER_LABELS[scannerKey(step.scan_source)]} Diff`,
                                onClick: () => handleExportScanDiff(step),
                            })),
                        ])}
                        {renderDeleteButton('Delete scan run', () => openDeletion(steps.map(step => step.id)))}
                    </div>
                </div>

                {renderNote({
                    editorId: `run:${key}`,
                    note: runNote,
                    editTitle: 'Edit scan run note',
                    saveTitle: 'Save scan note',
                    onSave: () => void saveRunDescription(steps),
                })}

                <div className="mt-4 grid gap-6 border-t border-white/10 pt-4 lg:grid-cols-2">
                    <div className="min-w-0">
                        {renderStats(latest.global_package_count, latest.global_vuln_count, latest.global_finding_count, latest.global_assessment_count)}
                    </div>
                    {renderChanges(() => setOpenRunDiffSteps(steps), [
                        detectedAndNew('Unique vulnerabilities', run.vuln_count, run.newly_detected_vulns),
                        detectedAndNew('Vulnerability matches', run.finding_count, run.newly_detected_findings),
                        detectedAndNew('Assessments', run.assessment_count, run.newly_detected_assessments),
                    ])}
                </div>
            </HistoryCard>
        );
    };

    const renderScan = (scan: Scan) => {
        const isTool = (scan.scan_type || 'sbom') === 'tool';
        const source = scannerKey(scan.scan_source);
        // The very first SBOM import has no previous scan to compare with; tool scans' `is_first`
        // only means "first scan of this source", so they keep their changes.
        const showChanges = !(scan.is_first && !isTool);

        return (
            <HistoryCard className="group/card">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                    <h2 className="flex flex-wrap items-center gap-x-3 gap-y-2 text-[15px] font-semibold text-neutral-50">
                        {renderDate(scan.timestamp)}
                        {isTool ? (
                            <>
                                <Badge tone="gray">Vulnerability Scan</Badge>
                                <Badge className={SCANNER_COLORS[source].tint}>{SCANNER_LABELS[source]} Scan</Badge>
                            </>
                        ) : (
                            <>
                                <Badge tone="cyan">Import SBOM</Badge>
                                {(scan.formats || []).map((fmt: string) => (
                                    <Badge key={fmt} className="bg-cyan-400/10 text-cyan-300">{formatSourceName(fmt)}</Badge>
                                ))}
                            </>
                        )}
                    </h2>
                    {renderScope(scan)}
                    <div className="ml-auto flex items-center gap-1">
                        {renderExportMenu(scan.id, 'Export scan', exportingScanId === scan.id, [
                            { key: 'diff', label: 'Export Diff', onClick: () => handleExportScanDiff(scan) },
                            { key: 'result', label: 'Export Scan Result', onClick: () => handleExportScanResult(scan) },
                        ])}
                        {renderDeleteButton('Delete scan', () => openDeletion([scan.id]))}
                    </div>
                </div>

                {renderNote({
                    editorId: scan.id,
                    note: scan.description ?? '',
                    editTitle: 'Edit description',
                    saveTitle: 'Save',
                    onSave: () => void saveDescription(scan.id),
                })}

                <div className={`mt-4 grid gap-6 border-t border-white/10 pt-4 ${showChanges ? 'lg:grid-cols-2' : ''}`}>
                    <div className="min-w-0">
                        <div className="flex min-h-9 items-center justify-between gap-3">
                            <Overline>Scan result</Overline>
                            <button type="button" onClick={() => setOpenGlobalId(scan.id)} className={primaryButtonClass}>
                                View Scan Result
                            </button>
                        </div>
                        {renderStats(
                            scan.global_package_count ?? scan.package_count,
                            scan.global_vuln_count ?? scan.vuln_count,
                            scan.global_finding_count ?? scan.finding_count,
                            scan.global_assessment_count ?? scan.assessment_count,
                        )}
                    </div>
                    {showChanges && renderChanges(
                        () => { setOpenDiffId(scan.id); setOpenDiffType(scan.scan_type || 'sbom'); },
                        scanChangeLines(scan),
                    )}
                </div>
            </HistoryCard>
        );
    };

    const markerFor = (entry: ScanTimelineEntry) => {
        if (entry.kind === 'run') return <RunMarker sources={entry.steps.map(step => step.scan_source)} />;
        return (entry.scan.scan_type || 'sbom') === 'tool' ? <ScannerMarker source={entry.scan.scan_source} /> : <ImportMarker />;
    };

    const importNoticeBanner = importNotice && (
        <div className="sticky top-0 z-40">
            <MessageBanner
                type={importNotice.tone}
                message={importNotice.text}
                isVisible={true}
                onClose={() => setImportNotice(null)}
            />
        </div>
    );

    const hasScans = scans.length > 0;
    const menuBar = (
        <PageToolbar
            title="Scan History"
            actions={<>
                {hasScans && (
                    <a
                        href={docUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label="documentation"
                        title="Open documentation"
                        className={toolbarIconLinkClass}
                    >
                        <Book aria-hidden="true" size={18} />
                    </a>
                )}

                <button
                    type="button"
                    onClick={() => importInputRef.current?.click()}
                    disabled={importing}
                    className={`${toolbarButtonClass} ${importing ? 'cursor-wait' : ''}`}
                    title="Import exported scan data (one or more VulnScout JSON exports)"
                >
                    <Download aria-hidden="true" size={16} />
                    {importing ? 'Importing…' : 'Import'}
                </button>
                <input
                    ref={importInputRef}
                    type="file"
                    multiple
                    accept=".json,application/json"
                    className="hidden"
                    aria-label="Choose exported scan data"
                    onChange={handleImportFile}
                />

                {timeline.length > 0 && (
                    <button
                        type="button"
                        onClick={handleExportAll}
                        disabled={exportingAll}
                        className={`${toolbarButtonClass} ${exportingAll ? 'cursor-wait' : ''}`}
                        title="Export all scan diffs"
                    >
                        <Upload aria-hidden="true" size={16} />
                        {exportingAll ? 'Exporting…' : 'Export'}
                    </button>
                )}

                {canTriggerScan && (
                    <>
                        <button
                            type="button"
                            onClick={() => setScanWizardOpen(true)}
                            disabled={allRunning || loading || !variantsReady}
                            className={`${toolbarPrimaryButtonClass} ${allRunning ? 'cursor-wait' : ''}`}
                        >
                            {allRunning
                                ? <LoaderCircle aria-hidden="true" size={16} className="animate-spin" />
                                : <Plus aria-hidden="true" size={16} strokeWidth={2.5} />}
                            {allRunning ? 'Scanning…' : 'Run Scans'}
                        </button>
                        <RunScansWizard
                            isOpen={scanWizardOpen && variantsReady}
                            variants={wizardVariants}
                            selectedVariantIds={wizardSelectedVariantIds}
                            selectedScanTypes={selectedScanTypes}
                            selectedRefreshTypes={selectedRefreshTypes}
                            refreshMode={refreshMode}
                            excludeKernel={excludeKernel}
                            nativeConfigurations={nativeConfigurations}
                            configurationLoading={configurationLoading}
                            configurationError={configurationError}
                            launchError={launchError}
                            onNativeConfigurationChange={(id, configuration) => setNativeConfigurations(previous => ({ ...previous, [id]: configuration }))}
                            onClose={() => setScanWizardOpen(false)}
                            onToggleVariant={toggleVariant}
                            onToggleScanType={toggleScanType}
                            onToggleRefreshType={toggleRefreshType}
                            onRefreshModeChange={setRefreshMode}
                            onSelectAllVariants={() => setSelectedVariantIds(new Set(wizardVariants.map(v => v.id)))}
                            onSelectNoVariants={() => setSelectedVariantIds(new Set())}
                            onExcludeKernelChange={setExcludeKernel}
                            onLaunch={handleRunSelectedScans}
                        />
                    </>
                )}
            </>}
        >
            {/* Filters only make sense once there is a history to filter. */}
            {hasScans && (
                <>
                    <ToolbarToggle
                        pressed={hideEmptyScans}
                        onClick={() => setHideEmptyScans(h => !h)}
                        icon={<Filter aria-hidden="true" size={16} />}
                        title={hideEmptyScans ? "Showing only scans with changes" : "Showing all scans"}
                        activeClassName={TOOLBAR_TOGGLE_ACTIVE}
                    >
                        Hide empty scans
                    </ToolbarToggle>
                    <ToolbarToggle
                        pressed={hideVulnerabilityScans}
                        onClick={() => setHideVulnerabilityScans(value => !value)}
                        icon={<Crosshair aria-hidden="true" size={16} />}
                        title={hideVulnerabilityScans ? "Vulnerability scans hidden" : "Vulnerability scans visible"}
                        activeClassName={TOOLBAR_TOGGLE_ACTIVE}
                    >
                        Hide Vulnerability Scan
                    </ToolbarToggle>

                    <span aria-hidden="true" className="mx-1 h-6 w-px bg-white/25" />
                    <span className="text-[13px] font-semibold text-sky-100">Show:</span>
                    <ScannerToggle source="grype" pressed={showGrype} onClick={() => setShowGrype(v => !v)} title={showGrype ? "Grype scans visible" : "Grype scans hidden"}>
                        Grype
                    </ScannerToggle>
                    <ScannerToggle source="osv" pressed={showOsv} onClick={() => setShowOsv(v => !v)} title={showOsv ? "OSV scans visible" : "OSV scans hidden"}>
                        OSV
                    </ScannerToggle>
                    <ScannerToggle source="nvd" pressed={showNvd} onClick={() => setShowNvd(v => !v)} title={showNvd ? "NVD scans visible" : "NVD scans hidden"}>
                        NVD
                    </ScannerToggle>
                    <ScannerToggle source="scc" pressed={showScc} onClick={() => setShowScc(v => !v)} title={showScc ? "sbom-cve-check scans visible" : "sbom-cve-check scans hidden"}>
                        sbom-cve-check
                    </ScannerToggle>
                </>
            )}
        </PageToolbar>
    );

    if (loading) {
        return (
            <div className="absolute inset-0 z-50 flex items-center justify-center bg-black/40">
                <div className="flex flex-col items-center gap-3 text-white">
                    <div className="w-10 h-10 border-4 border-white border-t-transparent rounded-full animate-spin"></div>
                    <span className="text-sm font-semibold">Loading scan history…</span>
                </div>
            </div>
        );
    }
    if (error) {
        return (
            <div className="w-full px-[18px] pb-6 font-sans">
                {importNoticeBanner}
                {menuBar}
                <HistoryEmptyState tone="error">{error}</HistoryEmptyState>
            </div>
        );
    }
    if (!hasScans) {
        return (
            <div className="w-full px-[18px] pb-6 font-sans">
                {importNoticeBanner}
                {menuBar}
                <HistoryEmptyState>No scans found.</HistoryEmptyState>
            </div>
        );
    }

    return (
        <>
            {(exportingAll || exportingScanId) && (
                <div className="absolute inset-0 z-50 flex items-center justify-center bg-black/40">
                    <div className="flex flex-col items-center gap-3 text-white">
                        <div className="w-10 h-10 border-4 border-white border-t-transparent rounded-full animate-spin"></div>
                        <span className="text-sm font-semibold">Exporting…</span>
                    </div>
                </div>
            )}
            {openDiffId && (
                <DiffModal scanId={openDiffId} scanType={openDiffType} onClose={() => setOpenDiffId(null)} />
            )}
            {openRunDiffSteps && (
                <ScanRunDiffModal steps={openRunDiffSteps} onClose={() => setOpenRunDiffSteps(null)} />
            )}
            {openGlobalId && (
                <GlobalResultModal scanId={openGlobalId} onClose={() => setOpenGlobalId(null)} />
            )}
            <ConfirmationModal
                isOpen={deletingIds !== null}
                title={deletingRun ? "Delete Scan Run" : "Delete Scan"}
                message={(deleteError ? `${deleteError} ` : '') + (deletingRun
                    ? `Are you sure you want to delete this scan run? Its ${deletingIds?.length} scans, their observations and orphaned findings will be removed. This action cannot be undone.`
                    : "Are you sure you want to delete this scan? Associated observations and orphaned findings will be removed. This action cannot be undone.")}
                confirmText="Yes, delete"
                cancelText="Cancel"
                showTitleIcon={true}
                onConfirm={() => { if (deletingIds) handleDeleteScans(deletingIds); }}
                onCancel={() => setDeletingIds(null)}
            />

            <div className="w-full px-[18px] pb-6 font-sans">
                {importNoticeBanner}
                {menuBar}

                {timeline.length === 0 ? (
                    <HistoryEmptyState>No scans match the current filters.</HistoryEmptyState>
                ) : (
                    <ol aria-label="Scan timeline" className="mt-5">
                        {timeline.map((entry, index) => (
                            <TimelineItem
                                key={entry.kind === 'run' ? entry.key : entry.scan.id}
                                marker={markerFor(entry)}
                                first={index === 0}
                                last={index === timeline.length - 1}
                            >
                                {entry.kind === 'run' ? renderRun(entry) : renderScan(entry.scan)}
                            </TimelineItem>
                        ))}
                    </ol>
                )}
            </div>
        </>
    );
}

export default ScanHistory;
