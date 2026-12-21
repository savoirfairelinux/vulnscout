import type { Package, VulnCounts } from "../handlers/packages";
import { createColumnHelper, Row } from '@tanstack/react-table'
import { lazy, Suspense, useMemo, useState, useRef, useEffect, useCallback } from "react";
import TableGeneric from "../components/TableGeneric";
import FilterOption from "../components/FilterOption";
import { BookOpen, CircleHelp, Keyboard, Search, Shield } from 'lucide-react';
import { useDocUrl } from '../helpers/useDocUrl';
import { extractSupplierName } from '../helpers/pkgId';
import { formatSourceName, getOriginalSourceName } from '../helpers/sourceNames';
import type { Vulnerability } from '../handlers/vulnerabilities';
import Vulnerabilities from '../handlers/vulnerabilities';
import MessageBanner from '../components/MessageBanner';
import { PackagesSearchField, PackagesSeverityBar } from '../components/PackagesTableParts';
import type { SeverityBreakdown } from '../components/PackagesTableParts';
import { Badge } from '../components/HistoryWidgets';
import { iconButtonClass } from '../helpers/overviewStyles';
import { useLocalStorageState } from '../handlers/localStorage';
import useDismissablePopover from '../hooks/useDismissablePopover';
import PopoverSurface from '../components/PopoverSurface';
import type { AgentViewContext } from '../types/agent';
import { filterCompilerDocuments, listCompilerMetadata, listDependencyCounts } from '../handlers/dependencies';
import type { CompilerDocument, DependencyCounts } from '../handlers/dependencies';
import SourceRevision from '../components/SourceRevision';
import { releaseVersion, versionEvidenceTitle } from '../helpers/packageVersions';

const DependencyModal = lazy(() => import('../components/DependencyModal'));
const SourceFileModal = lazy(() => import('../components/SourceFileModal'));
const CompilerMetadataModal = lazy(() => import('../components/CompilerMetadataModal'));

type PackageRow = Package & {
    versionMetadataSearch: string;
    dependencyCount?: { in: number; out: number };
    dependenciesUnrecorded?: boolean;
    hasCompilerMetadata?: boolean;
};

type Props = {
    packages: Package[];
    vulnerabilities?: Vulnerability[];
    onShowVulns?: (packageId: string, matchCondition?: string, packageVariantIds?: string[]) => void;
    variantId?: string;
    projectId?: string;
    variantIds?: string[];
    compareVariantId?: string;
    operation?: string;
    dataRevision?: number;
    includeOutdated?: boolean;
    preferenceScopeKey?: string;
    onAgentContextChange?: (context: AgentViewContext) => void;
};

const addVulnCounts = (counts: VulnCounts, ignore: string[]) => {
    return Object.keys(counts).reduce((acc, key) => {
        if (!ignore.includes(key)) {
            acc += counts[key]
        }
        return acc
    }, 0)
}

const sortVunerabilitiesFn = (rowA: Row<Package>, rowB: Row<Package>, ignore: string[]) => {
    const vulnsA = addVulnCounts(rowA.original.vulnerabilities, ignore)
    const vulnsB = addVulnCounts(rowB.original.vulnerabilities, ignore)
    return vulnsA - vulnsB
}

const fuseKeys = ['id', 'name', 'version', 'cpe', 'purl', 'versionMetadataSearch']
const emptyVulnerabilities: Vulnerability[] = [];

const focusRing = 'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800';
const cellButtonClass = `inline-flex h-8 items-center justify-center whitespace-nowrap rounded-lg border px-3 text-[13px] font-medium transition-colors ${focusRing}`;
const mutedCell = 'text-neutral-400';
const dash = <span className="text-neutral-500">—</span>;

const emptyBreakdown = (): SeverityBreakdown => ({ critical: 0, high: 0, medium: 0, low: 0, unknown: 0 });
const severityKey = (severity: string | undefined): keyof SeverityBreakdown => {
    const key = (severity ?? '').toLowerCase();
    return key === 'critical' || key === 'high' || key === 'medium' || key === 'low' ? key : 'unknown';
};

function TablePackages({ packages, vulnerabilities = emptyVulnerabilities, onShowVulns, includeOutdated = false,
    preferenceScopeKey = 'unscoped', onAgentContextChange, variantId, projectId, variantIds,
    compareVariantId, operation, dataRevision }: Readonly<Props>) {
    const docUrl = useDocUrl("interactive-mode.html#sbom-table");
    const preferenceKey = `vulnscout.tables.packages.${encodeURIComponent(preferenceScopeKey)}`;
    const [search, setSearch] = useLocalStorageState(`${preferenceKey}.search`, '');
    const [agentPackageIds, setAgentPackageIds] = useState<string[]>([]);
    const updateAgentPackages = useCallback((rows: Package[]) => {
        const ids = rows.map(pkg => pkg.id);
        setAgentPackageIds(previous => previous.length === ids.length
            && previous.every((id, index) => id === ids[index]) ? previous : ids);
    }, []);
    useEffect(() => {
        onAgentContextChange?.({ visiblePackageIds: agentPackageIds, search });
    }, [agentPackageIds, search, onAgentContextChange]);
    const [draftSearch, setDraftSearch] = useLocalStorageState(`${preferenceKey}.draftSearch`, '');
    const [selectedSources, setSelectedSources] = useLocalStorageState<string[]>(`${preferenceKey}.sources`, []);
    const [selectedSbomDocs, setSelectedSbomDocs] = useLocalStorageState<string[]>(`${preferenceKey}.sbomDocuments`, []);
    const [selectedSuppliers, setSelectedSuppliers] = useLocalStorageState<string[]>(`${preferenceKey}.suppliers`, []);
    const [matchCondition, setMatchCondition] = useLocalStorageState(`${preferenceKey}.matchCondition`, '');
    const [appliedMatchCondition, setAppliedMatchCondition] = useLocalStorageState(`${preferenceKey}.appliedMatchCondition`, '');
    const [matchingVulnerabilityIds, setMatchingVulnerabilityIds] = useState<string[] | null>(null);
    const [matchConditionError, setMatchConditionError] = useState('');
    const [showShortcutHelper, setShowShortcutHelper] = useState(false);
    const [showSearchHelper, setShowSearchHelper] = useState(false);
    const [showMatchConditionHelper, setShowMatchConditionHelper] = useState(false);
    const [dependencyCounts, setDependencyCounts] = useState<DependencyCounts | null>(null);
    const [dependencyError, setDependencyError] = useState(false);
    const [selectedDependencyPackage, setSelectedDependencyPackage] = useState<string | null>(null);
    const [selectedSourcePackage, setSelectedSourcePackage] = useState<string | null>(null);
    const [compilerDocuments, setCompilerDocuments] = useState<CompilerDocument[] | null>(null);
    const [compilerError, setCompilerError] = useState(false);
    const [compilerRetry, setCompilerRetry] = useState(0);
    const [selectedCompilerPackage, setSelectedCompilerPackage] = useState<string | null>(null);
    const tableRef = useRef<HTMLDivElement>(null); // ref to table container to allow adjustment of filter box height
    const searchInputRef = useRef<HTMLInputElement>(null);
    const shortcutButtonRef = useRef<HTMLButtonElement>(null);
    const shortcutDropdownRef = useRef<HTMLDivElement>(null);
    const searchHelperButtonRef = useRef<HTMLButtonElement>(null);
    const searchHelperDropdownRef = useRef<HTMLDivElement>(null);
    const matchConditionHelperButtonRef = useRef<HTMLButtonElement>(null);
    const matchConditionHelperDropdownRef = useRef<HTMLDivElement>(null);

    const keyboardShortcuts = [
        { key: '/', description: 'Focus search bar' },
        { key: '↑ / ↓', description: 'Navigate focused table row' },
        { key: 'Home / End', description: 'Navigate to first/last table row' },
    ];

    const searchSyntaxHelp = [
        { syntax: 'term', description: 'Match rows containing term' },
        { syntax: 'term1 term2', description: 'AND: both terms must match' },
        { syntax: 'term1 | term2', description: 'OR: either term matches' },
        { syntax: '-term', description: 'NOT: exclude rows with term' },
        { syntax: 'only:text', description: 'Show only packages whose name contains text (e.g. only:native)' },
    ];

    const applySearch = () => setSearch(draftSearch.trim());

    useEffect(() => {
        const handleKeyPress = (event: KeyboardEvent) => {
            // Only trigger if not typing in an input/textarea
            if (event.target instanceof HTMLInputElement ||
                event.target instanceof HTMLTextAreaElement) {
                return;
            }

            // Bind "/" to focus search input
            if (event.key === "/") {
                event.preventDefault();
                searchInputRef.current?.focus();
            }
        };

        document.addEventListener('keydown', handleKeyPress);
        return () => document.removeEventListener('keydown', handleKeyPress);
    }, []);

    useDismissablePopover(showShortcutHelper, [shortcutButtonRef, shortcutDropdownRef], () => setShowShortcutHelper(false));
    useDismissablePopover(showSearchHelper, [searchHelperButtonRef, searchHelperDropdownRef], () => setShowSearchHelper(false));
    useDismissablePopover(showMatchConditionHelper, [matchConditionHelperButtonRef, matchConditionHelperDropdownRef], () => setShowMatchConditionHelper(false));

    const sources_list = useMemo(() => packages.reduce((acc: string[], pkg) => {
        for (const source of pkg.source) {
            if (source != '' && !acc.includes(source))
                acc.push(source)
        }
        return acc;
    }, []), [packages])

    const sources_display_list = useMemo(
        () => sources_list.map(formatSourceName),
        [sources_list]
    );

    const hasSupplierInfo = useMemo(() => packages.some(pkg => !!pkg.supplier), [packages]);

    const defaultVisibleColumns = useMemo(() => {
        const cols = ['Name', 'Release version', 'Source revision', 'Recorded Files', 'Dependency', 'Vulnerabilities', 'Variants', 'Sources'];
        if (hasSupplierInfo) cols.splice(cols.indexOf('Vulnerabilities'), 0, 'Supplier');
        return cols;
    }, [hasSupplierInfo]);

    const [visibleColumns, setVisibleColumns] = useLocalStorageState<string[]>(`${preferenceKey}.visibleColumns`, defaultVisibleColumns);
    const [revisionColumnDefaulted, setRevisionColumnDefaulted] = useLocalStorageState(`${preferenceKey}.revisionColumnDefaulted`, false);
    useEffect(() => {
        if (revisionColumnDefaulted) return;
        setRevisionColumnDefaulted(true);
        setVisibleColumns(columns => {
            const renamed = columns.map(column => column === 'Version' ? 'Release version' : column);
            return renamed.includes('Source revision') ? renamed : [...renamed, 'Source revision'];
        });
    }, [revisionColumnDefaulted, setRevisionColumnDefaulted, setVisibleColumns]);
    const [dependencyColumnDefaulted, setDependencyColumnDefaulted] = useLocalStorageState(`${preferenceKey}.dependencyColumnDefaulted`, false);
    // Column choices saved before the Dependency column existed still get it once.
    useEffect(() => {
        if (dependencyColumnDefaulted) return;
        setDependencyColumnDefaulted(true);
        setVisibleColumns(columns => columns.includes('Dependency') ? columns : [...columns, 'Dependency']);
    }, [dependencyColumnDefaulted, setDependencyColumnDefaulted, setVisibleColumns]);
    const [sourceFilesColumnDefaulted, setSourceFilesColumnDefaulted] = useLocalStorageState(`${preferenceKey}.sourceFilesColumnDefaulted`, false);
    useEffect(() => {
        if (!sourceFilesColumnDefaulted) setSourceFilesColumnDefaulted(true);
        setVisibleColumns(columns => {
            const renamed = columns.includes('Source Files')
                ? columns.map(column => column === 'Source Files' ? 'Recorded Files' : column) : columns;
            return sourceFilesColumnDefaulted || renamed.includes('Recorded Files')
                ? renamed : [...renamed, 'Recorded Files'];
        });
    }, [sourceFilesColumnDefaulted, setSourceFilesColumnDefaulted, setVisibleColumns]);
    const variantIdsKey = variantIds?.join(',');
    const showDependencyColumn = visibleColumns.includes('Dependency');
    const showCompilerColumn = visibleColumns.includes('Compiler Flags');
    useEffect(() => {
        if (!showCompilerColumn) return;
        let cancelled = false;
        setCompilerDocuments(null);
        setCompilerError(false);
        listCompilerMetadata(true, variantId, projectId, variantIdsKey?.split(','), compareVariantId, operation)
            .then(documents => { if (!cancelled) setCompilerDocuments(documents); })
            .catch(() => { if (!cancelled) setCompilerError(true); });
        return () => { cancelled = true; };
    }, [showCompilerColumn, variantId, projectId, variantIdsKey, compareVariantId, operation, dataRevision, compilerRetry]);
    const compilerPackages = useMemo(() => new Set(
        filterCompilerDocuments(compilerDocuments ?? [], selectedSources, selectedSbomDocs)
            .flatMap(document => document.package_ids)
    ), [compilerDocuments, selectedSources, selectedSbomDocs]);
    useEffect(() => {
        if (!showDependencyColumn) return;
        let cancelled = false;
        setDependencyCounts(null);
        setDependencyError(false);
        listDependencyCounts(variantId, projectId, variantIdsKey?.split(','), compareVariantId, operation)
            .then(counts => { if (!cancelled) setDependencyCounts(counts); })
            .catch(() => { if (!cancelled) setDependencyError(true); });
        return () => { cancelled = true; };
    }, [showDependencyColumn, variantId, projectId, variantIdsKey, compareVariantId, operation, dataRevision]);

    const matchedFindingCount = useMemo(() => {
        const counts = new Map<string, number>();
        const matchingIds = new Set(matchingVulnerabilityIds ?? []);
        vulnerabilities
            .filter(vulnerability => matchingIds.has(vulnerability.id))
            .forEach(vulnerability => {
                (includeOutdated ? vulnerability.packages : vulnerability.packages_current).forEach(packageId => {
                    counts.set(packageId, (counts.get(packageId) ?? 0) + 1);
                });
            });
        return (pkg: Package) => pkg.inventoryVariantIds
            ? (pkg.findingVulnerabilityIds ?? []).filter(id => matchingIds.has(id)).length
            : counts.get(pkg.id) ?? 0;
    }, [matchingVulnerabilityIds, vulnerabilities, includeOutdated]);

    // Same package-to-vulnerability links the package handler uses for its counts, split by severity.
    const severityBreakdown = useMemo(() => {
        const byId = new Map(vulnerabilities.map(vulnerability => [vulnerability.id, vulnerability]));
        const perPackage = new Map<string, SeverityBreakdown>();
        vulnerabilities.forEach(vulnerability => {
            const key = severityKey(vulnerability.severity?.severity);
            (includeOutdated ? vulnerability.packages : vulnerability.packages_current).forEach(packageId => {
                const breakdown = perPackage.get(packageId) ?? emptyBreakdown();
                breakdown[key] += 1;
                perPackage.set(packageId, breakdown);
            });
        });
        return (pkg: Package): SeverityBreakdown => {
            let breakdown = emptyBreakdown();
            if (pkg.inventoryVariantIds || pkg.outdated) {
                (pkg.findingVulnerabilityIds ?? []).forEach(id => {
                    const vulnerability = byId.get(id);
                    if (vulnerability) breakdown[severityKey(vulnerability.severity?.severity)] += 1;
                });
            } else {
                breakdown = { ...(perPackage.get(pkg.id) ?? breakdown) };
            }
            const total = addVulnCounts(pkg.vulnerabilities, []);
            const known = Object.values(breakdown).reduce((sum, count) => sum + count, 0);
            // Findings missing from the loaded vulnerability list are counted as unknown severity.
            if (known < total) breakdown.unknown += total - known;
            return breakdown;
        };
    }, [vulnerabilities, includeOutdated]);
    const maxVulnerabilityCount = useMemo(
        () => packages.reduce((max, pkg) => Math.max(max, addVulnCounts(pkg.vulnerabilities, [])), 0),
        [packages]
    );

    const sbom_docs_list = useMemo(() => packages.reduce((acc: string[], pkg) => {
        for (const doc of pkg.sbom_documents) {
            if (doc !== '' && !acc.includes(doc))
                acc.push(doc);
        }
        return acc.sort();
    }, []), [packages])

    const suppliers_list = useMemo(() => packages.reduce((acc: string[], pkg) => {
        const name = extractSupplierName(pkg.supplier);
        if (name !== '' && !acc.includes(name))
            acc.push(name);
        return acc.sort();
    }, []), [packages])

    // Matched IDs are a snapshot of a server-side evaluation; drop them whenever
    // the vulnerability data changes so the filter never shows stale results.
    useEffect(() => {
        let cancelled = false;
        setMatchConditionError('');
        if (!appliedMatchCondition) {
            setMatchingVulnerabilityIds(null);
            return;
        }
        Vulnerabilities.matchCondition(appliedMatchCondition, vulnerabilities)
            .then(ids => { if (!cancelled) setMatchingVulnerabilityIds(ids); })
            .catch(error => {
                if (cancelled) return;
                setMatchingVulnerabilityIds(null);
                setMatchConditionError(error instanceof Error ? error.message : 'Unable to evaluate match condition');
            });
        return () => { cancelled = true; };
    }, [appliedMatchCondition, vulnerabilities]);

    const applyMatchCondition = () => {
        const condition = matchCondition.trim();
        setMatchConditionError('');
        setAppliedMatchCondition(condition);
    };

    const resetFilters = () => {
        setSearch('');
        setDraftSearch('');
        setSelectedSources([]);
        setSelectedSbomDocs([]);
        setSelectedSuppliers([]);
        setMatchCondition('');
        setAppliedMatchCondition('');
        setMatchingVulnerabilityIds(null);
        setMatchConditionError('');
        setVisibleColumns(defaultVisibleColumns);
    }

    const columnDisplayNames = useMemo(() => ({
        'name': 'Name',
        'version': 'Release version',
        'source_revision': 'Source revision',
        'dependencies': 'Dependency',
        'source_files': 'Recorded Files',
        'compiler_flags': 'Compiler Flags',
        'cpe': 'CPE',
        'purl': 'PURL',
        'supplier': 'Supplier',
        'vulnerabilities': 'Vulnerabilities',
        'variants': 'Variants',
        'source': 'Sources',
        'actions': 'Actions',
    }), []);

    const allColumns = useMemo(() => {
        const columnHelper = createColumnHelper<PackageRow>()
        return [
            columnHelper.accessor('name', {
                id: 'name',
                header: 'Name',
                cell: info => (
                    <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="break-all font-semibold text-neutral-50">{info.getValue()}</span>
                        {(info.row.original.component_types ?? []).filter(type => type !== 'normal').map(type => (
                            <span key={type} className="text-[12px] text-cyan-300"
                                title={type === 'built'
                                    ? 'Explicit build provenance links this component to a compiled target in the selected SBOMs; this does not prove inclusion in the final firmware.'
                                    : 'Source/upstream component without a proven compiled target in the selected SBOMs.'}>
                                {type === 'built' ? 'Built component' : 'Workspace component'}
                            </span>
                        ))}
                        {info.row.original.outdated && <Badge tone="amber" className="rounded-full bg-amber-500/15 px-2 text-[12px] text-amber-300">Outdated</Badge>}
                    </div>
                ),
                size: 198
            }),
            columnHelper.accessor(row => releaseVersion(row) ?? '', {
                id: 'version',
                header: 'Release version',
                cell: info => <div className="min-w-0 break-all font-mono text-[13px] text-neutral-200"
                    title={versionEvidenceTitle(info.row.original)}>
                    {info.row.original.version_conflict
                        ? <span className="font-sans text-[14px] text-amber-300">Conflicting metadata</span>
                        : info.getValue() || dash}
                </div>,
                size: 110
            }),
            columnHelper.accessor(row => row.source_revision ?? '', {
                id: 'source_revision',
                header: 'Source revision',
                cell: info => <div className="min-w-0 text-[13px] text-neutral-300">
                    <SourceRevision key={info.row.original.id} {...info.row.original} />
                </div>,
                size: 120
            }),
            columnHelper.accessor(row => row.source_file_count ?? -1, {
                id: 'source_files',
                header: 'Recorded Files',
                HintText: <p>
                    File records associated with this component in the imported SBOMs.
                    May include source code, patches, licenses, configuration files, and SPDX 2 binaries/outputs;
                    not necessarily a complete source inventory.
                </p>,
                HintAriaLabel: 'Recorded files helper',
                cell: info => {
                    const pkg = info.row.original;
                    if (pkg.outdated) return <div className={mutedCell}>Not in active scan</div>;
                    if (pkg.source_file_count == null) return <div className="text-neutral-500"
                        title="Reimport the original SPDX SBOMs to record file evidence">—</div>;
                    return <button type="button" onClick={() => setSelectedSourcePackage(pkg.id)}
                        aria-label={`View recorded files for ${pkg.name}`}
                        className={`rounded tabular-nums text-sfl-link underline underline-offset-2 hover:text-cyan-200 ${focusRing}`}>
                        {pkg.source_file_count.toLocaleString()}
                    </button>;
                },
                size: 120,
            }),
            columnHelper.accessor(row => (row.dependencyCount?.in ?? 0) + (row.dependencyCount?.out ?? 0), {
                id: 'dependencies',
                header: 'Dependency',
                cell: info => {
                    const counts = info.row.original.dependencyCount;
                    // Dependency data covers active scans only.
                    if (info.row.original.outdated) return <div className={mutedCell}
                        title="Dependencies are only available for packages of active scans">Not in active scan</div>;
                    if (info.row.original.dependenciesUnrecorded) return <div className={mutedCell}
                        title="Its SBOM was imported before dependency support; import it again to record relationships">Not recorded</div>;
                    const countTitle = "Deps: direct dependencies of this package. Req by: packages that directly depend on this package.";
                    if (dependencyError) return <div className={mutedCell} title={countTitle}>Unavailable</div>;
                    if (!counts) return <div className={mutedCell} title={countTitle}>Loading…</div>;
                    // The counts stay available as the tooltip (and accessible description) of the cell.
                    const countText = `Deps: ${counts.in} / Req by: ${counts.out}`;
                    if (counts.in === 0 && counts.out === 0) {
                        return <div className={mutedCell} title={`${countText}. ${countTitle}`}>None</div>;
                    }
                    return <button type="button"
                        className={`${cellButtonClass} border-white/20 text-neutral-100 hover:bg-white/10`}
                        // Keep virtualized row focus management from taking focus off this action.
                        onFocus={event => event.stopPropagation()}
                        onClick={() => setSelectedDependencyPackage(info.row.original.id)}
                        title={`${countText}. ${countTitle}`}
                        aria-label={`Explore dependencies for ${info.row.original.name}`}>
                        Explore
                    </button>;
                },
                sortDescFirst: true,
                size: 105,
            }),
            columnHelper.accessor(row => row.hasCompilerMetadata ? 1 : 0, {
                id: 'compiler_flags',
                header: 'Compiler Flags',
                cell: info => {
                    if (info.row.original.outdated) return <div className="px-4 text-neutral-500"
                        title="Compiler metadata is only available for active scans">—</div>;
                    if (compilerError) return <button type="button" className="w-full p-4 text-left text-amber-300 hover:bg-white/5"
                        title="Unable to load compiler flags and defines. Click to retry."
                        onClick={() => setCompilerRetry(value => value + 1)}>Retry</button>;
                    if (!compilerDocuments) return <div role="status" className="px-4 text-neutral-400">Loading...</div>;
                    if (!info.getValue()) return <div className="px-4 text-neutral-500"
                        title="No compiler flags or defines recorded for the selected scope">—</div>;
                    return <button type="button" className={`w-full h-full p-4 text-left text-sfl-link underline underline-offset-2 hover:bg-white/5 ${focusRing}`}
                        title="Compiler flags and defines"
                        aria-label={`View compiler flags and defines for ${info.row.original.name}`}
                        onClick={() => setSelectedCompilerPackage(info.row.original.id)}>View</button>;
                },
                sortDescFirst: true,
                size: 140,
            }),
            columnHelper.accessor('cpe', {
                id: 'cpe',
                header: 'CPE',
                HintText: <>
                    <h3 className="font-bold text-white mb-2">CPE</h3>
                    <div className="space-y-1 text-gray-100">
                        <p>Lists the Common Platform Enumeration identifiers associated with this package.</p>
                        <p>CPE identifiers are used to match packages with vulnerability records.</p>
                    </div>
                </>,
                HintAriaLabel: 'Package CPE helper',
                cell: info => {
                    const cpeList = info.getValue();
                    if (!cpeList || cpeList.length === 0) return dash;
                    return (
                        <div className="flex flex-col gap-1 min-w-0 w-full">
                            {cpeList.map((c: string, i: number) => (
                                <span key={i} title={c} className="block max-w-full truncate font-mono text-[12px] text-neutral-200">{c}</span>
                            ))}
                        </div>
                    );
                },
                enableSorting: false,
                size: 200
            }),
            columnHelper.accessor('purl', {
                id: 'purl',
                header: 'PURL',
                HintText: <>
                    <h3 className="font-bold text-white mb-2">PURL</h3>
                    <div className="space-y-1 text-gray-100">
                        <p>Lists the Package URL identifiers associated with this package.</p>
                        <p>PURLs identify packages across package managers and ecosystems.</p>
                    </div>
                </>,
                HintAriaLabel: 'Package PURL helper',
                cell: info => {
                    const purls = info.getValue();
                    if (!purls || purls.length === 0) return dash;
                    return (
                        <div className="flex flex-col gap-1 min-w-0 w-full">
                            {purls.map((p: string, i: number) => (
                                <span key={i} title={p} className="block max-w-full truncate font-mono text-[12px] text-neutral-200">{p}</span>
                            ))}
                        </div>
                    );
                },
                enableSorting: false,
                size: 200
            }),
            columnHelper.accessor('supplier', {
                id: 'supplier',
                header: 'Supplier',
                HintText: <>
                    <h3 className="font-bold text-white mb-2">Supplier</h3>
                    <div className="space-y-1 text-gray-100">
                        <p>Shows the organization or person that supplied this package.</p>
                        <p>Supplier information comes from the SBOM package metadata.</p>
                    </div>
                </>,
                HintAriaLabel: 'Package Supplier helper',
                cell: info => {
                    const supplier = info.getValue();
                    if (!supplier) return dash;
                    return (
                        <div className="min-w-0 text-neutral-200" title={supplier}>
                            {extractSupplierName(supplier)}
                        </div>
                    );
                },
                size: 200,
            }),
            columnHelper.accessor(
            row => row.vulnerabilities,
            {
                id: 'vulnerabilities',
                header: 'Vulnerabilities',
                cell: info => {
                const value = info.getValue();
                const matchedCount = matchedFindingCount(info.row.original);
                const total = addVulnCounts(value, []);
                if (matchingVulnerabilityIds !== null) return (
                    <span
                        className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-[13px] font-semibold text-amber-300"
                        title={`${matchedCount ?? 0} vulnerabilities match this condition`}
                        aria-label={`${matchedCount ?? 0} vulnerabilities match this condition`}
                    >
                        <span aria-hidden="true" className="font-mono italic">ƒ</span>
                        {matchedCount ?? 0}
                    </span>
                );
                if (total === 0) return <span className={mutedCell}>None</span>;
                return (
                    <div className="flex items-center gap-3">
                        <span className="min-w-[1.75rem] font-semibold tabular-nums text-neutral-50">{total}</span>
                        <PackagesSeverityBar breakdown={severityBreakdown(info.row.original)} count={total} scaleMax={maxVulnerabilityCount} />
                    </div>
                );
                },
                sortingFn: (a, b) => sortVunerabilitiesFn(a, b, []),
                size: 135
            }
            ),
            columnHelper.accessor('variants', {
                id: 'variants',
                header: 'Variants',
                cell: info => info.getValue().length
                    ? <div className="min-w-0 text-neutral-200 [overflow-wrap:anywhere]">{info.getValue().join(', ')}</div>
                    : dash,
                enableSorting: false,
                size: 122
            }),
            columnHelper.accessor('source', {
                id: 'source',
                header: 'Sources',
                HintText: <>
                    <h3 className="font-bold text-white mb-2">Sources</h3>
                    <div className="space-y-1 text-gray-100">
                        <p>Lists the SBOM sources that reported this package.</p>
                        <p>Use this information to trace where package information originated.</p>
                    </div>
                </>,
                HintAriaLabel: 'Package Sources helper',
                cell: info => info.getValue()?.length ? (
                    <div className="flex min-w-0 flex-wrap gap-1.5">
                        {info.getValue().map(source => (
                            <span key={source} className="whitespace-nowrap rounded-md bg-white/10 px-2 py-0.5 text-[12px] font-medium text-neutral-200">
                                {formatSourceName(source)}
                            </span>
                        ))}
                    </div>
                ) : dash,
                enableSorting: false,
                size: 230
            }),
            columnHelper.accessor('sbom_documents', {
                header: 'SBOM Source File',
                cell: info => {
                    const docs = info.getValue();
                    if (!docs || docs.length === 0) return dash;
                    return (
                        <div className="flex min-w-0 flex-wrap gap-1.5">
                            {docs.map(doc => (
                                <span key={doc} className="rounded-md bg-white/10 px-2 py-0.5 font-mono text-[12px] text-neutral-200">
                                    {doc}
                                </span>
                            ))}
                        </div>
                    );
                },
                enableSorting: false,
                size: 220,
            }),
            columnHelper.accessor(row => row, {
                id: 'actions',
                header: 'Actions',
                HintText: <>
                    <h3 className="font-bold text-white mb-2">Actions</h3>
                    <div className="space-y-1 text-gray-100">
                        <p>Show Vulnerabilities adds a filter for this package.</p>
                        <p>It then redirects you to the Vulnerabilities tab to display the matching vulnerabilities.</p>
                    </div>
                </>,
                HintAriaLabel: 'Package Actions helper',
                cell: info => {
                    const hasVulnerabilities = addVulnCounts(info.getValue().vulnerabilities, []) > 0;
                    return (
                        <button
                            type="button"
                            className={`${cellButtonClass} max-sm:px-2 ${hasVulnerabilities
                                ? 'border-white/20 text-neutral-100 hover:bg-white/10'
                                : 'border-white/10 text-neutral-400 hover:bg-white/5'}`}
                            title="Show Vulnerabilities"
                            aria-label="Show Vulnerabilities"
                            onClick={() => {
                                const { id, inventoryVariantIds } = info.getValue();
                                onShowVulns?.(id, matchConditionError ? undefined : appliedMatchCondition || undefined, inventoryVariantIds);
                            }}
                            >
                            <Shield aria-hidden="true" size={16} className="sm:hidden" />
                            <span className="max-sm:sr-only">Show Vulnerabilities</span>
                        </button>
                    );
                },
                enableSorting: false,
                size: 175,
                compactSize: 48
            })
        ]
    }, [onShowVulns, appliedMatchCondition, matchConditionError, matchingVulnerabilityIds, matchedFindingCount, dependencyError, compilerError, compilerDocuments, severityBreakdown, maxVulnerabilityCount]);

    const columns = useMemo(() => {
        return allColumns.filter(col => {
            const colId = col.id as string;
            if (colId === 'actions') return true;
            const displayName = columnDisplayNames[colId as keyof typeof columnDisplayNames];
            return displayName && visibleColumns.includes(displayName);
        });
    }, [allColumns, visibleColumns, columnDisplayNames]);

    const filteredPackages = useMemo(() => {
        return packages.filter((el) => {
            if (matchingVulnerabilityIds !== null && matchedFindingCount(el) === 0) return false;
            if (selectedSources.length && !selectedSources.some(src => el.source.includes(src))) {
                return false;
            }
            if (selectedSbomDocs.length && !selectedSbomDocs.some(doc => el.sbom_documents.includes(doc))) {
                return false;
            }
            if (selectedSuppliers.length && !selectedSuppliers.includes(extractSupplierName(el.supplier))) {
                return false;
            }
            return true;
        });
    }, [packages, matchingVulnerabilityIds, matchedFindingCount, selectedSources, selectedSbomDocs, selectedSuppliers]);

    // Counts live in the row data so an active sort re-runs when they arrive.
    const tableRows = useMemo<PackageRow[]>(() => {
        const unrecorded = new Set(dependencyCounts?.unrecorded);
        return filteredPackages.map(pkg => {
            const row = { ...pkg, hasCompilerMetadata: !pkg.outdated && compilerPackages.has(pkg.id), versionMetadataSearch:
                `${pkg.id} ${pkg.source_revision ?? ''} ${versionEvidenceTitle(pkg)}` };
            if (!showDependencyColumn || !dependencyCounts || pkg.outdated) return row;
            const counts = dependencyCounts.counts[pkg.id];
            if (!counts && unrecorded.has(pkg.id)) return { ...row, dependenciesUnrecorded: true };
            return { ...row, dependencyCount: counts ?? { in: 0, out: 0 } };
        });
    }, [filteredPackages, showDependencyColumn, dependencyCounts, compilerPackages]);

    return (<>
        {selectedSourcePackage && <Suspense fallback={<div role="status">Loading recorded files...</div>}>
            <SourceFileModal variantId={variantId} projectId={projectId} variantIds={variantIds}
                compareVariantId={compareVariantId} operation={operation} dataRevision={dataRevision}
                packageId={selectedSourcePackage} onClose={() => setSelectedSourcePackage(null)} />
        </Suspense>}
        {selectedCompilerPackage && <Suspense fallback={<div role="status">Loading compiler flags and defines...</div>}>
            <CompilerMetadataModal variantId={variantId} projectId={projectId} variantIds={variantIds}
                compareVariantId={compareVariantId} operation={operation} dataRevision={dataRevision}
                packageId={selectedCompilerPackage} sources={selectedSources} sbomDocuments={selectedSbomDocs}
                onClose={() => setSelectedCompilerPackage(null)} />
        </Suspense>}
        {selectedDependencyPackage && <Suspense fallback={<div role="status">Loading dependency explorer…</div>}>
            <DependencyModal variantId={variantId} projectId={projectId} variantIds={variantIds}
                compareVariantId={compareVariantId} operation={operation} dataRevision={dataRevision}
                packageId={selectedDependencyPackage} onClose={() => setSelectedDependencyPackage(null)} />
        </Suspense>}
        {matchConditionError && (
            <MessageBanner
                type="error"
                message={matchConditionError}
                isVisible={true}
                onClose={() => setMatchConditionError('')}
            />
        )}
        <h1 className="sr-only">SBOM</h1>
        <div className="mb-4 flex w-full flex-wrap items-center gap-2 text-neutral-100">
            <PackagesSearchField
                id="package-search"
                ref={searchInputRef}
                value={draftSearch}
                onChange={setDraftSearch}
                onSearch={applySearch}
                label="Search"
                placeholder="Search…"
                hint="Search by package name, version, ..."
                ariaLabel="Search packages"
                icon={<Search aria-hidden="true" size={16} />}
                className="w-[300px]"
            />

            <div className="relative">
                <button
                    ref={searchHelperButtonRef}
                    aria-label="search syntax helper"
                    aria-expanded={showSearchHelper}
                    title="View search syntax"
                    type="button"
                    className={iconButtonClass}
                    onClick={() => setShowSearchHelper(!showSearchHelper)}
                >
                    <CircleHelp aria-hidden="true" size={18} />
                </button>
                {showSearchHelper && (
                    <PopoverSurface
                        ref={searchHelperDropdownRef}
                        className="left-0 right-auto w-[400px]"
                    >
                        <h3 className="font-bold text-white mb-3">Search Syntax</h3>
                        <div className="space-y-2">
                            {searchSyntaxHelp.map((item, index) => (
                                <div key={index} className="flex justify-between gap-4">
                                    <code className="text-cyan-300 min-w-[100px]">{item.syntax}</code>
                                    <span className="text-gray-100">{item.description}</span>
                                </div>
                            ))}
                        </div>
                    </PopoverSurface>
                )}
            </div>

            <PackagesSearchField
                id="sbom-match-condition"
                value={matchCondition}
                onChange={setMatchCondition}
                onSearch={applyMatchCondition}
                label="Match condition"
                inputType="text"
                placeholder="cvss >= 7 and pending"
                ariaLabel="Search match condition"
                ariaInvalid={Boolean(matchConditionError)}
                icon={<span aria-hidden="true" className="font-mono text-[15px] italic text-cyan-400">ƒ</span>}
                mono
                className="w-[252px]"
            />
            <div className="relative">
                <button
                    ref={matchConditionHelperButtonRef}
                    aria-label="match condition help"
                    aria-expanded={showMatchConditionHelper}
                    aria-controls="match-condition-help"
                    title="View match condition help"
                    type="button"
                    className={iconButtonClass}
                    onClick={() => setShowMatchConditionHelper(!showMatchConditionHelper)}
                >
                    <CircleHelp aria-hidden="true" size={18} />
                </button>
                {showMatchConditionHelper && (
                    <PopoverSurface
                        id="match-condition-help"
                        ref={matchConditionHelperDropdownRef}
                        className="w-[360px]"
                    >
                        <h3 className="font-bold text-white mb-2">Match condition</h3>
                        <div className="space-y-2 text-gray-100">
                            <p>Filter packages by vulnerability facts. Press Enter to apply the condition.</p>
                            <p><code className="text-cyan-300">field operator value</code> with <code className="text-cyan-300">==</code>, <code className="text-cyan-300">!=</code>, <code className="text-cyan-300">&lt;</code>, <code className="text-cyan-300">&gt;</code>, <code className="text-cyan-300">&lt;=</code>, or <code className="text-cyan-300">&gt;=</code>. Combine conditions with <code className="text-cyan-300">and</code>, <code className="text-cyan-300">or</code>, <code className="text-cyan-300">not</code>, and parentheses.</p>
                            <p>Facts: <code className="text-cyan-300">cvss</code>, <code className="text-cyan-300">cvss_min</code>, <code className="text-cyan-300">epss</code>, <code className="text-cyan-300">effort</code>, <code className="text-cyan-300">effort_min</code>, <code className="text-cyan-300">effort_max</code>, <code className="text-cyan-300">known_exploitable</code>, <code className="text-cyan-300">fixed</code>, <code className="text-cyan-300">ignored</code>, <code className="text-cyan-300">affected</code>, <code className="text-cyan-300">pending</code>, and <code className="text-cyan-300">new</code>.</p>
                            <p>Examples: <code className="text-cyan-300">cvss &gt;= 7 and pending</code>; <code className="text-cyan-300">epss &gt;= 10% or fixed</code>.</p>
                        </div>
                    </PopoverSurface>
                )}
            </div>

            <span aria-hidden="true" className="mx-1 h-6 w-px bg-white/15" />

            <FilterOption
                label="Columns"
                options={[
                    'Name',
                    'Release version',
                    'Source revision',
                    'Recorded Files',
                    'Dependency',
                    'Compiler Flags',
                    'CPE',
                    'PURL',
                    'Supplier',
                    'Vulnerabilities',
                    'Variants',
                    'Sources',
                ]}
                selected={visibleColumns}
                setSelected={setVisibleColumns}
                appearance="refreshed"
                activeCount={0}
            />

            {hasSupplierInfo && (
                <FilterOption
                    label="Supplier"
                    options={suppliers_list}
                    selected={selectedSuppliers}
                    setSelected={setSelectedSuppliers}
                    appearance="refreshed"
                />
            )}

            <FilterOption
                label="Source"
                options={sources_display_list}
                selected={selectedSources.map(formatSourceName)}
                setSelected={(displayNames) => setSelectedSources(displayNames.map(getOriginalSourceName))}
                appearance="refreshed"
            />

            <FilterOption
                label="SBOM Source File"
                options={sbom_docs_list}
                selected={selectedSbomDocs}
                setSelected={setSelectedSbomDocs}
                appearance="refreshed"
            />

            <div className="ml-auto flex items-center gap-2 relative">
                <button
                    ref={shortcutButtonRef}
                    aria-label="shortcut helper"
                    aria-expanded={showShortcutHelper}
                    title="View keyboard shortcuts"
                    type="button"
                    className={iconButtonClass}
                    onClick={() => setShowShortcutHelper(!showShortcutHelper)}
                >
                    <Keyboard aria-hidden="true" size={18} />
                </button>
                <a
                    href={docUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    aria-label="documentation"
                    title="Open documentation"
                    className={iconButtonClass}
                >
                    <BookOpen aria-hidden="true" size={18} />
                </a>
                {showShortcutHelper && (
                    <PopoverSurface
                        ref={shortcutDropdownRef}
                        className="w-[400px]"
                    >
                        <h3 className="font-bold text-white mb-3">Keyboard Shortcuts</h3>
                        <div className="space-y-2 text-gray-100">
                            {keyboardShortcuts.map((shortcut, index) => (
                                <div key={index} className="flex justify-between">
                                    <span className="font-semibold text-cyan-300">{shortcut.key}</span>
                                    <span>{shortcut.description}</span>
                                </div>
                            ))}
                        </div>
                    </PopoverSurface>
                )}

                <button
                    type="button"
                    onClick={resetFilters}
                    className={`inline-flex h-9 items-center rounded-[10px] border border-dashed border-white/25 px-3 text-[14px] font-medium text-neutral-100 transition-colors hover:bg-white/10 ${focusRing}`}
                >
                    Reset Filters
                </button>
            </div>
        </div>

        <div ref={tableRef}>
            <TableGeneric persistenceKey={preferenceKey} fuseKeys={fuseKeys} forAllValues={(pkg) => [pkg.name]} search={search} columns={columns} data={tableRows} estimateRowHeight={57} onFilteredDataChange={updateAgentPackages}
                appearance="refreshed" rowNoun="packages" />
        </div>
    </>);
}

export default TablePackages;
