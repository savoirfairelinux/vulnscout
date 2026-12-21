import { useEffect, useId, useMemo, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent } from 'react';
import { ChevronDown, ChevronRight, LoaderCircle, Package, RotateCw, Search } from 'lucide-react';
import { ReactFlow, Background, BaseEdge, Controls, EdgeLabelRenderer, getStraightPath, MarkerType, Position } from '@xyflow/react';
import type { Node, Edge, EdgeProps } from '@xyflow/react';
import dagre from 'dagre';
import '@xyflow/react/dist/style.css';
import type { DependencyDocument, DependencyEdge, DependencyPackage } from '../handlers/dependencies';
import { packageVersionLabel, versionEvidenceTitle } from '../helpers/packageVersions';
import { choicePillClass, segmentClass, segmentGroupClass, selectClass, fieldLabelClass } from '../helpers/overviewStyles';
import { checkClass, linkButtonClass, smallOutlineButtonClass } from '../helpers/dialogStyles';
import { buildDependencyScopes, dependencyLinks, dependencyNeighborhood, dependencyRoots, dependencyTreeRows,
    reachablePackages, TREE_PAGE_SIZE, treePathKey } from '../helpers/dependencyExplorer';
import type { DependencyDirection, DependencyScope, DependencyTreeRow } from '../helpers/dependencyExplorer';

type Props = {
    documents: DependencyDocument[];
    focusedPackageId?: string;
    loading?: boolean;
    error?: string;
    onRetry?: () => void;
};
type Selection = { id: string; variantId: string; path?: string[]; direction?: DependencyDirection };
const buttonClass = smallOutlineButtonClass;
const mutedClass = 'text-neutral-400';
const panelClass = 'rounded-[12px] border border-white/10 bg-zinc-800/70';
const badgeClass = 'shrink-0 rounded-md px-1.5 py-px text-[11px] font-semibold';
const directionLabels = { dependencies: 'Depends on', dependents: 'Required by' } as const;
const directionHelp = {
    dependencies: 'Packages this package needs, directly or transitively.',
    dependents: 'Packages that need this package, directly or transitively.',
} as const;

function PackageLabel({ pkg }: Readonly<{ pkg: DependencyPackage }>) {
    return <span title={versionEvidenceTitle(pkg)} className="min-w-0 break-words [overflow-wrap:anywhere]">{packageVersionLabel(pkg)}</span>;
}

function scopeLabel(scope: string): string {
    return scope ? scope[0].toUpperCase() + scope.slice(1) : 'Unspecified';
}

type ScopeEdge = Edge<{ ariaLabel: string; onInspect: () => void }>;

function DependencyScopeEdge({ id, sourceX, sourceY, targetX, targetY, markerEnd, label, data }: EdgeProps<ScopeEdge>) {
    const [path, labelX, labelY] = getStraightPath({ sourceX, sourceY, targetX, targetY });
    return <>
        <BaseEdge id={id} path={path} markerEnd={markerEnd} interactionWidth={24} />
        <EdgeLabelRenderer>
            <button type="button" className="nodrag nopan absolute max-w-40 whitespace-normal rounded-md border border-white/20 bg-neutral-900 px-2 py-0.5 text-[11px] text-neutral-200 hover:border-sfl-light"
                style={{ transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`, pointerEvents: 'all' }}
                aria-label={data?.ariaLabel} title={data?.ariaLabel} onClick={data?.onInspect}>
                {label}
            </button>
        </EdgeLabelRenderer>
    </>;
}

const edgeTypes = { dependencyScope: DependencyScopeEdge };

function DependencyLinkDetails({ scope, edge, onClose }: Readonly<{
    scope: DependencyScope; edge: DependencyEdge; onClose: () => void;
}>) {
    return <section role="dialog" aria-label="Dependency link details"
        className="mb-4 rounded-[12px] border border-cyan-400/40 bg-cyan-950/20 p-3 text-[13px] text-neutral-200">
        <button type="button" className={`${linkButtonClass} float-right ml-2`} onClick={onClose}>Close link details</button>
        <h3 className="break-all font-mono text-[12px] font-semibold text-neutral-50">{edge.package_id} depends on {edge.dependency_id}</h3>
        <ul>{edge.declarations?.map((declaration, index) => <li key={index} className="my-2 break-all space-y-0.5">
            <p>Relationship: {declaration.relationship_type || 'Unspecified'}</p>
            <p>Lifecycle scope: {scopeLabel(declaration.lifecycle_scope)}</p>
            <p>Source: {declaration.source_name}</p>
            <p>Variant: {scope.name}</p>
        </li>)}</ul>
        <p className="text-[12px] text-neutral-400">This is an SBOM declaration, not proof that a vulnerable function is reachable.</p>
    </section>;
}

function ExplorerTree({ scope, direction, rootId, selected, onSelect }: Readonly<{
    scope: DependencyScope; direction: DependencyDirection; rootId?: string; selected?: Selection;
    onSelect: (selection: Selection) => void;
}>) {
    const roots = useMemo(() => rootId ? [rootId] : dependencyRoots(scope, direction), [scope, direction, rootId]);
    const [expanded, setExpanded] = useState(() => new Set(rootId ? [treePathKey(scope.id, [rootId])] : []));
    const [limits, setLimits] = useState(new Map<string, number>());
    const [budget, setBudget] = useState(500);
    const [activeKey, setActiveKey] = useState('');
    const elements = useRef(new Map<string, HTMLDivElement>());
    const pendingFocus = useRef<number>();
    const links = dependencyLinks(scope, direction);
    const reverse = dependencyLinks(scope, direction === 'dependencies' ? 'dependents' : 'dependencies');
    const { rows, hasMore } = useMemo(() =>
        dependencyTreeRows(scope, roots, direction, expanded, limits, budget), [scope, roots, direction, expanded, limits, budget]);
    const activeExists = rows.some(row => row.key === activeKey);
    const toggle = (key: string) => setExpanded(previous => {
        const next = new Set(previous);
        if (!next.delete(key)) next.add(key);
        return next;
    });
    const loadMore = (row: Extract<DependencyTreeRow, { kind: 'more' }>) => {
        pendingFocus.current = rows.findIndex(item => item.key === row.key);
        setLimits(previous => new Map(previous).set(row.limitKey, row.shown + TREE_PAGE_SIZE));
    };
    useEffect(() => {
        if (pendingFocus.current === undefined) return;
        const row = rows[pendingFocus.current];
        if (row) elements.current.get(row.key)?.focus();
        pendingFocus.current = undefined;
    }, [rows]);
    function handleKey(event: KeyboardEvent<HTMLDivElement>, row: DependencyTreeRow, index: number) {
        const focus = (key?: string) => { if (key) elements.current.get(key)?.focus(); };
        switch (event.key) {
            case 'ArrowDown': focus(rows[Math.min(rows.length - 1, index + 1)]?.key); break;
            case 'ArrowUp': focus(rows[Math.max(0, index - 1)]?.key); break;
            case 'Home': focus(rows[0]?.key); break;
            case 'End': focus(rows[rows.length - 1]?.key); break;
            case 'ArrowRight':
                if (row.kind === 'package' && !row.cycle && links.get(row.id)?.length) {
                    if (!expanded.has(row.key)) toggle(row.key);
                    else focus(rows[index + 1]?.key);
                }
                break;
            case 'ArrowLeft':
                if (expanded.has(row.key)) toggle(row.key);
                else focus(row.parentKey);
                break;
            case 'Enter':
            case ' ':
                if (row.kind === 'more') loadMore(row);
                else onSelect({ id: row.id, variantId: scope.id, path: row.path, direction });
                break;
            default: return;
        }
        event.preventDefault();
    }
    return <section aria-label={`Dependency tree for ${scope.name}`} className="mb-4">
        <div className="sticky top-0 z-10 flex items-center gap-2 border-b border-white/10 bg-zinc-800 px-3 py-2 text-[13px]">
            <span className="h-2 w-2 rounded-full bg-cyan-400" aria-hidden="true" />
            <h3 className="font-semibold text-neutral-50">{scope.name}</h3>
            <span className={mutedClass}>{scope.packages.size} packages</span>
            <button type="button" className={`${linkButtonClass} ml-auto`} onClick={() => setExpanded(new Set())}>Collapse all</button>
        </div>
        <div role="tree" aria-label={`${scope.name}: ${direction === 'dependencies' ? 'Depends on' : 'Required by'}`}>
            {rows.map((row, index) => {
                const pkg = row.kind === 'package' ? scope.packages.get(row.id)! : undefined;
                const childCount = row.kind === 'package' ? links.get(row.id)?.length ?? 0 : 0;
                const expandable = row.kind === 'package' && childCount > 0 && !row.cycle;
                const isSelected = row.kind === 'package' && selected?.id === row.id && selected.variantId === scope.id
                    && (selected.path ? treePathKey(scope.id, selected.path) === row.key : row.depth === 0);
                const label = pkg ? packageVersionLabel(pkg) : `Show more packages (${row.kind === 'more' ? row.shown : 0} shown)`;
                return <div key={row.key} ref={element => { if (element) elements.current.set(row.key, element); else elements.current.delete(row.key); }}
                    role="treeitem" aria-level={row.depth + 1} aria-label={label}
                    aria-expanded={expandable ? expanded.has(row.key) : undefined}
                    aria-selected={row.kind === 'package' ? isSelected : undefined}
                    tabIndex={activeKey === row.key || (!activeExists && index === 0) ? 0 : -1}
                    onFocus={() => setActiveKey(row.key)} onKeyDown={event => handleKey(event, row, index)}
                    onClick={() => { elements.current.get(row.key)?.focus(); if (row.kind === 'more') loadMore(row); else onSelect({ id: row.id, variantId: scope.id, path: row.path, direction }); }}
                    style={{ paddingLeft: 12 + row.depth * 22 }}
                    className={`flex min-h-10 cursor-pointer items-center gap-2 border-b border-white/[0.05] py-2 pr-3 text-[13px] text-neutral-100 outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-sfl-light ${isSelected ? 'bg-cyan-900/60' : 'hover:bg-white/[0.04]'}`}>
                    {row.kind === 'more' ? <span className="font-semibold text-sfl-link">Show {Math.min(TREE_PAGE_SIZE, row.total - row.shown)} more ({row.shown} of {row.total})</span> : <>
                        <button type="button" tabIndex={-1} disabled={!expandable}
                            aria-label={`${expanded.has(row.key) ? 'Collapse' : 'Expand'} ${label}`}
                            className="flex h-6 w-6 shrink-0 items-center justify-center rounded text-neutral-300 hover:bg-white/10 disabled:invisible"
                            onClick={event => { event.stopPropagation(); toggle(row.key); elements.current.get(row.key)?.focus(); }}>
                            {expanded.has(row.key) ? <ChevronDown aria-hidden="true" size={14} /> : <ChevronRight aria-hidden="true" size={14} />}
                        </button>
                        <Package aria-hidden="true" size={15} className="shrink-0 text-cyan-300" />
                        {pkg && <PackageLabel pkg={pkg} />}
                        {row.cycle && <span className={`${badgeClass} bg-amber-500/15 text-amber-300`} title="Already in this path. Expansion stops here to avoid an infinite loop.">Cycle</span>}
                        {!row.cycle && (reverse.get(row.id)?.length ?? 0) > 1 && <span className={`${badgeClass} bg-cyan-500/15 text-cyan-200`} title="This package appears under more than one parent.">Shared</span>}
                        {!childCount && !(reverse.get(row.id)?.length) && <span className={`${badgeClass} bg-white/10 text-neutral-300`}>Unlinked</span>}
                    </>}
                </div>;
            })}
        </div>
        {hasMore && <div className="p-3">
            <p className={`mb-2 text-[12px] ${mutedClass}`}>Showing the first {budget} expanded rows. Collapse a branch or load more to continue.</p>
            <button type="button" className={buttonClass} onClick={() => setBudget(previous => previous + 500)}>Show 500 more tree rows</button>
        </div>}
    </section>;
}

function NeighborhoodGraph({ scope, selection, direction, onSelect, onInspect }: Readonly<{
    scope: DependencyScope; selection: Selection; direction: DependencyDirection; onSelect: (selection: Selection) => void;
    onInspect: (edge: DependencyEdge) => void;
}>) {
    const [depth, setDepth] = useState(1);
    const graph = useMemo(() => {
        const neighborhood = dependencyNeighborhood(scope, selection.id, direction, depth, 120);
        const layout = new dagre.graphlib.Graph();
        layout.setGraph({ rankdir: 'LR', nodesep: 24, ranksep: 80 });
        layout.setDefaultEdgeLabel(() => ({}));
        neighborhood.ids.forEach(id => layout.setNode(id, { width: 220, height: 66 }));
        neighborhood.edges.forEach(edge => layout.setEdge(edge.package_id, edge.dependency_id));
        dagre.layout(layout);
        const nodes: Node[] = neighborhood.ids.map(id => {
            const position = layout.node(id);
            return { id, position: { x: position.x - 110, y: position.y - 33 },
                data: { label: packageVersionLabel(scope.packages.get(id)!) },
                sourcePosition: Position.Right, targetPosition: Position.Left,
                style: { width: 220, minHeight: 66, overflowWrap: 'anywhere', color: '#f5f5f5', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                    fontSize: 12, borderRadius: 10, borderWidth: id === selection.id ? 2 : 1,
                    background: id === selection.id ? '#164e63' : '#27272a', borderColor: id === selection.id ? '#22d3ee' : 'rgba(255,255,255,0.2)' } };
        });
        const edges: ScopeEdge[] = neighborhood.edges.map(edge => ({
            id: JSON.stringify([edge.package_id, edge.dependency_id]), source: edge.package_id, target: edge.dependency_id,
            type: 'dependencyScope',
            label: [...new Set(edge.declarations?.map(declaration => scopeLabel(declaration.lifecycle_scope)))].sort().join(' / '),
            data: { ariaLabel: `Inspect ${edge.package_id} depends on ${edge.dependency_id}`, onInspect: () => onInspect(edge) },
            markerEnd: { type: MarkerType.ArrowClosed, color: '#94a3b8' }, style: { stroke: '#94a3b8' },
        }));
        return { nodes, edges, total: neighborhood.total };
    }, [scope, selection.id, direction, depth, onInspect]);
    return <div className="flex h-full min-h-[420px] flex-col">
        <div className="flex flex-wrap items-center gap-3 border-b border-white/10 p-3 text-[13px] text-neutral-200">
            <span className="font-semibold text-neutral-50">Variant: {scope.name}</span>
            <label className="inline-flex items-center gap-2">Depth <select aria-label="Graph depth" value={depth} onChange={event => setDepth(Number(event.target.value))}
                className={`${selectClass} h-8 w-auto text-[13px]`}>
                {[1, 2, 3].map(value => <option key={value} value={value}>{value} {value === 1 ? 'level' : 'levels'}</option>)}
            </select></label>
            <span className={mutedClass}>Arrows mean “depends on”. Select a node to explore its neighborhood.</span>
            <span className={mutedClass}>{graph.nodes.length} of {graph.total} packages within {depth} {depth === 1 ? 'level' : 'levels'}</span>
        </div>
        {graph.total > graph.nodes.length && <p role="status" className="px-3 py-2 text-[13px] text-amber-300">Diagram limited to 120 packages for readability. Every branch remains available in Tree view.</p>}
        <div className="min-h-[360px] flex-1" aria-label="Dependency diagram">
            <ReactFlow key={`${selection.id}:${direction}:${depth}`} nodes={graph.nodes} edges={graph.edges} edgeTypes={edgeTypes} fitView
                nodesDraggable={false} onlyRenderVisibleElements minZoom={0.05} maxZoom={1.5}
                style={{ '--xy-controls-button-background-color': '#27272a', '--xy-controls-button-background-color-hover': '#3f3f46',
                    '--xy-controls-button-color': '#f5f5f5', '--xy-controls-button-border-color': 'rgba(255,255,255,0.15)' } as CSSProperties}
                onNodeClick={(_, node) => onSelect({ id: node.id, variantId: scope.id })}
                onEdgeClick={(_, edge) => {
                    const link = scope.edges.find(link => edge.id === JSON.stringify([link.package_id, link.dependency_id]));
                    if (link) onInspect(link);
                }}>
                <Background color="rgba(255,255,255,0.12)" /><Controls showInteractive={false} />
            </ReactFlow>
        </div>
    </div>;
}

function PackageDetails({ scope, selection, onExplore, onInspect }: Readonly<{
    scope: DependencyScope; selection: Selection; onExplore: (id: string, variantId: string, direction: DependencyDirection) => void;
    onInspect: (edge: DependencyEdge) => void;
}>) {
    const { id } = selection;
    const pkg = scope.packages.get(id)!;
    const counts = useMemo(() => (['dependencies', 'dependents'] as const).map(direction => {
        const direct = new Set(dependencyLinks(scope, direction).get(id) ?? []);
        direct.delete(id);
        const reachable = reachablePackages(scope, id, direction);
        return { direction, direct: direct.size, transitive: [...reachable].filter(key => !direct.has(key)).length };
    }), [scope, id]);
    const sources = scope.documents.filter(doc => doc.packages.some(item => item.id === id)
        || doc.edges.some(edge => edge.package_id === id || edge.dependency_id === id));
    return <div className="space-y-5">
        <div><p className={`mb-2 text-[11px] font-semibold uppercase tracking-[.08em] ${mutedClass}`}>Package details</p>
            <h2 className="font-mono text-[16px] font-semibold text-neutral-50"><PackageLabel pkg={pkg} /></h2>
            <p className={`mt-1 text-[13px] ${mutedClass}`}>Variant: {scope.name}</p>
        </div>
        {!scope.recorded.has(id) && <p role="status" className="rounded-[10px] border border-amber-500/40 bg-amber-950/30 p-3 text-[13px] text-amber-200">Dependencies not recorded. Re-import the SBOM before interpreting missing relationships.</p>}
        {selection.path && selection.path.length > 1 && <div>
            <h3 className="mb-2 text-[14px] font-semibold text-neutral-100">Selected path</h3>
            <p className={`mb-2 text-[12px] ${mutedClass}`}>{selection.direction === 'dependents' ? 'Each next package requires the previous one.' : 'Each package depends on the next one.'}</p>
            <ol aria-label="Selected dependency path" className="space-y-1 border-l-2 border-cyan-400 pl-3">
                {selection.path.map((pathId, index) => <li key={`${index}:${pathId}`}>
                    <button type="button" className="text-left font-mono text-[12px] text-sfl-link hover:underline"
                        onClick={() => onExplore(pathId, scope.id, selection.direction ?? 'dependencies')}>
                        <PackageLabel pkg={scope.packages.get(pathId)!} />
                    </button>
                </li>)}
            </ol>
        </div>}
        <ul aria-label="Relationship counts" className="space-y-2">
            {counts.map(({ direction, direct, transitive }) => <li key={direction}
                className={`${panelClass} p-3`}>
                <span className="block text-[13px] font-semibold text-neutral-100">{directionLabels[direction]}</span>
                <span className={`text-[12px] ${mutedClass}`}>{direct} direct · {transitive} transitive only</span>
            </li>)}
        </ul>
        <details className="text-[13px]">
            <summary className={`${smallOutlineButtonClass} cursor-pointer list-none [&::-webkit-details-marker]:hidden`}>Inspect dependency links</summary>
            {scope.edges.filter(edge => edge.package_id === id || edge.dependency_id === id).map(edge =>
                <button key={JSON.stringify([edge.package_id, edge.dependency_id])} type="button"
                    className="my-1.5 block break-all text-left font-mono text-[12px] text-sfl-link hover:underline"
                    onClick={() => onInspect(edge)}>Inspect {edge.package_id} depends on {edge.dependency_id}</button>)}
        </details>
        <div><h3 className="mb-2 text-[14px] font-semibold text-neutral-100">SBOM evidence</h3>
            <ul className={`space-y-2 text-[13px] text-neutral-200`}>{sources.map(source => <li key={source.id} className="break-all">
                {source.source_name}<span className={`block text-[12px] ${mutedClass}`}>{source.dependencies_recorded ? 'Dependencies recorded' : 'Dependencies not recorded'}</span>
            </li>)}</ul>
        </div>
        {versionEvidenceTitle(pkg) && <div><h3 className="mb-2 text-[14px] font-semibold text-neutral-100">Version evidence</h3>
            <p className={`whitespace-pre-line break-all font-mono text-[12px] ${mutedClass}`}>{versionEvidenceTitle(pkg)}</p></div>}
        <p className={`text-[12px] ${mutedClass}`}>Counts describe unique packages in this variant and source selection. A shared package can appear on several paths. SBOM relationships do not prove runtime use.</p>
    </div>;
}

export default function DependencyExplorer({ documents, loading = false, error = '', onRetry,
    focusedPackageId }: Readonly<Props>) {
    const [documentId, setDocumentId] = useState('all');
    const sourceId = documents.some(doc => doc.id === documentId) ? documentId : 'all';
    const allScopes = useMemo(() => buildDependencyScopes(documents, sourceId), [documents, sourceId]);
    const [hiddenVariants, setHiddenVariants] = useState(new Set<string>());
    const scopes = useMemo(() => allScopes.filter(scope => !hiddenVariants.has(scope.id)), [allScopes, hiddenVariants]);
    const [direction, setDirection] = useState<DependencyDirection>('dependencies');
    const [mode, setMode] = useState<'tree' | 'graph'>(focusedPackageId ? 'graph' : 'tree');
    const directionHelpId = useId();
    const [query, setQuery] = useState('');
    const [searchLimit, setSearchLimit] = useState(TREE_PAGE_SIZE);
    const [rootId, setRootId] = useState(focusedPackageId);
    const [selection, setSelection] = useState<(Selection & { rootId?: string })>();
    const [inspectedLink, setInspectedLink] = useState<{ scope: DependencyScope; packageId: string; edge: DependencyEdge }>();
    useEffect(() => {
        setRootId(focusedPackageId);
        setSelection(undefined);
        setQuery('');
        setMode(focusedPackageId ? 'graph' : 'tree');
    }, [focusedPackageId]);
    const contextualSelection = selection?.rootId === rootId ? selection : undefined;
    const selectedScope = scopes.find(scope => scope.id === contextualSelection?.variantId && scope.packages.has(contextualSelection.id))
        ?? scopes.find(scope => rootId && scope.packages.has(rootId));
    const candidate = selectedScope && contextualSelection && selectedScope.id === contextualSelection.variantId
        && selectedScope.packages.has(contextualSelection.id) ? contextualSelection
        : selectedScope && rootId ? { id: rootId, variantId: selectedScope.id } : undefined;
    const path = candidate?.path;
    const pathLinks = selectedScope && dependencyLinks(selectedScope, candidate?.direction ?? direction);
    const validPath = path?.every((id, index) => selectedScope?.packages.has(id)
        && (index === 0 || pathLinks?.get(path[index - 1])?.includes(id)));
    const selected = candidate && path && !validPath
        ? { id: candidate.id, variantId: candidate.variantId }
        : candidate;
    const viewMode = selected ? mode : 'tree';
    const rootPackage = rootId ? scopes.find(scope => scope.packages.has(rootId))?.packages.get(rootId) : undefined;
    const packageCount = useMemo(() => new Set(scopes.flatMap(scope => [...scope.packages.keys()])).size, [scopes]);
    const relationshipCount = scopes.reduce((count, scope) => count + scope.edges.length, 0);
    const rootExists = !rootId || scopes.some(scope => scope.packages.has(rootId));
    const searchResults = useMemo(() => {
        const terms = query.toLocaleLowerCase().trim().split(/\s+/);
        if (!query.trim()) return [];
        return scopes.flatMap(scope => [...scope.packages.values()].filter(pkg => {
            const text = `${packageVersionLabel(pkg)} ${pkg.id} ${pkg.source_revision ?? ''} ${versionEvidenceTitle(pkg)}`.toLocaleLowerCase();
            return terms.every(term => text.includes(term));
        }).map(pkg => ({ scope, pkg }))).sort((a, b) => packageVersionLabel(a.pkg).localeCompare(packageVersionLabel(b.pkg)));
    }, [scopes, query]);
    function explore(id: string, variantId: string, nextDirection: DependencyDirection) {
        setSelection({ id, variantId, rootId: id });
        setDirection(nextDirection);
        setQuery('');
        // Leaving the overview starts graph-first, like opening the popup on a package.
        if (!rootId) setMode('graph');
        setRootId(id);
    }
    function overview() {
        setRootId(undefined);
        setSelection(undefined);
        setQuery('');
        setMode('tree');
    }
    return <section aria-label="Dependency explorer" className="flex h-full min-h-0 flex-col text-neutral-100">
        <header className="mb-3 flex flex-wrap items-end justify-between gap-3">
            {!loading && !error && allScopes.some(scope => scope.packages.size > 0) && <fieldset className="flex flex-wrap items-center gap-2">
                <legend className={fieldLabelClass}>Variants</legend>
                {allScopes.map(scope => <label key={scope.id} className={choicePillClass(!hiddenVariants.has(scope.id))}>
                    <input type="checkbox" className={checkClass} checked={!hiddenVariants.has(scope.id)} onChange={() => setHiddenVariants(previous => {
                        const next = new Set(previous);
                        if (!next.delete(scope.id)) next.add(scope.id);
                        return next;
                    })} />
                    <span>{scope.name}</span>
                    {rootId && scope.packages.has(rootId) && <span className={`text-[12px] ${mutedClass}`}>
                        {scope.recorded.has(rootId)
                            ? `Deps: ${scope.outgoing.get(rootId)?.length ?? 0} / Req by: ${scope.incoming.get(rootId)?.length ?? 0}`
                            : 'Not recorded'}
                    </span>}
                </label>)}
            </fieldset>}
            <label className="flex min-w-0 max-w-full flex-col"><span className={fieldLabelClass}>SBOM source</span>
                <select aria-label="SBOM source" value={sourceId} className={`${selectClass} min-w-0 max-w-72`}
                    onChange={event => { setDocumentId(event.target.value); setSelection(undefined); overview(); }}>
                    <option value="all">All SBOM sources</option>
                    {documents.map(doc => <option key={doc.id} value={doc.id}>{doc.variant_name}: {doc.source_name}</option>)}
                </select>
            </label>
        </header>
        {loading ? <p role="status" className="flex items-center gap-2 text-[14px] text-neutral-300"><LoaderCircle aria-hidden="true" size={16} className="animate-spin text-cyan-300" />Loading dependency tree...</p> : error ? <div role="alert" className="flex items-center gap-3 rounded-[10px] border border-red-500/40 bg-red-950/40 px-3 py-2 text-[13px] text-red-200">{error} <button type="button" onClick={onRetry} className={buttonClass} aria-label="Retry loading dependencies"><RotateCw aria-hidden="true" size={14} /> Retry</button></div>
            : !allScopes.some(scope => scope.packages.size > 0) ? <p className="text-[14px] text-neutral-400">No packages in this SBOM scope.</p> : <>
                <div className={`mb-3 flex flex-wrap gap-x-5 gap-y-1 text-[13px] ${mutedClass}`} aria-label="Scope summary">
                    <span><strong className="font-semibold text-neutral-100">{packageCount.toLocaleString()}</strong> packages</span>
                    <span><strong className="font-semibold text-neutral-100">{relationshipCount.toLocaleString()}</strong> recorded relationships</span>
                    <span>{scopes.length} {scopes.length === 1 ? 'variant' : 'variants'} · Paths stay within each variant</span>
                </div>
                {scopes.some(scope => scope.documents.some(doc => !doc.dependencies_recorded)) &&
                    <p role="status" className="mb-3 rounded-[10px] border border-amber-500/40 bg-amber-950/30 px-3 py-2 text-[13px] text-amber-200">Some SBOM sources have no recorded dependencies. Re-import them to record dependencies; an unlinked package is not necessarily unused.</p>}
                {scopes.some(scope => scope.unresolvedEdges > 0) && <p role="alert" className="mb-3 text-[13px] text-amber-300">
                    {scopes.reduce((count, scope) => count + scope.unresolvedEdges, 0)} relationships reference packages missing from their variant and cannot be explored.</p>}
                <div className="mb-3 flex flex-wrap items-center gap-3">
                    <div className="relative min-w-56 flex-1">
                        <Search aria-hidden="true" size={15} className={`pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 ${mutedClass}`} />
                        <input type="search" aria-label="Find a package" placeholder="Find a package by name, version or revision…"
                            value={query} onChange={event => { setQuery(event.target.value); setSearchLimit(TREE_PAGE_SIZE); }}
                            className="h-9 w-full rounded-[10px] border border-white/15 bg-zinc-800 pl-9 pr-3 text-[14px] text-neutral-100 placeholder:text-neutral-500 focus:border-sfl-light focus:outline-none focus:ring-2 focus:ring-sfl-light/40" />
                    </div>
                    <div className={segmentGroupClass} role="group" aria-label="Relationship direction">
                        {(['dependencies', 'dependents'] as const).map(value => <button key={value} type="button" aria-pressed={direction === value}
                            className={segmentClass(direction === value)} title={directionHelp[value]}
                            aria-describedby={`${directionHelpId}-${value}`}
                            onClick={() => {
                                setDirection(value);
                                setSelection(previous => previous ? { id: previous.id, variantId: previous.variantId, rootId: previous.rootId } : undefined);
                            }}>{directionLabels[value]}</button>)}
                        {(['dependencies', 'dependents'] as const).map(value =>
                            <span key={value} id={`${directionHelpId}-${value}`} className="sr-only">{directionHelp[value]}</span>)}
                    </div>
                    <div className={segmentGroupClass} role="group" aria-label="Explorer view">
                        <button type="button" aria-pressed={viewMode === 'tree'} className={segmentClass(viewMode === 'tree')} onClick={() => setMode('tree')}>Tree</button>
                        <button type="button" aria-pressed={viewMode === 'graph'} className={segmentClass(viewMode === 'graph')} disabled={!selected || !!query.trim()}
                            title={!selected ? 'Select a package to view its neighborhood' : 'A focused diagram, not the whole SBOM'} onClick={() => setMode('graph')}>Graph</button>
                    </div>
                </div>
                <div className="mb-3 flex min-h-8 flex-wrap items-center gap-2 text-[13px]" aria-label="Exploration root">
                    <button type="button" className={linkButtonClass} onClick={overview}>All packages</button>
                    {rootId && <><ChevronRight aria-hidden="true" size={14} className={mutedClass} />
                        <span className="min-w-0 break-all font-mono text-[12px] font-medium text-neutral-100">{rootPackage ? packageVersionLabel(rootPackage) : rootId}</span></>}
                </div>
                {scopes.length === 0 ? <p role="status" className="mb-3 text-[13px] text-neutral-400">No variants selected. Select a variant to explore its relationships.</p>
                    : !rootExists && <p role="alert" className="mb-3 text-[13px] text-amber-300">This package is not in the selected scope. Choose All packages or search for another package.</p>}
                <div className="grid flex-1 grid-cols-1 items-start gap-4 lg:min-h-0 lg:grid-cols-[minmax(0,1fr)_300px] lg:items-stretch">
                    <div className={`${panelClass} h-[55vh] min-h-[280px] overflow-auto lg:h-auto lg:min-h-0`}>
                        {query.trim() ? <div className="p-3">
                            <div className="mb-3 flex items-center justify-between gap-2"><h2 className="text-[14px] font-semibold text-neutral-100">{searchResults.length} package matches</h2>
                                <button type="button" className={linkButtonClass} onClick={() => setQuery('')}>Clear search</button></div>
                            {!searchResults.length && <p className={`text-[13px] ${mutedClass}`}>No packages match “{query}”. Try a name, version or source revision.</p>}
                            <ul aria-label="Package search results" className="space-y-1">{searchResults.slice(0, searchLimit).map(({ scope, pkg }) => <li key={JSON.stringify([scope.id, pkg.id])}>
                                <button type="button" onClick={() => explore(pkg.id, scope.id, direction)}
                                    className="flex w-full items-center gap-3 rounded-[10px] p-3 text-left text-[13px] text-neutral-100 hover:bg-white/[0.05] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light">
                                    <Package aria-hidden="true" size={15} className="shrink-0 text-cyan-300" /><span className="min-w-0 flex-1"><PackageLabel pkg={pkg} /><span className={`block text-[12px] ${mutedClass}`}>{scope.name}</span></span>
                                    <span className="shrink-0 text-[12px] font-semibold text-sfl-link">Explore</span>
                                </button>
                            </li>)}</ul>
                            {searchResults.length > searchLimit && <button type="button" className={`${buttonClass} mt-3`} onClick={() => setSearchLimit(previous => previous + TREE_PAGE_SIZE)}>Show more results ({searchLimit} of {searchResults.length})</button>}
                        </div> : <>
                            <div hidden={viewMode !== 'tree'}>
                                <p className={`border-b border-white/10 px-3 py-2 text-[12px] ${mutedClass}`}>
                                    {rootId ? 'Expand any branch to follow the complete path.' : `Entry points have no recorded ${direction === 'dependencies' ? 'dependents' : 'dependencies'}. Cyclic groups and unlinked packages are included.`}
                                    {' '}Select a row to inspect it. Use arrow keys to navigate and expand.
                                </p>
                                {rootExists && scopes.filter(scope => !rootId || scope.packages.has(rootId)).map(scope =>
                                    <ExplorerTree key={`${scope.id}:${sourceId}:${direction}:${rootId ?? ''}`} scope={scope} direction={direction}
                                        rootId={rootId} selected={selected} onSelect={next => setSelection({ ...next, rootId })} />)}
                            </div>
                            {viewMode === 'graph' && selected && selectedScope && <NeighborhoodGraph scope={selectedScope} selection={selected} direction={direction}
                                onSelect={next => setSelection({ ...next, rootId })}
                                onInspect={edge => setInspectedLink({ scope: selectedScope, packageId: selected.id, edge })} />}
                        </>}
                    </div>
                    <aside aria-label="Package inspector" className={`${panelClass} p-4 lg:min-h-0 lg:overflow-auto`}>
                        {inspectedLink && inspectedLink.scope === selectedScope && inspectedLink.packageId === selected?.id &&
                            <DependencyLinkDetails scope={selectedScope} edge={inspectedLink.edge} onClose={() => setInspectedLink(undefined)} />}
                        {selected && selectedScope ? <PackageDetails scope={selectedScope} selection={selected} onExplore={explore}
                            onInspect={edge => setInspectedLink({ scope: selectedScope, packageId: selected.id, edge })} />
                            : <div className="py-8 text-center"><Package aria-hidden="true" size={28} className={`mx-auto mb-3 ${mutedClass}`} />
                                <h2 className="text-[14px] font-semibold text-neutral-100">Inspect a package</h2><p className={`mt-2 text-[13px] ${mutedClass}`}>Select a tree row to see direct and transitive relationships, source evidence, and reverse dependency paths.</p></div>}
                    </aside>
                </div>
            </>}
    </section>;
}
