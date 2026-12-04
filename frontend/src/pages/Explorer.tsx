import { useState, useEffect, useCallback, useMemo, useRef, useSyncExternalStore } from "react";
import { useLocation, useNavigate, Routes, Route } from "react-router-dom";
import { ROUTES, settingsProjectPath, tabForPath } from "../routes";
import type { RouteKey, TabKey } from "../routes";
import NavigationBar from "../components/NavigationBar";
import NotFound from "./NotFound";
import OperationQueueModal from "../components/OperationQueueModal";
import { subscribe as operationSubscribe, getSnapshot as getOperations } from "../handlers/operationStore";
import { groupQueueItems, isQueueItemActive } from "../helpers/operationRuns";
import MessageBanner from "../components/MessageBanner";
import ModalShell from "../components/ModalShell";
import type { Package } from "../handlers/packages";
import type { CVSS, Vulnerability, VulnerabilityPatch } from "../handlers/vulnerabilities";
import type { Assessment } from "../handlers/assessments";
import Packages from "../handlers/packages";
import Vulnerabilities from "../handlers/vulnerabilities";
import TablePackages from "./TablePackages";
import TableVulnerabilities from "./TableVulnerabilities";
import Metrics from "./Metrics";
import Exports from "./Exports";
import ScanHistory from "./ScanHistory";
import RefreshOverview from "./RefreshOverview";
import Review from './Review';
import type { AssessmentMutation } from './Review';
import Settings from './Settings';
import type { SettingsNavState } from './Settings';
import AIContext from './AIContext';
import type { AiContextScope } from './AIContext';
import { useUnsavedGuard } from '../hooks/useUnsavedGuard';
import AgentChat from '../components/AgentChat';
import { getAgentChatRequest, subscribeAgentChatRequest } from '../handlers/agentQueue';
import { type AgentContext, type AgentViewContext } from '../types/agent';
import useAgentWriteRefresh from '../hooks/useAgentWriteRefresh';
import Assessments, { removeDuplicateAssessments, STATUS_VEX_TO_GRAPH } from '../handlers/assessments';
import Config from "../handlers/config";
import type { AppConfig } from "../handlers/config";
import type { FrontendScope } from "../handlers/config";
import Projects from '../handlers/project';
import Variants from '../handlers/variant';
import { announce } from '../helpers/announce';

const tabLabels: Record<string, string> = {
        metrics: 'Dashboard',
        packages: 'SBOM',
        vulnerabilities: 'Vulnerabilities',
        scans: 'Scans',
        refresh: 'Refresh',
        review: 'Review',
        exports: 'Export',
        settings: 'Settings',
        ai: 'AI Context',
        unknown: 'Page not found',
};

/**
 * Intent carried by a programmatic navigation. Plain navigations (a nav-bar
 * link) carry none, so the destination always renders with a clean slate
 * instead of inheriting state from an earlier visit.
 */
type ExplorerNavState = {
    vulnFilter?: {
        label: "Source" | "Severity" | "Status" | "Package" | "Vulnerability";
        value: string;
        matchCondition?: string;
        packageVariantIds?: string[];
    };
};

type LoadOptions = {
    background?: boolean;
    historical?: boolean;
    selection?: { installScope?: () => void };
};

type Props = {
    // Called once, when the first data load has finished and the app is ready to show.
    onReady?: () => void;
};

function Explorer({ onReady }: Readonly<Props>) {
    const [selectorKey, setSelectorKey] = useState(0);
    const [listedPackages, setListedPackages] = useState<Package[]>([]);
    const [dataRevision, setDataRevision] = useState(0);
    const [vulns, setVulns] = useState<Vulnerability[]>([]);
    const [currentVulns, setCurrentVulns] = useState<Vulnerability[]>([]);
    const [includeOutdated, setIncludeOutdated] = useState(false);
    const installedHistorical = useRef(false);
    const pkgs = useMemo(() => Packages.enrich_with_vulns(listedPackages, vulns), [listedPackages, vulns]);
    const location = useLocation();
    const navigate = useNavigate();
    const activeLocation = useRef(location);
    useEffect(() => { activeLocation.current = location; }, [location]);
    const [bannerMessage, setBannerMessage] = useState<string>('');
    const [bannerType, setBannerType] = useState<'error' | 'success'>('success');
    const [bannerVisible, setBannerVisible] = useState<boolean>(false);
    const [missingEuvdDataBannerDismissed, setMissingEuvdDataBannerDismissed] = useState(false);
    const [missingPublishedDateDataBannerDismissed, setMissingPublishedDateDataBannerDismissed] = useState(false);
    const [isLoadingData, setIsLoadingData] = useState<boolean>(true);
    const [loadingMessage, setLoadingMessage] = useState<string>("Loading data...");
    const [defaultConfig, setDefaultConfig] = useState<AppConfig>({
        project: null,
        variant: null,
        product_name: "",
        author_name: "vulnscout",
        client_name: "",
        contact_email: "",
        grype_memlimit: "",
    });
    const [frontendScope, setFrontendScope] = useState<FrontendScope | null>(null);
    const [currentVariantId, setCurrentVariantId] = useState<string | undefined>(undefined);
    const [currentProjectId, setCurrentProjectId] = useState<string | undefined>(undefined);
    const [currentBaseVariantId, setCurrentBaseVariantId] = useState<string | undefined>(undefined);
    const [currentOperation, setCurrentOperation] = useState<string | undefined>(undefined);
    const [currentVariantIds, setCurrentVariantIds] = useState<string[] | undefined>(undefined);
    const [currentMultiOperation, setCurrentMultiOperation] = useState<string | undefined>(undefined);
    // Bumped on every applied scope, so the AI context page can drop discarded edits.
    const [scopeRevision, setScopeRevision] = useState(0);
    const [operationQueueOpen, setOperationQueueOpen] = useState(false);
    const [agentOpen, setAgentOpen] = useState(false);
    const [agentMounted, setAgentMounted] = useState(false);
    const [compactAgent, setCompactAgent] = useState(false);
    const agentPanel = useRef<HTMLElement>(null);
    const mainContent = useRef<HTMLElement>(null);
    const navigation = useRef<HTMLElement>(null);
    const [vulnerabilityAgentView, setVulnerabilityAgentView] = useState<AgentViewContext>({});
    const [packagesAgentView, setPackagesAgentView] = useState<AgentViewContext>({});
    const [reviewAgentView, setReviewAgentView] = useState<AgentViewContext>({});
    const [metricsAgentView, setMetricsAgentView] = useState<AgentViewContext>({});
    const [scansAgentView, setScansAgentView] = useState<AgentViewContext>({});
    const [exportsAgentView, setExportsAgentView] = useState<AgentViewContext>({});
    const [settingsAgentView, setSettingsAgentView] = useState<AgentViewContext>({});
    const [aiAgentView, setAiAgentView] = useState<AgentViewContext>({});
    const [modalVariantScope, setModalVariantScope] = useState<{ vulnId: string; projectId?: string; ids: string[] } | null>(null);
    const [projectVariantScope, setProjectVariantScope] = useState<{ projectId: string; ids: string[] } | null>(null);
    const [setupRequirement, setSetupRequirement] = useState<
        { kind: 'project' } | { kind: 'variant'; projectId: string } | { kind: 'error' } | null
    >(null);
    const hadActiveScans = useRef(false);
    const observedOperationActivity = useRef(new Map<string, boolean>());
    const setupCheckGeneration = useRef(0);
    const loadGeneration = useRef(0);
    const loadController = useRef<AbortController | null>(null);
    const applyLoad = useRef<{ reload: () => Promise<boolean>; done: Promise<boolean> } | null>(null);
    const localDataRevision = useRef(0);
    const activeScopeRevision = useRef(0);
    const loadScopeRevision = useRef(0);
    const installedRevision = useRef(0);
    const scopeReady = useRef(false);
    const operationEntries = useSyncExternalStore(operationSubscribe, getOperations);
    const agentChatRequest = useSyncExternalStore(subscribeAgentChatRequest, getAgentChatRequest).nonce;

    // AI actions anywhere in the app open the single agent chat through the queue store.
    useEffect(() => {
        if (agentChatRequest) setAgentOpen(true);
    }, [agentChatRequest]);
    const queueItems = groupQueueItems(operationEntries);
    const trackedScanCount = queueItems.length;
    const activeScanCount = queueItems.filter(isQueueItemActive).length;
    const finishedScanCount = trackedScanCount - activeScanCount;

    useEffect(() => {
        if (activeScanCount > 0 && !hadActiveScans.current) {
            setOperationQueueOpen(true);
        }
        hadActiveScans.current = activeScanCount > 0;
    }, [activeScanCount]);

    const loadSetupRequirement = useCallback(() => {
        const generation = ++setupCheckGeneration.current;
        return Promise.all([Projects.list(), Variants.listAll()])
            .then(([projects, variants]) => {
                if (generation !== setupCheckGeneration.current) return;
                if (projects.length === 0) {
                    setSetupRequirement({ kind: 'project' });
                } else if (variants.length === 0) {
                    setSetupRequirement({ kind: 'variant', projectId: projects[0].id });
                } else {
                    setSetupRequirement(null);
                }
            })
            .catch(() => {
                if (generation === setupCheckGeneration.current) {
                    setSetupRequirement({ kind: 'error' });
                }
            });
    }, []);

    useEffect(() => {
        void loadSetupRequirement();
    }, [loadSetupRequirement]);

    const triggerBanner = (message: string, type: 'error' | 'success') => {
        setBannerMessage(message);
        setBannerType(type);
        setBannerVisible(true);
    };

    const closeBanner = () => {
        setBannerVisible(false);
    };

    // Each load supersedes the previous one: its requests are aborted so reloads never pile up.
    const loadData = useCallback((
        variantId?: string, projectId?: string, compareVariantId?: string, operation?: string,
        variantIds?: string[], multiOperation?: string, options: LoadOptions = {},
    ): Promise<boolean> => {
        const { background = false, historical = installedHistorical.current, selection } = options;
        if (applyLoad.current && !selection) {
            // New data supersedes the pending read, not the pending selection.
            return applyLoad.current.reload();
        }
        const generation = ++loadGeneration.current;
        const localRevision = localDataRevision.current;
        loadController.current?.abort();
        const controller = new AbortController();
        loadController.current = controller;
        const { signal } = controller;
        if (!background) setIsLoadingData(true);

        const multiActive = !!(variantIds && variantIds.length >= 2);
        const current = Vulnerabilities.list(variantId, projectId, compareVariantId, operation, variantIds, multiOperation, signal);
        return Promise.allSettled([
            Packages.list(variantId, projectId, compareVariantId, operation, variantIds, multiOperation, historical, signal),
            historical ? Vulnerabilities.list(variantId, projectId, compareVariantId, operation, variantIds, multiOperation, signal, true) : current,
            current,
        ]).then(async ([pkgsResult, vulnsResult, currentResult]) => {
            if (pkgsResult.status === 'rejected' || vulnsResult.status === 'rejected' || currentResult.status === 'rejected') {
                throw new Error("Failed to load packages or vulnerabilities");
            }
            let assessments: Assessment[];
            if (multiActive) {
                const lists = await Promise.all(
                    variantIds!.map(id => Assessments.list(id, projectId, signal)),
                );
                assessments = removeDuplicateAssessments(lists.flat());
            } else if (compareVariantId && variantId) {
                const [a1, a2] = await Promise.all([
                    Assessments.list(variantId, projectId, signal),
                    Assessments.list(compareVariantId, projectId, signal),
                ]);
                assessments = removeDuplicateAssessments([...a1, ...a2]);
            } else {
                assessments = await Assessments.list(variantId, projectId, signal);
            }

            if (generation !== loadGeneration.current || signal.aborted) return false;
            // A user edit may have completed after these reads started. Do not overwrite
            // it with their older snapshot; reread the current scope instead.
            if (localRevision !== localDataRevision.current) {
                return loadData(variantId, projectId, compareVariantId, operation, variantIds, multiOperation, options);
            }
            const enrichedVulns = Vulnerabilities.enrich_with_assessments(vulnsResult.value, assessments);
            const enrichedCurrent = historical ? Vulnerabilities.enrich_with_assessments(currentResult.value, assessments) : enrichedVulns;
            selection?.installScope?.();
            setIsLoadingData(false);
            setLoadingMessage("Loading data...");
            setVulns(enrichedVulns);
            setCurrentVulns(enrichedCurrent);
            installedHistorical.current = historical;
            setIncludeOutdated(historical);
            setListedPackages(pkgsResult.value);
            setDataRevision(++installedRevision.current);
            return true;
        }).catch(error => {
            if (generation !== loadGeneration.current || signal.aborted) return false;
            controller.abort();
            console.error(error);
            if (!selection && historical && installedHistorical.current) {
                triggerBanner("Failed to refresh historical evidence; loading current results", "error");
                return loadData(variantId, projectId, compareVariantId, operation, variantIds, multiOperation, { historical: false });
            }
            setIsLoadingData(false);
            setLoadingMessage("Loading data...");
            triggerBanner(historical ? "Failed to load historical evidence" : "Failed to load data", "error");
            return false;
        }).finally(() => {
            if (loadController.current === controller) loadController.current = null;
        });
    }, []);

    useEffect(() => () => loadController.current?.abort(), []);

    // The app stays behind the startup loading screen until its first load finishes; only later loads
    // (scope changes, scans) are announced.
    const initialLoadDone = useRef(false);
    const onReadyRef = useRef(onReady);
    onReadyRef.current = onReady;
    useEffect(() => {
        if (isLoadingData) return;
        if (!initialLoadDone.current) {
            initialLoadDone.current = true;
            onReadyRef.current?.();
            return;
        }
        announce('');
    }, [isLoadingData]);

    useEffect(() => {
        if (isLoadingData && initialLoadDone.current) announce(loadingMessage);
    }, [isLoadingData, loadingMessage]);

    // On mount: fetch default project/variant from config, then load data
    useEffect(() => {
        let cancelled = false;
        scopeReady.current = false;

        Config.get()
            .then(async config => {
                let scope = Config.getFrontendScope();
                // Validate the saved scope against the live project/variant
                // lists. A transient fetch failure here must not discard the
                // successfully-loaded config: fall back to the server default
                // scope while keeping the config and loading default data.
                // When the saved scope simply no longer exists (e.g. after
                // loading a different DB), silently fall back to the default
                // scope without surfacing an error banner.
                try {
                    if (scope) {
                        const projects = await Projects.list();
                        const projectExists = projects.some(project => project.id === scope?.project_id);
                        const canConfirmProjectAbsence = projects.length > 0 || !config.project;
                        if (!projectExists && canConfirmProjectAbsence) {
                            Config.clearFrontendScope();
                            scope = null;
                        } else if (projectExists) {
                            const variants = await Variants.list(scope.project_id);
                            if (!Config.isFrontendScopeAvailable(scope, projects.map(project => project.id), variants.map(variant => variant.id))) {
                                Config.clearFrontendScope();
                                scope = null;
                            }
                        }
                    }
                } catch {
                    // Validation could not complete (e.g. network hiccup);
                    // keep the loaded config and use the server default scope.
                    scope = null;
                }
                if (cancelled) return;
                setDefaultConfig(config);
                setFrontendScope(scope);
                const multiActive = scope?.mode === 'select' && scope.variant_ids.length >= 2;
                const compareActive = scope?.mode === 'compare';
                const variantId = compareActive
                    ? scope?.compare_base_id
                    : scope?.mode === 'select'
                        ? (scope.variant_ids.length === 1 ? scope.variant_ids[0] : undefined)
                        : config.variant?.id || undefined;
                const projectId = scope?.project_id || config.project?.id || undefined;
                const compareVariantId = compareActive ? scope?.compare_variant_id : undefined;
                setCurrentVariantId(compareVariantId || variantId);
                setCurrentProjectId(projectId);
                setCurrentBaseVariantId(compareActive ? variantId : undefined);
                setCurrentOperation(compareActive ? scope?.compare_operation : undefined);
                setCurrentVariantIds(multiActive ? scope?.variant_ids : undefined);
                setCurrentMultiOperation(multiActive ? 'union' : undefined);
                scopeReady.current = true;
                loadData(
                    multiActive ? undefined : variantId,
                    (scope || !variantId) ? projectId : undefined,
                    compareVariantId,
                    compareActive ? scope?.compare_operation : undefined,
                    multiActive ? scope?.variant_ids : undefined,
                    multiActive ? 'union' : undefined,
                );
            })
            .catch(() => {
                if (!cancelled) {
                    scopeReady.current = true;
                    loadData(undefined);
                }
            });
        return () => { cancelled = true; scopeReady.current = false; };
    }, [loadData]);

    const loadSelectedScope = useCallback((options?: LoadOptions) => loadData(
        currentBaseVariantId ?? currentVariantId, (frontendScope || !currentVariantId) ? currentProjectId : undefined,
        currentBaseVariantId ? currentVariantId : undefined, currentOperation, currentVariantIds, currentMultiOperation,
        options,
    ), [loadData, frontendScope, currentBaseVariantId, currentVariantId, currentProjectId, currentOperation, currentVariantIds, currentMultiOperation]);

    const applyScope = useCallback((
        projectId: string, variantId: string, compareVariantId: string, operation: string,
        variantIds: string[], multiOperation: string, historical: boolean, evidenceOnly: boolean,
    ) => {
        if (applyLoad.current) return applyLoad.current.done;
        const trackApply = (load: () => Promise<boolean>) => {
            let finish!: (applied: boolean) => void;
            const done = new Promise<boolean>(resolve => { finish = resolve; });
            let attempt: Promise<boolean>;
            const reload = () => {
                const latest = load();
                attempt = latest;
                void latest.then(applied => {
                    if (attempt !== latest) return;
                    applyLoad.current = null;
                    finish(applied);
                });
                return done;
            };
            // The initial read and any refreshes share one Apply result.
            applyLoad.current = { reload, done };
            return reload();
        };
        loadScopeRevision.current++;
        if (evidenceOnly) {
            return trackApply(() => loadSelectedScope({ historical, selection: {} }));
        }
        const multiActive = !!(variantIds && variantIds.length >= 2);
        const effectiveVariantId = multiActive ? undefined : (compareVariantId || variantId || undefined);
        const nextScope: FrontendScope = {
            project_id: projectId,
            mode: compareVariantId ? 'compare' : 'select',
            variant_ids: compareVariantId ? [] : (variantIds.length ? variantIds : (variantId ? [variantId] : [])),
            compare_base_id: compareVariantId ? variantId : '',
            compare_operation: operation === 'intersection' ? 'intersection' : 'difference',
            compare_variant_id: compareVariantId,
        };
        const installScope = () => {
            // Clear the filter on the current route without changing its query.
            const { pathname, search, hash } = activeLocation.current;
            navigate({ pathname, search, hash }, { replace: true, state: null });
            setScopeRevision(++activeScopeRevision.current);
            setCurrentVariantId(effectiveVariantId);
            setCurrentProjectId(projectId || undefined);
            setCurrentBaseVariantId(compareVariantId ? variantId || undefined : undefined);
            setCurrentOperation(compareVariantId ? operation || undefined : undefined);
            setCurrentVariantIds(multiActive ? variantIds : undefined);
            setCurrentMultiOperation(multiActive ? multiOperation || undefined : undefined);
            setFrontendScope(nextScope);
            try {
                Config.setFrontendScope(nextScope);
            } catch {
                triggerBanner("Selection applied, but it could not be saved for restart", "error");
            }
        };
        return trackApply(() => loadData(
            multiActive ? undefined : (variantId || undefined),
            projectId || undefined,
            multiActive ? undefined : (compareVariantId || undefined),
            multiActive ? undefined : (operation || undefined),
            multiActive ? variantIds : undefined,
            multiActive ? (multiOperation || undefined) : undefined,
            { historical, selection: { installScope } },
        ));
    }, [loadData, loadSelectedScope, navigate]);

    // Changing the scope leaves the open AI context item, so unsaved edits are
    // confirmed first; false tells the selector to keep its previous scope.
    const { hasGuard, confirmLeave } = useUnsavedGuard();
    const handleApply = useCallback(async (...args: Parameters<typeof applyScope>): Promise<boolean> => {
        if (hasGuard && !await confirmLeave()) return false;
        return applyScope(...args);
    }, [applyScope, hasGuard, confirmLeave]);

    // Mirrors what the selector shows: without a saved or applied scope it reads
    // "All variants", even though data loads for the server's default variant.
    const aiContextScope = useMemo<AiContextScope>(() => {
        const revision = scopeRevision;
        if (!frontendScope && revision === 0) return { projectId: currentProjectId, revision };
        const pairOrSingle = currentBaseVariantId && currentVariantId
            ? [currentBaseVariantId, currentVariantId]
            : currentVariantId ? [currentVariantId] : undefined;
        // A whole-project selection has no variant ids; the default variant used to load data is not a scope.
        const wholeProject = frontendScope?.mode === 'select' && frontendScope.variant_ids.length === 0;
        return { projectId: currentProjectId, variantIds: wholeProject ? undefined : (currentVariantIds ?? pairOrSingle), revision };
    }, [frontendScope, scopeRevision, currentProjectId, currentVariantId, currentBaseVariantId, currentVariantIds]);

    const handleScanComplete = useCallback(() => {
        void loadSelectedScope();
    }, [loadSelectedScope]);
    const handleRefreshComplete = useCallback(() => {
        void loadSelectedScope();
    }, [loadSelectedScope]);

    // Agent writes refresh in the background; a scope change aborts and replaces that reload.
    useAgentWriteRefresh((_, announcedRevision) => Promise.all([
        scopeReady.current && announcedRevision === loadScopeRevision.current
            ? loadSelectedScope({ background: true })
            : undefined,
        loadSetupRequirement(),
    ]), { revision: loadScopeRevision });

    useEffect(() => {
        const previous = observedOperationActivity.current;
        const next = new Map<string, boolean>();
        let finished = false;
        for (const item of groupQueueItems(operationEntries)) {
            const steps = item.type === 'run' ? item.steps : [item.operation];
            if (!steps.some(operation => ['scan', 'refresh', 'upload', 'enrichment'].includes(operation.kind))) continue;
            const queueId = item.type === 'run' ? item.queueId : item.operation.queue_id;
            const key = queueId ? `queue:${queueId}` : `operation:${steps[0].op_id}`;
            const active = isQueueItemActive(item);
            next.set(key, active);
            if (!active && previous.get(key) !== false) finished = true;
        }
        observedOperationActivity.current = next;
        if (finished && scopeReady.current) handleRefreshComplete();
    }, [operationEntries, handleRefreshComplete]);


    const mutateVulns = useCallback((apply: (latest: Vulnerability[]) => Vulnerability[]) => {
        if (scopeRevision !== activeScopeRevision.current) return;
        localDataRevision.current++;
        setVulns(apply);
    }, [scopeRevision]);

    function appendAssessment(added: Assessment) {
        mutateVulns(latest => Vulnerabilities.append_assessment(latest, added));
    }

    function appendCVSS(vulnId: string, vector: string) {
        const cvss: CVSS | null = Vulnerabilities.calculate_cvss_from_vector(vector, defaultConfig.author_name) ?? null;
        if (cvss !== null) {
            mutateVulns(latest => Vulnerabilities.append_cvss(latest, vulnId, cvss));
            return cvss;
        }
        return null;
    }

    function patchVuln(vulnId: string, patch: VulnerabilityPatch) {
        if (scopeRevision !== activeScopeRevision.current) return;
        if (typeof patch !== 'function' && dataRevision !== installedRevision.current) {
            // A full modal row from before the reload cannot safely be merged.
            void loadSelectedScope({ background: true });
            return;
        }
        mutateVulns(latest => latest.map(v => v.id !== vulnId ? v : typeof patch === 'function' ? patch(v) : patch));
    }

    // Update vulns state in-place after a Review tab edit or delete
    const handleAssessmentChanged = useCallback((mutation: AssessmentMutation) => {
        mutateVulns(prev => prev.map(vuln => {
            if (vuln.id !== mutation.vulnId) return vuln;
            let newAssessments: Assessment[];
            if (mutation.type === 'delete') {
                newAssessments = vuln.assessments.filter(a => !mutation.ids.includes(a.id));
            } else {
                const simplified = STATUS_VEX_TO_GRAPH[mutation.data.status] ?? mutation.data.status;
                newAssessments = vuln.assessments.map(a =>
                    mutation.ids.includes(a.id)
                        ? { ...a, status: mutation.data.status, simplified_status: simplified,
                               justification: mutation.data.justification,
                               impact_statement: mutation.data.impact_statement,
                               status_notes: mutation.data.status_notes,
                               workaround: mutation.data.workaround }
                        : a
                );
            }
            const [enriched] = Vulnerabilities.enrich_with_assessments([
                {
                    ...vuln,
                    assessments: [],
                    simplified_status: 'unknown',
                }
            ], newAssessments);
            return enriched;
        }));
    }, [mutateVulns]);

    function goToVulnsTabWithFilter(
        filterType: "Source" | "Severity" | "Status" | "Package",
        value: string,
        matchCondition?: string,
        packageVariantIds?: string[],
    ) {
        const state: ExplorerNavState = {
            vulnFilter: { label: filterType, value, matchCondition, packageVariantIds },
        };
        navigate(ROUTES.vulnerabilities, { state });
    }

    const tablePreferenceScopeKey = [
        currentProjectId ?? '',
        currentBaseVariantId ?? '',
        currentVariantId ?? '',
        currentOperation,
        currentMultiOperation,
        ...(currentVariantIds ?? []),
    ].join(':');
    const evidenceKey = `${tablePreferenceScopeKey}:${includeOutdated}`;

    function showVulnsForPackage(packageId: string, matchCondition?: string, packageVariantIds?: string[]) {
        goToVulnsTabWithFilter("Package", packageId, matchCondition, packageVariantIds);
    }

    const tab: RouteKey = tabForPath(location.pathname);

    // Like a page load, moving to another page puts focus on its main landmark ("Settings, main"),
    // unless the user is working in a dialog or the agent panel. Settings handles its own sub-pages.
    const focusedTab = useRef(tab);
    useEffect(() => {
        if (focusedTab.current === tab) return;
        focusedTab.current = tab;
        const active = document.activeElement;
        if (active instanceof Element && active.closest('[role="dialog"], [data-modal-companion]')) return;
        mainContent.current?.focus({ preventScroll: true });
    }, [tab]);
    const activeAgentView = tab === 'vulnerabilities' ? vulnerabilityAgentView : tab === 'review' ? reviewAgentView : tab === 'packages' ? packagesAgentView : tab === 'metrics' ? metricsAgentView : tab === 'scans' ? scansAgentView : tab === 'exports' ? exportsAgentView : tab === 'settings' ? settingsAgentView : tab === 'ai' ? aiAgentView : undefined;
    const openAgentVulnerabilityId = activeAgentView?.openVulnerabilityId;
    const agentOverlay = compactAgent;
    const agentDocked = agentOpen && !compactAgent && Boolean(openAgentVulnerabilityId);

    useEffect(() => {
        const update = () => setCompactAgent(window.innerWidth < 1024);
        update();
        window.addEventListener('resize', update);
        return () => window.removeEventListener('resize', update);
    }, []);

    useEffect(() => {
        if (!agentOpen) return;
        setAgentMounted(true);
        const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        agentPanel.current?.focus();
        return () => { window.requestAnimationFrame(() => { if (previousFocus?.isConnected) previousFocus.focus(); }); };
    }, [agentOpen]);

    // The chat keeps its place below the navigation and stacks above an open vulnerability's overlay, which shrinks to keep it visible.
    useEffect(() => {
        document.body.classList.toggle('agent-docked', agentDocked);
        return () => document.body.classList.remove('agent-docked');
    }, [agentDocked]);

    useEffect(() => {
        if (!agentOpen || !agentOverlay) return;
        // Leave elements an open dialog already made inert to that dialog.
        const background = [mainContent.current, navigation.current]
            .filter((element): element is HTMLElement => element !== null && !element.hasAttribute('inert'));
        background.forEach(element => element.setAttribute('inert', ''));
        return () => background.forEach(element => element.removeAttribute('inert'));
    }, [agentOpen, agentOverlay]);

    useEffect(() => {
        if (!agentOpen || !currentProjectId) return;
        const controller = new AbortController();
        Variants.list(currentProjectId, controller.signal).then(variants => {
            if (!controller.signal.aborted) setProjectVariantScope({ projectId: currentProjectId, ids: variants.map(variant => variant.id) });
        }).catch(() => {
            if (!controller.signal.aborted) setProjectVariantScope(null);
        });
        return () => controller.abort();
    }, [agentOpen, currentProjectId]);

    useEffect(() => {
        if (!agentOpen || !openAgentVulnerabilityId) return;
        const controller = new AbortController();
        Variants.listByVuln(openAgentVulnerabilityId, controller.signal).then(variants => {
            if (!controller.signal.aborted) setModalVariantScope({
                vulnId: openAgentVulnerabilityId,
                projectId: currentProjectId,
                ids: variants.filter(variant => !currentProjectId || variant.project_id === currentProjectId).map(variant => variant.id),
            });
        }).catch(() => {
            if (!controller.signal.aborted) setModalVariantScope(null);
        });
        return () => controller.abort();
    }, [agentOpen, openAgentVulnerabilityId, currentProjectId]);

    const agentContext: AgentContext = {
        page: tab,
        projectId: currentProjectId,
        variantId: currentVariantId,
        baseVariantId: currentBaseVariantId,
        compareOperation: currentOperation,
        variantIds: currentVariantIds ?? (!currentVariantId && projectVariantScope?.projectId === currentProjectId ? projectVariantScope?.ids : undefined),
        multiOperation: currentMultiOperation,
        view: activeAgentView && {
            ...activeAgentView,
            matchingVariantIds: openAgentVulnerabilityId && modalVariantScope?.vulnId === openAgentVulnerabilityId && modalVariantScope.projectId === currentProjectId
                ? modalVariantScope.ids : undefined,
        },
    };

    // Navigation intent for the current location, set by the page that
    // navigated here. Reading it during render (instead of resetting state in
    // an effect) guarantees the destination's first render already has the
    // right filter, so a plain nav-bar click can never make it
    // mount with leftovers from an earlier visit.
    const navState = (location.state ?? null) as ExplorerNavState | null;
    const vulnFilter = navState?.vulnFilter;
    const drillDownCondition = vulnFilter?.label === 'Package' ? vulnFilter.matchCondition : undefined;
    const drillDownCandidates = useMemo(() => {
        if (vulnFilter?.label !== 'Package') return undefined;
        const { value: packageId, packageVariantIds } = vulnFilter;
        const ids = new Set(pkgs.filter(pkg => pkg.id === packageId && (
            !packageVariantIds || pkg.inventoryVariantIds?.some(id => packageVariantIds.includes(id))
        )).flatMap(pkg => pkg.findingVulnerabilityIds ?? []));
        return vulns.filter(vuln => {
            if (!ids.has(vuln.id)) return false;
            const targets = vuln.packages_status_by_variant ?? vuln.packages_current_by_variant;
            return !packageVariantIds || packageVariantIds.some(id => targets?.[id]?.includes(packageId));
        });
    }, [pkgs, vulns, vulnFilter]);
    const [conditionResult, setConditionResult] = useState<{
        condition: string;
        evidence: Vulnerability[];
        ids?: Set<string>;
        error?: string;
    }>();
    useEffect(() => {
        if (!drillDownCondition || !drillDownCandidates?.length) return;
        const controller = new AbortController();
        Vulnerabilities.matchCondition(drillDownCondition, drillDownCandidates, controller.signal).then(ids => {
            if (!controller.signal.aborted) {
                setConditionResult({ condition: drillDownCondition, evidence: drillDownCandidates, ids: new Set(ids) });
            }
        }).catch(error => {
            if (!controller.signal.aborted) {
                setConditionResult({
                    condition: drillDownCondition, evidence: drillDownCandidates,
                    error: error instanceof Error ? error.message : 'Unable to evaluate match condition',
                });
            }
        });
        return () => controller.abort();
    }, [drillDownCondition, drillDownCandidates]);
    const currentConditionResult = conditionResult?.condition === drillDownCondition
        && conditionResult?.evidence === drillDownCandidates ? conditionResult : undefined;
    const packageFindingIds = useMemo(() => {
        const matches = currentConditionResult?.ids;
        return drillDownCandidates?.filter(vuln => !drillDownCondition || matches?.has(vuln.id))
            .map(vuln => vuln.id);
    }, [drillDownCandidates, drillDownCondition, currentConditionResult]);

    // Accepts a plain string to match Metrics' existing setTab prop contract;
    // every caller passes one of our known tab keys.
    function handleTabChange(newTab: string) {
        navigate(ROUTES[newTab as TabKey] ?? ROUTES.metrics);
    }

    return (
        <div className="w-screen h-screen bg-gray-200 dark:bg-neutral-800 dark:text-[#eee] flex flex-col overflow-hidden">
            <a
                href="#main-content"
                className="sr-only focus:not-sr-only focus:absolute focus:z-[100] focus:top-2 focus:left-2 focus:px-4 focus:py-2 focus:bg-cyan-800 focus:text-white focus:rounded focus:text-sm focus:font-semibold"
            >
                Skip to content
            </a>
            <header ref={navigation}>
                <NavigationBar
                    key={selectorKey}
                    defaultProject={defaultConfig.project}
                    defaultVariant={defaultConfig.variant}
                    defaultScope={frontendScope}
                    includeOutdated={includeOutdated}
                    loadingScope={isLoadingData}
                    onApply={handleApply}
                    trackedScanCount={trackedScanCount}
                    finishedScanCount={finishedScanCount}
                    activeScanCount={activeScanCount}
                    onOpenOperationQueue={() => setOperationQueueOpen(true)}
                    isAgentOpen={agentOpen}
                    onToggleAgent={() => setAgentOpen(open => !open)}
                />
            </header>
            <OperationQueueModal isOpen={operationQueueOpen} onClose={() => setOperationQueueOpen(false)} />
            <ModalShell
                isOpen={!agentOpen && tab === 'metrics' && setupRequirement !== null}
                title={setupRequirement?.kind === 'project'
                    ? 'Add your first project'
                    : setupRequirement?.kind === 'variant'
                        ? 'Add a project variant'
                        : 'Unable to check setup'}
                onClose={() => setSetupRequirement(null)}
                testId="setup-required-popup"
                size="compact"
            >
                <p className="text-sm text-gray-600 dark:text-gray-300">
                    {setupRequirement?.kind === 'project'
                        ? 'Projects organize your software variants, vulnerability data, scans, and assessments. Create one to get started.'
                        : setupRequirement?.kind === 'variant'
                            ? 'VulnScout needs a variant before it can display metrics for your project.'
                            : 'VulnScout could not load the project list. Check the connection and try again.'}
                </p>
                <div className="mt-5 flex justify-end gap-2">
                    <button
                        type="button"
                        onClick={() => { setSetupRequirement(null); setAgentOpen(true); }}
                        className="rounded-md border border-sky-700 px-4 py-2 text-sm font-semibold text-sky-700 hover:bg-sky-50 dark:text-sky-300 dark:hover:bg-neutral-800"
                    >
                        Ask agent
                    </button>
                    <button
                        type="button"
                        onClick={() => {
                            if (setupRequirement?.kind === 'error') {
                                void loadSetupRequirement();
                                return;
                            }
                            if (setupRequirement?.kind === 'variant') {
                                navigate(settingsProjectPath(setupRequirement.projectId));
                            } else {
                                navigate(ROUTES.settings, { state: { openNewProject: true } satisfies SettingsNavState });
                            }
                        }}
                        className="rounded-md bg-sky-700 px-4 py-2 text-sm font-semibold text-white hover:bg-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-400"
                    >
                        {setupRequirement?.kind === 'error' ? 'Retry' : 'Go to settings'}
                    </button>
                </div>
            </ModalShell>

            <div className="flex flex-1 min-h-0">
            <main ref={mainContent} id="main-content" tabIndex={-1} aria-label={tabLabels[tab] ?? 'Content'} className="relative flex-1 min-w-0 flex flex-col overflow-hidden outline-none">
            <div className="px-8 pt-4">
                <MessageBanner
                    type={bannerType}
                    message={bannerMessage}
                    isVisible={bannerVisible}
                    onClose={closeBanner}
                />
            </div>

            {isLoadingData && (
                <div className="absolute inset-0 z-50 flex items-center justify-center bg-black/40">
                    <div className="flex flex-col items-center gap-3 text-white">
                        <div className="w-10 h-10 border-4 border-white border-t-transparent rounded-full animate-spin" aria-hidden="true"></div>
                        <span className="text-sm font-semibold">{loadingMessage}</span>
                    </div>
                </div>
            )}

            <div className="p-5 flex-1 overflow-auto">
                {currentConditionResult?.error && (
                    <p role="alert" className="mb-3 text-red-600 dark:text-red-400">{currentConditionResult.error}</p>
                )}
                <Routes>
                <Route path={ROUTES.metrics} element={
                    <Metrics
                        key={evidenceKey}
                        packages={pkgs}
                        vulnerabilities={vulns}
                        includeOutdated={includeOutdated}
                        goToVulnsTabWithFilter={goToVulnsTabWithFilter}
                        appendAssessment={appendAssessment}
                        patchVuln={patchVuln}
                        setTab={handleTabChange}
                        appendCVSS={appendCVSS}
                        projectId={currentProjectId}
                        variantId={currentVariantId}
                        baseVariantId={currentBaseVariantId}
                        compareOperation={currentOperation}
                        variantIds={currentVariantIds}
                        multiOperation={currentMultiOperation}
                        onAgentContextChange={setMetricsAgentView}
                    />
                } />
                <Route path={ROUTES.packages} element={
                    <TablePackages
                        key={evidenceKey}
                        packages={pkgs}
                        vulnerabilities={vulns}
                        includeOutdated={includeOutdated}
                        preferenceScopeKey={tablePreferenceScopeKey}
                        onAgentContextChange={setPackagesAgentView}
                        onShowVulns={showVulnsForPackage}
                        variantId={currentBaseVariantId ?? currentVariantId}
                        projectId={currentProjectId}
                        variantIds={currentVariantIds}
                        compareVariantId={currentBaseVariantId ? currentVariantId : undefined}
                        operation={currentBaseVariantId ? currentOperation : currentMultiOperation}
                        dataRevision={dataRevision}
                    />
                } />
                <Route path={ROUTES.vulnerabilities} element={
                    <TableVulnerabilities
                        key={evidenceKey}
                        appendAssessment={appendAssessment}
                        appendCVSS={appendCVSS}
                        patchVuln={patchVuln}
                        vulnerabilities={vulns}
                        includeOutdated={includeOutdated}
                        dataRevision={dataRevision}
                        preferenceScopeKey={tablePreferenceScopeKey}
                        filterLabel={vulnFilter?.label}
                        filterValue={vulnFilter?.value}
                        filterVulnerabilityIds={packageFindingIds}
                        variantId={currentVariantId}
                        projectId={currentProjectId}
                        baseVariantId={currentBaseVariantId}
                        compareOperation={currentOperation}
                        variantIds={currentVariantIds}
                        multiOperation={currentMultiOperation}
                        missingEuvdDataBannerDismissed={missingEuvdDataBannerDismissed}
                        onMissingEuvdDataBannerDismissedChange={setMissingEuvdDataBannerDismissed}
                        missingPublishedDateDataBannerDismissed={missingPublishedDateDataBannerDismissed}
                        onMissingPublishedDateDataBannerDismissedChange={setMissingPublishedDateDataBannerDismissed}
                        onAgentContextChange={setVulnerabilityAgentView}
                    />
                } />
                <Route path={ROUTES.scans} element={
                    <ScanHistory
                        onAgentContextChange={setScansAgentView}
                        variantId={currentVariantId}
                        projectId={currentVariantId ? undefined : currentProjectId}
                        variantIds={currentVariantIds}
                        onScanComplete={handleScanComplete}
                    />
                } />
                <Route path={ROUTES.refresh} element={
                    <RefreshOverview key={`${currentProjectId}-${currentVariantId}`} projectId={currentProjectId} variantId={currentVariantId}
                        vulnerabilities={includeOutdated ? currentVulns : vulns}
                        baseVariantId={currentBaseVariantId} compareOperation={currentOperation}
                        variantIds={currentVariantIds} multiOperation={currentMultiOperation}
                        comparisonScope={!!currentBaseVariantId || (currentVariantIds?.length ?? 0) > 1} dataRevision={dataRevision} />
                } />
                <Route path={ROUTES.review} element={
                    <Review variantId={currentVariantId} projectId={currentVariantId ? undefined : currentProjectId} onAssessmentChanged={handleAssessmentChanged} onAgentContextChange={setReviewAgentView} />
                } />
                <Route path={ROUTES.exports} element={
                    <Exports variantId={currentVariantId} projectId={currentProjectId} variantIds={currentVariantIds} onAgentContextChange={setExportsAgentView} />
                } />
                <Route path={`${ROUTES.settings}/*`} element={
                    <Settings onAgentContextChange={setSettingsAgentView} onDataChanged={(message) => {
                        if (message) setLoadingMessage(message);
                        Config.get().then(config => setDefaultConfig(config)).catch(() => {});
                        loadSetupRequirement();
                        setSelectorKey(k => k + 1);
                        void loadSelectedScope();
                    }} projectId={currentProjectId} onLoadingMessage={(msg) => {
                        if (msg) {
                            setLoadingMessage(msg);
                            setIsLoadingData(true);
                        } else {
                            setIsLoadingData(false);
                            setLoadingMessage("Loading data...");
                        }
                    }} />
                } />
                <Route path={ROUTES.ai} element={<AIContext scope={aiContextScope} onAgentContextChange={setAiAgentView} />} />
                <Route path="*" element={<NotFound />} />
                </Routes>
            </div>
            </main>
            {(agentOpen || agentMounted) && <aside ref={agentPanel} id="agent-panel" data-modal-companion tabIndex={-1} role={agentOverlay ? 'dialog' : 'complementary'} aria-modal={agentOverlay && agentOpen ? true : undefined} aria-label="Agent chat" hidden={!agentOpen} onKeyDown={event => {
                if (event.target instanceof Element && event.target.closest('dialog[open]')) return;
                if (event.key === 'Escape') {
                    event.preventDefault();
                    event.stopPropagation();
                    setAgentOpen(false);
                }
                if (event.key === 'Tab' && agentOverlay) {
                    event.stopPropagation();
                    const controls = Array.from(event.currentTarget.querySelectorAll<HTMLElement>('button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex="0"]')).filter(element => element.getClientRects().length > 0);
                    const first = controls[0];
                    const last = controls[controls.length - 1];
                    if (event.shiftKey && (document.activeElement === first || document.activeElement === event.currentTarget)) {
                        event.preventDefault();
                        last?.focus();
                    } else if (!event.shiftKey && (document.activeElement === last || document.activeElement === event.currentTarget)) {
                        event.preventDefault();
                        first?.focus();
                    }
                }
            }} className={`fixed inset-0 z-[110] h-dvh w-full max-w-full border-l border-neutral-200 bg-white outline-none dark:border-neutral-700 dark:bg-neutral-950 lg:relative lg:inset-auto lg:h-auto lg:w-[400px] lg:shrink-0 xl:w-[440px] 2xl:w-[480px] ${agentDocked ? 'lg:shadow-2xl' : 'lg:z-auto'}`}>
                <AgentChat active={agentOpen} context={agentContext} onClose={() => setAgentOpen(false)} />
            </aside>}
            </div>
        </div>
    )
}

export default Explorer
