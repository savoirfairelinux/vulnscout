import type { ComparisonScope, Vulnerability, VulnerabilityPatch } from "../handlers/vulnerabilities";
import type { CVSS } from "../handlers/vulnerabilities";
import Vulnerabilities, { asCVSS, patchAssessments, patchEffort } from "../handlers/vulnerabilities";
import type { AiAssessmentEdits, Assessment, AssessmentTargetPair } from "../handlers/assessments";
import Assessments, { asAssessment, isMultiTarget, appliesToVariant, assessmentPackagesInVariant, coversTarget, reconcileTargetPairs, sharesNotesWithNewTargets } from "../handlers/assessments";
import { escape } from "lodash-es";
import CvssGauge from "./CvssGauge";
import CustomCvss from "./CustomCvss";
import MessageBanner from "./MessageBanner";
import SeverityTag from "./SeverityTag";
import StatusEditor from "./StatusEditor";
import type { PostAssessment } from './StatusEditor';
import TimeEstimateEditor from "./TimeEstimateEditor";
import type { PostTimeEstimate } from "./TimeEstimateEditor";
import Iso8601Duration from '../handlers/iso8601duration';
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { faBox, faChevronDown, faChevronLeft, faChevronRight, faPenToSquare, faTrash, faPlus, faCircleQuestion, faBook, faRotate, faCheck, faRobot, faCopy, faWandMagicSparkles } from "@fortawesome/free-solid-svg-icons";
import ConfirmationModal from "./ConfirmationModal";
import ConfirmSharedAssessmentNotes from "./ConfirmSharedAssessmentNotes";
import AssessmentReviews, { verdictOf } from "../handlers/assessmentReviews";
import type { AssessmentReview } from "../handlers/assessmentReviews";
import EditAssessment from "./EditAssessment";
import EditAiAssessment from "./EditAiAssessment";
import type { EditAssessmentData } from "./EditAssessment";
import HelpPopover from "./HelpPopover";
import Variants from '../handlers/variant';
import { formatSourceName } from '../helpers/sourceNames';
import { useDocUrl } from '../helpers/useDocUrl';
import { splitPkgId, formatPkgId, extractSupplierName } from '../helpers/pkgId';
import type { Variant } from '../handlers/variant';
import { useState, useEffect, useLayoutEffect, useRef, useCallback, useMemo } from "react";
import { refreshIndividual } from "../handlers/individualRefresh";
import ModalShell, { ModalActions, ModalButton } from "./ModalShell";
import { agentActionState as queueActionState, enqueueAgentActions, openAgentChat } from '../handlers/agentQueue';
import AgentActionButton from './AgentActionButton';
import useAgentQueue from '../hooks/useAgentQueue';
import { type AgentAction, type AgentActionState, type AgentContext } from "../types/agent";
import useAgentWriteRefresh from "../hooks/useAgentWriteRefresh";
import { assessmentKey } from "../helpers/aiAssessment";
import { assessmentReviewKey } from "../helpers/aiAssessmentReview";
import VulnHistory from "./VulnHistory";
import RefreshIndicators, { activeIndicators, addedEntries, cvssIndicators, indicatorsFor } from "../handlers/refreshIndicators";
import type { VulnerabilityRefreshIndicators } from "../handlers/refreshIndicators";
import { EntryRefreshIndicator, FieldRefreshIndicator } from "./RefreshIndicator";

type Props = {
    vuln: Vulnerability;
    detailsLoading?: boolean;
    detailsError?: boolean;
    isEditing?: boolean;
    readOnly?: boolean;
    onClose: () => void;
    appendAssessment: (added: Assessment) => void;
    appendCVSS: (vulnId: string, vector: string) => CVSS | null;
    patchVuln: (vulnId: string, patch: VulnerabilityPatch) => void;
    vulnerabilities?: Vulnerability[];
    currentIndex?: number;
    onNavigate?: (index: number) => void;
    variantId?: string;
    projectId?: string;
    comparisonScope?: ComparisonScope;
    includeOutdated?: boolean;
};

// How long the inline "Copied" confirmation stays next to a copy button.
const COPIED_FEEDBACK_MS = 2000;

const hasAssessmentText = (value: string | null | undefined): boolean => Boolean(value?.trim());

const dt_options: Intl.DateTimeFormatOptions = {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    hour: 'numeric',
    minute: 'numeric',
    timeZoneName: 'shortOffset'
};

// Tailwind classes for a simplified-status badge, matching the palette used
// across the app (red = exploitable, amber = pending, green = not affected).
const statusBadgeClass = (status: string): string => {
    switch (status) {
        case 'Exploitable':
            return 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-300';
        case 'Pending Assessment':
            return 'bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-300';
        case 'Not affected':
            return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300';
        case 'Fixed':
            return 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-300';
        default:
            return 'bg-gray-200 text-gray-800 dark:bg-gray-700 dark:text-gray-300';
    }
};

const originLabel = (origin: string): string => {
    switch (origin) {
        case 'custom':
            return 'User';
        case 'sbom':
            return 'SBOM';
        default:
            return origin ? formatSourceName(origin) : 'Unknown';
    }
};

const originBadgeClass = (origin: string): string => {
    switch (origin) {
        case 'custom':
            return 'bg-slate-200 text-slate-800 dark:bg-slate-600 dark:text-slate-100';
        case 'sbom':
            return 'bg-blue-200 text-blue-900 dark:bg-blue-800 dark:text-blue-100';
        case 'scc':
            return 'bg-sky-100 text-sky-800 dark:bg-sky-900 dark:text-sky-300';
        case 'grype':
            return 'bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-300';
        case 'yocto_cve_check':
            return 'bg-teal-100 text-teal-800 dark:bg-teal-900 dark:text-teal-300';
        case 'nvd':
        case 'nvd_cpe':
            return 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-300';
        case 'osv':
            return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300';
        default:
            return 'bg-gray-200 text-gray-800 dark:bg-gray-700 dark:text-gray-300';
    }
};



type StatusSortKey = 'variant' | 'package' | 'status' | 'justification' | 'impact' | 'notes' | 'workaround';

type VariantFinding = {
    findingId: string;
    pkg: string;
    outdated: boolean;
};

type VariantScopedSnapshot = {
    variantId: string;
    variantName: string;
    hasEffort: boolean;
    effort: {
        optimistic?: string;
        likely?: string;
        pessimistic?: string;
    };
    customCvss: CVSS[];
};

type PendingAiEditTransition =
    | { kind: "switch"; row: Assessment }
    | { kind: "exit" };

  function VulnModal(props: Readonly<Props>) {
        const { vuln, detailsLoading = false, detailsError = false, isEditing: initialIsEditing, readOnly = false, onClose, appendAssessment, appendCVSS, vulnerabilities, currentIndex, onNavigate, variantId, projectId, comparisonScope, includeOutdated = false } = props;
    // Full-row saves belong to the snapshot the modal opened with. Its callback
    // carries that revision so Explorer can reread instead of installing a stale row.
    const [patchVuln] = useState(() => props.patchVuln);
    const isComparison = !!comparisonScope?.baseVariantId || (comparisonScope?.variantIds?.length ?? 0) > 1;
    const docUrl = useDocUrl("interactive-mode.html#vulnerability-details");
    const [isEditing, setIsEditing] = useState(initialIsEditing);
    const agentMessageQueue = useAgentQueue();
    const [showCustomCvss, setShowCustomCvss] = useState(false);
    const [clearTimeFields, setClearTimeFields] = useState(false);
    const [clearAssessmentFields, setClearAssessmentFields] = useState(false);
    const [showConfirmClose, setShowConfirmClose] = useState(false);
    const [newAssessmentIds, setNewAssessmentIds] = useState<Set<string>>(new Set());
    const [pendingNavigation, setPendingNavigation] = useState<number | null>(null);
    const [editingAssessmentId, setEditingAssessmentId] = useState<string | null>(null);
    const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
    const [assessmentToDelete, setAssessmentToDelete] = useState<Assessment | null>(null);
    const [showShortcutHelper, setShowShortcutHelper] = useState(false);
    const [showCpeHint, setShowCpeHint] = useState(false);
    const [showCpeList, setShowCpeList] = useState(false);
    const [availableVariants, setAvailableVariants] = useState<Variant[]>([]);
    const [variantsLoadedForVulnId, setVariantsLoadedForVulnId] = useState<string | null>(null);
    const [allVulnAssessments, setAllVulnAssessments] = useState<Assessment[]>([]);
    const [assessmentRows, setAssessmentRows] = useState<Assessment[]>([]);
    const [selectedTargetVariantIds, setSelectedTargetVariantIds] = useState<string[]>([]);
    const [variantSnapshots, setVariantSnapshots] = useState<VariantScopedSnapshot[]>([]);
    const [variantPackageMap, setVariantPackageMap] = useState<Record<string, string[]>>({});
    const [variantFindingsMap, setVariantFindingsMap] = useState<Record<string, VariantFinding[]>>({});
    // True once the active-SBOM package list has been fetched for every variant,
    // so deprecated packages can reliably be split into their own table.
    const [variantPackageMapLoaded, setVariantPackageMapLoaded] = useState(false);
    const [variantPackageMapError, setVariantPackageMapError] = useState<string | null>(null);
    const [statusSort, setStatusSort] = useState<{ key: StatusSortKey; dir: 'asc' | 'desc' } | null>(null);
    const [snapshotVersion, setSnapshotVersion] = useState(0);
    const snapshotController = useRef<AbortController | null>(null);
    const [submittingMessage, setSubmittingMessage] = useState<string | null>(null);
    const [editingAssessment, setEditingAssessment] = useState<Assessment | null>(null);
    const editInFlight = useRef(false);
    const [pendingTargetEdit, setPendingTargetEdit] = useState<{
        kind: 'delete' | 'share-notes';
        data: EditAssessmentData;
        targets?: AssessmentTargetPair[];
    } | null>(null);
    // Whether editingAssessment came from the server's assessment listing (whose
    // targets are real AssessmentTarget rows, always variant-scoped) rather
    // than the client-side fallback used before that response lands (whose
    // targets are synthesized and may have no variant at all). Reconcile only
    // applies to a real variant scope; an assessment with none must still go
    // through the legacy per-row PUT below.
    const [editingAssessmentIsServerConfirmed, setEditingAssessmentIsServerConfirmed] = useState(false);
    const [reviews, setReviews] = useState<Record<string, AssessmentReview[]>>({});
    const [reviewToDiscard, setReviewToDiscard] = useState<AssessmentReview | null>(null);

    const agentActionState = (key: string): AgentActionState | undefined =>
        queueActionState(agentMessageQueue, item => item.key === key);

    /** Queue an AI action in its own conversation of the agent chat, which opens beside this modal. */
    const queueAgentAction = async (action: AgentAction, key: string) => {
        setIsEditing(true);
        const existing = agentActionState(key);
        if (existing) {
            openAgentChat(existing.taskId);
            return;
        }
        try {
            const { requests, skipped } = await enqueueAgentActions([action], {
                conversation: 'per-action', source: `Vulnerability ${vuln.id}`, context: assessmentAgentContext,
            });
            openAgentChat(requests[0]?.id ?? skipped[0]?.request_id);
        } catch (error) {
            showMessage(error instanceof Error ? error.message : 'Unable to queue the AI request.', 'error');
        }
    };

    const assessWithAiState = (targets: AssessmentTargetPair[]) => agentActionState(assessmentKey(vuln.id, targets));

    const assessWithAi = (targets: AssessmentTargetPair[]) => {
        if (!targets.length) {
            showMessage(`No active assessment targets for ${vuln.id}.`, 'error');
            return;
        }
        const variantIds = new Set<string>();
        for (const target of targets) {
            if (!target.variant_id) {
                showMessage(`No active variant for assessment target ${target.package}.`, 'error');
                return;
            }
            variantIds.add(target.variant_id);
        }
        const context: AgentContext = { ...assessmentAgentContext, variantId: undefined,
            variantIds: projectId ? [...variantIds] : undefined };
        void queueAgentAction({ kind: 'assess', vuln_id: vuln.id, targets, context }, assessmentKey(vuln.id, targets));
    };

    const reviewWithAi = (assessment: Assessment) => {
        void queueAgentAction({ kind: 'review', assessment_id: assessment.id }, assessmentReviewKey(assessment.id));
    };

    const assessmentAgentContext: AgentContext = {
        page: 'vulnerabilities', projectId, variantId,
        view: { openVulnerabilityId: vuln.id, matchingVariantIds: availableVariants.map(variant => variant.id) },
    };

    // Project-scoped package list: prefer packages_current (scoped to
    // the active scan context) and fall back to the full list.
    const projectPackages = vuln.packages_current_by_variant !== undefined || vuln.packages_current?.length > 0
        ? vuln.packages_current : vuln.packages;

    useEffect(() => {
        const closeCpeHint = (event: MouseEvent) => {
            const target = event.target;
            if (target instanceof Element && !target.closest('[data-cpe-hint]')) {
                setShowCpeHint(false);
            }
        };
        if (showCpeHint) {
            document.addEventListener('mousedown', closeCpeHint);
        }
        return () => document.removeEventListener('mousedown', closeCpeHint);
    }, [showCpeHint]);

    // Each visit has its own identity, including when navigating A -> B -> A.
    const assessmentScope = useMemo(() => ({ vulnId: vuln.id, projectId, variantId }),
        [vuln.id, projectId, variantId]);
    const activeScope = useRef<typeof assessmentScope | null>(null);
    const generations = useRef({ reviews: 0, rows: 0, full: 0, edit: 0 });
    useLayoutEffect(() => {
        activeScope.current = assessmentScope;
        return () => { activeScope.current = null; };
    }, [assessmentScope]);
    const beginRequest = useCallback((kind: keyof typeof generations.current) => {
        if (activeScope.current !== assessmentScope) return () => false;
        const generation = ++generations.current[kind];
        return () => activeScope.current === assessmentScope && generations.current[kind] === generation;
    }, [assessmentScope]);

    // Reviews are keyed by assessment ID and rendered beneath their assessment.
    // Re-run after any assessment mutation, not just on scope change: a
    // review's `is_stale` flag is derived server-side from the assessment's
    // current content, so an edit/delete/approve leaves the previously
    // fetched review stale-flag stale (pun intended) until this refetches.
    const refreshReviews = useCallback(() => {
        const current = beginRequest("reviews");
        return AssessmentReviews.fetchForScope(variantId, projectId, vuln.id)
            .then(data => { if (current()) setReviews(data); })
            .catch(() => { if (current()) setReviews({}); });
    }, [beginRequest, variantId, projectId, vuln.id]);

    useEffect(() => {
        setReviews({});
        refreshReviews();
    }, [refreshReviews]);

    // Fetch variants that have a finding for this specific vulnerability,
    // filtered to the current project when a projectId is provided.
    useEffect(() => {
        const controller = new AbortController();
        setAvailableVariants([]);
        setVariantsLoadedForVulnId(null);
        Variants.listByVuln(vuln.id, controller.signal).then(variants => {
            if (controller.signal.aborted) return;
            if (projectId) {
                setAvailableVariants(variants.filter(v => v.project_id === projectId));
            } else {
                setAvailableVariants(variants);
            }
            setVariantsLoadedForVulnId(vuln.id);
        }).catch(() => {});
        return () => controller.abort();
    }, [vuln.id, projectId]);

    // Fetch all assessments for this vulnerability in the current project so
    // its history remains complete when the Explorer is variant-scoped.
    useEffect(() => {
        const controller = new AbortController();
        const current = beginRequest("full");
        setAllVulnAssessments([]);
        const projectQuery = projectId ? `?project_id=${encodeURIComponent(projectId)}` : '';
        fetch(import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vuln.id)}/assessments${projectQuery}`, { mode: 'cors', signal: controller.signal })
            .then(r => r.json())
            .then((data: any[]) => {
                if (current() && !controller.signal.aborted && Array.isArray(data)) {
                    const fullAssessments = data.flatMap(asAssessment).filter((a): a is Assessment => !Array.isArray(a));
                    const fullById = new Map(fullAssessments.map(a => [a.id, a]));
                    // Keep the Explorer's current scope, but replace its compact
                    // assessment rows with the full records used by the modal.
                    vuln.assessments = vuln.assessments.map(a => fullById.get(a.id) ?? a);
                    setAllVulnAssessments(fullAssessments);
                }
            })
            .catch(() => {});
        return () => controller.abort();
    }, [beginRequest, vuln, projectId]);

    // Re-fetch the full assessment list after an assessment mutation (reconcile,
    // approve/reject, delete) so vuln.assessments/allVulnAssessments — and
    // therefore the status table above the history — reflect the write.
    // vuln.assessments is rebuilt from the returned list rather than patched
    // by id, because a reconcile can create and delete rows: a merge by id
    // would keep deleted records and miss the new ones. Returns the list
    // scoped the way the modal is scoped, which is what callers must use to
    // recompute the vulnerability status summary.
    const refreshAllVulnAssessments = useCallback(async (): Promise<Assessment[] | null> => {
        const current = beginRequest("full");
        const projectQuery = projectId ? `?project_id=${encodeURIComponent(projectId)}` : '';
        try {
            const r = await fetch(import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vuln.id)}/assessments${projectQuery}`, { mode: 'cors' });
            const data = await r.json();
            if (current() && Array.isArray(data)) {
                const fullAssessments = data.flatMap(asAssessment).filter((a): a is Assessment => !Array.isArray(a));
                const scopedAssessments = variantId && !comparisonScope?.baseVariantId
                    ? fullAssessments.filter(a => appliesToVariant(a, variantId))
                    : fullAssessments;
                vuln.assessments = scopedAssessments;
                setAllVulnAssessments(fullAssessments);
                return scopedAssessments;
            }
        } catch {
            // Keep whatever was previously loaded.
        }
        return null;
    }, [beginRequest, vuln, projectId, variantId, comparisonScope?.baseVariantId]);

    // Fetch server-built assessment rows for this vulnerability (Task 8/11),
    // replacing the old client-side grouping heuristic. When this request is
    // still pending, empty, or fails, the render below falls back to building
    // rows from allVulnAssessments/vuln.assessments locally so history still renders.
    const refreshAssessmentRows = useCallback(async () => {
        const current = beginRequest("rows");
        try {
            const rows = await Assessments.listByVuln(vuln.id, projectId);
            if (current()) setAssessmentRows(Array.isArray(rows) ? rows : []);
        } catch {
            // Keep whatever was previously loaded; the render's fallback path
            // covers the case where nothing ever loaded successfully.
        }
    }, [beginRequest, vuln.id, projectId]);

    useEffect(() => {
        setAssessmentRows([]);
        void refreshAssessmentRows();
    }, [refreshAssessmentRows]);

    // In all-variants mode, default to all variant targets for custom CVSS/time edits.
    useEffect(() => {
        if (variantId || availableVariants.length === 0) {
            setSelectedTargetVariantIds([]);
            return;
        }
        setSelectedTargetVariantIds(availableVariants.map(v => v.id));
    }, [variantId, vuln.id, availableVariants]);

    const variantIdsKey = useMemo(
        () => availableVariants.map(v => v.id).sort().join(','),
        [availableVariants]
    );

    const variantNameById = useMemo(
        () => new Map(availableVariants.map(v => [v.id, v.name])),
        [availableVariants]
    );

    // Build per-variant snapshots so the modal can show where custom CVSS and
    // effort differ across variants directly in all-variants mode.
    const refreshSnapshots = useCallback(() => {
        snapshotController.current?.abort();
        const controller = new AbortController();
        snapshotController.current = controller;
        const signal = controller.signal;
        if (variantId || availableVariants.length === 0) {
            setVariantSnapshots([]);
            return;
        }
        if (variantsLoadedForVulnId !== vuln.id) {
            return;
        }

        return (async () => {
            try {
                const url = new URL(
                    import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vuln.id)}/variant-snapshots`,
                    window.location.href
                );
                if (projectId) {
                    url.searchParams.set('project_id', projectId);
                }
                const response = await fetch(url.toString(), { mode: 'cors', signal });
                if (!response.ok) {
                    if (!signal.aborted) setVariantSnapshots([]);
                    return;
                }
                const data = await response.json();
                if (!Array.isArray(data)) {
                    if (!signal.aborted) setVariantSnapshots([]);
                    return;
                }

                const snapshots = data
                    .filter((entry: any) => variantNameById.has(entry?.variant_id))
                    .map((entry: any): VariantScopedSnapshot => {
                        const customCvss: CVSS[] = Array.isArray(entry?.custom_cvss)
                            ? entry.custom_cvss.flatMap(asCVSS)
                            : [];

                        const optimisticDuration = typeof entry?.effort?.optimistic === 'string'
                            ? new Iso8601Duration(entry.effort.optimistic) : undefined;
                        const likelyDuration = typeof entry?.effort?.likely === 'string'
                            ? new Iso8601Duration(entry.effort.likely) : undefined;
                        const pessimisticDuration = typeof entry?.effort?.pessimistic === 'string'
                            ? new Iso8601Duration(entry.effort.pessimistic) : undefined;
                        const hasEffort = [optimisticDuration, likelyDuration, pessimisticDuration].some((duration) => {
                            return typeof duration?.total_seconds === 'number' && duration.total_seconds > 0;
                        });

                        return {
                            variantId: entry.variant_id,
                            variantName: variantNameById.get(entry.variant_id) ?? entry.variant_id,
                            hasEffort,
                            effort: {
                                optimistic: optimisticDuration && optimisticDuration.total_seconds > 0 ? optimisticDuration.formatHumanShort() : undefined,
                                likely: likelyDuration && likelyDuration.total_seconds > 0 ? likelyDuration.formatHumanShort() : undefined,
                                pessimistic: pessimisticDuration && pessimisticDuration.total_seconds > 0 ? pessimisticDuration.formatHumanShort() : undefined,
                            },
                            customCvss,
                        };
                    });

                if (!signal.aborted) {
                    setVariantSnapshots(snapshots);
                }
            } catch {
                if (!signal.aborted) setVariantSnapshots([]);
            }
        })();

    }, [variantId, availableVariants, variantNameById, variantsLoadedForVulnId, vuln.id, projectId]);

    useEffect(() => {
        void refreshSnapshots();
        return () => snapshotController.current?.abort();
    }, [refreshSnapshots, snapshotVersion]);

    useAgentWriteRefresh(() => Promise.allSettled([
        refreshAllVulnAssessments(), refreshAssessmentRows(), refreshReviews(), refreshSnapshots(),
    ]));

    useEffect(() => {
        const controller = new AbortController();
        const signal = controller.signal;
        setVariantPackageMapLoaded(false);
        setVariantPackageMapError(null);
        setVariantPackageMap({});
        setVariantFindingsMap({});
        if (availableVariants.length === 0) {
            // Only mark as loaded once we know variants have been resolved.
            // If variants are still loading (variantsLoadedForVulnId !== vuln.id),
            // keep variantPackageMapLoaded = false to avoid a premature
            // "all packages deprecated" flash when the map is empty but
            // variants haven't arrived yet.
            if (variantsLoadedForVulnId === vuln.id) {
                setVariantPackageMap({});
                setVariantPackageMapLoaded(true);
            }
            return;
        }
        if (variantsLoadedForVulnId !== vuln.id) {
            return;
        }
        (async () => {
            try {
                const url = new URL(
                    import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vuln.id)}/variant-active-packages`,
                    window.location.href
                );
                if (projectId) {
                    url.searchParams.set('project_id', projectId);
                }
                const response = await fetch(url.toString(), { mode: 'cors', signal });
                if (!response.ok) throw new Error(`HTTP ${response.status}`);
                const data = await response.json();
                if (!Array.isArray(data)) throw new Error("Invalid compatibility response");
                const map: Record<string, string[]> = {};
                const findingsMap: Record<string, VariantFinding[]> = {};
                for (const entry of data) {
                    if (entry && typeof entry.variant_id === 'string' && Array.isArray(entry.active_packages)) {
                        map[entry.variant_id] = entry.active_packages.filter((p: unknown): p is string => typeof p === 'string');
                        if (Array.isArray(entry.findings)) {
                            findingsMap[entry.variant_id] = entry.findings.flatMap((finding: any): VariantFinding[] => {
                                if (typeof finding?.finding_id !== 'string' || typeof finding?.package !== 'string') return [];
                                return [{
                                    findingId: finding.finding_id,
                                    pkg: finding.package,
                                    outdated: finding.outdated === true,
                                }];
                            });
                        }
                    }
                }
                if (!signal.aborted) {
                    setVariantPackageMap(map);
                    setVariantFindingsMap(findingsMap);
                    setVariantPackageMapError(null);
                    setVariantPackageMapLoaded(true);
                }
            } catch {
                if (!signal.aborted) {
                    setVariantPackageMap({});
                    setVariantFindingsMap({});
                    setVariantPackageMapError("Unable to load target compatibility. Try again.");
                    setVariantPackageMapLoaded(true);
                }
            }
        })();
        return () => { controller.abort(); };
    // availableVariants.length is read inside but the fetch is intentionally
    // keyed off the stable variantIdsKey memo, not the array identity.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [variantIdsKey, variantsLoadedForVulnId, vuln.id, projectId]);

    const [hasTimeChanges, setHasTimeChanges] = useState(false);
    const [hasAssessmentChanges, setHasAssessmentChanges] = useState(false);
    // Inline edit of a pending AI assessment before approving it.
    const [editingAiRow, setEditingAiRow] = useState<Assessment | null>(null);
    const [aiEditSaving, setAiEditSaving] = useState(false);
    const [aiEditError, setAiEditError] = useState<string | null>(null);
    const [hasAiEditChanges, setHasAiEditChanges] = useState(false);
    const [pendingAiEditTransition, setPendingAiEditTransition] =
        useState<PendingAiEditTransition | null>(null);
    const hasUnsavedChanges = hasTimeChanges || hasAssessmentChanges || hasAiEditChanges;

    // Message banner state
    const [bannerMessage, setBannerMessage] = useState("");
    const [bannerType, setBannerType] = useState<"error" | "success">("error");
    const [showBanner, setShowBanner] = useState(false);
    const [refreshing, setRefreshing] = useState(false);
    const [refreshError, setRefreshError] = useState<string | null>(null);
    const [refreshOmissions, setRefreshOmissions] = useState<string[]>([]);
    const [refreshedList, setRefreshedList] = useState<string[]>([]);
    const [historyVersion, setHistoryVersion] = useState(0);
    // Undefined while loading; reloaded with the history after a modal refresh.
    const [refreshIndicators, setRefreshIndicators] = useState<VulnerabilityRefreshIndicators | null | undefined>(undefined);
    const [refreshIndicatorsError, setRefreshIndicatorsError] = useState<string | null>(null);
    // Identifies which copy button was last used, so only that one confirms.
    const [copiedRowId, setCopiedRowId] = useState<string | null>(null);

    const copiedResetTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
    const modalRef = useRef<HTMLDivElement>(null);

    useEffect(() => {
        // force focus the modal content when the modal opens such that keyboard users can interact with it immediately
        if (modalRef.current) {
            modalRef.current.focus();
        }
    }, []);

    useEffect(() => {
        // Scroll to top when vulnerability changes
        if (modalRef.current) {
            modalRef.current.scrollTop = 0;
        }
    }, [vuln.id]);

    useEffect(() => {
        setRefreshing(false);
        setRefreshError(null);
        setRefreshedList([]);
        setRefreshOmissions([]);
    }, [vuln.id]);

    useEffect(() => {
        setEditingAiRow(null);
        setAiEditSaving(false);
        setAiEditError(null);
        setHasAiEditChanges(false);
        setPendingAiEditTransition(null);
        setPendingTargetEdit(null);
    }, [assessmentScope, isEditing]);
    useEffect(() => {
        setRefreshIndicators(undefined);
        setRefreshIndicatorsError(null);
        if (isComparison) return;
        const controller = new AbortController();
        RefreshIndicators.forVulnerability(vuln.id, { projectId, variantId }, controller.signal)
            .then(data => { if (!controller.signal.aborted) setRefreshIndicators(data); })
            .catch(error => { if (!controller.signal.aborted) setRefreshIndicatorsError(String(error)); });
        return () => controller.abort();
    }, [vuln.id, projectId, variantId, historyVersion, isComparison]);

    const liveIndicators = useMemo(() => isComparison ? [] : activeIndicators(refreshIndicators), [refreshIndicators, isComparison]);
    const newLinks = useMemo(() => addedEntries(liveIndicators, 'links'), [liveIndicators]);
    const newCpes = useMemo(() => addedEntries(liveIndicators, 'cpes'), [liveIndicators]);

    const showMessage = (message: string, type: "error" | "success") => {
        setBannerMessage(message);
        setBannerType(type);
        setShowBanner(true);
    };

    const hideBanner = () => {
        setShowBanner(false);
    };

    const handleClose = useCallback(() => {
        if (aiEditSaving) return;
        if (hasUnsavedChanges) {
            setPendingNavigation(null);
            setShowConfirmClose(true);
        } else {
            onClose();
        }
    }, [aiEditSaving, hasUnsavedChanges, onClose]);

    const handleConfirmClose = () => {
        if (aiEditSaving) return;
        setShowConfirmClose(false);
        if (pendingAiEditTransition) {
            const transition = pendingAiEditTransition;
            setPendingAiEditTransition(null);
            resetAiEdit();
            if (transition.kind === "switch") {
                setEditingAiRow(transition.row);
            } else {
                setIsEditing(false);
            }
            return;
        }
        setClearTimeFields(true);
        setTimeout(() => setClearTimeFields(false), 100);
        if (pendingNavigation !== null && onNavigate) {
            onNavigate(pendingNavigation);
            setPendingNavigation(null);
        } else {
            onClose();
        }
    };

    const handleCancelClose = () => {
        setShowConfirmClose(false);
        setPendingNavigation(null);
        setPendingAiEditTransition(null);
    };

    const navigateTo = useCallback((targetIndex: number) => {
        if (aiEditSaving) return;
        hideBanner();
        if (!vulnerabilities || currentIndex === undefined || !onNavigate) return;
        if (hasUnsavedChanges) {
            setPendingNavigation(targetIndex);
            setShowConfirmClose(true);
        } else {
            onNavigate(targetIndex);
        }
    }, [vulnerabilities, currentIndex, onNavigate, hasUnsavedChanges, aiEditSaving]);

    const canNavigatePrevious = !aiEditSaving && vulnerabilities && currentIndex !== undefined && currentIndex > 0;
    const canNavigateNext = !aiEditSaving && vulnerabilities && currentIndex !== undefined && currentIndex < vulnerabilities.length - 1;

    // Navigation info
    const navigationInfo = vulnerabilities && currentIndex !== undefined
        ? `Vulnerability ${currentIndex + 1} of ${vulnerabilities.length}`
        : null;

    const isGhsaVuln = vuln.id.toUpperCase().startsWith('GHSA-');

    const handleRefresh = useCallback(async () => {
        setRefreshing(true);
        setRefreshError(null);
        setRefreshedList([]);
        setRefreshOmissions([]);
        const reloadMetadata = async (): Promise<Partial<Vulnerability>> => {
            const details = comparisonScope || includeOutdated
                ? await Vulnerabilities.getDetails(vuln.id, variantId, projectId, undefined, comparisonScope, includeOutdated)
                : await Vulnerabilities.getDetails(vuln.id, variantId, projectId);
            if (!details) throw new Error("Failed to load refreshed vulnerability details.");
            // Refresh endpoints return global records, not the modal's project/variant scope.
            return {
                aliases: details.aliases,
                related_vulnerabilities: details.related_vulnerabilities,
                urls: details.urls,
                cpes: details.cpes,
                published: details.published,
                data_fetched_at: details.data_fetched_at,
                data_updated_at: details.data_updated_at,
                nvd_fetched_at: details.nvd_fetched_at,
                ghsa_fetched_at: details.ghsa_fetched_at,
                texts: details.texts,
                severity: details.severity,
                euvd: details.euvd,
                euvd_fetched_at: details.euvd_fetched_at,
            };
        };
        const metadataForRow = (row: Vulnerability, metadata: Partial<Vulnerability>) =>
            includeOutdated && row.packages_status_by_variant === undefined
                ? { ...metadata, texts: row.texts, severity: row.severity } : metadata;
        const latest = (...values: Array<string | undefined>) =>
            values.filter((value): value is string => Boolean(value)).sort().pop();
        try {
            const results = await refreshIndividual(vuln.id, projectId, variantId);
            if (vuln.id.toUpperCase().startsWith('GHSA-')) {
                const result = results.ghsa;
                if (result) {
                    const metadata = await reloadMetadata();
                    patchVuln(vuln.id, latest => ({ ...latest, ...metadataForRow(latest, metadata) }));
                    setRefreshedList(['GHSA']);
                } else {
                    setRefreshError("GitHub Advisory Database refresh failed. Please try again later.");
                }
            } else {
                const errors: string[] = [];
                const omissions: string[] = [];
                if (results.nvdOmission) omissions.push(results.nvdOmission === "no_record"
                    ? "NVD returned no record" : "NVD requires a CVE identifier");
                if (results.epssOmission) omissions.push(results.epssOmission === "no_record"
                    ? "EPSS returned no record" : "EPSS requires a CVE identifier");
                setRefreshOmissions(omissions);
                const nvdValue = results.nvd;
                const nvdUpdated = nvdValue?.kind === "success";
                if (!nvdUpdated && !results.nvdOmission) {
                    if (nvdValue?.kind === "error" && nvdValue.code === "rate_limited") {
                        errors.push(nvdValue.apiKeyConfigured
                            ? "NVD rate-limited. Your NVD API key may be exhausted, please try again later."
                            : "NVD rate-limited. Set NVD API key in settings to reduce throttling.");
                    } else if (nvdValue?.kind === "error" && nvdValue.code === "unauthorized") {
                        errors.push("NVD API key rejected. Check your key in Settings.");
                    } else {
                        errors.push("NVD API unavailable. Please try again later.");
                    }
                }
                if (!results.epss && !results.epssOmission) {
                    errors.push("EPSS API unavailable");
                }
                const euvdValue = results.euvd;
                if (!euvdValue) {
                    errors.push("ENISA EUVD unavailable");
                }

                const epssUpdated = results.epss !== null;

                let merged: Partial<Vulnerability> = {};

                if (nvdUpdated || epssUpdated || euvdValue) {
                    if (nvdUpdated) {
                        try {
                            merged = await reloadMetadata();
                            setRefreshedList(prev => [...prev, "NVD"]);
                        } catch (error) {
                            errors.push(`Failed to load refreshed vulnerability details: ${String(error)}`);
                        }
                    }

                    if (epssUpdated) {
                        merged = {
                            ...merged,
                            epss: results.epss!.epss,
                            data_fetched_at: latest(merged.data_fetched_at, results.epss!.data_fetched_at),
                            data_updated_at: latest(merged.data_updated_at, results.epss!.data_updated_at),
                        };
                        setRefreshedList(prev => [...prev, "EPSS"]);
                    }

                    if (euvdValue) {
                        merged = {
                            ...merged,
                            euvd: euvdValue.euvd,
                            euvd_fetched_at: euvdValue.euvd_fetched_at,
                            data_fetched_at: latest(merged.data_fetched_at, euvdValue.data_fetched_at),
                            data_updated_at: latest(merged.data_updated_at, euvdValue.data_updated_at),
                        };
                        setRefreshedList(prev => [...prev, "ENISA EUVD"]);
                    }

                    patchVuln(vuln.id, current => ({
                        ...current,
                        ...metadataForRow(current, merged),
                        aliases: euvdValue
                            ? [...new Set([...(merged.aliases ?? current.aliases), ...euvdValue.aliases])]
                            : merged.aliases ?? current.aliases,
                        data_fetched_at: latest(current.data_fetched_at, merged.data_fetched_at),
                        data_updated_at: latest(current.data_updated_at, merged.data_updated_at),
                    }));
                }

                if (errors.length > 0) {
                    setRefreshError(errors.join(". ") + ". Please try again later.");
                }
            }
        } catch (error) {
            setRefreshError(String(error) + " Please try again later.");
        } finally {
            setRefreshing(false);
            setHistoryVersion(version => version + 1);
        }
    }, [vuln, patchVuln, variantId, projectId, comparisonScope, includeOutdated]);

    const copyRowId = async (row: Assessment) => {
        try {
            await navigator.clipboard.writeText(row.id);
            // Confirm the copy inline: the clipboard gives no visible feedback of
            // its own, so without this the button looks inert.
            setCopiedRowId(row.id);
            if (copiedResetTimer.current !== null) clearTimeout(copiedResetTimer.current);
            copiedResetTimer.current = setTimeout(() => setCopiedRowId(null), COPIED_FEEDBACK_MS);
        } catch {
            // Clipboard access can be denied by the browser; nothing more to do.
        }
    };

    // Drop the pending reset if the modal closes while the confirmation shows.
    useEffect(() => () => {
        if (copiedResetTimer.current !== null) clearTimeout(copiedResetTimer.current);
    }, []);

    const handleEditAssessment = (assessmentId: string, row: Assessment, isServerConfirmed: boolean) => {
        setPendingTargetEdit(null);
        setEditingAssessmentId(assessmentId);
        setEditingAssessment(row);
        setEditingAssessmentIsServerConfirmed(isServerConfirmed);
    };

    const handleCancelEdit = () => {
        setPendingTargetEdit(null);
        setEditingAssessmentId(null);
        setEditingAssessment(null);
        setEditingAssessmentIsServerConfirmed(false);
    };

    const handleDeleteAssessment = (row: Assessment) => {
        setAssessmentToDelete(row);
        setShowDeleteConfirm(true);
    };

    const handleDiscardReview = async (review: AssessmentReview) => {
        try {
            await AssessmentReviews.remove(review.assessment_id, review.variant_id, review.package);
            setReviews(prev => {
                const next = { ...prev };
                const remaining = (next[review.assessment_id] ?? []).filter(r => r.id !== review.id);
                if (remaining.length > 0) next[review.assessment_id] = remaining;
                else delete next[review.assessment_id];
                return next;
            });
            showMessage("Review discarded.", "success");
        } catch (e) {
            showMessage(`Failed to discard review: ${escape(String(e))}`, "error");
        } finally {
            setReviewToDiscard(null);
        }
    };

    /** Reflect an approved AI assessment in the modal state. */
    const applyApprovedAiAssessment = (row: Assessment, approved: Assessment[], edits?: AiAssessmentEdits) => {
        // Replace any pre-approval request, even if the initial history
        // hasn't arrived yet and there is nothing to update optimistically.
        void refreshAllVulnAssessments();
        const approvedById = new Map(approved.map(a => [a.id, a]));

        setAllVulnAssessments(prev => prev.map(a => {
            if (a.id !== row.id) return a;
            return approvedById.get(a.id) ?? { ...a, ...edits, origin: "custom" };
        }));

        patchVuln(vuln.id, patchAssessments([row.id], approved));
        refreshAssessmentRows();
        refreshReviews();
        showMessage("AI assessment approved!", "success");
    };

    const handleApproveAiAssessment = async (row: Assessment) => {
        try {
            const approved = await Assessments.approveAi(row.id);
            if (activeScope.current !== assessmentScope) return;
            applyApprovedAiAssessment(row, approved);
        } catch (e) {
            if (activeScope.current !== assessmentScope) return;
            showMessage(`Failed to approve AI assessment: ${escape(String(e))}`, "error");
        }
    };

    const resetAiEdit = () => {
        setEditingAiRow(null);
        setAiEditError(null);
        setHasAiEditChanges(false);
    };

    const handleEditAiAssessment = (row: Assessment) => {
        if (aiEditSaving) return;
        if (hasAiEditChanges && editingAiRow && editingAiRow.id !== row.id) {
            setPendingNavigation(null);
            setPendingAiEditTransition({ kind: "switch", row });
            setShowConfirmClose(true);
            return;
        }
        resetAiEdit();
        setEditingAiRow(row);
    };

    const handleToggleEditing = () => {
        if (aiEditSaving) return;
        if (isEditing && hasAiEditChanges) {
            setPendingNavigation(null);
            setPendingAiEditTransition({ kind: "exit" });
            setShowConfirmClose(true);
            return;
        }
        setIsEditing(!isEditing);
    };

    const handleCancelAiEdit = () => {
        if (aiEditSaving) return;
        resetAiEdit();
    };

    const handleConfirmAiEdit = async (row: Assessment, edits: AiAssessmentEdits) => {
        if (aiEditSaving) return;
        const current = beginRequest("edit");
        setAiEditSaving(true);
        setAiEditError(null);
        try {
            const approved = await Assessments.approveAi(row.id, edits);
            if (!current()) return;
            resetAiEdit();
            applyApprovedAiAssessment(row, approved, edits);
        } catch (e) {
            if (!current()) return;
            // Stay in edit mode so the user keeps their changes and can retry.
            const message = e instanceof Error ? e.message : String(e);
            setAiEditError(`Failed to approve AI assessment: ${message}`);
        } finally {
            if (current()) setAiEditSaving(false);
        }
    };

    const handleRejectAiAssessment = async (row: Assessment) => {
        try {
            await Assessments.rejectAi(row.id);
            setAllVulnAssessments(prev => prev.filter(a => a.id !== row.id));
            refreshAssessmentRows();
            refreshReviews();
            showMessage("AI assessment rejected.", "success");
        } catch (e) {
            showMessage(`Failed to reject AI assessment: ${escape(String(e))}`, "error");
        }
    };

    const handleConfirmDelete = async () => {
        if (assessmentToDelete) {
            let anyError = false;

            try {
                await Assessments.remove(assessmentToDelete.id);
                setAllVulnAssessments(prev => prev.filter(a => a.id !== assessmentToDelete.id));
            } catch (error) {
                anyError = true;
                showMessage(`Failed to delete assessment: ${escape(String(error))}`, "error");
            }

            if (!anyError) {
                patchVuln(vuln.id, patchAssessments([assessmentToDelete.id]));
                refreshAssessmentRows();
                refreshReviews();
                showMessage("Assessment deleted successfully!", "success");
            }
        }
        setShowDeleteConfirm(false);
        setAssessmentToDelete(null);
    };

    const handleCancelDelete = () => {
        setShowDeleteConfirm(false);
        setAssessmentToDelete(null);
    };

    const persistEditedAssessment = async (data: EditAssessmentData, targets?: AssessmentTargetPair[]) => {
        if (!editingAssessment) return;
        setSubmittingMessage('Editing assessment...');

        // Keep every row affected by this edit in one history entry. Depending
        // on the user's choice, reuse the assessment's timestamp or move the
        // whole assessment to the top with one shared current timestamp.
        const editSharedTimestamp = data.update_timestamp === false
            ? editingAssessment.timestamp
            : new Date().toISOString();

        const targetPackages: string[] =
            data.packages ?? [...new Set((editingAssessment.targets ?? []).map(t => t.package))];

        if (targets !== undefined) {
            try {
                const body: Record<string, unknown> = {
                    vuln_id: vuln.id,
                    packages: targetPackages,
                    variant_ids: data.variant_ids,
                    targets,
                    status: data.status,
                    justification: data.justification,
                    impact_statement: data.impact_statement,
                    status_notes: data.status_notes,
                    workaround: data.workaround,
                    update_timestamp: data.update_timestamp !== false,
                    timestamp: editSharedTimestamp,
                };
                const result = await Assessments.reconcile(editingAssessment.id, body);
                await refreshAllVulnAssessments();
                await refreshAssessmentRows();
                refreshReviews();

                const saved = [...(result.updated ?? []), ...(result.created ?? [])].flatMap(raw => {
                    const assessment = asAssessment(raw);
                    return Array.isArray(assessment) ? [] : [assessment];
                });
                patchVuln(vuln.id, patchAssessments(result.deleted ?? [], saved));
                showMessage('Assessment updated successfully!', 'success');
            } catch (e) {
                showMessage(`Failed to update assessment: ${escape(String(e))}`, 'error');
            }

            setSubmittingMessage(null);
            setEditingAssessmentId(null);
            setEditingAssessment(null);
            return;
        }

        // Legacy per-row path (no variant target selected). Index the
        // underlying Assessment record — sourced from allVulnAssessments/
        // vuln.assessments, the same data the row itself was built from —
        // by (pkg, vid) key.
        const editingAssessmentRecords = (allVulnAssessments.length > 0 ? allVulnAssessments : vuln.assessments)
            .filter(a => a.id === editingAssessment.id);
        const existingByKey = new Map<string, Assessment>();
        for (const a of editingAssessmentRecords) {
            const pkg = a.packages[0] ?? '';
            const vid = a.variant_id ?? '';
            existingByKey.set(`${pkg}::${vid}`, a);
        }

        // Build the desired target key set. This branch only runs when no
        // variant was selected, so every target is scoped to "no variant".
        const legacyVariantIds: Array<string | undefined> = [undefined];
        const targetKeys = new Set<string>();
        for (const pkg of targetPackages) {
            for (const vid of legacyVariantIds) {
                targetKeys.add(`${pkg}::${vid ?? ''}`);
            }
        }

        let anyError = false;
        const saved: Assessment[] = [];
        const removed: string[] = [];

        // Helper — normalise an Assessment from the API response
        const normalise = (raw: unknown): Assessment | null => {
            const a = asAssessment(raw);
            if (Array.isArray(a) || typeof a !== 'object') return null;
            const isRelevant = a.status === 'not_affected' || a.status === 'false_positive';
            if (!isRelevant) {
                a.justification = undefined;
                a.impact_statement = undefined;
            }
            return a;
        };

        // 1. PUT-update persisting combos / DELETE removed combos
        for (const [key, existing] of existingByKey) {
            if (targetKeys.has(key)) {
                try {
                    const res = await fetch(import.meta.env.VITE_API_URL + `/api/assessments/${encodeURIComponent(existing.id)}`, {
                        method: 'PUT', mode: 'cors',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            status: data.status,
                            justification: data.justification,
                            impact_statement: data.impact_statement,
                            status_notes: data.status_notes,
                            workaround: data.workaround,
                            update_timestamp: data.update_timestamp !== false,
                            timestamp: editSharedTimestamp,
                        })
                    });
                    if (res.ok) {
                        const rd = await res.json();
                        if (rd?.status !== 'success') {
                            anyError = true;
                            showMessage('Error: invalid response from server', 'error');
                        } else {
                            const updated = normalise(rd.assessment);
                            if (updated) {
                                saved.push(updated);
                                setAllVulnAssessments(prev => prev.map(a => a.id === updated.id ? updated : a));
                            } else {
                                anyError = true;
                                showMessage('Error: invalid assessment data received', 'error');
                            }
                        }
                    } else {
                        anyError = true;
                        showMessage(`Failed to update assessment: HTTP ${res.status}`, 'error');
                    }
                } catch (e) {
                    anyError = true;
                    showMessage(`Failed to update assessment: ${escape(String(e))}`, 'error');
                }
            } else {
                // Deselected — delete this record
                try {
                    const res = await fetch(import.meta.env.VITE_API_URL + `/api/assessments/${encodeURIComponent(existing.id)}`, {
                        method: 'DELETE', mode: 'cors'
                    });
                    if (res.ok) {
                        removed.push(existing.id);
                        setAllVulnAssessments(prev => prev.filter(a => a.id !== existing.id));
                    } else {
                        anyError = true;
                        showMessage(`Failed to delete assessment: HTTP ${res.status}`, 'error');
                    }
                } catch (e) {
                    anyError = true;
                    showMessage(`Failed to delete assessment: ${escape(String(e))}`, 'error');
                }
            }
        }

        // 2. POST-create newly-added combos — batch packages per variant so
        //    all Assessment rows share the exact same timestamp.
        const newPkgsByVariant = new Map<string | undefined, string[]>();
        for (const pkg of targetPackages) {
            for (const vid of legacyVariantIds) {
                const key = `${pkg}::${vid ?? ''}`;
                if (!existingByKey.has(key)) {
                    const arr = newPkgsByVariant.get(vid) ?? [];
                    arr.push(pkg);
                    newPkgsByVariant.set(vid, arr);
                }
            }
        }

        // One submit is one request: the backend then assigns one assessment per
        // vulnerability. Posting per variant would create one assessment per variant.
        const batchItems = [...newPkgsByVariant.entries()]
            .filter(([, pkgs]) => pkgs.length > 0)
            .map(([vid, pkgs]) => ({
                vuln_id: vuln.id,
                packages: pkgs,
                status: data.status,
                justification: data.justification,
                impact_statement: data.impact_statement,
                status_notes: data.status_notes,
                workaround: data.workaround,
                timestamp: editSharedTimestamp,
                ...(vid ? { variant_id: vid } : {}),
            }));

        if (batchItems.length > 0) {
            try {
                const result = await Assessments.createBatch(batchItems);
                if (result.status === 'success') {
                    for (const raw of result.assessments) {
                        const casted = normalise(raw);
                        if (casted) {
                            saved.push(casted);
                            setAllVulnAssessments(prev => [...prev, casted]);
                        }
                    }
                } else {
                    anyError = true;
                    showMessage('Failed to create assessment', 'error');
                }
            } catch (e) {
                anyError = true;
                showMessage(`Failed to create assessment: ${escape(String(e))}`, 'error');
            }
        }

        if (!anyError) {
            patchVuln(vuln.id, patchAssessments(removed, saved));
            refreshAssessmentRows();
            refreshReviews();
            showMessage('Assessment updated successfully!', 'success');
        }

        setSubmittingMessage(null);
        setEditingAssessmentId(null);
        setEditingAssessment(null);
    };

    const submitEditedAssessment = async (data: EditAssessmentData, targets?: AssessmentTargetPair[]) => {
        if (editInFlight.current) return;
        editInFlight.current = true;
        try {
            await persistEditedAssessment(data, targets);
        } finally {
            editInFlight.current = false;
        }
    };

    const saveEditedAssessment = (data: EditAssessmentData) => {
        if (!editingAssessment || pendingTargetEdit || editInFlight.current) return;
        const existing = editingAssessment.targets ?? [];
        const targets = editingAssessmentIsServerConfirmed && data.variant_ids !== undefined
            && existing.some(target => target.variant_id !== null)
            ? data.targets ?? reconcileTargetPairs(
                existing, data.packages ?? [...new Set(existing.map(target => target.package))], data.variant_ids)
            : undefined;
        if (data.targets !== undefined && data.targets.length === 0) {
            setPendingTargetEdit({ kind: 'delete', data, targets });
            return;
        }
        if (targets !== undefined && sharesNotesWithNewTargets(data.status_notes, existing, targets)) {
            setPendingTargetEdit({ kind: 'share-notes', data, targets });
            return;
        }
        void submitEditedAssessment(data, targets);
    };

    const confirmTargetEdit = () => {
        if (!pendingTargetEdit) return;
        setPendingTargetEdit(null);
        void submitEditedAssessment(pendingTargetEdit.data, pendingTargetEdit.targets);
    };

    // Handle keyboard navigation (ESC to close, arrow keys to navigate)
    useEffect(() => {
        const handleKeyDown = (event: KeyboardEvent) => {
            const target = event.target as HTMLElement;
            if (pendingTargetEdit || target.closest?.('#agent-panel')) return;
            const isInTextField =
                target.tagName === 'INPUT' ||
                target.tagName === 'TEXTAREA' ||
                target.tagName === 'SELECT' ||
                target.isContentEditable;

            if (event.key === 'Escape') {
                event.preventDefault();
                handleClose();
            } else if (event.key === 'ArrowLeft' && canNavigatePrevious && !isInTextField) {
                event.preventDefault();
                navigateTo(currentIndex! - 1);
            } else if (event.key === 'ArrowRight' && canNavigateNext && !isInTextField) {
                event.preventDefault();
                navigateTo(currentIndex! + 1);
            }
        };

        document.addEventListener('keydown', handleKeyDown);
        return () => {
            document.removeEventListener('keydown', handleKeyDown);
        };
    }, [handleClose, canNavigatePrevious, canNavigateNext, navigateTo, currentIndex, pendingTargetEdit]);

    // Decorate raw assessments with per-target ``outdated``, mirroring what
    // the server's annotated listing returns (src/controllers/assessment_targets.py).
    // Used as a fallback whenever assessmentRows has no entry yet — most
    // commonly because Assessments.listByVuln is still in flight on mount
    // (assessmentRows starts at [] and this fallback fills the gap using
    // vuln.assessments/allVulnAssessments, which render synchronously), and
    // it self-corrects on the next render once the real response lands. It
    // also engages if the request errors, or if the server genuinely returns
    // zero assessments — both cases where the fallback's own computation is
    // also empty, so nothing is shown either way.
    const buildFallbackRows = (assessments: Assessment[]): Assessment[] => {
        return assessments
            .map((assess): Assessment => {
                // Build from the stored pairs, not from packages x variant_id:
                // that scalar is null for a genuine cross-variant assessment,
                // which would pair every package with no variant at all.
                const pairs: AssessmentTargetPair[] = assess.targets && assess.targets.length > 0
                    ? assess.targets
                    : assess.packages.map(pkg => ({ variant_id: assess.variant_id ?? null, package: pkg }));
                const targets: AssessmentTargetPair[] = pairs.map(({ variant_id, package: pkg, outdated: knownOutdated }) => {
                    if (typeof knownOutdated === "boolean") return { variant_id, package: pkg, outdated: knownOutdated };
                    const finding = variant_id
                        ? variantFindingsMap[variant_id]?.find(item => item.pkg === pkg)
                        : undefined;
                    const outdated = finding?.outdated ?? (
                        variantPackageMapLoaded
                        && !!variant_id
                        && variantPackageMap[variant_id] !== undefined
                        && !variantPackageMap[variant_id].includes(pkg)
                    );
                    return { variant_id, package: pkg, outdated };
                });
                return { ...assess, targets };
            })
            .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
    };

    // Prefer the project-wide response so history includes every variant. The
    // scoped vulnerability rows remain a fallback for unavailable or empty
    // history responses.
    const effectiveAssessments = allVulnAssessments.length > 0 ? allVulnAssessments : vuln.assessments;

    const nonAiServerRows = assessmentRows.filter(g => g.origin !== 'ai');
    const nonAiRows = nonAiServerRows.length > 0
        ? nonAiServerRows
        : buildFallbackRows(effectiveAssessments.filter(assessment => assessment.origin !== 'ai'));

    const pendingAiAssessments = allVulnAssessments.filter(a =>
        a.origin === "ai" && (!variantId || appliesToVariant(a, variantId)));
    const aiServerRows = assessmentRows.filter(g =>
        g.origin === 'ai' && (!variantId || (g.targets ?? []).some(t => t.variant_id === variantId)));
    const aiRows = aiServerRows.length > 0
        ? aiServerRows
        : buildFallbackRows(pendingAiAssessments);
    const missingDraft = isEditing && editingAiRow && !aiRows.some(row => row.id === editingAiRow.id)
        ? editingAiRow : null;
    const visibleAiRows = missingDraft ? [...aiRows, missingDraft] : aiRows;

    const latestAssessmentFor = (variantIdValue: string, pkg: string | null): Assessment | null =>
        allVulnAssessments
            .filter(a => a.origin !== "ai" && (pkg === null
                ? appliesToVariant(a, variantIdValue)
                : coversTarget(a, variantIdValue, pkg)))
            .reduce<Assessment | null>((best, a) => {
                if (!best) return a;
                const delta = new Date(a.timestamp).getTime() - new Date(best.timestamp).getTime();
                return delta > 0 || (delta === 0 && a.id > best.id) ? a : best;
            }, null);

    type StatusRow = { variant: Variant; pkg: string | null; assessment: Assessment | null; deprecated: boolean };

    const allStatusRows: StatusRow[] = availableVariants.flatMap((variant): StatusRow[] => {
        if (vuln.packages_current_by_variant !== undefined) {
            const current = vuln.packages_current_by_variant[variant.id] ?? [];
            const visible = (includeOutdated ? vuln.packages_status_by_variant?.[variant.id] : undefined) ?? current;
            return visible.map(pkg => ({
                variant, pkg, assessment: latestAssessmentFor(variant.id, pkg),
                deprecated: !current.includes(pkg),
            }));
        }
        const variantActivePkgs = variantPackageMap[variant.id];
        const variantPkgs = variantActivePkgs ?? [];
        // Packages affected by this vuln that still exist in the variant's active SBOM.
        const activeAffected = projectPackages.filter(p => variantPkgs.includes(p));
        // Packages referenced by the variant's assessments may include older,
        // now-deprecated versions that are no longer in the active SBOM.
        const assessmentPkgs = [...new Set(
            allVulnAssessments
                .filter(a => a.origin !== "ai")
                .flatMap(a => assessmentPackagesInVariant(a, variant.id))
        )];
        const allPkgs = [...new Set([...activeAffected, ...assessmentPkgs])];
        const hasActivePkgData = variantPackageMapLoaded && variantActivePkgs !== undefined;
        if (allPkgs.length === 0) {
            return [{ variant, pkg: null, assessment: latestAssessmentFor(variant.id, null), deprecated: false }];
        }
        return allPkgs.slice().sort().map(pkg => ({
            variant,
            pkg,
            assessment: latestAssessmentFor(variant.id, pkg),
            // A package is deprecated once it's no longer in the variant's active
            // SBOM. Until that list has loaded, keep it in the current table.
            deprecated: hasActivePkgData && !variantPkgs.includes(pkg),
        }));
    });

    const currentAssessmentRows = allStatusRows.filter(r => !r.deprecated);
    const deprecatedAssessmentRows = allStatusRows.filter(r => r.deprecated);

    // Value used to compare two rows for a given sortable column.
    const statusSortValue = (row: StatusRow, key: StatusSortKey): string => {
        switch (key) {
            case 'variant': return row.variant.name ?? '';
            case 'package': return row.pkg ? formatPkgId(row.pkg) : '';
            case 'status': return row.assessment?.simplified_status ?? 'No status';
            case 'justification': return row.assessment?.justification ?? '';
            case 'impact': return row.assessment?.impact_statement ?? '';
            case 'notes': return row.assessment?.status_notes ?? '';
            case 'workaround': return row.assessment?.workaround ?? '';
        }
    };

    const sortStatusRows = (rows: StatusRow[]): StatusRow[] =>
        statusSort
            ? rows.slice().sort((a, b) => {
                const cmp = statusSortValue(a, statusSort.key)
                    .localeCompare(statusSortValue(b, statusSort.key), undefined, { sensitivity: 'base' });
                return statusSort.dir === 'asc' ? cmp : -cmp;
            })
            : rows;

    const toggleStatusSort = (key: StatusSortKey) => {
        setStatusSort(prev =>
            prev?.key === key
                ? { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' }
                : { key, dir: 'asc' }
        );
    };

    const statusSortColumns: { key: StatusSortKey; label: string }[] = [
        { key: 'variant', label: 'Variant' },
        { key: 'package', label: 'Package' },
        { key: 'status', label: 'Status' },
        { key: 'justification', label: 'Justification' },
        { key: 'impact', label: 'Impact' },
        { key: 'notes', label: 'Notes' },
        { key: 'workaround', label: 'Workaround' },
    ];

    const renderStatusTable = (rows: StatusRow[]) => (
        <div className="overflow-x-auto">
            <table className="w-full text-sm text-left border-collapse">
                <thead>
                    <tr className="text-gray-400 border-b border-gray-600">
                        {statusSortColumns.map((col, idx) => (
                            <th
                                key={col.key}
                                className={`py-1 font-semibold cursor-pointer select-none hover:text-gray-200 ${idx < statusSortColumns.length - 1 ? 'pr-3' : ''}`}
                                onClick={() => toggleStatusSort(col.key)}
                                aria-sort={statusSort?.key === col.key ? (statusSort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}
                            >
                                {col.label}
                                <span className="ml-1 text-xs">
                                    {statusSort?.key === col.key ? (statusSort.dir === 'asc' ? '▲' : '▼') : ''}
                                </span>
                            </th>
                        ))}
                    </tr>
                </thead>
                <tbody>
                    {rows.map(({ variant, pkg, assessment }) => (
                        <tr key={`${variant.id}::${pkg ?? ''}`} className="border-b border-gray-700 last:border-0 align-top">
                            <td className="py-1.5 pr-3">
                                <span className="inline-flex items-center px-2.5 py-0.5 rounded-full font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300 whitespace-nowrap">
                                    {variant.name}
                                </span>
                            </td>
                            <td className="py-1.5 pr-3 text-gray-300 whitespace-nowrap">{pkg ? formatPkgId(pkg) : '—'}</td>
                            <td className="py-1.5 pr-3">
                                <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full font-medium whitespace-nowrap ${statusBadgeClass(assessment?.simplified_status ?? 'No status')}`}>
                                    {assessment?.simplified_status ?? 'No status'}
                                </span>
                            </td>
                            <td className="py-1.5 pr-3 text-gray-300 whitespace-pre-line">{assessment?.justification || '—'}</td>
                            <td className="py-1.5 pr-3 text-gray-300 whitespace-pre-line">{assessment?.impact_statement || '—'}</td>
                            <td className="py-1.5 pr-3 text-gray-300 whitespace-pre-line">{assessment?.status_notes || '—'}</td>
                            <td className="py-1.5 text-gray-300 whitespace-pre-line">{assessment?.workaround || '—'}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );

    const allRefreshed = isGhsaVuln
        ? refreshedList.includes('GHSA')
        : ['NVD', 'EPSS', 'ENISA EUVD'].every(source => refreshedList.includes(source));
    const partialRefreshed = refreshedList.length > 0 && !allRefreshed;

    // Get the default status for new assessments
    // Use the most recent assessment's status, or "under_investigation" if no assessments exist
    const getDefaultStatus = () => {
        if (nonAiRows.length > 0) {
            // Get the most recent assessment's status (nonAiRows are already sorted by most recent first)
            return nonAiRows[0].status;
        }
        return "under_investigation";
    };

    const defaultStatus = getDefaultStatus();

    const addAssessment = async (content: PostAssessment) => {
        content.vuln_id = vuln.id;
        // packages come from StatusEditor selection; fall back to project-scoped packages
        if (!content.packages || content.packages.length === 0) {
            content.packages = projectPackages;
        }

        // Determine which variants to post to.
        // Prefer explicit selections from the form; fall back to the current
        // variantId context so the assessment is never stored without a variant.
        const variantIds: string[] =
            content.variant_ids && content.variant_ids.length > 0
                ? content.variant_ids
                : variantId
                ? [variantId]
                : [];

        const { variant_ids: _, ...baseContent } = content;
        const sharedTimestamp = new Date().toISOString();

        setSubmittingMessage('Adding assessment...');
        try {
            // One user action -> one request -> one fused Assessment row,
            // whose target_rows cover every selected (package, variant) combo.
            const response = await fetch(
                import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vuln.id)}/assessments`,
                {
                    method: 'POST',
                    mode: 'cors',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        ...baseContent,
                        variant_ids: variantIds,
                        timestamp: sharedTimestamp,
                    }),
                }
            );
            const data = await response.json();
            const row = data?.assessment ?? (Array.isArray(data?.assessments) ? data.assessments[0] : undefined);
            if (response.ok !== false && data?.status === 'success' && row) {
                const casted = asAssessment(row);
                if (!Array.isArray(casted) && typeof casted === 'object') {
                    setNewAssessmentIds(prev => new Set(prev).add(casted.id));
                    setTimeout(() => {
                        setNewAssessmentIds(prev => {
                            const newSet = new Set(prev);
                            newSet.delete(casted.id);
                            return newSet;
                        });
                    }, 5500);

                    appendAssessment(casted);
                    // Keep allVulnAssessments in sync so variant tags appear immediately
                    setAllVulnAssessments(prev => [...prev, casted]);

                    // History renders from the server-built rows, so
                    // refresh them or the assessment just created stays
                    // invisible until the modal is reopened.
                    await refreshAssessmentRows();

                    patchVuln(vuln.id, patchAssessments([], [casted]));

                    const variantCount = casted.variant_ids?.length ?? 0;
                    const packageCount = casted.packages.length;
                    const variantPart = variantCount > 0
                        ? `${variantCount} variant${variantCount === 1 ? '' : 's'}`
                        : '';
                    const packagePart = packageCount > 0
                        ? `${packageCount} package${packageCount === 1 ? '' : 's'}`
                        : '';

                    let msg = 'Successfully added assessment.';
                    if (packagePart && variantPart) {
                        msg = `Successfully added assessment to ${packagePart} across ${variantPart}.`;
                    } else if (packagePart) {
                        msg = `Successfully added assessment to ${packagePart}.`;
                    } else if (variantPart) {
                        msg = `Successfully added assessment to ${variantPart}.`;
                    }
                    showMessage(msg, 'success');
                    setClearAssessmentFields(true);
                    setTimeout(() => setClearAssessmentFields(false), 100);
                }
            } else {
                const detail = String(data?.error ?? 'The selected package versions are not valid for every selected variant.');
                showMessage(`Assessment not added: ${escape(detail)}`, 'error');
            }
        } finally {
            setSubmittingMessage(null);
        }
    };

    const addCvss = async (vector: string) => {
        const content = appendCVSS(vuln.id, vector);

        if (content === null) {
            showMessage("The vector string is invalid, please check the format.", "error");
            return;
        }

        const targetVariantIds: Array<string | undefined> =
            variantId
                ? [variantId]
                : (availableVariants.length > 0
                    ? (selectedTargetVariantIds.length > 0 ? selectedTargetVariantIds : [])
                    : [undefined]);

        if (!variantId && availableVariants.length > 0 && targetVariantIds.length === 0) {
            showMessage("Please select at least one variant before adding a custom CVSS score.", "error");
            return;
        }

        const updates = targetVariantIds.map((vid) => ({
            id: vuln.id,
            ...(vid ? { variant_id: vid } : {}),
            cvss: content,
        }));

        const url = updates.length > 1
            ? import.meta.env.VITE_API_URL + '/api/vulnerabilities/batch'
            : import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vuln.id)}`;
        const body = updates.length > 1 ? { vulnerabilities: updates } : updates[0];

        const response = await fetch(url, {
            method: 'PATCH',
            mode: 'cors',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(body)
        });

        if (response.status == 200) {
            const data = await response.json();

            const updatedSeverity = updates.length > 1
                ? data?.vulnerabilities?.[0]?.severity?.cvss
                : data?.severity?.cvss;

            if (Array.isArray(updatedSeverity) && variantId) {
                // Only use the response severity directly when viewing a specific
                // variant: the PATCH response is already variant-scoped.
                patchVuln(vuln.id, latest => ({ ...latest, severity: { ...latest.severity, cvss: updatedSeverity } }));
            } else if (!variantId) {
                // All-variants mode: the PATCH response is variant-scoped, so it
                // can't populate the union gauge view. Re-fetch the vulnerability
                // in the current (project) scope so the CVSS gauges reflect the new
                // custom score immediately, mirroring a page reload.
                try {
                    const refreshedCvss = await Vulnerabilities.fetchScopedCvss(vuln.id, projectId);
                    if (refreshedCvss) {
                        patchVuln(vuln.id, latest => ({ ...latest, severity: { ...latest.severity, cvss: refreshedCvss } }));
                    }
                } catch (e) {
                    console.error("Failed to refresh vulnerability after CVSS save:", e);
                }
            }

            // Refresh per-variant snapshots immediately so the panel reflects the
            // new data without requiring the modal to be closed and reopened.
            setSnapshotVersion(v => v + 1);
            setShowCustomCvss(false);
            showMessage("Successfully added Custom CVSS.", "success");
        } else {
            const data = await response.text();
            console.error("API error response:", response.status, data);
            showMessage(`Failed to save CVSS: HTTP code ${Number(response?.status)} | ${escape(data)}`, "error");
        }
    };

    const saveEstimation = async (content: PostTimeEstimate) => {
        const targetVariantIds: Array<string | undefined> =
            variantId
                ? [variantId]
                : (availableVariants.length > 0
                    ? (selectedTargetVariantIds.length > 0 ? selectedTargetVariantIds : [])
                    : [undefined]);

        if (!variantId && availableVariants.length > 0 && targetVariantIds.length === 0) {
            showMessage("Please select at least one variant before saving an estimate.", "error");
            return;
        }

        const updates = targetVariantIds.map((vid) => ({
            id: vuln.id,
            ...(vid ? { variant_id: vid } : {}),
            effort: {
                optimistic: content.optimistic.formatAsIso8601(),
                likely: content.likely.formatAsIso8601(),
                pessimistic: content.pessimistic.formatAsIso8601()
            }
        }));

        const url = updates.length > 1
            ? import.meta.env.VITE_API_URL + '/api/vulnerabilities/batch'
            : import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vuln.id)}`;

        const response = await fetch(url, {
            method: 'PATCH',
            mode: 'cors',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(updates.length > 1 ? { vulnerabilities: updates } : updates[0])
        })
        if (response.status == 200) {
            const data = await response.json()

            const updatedEffort = updates.length > 1
                ? data?.vulnerabilities?.[0]?.effort
                : data?.effort;

            if (variantId) {
                // A variant-scoped estimate must not replace the all-variants row.
                patchVuln(vuln.id, patchEffort(updatedEffort));
            }

            // Refresh per-variant snapshots immediately so the panel reflects the
            // new data without requiring the modal to be closed and reopened.
            setSnapshotVersion(v => v + 1);
            setClearTimeFields(true);
            setTimeout(() => setClearTimeFields(false), 100);
            showMessage("Successfully added estimation.", "success");
        } else {
            const data = await response.text();
            showMessage(`Failed to save estimation: HTTP code ${Number(response?.status)} | ${escape(data)}`, "error");
        }
    };

    const headerActions = (
        <>
            <div className="relative flex items-center gap-2 px-2 py-2">
                <HelpPopover
                    ariaLabel="shortcut helper"
                    title="View keyboard shortcuts"
                    heading="Keyboard Shortcuts"
                    open={showShortcutHelper}
                    onOpenChange={setShowShortcutHelper}
                    surfaceClassName="w-[300px]"
                >
                    <div className="space-y-2 text-neutral-200">
                        <div className="flex justify-between gap-4"><span className="font-semibold text-neutral-300">← / →</span><span>Previous/Next vulnerability</span></div>
                        <div className="flex justify-between gap-4"><span className="font-semibold text-neutral-300">Esc</span><span>Close shortcuts</span></div>
                    </div>
                </HelpPopover>
                <a
                    href={docUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    aria-label="documentation"
                    title="Open documentation"
                    className="transition-colors hover:text-blue-400"
                >
                    <FontAwesomeIcon icon={faBook} size="lg" />
                </a>
            </div>
            {!readOnly && (
                <div className="flex flex-wrap items-center gap-2">
                    <button
                        onClick={handleRefresh}
                        disabled={refreshing}
                        title={isGhsaVuln ? "Refresh from GitHub Advisory Database" : "Refresh from NVD, EPSS & ENISA EUVD"}
                        type="button"
                        className={`rounded-lg border bg-transparent px-3 py-2 text-sm font-medium transition-colors focus:outline-none disabled:cursor-not-allowed disabled:opacity-50 ${
                            allRefreshed
                                ? "border-green-600 text-green-400 hover:bg-green-900"
                                : partialRefreshed
                                    ? "border-yellow-600 text-yellow-400 hover:bg-yellow-900"
                                    : "border-gray-600 text-gray-300 hover:bg-gray-600 hover:text-white"
                        }`}
                    >
                        <FontAwesomeIcon icon={(allRefreshed || partialRefreshed) ? faCheck : faRotate} className={refreshing ? "animate-spin" : ""} />
                        {allRefreshed && <span className="ml-2 text-xs">Updated</span>}
                        {partialRefreshed && <span className="ml-2 text-xs">{refreshedList.join(', ')} Updated</span>}
                    </button>
                    {refreshError && <span className="text-xs text-red-400">{refreshError}</span>}
                    {refreshOmissions.length > 0 && <span className="text-xs">{refreshOmissions.join(". ")}.</span>}
                </div>
            )}
            {!readOnly && (
                <button
                    onClick={() => { setIsEditing(true); openAgentChat(); }}
                    type="button"
                    aria-label={`Open agent chat for ${vuln.id}`}
                    aria-controls="agent-panel"
                    title="Open agent chat"
                    className="rounded-lg border border-cyan-500 px-3 py-2 text-sm font-medium text-cyan-200 transition-colors hover:bg-cyan-900/40"
                >
                    <FontAwesomeIcon icon={faWandMagicSparkles} className="mr-2" />
                    AI
                </button>
            )}
            {!readOnly && (
                <button
                    onClick={handleToggleEditing}
                    disabled={aiEditSaving}
                    type="button"
                    className={`rounded-lg px-3 py-2 text-sm font-medium text-white transition-colors ${isEditing ? "bg-blue-700 hover:bg-blue-800" : "bg-blue-600 hover:bg-blue-700"}`}
                    title={isEditing ? "Exit editing mode" : "Enter editing mode"}
                >
                    <FontAwesomeIcon icon={faPenToSquare} className="mr-2" />
                    {isEditing ? "Exit editing" : "Edit"}
                </button>
            )}
        </>
    );

    const footer = (
        <ModalActions align="between">
            {vulnerabilities && currentIndex !== undefined ? (
                <div className="flex items-center space-x-2">
                    <button onClick={() => navigateTo(currentIndex - 1)} disabled={!canNavigatePrevious} type="button" aria-label="Previous vulnerability" className="rounded-lg border border-gray-600 bg-gray-800 px-5 py-2.5 text-sm font-medium text-gray-400 hover:bg-gray-700 hover:text-white focus:outline-none focus:ring-4 focus:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50">
                        <FontAwesomeIcon icon={faChevronLeft} className="mr-2 h-3 w-3" />
                    </button>
                    <button onClick={() => navigateTo(currentIndex + 1)} disabled={!canNavigateNext} type="button" aria-label="Next vulnerability" className="rounded-lg border border-gray-600 bg-gray-800 px-5 py-2.5 text-sm font-medium text-gray-400 hover:bg-gray-700 hover:text-white focus:outline-none focus:ring-4 focus:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50">
                        <FontAwesomeIcon icon={faChevronRight} className="ml-2 h-3 w-3" />
                    </button>
                    {navigationInfo && <span className="px-3 text-sm text-gray-400" id="navigation-info">{navigationInfo}</span>}
                </div>
            ) : <div />}
            <ModalButton
                onClick={handleClose}
                disabled={aiEditSaving}
                className="!border-gray-600 !bg-gray-800 !text-gray-400 hover:!bg-gray-700 hover:!text-white"
            >
                Close
            </ModalButton>
        </ModalActions>
    );

    return (
        <>
        <ModalShell
            key={vuln.id}
            isOpen={true}
            title={vuln.id}
            size="fullscreen"
            titleId="vulnerability_modal_title"
            onClose={handleClose}
            closeLabel="Close modal"
            closeDisabled={aiEditSaving}
            closeOnEscape={false}
            closeOnPanel={true}
            testId="vuln-modal-backdrop"
            panelRef={modalRef}
            panelTabIndex={-1}
            headerActions={headerActions}
            backdropClassName="!bg-gray-900/90"
            panelClassName="!h-[calc(100vh-6rem)] !max-w-[calc(100vw-6rem)]"
            surfaceClassName="!border-gray-600 !bg-gray-700"
            contentClassName="relative flex min-h-0 flex-1 flex-col p-0 md:p-0 lg:flex-row"
            footer={footer}
        >
            {submittingMessage && (
                <div className="absolute inset-0 z-50 flex items-center justify-center bg-black/40">
                    <div className="flex flex-col items-center gap-3 text-white">
                        <div className="w-10 h-10 border-4 border-white border-t-transparent rounded-full animate-spin"></div>
                        <span className="text-sm font-semibold">{submittingMessage}</span>
                    </div>
                </div>
            )}
                    {/* Scrollable content region (only the body scrolls) */}
                    <div className="relative min-w-0 flex-1 overflow-y-auto min-h-0">

                    {/* Message Banner - Sticky at top */}
                    {showBanner && (
                        <div className="sticky top-0 z-10 bg-gray-700">
                            <MessageBanner
                                type={bannerType}
                                message={bannerMessage}
                                isVisible={showBanner}
                                onClose={hideBanner}
                            />
                        </div>
                    )}

                    {/* Modal body */}
                    <div className="p-4 md:p-5 space-y-4 text-gray-300 text-justify" id="vulnerability_modal_body">

                        <div className="flex flex-row mb-6 ">
                            <ul className="flex-[1.5] leading-6">
                                <li key="severity">
                                    <span className="font-bold mr-1">Severity:</span>
                                    <SeverityTag severity={vuln.severity.severity} className="text-white" />
                                    <FieldRefreshIndicator indicators={indicatorsFor(liveIndicators, 'status')} />
                                </li>
                                {vuln.epss?.score !== undefined && vuln.epss.score !== 0 && <li key="epss">
                                    <span className="font-bold mr-1">EPSS Score: </span>
                                    {(vuln.epss.score * 100).toFixed(2)}%
                                    <FieldRefreshIndicator indicators={indicatorsFor(liveIndicators, 'epss_score')} />
                                </li>}
                                {vuln.published && <li key="published">
                                    <span className="font-bold mr-1">Published:</span>
                                    {new Date(vuln.published).toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' })}
                                    <FieldRefreshIndicator indicators={indicatorsFor(liveIndicators, 'publish_date')} />
                                </li>}
                                <li key="sources">
                                    <span className="font-bold mr-1">Found by:</span>
                                    {vuln.found_by
                                        .map(formatSourceName)
                                        .join(', ')
                                    }
                                </li>
                                <li key="status">
                                    <span className="font-bold mr-1">Status:</span>
                                    {vuln.simplified_status}
                                </li>
                                <li key="packages">
                                    <span className="font-bold mr-1">Affects:</span>
                                    <code>{vuln.packages.map(formatPkgId).join(', ')}</code>
                                </li>
                                <li key="aliases">
                                    <span className="font-bold mr-1">Aliases:</span>
                                    <code>{vuln.aliases.join(', ')}</code>
                                </li>
                                {vuln.euvd?.id && (
                                    <li key="euvd">
                                        <span className="font-bold mr-1">ENISA EUVD:</span>
                                        {vuln.euvd.url ? (
                                            <a
                                                href={vuln.euvd.url}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                className="text-blue-400 hover:underline"
                                            >
                                                <code>{vuln.euvd.id}</code>
                                            </a>
                                        ) : (
                                            <code>{vuln.euvd.id}</code>
                                        )}
                                        {vuln.euvd.known_exploited && (
                                            <span className="ml-2 px-1.5 py-0.5 rounded text-xs font-semibold bg-red-900/60 text-red-200">
                                                EU KEV — Known Exploited
                                            </span>
                                        )}
                                        <FieldRefreshIndicator indicators={indicatorsFor(liveIndicators, 'euvd_id', 'euvd_known_exploited', 'euvd_kev_sources', 'euvd_date_added')} />
                                    </li>
                                )}
                                <li key="related_vulns">
                                    <span className="font-bold mr-1">Related vulnerabilities:</span>
                                    <code>{vuln.related_vulnerabilities.join(', ')}</code>
                                </li>
                            </ul>

                            <div className="ml-2 grow-1">
                                <div className="flex gap-3 justify-start items-center mb-2">
                                    <h3 className="text-lg font-bold text-white flex items-center">
                                        CVSS
                                    </h3>
                                    {isEditing && (
                                        <div className="relative">
                                            <button
                                                onClick={() => setShowCustomCvss(!showCustomCvss)}
                                                className="text-blue-400 hover:text-blue-300 transition-colors"
                                                title="Add custom CVSS vector"
                                                aria-label="Add custom CVSS vector"
                                            >
                                                <FontAwesomeIcon icon={faPlus} className="w-4 h-4" />
                                            </button>

                                            {showCustomCvss && (
                                                <div className="absolute right-0 mt-2 z-50 w-64">
                                                    <CustomCvss
                                                        onCancel={() => setShowCustomCvss(false)}
                                                        onAddCvss={(vector) => {
                                                            addCvss(vector);
                                                        }}
                                                        triggerBanner={showMessage}
                                                        variants={!variantId ? availableVariants : undefined}
                                                        selectedVariantIds={!variantId ? selectedTargetVariantIds : undefined}
                                                        onSelectedVariantIdsChange={!variantId ? setSelectedTargetVariantIds : undefined}
                                                    />
                                                </div>
                                            )}
                                        </div>
                                    )}
                                </div>

                                <div className="flex flex-wrap gap-2">
                                    {vuln.severity.cvss.map((cvss) => (
                                    <div
                                        key={cvss.metric_id ?? encodeURIComponent(
                                        `${cvss.variant_id ?? 'global'}-${cvss.author}-${cvss.version}-${cvss.base_score}`
                                        )}
                                        className="bg-gray-800 p-2 rounded-xl min-w-[216px]"
                                    >
                                        <h3 className="text-center font-bold">CVSS {cvss.version}</h3>
                                        {!cvss.variant_id && cvssIndicators(liveIndicators, cvss).length > 0 && (
                                            <div className="flex justify-center">
                                                <FieldRefreshIndicator indicators={cvssIndicators(liveIndicators, cvss)} />
                                            </div>
                                        )}
                                        {cvss.variant_id && (
                                            <div className="flex justify-center mb-1">
                                                <span className="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300">
                                                    {availableVariants.find(v => v.id === cvss.variant_id)?.name ?? cvss.variant_id}
                                                </span>
                                            </div>
                                        )}
                                        <CvssGauge data={cvss} />
                                    </div>
                                    ))}
                                </div>

                                {!variantId && variantSnapshots.some(s => s.customCvss.length > 0) && (
                                    <div className="mt-3 p-3 rounded-lg bg-gray-800/70 border border-gray-600">
                                        <h4 className="font-semibold text-gray-200 mb-2">Custom CVSS by variant</h4>
                                        <div className="space-y-2">
                                            {variantSnapshots
                                                .filter(snapshot => snapshot.customCvss.length > 0)
                                                .map(snapshot => (
                                                    <div key={snapshot.variantId} className="text-sm">
                                                        <span className="inline-flex items-center px-2 py-0.5 rounded-full font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300 mr-2">{snapshot.variantName}</span>
                                                        <span className="text-gray-300">
                                                            {snapshot.customCvss.map(score => `CVSS ${score.version} (${score.base_score})`).join(', ')}
                                                        </span>
                                                    </div>
                                                ))}
                                        </div>
                                    </div>
                                )}
                            </div>

                        </div>

                        {detailsLoading && (
                            <div className="mb-6 rounded-lg bg-gray-800 p-3 text-gray-300">
                                Loading description, links, and CVSS details...
                            </div>
                        )}
                        {detailsError && (
                            <div className="mb-6 rounded-lg bg-red-900 p-3 text-red-100">
                                Vulnerability details could not be loaded.
                            </div>
                        )}

                        <div className="mb-6 flex flex-col gap-2">
                            {vuln.texts.map((text, index) => {
                                const isDescription = text.title?.toLowerCase() === 'description'
                                    && vuln.texts.findIndex(item => item.title?.toLowerCase() === 'description') === index;
                                return (
                                <div key={encodeURIComponent(text.title)}>
                                    <h3>
                                        <span className="font-bold mb-2">{text.title?.replace(/\b\w/g, c => c.toLocaleUpperCase())}</span>
                                        {text.packages && <span className="pl-2">({text.packages.join(", ")})</span>}
                                        {isDescription && <FieldRefreshIndicator indicators={indicatorsFor(liveIndicators, 'description')} />}
                                    </h3>
                                    <p className="leading-relaxed bg-gray-800 p-2 px-4 rounded-lg whitespace-pre-line">{text.content}</p>
                                </div>)
                            })}
                        </div>

                        <div className="mb-6 mt-6">
                            <h3 className="font-bold mb-2">
                                Links
                                <FieldRefreshIndicator indicators={indicatorsFor(liveIndicators, 'links')} />
                            </h3>
                            <ul className="max-h-64 overflow-y-auto bg-gray-800 p-2 px-4 rounded-lg">
                                {vuln.urls.map(url => (
                                    <li key={encodeURIComponent(url)}><EntryRefreshIndicator indicator={newLinks.get(url)} entry={url} /><a className="break-all underline" href={encodeURI(url)} target="_blank" title={url}>{url}</a></li>
                                ))}
                            </ul>
                        </div>

                        {(vuln.cpes?.length ?? 0) > 0 && (
                            <div className="mb-6 mt-6">
                                <div className="relative mb-2 flex items-center gap-2">
                                    <h3 className="font-bold">Affected CPEs ({vuln.cpes?.length})</h3>
                                    <FieldRefreshIndicator indicators={indicatorsFor(liveIndicators, 'cpes')} />
                                    <button
                                        aria-label="About affected CPEs"
                                        type="button"
                                        data-cpe-hint
                                        className="text-sky-300 hover:text-sky-100 transition-colors"
                                        onClick={() => setShowCpeHint(current => !current)}
                                    >
                                        <FontAwesomeIcon icon={faCircleQuestion} />
                                    </button>
                                    <button
                                        aria-expanded={showCpeList}
                                        aria-label={showCpeList ? "Collapse affected CPEs" : "Expand affected CPEs"}
                                        title={showCpeList ? "Collapse affected CPEs" : "Expand affected CPEs"}
                                        type="button"
                                        className="text-sky-300 hover:text-sky-100 transition-colors"
                                        onClick={() => setShowCpeList(current => !current)}
                                    >
                                        <FontAwesomeIcon className={showCpeList ? "rotate-180 transition-transform" : "transition-transform"} icon={faChevronDown} />
                                    </button>
                                    {showCpeHint && (
                                        <div
                                            role="tooltip"
                                            data-cpe-hint
                                            className="absolute top-full mt-1 left-0 bg-sky-900 border border-sky-700 rounded-lg shadow-lg p-3 z-50 w-[360px] text-sm text-left"
                                        >
                                            <h3 className="font-bold text-white mb-2">Affected CPEs</h3>
                                            <div className="space-y-1 text-gray-100">
                                                <p>These CPEs are provided by NVD for this vulnerability.</p>
                                                <p>They describe all NVD-reported affected products, not only packages in the current scope.</p>
                                                <p>They do not indicate whether the current project, variant, or scan is affected.</p>
                                            </div>
                                        </div>
                                    )}
                                </div>
                                {showCpeList && (
                                    <ul className="max-h-64 overflow-y-auto space-y-1 rounded-lg bg-gray-800 p-3 text-sm">
                                        {vuln.cpes?.map(cpe => (
                                            <li key={cpe}><EntryRefreshIndicator indicator={newCpes.get(cpe)} entry={cpe} /><code className="break-all">{cpe}</code></li>
                                        ))}
                                    </ul>
                                )}
                            </div>
                        )}

                        <VulnHistory vulnId={vuln.id} reloadKey={historyVersion}
                            refreshIndicators={refreshIndicators} refreshIndicatorsError={refreshIndicatorsError}
                            showRefreshIndicators={!isComparison} />

                        <div className="mb-6 mt-6" tabIndex={isEditing ? undefined : -1}>
                            <TimeEstimateEditor
                                progressBar={undefined}
                                onSaveTimeEstimation={(data) => saveEstimation(data)}
                                clearFields={clearTimeFields}
                                onFieldsChange={setHasTimeChanges}
                                triggerBanner={showMessage}
                                hideInputs={!isEditing}
                                variants={!variantId && isEditing ? availableVariants : undefined}
                                selectedVariantIds={!variantId && isEditing ? selectedTargetVariantIds : undefined}
                                onSelectedVariantIdsChange={!variantId && isEditing ? setSelectedTargetVariantIds : undefined}
                                actualEstimate={{
                                    optimistic: vuln?.effort?.optimistic?.formatHumanShort(),
                                    likely: vuln?.effort?.likely?.formatHumanShort(),
                                    pessimistic: vuln?.effort?.pessimistic?.formatHumanShort(),
                                }}
                            />

                            {!variantId && variantSnapshots.some(s => s.hasEffort) && (
                                <div className="mt-3 p-3 rounded-lg bg-gray-800/70 border border-gray-600">
                                    <h4 className="font-semibold text-gray-200 mb-2">Time estimate by variant</h4>
                                    <div className="space-y-1 text-sm text-gray-300">
                                        {variantSnapshots
                                            .filter(snapshot => snapshot.hasEffort)
                                            .map(snapshot => (
                                                <div key={snapshot.variantId}>
                                                    <span className="inline-flex items-center px-2 py-0.5 rounded-full font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300 mr-2">{snapshot.variantName}</span>
                                                    <span>O: {snapshot.effort.optimistic ?? 'N/A'} | L: {snapshot.effort.likely ?? 'N/A'} | P: {snapshot.effort.pessimistic ?? 'N/A'}</span>
                                                </div>
                                            ))}
                                    </div>
                                </div>
                            )}
                        </div>

                        <div className="mt-6">
                            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                                <h3 className="font-bold">Assessment summary</h3>
                            </div>
                            {currentAssessmentRows.length > 0 && (
                                <div className="mb-4 p-3 rounded-lg bg-gray-800/70 border border-gray-600">
                                    <h4 className="font-semibold text-gray-200 mb-2">{vuln.packages_current_by_variant !== undefined
                                        ? 'Assessments on current findings' : 'Assessments on current SBOM packages and variants'}</h4>
                                    {renderStatusTable(sortStatusRows(currentAssessmentRows))}
                                </div>
                            )}
                            {deprecatedAssessmentRows.length > 0 && (
                                <div className="mb-4 p-3 rounded-lg bg-gray-800/70 border border-gray-600">
                                    <h4 className="font-semibold text-gray-200 mb-2">{vuln.packages_current_by_variant !== undefined
                                        ? 'Assessments on historical findings' : 'Assessments on old packages and variants (not present in current SBOMs)'}</h4>
                                    {renderStatusTable(sortStatusRows(deprecatedAssessmentRows))}
                                </div>
                            )}
                            {isEditing && (
                                <div className="text-white mb-8">
                                    <h4 className="font-semibold text-gray-200 mb-2">Add a new assessment</h4>
                                    <StatusEditor
                                        onAddAssessment={(data) => addAssessment(data)}
                                        clearFields={clearAssessmentFields}
                                        onFieldsChange={setHasAssessmentChanges}
                                        triggerBanner={showMessage}
                                        defaultStatus={defaultStatus}
                                        variants={availableVariants}
                                        availablePackages={projectPackages}
                                        defaultSelectedPackages={vuln.packages_current}
                                        variantPackageMap={variantPackageMapLoaded && !variantPackageMapError ? variantPackageMap : undefined}
                                        variantFindingsMap={variantFindingsMap}
                                        findingsLoading={!variantPackageMapLoaded}
                                        findingsError={variantPackageMapError ?? undefined}
                                        exactTargetSelection={true}
                                        onAssessWithAi={readOnly ? undefined : assessWithAi}
                                        aiAssessState={assessWithAiState}
                                    />
                                </div>
                            )}
                            <h4 className="font-semibold text-gray-200 mb-2">Assessment history</h4>
                            <div>
                                {visibleAiRows.map(row => {
                                    const rowKey = row.id;
                                    const targets = row.targets ?? [];
                                    const firstTarget = targets[0];
                                    const hasStatusNotes = hasAssessmentText(row.status_notes);
                                    const hasWorkaround = hasAssessmentText(row.workaround);
                                    const isAiBeingEdited = isEditing && editingAiRow?.id === row.id;
                                    return (
                                        <div
                                            key={`ai-${encodeURIComponent(rowKey)}`}
                                            data-assessment-id={row.id}
                                            className="mb-6 p-4 rounded-lg border-2 border-amber-500 bg-amber-950/30"
                                        >
                                            <div className="flex items-center justify-between mb-2">
                                                <span className="inline-flex items-center gap-2 text-amber-300 font-semibold">
                                                    <FontAwesomeIcon icon={faRobot} className="w-4 h-4" />
                                                    {row === missingDraft ? "AI-generated · Replaced draft" : "AI-generated · Pending review"}
                                                    {(() => {
                                                        const v = availableVariants.find(v => v.id === firstTarget?.variant_id);
                                                        return v ? <span className="ml-1 opacity-80 text-xs">({v.name})</span> : null;
                                                    })()}
                                                    {row.context_outdated && (
                                                        <span
                                                            className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wide bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-300"
                                                            title="The variant's AI context was modified after this assessment was generated"
                                                        >
                                                            Context outdated
                                                        </span>
                                                    )}
                                                </span>
                                                <div className="flex items-center gap-2">
                                                    {isEditing && !isAiBeingEdited && (
                                                    <div className="flex gap-2">
                                                        <button
                                                            type="button"
                                                            onClick={() => handleApproveAiAssessment(row)}
                                                            className="px-3 py-1 rounded bg-green-600 hover:bg-green-500 text-white text-sm"
                                                        >
                                                            Approve
                                                        </button>
                                                        <button
                                                            type="button"
                                                            onClick={() => handleEditAiAssessment(row)}
                                                            disabled={aiEditSaving}
                                                            className="px-3 py-1 rounded bg-blue-600 hover:bg-blue-500 text-white text-sm disabled:cursor-not-allowed disabled:opacity-60"
                                                        >
                                                            Edit
                                                        </button>
                                                        <button
                                                            type="button"
                                                            onClick={() => handleRejectAiAssessment(row)}
                                                            className="px-3 py-1 rounded bg-red-600 hover:bg-red-500 text-white text-sm"
                                                        >
                                                            Reject
                                                        </button>
                                                    </div>
                                                    )}
                                                    <button
                                                        type="button"
                                                        onClick={() => copyRowId(row)}
                                                        aria-label={isMultiTarget(targets) ? "Copy multi-target id" : "Copy assessment id"}
                                                        title={isMultiTarget(targets) ? "Copy multi-target id" : "Copy assessment id"}
                                                        className="text-amber-300 hover:text-amber-100 transition-colors"
                                                    >
                                                        <FontAwesomeIcon icon={faCopy} className="w-4 h-4" />
                                                    </button>
                                                    {copiedRowId === row.id && (
                                                        <span role="status" className="inline-flex items-center gap-1 text-xs text-amber-300">
                                                            <FontAwesomeIcon icon={faCheck} className="w-3 h-3" />
                                                            Copied
                                                        </span>
                                                    )}
                                                </div>
                                            </div>
                                            <div className="text-sm mb-2 flex flex-wrap gap-1">
                                                {targets.map(target => {
                                                    const { nameVersion, supplier } = splitPkgId(target.package);
                                                    const supplierName = extractSupplierName(supplier);
                                                    const variant = availableVariants.find(v => v.id === target.variant_id);
                                                    return (
                                                        <span key={`${target.variant_id ?? ''}::${target.package}`} className="inline-flex items-center px-2.5 py-0.5 rounded-full font-medium bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-300">
                                                            <FontAwesomeIcon icon={faBox} className="w-3 h-3 mr-1" />
                                                            {nameVersion}
                                                            {supplierName && <span className="ml-1 opacity-70 text-xs">({supplierName})</span>}
                                                            {variant && <span className="ml-1.5 opacity-80">· {variant.name}</span>}
                                                            {target.outdated && (
                                                                <span className="ml-1.5 inline-flex items-center px-1.5 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wide bg-amber-200 text-amber-900 dark:bg-amber-700 dark:text-amber-100">
                                                                    Outdated
                                                                </span>
                                                            )}
                                                        </span>
                                                    );
                                                })}
                                            </div>
                                            {isAiBeingEdited ? (
                                                <EditAiAssessment
                                                    assessment={editingAiRow}
                                                    onConfirm={edits => { void handleConfirmAiEdit(editingAiRow, edits); }}
                                                    onCancel={handleCancelAiEdit}
                                                    onFieldsChange={setHasAiEditChanges}
                                                    triggerBanner={showMessage}
                                                    saving={aiEditSaving}
                                                    replaced={row === missingDraft}
                                                    errorMessage={aiEditError}
                                                />
                                            ) : (
                                                <>
                                                    <h3 className="text-lg font-semibold text-white mb-1">
                                                        {row.simplified_status}
                                                        {row.justification && <> - {row.justification}</>}
                                                    </h3>
                                                    {(row.impact_statement || hasStatusNotes || hasWorkaround) && (
                                                        <p className="text-base font-normal text-gray-300 whitespace-pre-line">
                                                            {row.impact_statement && <>{row.impact_statement}<br/></>}
                                                            {hasStatusNotes && <>{row.status_notes}<br/></>}
                                                            {hasWorkaround && row.workaround}
                                                        </p>
                                                    )}
                                                </>
                                            )}
                                        </div>
                                    );
                                })}

                                {nonAiRows.length > 0 && (
                                <ol className="relative">
                                {nonAiRows.map((row, index) => {
                                    const dt = new Date(row.timestamp);
                                    const rowKey = row.id;
                                    const targets = row.targets ?? [];
                                    const firstId = row.id;
                                    const isNewlyAdded = newAssessmentIds.has(row.id);
                                    const isBeingEdited = editingAssessmentId === firstId;
                                    const hasStatusNotes = hasAssessmentText(row.status_notes);
                                    const hasWorkaround = hasAssessmentText(row.workaround);
                                    const rowPackages = [...new Set(targets.map(t => t.package))];
                                    // Build a synthetic Assessment for EditAssessment, which still expects
                                    // one Assessment object rather than a row.
                                    const assessmentForEdit: Assessment = {
                                        id: firstId,
                                        vuln_id: vuln.id,
                                        packages: rowPackages,
                                        variant_id: targets[0]?.variant_id ?? undefined,
                                        origin: row.origin,
                                        status: row.status,
                                        simplified_status: row.simplified_status,
                                        status_notes: row.status_notes,
                                        justification: row.justification,
                                        impact_statement: row.impact_statement,
                                        workaround: row.workaround,
                                        timestamp: row.timestamp,
                                        responses: row.responses,
                                    };

                                    return (
                                        <li key={rowKey} data-assessment-id={row.id} className={`relative mb-10 last:mb-0 ms-4 ${isNewlyAdded ? 'new-element-glow' : ''}`}>
                                            {index < nonAiRows.length - 1 && (
                                                // Runs from this node's centre to the next one's, across the mb-10 gap.
                                                <span aria-hidden="true" data-timeline-connector className="absolute -start-4 top-3 -bottom-[3.25rem] w-px bg-gray-800"></span>
                                            )}
                                            <div className="absolute w-3 h-3 rounded-full top-1.5 -start-[1.375rem] border border-gray-800 bg-gray-800"></div>
                                            <div className="mb-2 flex flex-wrap items-center gap-2">
                                                <time className="text-sm font-normal leading-none text-gray-400">{dt.toLocaleString(undefined, dt_options)}</time>
                                                {row.origin && (
                                                    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium ${originBadgeClass(row.origin)}`} title={`Assessment origin: ${row.origin}`}>
                                                        {originLabel(row.origin)}
                                                    </span>
                                                )}
                                                {!readOnly && row.origin === "custom" && (
                                                    <AgentActionButton
                                                        state={agentActionState(assessmentReviewKey(row.id))}
                                                        label="Review with AI"
                                                        name={`Review assessment ${row.id} with AI`}
                                                        title="Review this assessment with AI"
                                                        onRun={() => reviewWithAi(row)}
                                                        iconClassName="h-3 w-3"
                                                        className="inline-flex items-center gap-1 rounded border border-cyan-500 px-2 py-0.5 text-xs font-medium text-cyan-200 hover:bg-cyan-900/40 disabled:cursor-not-allowed disabled:border-neutral-600 disabled:text-neutral-400 disabled:hover:bg-transparent"
                                                    />
                                                )}
                                            </div>
                                            <div className="text-sm mb-2 flex flex-wrap gap-1">
                                                {targets.map(target => {
                                                    const { nameVersion, supplier } = splitPkgId(target.package);
                                                    const supplierName = extractSupplierName(supplier);
                                                    const variant = availableVariants.find(v => v.id === target.variant_id);
                                                    return (
                                                        <span key={`${target.variant_id ?? ''}::${target.package}`} className={`inline-flex items-center px-2.5 py-0.5 rounded-full font-medium ${target.outdated ? 'bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-300' : 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-300'}`} title={supplierName ? `Supplier: ${supplierName}` : undefined}>
                                                            <FontAwesomeIcon icon={faBox} className="w-3 h-3 mr-1" />
                                                            {nameVersion}
                                                            {supplierName && <span className="ml-1 opacity-70 text-xs">({supplierName})</span>}
                                                            {variant && <span className="ml-1.5 opacity-80">· {variant.name}</span>}
                                                            {target.outdated && (
                                                                <span className="ml-1.5 inline-flex items-center px-1.5 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wide bg-amber-200 text-amber-900 dark:bg-amber-700 dark:text-amber-100">
                                                                    Outdated
                                                                </span>
                                                            )}
                                                        </span>
                                                    );
                                                })}
                                            </div>
                                            <div className="flex items-start justify-between">
                                                <div className="flex-1">
                                                    <h3 className="text-lg font-semibold text-white mb-2 flex items-center">
                                                        {row.simplified_status}{row.justification && <> - {row.justification}</>}
                                                        <div className="flex items-center ml-3 gap-2">
                                                            {isEditing && (
                                                                <>
                                                                    <button
                                                                        onClick={() => handleEditAssessment(firstId, row, nonAiServerRows.length > 0)}
                                                                        className="text-blue-400 hover:text-blue-300 transition-colors"
                                                                        title="Edit assessment"
                                                                    >
                                                                        <FontAwesomeIcon icon={faPenToSquare} className="w-4 h-4" />
                                                                    </button>
                                                                    <button
                                                                        onClick={() => handleDeleteAssessment(row)}
                                                                        className="text-red-400 hover:text-red-300 transition-colors"
                                                                        title="Delete assessment"
                                                                    >
                                                                        <FontAwesomeIcon icon={faTrash} className="w-4 h-4" />
                                                                    </button>
                                                                </>
                                                            )}
                                                            <button
                                                                type="button"
                                                                onClick={() => copyRowId(row)}
                                                                aria-label={isMultiTarget(targets) ? "Copy multi-target id" : "Copy assessment id"}
                                                                title={isMultiTarget(targets) ? "Copy multi-target id" : "Copy assessment id"}
                                                                className="text-gray-400 hover:text-gray-200 transition-colors"
                                                            >
                                                                <FontAwesomeIcon icon={faCopy} className="w-4 h-4" />
                                                            </button>
                                                            {copiedRowId === row.id && (
                                                                <span role="status" className="inline-flex items-center gap-1 text-xs text-green-400">
                                                                    <FontAwesomeIcon icon={faCheck} className="w-3 h-3" />
                                                                    Copied
                                                                </span>
                                                            )}
                                                        </div>
                                                    </h3>
                                                    {!isBeingEdited && (row.impact_statement || row.status === 'not_affected' || hasStatusNotes || hasWorkaround) && (
                                                        <p className="text-base font-normal text-gray-300 whitespace-pre-line">
                                                            {row.impact_statement && <>{row.impact_statement}<br/></>}
                                                            {!row.impact_statement && row.status == 'not_affected' && <>no impact statement<br/></>}
                                                            {hasStatusNotes && <>{row.status_notes}<br/></>}
                                                            {hasWorkaround && row.workaround}
                                                        </p>
                                                    )}
                                                </div>
                                            </div>
                                            {row.origin === "custom" && (() => {
                                                const assessmentId = row.id;
                                                const rowReviews = reviews[assessmentId] ?? [];
                                                const multiTarget = isMultiTarget(targets);
                                                return (
                                                    <div key={`review-${assessmentId}`} className="mt-3">
                                                        {rowReviews.map(review => {
                                                            const verdict = verdictOf(review);
                                                            const variantName = variantNameById.get(review.variant_id) ?? review.variant_id;
                                                            return (
                                                                <div
                                                                    key={review.id}
                                                                    className="mt-2 ml-4 p-3 rounded-lg border border-sky-700 bg-sky-950/30"
                                                                >
                                                                    <div className="flex items-center justify-between mb-2">
                                                                        <span className="inline-flex items-center gap-2 text-sky-300 font-semibold text-sm">
                                                                            <FontAwesomeIcon icon={faRobot} className="w-4 h-4" />
                                                                            AI review
                                                                            {multiTarget && (
                                                                                <span className="text-gray-400 font-normal">
                                                                                    · {review.package} @ {variantName}
                                                                                </span>
                                                                            )}
                                                                            <span className={verdict === "agrees" ? "text-green-400" : "text-amber-400"}>
                                                                                · {verdict === "agrees" ? "✓ agrees" : verdict === "stale" ? "⚠ stale" : "⚠ differs"}
                                                                            </span>
                                                                        </span>
                                                                        {isEditing && (
                                                                            <button
                                                                                type="button"
                                                                                onClick={() => setReviewToDiscard(review)}
                                                                                className="px-3 py-1 rounded bg-gray-700 hover:bg-gray-600 text-white text-xs"
                                                                            >
                                                                                Discard review
                                                                            </button>
                                                                        )}
                                                                    </div>
                                                                    <p className="text-sm text-gray-200 whitespace-pre-line">
                                                                        <strong>{review.status}</strong>
                                                                        {review.justification && <> · {review.justification}</>}<br/>
                                                                        {review.impact_statement && <>{review.impact_statement}<br/></>}
                                                                        {review.status_notes && <>{review.status_notes}<br/></>}
                                                                        {review.workaround && <>{review.workaround}<br/></>}
                                                                        {review.responses.length > 0 && <>
                                                                            responses: {review.responses.join(', ')}<br/>
                                                                        </>}
                                                                        <span className="text-gray-400">why: {review.rationale}</span>
                                                                    </p>
                                                                    {review.is_stale && (
                                                                        <p className="mt-2 text-xs text-amber-400">
                                                                            ⚠ Assessment was edited after this review was generated.
                                                                        </p>
                                                                    )}
                                                                </div>
                                                            );
                                                        })}
                                                    </div>
                                                );
                                            })()}
                                            {isBeingEdited && (
                                                <div className="mt-3">
                                                    <EditAssessment
                                                        assessment={assessmentForEdit}
                                                        onSaveAssessment={saveEditedAssessment}
                                                        onCancel={handleCancelEdit}
                                                        triggerBanner={showMessage}
                                                        availableVariants={availableVariants}
                                                        defaultSelectedVariantIds={[...new Set(
                                                            targets
                                                                .map(t => t.variant_id)
                                                                .filter((v): v is string => !!v)
                                                        )]}
                                                        availablePackages={projectPackages}
                                                        defaultSelectedPackages={rowPackages}
                                                        defaultSelectedTargets={targets.map(target => ({
                                                            variant_id: target.variant_id,
                                                            package: target.package,
                                                        }))}
                                                        variantPackageMap={variantPackageMapLoaded && !variantPackageMapError ? variantPackageMap : undefined}
                                                        variantFindingsMap={variantFindingsMap}
                                                        findingsLoading={!variantPackageMapLoaded}
                                                        findingsError={variantPackageMapError ?? undefined}
                                                    />
                                                </div>
                                            )}
                                        </li>
                                    );
                                })}
                                </ol>
                                )}
                            </div>
                        </div>
                    </div>

                    </div>
        </ModalShell>

            <ConfirmationModal
                isOpen={showConfirmClose}
                title="Unsaved Changes"
                message={
                    pendingAiEditTransition
                        ? "Are you sure you want to discard the unsaved AI assessment changes?"
                        : pendingNavigation !== null
                        ? "Are you sure you want to navigate without saving? All unsaved changes will be lost."
                        : "Are you sure you want to close without saving? All unsaved changes will be lost."
                }
                confirmText={pendingAiEditTransition
                    ? "Discard changes"
                    : pendingNavigation !== null ? "Yes, navigate" : "Yes, close"}
                cancelText="No, stay"
                showTitleIcon={true}
                onConfirm={handleConfirmClose}
                onCancel={handleCancelClose}
            />

            <ConfirmationModal
                isOpen={pendingTargetEdit?.kind === 'delete'}
                title="Delete Assessment"
                message="No targets remain. Saving this edit will delete the assessment. This action cannot be undone."
                confirmText="Yes, delete"
                cancelText="Keep editing"
                showTitleIcon={true}
                onConfirm={confirmTargetEdit}
                onCancel={() => setPendingTargetEdit(null)}
            />

            <ConfirmSharedAssessmentNotes
                isOpen={pendingTargetEdit?.kind === 'share-notes'}
                onConfirm={confirmTargetEdit}
                onCancel={() => setPendingTargetEdit(null)}
            />

            <ConfirmationModal
                isOpen={showDeleteConfirm}
                title="Delete Assessment"
                message={`Are you sure you want to delete this assessment? This action cannot be undone.`}
                confirmText="Yes, delete"
                cancelText="Cancel"
                showTitleIcon={true}
                onConfirm={handleConfirmDelete}
                onCancel={handleCancelDelete}
            />

            <ConfirmationModal
                isOpen={reviewToDiscard !== null}
                title="Discard AI review?"
                message="The review will be removed. The assessment itself is unchanged."
                confirmText="Confirm"
                cancelText="Cancel"
                showTitleIcon={true}
                onConfirm={() => reviewToDiscard && handleDiscardReview(reviewToDiscard)}
                onCancel={() => setReviewToDiscard(null)}
            />
        </>
    );
}

export default VulnModal;
