import { useEffect, useLayoutEffect, useState, useMemo, useRef, useCallback } from "react";
import { createColumnHelper, OnChangeFn, Row, RowSelectionState, Table } from "@tanstack/react-table";
import TableGeneric from "../components/TableGeneric";
import Assessments from "../handlers/assessments";
import type { AiAssessmentEdits, Assessment, ReviewTimeEstimate, ReviewCustomCvss } from "../handlers/assessments";
import { asAssessment, isMultiTarget, reconcileTargetPairs, sharesNotesWithNewTargets } from "../handlers/assessments";
import type { Vulnerability } from "../handlers/vulnerabilities";
import { asVulnerability } from "../handlers/vulnerabilities";
import VulnModal from "../components/VulnModal";
import FilterOption from "../components/FilterOption";
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faCircleQuestion, faCircleInfo, faFileExport, faFileImport, faPenToSquare, faTrash, faBook, faCheck, faXmark, faCopy, faTriangleExclamation, faRobot } from '@fortawesome/free-solid-svg-icons';
import { detectReviewExportFormat, downloadJson, sanitizeFilename, formatTimestampForFilename } from '../helpers/exportJson';
import AssessmentReviews, { verdictOf, describeReviewSummary } from "../handlers/assessmentReviews";
import type { AssessmentReview, ReviewVerdict } from "../handlers/assessmentReviews";
import EditAssessment from '../components/EditAssessment';
import EditAiAssessment from '../components/EditAiAssessment';
import type { EditAssessmentData } from '../components/EditAssessment';
import type { Variant } from '../handlers/variant';
import ConfirmationModal from '../components/ConfirmationModal';
import ConfirmSharedAssessmentNotes from '../components/ConfirmSharedAssessmentNotes';
import MessageBanner from '../components/MessageBanner';
import Variants from '../handlers/variant';
import Packages from '../handlers/packages';
import { useDocUrl } from '../helpers/useDocUrl';
import { splitPkgId, extractSupplierName } from '../helpers/pkgId';
import ReviewTransferModal from '../components/ReviewTransferModal';
import ExplicitSearchInput from '../components/ExplicitSearchInput';
import ModalShell from '../components/ModalShell';
import useDismissablePopover from '../hooks/useDismissablePopover';
import PopoverSurface from '../components/PopoverSurface';
import { type AgentAction, type AgentViewContext } from '../types/agent';
import useAgentWriteRefresh from '../hooks/useAgentWriteRefresh';
import { ACTIONS_PER_REQUEST, agentActionState, enqueueAgentActions, openAgentChat } from '../handlers/agentQueue';
import AgentActionButton from '../components/AgentActionButton';
import useAgentQueue from '../hooks/useAgentQueue';
import { assessmentReviewKey } from '../helpers/aiAssessmentReview';

type AssessmentMutation =
    | { type: 'delete'; vulnId: string; ids: string[] }
    | { type: 'update'; vulnId: string; ids: string[]; data: EditAssessmentData };

type ReviewTab = 'assessments' | 'ai-assessments' | 'time-estimates' | 'custom-cvss';

type ReviewTimeEstimateRow = ReviewTimeEstimate & {
    texts: { title: string; content: string }[];
};

type ReviewCustomCvssRow = ReviewCustomCvss & {
    texts: { title: string; content: string }[];
};

type Props = {
    variantId?: string;
    projectId?: string;
    onAssessmentChanged?: (mutation: AssessmentMutation) => void;
    onAgentContextChange?: (context: AgentViewContext) => void;
};

export type { AssessmentMutation };

/** Table-friendly view of a server-returned Assessment: same content fields,
 *  plus packages/variant_ids flattened out of `targets` for column rendering
 *  and search, and a hover-tooltip `texts` field. */
type ReviewRow = {
    id: string;
    approval_fingerprint?: string;
    vuln_id: string;
    status: string;
    simplified_status: string;
    justification: string;
    impact_statement: string;
    status_notes: string;
    workaround: string;
    responses: string[];
    origin: string;
    timestamp: string;
    /** AI assessment written before the variant context was last modified. */
    context_outdated: boolean;
    targets: NonNullable<Assessment["targets"]>;
    /** Unique packages across every target (for columns and search). */
    packages: string[];
    /** Unique variant ids across every target. */
    variant_ids: string[];
    texts: { title: string; content: string }[];
    /** Unique supplier display names extracted from packages (for search). */
    extractedSuppliers: string[];
};

type ReviewEditSubmission = {
    data: EditAssessmentData;
    targets: NonNullable<EditAssessmentData['targets']>;
};

/** Adapt a server-returned Assessment into the flattened shape the table
 *  columns and edit/delete/approve flows consume. */
function toReviewRow(assessment: Assessment): ReviewRow {
    const targets = assessment.targets ?? [];
    const packages = [...new Set(targets.map(t => t.package))];
    const variant_ids = [...new Set(
        targets.map(t => t.variant_id).filter((v): v is string => v !== null)
    )];
    return {
        id: assessment.id,
        approval_fingerprint: assessment.approval_fingerprint,
        vuln_id: assessment.vuln_id,
        status: assessment.status,
        simplified_status: assessment.simplified_status,
        justification: assessment.justification ?? '',
        impact_statement: assessment.impact_statement ?? '',
        status_notes: assessment.status_notes ?? '',
        workaround: assessment.workaround ?? '',
        responses: assessment.responses,
        origin: assessment.origin,
        timestamp: assessment.timestamp,
        context_outdated: assessment.context_outdated === true,
        targets,
        packages,
        variant_ids,
        texts: assessment.vuln_texts?.length ? assessment.vuln_texts
            : [{ title: "description", content: "No description available" }],
        extractedSuppliers: [...new Set(
            packages.map(p => extractSupplierName(splitPkgId(p).supplier)).filter(s => s !== '')
        )],
    };
}

// How long the copy button shows its "copied" confirmation before reverting.
const COPIED_FEEDBACK_MS = 2000;

/** The AI review filter's options: one label per verdict an assessment can
 *  carry. */
const AI_REVIEW_LABELS: Record<ReviewVerdict, string> = {
    agrees: 'AI review agreed',
    differs: 'AI review differed',
    stale: 'AI review stale',
    none: 'No AI review',
};

const aiReviewList = [
    AI_REVIEW_LABELS.agrees,
    AI_REVIEW_LABELS.differs,
    AI_REVIEW_LABELS.stale,
    AI_REVIEW_LABELS.none,
];

/** Every AI-review state represented by a row's individual targets. */
const rowAiReviewLabels = (row: ReviewRow, reviews: Record<string, AssessmentReview[]>) => {
    const rowReviews = reviews[row.id] ?? [];
    const targets = row.targets.length > 0
        ? row.targets
        : [{variant_id: null, package: ""}];
    return new Set(targets.map(target => AI_REVIEW_LABELS[verdictOf(
        rowReviews.find(review =>
            review.variant_id === target.variant_id
            && review.package === target.package
        )
    )]));
};

/** Copies a row's assessment id. The confirmation swaps the icon for a
 *  checkmark in place rather than adding a label, so the button keeps its width
 *  and never pushes the neighbouring actions onto a second row. */
function CopyIdButton({ row, copiedKey, onCopy }: {
    row: ReviewRow;
    copiedKey: string | null;
    onCopy: (row: ReviewRow) => void;
}) {
    const copied = copiedKey === row.id;
    const label = isMultiTarget(row.targets) ? 'Copy multi-target id' : 'Copy assessment id';
    return (
        <>
            <button
                type="button"
                onClick={() => onCopy(row)}
                className={`transition-colors ${copied ? 'text-green-400' : 'text-gray-400 hover:text-gray-200'}`}
                title={label}
                aria-label={label}
            >
                <FontAwesomeIcon icon={copied ? faCheck : faCopy} className="w-4 h-4" />
            </button>
            {copied && (
                <span role="status" className="sr-only">Copied</span>
            )}
        </>
    );
}

const columnHelper = createColumnHelper<ReviewRow>();
const teColumnHelper = createColumnHelper<ReviewTimeEstimate>();
const cvssColumnHelper = createColumnHelper<ReviewCustomCvss>();

function createSelectionColumn<DataType>() {
    return {
        id: 'select-checkbox',
        cell: ({ row }: { row: Row<DataType> }) => (
            <div className="flex items-center justify-center h-full">
                <input
                    type="checkbox"
                    title={row.getIsSelected() ? "Unselect" : "Select"}
                    checked={row.getIsSelected()}
                    disabled={!row.getCanSelect()}
                    onChange={row.getToggleSelectedHandler()}
                />
            </div>
        ),
        header: ({ table }: { table: Table<DataType> }) => (
            <div className="flex items-center justify-center h-full">
                <input
                    type="checkbox"
                    ref={element => {
                        if (element) element.indeterminate = table.getIsSomePageRowsSelected();
                    }}
                    title={table.getIsAllPageRowsSelected() ? "Unselect all" : "Select all"}
                    checked={table.getIsAllPageRowsSelected()}
                    onChange={table.getToggleAllPageRowsSelectedHandler()}
                />
            </div>
        ),
        minSize: 10,
        size: 40,
        maxSize: 40,
    };
}

function formatDate(iso: string): string {
    const d = new Date(iso);
    return d.toLocaleDateString(undefined, {
        year: "numeric",
        month: "short",
        day: "2-digit",
    }) + " " + d.toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
    });
}

function hasOutdatedAssessment(row: ReviewRow): boolean {
    return row.targets.some(t => t.outdated) || row.context_outdated;
}

type OutdatedFilter = 'all' | 'only' | 'hide';

function matchesOutdatedFilter(row: ReviewRow, filter: OutdatedFilter): boolean {
    if (filter === 'all') return true;
    return hasOutdatedAssessment(row) === (filter === 'only');
}

function Review({ variantId, projectId, onAssessmentChanged, onAgentContextChange }: Readonly<Props>) {
    const docUrl = useDocUrl("interactive-mode.html#review");
    const [activeTab, setActiveTab] = useState<ReviewTab>('assessments');
    const [assessments, setAssessments] = useState<ReviewRow[]>([]);
    const [aiAssessments, setAiAssessments] = useState<ReviewRow[]>([]);
    const [timeEstimates, setTimeEstimates] = useState<ReviewTimeEstimate[]>([]);
    const [customCvss, setCustomCvss] = useState<ReviewCustomCvss[]>([]);
    const [vulnDescriptions, setVulnDescriptions] = useState<Record<string, { title: string; content: string }[]>>({});
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [search, setSearch] = useState<string>('');
    const [draftSearch, setDraftSearch] = useState<string>('');
    const [selectedStatuses, setSelectedStatuses] = useState<string[]>([]);
    const [selectedJustifications, setSelectedJustifications] = useState<string[]>([]);
    const [selectedSuppliers, setSelectedSuppliers] = useState<string[]>([]);
    const [selectedAiReviews, setSelectedAiReviews] = useState<string[]>([]);
    const [outdatedFilter, setOutdatedFilter] = useState<OutdatedFilter>('all');
    const [reviews, setReviews] = useState<Record<string, AssessmentReview[]>>({});
    const [showShortcutHelper, setShowShortcutHelper] = useState(false);
    const [showSearchHelper, setShowSearchHelper] = useState(false);
    const [importStatus, setImportStatus] = useState<string | null>(null);
    const [variantNames, setVariantNames] = useState<Record<string, string>>({});
    const [allVariants, setAllVariants] = useState<Variant[]>([]);
    const [editingRow, setEditingRow] = useState<ReviewRow | null>(null);
    const [editVariants, setEditVariants] = useState<Variant[]>([]);
    const [editVariantPackageMap, setEditVariantPackageMap] = useState<Record<string, string[]>>({});
    const [editCompatibilityLoading, setEditCompatibilityLoading] = useState(false);
    const [editCompatibilityError, setEditCompatibilityError] = useState<string | undefined>();
    const [editSubmitting, setEditSubmitting] = useState(false);
    const editInFlight = useRef(false);
    const [editHasUnsavedChanges, setEditHasUnsavedChanges] = useState(false);
    const [discardEditor, setDiscardEditor] = useState<'assessment' | 'ai' | null>(null);
    const [pendingTargetEdit, setPendingTargetEdit] = useState<
        (ReviewEditSubmission & { kind: 'delete' | 'share-notes' }) | null
    >(null);
    const [aiEditingRow, setAiEditingRow] = useState<ReviewRow | null>(null);
    const [aiEditHasChanges, setAiEditHasChanges] = useState(false);
    const [aiEditSaving, setAiEditSaving] = useState(false);
    const [aiEditError, setAiEditError] = useState<string | null>(null);
    const listScope = useMemo(() => ({ projectId, variantId }), [projectId, variantId]);
    const [refreshFailed, setRefreshFailed] = useState(false);
    const activeListScope = useRef<typeof listScope | null>(null);
    const listGeneration = useRef(0);
    const installedGeneration = useRef(0);
    useLayoutEffect(() => {
        activeListScope.current = listScope;
        setRefreshFailed(false);
        setLoading(true);
        setAssessments([]);
        setAiAssessments([]);
        setAiEditingRow(null);
        setDiscardEditor(editor => editor === 'ai' ? null : editor);
        setAiEditSaving(false);
        setAiEditError(null);
        return () => { activeListScope.current = null; };
    }, [listScope]);
    const beginListRequest = useCallback(() => {
        const generation = ++listGeneration.current;
        return (install = false) => {
            if (activeListScope.current !== listScope || generation < installedGeneration.current) return false;
            if (install) installedGeneration.current = generation;
            return true;
        };
    }, [listScope]);
    const [rowToDelete, setRowToDelete] = useState<ReviewRow | null>(null);
    // Identifies which copy button was last used, so only that one confirms.
    const [copiedRowKey, setCopiedRowKey] = useState<string | null>(null);
    const [selectedAssessments, setSelectedAssessments] = useState<RowSelectionState>({});
    const [selectedAiAssessments, setSelectedAiAssessments] = useState<RowSelectionState>({});
    const [selectedTimeEstimates, setSelectedTimeEstimates] = useState<RowSelectionState>({});
    const [selectedCustomCvss, setSelectedCustomCvss] = useState<RowSelectionState>({});
    const reviewScopeVersion = useRef(0);
    const reviewPreparingRef = useRef(false);
    const [reviewPreparing, setReviewPreparing] = useState(false);
    const agentQueue = useAgentQueue();

    // Abandon an in-flight preparation when the scope changes; queued reviews keep their own scope.
    useEffect(() => {
        reviewPreparingRef.current = false;
        setReviewPreparing(false);
        return () => { reviewScopeVersion.current += 1; };
    }, [variantId, projectId]);
    const [bulkDeleteTab, setBulkDeleteTab] = useState<ReviewTab | null>(null);
    const [bannerMessage, setBannerMessage] = useState("");
    const [bannerType, setBannerType] = useState<"error" | "success">("success");
    const [showBanner, setShowBanner] = useState(false);
    const [transferMode, setTransferMode] = useState<'import' | 'export' | null>(null);
    const [transferVariantIds, setTransferVariantIds] = useState<string[]>([]);
    const [transferFormat, setTransferFormat] = useState<'custom' | 'openvex'>('custom');
    const [importTimestampPolicy, setImportTimestampPolicy] = useState<'original' | 'current'>('original');
    const [exportMode, setExportMode] = useState<'normal' | 'update'>('normal');
    const [existingExportFile, setExistingExportFile] = useState<File | undefined>();
    const [existingExportError, setExistingExportError] = useState<string | undefined>();

    const showMessage = useCallback((message: string, type: "error" | "success") => {
        setBannerMessage(message);
        setBannerType(type);
        setShowBanner(true);
    }, []);
    const [modalVuln, setModalVuln] = useState<Vulnerability | undefined>(undefined);
    const [modalVulnIndex, setModalVulnIndex] = useState<number | undefined>(undefined);
    const [modalVulnIds, setModalVulnIds] = useState<string[]>([]);
    const displayedVulnIdsRef = useRef<string[]>([]);
    const [agentVisibleRows, setAgentVisibleRows] = useState<{ section: ReviewTab; ids: string[] }>({ section: 'assessments', ids: [] });

    useEffect(() => {
        onAgentContextChange?.({
            section: activeTab,
            search,
            visibleVulnerabilityIds: agentVisibleRows.section === activeTab ? agentVisibleRows.ids : [],
            openVulnerabilityId: modalVuln?.id,
        });
    }, [activeTab, search, agentVisibleRows, modalVuln?.id, onAgentContextChange]);
    const fetchGenRef = useRef(0);
    const searchInputRef = useRef<HTMLInputElement>(null);
    const shortcutButtonRef = useRef<HTMLButtonElement>(null);
    const shortcutDropdownRef = useRef<HTMLDivElement>(null);
    const searchHelperButtonRef = useRef<HTMLButtonElement>(null);
    const searchHelperDropdownRef = useRef<HTMLDivElement>(null);
    const fileInputRef = useRef<HTMLInputElement>(null);
    const copiedResetTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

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
        { syntax: 'only:text', description: 'Show a row only when all of its affected packages contain text (e.g. only:native keeps rows whose affected packages are all native)' },
    ];

    useEffect(() => {
        Variants.listAll().then(vs => {
            const map: Record<string, string> = {};
            for (const v of vs) map[v.id] = v.name;
            setVariantNames(map);
            setAllVariants(vs);
        }).catch(() => {});
    }, []);

    // When editing a row, only offer variants that actually have a finding for
    // this CVE (optionally scoped to the current project), instead of every
    // variant in the database.
    useEffect(() => {
        let cancelled = false;
        if (!editingRow) {
            setEditVariants([]);
            setEditCompatibilityLoading(false);
            setEditCompatibilityError(undefined);
            return;
        }
        setEditVariants([]);
        setEditVariantPackageMap({});
        setEditCompatibilityLoading(true);
        setEditCompatibilityError(undefined);
        Variants.listByVuln(editingRow.vuln_id).then(variants => {
            if (cancelled) return;
            const scoped = projectId ? variants.filter(v => v.project_id === projectId) : variants;
            setEditVariants(scoped);
            if (scoped.length === 0) setEditCompatibilityLoading(false);
        }).catch(() => {
            if (cancelled) return;
            setEditCompatibilityLoading(false);
            setEditCompatibilityError('Unable to load target compatibility. Try again.');
        });
        return () => { cancelled = true; };
    }, [editingRow, projectId]);

    // Build the variant -> package compatibility map for the edited row so the
    // popup can block incompatible package/variant combos (same source as the
    // SBOM tab: GET /api/packages?variant_id=<id>).
    useEffect(() => {
        let cancelled = false;
        if (editVariants.length === 0) {
            setEditVariantPackageMap({});
            return;
        }
        setEditCompatibilityLoading(true);
        setEditCompatibilityError(undefined);
        (async () => {
            try {
                const entries: [string, string[]][] = await Promise.all(
                    editVariants.map(async (variant): Promise<[string, string[]]> => {
                        const pkgs = await Packages.list(variant.id);
                        return [variant.id, pkgs.map(p =>
                            p.supplier ? `${p.name}@${p.version}::${p.supplier}` : `${p.name}@${p.version}`
                        )];
                    })
                );
                if (cancelled) return;
                const map: Record<string, string[]> = Object.fromEntries(entries);
                // Seed the map with (variant, package) pairs already covered by the
                // assessment being edited. Deprecated packages are no longer in the
                // variant's current SBOM, so Packages.list omits them; without this
                // they would be flagged incompatible and their checkbox disabled.
                if (editingRow) {
                    for (const t of editingRow.targets) {
                        if (!t.variant_id) continue;
                        const merged = new Set(map[t.variant_id] ?? []);
                        merged.add(t.package);
                        map[t.variant_id] = [...merged];
                    }
                }
                setEditVariantPackageMap(map);
                setEditCompatibilityLoading(false);
            } catch {
                if (cancelled) return;
                setEditVariantPackageMap({});
                setEditCompatibilityLoading(false);
                setEditCompatibilityError('Unable to load target compatibility. Try again.');
            }
        })();
        return () => { cancelled = true; };
    }, [editVariants, editingRow]);

    const refreshReviews = useCallback(async (read = AssessmentReviews.fetchForScope) => {
        const version = reviewScopeVersion.current;
        const data = await read(variantId, projectId);
        if (version === reviewScopeVersion.current) setReviews(data);
    }, [variantId, projectId]);

    useEffect(() => {
        let cancelled = false;
        AssessmentReviews.fetchForScope(variantId, projectId)
            .then(data => { if (!cancelled) setReviews(data); })
            .catch(() => { if (!cancelled) setReviews({}); });
        return () => { cancelled = true; };
    }, [variantId, projectId]);

    useEffect(() => {
        setLoading(true);
        setError(null);
        const current = beginListRequest();
        Promise.all([
            Assessments.listForReview(variantId, projectId, 'custom'),
            Assessments.listForReview(variantId, projectId, 'ai'),
            Assessments.listReviewTimeEstimates(variantId, projectId),
            Assessments.listReviewCustomCvss(variantId, projectId),
        ])
            .then(([reviewRows, aiRows, teData, cvssData]) => {
                if (activeListScope.current !== listScope) return;
                // Build tooltip descriptions from vuln_texts included in the response.
                const descMap: Record<string, { title: string; content: string }[]> = {};
                for (const a of [...reviewRows, ...aiRows]) {
                    if (a.vuln_id && !descMap[a.vuln_id] && a.vuln_texts) {
                        descMap[a.vuln_id] = a.vuln_texts.length > 0
                            ? a.vuln_texts
                            : [{ title: "description", content: "No description available" }];
                    }
                }
                for (const te of teData) {
                    if (te.vuln_id && !descMap[te.vuln_id] && te.vuln_texts) {
                        descMap[te.vuln_id] = te.vuln_texts || [{ title: "description", content: "No description available" }];
                    }
                }
                for (const c of cvssData) {
                    if (c.vuln_id && !descMap[c.vuln_id] && c.vuln_texts) {
                        descMap[c.vuln_id] = c.vuln_texts || [{ title: "description", content: "No description available" }];
                    }
                }
                if (current(true)) {
                    setAssessments(reviewRows.map(toReviewRow));
                    setAiAssessments(aiRows.map(toReviewRow));
                }
                setTimeEstimates(teData);
                setCustomCvss(cvssData.filter((item) => item.origin === 'custom'));
                setLoading(false);
                setVulnDescriptions(descMap);
            })
            .catch(err => {
                if (activeListScope.current !== listScope) return;
                console.error(err);
                setError("Failed to load review data");
                setLoading(false);
            });
    }, [variantId, projectId, listScope, beginListRequest]);

    const applySearch = () => setSearch(draftSearch.trim());

    const openAssessmentEditor = (row: ReviewRow) => {
        setEditHasUnsavedChanges(false);
        setPendingTargetEdit(null);
        setShowBanner(false);
        setEditingRow(row);
    };

    const closeAssessmentEditor = () => {
        if (editSubmitting) return;
        if (editHasUnsavedChanges) {
            setDiscardEditor('assessment');
            return;
        }
        setEditingRow(null);
    };

    const discardAssessmentEdit = () => {
        setDiscardEditor(null);
        if (discardEditor === 'ai') {
            closeAiAssessmentEditor();
            return;
        }
        setEditHasUnsavedChanges(false);
        setEditingRow(null);
    };

    useEffect(() => {
        const handleKeyPress = (event: KeyboardEvent) => {
            if (event.target instanceof HTMLInputElement ||
                event.target instanceof HTMLTextAreaElement) {
                return;
            }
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

    const statusList = useMemo(() => {
        const set = new Set<string>();
        for (const a of [...assessments, ...aiAssessments]) {
            if (a.simplified_status) set.add(a.simplified_status);
        }
        return [...set].sort();
    }, [assessments, aiAssessments]);

    const justificationList = useMemo(() => {
        const set = new Set<string>();
        for (const a of [...assessments, ...aiAssessments]) {
            if (a.justification) set.add(a.justification.replace(/_/g, " "));
        }
        return [...set].sort();
    }, [assessments, aiAssessments]);

    const supplierList = useMemo(() => {
        const set = new Set<string>();
        for (const a of [...assessments, ...aiAssessments]) {
            for (const pkg of a.packages) {
                const name = extractSupplierName(splitPkgId(pkg).supplier);
                if (name) set.add(name);
            }
        }
        return [...set].sort();
    }, [assessments, aiAssessments]);

    const hasSupplierInfo = useMemo(() => supplierList.length > 0, [supplierList]);

    const filteredAssessments = useMemo(() => assessments.filter((a) => {
        if (!matchesOutdatedFilter(a, outdatedFilter)) {
            return false;
        }
        if (selectedAiReviews.length) {
            const labels = rowAiReviewLabels(a, reviews);
            if (!selectedAiReviews.some(label => labels.has(label))) return false;
        }
        if (selectedStatuses.length && !selectedStatuses.includes(a.simplified_status)) {
            return false;
        }
        if (selectedJustifications.length && !(a.justification && selectedJustifications.includes(a.justification.replace(/_/g, " ")))) {
            return false;
        }
        if (selectedSuppliers.length) {
            const rowSuppliers = a.packages.map(p => extractSupplierName(splitPkgId(p).supplier));
            if (!selectedSuppliers.some(s => rowSuppliers.includes(s))) return false;
        }
        return true;
    }), [assessments, selectedStatuses, selectedJustifications, selectedSuppliers, selectedAiReviews, outdatedFilter, reviews]);

    // Records the display order (filtered + sorted, deduped by vuln_id) of the
    // currently visible tab's table so the modal can navigate across it. Only one
    // tab's TableGeneric is mounted at a time, so a single ref serves all tabs.
    const handleDisplayedVulnsChange = useCallback((rows: { vuln_id: string }[]) => {
        const seen = new Set<string>();
        const ids: string[] = [];
        for (const r of rows) {
            if (!seen.has(r.vuln_id)) {
                seen.add(r.vuln_id);
                ids.push(r.vuln_id);
            }
        }
        displayedVulnIdsRef.current = ids;
        if (onAgentContextChange) {
            setAgentVisibleRows(previous => previous.section === activeTab
                && previous.ids.length === ids.length
                && previous.ids.every((id, index) => id === ids[index])
                ? previous : { section: activeTab, ids });
        }
    }, [activeTab, onAgentContextChange]);

    const resetFilters = () => {
        setSearch('');
        setDraftSearch('');
        setSelectedStatuses([]);
        setSelectedJustifications([]);
        setSelectedSuppliers([]);
        setSelectedAiReviews([]);
        setOutdatedFilter('all');
    };

    const transferProjectId = projectId ?? allVariants.find(v => v.id === variantId)?.project_id;
    const transferVariants = useMemo(() => (
        transferProjectId ? allVariants.filter(v => v.project_id === transferProjectId) : allVariants
    ), [allVariants, transferProjectId]);

    const openTransfer = useCallback((mode: 'import' | 'export') => {
        setTransferFormat('custom');
        setImportTimestampPolicy('original');
        setExportMode('normal');
        setExistingExportFile(undefined);
        setExistingExportError(undefined);
        setTransferVariantIds(mode === 'export'
            ? variantId ? [variantId] : transferVariants.map(variant => variant.id)
            : []);
        setTransferMode(mode);
    }, [transferVariants, variantId]);

    const changeTransferFormat = useCallback((format: 'custom' | 'openvex') => {
        setTransferFormat(format);
        if (format === 'custom') {
            setTransferVariantIds(transferMode === 'export'
                ? variantId ? [variantId] : transferVariants.map(variant => variant.id)
                : []);
            return;
        }
        const defaultVariantId = variantId && transferVariants.some(v => v.id === variantId)
            ? variantId
            : transferVariants[0]?.id;
        setTransferVariantIds(defaultVariantId ? [defaultVariantId] : []);
    }, [transferMode, transferVariants, variantId]);

    const changeExportMode = useCallback((mode: 'normal' | 'update') => {
        setExportMode(mode);
        setExistingExportFile(undefined);
        setExistingExportError(undefined);
        if (mode === 'normal') changeTransferFormat('custom');
    }, [changeTransferFormat]);

    const existingExportSelection = useRef(0);
    const handleExistingExportFile = useCallback(async (file?: File) => {
        const selection = ++existingExportSelection.current;
        setExistingExportFile(undefined);
        setExistingExportError(undefined);
        if (!file) return;
        try {
            const text = await new Promise<string>((resolve, reject) => {
                const reader = new FileReader();
                reader.onload = () => resolve(String(reader.result ?? ''));
                reader.onerror = () => reject(new Error('Unable to read export file.'));
                reader.readAsText(file);
            });
            if (selection !== existingExportSelection.current) return;
            const parsed = JSON.parse(text);
            const detectedFormat = detectReviewExportFormat(parsed);
            changeTransferFormat(detectedFormat);
            setExistingExportFile(file);
        } catch (error) {
            if (selection !== existingExportSelection.current) return;
            setExistingExportError(error instanceof Error ? error.message : 'Unable to read export file.');
        }
    }, [changeTransferFormat]);

    const handleExportReview = useCallback(async () => {
        try {
            if (exportMode === 'update' && !existingExportFile) {
                showMessage('Choose a supported existing export file.', 'error');
                return;
            }
            const params = new URLSearchParams();
            transferVariantIds.forEach(variantId => params.append('variant_id', variantId));
            const endpoint = transferFormat === 'openvex' ? 'export' : 'export-custom-data';
            const url = new URL(
                import.meta.env.VITE_API_URL + `/api/assessments/review/${endpoint}` +
                (params.toString() ? `?${params.toString()}` : ''),
                window.location.href,
            );
            let res: Response;
            if (exportMode === 'update' && existingExportFile) {
                const formData = new FormData();
                formData.append('file', existingExportFile);
                if (transferProjectId) formData.append('project_id', transferProjectId);
                transferVariantIds.forEach(variantId => formData.append('variant_id', variantId));
                res = await fetch(new URL(
                    import.meta.env.VITE_API_URL + '/api/assessments/review/export-update',
                    window.location.href,
                ).toString(), { method: 'POST', mode: 'cors', body: formData });
            } else {
                res = await fetch(url.toString(), { mode: 'cors' });
            }
            if (!res.ok) {
                const err = await res.json().catch(() => ({}));
                showMessage(err.error || 'Failed to export review data.', 'error');
                return;
            }
            const exported = await res.json();
            const ts = formatTimestampForFilename();
            if (transferFormat === 'openvex') {
                const label = variantNames[transferVariantIds[0]] ?? 'variant';
                downloadJson(exported, `review_openvex_${sanitizeFilename(label)}_${ts}.json`);
            } else {
                const label = transferVariantIds.length === 1 ? variantNames[transferVariantIds[0]] ?? 'variant' : 'all';
                downloadJson(exported, `custom_data_${sanitizeFilename(label)}_${ts}.json`);
            }
            setTransferMode(null);
        } catch (err) {
            console.error('Export error:', err);
            showMessage('Failed to export review data.', 'error');
        }
    }, [existingExportFile, exportMode, showMessage, transferProjectId, variantNames, transferVariantIds, transferFormat]);

    const handleImportReview = useCallback(() => {
        setTransferMode(null);
        fileInputRef.current?.click();
    }, []);

    const handleFileSelected = useCallback((event: React.ChangeEvent<HTMLInputElement>) => {
        const file = event.target.files?.[0];
        if (!file) return;

        type ImportResult = {
            status?: string;
            error?: string;
            assessments_imported?: number;
            assessments_skipped?: number;
            cvss_imported?: number;
            time_estimates_imported?: number;
            errors?: { error?: string }[];
        };

        if (transferFormat === 'openvex') {
            setImportStatus("Importing...");
            const formData = new FormData();
            formData.append('file', file);
            formData.append('variant_id', transferVariantIds[0]);
            formData.append('timestamp_policy', importTimestampPolicy);
            fetch(new URL(import.meta.env.VITE_API_URL + "/api/assessments/review/import", window.location.href).toString(), {
                method: 'POST',
                body: formData,
                mode: 'cors',
            })
                .then(response => response.json() as Promise<ImportResult>)
                .then(result => {
                    if (result.status === 'success') {
                        Assessments.listForReview(variantId, projectId, 'custom')
                            .then(rows => setAssessments(rows.map(toReviewRow)));
                        showMessage('Assessments imported successfully!', 'success');
                    } else {
                        showMessage(`Import error: ${result.error || 'Unknown error'}`, 'error');
                    }
                })
                .catch(err => {
                    console.error(err);
                    showMessage('Import failed', 'error');
                })
                .finally(() => {
                    setImportStatus(null);
                    if (fileInputRef.current) fileInputRef.current.value = '';
                });
            return;
        }

        // VulnScout JSON carries portable variant names. The active project
        // constrains their resolution on this instance.
        const reader = new FileReader();
        reader.onload = async () => {
            try {
                const text = reader.result as string;
                const parsed = JSON.parse(text);

                try {
                    if (detectReviewExportFormat(parsed) !== 'custom') {
                        throw new Error('Expected a VulnScout custom data export.');
                    }
                } catch (error) {
                    const detail = error instanceof Error ? error.message : '';
                    showMessage(
                        detail.startsWith('Unsupported VulnScout JSON version:')
                            ? detail
                            : 'Invalid file format. Expected a VulnScout custom data export.',
                        'error',
                    );
                    if (fileInputRef.current) fileInputRef.current.value = '';
                    return;
                }

                setImportStatus("Importing...");
                const url = new URL(import.meta.env.VITE_API_URL + "/api/assessments/review/import-custom-data", window.location.href);
                const result = await fetch(url.toString(), {
                    method: 'POST',
                    mode: 'cors',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        ...parsed,
                        project_id: projectId,
                        timestamp_policy: importTimestampPolicy,
                    }),
                });
                const data = await result.json() as ImportResult;

                if (data.status === 'success') {
                    Assessments.listForReview(variantId, projectId, 'custom')
                        .then(rows => setAssessments(rows.map(toReviewRow)));
                    const assessmentsImported = data.assessments_imported ?? 0;
                    const assessmentsSkipped = data.assessments_skipped ?? 0;
                    const cvssImported = data.cvss_imported ?? 0;
                    const timeEstimatesImported = data.time_estimates_imported ?? 0;
                    const summary: string[] = [];
                    if (assessmentsImported > 0) {
                        let msg = `${assessmentsImported} assessment(s) imported`;
                        if (assessmentsSkipped) msg += `, ${assessmentsSkipped} skipped`;
                        summary.push(msg);
                    }
                    if (cvssImported > 0) summary.push(`${cvssImported} CVSS score(s)`);
                    if (timeEstimatesImported > 0) summary.push(`${timeEstimatesImported} time estimate(s)`);
                    if (data.errors?.length) summary.push(`${data.errors.length} error(s)`);
                    showMessage(summary.length > 0 ? `Imported: ${summary.join(', ')}` : 'Import complete (no data changed)', 'success');
                } else {
                    showMessage(`Import error: ${data.errors?.[0]?.error || data.error || 'Unknown error'}`, 'error');
                }
                setImportStatus(null);
            } catch (err) {
                console.error(err);
                showMessage('Import failed — invalid file', 'error');
                setImportStatus(null);
            } finally {
                if (fileInputRef.current) fileInputRef.current.value = '';
            }
        };
        reader.readAsText(file);
    }, [variantId, projectId, showMessage, transferFormat, transferVariantIds, importTimestampPolicy]);

    /** Refetch just the handmade-assessments list (used after edits/deletes
     * that don't touch the AI-pending list). */
    const refreshAssessments = useCallback(async () => {
        const rows = await Assessments.listForReview(variantId, projectId, 'custom');
        setAssessments(rows.map(toReviewRow));
    }, [variantId, projectId]);

    /** Refetch both the handmade and AI-pending assessment lists (used after
     * approving/rejecting a pending AI assessment from the AI Assessments
     * table, since approving moves a row from one list to the other). */
    const refreshAssessmentLists = useCallback(async (current = beginListRequest()) => {
        const [reviewRows, aiRows] = await Promise.allSettled([
            Assessments.listForReview(variantId, projectId, 'custom'),
            Assessments.listForReview(variantId, projectId, 'ai'),
        ]);
        if (!current()) return;
        if (reviewRows.status === 'rejected') throw reviewRows.reason;
        if (aiRows.status === 'rejected') throw aiRows.reason;
        if (!current(true)) return;
        setAssessments(reviewRows.value.map(toReviewRow));
        setAiAssessments(aiRows.value.map(toReviewRow));
    }, [variantId, projectId, beginListRequest]);

    useAgentWriteRefresh(async () => {
        const results = await Promise.allSettled([refreshAssessmentLists(), refreshReviews(AssessmentReviews.fetchForScopeStrict)]);
        if (activeListScope.current === listScope) {
            setRefreshFailed(results.some(result => result.status === 'rejected'));
        }
    }, {
        scopeKey: JSON.stringify([projectId, variantId]),
    });

    const handleDeleteRow = useCallback(async () => {
        if (!rowToDelete) return;
        let anyError = false;
        try {
            await Assessments.remove(rowToDelete.id);
        } catch {
            anyError = true;
        }
        if (!anyError) {
            await Promise.all([refreshAssessments(), refreshReviews()]);
            onAssessmentChanged?.({ type: 'delete', vulnId: rowToDelete.vuln_id, ids: [rowToDelete.id] });
            showMessage('Assessment deleted successfully!', 'success');
        } else {
            showMessage('Failed to delete assessment.', 'error');
        }

        setRowToDelete(null);
    }, [rowToDelete, refreshAssessments, refreshReviews, onAssessmentChanged, showMessage]);

    const copyRowId = useCallback(async (row: ReviewRow) => {
        try {
            await navigator.clipboard.writeText(row.id);
            // Confirm the copy on the button itself: the clipboard gives no
            // visible feedback of its own, so without this it looks inert.
            setCopiedRowKey(row.id);
            if (copiedResetTimer.current !== null) clearTimeout(copiedResetTimer.current);
            copiedResetTimer.current = setTimeout(() => setCopiedRowKey(null), COPIED_FEEDBACK_MS);
        } catch {
            // Clipboard access can be denied by the browser; nothing more to do.
        }
    }, []);

    // Drop the pending reset if the page unmounts while the confirmation shows.
    useEffect(() => () => {
        if (copiedResetTimer.current !== null) clearTimeout(copiedResetTimer.current);
    }, []);

    const handleApproveAiRow = useCallback(async (row: ReviewRow) => {
        try {
            await Assessments.approveAi(row.id);
            await refreshAssessmentLists();
            showMessage('AI assessment approved!', 'success');
        } catch (e) {
            showMessage(`Failed to approve AI assessment: ${String(e)}`, 'error');
        }
    }, [refreshAssessmentLists, showMessage]);

    const openAiAssessmentEditor = useCallback((row: ReviewRow) => {
        setAiEditHasChanges(false);
        setAiEditError(null);
        setShowBanner(false);
        setAiEditingRow(row);
    }, []);

    const closeAiAssessmentEditor = useCallback(() => {
        if (aiEditSaving) return;
        setAiEditError(null);
        setAiEditingRow(null);
    }, [aiEditSaving]);

    const handleConfirmAiEdit = useCallback(async (edits: AiAssessmentEdits) => {
        if (!aiEditingRow || aiEditSaving) return;
        setAiEditSaving(true);
        setAiEditError(null);
        try {
            await Assessments.approveAi(aiEditingRow.id, edits);
        } catch (e) {
            if (activeListScope.current !== listScope) return;
            // Stay in edit mode so the user keeps their changes and can retry.
            const message = e instanceof Error ? e.message : String(e);
            setAiEditError(`Failed to approve AI assessment: ${message}`);
            setAiEditSaving(false);
            return;
        }
        if (activeListScope.current !== listScope) return;
        setAiEditingRow(null);
        setAiEditSaving(false);
        const current = beginListRequest();
        // The POST committed. Older list requests must not restore this row.
        current(true);
        setAiAssessments(rows => rows.filter(row => row.id !== aiEditingRow.id));
        try {
            await refreshAssessmentLists(current);
        } catch {
            // The approval succeeded; the lists refresh on the next load.
        }
        if (current()) showMessage('AI assessment approved!', 'success');
    }, [aiEditingRow, aiEditSaving, refreshAssessmentLists, showMessage, beginListRequest, listScope]);

    const handleRejectAiRow = useCallback(async (row: ReviewRow) => {
        try {
            await Assessments.rejectAi(row.id);
            await refreshAssessmentLists();
            showMessage('AI assessment rejected.', 'success');
        } catch (e) {
            showMessage(`Failed to reject AI assessment: ${String(e)}`, 'error');
        }
    }, [refreshAssessmentLists, showMessage]);

    const selectedRows = activeTab === 'assessments'
        ? selectedAssessments
        : activeTab === 'ai-assessments'
            ? selectedAiAssessments
            : activeTab === 'time-estimates'
                ? selectedTimeEstimates
                : selectedCustomCvss;
    const selectedRowCount = Object.keys(selectedRows).length;
    const selectedReviewRows = assessments.filter(row => selectedAssessments[row.id] && row.origin === 'custom');
    const pendingReviewKeys = new Set(agentQueue.filter(action => action.kind === 'review').map(action => action.key));
    const reviewableRows = selectedReviewRows.filter(row => !pendingReviewKeys.has(assessmentReviewKey(row.id)));
    const selectedReviewKeys = new Set(selectedReviewRows.map(row => assessmentReviewKey(row.id)));
    const selectedReviewState = reviewableRows.length ? undefined
        : agentActionState(agentQueue, action => selectedReviewKeys.has(action.key));

    const reviewSelectedWithAi = async () => {
        if (reviewPreparingRef.current || !reviewableRows.length) return;
        const version = reviewScopeVersion.current;
        reviewPreparingRef.current = true;
        setReviewPreparing(true);
        const actions: AgentAction[] = reviewableRows.map(row => ({ kind: 'review', assessment_id: row.id }));
        let queued = 0;
        let first: string | undefined;
        try {
            for (let start = 0; start < actions.length; start += ACTIONS_PER_REQUEST) {
                const batch = actions.slice(start, start + ACTIONS_PER_REQUEST);
                const { requests, skipped } = await enqueueAgentActions(batch, {
                    conversation: 'per-action', source: 'Review',
                    context: { page: 'review', projectId, view: { section: 'assessments' } },
                });
                if (version !== reviewScopeVersion.current) return;
                queued += batch.length;
                first ??= requests[0]?.id ?? skipped[0]?.request_id;
            }
            openAgentChat(first);
        } catch (error) {
            if (version !== reviewScopeVersion.current) return;
            if (queued) {
                showMessage(`Queued ${queued} of ${actions.length} AI reviews; the rest failed: ${String(error)}`, 'error');
                openAgentChat(first);
            } else {
                showMessage(`Unable to queue AI reviews: ${String(error)}`, 'error');
            }
        } finally {
            if (version === reviewScopeVersion.current) {
                reviewPreparingRef.current = false;
                setReviewPreparing(false);
            }
        }
    };

    const clearSelectedRows = useCallback((tab: ReviewTab) => {
        if (tab === 'assessments') setSelectedAssessments({});
        else if (tab === 'ai-assessments') setSelectedAiAssessments({});
        else if (tab === 'time-estimates') setSelectedTimeEstimates({});
        else setSelectedCustomCvss({});
    }, []);

    const handleBulkDelete = useCallback(async () => {
        if (!bulkDeleteTab) return;

        try {
            if (bulkDeleteTab === 'assessments') {
                const rows = assessments.filter(row => selectedAssessments[row.id]);
                await Promise.all(rows.map(row => Assessments.remove(row.id)));
                await Promise.all([refreshAssessments(), refreshReviews()]);
                for (const row of rows) {
                    onAssessmentChanged?.({
                        type: 'delete',
                        vulnId: row.vuln_id,
                        ids: [row.id],
                    });
                }
            } else if (bulkDeleteTab === 'ai-assessments') {
                const rows = aiAssessments.filter(row => selectedAiAssessments[row.id]);
                await Promise.all(rows.map(row => Assessments.rejectAi(row.id)));
                await refreshAssessmentLists();
            } else if (bulkDeleteTab === 'time-estimates') {
                const ids = Object.keys(selectedTimeEstimates);
                const response = await fetch(import.meta.env.VITE_API_URL + '/api/assessments/review/time-estimates', {
                    method: 'DELETE',
                    mode: 'cors',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ids }),
                });
                if (!response.ok) throw new Error('Time estimate deletion failed');
                setTimeEstimates(await Assessments.listReviewTimeEstimates(variantId, projectId));
            } else {
                const ids = Object.keys(selectedCustomCvss);
                const response = await fetch(import.meta.env.VITE_API_URL + '/api/assessments/review/custom-cvss', {
                    method: 'DELETE',
                    mode: 'cors',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ids }),
                });
                if (!response.ok) throw new Error('Custom CVSS deletion failed');
                const refreshed = await Assessments.listReviewCustomCvss(variantId, projectId);
                setCustomCvss(refreshed.filter(item => item.origin === 'custom'));
            }
            clearSelectedRows(bulkDeleteTab);
            showMessage(`${selectedRowCount} item${selectedRowCount === 1 ? '' : 's'} deleted successfully!`, 'success');
        } catch (error) {
            console.error(error);
            showMessage('Failed to delete selected items.', 'error');
        } finally {
            setBulkDeleteTab(null);
        }
    }, [
        aiAssessments,
        assessments,
        bulkDeleteTab,
        clearSelectedRows,
        onAssessmentChanged,
        projectId,
        refreshAssessments,
        refreshAssessmentLists,
        refreshReviews,
        selectedAiAssessments,
        selectedAssessments,
        selectedCustomCvss,
        selectedRowCount,
        selectedTimeEstimates,
        showMessage,
        variantId,
    ]);

    const persistEditedAssessment = useCallback(async ({ data, targets }: ReviewEditSubmission) => {
        if (!editingRow || editInFlight.current) return;
        editInFlight.current = true;
        setEditSubmitting(true);

        const targetVariantIds: string[] =
            data.variant_ids ?? editingRow.variant_ids;
        const targetPackages: string[] =
            data.packages ?? editingRow.packages;

        try {
            const editSharedTimestamp = data.update_timestamp === false
                ? editingRow.timestamp
                : new Date().toISOString();
            await Assessments.reconcile(editingRow.id, {
                vuln_id: editingRow.vuln_id,
                packages: targetPackages,
                variant_ids: targetVariantIds,
                targets,
                status: data.status,
                justification: data.justification,
                impact_statement: data.impact_statement,
                status_notes: data.status_notes,
                workaround: data.workaround,
                update_timestamp: data.update_timestamp !== false,
                timestamp: editSharedTimestamp,
            });
            await Promise.all([refreshAssessments(), refreshReviews()]);
            setEditingRow(null);
            onAssessmentChanged?.({ type: 'update', vulnId: editingRow.vuln_id, ids: [editingRow.id], data });
            showMessage('Assessment updated successfully!', 'success');
        } catch {
            showMessage('Failed to update assessment.', 'error');
        } finally {
            editInFlight.current = false;
            setEditSubmitting(false);
        }
    }, [editingRow, refreshAssessments, refreshReviews, onAssessmentChanged, showMessage]);

    const handleSaveEdit = useCallback((data: EditAssessmentData) => {
        if (!editingRow || pendingTargetEdit || editInFlight.current) return;
        const targets = data.targets ?? reconcileTargetPairs(
            editingRow.targets, data.packages ?? editingRow.packages, data.variant_ids ?? editingRow.variant_ids);
        if (data.targets !== undefined && data.targets.length === 0) {
            setPendingTargetEdit({ kind: 'delete', data, targets });
            return;
        }
        if (sharesNotesWithNewTargets(data.status_notes, editingRow.targets, targets)) {
            setPendingTargetEdit({ kind: 'share-notes', data, targets });
            return;
        }
        void persistEditedAssessment({ data, targets });
    }, [editingRow, pendingTargetEdit, persistEditedAssessment]);

    const confirmTargetEdit = useCallback(() => {
        if (!pendingTargetEdit) return;
        setPendingTargetEdit(null);
        void persistEditedAssessment(pendingTargetEdit);
    }, [pendingTargetEdit, persistEditedAssessment]);

    const fetchVulnForModal = useCallback(async (vulnId: string): Promise<Vulnerability | undefined> => {
        try {
            const [vulnRes, assessRes] = await Promise.all([
                fetch(`${import.meta.env.VITE_API_URL}/api/vulnerabilities/${encodeURIComponent(vulnId)}`, { mode: 'cors' }),
                fetch(`${import.meta.env.VITE_API_URL}/api/vulnerabilities/${encodeURIComponent(vulnId)}/assessments`, { mode: 'cors' }),
            ]);
            if (!vulnRes.ok) throw new Error(`HTTP ${vulnRes.status}`);
            const vulnData = await vulnRes.json();
            const vuln = asVulnerability(vulnData);
            if (Array.isArray(vuln)) return undefined;

            if (assessRes.ok) {
                const assessData = await assessRes.json();
                vuln.assessments = (assessData as any[])
                    .flatMap(asAssessment)
                    .filter((a) => a.origin !== 'ai');
            }
            return vuln;
        } catch (err) {
            console.error("Failed to load vulnerability:", err);
            return undefined;
        }
    }, []);

    // Opens the modal with navigation context so the modal renders Previous/Next
    // buttons across the vulnerabilities currently displayed in the active tab.
    const handleVulnClickWithNav = useCallback(async (vulnId: string) => {
        const gen = ++fetchGenRef.current;
        const vuln = await fetchVulnForModal(vulnId);
        if (gen !== fetchGenRef.current) return;
        if (!vuln) return;
        const displayedIds = displayedVulnIdsRef.current;
        const index = displayedIds.indexOf(vulnId);
        setModalVuln(vuln);
        setModalVulnIds(displayedIds);
        setModalVulnIndex(index >= 0 ? index : undefined);
    }, [fetchVulnForModal]);

    const handleModalNavigation = useCallback(async (newIndex: number) => {
        if (newIndex < 0 || newIndex >= modalVulnIds.length) return;
        const gen = ++fetchGenRef.current;
        const vuln = await fetchVulnForModal(modalVulnIds[newIndex]);
        if (gen !== fetchGenRef.current) return;
        if (!vuln) return;
        setModalVuln(vuln);
        setModalVulnIndex(newIndex);
    }, [fetchVulnForModal, modalVulnIds]);


    const columns = useMemo(() => [
        createSelectionColumn<ReviewRow>(),
        columnHelper.accessor("vuln_id", {
            id: 'id',
            header: () => <div className="flex items-center justify-center">Vulnerability</div>,
            size: 130,
            cell: info => (
                <div
                    className="flex items-center justify-center w-full h-full text-center cursor-pointer hover:bg-slate-700 hover:text-blue-300 transition-colors p-4"
                    onClick={() => handleVulnClickWithNav(info.getValue())}
                    title="Click to view details"
                >
                    <span className="font-mono text-sm">{info.getValue()}</span>
                </div>
            ),
        }),
        columnHelper.accessor("packages", {
            header: () => <div className="flex items-center justify-center">SBOM Affected</div>,
            size: 170,
            cell: info => {
                const pkgs = info.getValue();
                if (!pkgs || pkgs.length === 0) return <div className="flex items-center justify-center h-full"><span className="text-gray-500 italic">—</span></div>;
                return (
                    <div className="flex flex-wrap gap-1 items-center justify-center h-full">
                        {pkgs.map(p => (
                            <span key={p} className="bg-gray-600 text-gray-200 text-xs px-1.5 py-0.5 rounded font-mono">
                                {splitPkgId(p).nameVersion}
                            </span>
                        ))}
                    </div>
                );
            },
        }),
        columnHelper.display({
            id: 'supplier',
            header: () => <div className="flex items-center justify-center">Supplier</div>,
            size: 160,
            cell: info => {
                const pkgs = info.row.original.packages;
                const suppliers = [...new Set(
                    pkgs.map(p => extractSupplierName(splitPkgId(p).supplier)).filter(s => s !== '')
                )];
                if (suppliers.length === 0) return <div className="flex items-center justify-center h-full text-neutral-500">—</div>;
                return (
                    <div className="flex flex-wrap gap-1 items-center justify-center h-full">
                        {suppliers.map(s => (
                            <span key={s} className="bg-gray-600 text-gray-200 text-xs px-1.5 py-0.5 rounded">
                                {s}
                            </span>
                        ))}
                    </div>
                );
            },
            enableSorting: false,
        }),
        columnHelper.accessor("variant_ids", {
            id: 'variant_id',
            header: () => <div className="flex items-center justify-center">Variants</div>,
            size: 120,
            cell: info => {
                const row = info.row.original;
                const vids = row.variant_ids;
                if (vids.length === 0) return <div className="flex items-center justify-center h-full"><span className="text-gray-500 italic">—</span></div>;
                return (
                    <div className="flex flex-wrap gap-1 items-center justify-center h-full">
                        {vids.map(vid => {
                            const name = variantNames[vid] ?? vid.slice(0, 8);
                            const variantTargets = row.targets.filter(t => t.variant_id === vid);
                            const isOutdated = variantTargets.some(t => t.outdated);
                            const allOutdated = variantTargets.every(t => t.outdated);
                            return (
                                <span
                                    key={vid}
                                    className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${isOutdated ? 'bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-300' : 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300'}`}
                                    title={isOutdated ? 'Assessed findings are missing from this variant’s current evidence' : undefined}
                                >
                                    {name}
                                    {isOutdated && <span className="ml-1.5 text-[10px] font-semibold uppercase tracking-wide">
                                        {allOutdated ? 'Outdated' : 'Partly outdated'}
                                    </span>}
                                </span>
                            );
                        })}
                    </div>
                );
            },
        }),
        columnHelper.accessor("simplified_status", {
            header: () => <div className="flex items-center justify-center">Status</div>,
            size: 110,
            cell: info => {
                return (
                    <div className="flex items-center justify-center h-full gap-1.5">
                        <code>{info.getValue()}</code>
                        {info.row.original.context_outdated && (
                            <span title="Context outdated: the variant's AI context was modified after this assessment was generated">
                                <FontAwesomeIcon icon={faTriangleExclamation} className="w-3.5 h-3.5 text-amber-400" />
                            </span>
                        )}
                    </div>
                );
            },
        }),
        columnHelper.accessor("justification", {
            header: () => <div className="flex items-center justify-center">Justification</div>,
            size: 140,
            cell: info => {
                const val = info.getValue();
                return (
                    <div className="flex items-center justify-center h-full">
                        {val
                            ? <span className="text-sm">{val.replace(/_/g, " ")}</span>
                            : <span className="text-gray-500 italic">—</span>}
                    </div>
                );
            },
        }),
        columnHelper.accessor("impact_statement", {
            header: () => <div className="flex items-center justify-center">Impact</div>,
            size: 180,
            cell: info => {
                const val = info.getValue();
                return (
                    <div className="flex items-center justify-center h-full">
                        {val
                            ? <span className="text-sm line-clamp-2">{val}</span>
                            : <span className="text-gray-500 italic">—</span>}
                    </div>
                );
            },
        }),
        columnHelper.accessor("status_notes", {
            header: () => <div className="flex items-center justify-center">Notes</div>,
            size: 180,
            cell: info => {
                const val = info.getValue();
                return (
                    <div className="flex items-center justify-center h-full">
                        {val
                            ? <span className="text-sm line-clamp-2">{val}</span>
                            : <span className="text-gray-500 italic">—</span>}
                    </div>
                );
            },
        }),
        columnHelper.accessor("workaround", {
            header: () => <div className="flex items-center justify-center">Workaround</div>,
            size: 180,
            cell: info => {
                const val = info.getValue();
                return (
                    <div className="flex items-center justify-center h-full">
                        {val
                            ? <span className="text-sm line-clamp-2">{val}</span>
                            : <span className="text-gray-500 italic">—</span>}
                    </div>
                );
            },
        }),
        columnHelper.accessor("timestamp", {
            header: () => <div className="flex items-center justify-center">Assessment Date</div>,
            size: 130,
            cell: info => (
                <div className="flex items-center justify-center h-full">
                    <span className="text-sm text-gray-300">{formatDate(info.getValue())}</span>
                </div>
            ),
        }),
        columnHelper.display({
            id: "ai_review",
            header: () => <div className="flex items-center justify-center">AI review</div>,
            cell: ({ row }) => {
                // One verdict per target, not per assessment: an assessment
                // may cover several (variant, package) targets, each judged
                // against its own context, so each gets its own review to
                // look up here.
                const rowReviews = reviews[row.original.id] ?? [];
                const targets = row.original.targets.length > 0
                    ? row.original.targets
                    : [{ variant_id: null, package: "" }];
                const verdicts = targets.map(t => verdictOf(
                    rowReviews.find(r => r.variant_id === t.variant_id && r.package === t.package)
                ));
                const count = (v: ReviewVerdict) => verdicts.filter(x => x === v).length;
                const summary = {
                    total: verdicts.length,
                    reviewed: verdicts.filter(v => v !== "none").length,
                    agrees: count("agrees"),
                    differs: count("differs"),
                    stale: count("stale"),
                };
                const title = describeReviewSummary(summary);
                const pending = summary.total - summary.reviewed;
                const singleVerdict = summary.total === 1 ? verdicts[0] : null;
                let content;
                if (summary.reviewed === 0) {
                    content = <span title={title} className="text-gray-500">—</span>;
                // A single-target row has exactly one verdict, so keep the plain
                // symbol. A multi-target row gets per-verdict counts, because its
                // targets were reviewed against different variant/package contexts
                // and may legitimately disagree with each other.
                } else if (singleVerdict === "agrees") {
                    content = <span title={title} className="text-green-400">✓</span>;
                } else if (singleVerdict === "stale") {
                    content = <span title={title} className="text-amber-400">⚠ stale</span>;
                } else if (singleVerdict !== null) {
                    content = <span title={title} className="text-amber-400">⚠</span>;
                } else {
                    content = (
                        <span title={title} className="inline-flex items-center gap-1.5 text-sm">
                            {summary.agrees > 0 && (
                                <span className="text-green-400">✓{summary.agrees}</span>
                            )}
                            {summary.differs > 0 && (
                                <span className="text-amber-400">⚠{summary.differs}</span>
                            )}
                            {summary.stale > 0 && (
                                <span className="text-amber-400">⚠{summary.stale} stale</span>
                            )}
                            {pending > 0 && (
                                <span className="text-gray-500">—{pending}</span>
                            )}
                        </span>
                    );
                }
                return <div className="flex items-center justify-center h-full">{content}</div>;
            },
        }),
        columnHelper.display({
            id: 'actions',
            header: () => <div className="flex items-center justify-center">Actions</div>,
            size: 140,
            cell: info => (
                <div className="flex flex-wrap items-center justify-center gap-3 h-full">
                    <button
                        onClick={() => openAssessmentEditor(info.row.original)}
                        className="text-blue-400 hover:text-blue-300 transition-colors"
                        title="Edit assessment"
                    >
                        <FontAwesomeIcon icon={faPenToSquare} className="w-4 h-4" />
                    </button>
                    <CopyIdButton row={info.row.original} copiedKey={copiedRowKey} onCopy={copyRowId} />
                    <button
                        onClick={() => setRowToDelete(info.row.original)}
                        className="text-red-400 hover:text-red-300 transition-colors"
                        title="Delete assessment"
                    >
                        <FontAwesomeIcon icon={faTrash} className="w-4 h-4" />
                    </button>
                </div>
            ),
        }),
    ], [handleVulnClickWithNav, variantNames, copiedRowKey, copyRowId, reviews]);

    const aiActionsColumn = useMemo(() => columnHelper.display({
        id: 'ai-actions',
        header: () => <div className="flex items-center justify-center">Actions</div>,
        size: 140,
        cell: info => (
            <div className="flex flex-nowrap items-center justify-center gap-3 h-full">
                <button
                    onClick={() => handleApproveAiRow(info.row.original)}
                    className="text-green-400 hover:text-green-300 transition-colors"
                    title="Approve AI suggestion"
                >
                    <FontAwesomeIcon icon={faCheck} className="w-4 h-4" />
                </button>
                <button
                    onClick={() => openAiAssessmentEditor(info.row.original)}
                    className="text-blue-400 hover:text-blue-300 transition-colors"
                    title="Edit AI suggestion"
                >
                    <FontAwesomeIcon icon={faPenToSquare} className="w-4 h-4" />
                </button>
                <button
                    onClick={() => handleRejectAiRow(info.row.original)}
                    className="text-red-400 hover:text-red-300 transition-colors"
                    title="Reject AI suggestion"
                >
                    <FontAwesomeIcon icon={faXmark} className="w-4 h-4" />
                </button>
                <CopyIdButton row={info.row.original} copiedKey={copiedRowKey} onCopy={copyRowId} />
            </div>
        ),
    }), [handleApproveAiRow, openAiAssessmentEditor, handleRejectAiRow, copiedRowKey, copyRowId]);

    const aiColumns = useMemo(
        () => columns.map(c => (c.id === 'actions' ? aiActionsColumn : c)),
        [columns, aiActionsColumn]
    );

    const teColumns = useMemo(() => [
        createSelectionColumn<ReviewTimeEstimateRow>(),
        teColumnHelper.accessor("vuln_id", {
            id: 'te_vuln_id',
            header: () => <div className="flex items-center justify-center">Vulnerability</div>,
            size: 160,
            cell: info => (
                <div
                    className="flex items-center justify-center w-full h-full text-center cursor-pointer hover:bg-slate-700 hover:text-blue-300 transition-colors p-4"
                    onClick={() => handleVulnClickWithNav(info.getValue())}
                    title="Click to view details"
                >
                    <span className="font-mono text-sm">{info.getValue()}</span>
                </div>
            ),
        }),
        teColumnHelper.accessor("variant_id", {
            header: () => <div className="flex items-center justify-center">Variant</div>,
            size: 150,
            cell: info => {
                const variant = info.getValue();
                if (!variant) {
                    return <div className="flex items-center justify-center h-full"><span className="text-gray-500 italic">-</span></div>;
                }
                return (
                    <div className="flex items-center justify-center h-full">
                        <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300">
                            {variantNames[variant] ?? variant.slice(0, 8)}
                        </span>
                    </div>
                );
            },
        }),
        teColumnHelper.accessor("optimistic", {
            header: () => <div className="flex items-center justify-center">Optimistic (h)</div>,
            size: 120,
            cell: info => (
                <div className="flex items-center justify-center h-full">
                    <span className="text-sm font-mono">{info.getValue()}h</span>
                </div>
            ),
        }),
        teColumnHelper.accessor("likely", {
            header: () => <div className="flex items-center justify-center">Likely (h)</div>,
            size: 120,
            cell: info => (
                <div className="flex items-center justify-center h-full">
                    <span className="text-sm font-mono">{info.getValue()}h</span>
                </div>
            ),
        }),
        teColumnHelper.accessor("pessimistic", {
            header: () => <div className="flex items-center justify-center">Pessimistic (h)</div>,
            size: 120,
            cell: info => (
                <div className="flex items-center justify-center h-full">
                    <span className="text-sm font-mono">{info.getValue()}h</span>
                </div>
            ),
        }),
    ], [handleVulnClickWithNav, variantNames]);

    const cvssColumns = useMemo(() => [
        createSelectionColumn<ReviewCustomCvssRow>(),
        cvssColumnHelper.accessor("vuln_id", {
            id: 'cvss_vuln_id',
            header: () => <div className="flex items-center justify-center">Vulnerability</div>,
            size: 160,
            cell: info => (
                <div
                    className="flex items-center justify-center w-full h-full text-center cursor-pointer hover:bg-slate-700 hover:text-blue-300 transition-colors p-4"
                    onClick={() => handleVulnClickWithNav(info.getValue())}
                    title="Click to view details"
                >
                    <span className="font-mono text-sm">{info.getValue()}</span>
                </div>
            ),
        }),
        cvssColumnHelper.accessor("variant_id", {
            header: () => <div className="flex items-center justify-center">Variant</div>,
            size: 150,
            cell: info => {
                const variant = info.getValue();
                if (!variant) {
                    return <div className="flex items-center justify-center h-full"><span className="text-gray-500 italic">-</span></div>;
                }
                return (
                    <div className="flex items-center justify-center h-full">
                        <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300">
                            {variantNames[variant] ?? variant.slice(0, 8)}
                        </span>
                    </div>
                );
            },
        }),
        cvssColumnHelper.accessor("version", {
            header: () => <div className="flex items-center justify-center">CVSS Version</div>,
            size: 110,
            cell: info => (
                <div className="flex items-center justify-center h-full">
                    <span className="text-sm">{info.getValue()}</span>
                </div>
            ),
        }),
        cvssColumnHelper.accessor("vector_string", {
            header: () => <div className="flex items-center justify-center">Vector</div>,
            size: 350,
            cell: info => (
                <div className="flex items-center justify-center h-full">
                    <span className="text-xs font-mono break-all">{info.getValue()}</span>
                </div>
            ),
        }),
        cvssColumnHelper.accessor("base_score", {
            header: () => <div className="flex items-center justify-center">Base Score</div>,
            size: 100,
            cell: info => {
                const score = info.getValue();
                let color = "text-gray-300";
                if (score >= 9.0) color = "text-red-400";
                else if (score >= 7.0) color = "text-orange-400";
                else if (score >= 4.0) color = "text-yellow-400";
                else if (score > 0) color = "text-green-400";
                return (
                    <div className="flex items-center justify-center h-full">
                        <span className={`text-sm font-bold ${color}`}>{score.toFixed(1)}</span>
                    </div>
                );
            },
        }),
        cvssColumnHelper.accessor("author", {
            header: () => <div className="flex items-center justify-center">Author</div>,
            size: 120,
            cell: info => (
                <div className="flex items-center justify-center h-full">
                    <span className="text-sm">{info.getValue()}</span>
                </div>
            ),
        }),
    ], [handleVulnClickWithNav, variantNames]);

    if (loading) {
        return (
            <div className="relative h-64">
                <div className="absolute inset-0 z-50 flex items-center justify-center">
                    <div className="flex flex-col items-center gap-3 text-gray-300">
                        <div className="w-10 h-10 border-4 border-gray-400 border-t-transparent rounded-full animate-spin"></div>
                        <span className="text-sm font-semibold">Loading assessments...</span>
                    </div>
                </div>
            </div>
        );
    }

    if (error) {
        return (
            <div className="text-center py-10 text-red-400">
                <p>{error}</p>
            </div>
        );
    }

    const filterReviewRows = (list: ReviewRow[]) => list.filter((a) => {
        if (!matchesOutdatedFilter(a, outdatedFilter)) {
            return false;
        }
        if (selectedStatuses.length && !selectedStatuses.includes(a.simplified_status)) {
            return false;
        }
        if (selectedJustifications.length && !(a.justification && selectedJustifications.includes(a.justification.replace(/_/g, " ")))) {
            return false;
        }
        if (selectedSuppliers.length) {
            const rowSuppliers = a.packages.map(p => extractSupplierName(splitPkgId(p).supplier));
            if (!selectedSuppliers.some(s => rowSuppliers.includes(s))) return false;
        }
        return true;
    });

    const filteredAiAssessments = filterReviewRows(aiAssessments);

    /** Shared renderer for the "assessments" and "ai-assessments" tabs: both
     * show the same empty-state shape and the same TableGeneric<ReviewRow>
     * setup, differing only in which rows/columns/copy are passed in. */
    const renderAssessmentsTable = (
        caption: string,
        rows: ReviewRow[],
        cols: any[],
        emptyTitle: string,
        emptyBody: string,
        onFilteredDataChange?: (rows: ReviewRow[]) => void,
        selected?: RowSelectionState,
        updateSelected?: OnChangeFn<RowSelectionState>,
    ) => (
        rows.length === 0 ? (
            <div className="text-center py-10 text-gray-400">
                <p className="text-lg">{emptyTitle}</p>
                <p className="text-sm mt-2">{emptyBody}</p>
            </div>
        ) : (
            <TableGeneric<ReviewRow>
                caption={caption}
                columns={cols}
                data={rows}
                search={search}
                fuseKeys={["vuln_id", "packages", "simplified_status", "status_notes", "justification", "workaround", "extractedSuppliers"]}
                forAllValues={(row) => row.packages}
                estimateRowHeight={50}
                hasPagination={true}
                clampPageOnFilter
                hoverField="texts"
                hoverIdField="vuln_id"
                onFilteredDataChange={onFilteredDataChange}
                selected={selected}
                updateSelected={updateSelected}
            />
        )
    );

    return (
        <div>
            <h1 className="sr-only">Review</h1>
            <div className="rounded-md mb-4 p-2 bg-sky-800 text-white w-full flex flex-row items-center gap-2 flex-wrap">
                <ExplicitSearchInput
                    id="review-search"
                    ref={searchInputRef}
                    value={draftSearch}
                    onChange={setDraftSearch}
                    onSearch={applySearch}
                    label="Search"
                    placeholder="Search by vulnerability, package, status, ..."
                    ariaLabel="Search reviews"
                />

                <div className="relative">
                    <button
                        ref={searchHelperButtonRef}
                        aria-label="Search syntax help"
                        title="View search syntax"
                        type="button"
                        className="text-white hover:text-blue-300 transition-colors"
                        onClick={() => setShowSearchHelper(!showSearchHelper)}
                    >
                        <FontAwesomeIcon icon={faCircleInfo} />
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

                {(activeTab === 'assessments' || activeTab === 'ai-assessments') && (
                    <>
                        <FilterOption
                            label="Status"
                            options={statusList}
                            selected={selectedStatuses}
                            setSelected={setSelectedStatuses}
                        />

                        <FilterOption
                            label="Justification"
                            options={justificationList}
                            selected={selectedJustifications}
                            setSelected={setSelectedJustifications}
                        />

                        {activeTab === 'assessments' && (
                            <FilterOption
                                label="AI review"
                                options={aiReviewList}
                                selected={selectedAiReviews}
                                setSelected={setSelectedAiReviews}
                            />
                        )}

                        {hasSupplierInfo && (
                            <FilterOption
                                label="Supplier"
                                options={supplierList}
                                selected={selectedSuppliers}
                                setSelected={setSelectedSuppliers}
                            />
                        )}

                        <label className="flex items-center gap-2 text-white">
                            Outdated
                            <select
                                className={`rounded border bg-sky-900 px-2 py-1 hover:bg-sky-950 ${
                                    outdatedFilter === 'all' ? 'border-transparent' : 'border-cyan-400'
                                }`}
                                value={outdatedFilter}
                                onChange={event => setOutdatedFilter(event.target.value as OutdatedFilter)}
                            >
                                <option className="bg-sky-900 text-white" value="all">All</option>
                                <option className="bg-sky-900 text-white" value="only">Outdated</option>
                                <option className="bg-sky-900 text-white" value="hide">Not outdated</option>
                            </select>
                        </label>
                        <div className="flex items-center mx-3">
                            <div className="border-l h-8 dark:border-neutral-300"></div>
                        </div>
                    </>
                )}

                <div className="ml-auto flex items-center gap-2 relative">
                    <button
                        ref={shortcutButtonRef}
                        aria-label="Keyboard shortcuts help"
                        title="View keyboard shortcuts"
                        type="button"
                        className="inline-flex min-h-[24px] min-w-[24px] items-center justify-center text-white hover:text-blue-300 transition-colors"
                        onClick={() => setShowShortcutHelper(!showShortcutHelper)}
                    >
                        <FontAwesomeIcon icon={faCircleQuestion} />
                    </button>
                    <a
                        href={docUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label="documentation"
                        title="Open documentation"
                        className="inline-flex min-h-[24px] min-w-[24px] items-center justify-center text-white hover:text-blue-300 transition-colors"
                    >
                        <FontAwesomeIcon icon={faBook} />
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
                        onClick={resetFilters}
                        className="bg-sky-900 hover:bg-sky-950 px-3 py-1 rounded text-white border border-sky-700"
                    >
                        Reset Filters
                    </button>

                    {activeTab === 'assessments' && selectedReviewRows.length > 0 && (
                        <AgentActionButton
                            state={selectedReviewState}
                            label={reviewableRows.length ? `Review selected with AI (${reviewableRows.length})` : 'Review selected with AI'}
                            onRun={() => void reviewSelectedWithAi()}
                            title="Review each selected custom assessment with AI in its own conversation"
                            preparing={reviewPreparing ? 'Preparing AI reviews…' : undefined}
                            icon={faRobot}
                            className="bg-cyan-700 hover:bg-cyan-600 px-3 py-1 rounded text-white border border-cyan-500 flex items-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed"
                        />
                    )}
                    {selectedRowCount > 0 && (
                        <button
                            onClick={() => setBulkDeleteTab(activeTab)}
                            className="bg-red-700 hover:bg-red-600 px-3 py-1 rounded text-white border border-red-500 flex items-center gap-1.5"
                            title="Delete selected items"
                        >
                            <FontAwesomeIcon icon={faTrash} />
                            Delete selected ({selectedRowCount})
                        </button>
                    )}

                    <button
                        onClick={() => openTransfer('import')}
                        className="bg-green-700 hover:bg-green-600 px-3 py-1 rounded text-white border border-green-500 flex items-center gap-1.5"
                        title="Import review data"
                    >
                        <FontAwesomeIcon icon={faFileImport} />
                        Import
                    </button>
                    <input
                        ref={fileInputRef}
                        type="file"
                        accept=".json,application/json"
                        className="hidden"
                        onChange={handleFileSelected}
                    />

                    <button
                        onClick={() => openTransfer('export')}
                        className="bg-green-700 hover:bg-green-600 px-3 py-1 rounded text-white border border-green-500 flex items-center gap-1.5"
                        title="Export review data"
                    >
                        <FontAwesomeIcon icon={faFileExport} />
                        Export
                    </button>
                </div>
            </div>

            {transferMode && (
                <ReviewTransferModal
                    mode={transferMode}
                    variants={transferVariants}
                    selectedVariantIds={transferVariantIds}
                    transferFormat={transferFormat}
                    timestampPolicy={importTimestampPolicy}
                    exportMode={exportMode}
                    existingFileName={existingExportFile?.name}
                    existingFileError={existingExportError}
                    onSelectedVariantIdsChange={setTransferVariantIds}
                    onTransferFormatChange={changeTransferFormat}
                    onTimestampPolicyChange={setImportTimestampPolicy}
                    onExportModeChange={changeExportMode}
                    onExistingFileChange={handleExistingExportFile}
                    onConfirm={transferMode === 'export' ? handleExportReview : handleImportReview}
                    onCancel={() => setTransferMode(null)}
                />
            )}

            {(showBanner || refreshFailed) && (
                <div className="sticky top-0 z-10">
                    <MessageBanner
                        type="error"
                        message="Failed to refresh review data after an AI write."
                        isVisible={refreshFailed}
                        onClose={() => setRefreshFailed(false)}
                    />
                    <MessageBanner
                        type={bannerType}
                        message={bannerMessage}
                        isVisible={showBanner}
                        onClose={() => setShowBanner(false)}
                    />
                </div>
            )}

            {importStatus && (
                <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40">
                    <div className="flex flex-col items-center gap-3 text-white">
                        {importStatus === "Importing..." && (
                            <div className="w-10 h-10 border-4 border-white border-t-transparent rounded-full animate-spin"></div>
                        )}
                        <span className="text-sm font-semibold">{importStatus}</span>
                    </div>
                </div>
            )}

            <div className="mb-3 flex items-center gap-1 border-b border-gray-700">
                <button
                    type="button"
                    aria-pressed={activeTab === 'assessments'}
                    className={`px-4 py-2 text-sm font-medium rounded-t transition-colors ${
                        activeTab === 'assessments'
                            ? 'bg-sky-800 text-white border-b-2 border-sky-400'
                            : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800'
                    }`}
                    onClick={() => setActiveTab('assessments')}
                >
                    Assessments
                </button>
                <button
                    type="button"
                    aria-pressed={activeTab === 'time-estimates'}
                    className={`px-4 py-2 text-sm font-medium rounded-t transition-colors ${
                        activeTab === 'time-estimates'
                            ? 'bg-sky-800 text-white border-b-2 border-sky-400'
                            : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800'
                    }`}
                    onClick={() => setActiveTab('time-estimates')}
                >
                    Time Estimates
                </button>
                <button
                    type="button"
                    aria-pressed={activeTab === 'custom-cvss'}
                    className={`px-4 py-2 text-sm font-medium rounded-t transition-colors ${
                        activeTab === 'custom-cvss'
                            ? 'bg-sky-800 text-white border-b-2 border-sky-400'
                            : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800'
                    }`}
                    onClick={() => setActiveTab('custom-cvss')}
                >
                    Custom CVSS
                </button>
                <button
                    type="button"
                    aria-pressed={activeTab === 'ai-assessments'}
                    className={`px-4 py-2 text-sm font-medium rounded-t transition-colors ${
                        activeTab === 'ai-assessments'
                            ? 'bg-sky-800 text-white border-b-2 border-sky-400'
                            : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800'
                    }`}
                    onClick={() => setActiveTab('ai-assessments')}
                >
                    AI Assessments
                </button>
            </div>

            {activeTab === 'assessments' && renderAssessmentsTable(
                'Assessments',
                filteredAssessments,
                columns,
                "No handmade assessments found",
                "Assessments created directly in VulnScout (not imported from SBOM documents) will appear here.",
                handleDisplayedVulnsChange,
                selectedAssessments,
                setSelectedAssessments,
            )}

            {activeTab === 'ai-assessments' && renderAssessmentsTable(
                'AI Assessments',
                filteredAiAssessments,
                aiColumns,
                "No AI-generated assessments found",
                "Pending assessments suggested by AI will appear here until approved or rejected.",
                handleDisplayedVulnsChange,
                selectedAiAssessments,
                setSelectedAiAssessments,
            )}

            {activeTab === 'time-estimates' && (
                timeEstimates.length === 0 ? (
                    <div className="text-center py-10 text-gray-400">
                        <p className="text-lg">No time estimates found</p>
                        <p className="text-sm mt-2">
                            Time estimates added to vulnerabilities will appear here.
                        </p>
                    </div>
                ) : (
                    <TableGeneric<ReviewTimeEstimateRow>
                        caption="Time Estimates"
                        columns={teColumns as any}
                        data={timeEstimates.map(te => ({
                            ...te,
                            texts: vulnDescriptions[te.vuln_id] ?? [],
                        }))}
                        search={search}
                        fuseKeys={["vuln_id", "variant_id"]}
                        estimateRowHeight={50}
                        hasPagination={true}
                        hoverField="texts"
                        hoverIdField="vuln_id"
                        onFilteredDataChange={handleDisplayedVulnsChange}
                        selected={selectedTimeEstimates}
                        updateSelected={setSelectedTimeEstimates}
                    />
                )
            )}

            {activeTab === 'custom-cvss' && (
                customCvss.length === 0 ? (
                    <div className="text-center py-10 text-gray-400">
                        <p className="text-lg">No custom CVSS scores found</p>
                        <p className="text-sm mt-2">
                            Custom CVSS scores added to vulnerabilities will appear here.
                        </p>
                    </div>
                ) : (
                    <TableGeneric<ReviewCustomCvssRow>
                        caption="Custom CVSS"
                        columns={cvssColumns as any}
                        data={customCvss.map(c => ({
                            ...c,
                            texts: vulnDescriptions[c.vuln_id] ?? [],
                        }))}
                        search={search}
                        fuseKeys={["vuln_id", "variant_id", "vector_string", "author"]}
                        estimateRowHeight={50}
                        hasPagination={true}
                        hoverField="texts"
                        hoverIdField="vuln_id"
                        onFilteredDataChange={handleDisplayedVulnsChange}
                        selected={selectedCustomCvss}
                        updateSelected={setSelectedCustomCvss}
                    />
                )
            )}

            {modalVuln && (
                <VulnModal
                    vuln={modalVuln}
                    variantId={variantId}
                    projectId={projectId ?? allVariants.find(v => v.id === variantId)?.project_id}
                    readOnly={true}
                    appendAssessment={() => {}}
                    appendCVSS={() => null}
                    patchVuln={() => {}}
                    onClose={() => {
                        // Invalidate any in-flight fetch so its late completion
                        // cannot re-open the modal with a stale vulnerability.
                        fetchGenRef.current++;
                        setModalVuln(undefined);
                        setModalVulnIndex(undefined);
                        setModalVulnIds([]);
                    }}
                    vulnerabilities={modalVulnIndex !== undefined ? modalVulnIds.map(id => ({ id } as unknown as Vulnerability)) : undefined}
                    currentIndex={modalVulnIndex}
                    onNavigate={handleModalNavigation}
                />
            )}

            <ConfirmationModal
                isOpen={rowToDelete !== null}
                title="Delete Assessment"
                message="Are you sure you want to delete this assessment? This action cannot be undone."
                confirmText="Yes, delete"
                cancelText="Cancel"
                showTitleIcon={true}
                onConfirm={handleDeleteRow}
                onCancel={() => setRowToDelete(null)}
            />

            <ConfirmationModal
                isOpen={bulkDeleteTab !== null}
                title={`Delete ${selectedRowCount} selected item${selectedRowCount === 1 ? '' : 's'}`}
                message="Are you sure you want to delete the selected items? This action cannot be undone."
                confirmText="Yes, delete"
                cancelText="Cancel"
                showTitleIcon={true}
                onConfirm={handleBulkDelete}
                onCancel={() => setBulkDeleteTab(null)}
            />

            {editingRow && (
                <ModalShell
                    isOpen={true}
                    title={editingRow.vuln_id}
                    onClose={closeAssessmentEditor}
                    closeLabel="Close assessment editor"
                    closeDisabled={editSubmitting}
                    closeOnEscape={!editSubmitting}
                    closeOnBackdrop={!editSubmitting}
                    size="large"
                    contentClassName="overflow-y-auto p-6 md:p-6"
                >
                    {editSubmitting ? (
                        <div className="flex items-center justify-center py-8">
                            <div className="w-8 h-8 border-4 border-cyan-500 border-t-transparent rounded-full animate-spin" />
                        </div>
                    ) : (
                        <EditAssessment
                            assessment={editingRow}
                            onSaveAssessment={handleSaveEdit}
                            onCancel={closeAssessmentEditor}
                            onFieldsChange={setEditHasUnsavedChanges}
                            triggerBanner={showMessage}
                            availableVariants={editVariants}
                            defaultSelectedVariantIds={editingRow.variant_ids}
                            availablePackages={editingRow.packages}
                            defaultSelectedPackages={editingRow.packages}
                            defaultSelectedTargets={editingRow.targets.map(target => ({
                                variant_id: target.variant_id,
                                package: target.package,
                            }))}
                            variantPackageMap={Object.keys(editVariantPackageMap).length > 0 ? editVariantPackageMap : undefined}
                            findingsLoading={editCompatibilityLoading}
                            findingsError={editCompatibilityError}
                        />
                    )}
                </ModalShell>
            )}

            {aiEditingRow && (
                <ModalShell
                    isOpen={true}
                    title={aiEditingRow.vuln_id}
                    onClose={() => {
                        if (aiEditHasChanges) setDiscardEditor('ai');
                        else closeAiAssessmentEditor();
                    }}
                    closeLabel="Close AI assessment editor"
                    closeDisabled={aiEditSaving}
                    closeOnEscape={!aiEditSaving}
                    closeOnBackdrop={false}
                    size="large"
                    contentClassName="overflow-y-auto p-6 md:p-6"
                >
                    <EditAiAssessment
                        assessment={aiEditingRow}
                        onConfirm={edits => { void handleConfirmAiEdit(edits); }}
                        onCancel={closeAiAssessmentEditor}
                        onFieldsChange={setAiEditHasChanges}
                        triggerBanner={showMessage}
                        saving={aiEditSaving}
                        errorMessage={aiEditError}
                    />
                </ModalShell>
            )}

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
                isOpen={discardEditor !== null}
                title="Discard assessment changes?"
                message="Your unsaved assessment changes will be lost."
                confirmText="Discard changes"
                cancelText="Keep editing"
                onConfirm={discardAssessmentEdit}
                onCancel={() => setDiscardEditor(null)}
            />
        </div>
    );
}

export default Review;
