import type { Assessment } from "./assessments";
import { asAssessment, asStringArray, assessmentPackagesInVariant, assessmentVariantIds } from "./assessments";
import Iso8601Duration from "./iso8601duration";
import { Cvss2, Cvss3P0, Cvss3P1, Cvss4P0 } from 'ae-cvss-calculator';

type CVSS = {
    author: string;
    origin?: string;
    variant_id?: string;
    severity: string;
    version: string;
    vector_string: string;
    attack_vector?: string;
    base_score: number | null;
    exploitability_score: number;
    impact_score: number;
};

type StatusSummary = {
    counts: Record<string, number>;
    ordered: { status: string; count: number }[];
    total_assessments: number;
    dominant_status: string;
    has_active_status: boolean;
};

type ScannerVerdict = {
    id: string;
    verdict: 'fixed' | 'affected' | 'not_affected' | 'under_investigation';
    source: string | null;
    scan_id: string;
    timestamp: string | null;
    variant_id: string;
    variant: string;
    package: string;
};

type Vulnerability = {
    id: string;
    aliases: string[];
    related_vulnerabilities: string[];
    namespace: string;
    found_by: string[];
    scanner_verdicts?: ScannerVerdict[];
    datasource: string;
    packages: string[];
    packages_current: string[];
    packages_current_by_variant?: Record<string, string[]>;
    packages_status_by_variant?: Record<string, string[]>;
    assessment_targets_by_variant?: Record<string, string[]>;
    effort_variant_ids?: string[];
    variants: string[];
    urls: string[];
    cpes?: string[];
    published?: string;
    data_fetched_at?: string;
    data_updated_at?: string;
    nvd_fetched_at?: string;
    ghsa_fetched_at?: string;
    euvd_fetched_at?: string;
    first_scan_date?: string;
    texts: {
        title: string;
        content: string;
        packages?: string[];
    }[];
    severity: {
        severity: string;
        min_score: number;
        max_score: number;
        cvss: CVSS[];
    };
    epss: {
        score: number | undefined;
        percentile: number | undefined;
    };
    effort: {
        optimistic: Iso8601Duration;
        likely: Iso8601Duration;
        pessimistic: Iso8601Duration;
    };
    fix: {
        state: string;
    };
    euvd?: {
        id: string | null;
        known_exploited: boolean;
        sources: string[];
        date_added: string | null;
        url: string | null;
    };
    simplified_status: string;
    status_summary?: StatusSummary;
    assessments: Assessment[];
    /** False only for compact list records whose modal-only data is deferred. */
    details_loaded?: boolean;
    /** Atomic terms confirmed in deferred descriptions by server-side search. */
    description_search_terms?: string;
};

export type { Vulnerability, CVSS };

export type VulnerabilityPatch = Vulnerability | ((latest: Vulnerability) => Vulnerability);

export function patchEffort(saved?: Partial<Record<keyof Vulnerability['effort'], unknown>>) {
    const delta: Partial<Vulnerability['effort']> = {};
    for (const field of ['optimistic', 'likely', 'pessimistic'] as const) {
        const value = saved?.[field];
        if (typeof value === 'string') delta[field] = new Iso8601Duration(value);
    }
    return (latest: Vulnerability): Vulnerability => ({ ...latest, effort: { ...latest.effort, ...delta } });
}

export function patchAssessments(removed: Iterable<string>, added: Assessment[] = []) {
    const replaced = new Set([...removed, ...added.map(assessment => assessment.id)]);
    return (latest: Vulnerability): Vulnerability => {
        const assessments = [
            ...latest.assessments.filter(assessment => !replaced.has(assessment.id)),
            ...added,
        ].sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
        const status_summary = buildStatusSummary(
            assessments, latest.packages_current, latest.packages_current_by_variant, latest.packages_status_by_variant,
        );
        return { ...latest, assessments, status_summary, simplified_status: status_summary.dominant_status };
    };
}

const SEVERITY_ORDER = ['NONE', 'UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const STATUS_SORT_ORDER = ['unknown', 'Pending Assessment', 'Exploitable', 'Not affected', 'Fixed'];
const STATUS_DOMINANT_PRIORITY = ['Exploitable', 'Pending Assessment', 'Not affected', 'Fixed', 'unknown'];

const getStatusSortIndex = (status: string): number => {
    const index = STATUS_SORT_ORDER.indexOf(status);
    return index === -1 ? STATUS_SORT_ORDER.length : index;
}

const getStatusDominantIndex = (status: string): number => {
    const index = STATUS_DOMINANT_PRIORITY.indexOf(status);
    return index === -1 ? STATUS_DOMINANT_PRIORITY.length : index;
}

const isActiveStatus = (status: string): boolean => {
    return status !== 'Fixed' && status !== 'Not affected' && status !== 'unknown';
}

const getStatusSummaryEntries = (counts: Record<string, number>): { status: string; count: number }[] => {
    return Object.entries(counts)
        .map(([status, count]) => ({ status, count }))
        .sort((a, b) => {
            const priorityDelta = getStatusDominantIndex(a.status) - getStatusDominantIndex(b.status);
            if (priorityDelta !== 0) return priorityDelta;
            if (b.count !== a.count) return b.count - a.count;
            return a.status.localeCompare(b.status);
        });
}

const buildStatusSummary = (
    assessments: Assessment[],
    currentPackages?: string[],
    currentPackagesByVariant?: Record<string, string[]>,
    statusPackagesByVariant?: Record<string, string[]>,
): StatusSummary => {
    const packageScopeByVariant = statusPackagesByVariant ?? currentPackagesByVariant;
    const hasVariantPackageScope = packageScopeByVariant !== undefined;
    let legacyCurrentPackages: Set<string> | undefined;
    if (!hasVariantPackageScope && currentPackages && currentPackages.length > 0
        && assessments.length > 0) {
        const currentSet = new Set(currentPackages);
        const filtered = assessments.filter(assessment =>
            assessment.packages.length === 0
            || assessment.packages.some(pkg => currentSet.has(pkg))
        );
        // Preserve compatibility with payloads that lack exact per-variant
        // package data: if nothing matches, retain the previous fallback.
        if (filtered.length > 0) {
            assessments = filtered;
            legacyCurrentPackages = currentSet;
        }
    }

    if (assessments.length === 0) {
        return {
            counts: { unknown: 1 },
            ordered: [{ status: 'unknown', count: 1 }],
            total_assessments: 0,
            dominant_status: 'unknown',
            has_active_status: false,
        };
    }

    // Supersession applies to exact package/variant targets, not whole variants.
    // Keep a fallback slot for legacy assessments with no package target.
    const latestPerTarget = new Map<string, Assessment>();
    const globalCurrentPackages = new Set(
        statusPackagesByVariant
            ? Object.values(statusPackagesByVariant).flat()
            : currentPackages ?? [],
    );
    assessments.forEach((assessment) => {
        const variantIds = assessmentVariantIds(assessment);
        const keys = variantIds.length > 0 ? variantIds : ['__no_variant__'];
        keys.forEach((key) => {
            const targetPackages = (key === '__no_variant__'
                ? assessment.packages
                : assessmentPackagesInVariant(assessment, key)) ?? [];
            const currentForVariant = hasVariantPackageScope
                ? key !== '__no_variant__'
                    ? new Set(packageScopeByVariant?.[key] ?? [])
                    : globalCurrentPackages
                : legacyCurrentPackages;
            const packages = targetPackages.length > 0
                ? targetPackages.filter(pkg => !currentForVariant || currentForVariant.has(pkg))
                : [null];
            packages.forEach(pkg => {
                const targetKey = JSON.stringify([key, pkg]);
                const best = latestPerTarget.get(targetKey);
                const timestamp = new Date(assessment.timestamp).getTime();
                const bestTimestamp = best ? new Date(best.timestamp).getTime() : -Infinity;
                // Match the compact assessment API's timestamp/ID ordering.
                if (!best || timestamp > bestTimestamp
                    || (timestamp === bestTimestamp && assessment.id > best.id)) {
                    latestPerTarget.set(targetKey, assessment);
                }
            });
        });
    });

    const counts = Array.from(latestPerTarget.values()).reduce((acc, assessment) => {
        const simplified = assessment.simplified_status || 'unknown';
        acc[simplified] = (acc[simplified] || 0) + 1;
        return acc;
    }, {} as Record<string, number>);

    const ordered = getStatusSummaryEntries(counts);
    const dominant_status = ordered[0]?.status ?? 'unknown';
    return {
        counts,
        ordered,
        total_assessments: assessments.length,
        dominant_status,
        has_active_status: ordered.some((entry) => isActiveStatus(entry.status)),
    };
}

const buildFallbackStatusSummary = (simplified_status: string): StatusSummary => {
    const fallbackStatus = simplified_status || 'unknown';
    return {
        counts: { [fallbackStatus]: 1 },
        ordered: [{ status: fallbackStatus, count: 1 }],
        total_assessments: 0,
        dominant_status: fallbackStatus,
        has_active_status: isActiveStatus(fallbackStatus),
    };
}

const getVulnerabilityStatusSummary = (vulnerability: Pick<Vulnerability, 'status_summary' | 'simplified_status'>): StatusSummary => {
    return vulnerability.status_summary ?? buildFallbackStatusSummary(vulnerability.simplified_status);
}

const getTopStatusSummaryLabel = (summary: StatusSummary): string => {
    return summary.ordered.map((entry) => entry.status).join(', ');
}

const isVulnerabilityActive = (vulnerability: Vulnerability): boolean => {
    return getVulnerabilityStatusSummary(vulnerability).has_active_status;
}

const asCVSS = (data: any): CVSS | [] => {
    if (typeof data !== "object") return [];
    if (typeof data?.version !== "string") return [];
    if (data?.base_score !== null && typeof data?.base_score !== "number") return [];
    let score: CVSS = {
        author: "unknown",
        origin: "scanner",
        variant_id: undefined,
        severity: "unknown",
        version: data.version,
        vector_string: "",
        attack_vector: undefined,
        base_score: data.base_score,
        exploitability_score: 0,
        impact_score: 0,
    };
    if (typeof data?.author === "string") score.author = data.author
    if (typeof data?.origin === "string") score.origin = data.origin
    if (typeof data?.variant_id === "string") score.variant_id = data.variant_id
    if (typeof data?.severity === "string") score.severity = data.severity
    if (typeof data?.vector_string === "string") {
        score.vector_string = data.vector_string
        if (score.vector_string.includes("AV:N")) score.attack_vector = "NETWORK"
        if (score.vector_string.includes("AV:A")) score.attack_vector = "ADJACENT"
        if (score.vector_string.includes("AV:L")) score.attack_vector = "LOCAL"
        if (score.vector_string.includes("AV:P")) score.attack_vector = "PHYSICAL"
    }
    if (typeof data?.attack_vector === "string") score.attack_vector = data.attack_vector
    if (typeof data?.exploitability_score === "number") score.exploitability_score = Number(data.exploitability_score)
    if (typeof data?.impact_score === "number") score.impact_score = Number(data.impact_score)
    return score
}

const asVulnerability = (data: any): Vulnerability | [] => {
    if (typeof data !== "object") return [];
    if (typeof data?.id !== "string") return [];
    let vuln: Vulnerability = {
        id: data.id,
        aliases: asStringArray(data?.aliases),
        related_vulnerabilities: asStringArray(data?.related_vulnerabilities),
        namespace: "unknown",
        found_by: asStringArray(data?.found_by),
        scanner_verdicts: Array.isArray(data?.scanner_verdicts) ? data.scanner_verdicts : undefined,
        datasource: "unknown",
        packages: asStringArray(data?.packages),
        packages_current: asStringArray(data?.packages_current),
        packages_current_by_variant: data?.packages_current_by_variant
            && typeof data.packages_current_by_variant === 'object'
            && !Array.isArray(data.packages_current_by_variant)
            ? Object.fromEntries(Object.entries(data.packages_current_by_variant)
                .map(([variantId, packages]) => [variantId, asStringArray(packages)]))
            : undefined,
        packages_status_by_variant: data?.packages_status_by_variant
            && typeof data.packages_status_by_variant === 'object'
            && !Array.isArray(data.packages_status_by_variant)
            ? Object.fromEntries(Object.entries(data.packages_status_by_variant)
                .map(([variantId, packages]) => [variantId, asStringArray(packages)]))
            : undefined,
        assessment_targets_by_variant: data?.assessment_targets_by_variant
            && typeof data.assessment_targets_by_variant === 'object'
            && !Array.isArray(data.assessment_targets_by_variant)
            ? Object.fromEntries(Object.entries(data.assessment_targets_by_variant)
                .map(([variantId, packages]) => [variantId, asStringArray(packages)]))
            : undefined,
        effort_variant_ids: Array.isArray(data.effort_variant_ids) ? asStringArray(data.effort_variant_ids) : undefined,
        variants: asStringArray(data?.variants),
        urls: asStringArray(data?.urls),
        cpes: asStringArray(data?.cpes),
        texts: [],
        severity: {
            severity: "unknown",
            min_score: 0,
            max_score: 0,
            cvss: [],
        },
        epss: {
            score: undefined,
            percentile: undefined,
        },
        effort: {
            optimistic: new Iso8601Duration("P0D"),
            likely: new Iso8601Duration("P0D"),
            pessimistic: new Iso8601Duration("P0D"),
        },
        fix: {
            state: "unknown",
        },
        simplified_status: 'unknown',
        assessments: [],
        details_loaded: data?.details_loaded !== false,
    };
    if (typeof data?.namespace === "string") vuln.namespace = data.namespace
    if (typeof data?.datasource === "string") vuln.datasource = data.datasource
    if (Array.isArray(data?.texts)) vuln.texts = data.texts
    if (typeof data?.severity?.severity === "string") vuln.severity.severity = data.severity.severity
    if (typeof data?.severity?.min_score === "number") vuln.severity.min_score = Number(data.severity.min_score)
    if (typeof data?.severity?.max_score === "number") vuln.severity.max_score = Number(data.severity.max_score)
    if (Array.isArray(data?.severity?.cvss)) vuln.severity.cvss = data.severity.cvss.flatMap(asCVSS)
    if (!isNaN(Number(data?.epss?.score))) vuln.epss.score = Number(data.epss.score)
    if (!isNaN(Number(data?.epss?.percentile))) vuln.epss.percentile = Number(data.epss.percentile)
    if (typeof data?.effort?.optimistic === "string") vuln.effort.optimistic = new Iso8601Duration(data.effort.optimistic)
    if (typeof data?.effort?.likely === "string") vuln.effort.likely = new Iso8601Duration(data.effort.likely)
    if (typeof data?.effort?.pessimistic === "string") vuln.effort.pessimistic = new Iso8601Duration(data.effort.pessimistic)
    if (typeof data?.fix?.state === "string") vuln.fix.state = data.fix.state
    if (typeof data?.published === "string") vuln.published = data.published
    if (typeof data?.data_fetched_at === "string") vuln.data_fetched_at = data.data_fetched_at
    if (typeof data?.data_updated_at === "string") vuln.data_updated_at = data.data_updated_at
    if (typeof data?.nvd_fetched_at === "string") vuln.nvd_fetched_at = data.nvd_fetched_at
    if (typeof data?.ghsa_fetched_at === "string") vuln.ghsa_fetched_at = data.ghsa_fetched_at
    if (typeof data?.euvd_fetched_at === "string") vuln.euvd_fetched_at = data.euvd_fetched_at
    if (typeof data?.first_scan_date === "string") vuln.first_scan_date = data.first_scan_date
    if (data?.euvd && typeof data.euvd === "object") {
        vuln.euvd = {
            id: typeof data.euvd.id === "string" ? data.euvd.id : null,
            known_exploited: Boolean(data.euvd.known_exploited),
            sources: asStringArray(data.euvd.sources),
            date_added: typeof data.euvd.date_added === "string" ? data.euvd.date_added : null,
            url: typeof data.euvd.url === "string" ? data.euvd.url : null,
        }
    }
    return vuln
}

export type ComparisonScope = {
    baseVariantId?: string;
    operation?: string;
    variantIds?: string[];
    multiOperation?: string;
};

function setScopeParams(
    params: URLSearchParams, variantId?: string, projectId?: string, compareVariantId?: string,
    operation?: string, variantIds?: string[], multiOperation?: string,
) {
    if (variantId && compareVariantId) {
        params.set('variant_id', variantId);
        params.set('compare_variant_id', compareVariantId);
        if (operation) params.set('operation', operation);
    } else if (variantIds && variantIds.length >= 2) {
        params.set('variant_ids', variantIds.join(','));
        if (multiOperation) params.set('operation', multiOperation);
    } else if (variantId) {
        params.set('variant_id', variantId);
    }
    if (projectId) params.set('project_id', projectId);
}

function setEvidenceScopeParams(
    params: URLSearchParams, variantId?: string, projectId?: string, comparison?: ComparisonScope,
    includeOutdated = false,
) {
    if (includeOutdated) params.set('include_outdated', 'true');
    setScopeParams(
        params, comparison?.baseVariantId ?? variantId, projectId,
        comparison?.baseVariantId ? variantId : undefined, comparison?.operation,
        comparison?.variantIds, comparison?.multiOperation,
    );
}

class Vulnerabilities {
    static async historicalAssessmentTrend(
        variantId?: string, projectId?: string, comparison?: ComparisonScope, signal?: AbortSignal,
    ): Promise<Assessment[]> {
        const url = new URL(import.meta.env.VITE_API_URL + '/api/vulnerabilities/assessment-trend', window.location.href);
        setEvidenceScopeParams(url.searchParams, variantId, projectId, comparison);
        const response = await fetch(url.toString(), { signal });
        if (!response.ok) throw new Error(`Failed to load assessment trend: ${response.status}`);
        const rows = await response.json();
        return rows.flatMap(asAssessment);
    }

    static async matchCondition(condition: string, vulnerabilities: Vulnerability[], signal?: AbortSignal): Promise<string[]> {
        // Facts must stay aligned with the CI fail-condition evaluation in
        // src/bin/cmd_process.py (evaluate_condition) so a given condition
        // matches identically in the UI and in CI pipelines.
        const items = vulnerabilities.map(vulnerability => {
            const targets = vulnerability.packages_status_by_variant ?? vulnerability.packages_current_by_variant;
            const latestInEvidence = vulnerability.assessments.reduce<Assessment | undefined>((latest, assessment) => {
                if (targets !== undefined) {
                    const variants = assessmentVariantIds(assessment);
                    const applies = variants.length
                        ? variants.some(variant => targets[variant]?.some(pkg =>
                            assessmentPackagesInVariant(assessment, variant).includes(pkg)))
                        : Object.values(targets).some(packages =>
                            packages.some(pkg => assessment.packages.includes(pkg)));
                    if (!applies) return latest;
                }
                const timestamp = new Date(assessment.timestamp).getTime();
                const latestTimestamp = latest ? new Date(latest.timestamp).getTime() : -Infinity;
                if (!latest || timestamp > latestTimestamp
                    || (timestamp === latestTimestamp && assessment.id > latest.id)) {
                    return assessment;
                }
                return latest;
            }, undefined);
            const status = latestInEvidence?.status;

            return {
                id: vulnerability.id,
                data: {
                    id: vulnerability.id,
                    cvss: vulnerability.severity.max_score || vulnerability.severity.min_score || false,
                    cvss_min: vulnerability.severity.min_score || vulnerability.severity.max_score || false,
                    epss: vulnerability.epss.score || false,
                    effort: vulnerability.effort.likely.total_seconds || false,
                    effort_min: vulnerability.effort.optimistic.total_seconds || false,
                    effort_max: vulnerability.effort.pessimistic.total_seconds || false,
                    known_exploitable: vulnerability.euvd?.known_exploited ?? false,
                    fixed: status ? ['fixed', 'resolved', 'resolved_with_pedigree'].includes(status) : false,
                    ignored: status ? ['not_affected', 'false_positive'].includes(status) : false,
                    affected: status ? ['affected', 'exploitable'].includes(status) : false,
                    pending: !status || ['under_investigation', 'in_triage'].includes(status),
                    new: !latestInEvidence,
                },
            };
        });
        const response = await fetch(import.meta.env.VITE_API_URL + '/api/vulnerabilities/match-condition', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ condition, items }),
            signal,
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.error || `Match condition failed (${response.status})`);
        return Array.isArray(data.matching_ids)
            ? data.matching_ids.filter((id: unknown): id is string => typeof id === 'string')
            : [];
    }

    static async list(variantId?: string, projectId?: string, compareVariantId?: string, operation?: string, variantIds?: string[], multiOperation?: string, signal?: AbortSignal, includeOutdated = false): Promise<Vulnerability[]> {
        const url = new URL(import.meta.env.VITE_API_URL + "/api/vulnerabilities", window.location.href);
        url.searchParams.set('format', 'compact');
        setScopeParams(url.searchParams, variantId, projectId, compareVariantId, operation, variantIds, multiOperation);
        if (includeOutdated) {
            url.searchParams.set('include_outdated', 'true');
        }
        const response = await fetch(url.toString(), {
            mode: "cors",
            signal,
        });
        const data = await response.json();
        return data.flatMap(asVulnerability);
    }

    static async getDetails(
        vulnId: string,
        variantId?: string,
        projectId?: string,
        signal?: AbortSignal,
        comparison?: ComparisonScope,
        includeOutdated = false,
    ): Promise<Vulnerability | null> {
        const url = new URL(
            import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vulnId)}`,
            window.location.href,
        );
        setEvidenceScopeParams(url.searchParams, variantId, projectId, comparison, includeOutdated);
        const response = await fetch(url.toString(), { mode: 'cors', signal });
        if (!response.ok) {
            throw new Error(`Failed to load vulnerability details (${response.status})`);
        }
        const parsed = asVulnerability(await response.json());
        return Array.isArray(parsed) ? null : parsed;
    }

    static async searchDescriptionTerms(
        vulnerabilityIds: string[],
        terms: string[],
        variantId?: string,
        projectId?: string,
        signal?: AbortSignal,
        includeOutdated = false,
        comparison?: ComparisonScope,
    ): Promise<Record<string, string[]>> {
        const url = new URL(
            import.meta.env.VITE_API_URL + '/api/vulnerabilities/search-descriptions',
            window.location.href,
        );
        setEvidenceScopeParams(url.searchParams, variantId, projectId, comparison, includeOutdated);
        const response = await fetch(url.toString(), {
            method: 'POST',
            mode: 'cors',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ vulnerability_ids: vulnerabilityIds, terms }),
            signal,
        });
        if (!response.ok) {
            throw new Error(`Failed to search vulnerability descriptions (${response.status})`);
        }
        const data: unknown = await response.json();
        if (!data || typeof data !== 'object' || !('matches' in data)) return {};
        const matches = (data as { matches?: unknown }).matches;
        if (!matches || typeof matches !== 'object' || Array.isArray(matches)) return {};
        return Object.fromEntries(
            Object.entries(matches).flatMap(([term, ids]) =>
                Array.isArray(ids) ? [[term, asStringArray(ids)]] : []
            )
        );
    }

    // Re-fetch a single vulnerability in the given (project) scope and return
    // its CVSS list. Used after saving a custom score in all-variants mode,
    // where the PATCH response is variant-scoped and cannot populate the union
    // gauges. Returns null when the request fails or the payload is invalid.
    static async fetchScopedCvss(vulnId: string, projectId?: string): Promise<CVSS[] | null> {
        const url = new URL(
            import.meta.env.VITE_API_URL + `/api/vulnerabilities/${encodeURIComponent(vulnId)}`,
            window.location.href,
        );
        if (projectId) url.searchParams.set('project_id', projectId);
        const response = await fetch(url.toString(), { mode: 'cors' });
        if (!response.ok) return null;
        const refreshedVuln = asVulnerability(await response.json());
        if (!Array.isArray(refreshedVuln) && Array.isArray(refreshedVuln.severity?.cvss)) {
            return refreshedVuln.severity.cvss;
        }
        return null;
    }

    static enrich_with_assessments(vulns: Vulnerability[], assessments: Assessment[]): Vulnerability[] {
        const assessments_per_vuln = assessments.reduce((acc, assessment: Assessment) => {
            if (!acc[assessment.vuln_id]) {
                acc[assessment.vuln_id] = [];
            }
            acc[assessment.vuln_id].push(assessment);
            return acc;
        }, {} as {[key: string]: Assessment[]});

        return vulns.map((vuln) => {
            if (!assessments_per_vuln[vuln.id] || assessments_per_vuln[vuln.id].length < 1) {
                return {
                    ...vuln,
                    simplified_status: 'unknown',
                    status_summary: buildStatusSummary([]),
                    assessments: [],
                };
            }

            assessments_per_vuln[vuln.id].sort((a, b) => {
                return new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
            });
            const vulnAssessments = assessments_per_vuln[vuln.id];
            const statusSummary = buildStatusSummary(
                vulnAssessments,
                vuln.packages_current,
                vuln.packages_current_by_variant,
                vuln.packages_status_by_variant,
            );
            return {
                ...vuln,
                simplified_status: statusSummary.dominant_status,
                status_summary: statusSummary,
                assessments: vulnAssessments,
            };
        });
    }

    static append_assessment(vulns: Vulnerability[], assessment: Assessment): Vulnerability[] {
        return vulns.map((vuln) => {
            if (vuln.id === assessment.vuln_id) {
                if (vuln.assessments.some(existing => existing.id === assessment.id)) return vuln;
                const assessments = [...vuln.assessments, assessment].sort((a, b) => {
                    return new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
                });
                const statusSummary = buildStatusSummary(
                    assessments,
                    vuln.packages_current,
                    vuln.packages_current_by_variant,
                    vuln.packages_status_by_variant,
                );
                return {
                    ...vuln,
                    simplified_status: statusSummary.dominant_status,
                    status_summary: statusSummary,
                    assessments,
                };
            }

            return vuln
        })
    }

    static append_cvss(vulns: Vulnerability[], vuln_id: string, cvss: CVSS): Vulnerability[] {
        return vulns.map((vuln) => {
            if (vuln.id === vuln_id) {
                return {
                    ...vuln,
                    severity: {
                        ...vuln.severity,
                        cvss: [...vuln.severity.cvss, cvss]
                    }
                };
            }
            return vuln;
        });
    }

    static calculate_cvss_from_vector(vector: string, author = "vulnscout"): CVSS | null {
        const sev = (s: number) =>
            s === 0 ? "NONE" :
            s < 4.0 ? "LOW" :
            s < 7.0 ? "MEDIUM" :
            s < 9.0 ? "HIGH" : "CRITICAL";

        const detectAttackVector = (vec: string) =>
            vec.includes("AV:N") ? "NETWORK" :
            vec.includes("AV:A") ? "ADJACENT" :
            vec.includes("AV:L") ? "LOCAL" :
            vec.includes("AV:P") ? "PHYSICAL" : undefined;

        try {
            let cv: any, scores: any, version: string;

            if (vector.startsWith("CVSS:4.0")) {
                cv = new Cvss4P0(vector);
                scores = cv.calculateScores();
                version = "4.0";
            } else if (vector.startsWith("CVSS:3.1")) {
                cv = new Cvss3P1(vector);
                scores = cv.calculateScores(false);
                version = "3.1";
            } else if (vector.startsWith("CVSS:3.0")) {
                cv = new Cvss3P0(vector);
                scores = cv.calculateScores(false);
                version = "3.0";
            } else {
                cv = new Cvss2(vector);
                scores = cv.calculateScores();
                version = "2.0";
            }

            const base = Number(scores?.base ?? scores?.overall ?? 0);

            return {
                author,
                origin: "custom",
                severity: sev(base),
                version,
                vector_string: scores?.vector ?? vector,
                attack_vector: detectAttackVector(vector),
                base_score: base,
                exploitability_score: Number(scores?.exploitability ?? 0),
                impact_score: Number(scores?.impact ?? 0)
            };
        } catch (e) {
            // Suppress expected invalid vector errors (e.g., from tests providing malformed CVSS strings)
            if (!(e instanceof Error && e.message === 'invalid vector')) {

                console.error(e);
            }
            return null;
        }
    }



}


export default Vulnerabilities;
export {
    SEVERITY_ORDER,
    STATUS_SORT_ORDER,
    asVulnerability,
    asCVSS,
    buildStatusSummary,
    getStatusSortIndex,
    getTopStatusSummaryLabel,
    getVulnerabilityStatusSummary,
    isActiveStatus,
    isVulnerabilityActive,
};
