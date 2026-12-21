import { useMemo, useState, useCallback, useEffect } from "react";
import type { AgentViewContext } from "../types/agent";
import type { Package } from "../handlers/packages";
import type { CVSS } from "../handlers/vulnerabilities";
import type { Vulnerability, VulnerabilityPatch } from "../handlers/vulnerabilities";
import Vulnerabilities, { SEVERITY_ORDER, getVulnerabilityStatusSummary, isVulnerabilityActive } from "../handlers/vulnerabilities";
import { Chart as ChartJS, ArcElement, Tooltip, Legend, CategoryScale, LinearScale, PointElement, LineElement, BarElement, LogarithmicScale, Filler, ChartEvent } from 'chart.js';
import type { Plugin } from 'chart.js';
import { Pie, Line, Bar } from 'react-chartjs-2';
import { ChevronDown, LoaderCircle, TriangleAlert } from "lucide-react";
import SeverityTag from "../components/SeverityTag";
import VulnModal from "../components/VulnModal";
import { DonutFrame, LegendGrid, OverviewCard, SeeAllButton } from "../components/OverviewWidgets";
import { CARD_BG, secondaryButtonClass } from "../helpers/overviewStyles";
import type { LegendEntry } from "../components/OverviewWidgets";
import { formatSourceName } from "../helpers/sourceNames";
import type { Assessment } from "../handlers/assessments";
import Variants from "../handlers/variant";

        ChartJS.register(ArcElement, Tooltip, Legend, CategoryScale, LinearScale, PointElement, LineElement, BarElement, LogarithmicScale, Filler);

        // Rank active vulnerabilities for the "Most critical unfixed" table.
        // Sort by the displayed severity label first (so the ranking always
        // matches the Severity column even after an nvd-refresh changes a
        // vulnerability's severity), then preserve the incoming order as a
        // tiebreaker so vulnerabilities of equal severity keep the same order
        // as the Vulnerability tab (which sorts by severity label and leaves
        // the backend CVE-id order within each severity).
        function rankTopVulns(vulnerabilities: Vulnerability[], includeOutdated: boolean) {
            return [...vulnerabilities]
                .filter((vuln) => isVulnerabilityActive(vuln))
                .map((vuln, index) => {
                    return {
                        id: index + 1,
                        rank: 0,
                        cve: vuln.id,
                        package: (includeOutdated ? vuln.packages : vuln.packages_current).join(", "),
                        severity: vuln.severity.severity,
                        texts: vuln.texts,
                        original: vuln,
                    };
                })
                .sort((a, b) => {
                    const severityDiff =
                        SEVERITY_ORDER.indexOf(b.severity.toUpperCase())
                        - SEVERITY_ORDER.indexOf(a.severity.toUpperCase());
                    if (severityDiff !== 0) return severityDiff;
                    return a.id - b.id;
                })
                .slice(0, 5)
                .map((vuln, idx) => ({
                    ...vuln,
                    rank: idx + 1,
                }));
        }

        type Props = {
            packages: Package[];
            vulnerabilities: Vulnerability[];
            goToVulnsTabWithFilter: (filterType: "Source" | "Severity" | "Status", value: string) => void;
            appendAssessment: (added: Assessment) => void;
            patchVuln: (vulnId: string, patch: VulnerabilityPatch) => void;
            setTab: (tab: string) => void;
            appendCVSS: (vulnId: string, vector: string) => CVSS | null;
            projectId?: string;
            variantId?: string;
            baseVariantId?: string;
            compareOperation?: string;
            variantIds?: string[];
            multiOperation?: string;
            includeOutdated?: boolean;
            onAgentContextChange?: (context: AgentViewContext) => void;
        };

        const CHART_FONT = { family: '"Inter Variable", Inter, system-ui, sans-serif', size: 11 };
        const AXIS_TEXT = '#a1a1aa';

        // Chart data order stays Unknown → Critical so slice indexes map to filters.
        const SEVERITY_SLICES = [
            { label: 'Unknown', color: 'rgb(180, 180, 180)' },
            { label: 'Low', color: 'rgb(0, 150, 150)' },
            { label: 'Medium', color: '#F8DE22' },
            { label: 'High', color: '#F94C10' },
            { label: 'Critical', color: '#FC2947' },
        ];
        const STATUS_SLICES = [
            { status: 'Not affected', label: 'Not affected', color: '#009696' },
            { status: 'Fixed', label: 'Fixed', color: '#009900' },
            { status: 'Pending Assessment', label: 'Pending', color: '#ff8000' },
            { status: 'Exploitable', label: 'Exploitable', color: '#F94C10' },
        ];

        const TREND_RANGES = [
            { value: '12_months', label: '1 year' },
            { value: '6_months', label: '6 months' },
            { value: '12_weeks', label: '12 weeks' },
            { value: '6_weeks', label: '6 weeks' },
            { value: '31_days', label: '1 month' },
            { value: '7_days', label: '1 week' },
            { value: '24_hours', label: '24 hours' },
        ];

        const donutOptions = {
            maintainAspectRatio: false,
            cutout: '74%',
            plugins: {
                legend: { display: false },
            },
        };

        const LineOptions = {
            maintainAspectRatio: false,
            interaction: { intersect: false, mode: 'index' as const },
            plugins: {
                legend: { display: false },
            },
            elements: {
                point: { radius: 0, hoverRadius: 4, hitRadius: 8 },
                line: { borderWidth: 2, tension: 0 },
            },
            scales: {
                x: {
                    grid: { display: false },
                    border: { display: false },
                    ticks: { color: AXIS_TEXT, font: CHART_FONT, maxTicksLimit: 5, maxRotation: 0 },
                },
                y: {
                    grace: '10%',
                    grid: { color: 'rgba(255, 255, 255, 0.08)' },
                    border: { display: false },
                    ticks: { color: AXIS_TEXT, font: CHART_FONT, maxTicksLimit: 3, precision: 0 },
                },
            },
        };

        const BarOptions = {
            maintainAspectRatio: false,
            layout: { padding: { top: 28 } },
            plugins: {
                legend: { display: false },
            },
            scales: {
                x: {
                    grid: { display: false },
                    border: { color: 'rgba(255, 255, 255, 0.12)' },
                    ticks: { color: '#d4d4d8', font: { ...CHART_FONT, size: 13 } },
                },
                y: { display: false, beginAtZero: true },
            },
        };

        // Prints each bar's value above it, as in the refreshed overview.
        const barValueLabels: Plugin<'bar'> = {
            id: 'barValueLabels',
            afterDatasetsDraw(chart) {
                const { ctx } = chart;
                const values = chart.data.datasets[0]?.data ?? [];
                ctx.save();
                ctx.fillStyle = '#f4f4f5';
                ctx.font = `600 13px ${CHART_FONT.family}`;
                ctx.textAlign = 'center';
                ctx.textBaseline = 'bottom';
                chart.getDatasetMeta(0).data.forEach((bar, i) => {
                    ctx.fillText(String(values[i] ?? ''), bar.x, bar.y - 6);
                });
                ctx.restore();
            },
        };

        const severityRank = (severity: string) => SEVERITY_ORDER.indexOf(severity.toUpperCase());

        function splitPackage(pkg: string): { name: string; version: string } {
            const at = pkg.lastIndexOf('@');
            return at > 0 ? { name: pkg.slice(0, at), version: pkg.slice(at + 1) } : { name: pkg, version: '' };
        }

        function scopeLabel(variantId?: string, variantIds?: string[], baseVariantId?: string): string {
            if (baseVariantId) return 'Comparison';
            if (variantIds && variantIds.length > 1) return `${variantIds.length} variants`;
            if (variantId || variantIds?.length === 1) return 'This variant';
            return 'All variants';
        }

        const SCOPE_TOOLTIP_MAX_NAMES = 10;
        const RESOLVED_TOOLTIP = 'Resolved: share of vulnerabilities whose assessments are all Fixed or Not affected. Vulnerabilities without any assessment are counted as resolved too.';

        function listNames(names: string[]): string {
            if (names.length <= SCOPE_TOOLTIP_MAX_NAMES) return names.join('\n');
            const shown = names.slice(0, SCOPE_TOOLTIP_MAX_NAMES);
            return [...shown, `+${names.length - SCOPE_TOOLTIP_MAX_NAMES} more`].join('\n');
        }

        /** Newline-separated variant names behind the scope label; undefined until names load. */
        function scopeTooltip(names: Map<string, string> | null, variantId?: string, variantIds?: string[], baseVariantId?: string): string | undefined {
            if (!names) return undefined;
            const nameOf = (id: string) => names.get(id) ?? id;
            if (baseVariantId) {
                const compared = variantId ?? variantIds?.[0];
                return compared
                    ? `Base: ${nameOf(baseVariantId)}\nCompared: ${nameOf(compared)}`
                    : `Base: ${nameOf(baseVariantId)}`;
            }
            if (variantIds && variantIds.length > 1) return listNames(variantIds.map(nameOf));
            const single = variantId ?? variantIds?.[0];
            if (single) return nameOf(single);
            return listNames([...names.values()]);
        }

        const thClass = 'h-10 px-3 text-left text-[11px] font-semibold uppercase tracking-[0.07em] text-slate-200 first:pl-5 last:pr-5';
        const tdClass = 'px-3 first:pl-5 last:pr-5';
        function zeroise_date (date: Date, unit: string) {
            if (unit.startsWith('month')) date.setDate(1);

            if (unit.startsWith('hour')) {
                date.setMinutes(0, 0, 0);
            } else {
                date.setHours(0, 0, 0, 0);
            }
        }


        function previous_date (date: Date, unit: string): Date {
            if (unit.startsWith('week')) {
                date = new Date(date.getTime() - (7 * 86400000));
            } else if (unit.startsWith('hour')) {
                date = new Date(date.getTime() - 3600000);
            } else {
                date = new Date(date.getTime() - 86400000);
            }
            return date;
        }

        function activeTrendBuckets(assessments: Assessment[], dates: Date[], count: number): boolean[] {
            const active = new Array<boolean>(count).fill(false);
            let isActive = false;
            let index = 0;
            for (const assessment of assessments) {
                const timestamp = new Date(assessment.timestamp).getTime();
                while (timestamp > dates[index + 1]?.getTime() && index < count - 1) {
                    if (isActive) active[index] = true;
                    index++;
                }
                const nextActive = assessment.simplified_status !== 'Not affected' && assessment.simplified_status !== 'Fixed';
                if (!isActive && nextActive && timestamp >= dates[index]?.getTime()) active[index] = true;
                isActive = nextActive;
            }
            if (isActive) active.fill(true, index);
            return active;
        }

        function historicalTrendBuckets(
            vulnerabilities: Vulnerability[], assessments: Assessment[], dates: Date[], count: number,
        ): number[] {
            const visible = new Map(vulnerabilities.map(vuln => [vuln.id, vuln.packages_status_by_variant]));
            const histories = new Map<string, Map<string, Assessment[]>>();
            for (const assessment of assessments) {
                const packagesByVariant = visible.get(assessment.vuln_id);
                if (!packagesByVariant) continue;
                const byTarget = histories.get(assessment.vuln_id) ?? new Map<string, Assessment[]>();
                histories.set(assessment.vuln_id, byTarget);
                for (const target of assessment.targets ?? []) {
                    if (!target.variant_id || !packagesByVariant[target.variant_id]?.includes(target.package)) continue;
                    const key = JSON.stringify([target.variant_id, target.package]);
                    const timeline = byTarget.get(key) ?? [];
                    timeline.push(assessment);
                    byTarget.set(key, timeline);
                }
            }
            const total = new Array<number>(count).fill(0);
            for (const byTarget of histories.values()) {
                // Each CVE counts once per bucket, even with multiple active targets.
                const active = new Array<boolean>(count).fill(false);
                for (const timeline of byTarget.values()) {
                    activeTrendBuckets(timeline, dates, count).forEach((value, i) => { active[i] ||= value; });
                }
                active.forEach((value, i) => { if (value) total[i]++; });
            }
            return total;
        }

function Metrics({ vulnerabilities, goToVulnsTabWithFilter, appendAssessment, appendCVSS, patchVuln, setTab,
    projectId, variantId, baseVariantId, compareOperation, variantIds, multiOperation, includeOutdated = false,
    onAgentContextChange }: Readonly<Props>) {

            const [timeScale, setTimeScale] = useState<string>("6_months")
            const [modalVuln, setModalVuln] = useState<Vulnerability | undefined>(undefined);
            const [modalVulnIndex, setModalVulnIndex] = useState<number | undefined>(undefined);
            const [isEditing, setIsEditing] = useState<boolean>(false);
            const [detailsError, setDetailsError] = useState(false);
            const comparisonScope = useMemo(() => ({
                baseVariantId, operation: compareOperation, variantIds, multiOperation,
            }), [baseVariantId, compareOperation, variantIds, multiOperation]);
            const [historicalTrend, setHistoricalTrend] = useState<Assessment[] | null>(null);
            const [trendError, setTrendError] = useState(false);
            const [variantNames, setVariantNames] = useState<Map<string, string> | null>(null);

            useEffect(() => {
                setVariantNames(null);
                const controller = new AbortController();
                const request = projectId ? Variants.list(projectId, controller.signal) : Variants.listAll(controller.signal);
                request
                    .then(list => {
                        if (!controller.signal.aborted) setVariantNames(new Map(list.map(v => [v.id, v.name])));
                    })
                    .catch(() => { /* leave the scope label without a tooltip */ });
                return () => controller.abort();
            }, [projectId]);

            useEffect(() => {
                setHistoricalTrend(null);
                setTrendError(false);
                if (!includeOutdated) return;
                const controller = new AbortController();
                Vulnerabilities.historicalAssessmentTrend(variantId, projectId, comparisonScope, controller.signal)
                    .then(rows => { if (!controller.signal.aborted) setHistoricalTrend(rows); })
                    .catch(() => { if (!controller.signal.aborted) setTrendError(true); });
                return () => controller.abort();
            }, [includeOutdated, variantId, projectId, comparisonScope, vulnerabilities]);

            useEffect(() => {
                setDetailsError(false);
                if (!modalVuln || modalVuln.details_loaded !== false) return;
                const controller = new AbortController();
                Vulnerabilities.getDetails(modalVuln.id, variantId, projectId, controller.signal, comparisonScope, includeOutdated)
                    .then(details => {
                        if (!details || controller.signal.aborted) return;
                        setModalVuln(current => current?.id === details.id ? {
                            ...current, texts: details.texts, urls: details.urls, cpes: details.cpes,
                            severity: { ...current.severity, cvss: details.severity.cvss }, details_loaded: true,
                        } : current);
                    })
                    .catch(() => { if (!controller.signal.aborted) setDetailsError(true); });
                return () => controller.abort();
            }, [modalVuln, variantId, projectId, comparisonScope, includeOutdated]);

            const handlePatchVuln = useCallback((vulnId: string, patch: VulnerabilityPatch) => {
                patchVuln(vulnId, patch);
                setModalVuln(prev => prev?.id === vulnId ? (typeof patch === 'function' ? patch(prev) : patch) : prev);
            }, [patchVuln]);

            const openVuln = useCallback((vuln: Vulnerability, editing: boolean) => {
                const index = rankTopVulns(vulnerabilities, includeOutdated).findIndex(item => item.original.id === vuln.id);
                setModalVuln(vuln);
                setModalVulnIndex(index >= 0 ? index : undefined);
                setIsEditing(editing);
            }, [vulnerabilities, includeOutdated]);

            const time_scales = useMemo(() => {
                const scale = Number(timeScale.split('_')[0]);
                const unit = timeScale.split('_')[1];
                if (isNaN(scale) || scale < 2 || !unit || unit == ''){
                    console.error("Invalid time scale, must be <number>_<unit>. eg: 6_months")
                    return [];
                }
                let refs: Date[] = [];
                let date = new Date();
                do {
                    // clean date and insert it
                    zeroise_date(date, unit)
                    refs.splice(0, 0, date);

                    // generate previous date for use in next iteration
                    date = previous_date(date, unit)
                } while (refs.length < scale);

                return refs;
            }, [timeScale]);

            const severityCounts = useMemo(() => vulnerabilities.reduce((acc, vuln) => {
                const index = Math.max(severityRank(vuln.severity.severity) - 1, 0);
                acc[index]++;
                return acc;
            }, [0, 0, 0, 0, 0]), [vulnerabilities]);

            const dataSetVulnBySeverity = useMemo(() => ({
                labels: SEVERITY_SLICES.map(slice => slice.label),
                datasets: [{
                    label: '# of Vulnerabilities',
                    data: severityCounts,
                    backgroundColor: SEVERITY_SLICES.map(slice => slice.color),
                    borderColor: CARD_BG,
                    borderWidth: 3,
                    hoverOffset: 4
                }]
            }), [severityCounts]);

            const statusCounts = useMemo(() => vulnerabilities.reduce((acc, vuln) => {
                const summary = getVulnerabilityStatusSummary(vuln);
                // Count each vulnerability once per status it has (not once per variant).
                // A CVE may appear in both "Exploitable" and "Pending Assessment" across
                // different variants, but must never be counted more than once per status.
                STATUS_SLICES.forEach((slice, i) => {
                    if ((summary.counts[slice.status] ?? 0) > 0) acc[i] += 1;
                });
                return acc;
            }, [0, 0, 0, 0]), [vulnerabilities]);

            const dataSetVulnByStatus = useMemo(() => ({
                labels: STATUS_SLICES.map(slice => slice.status),
                datasets: [{
                    label: '# of Vulnerabilities',
                    data: statusCounts,
                    backgroundColor: STATUS_SLICES.map(slice => slice.color),
                    borderColor: CARD_BG,
                    borderWidth: 3,
                    hoverOffset: 4
                }]
            }), [statusCounts]);

            const resolvedPercent = useMemo(() => {
                if (!vulnerabilities.length) return null;
                const active = vulnerabilities.filter(isVulnerabilityActive).length;
                return Math.round(((vulnerabilities.length - active) / vulnerabilities.length) * 100);
            }, [vulnerabilities]);

            const nb_points = Number(timeScale.split('_')[0])
            const trendSeries = includeOutdated
                ? historicalTrendBuckets(vulnerabilities, historicalTrend ?? [], time_scales, nb_points)
                : vulnerabilities.reduce((acc, vuln) => {
                    activeTrendBuckets(vuln.assessments, time_scales, nb_points)
                        .forEach((active, i) => { if (active) acc[i]++; });
                    return acc;
                }, new Array<number>(nb_points).fill(0));
            const vulnEvolutionTime = {
                labels: time_scales.map(date => date.toLocaleString(undefined, {
                    day: timeScale.includes('_month') ? undefined : 'numeric',
                    month: 'short',
                    year: timeScale.includes('_hour') ? undefined : '2-digit',
                    hour: timeScale.includes('_hour') ? 'numeric' : undefined,
                    minute: undefined,
                    second: undefined,
                    timeZone: undefined,
                    hour12: false
                })),
                datasets: [{
                    label: '# of Vulnerabilities',
                    data: trendSeries,
                    borderColor: '#14a3a3',
                    backgroundColor: 'rgba(20, 163, 163, 0.18)',
                    fill: 'start' as const,
                }]
            }
            const trendRangeLabel = TREND_RANGES.find(range => range.value === timeScale)?.label ?? timeScale.replace('_', ' ');
            const trendCurrent = trendSeries.length ? trendSeries[trendSeries.length - 1] : 0;
            const trendDelta = trendSeries.length ? trendCurrent - trendSeries[0] : 0;
            const trendReady = !(includeOutdated && !historicalTrend);
            // Zoom the y axis on the data like the mockup, but never below zero.
            const trendLow = trendSeries.length ? Math.min(...trendSeries) : 0;
            const trendSpan = Math.max((trendSeries.length ? Math.max(...trendSeries) : 0) - trendLow, 1);
            const trendOptions = {
                ...LineOptions,
                scales: {
                    ...LineOptions.scales,
                    y: { ...LineOptions.scales.y, min: Math.max(0, Math.floor(trendLow - trendSpan * 0.25)) },
                },
            };

  const topVulnerablePackages = useMemo(() => {
    const counts: Record<string, { count: number; version?: string; highest: string }> = {};
    vulnerabilities.forEach((vuln) => {
      (includeOutdated ? vuln.packages : vuln.packages_current).forEach((pkg) => {
        const [pkgName, pkgVersion] = pkg.split("@");
        if (!counts[pkgName]) {
          counts[pkgName] = { count: 0, version: pkgVersion, highest: 'UNKNOWN' };
        }
        counts[pkgName].count += 1;
        if (severityRank(vuln.severity.severity) > severityRank(counts[pkgName].highest)) {
          counts[pkgName].highest = vuln.severity.severity;
        }
      });
    });
    return Object.entries(counts)
      .sort(([, a], [, b]) => b.count - a.count)
      .slice(0, 5)
      .map(([name, { count, version, highest }], index) => ({
        id: index + 1,
        name,
        version: version ?? "-",
        count,
        highest,
      }));
  }, [vulnerabilities, includeOutdated]);

  const TopVulns = useMemo(() => {
    return rankTopVulns(vulnerabilities, includeOutdated);
    }, [vulnerabilities, includeOutdated]);

    useEffect(() => {
      onAgentContextChange?.({
        section: 'most critical unfixed',
        visibleVulnerabilityIds: TopVulns.map(item => item.cve),
        openVulnerabilityId: modalVuln?.id,
      });
    }, [TopVulns, modalVuln?.id, onAgentContextChange]);

    const handleModalNavigation = (newIndex: number) => {
        if (newIndex >= 0 && newIndex < TopVulns.length) {
            setModalVuln(TopVulns[newIndex].original);
            setModalVulnIndex(newIndex);
        }
    };

              const dataSetVulnBySource = useMemo(() => {
                // Each vulnerability is attributed to exactly ONE primary source
                // so that the sum of all bars equals the total vulnerability count.
                const SOURCE_PRIORITY: Record<string, number> = {
                    grype: 1,
                    yocto_cve_check: 2,
                    yocto: 2,
                    nvd_cpe: 3,
                    osv: 4,
                    cyclonedx: 5,
                    spdx3: 6,
                    openvex: 7,
                    local_user_data: 8,
                };

                const countBySource: Record<string, number> = {};
                vulnerabilities.forEach(vuln => {
                    if (!vuln.found_by.length) return;
                    // Pick the highest-priority (lowest number) source
                    const primary = vuln.found_by.reduce((best, src) => {
                        const bestPri = SOURCE_PRIORITY[best] ?? 99;
                        const srcPri = SOURCE_PRIORITY[src] ?? 99;
                        return srcPri < bestPri ? src : best;
                    });
                    countBySource[primary] = (countBySource[primary] || 0) + 1;
                });

                const sources = Object.keys(countBySource).sort(
                    (a, b) => countBySource[b] - countBySource[a]
                );

                return {
                    labels: sources.map(formatSourceName),
                    datasets: [{
                        label: '# of Vulnerabilities',
                        data: sources.map(source => countBySource[source]),
                        backgroundColor: '#148a8c',
                        hoverBackgroundColor: '#18a0a3',
                        borderRadius: 6,
                        borderSkipped: 'bottom' as const,
                        barPercentage: 0.62,
                        categoryPercentage: 0.92,
                        maxBarThickness: 48,
                    }]
                }
            }, [vulnerabilities]);
            const sourceCount = dataSetVulnBySource.labels.length;

            const filterBySeverity = useCallback((targetSeverity: string) => {
                const matchingSeverity = vulnerabilities.find(v =>
                    v.severity.severity.toUpperCase() === targetSeverity
                )?.severity.severity;
                if (matchingSeverity) {
                    goToVulnsTabWithFilter("Severity", matchingSeverity);
                }
            }, [vulnerabilities, goToVulnsTabWithFilter]);

            const filterByStatus = useCallback((targetStatus: string) => {
                const matchingStatus = vulnerabilities.find(v =>
                  (getVulnerabilityStatusSummary(v).counts[targetStatus] ?? 0) > 0
                );
                if (matchingStatus) {
                  goToVulnsTabWithFilter("Status", targetStatus);
                }
            }, [vulnerabilities, goToVulnsTabWithFilter]);

            const vulnBySeverityOptions = {
                ...donutOptions,
                onClick: (_e: ChartEvent, elements: any[]) => {
                    if (!elements.length) return;
                    filterBySeverity(SEVERITY_SLICES[elements[0].index].label.toUpperCase());
                }
            }

            const vulnByStatusOptions = {
                ...donutOptions,
                onClick: (_e: ChartEvent, elements: any[]) => {
                    if (!elements.length) return;
                    filterByStatus(STATUS_SLICES[elements[0].index].status);
                }
            }

            const severityLegend: LegendEntry[] = [...SEVERITY_SLICES].reverse().map(slice => {
                const value = severityCounts[SEVERITY_SLICES.indexOf(slice)];
                return {
                    label: slice.label,
                    value,
                    color: slice.color,
                    onSelect: value > 0 ? () => filterBySeverity(slice.label.toUpperCase()) : undefined,
                };
            });

            const statusLegend: LegendEntry[] = STATUS_SLICES.map((slice, i) => ({
                label: slice.label,
                value: statusCounts[i],
                color: slice.color,
                onSelect: statusCounts[i] > 0 ? () => filterByStatus(slice.status) : undefined,
            }));

            const scope = (
                <span title={scopeTooltip(variantNames, variantId, variantIds, baseVariantId)}>
                    {scopeLabel(variantId, variantIds, baseVariantId)}
                </span>
            );
            const severitySummary = `${vulnerabilities.length} vulnerabilities: ${severityLegend.map(e => `${e.value} ${e.label.toLowerCase()}`).join(', ')}.`;
            const statusSummary = resolvedPercent === null
                ? 'No vulnerabilities.'
                : `${resolvedPercent}% resolved: ${statusLegend.map(e => `${e.value} ${e.label.toLowerCase()}`).join(', ')}.`;
            const sourceSummary = dataSetVulnBySource.labels.map((label, i) => `${label}: ${dataSetVulnBySource.datasets[0].data[i]}`).join(', ');

      return (
        <div className="flex w-full flex-col gap-[24px] p-[14px] font-sans">
          <h1 className="sr-only">Overview</h1>

          {/* === CHARTS SECTION === */}
          {/* Container breakpoints track <main> (narrower when the Agent is docked); rem is 14px (index.css):
              50rem keeps 2 cards >= 300px, 90.5rem keeps 4 cards >= 280px. */}
          <div className="grid w-full grid-cols-1 gap-[24px] @[50rem]/main:grid-cols-2 @[90.5rem]/main:grid-cols-4">

            <OverviewCard title="Vulnerabilities by severity" aside={scope} className="min-h-[376px]">
              <div className="flex flex-1 flex-col gap-6 px-5 pb-5 pt-6">
                <div className="flex flex-1 items-center justify-center">
                  <DonutFrame value={String(vulnerabilities.length)} caption="Total">
                    <Pie
                      data={dataSetVulnBySeverity}
                      options={vulnBySeverityOptions}
                      role="img"
                      aria-label={severitySummary}
                    />
                  </DonutFrame>
                </div>
                <LegendGrid label="Severity breakdown" entries={severityLegend} />
              </div>
            </OverviewCard>

            <OverviewCard title="Vulnerabilities by status" aside={scope} className="min-h-[376px]">
              <div className="flex flex-1 flex-col gap-6 px-5 pb-5 pt-6">
                <div className="flex flex-1 items-center justify-center">
                  <DonutFrame value={resolvedPercent === null ? '—' : `${resolvedPercent}%`} caption="Resolved" title={RESOLVED_TOOLTIP}>
                    <Pie
                      data={dataSetVulnByStatus}
                      options={vulnByStatusOptions}
                      role="img"
                      aria-label={statusSummary}
                    />
                  </DonutFrame>
                </div>
                <LegendGrid label="Status breakdown" entries={statusLegend} />
              </div>
            </OverviewCard>

            <OverviewCard
              className="min-h-[376px]"
              title={
                <span title={includeOutdated ? undefined : "Based on assessments for today's findings; not historical scan membership or exposure."}>
                  {includeOutdated ? 'Assessment trend for ever-observed findings' : 'Assessment trend for current findings'}
                </span>
              }
              aside={
                <span className="relative inline-flex">
                  <select
                    aria-label="Assessment trend interval"
                    className="h-9 appearance-none rounded-[10px] border border-white/10 bg-neutral-900/70 pl-3 pr-8 text-[13px] text-neutral-100 hover:border-white/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                    value={timeScale}
                    onChange={(event) => setTimeScale(event.target.value)}
                  >
                    {TREND_RANGES.map(range => <option key={range.value} value={range.value}>{range.label}</option>)}
                  </select>
                  <ChevronDown aria-hidden="true" size={14} className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-neutral-300" />
                </span>
              }
            >
              <div className="flex flex-1 flex-col px-5 pb-4 pt-3">
                {trendReady ? (
                  <>
                    <div className="flex flex-wrap items-center gap-3">
                      <span className="text-[30px] font-bold leading-none tracking-tight text-neutral-50 tabular-nums">{trendCurrent}</span>
                      <span className={[
                        'inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2.5 py-0.5 text-[13px] font-semibold',
                        trendDelta < 0 ? 'bg-teal-500/15 text-teal-300'
                          : trendDelta > 0 ? 'bg-orange-500/15 text-orange-300'
                          : 'bg-white/10 text-neutral-300',
                      ].join(' ')}>
                        {trendDelta === 0 ? `No change in ${trendRangeLabel}` : (
                          <>
                            <span aria-hidden="true">{trendDelta < 0 ? '▼' : '▲'}</span>
                            <span className="sr-only">{trendDelta < 0 ? 'Down' : 'Up'}</span>
                            {Math.abs(trendDelta)} in {trendRangeLabel}
                          </>
                        )}
                      </span>
                    </div>
                    <div className="relative mt-3 min-h-[180px] flex-1">
                      <Line
                        data={vulnEvolutionTime}
                        options={trendOptions}
                        role="img"
                        aria-label={`${trendCurrent} active findings now, ${trendDelta === 0 ? 'unchanged' : `${trendDelta < 0 ? 'down' : 'up'} ${Math.abs(trendDelta)}`} over ${trendRangeLabel}.`}
                      />
                    </div>
                  </>
                ) : (
                  trendError
                    ? <div className="flex flex-1 flex-col items-center justify-center gap-3 py-10 text-center">
                        <TriangleAlert aria-hidden="true" size={22} className="text-red-300" />
                        <p role="alert" className="text-[14px] text-neutral-300">Could not load assessment history.</p>
                      </div>
                    : <div className="flex flex-1 flex-col items-center justify-center gap-3 py-10 text-center">
                        <LoaderCircle aria-hidden="true" size={22} className="animate-spin text-sfl-light" />
                        <p role="status" className="text-[14px] text-neutral-300">Loading assessment history…</p>
                      </div>
                )}
              </div>
            </OverviewCard>

            <OverviewCard
              title="Vulnerabilities by database"
              aside={`${sourceCount} ${sourceCount === 1 ? 'source' : 'sources'}`}
              className="min-h-[376px]"
            >
              <div className="relative min-h-[220px] flex-1 px-5 pb-4 pt-2">
                <Bar
                  data={dataSetVulnBySource}
                  options={BarOptions}
                  plugins={[barValueLabels]}
                  role="img"
                  aria-label={sourceSummary ? `Vulnerabilities by database. ${sourceSummary}.` : 'No vulnerabilities by database.'}
                />
              </div>
            </OverviewCard>

          </div>{/* end charts section */}

          {/* === TABLES SECTION === */}
          {/* 82rem of <main> keeps both tables at their 520px min. */}
          <div className="grid w-full grid-cols-1 gap-[24px] @[82rem]/main:grid-cols-2">

            <OverviewCard
              title={includeOutdated ? 'Most critical unfixed vulnerabilities ever observed' : 'Most critical unfixed vulnerabilities'}
              subtitle="Sorted by severity"
              aside={<SeeAllButton label="See all vulnerabilities" onClick={() => setTab('vulnerabilities')} />}
              className="overflow-hidden"
            >
              <div className="mt-4 overflow-x-auto">
                <table className="w-full min-w-[520px] border-collapse text-[14px] text-neutral-100">
                  <thead className="bg-slate-700">
                    <tr>
                      <th scope="col" className={`${thClass} w-12`}>#</th>
                      <th scope="col" className={thClass}>CVE</th>
                      <th scope="col" className={thClass}>Package</th>
                      <th scope="col" className={thClass}>Severity</th>
                      <th scope="col" className={`${thClass} text-right`}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {TopVulns.length === 0 && (
                      <tr><td colSpan={5} className="px-5 py-8 text-center text-neutral-400">No unfixed vulnerabilities.</td></tr>
                    )}
                    {TopVulns.map(item => {
                      const pkgs = item.package ? item.package.split(', ') : [];
                      const first = pkgs.length ? splitPackage(pkgs[0]) : null;
                      return (
                        <tr key={item.cve} data-testid="top-vuln-row" className="h-[52px] border-t border-white/[0.06] hover:bg-white/[0.03]">
                          <td className={`${tdClass} tabular-nums text-neutral-300`}>{item.rank}</td>
                          <td className={tdClass}>
                            <button
                              type="button"
                              onClick={() => openVuln(item.original, false)}
                              className="whitespace-nowrap rounded font-mono text-[12.5px] text-sfl-link hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                            >
                              {item.cve}
                            </button>
                          </td>
                          <td className={`${tdClass} max-w-[220px]`}>
                            {first ? (
                              <span className="block truncate" title={item.package}>
                                {first.name}{first.version && <> <span className="font-mono text-[12.5px] text-neutral-300">{first.version}</span></>}
                                {pkgs.length > 1 && <span className="ml-1.5 text-[12px] text-neutral-400">+{pkgs.length - 1}</span>}
                              </span>
                            ) : <span className="text-neutral-500">—</span>}
                          </td>
                          <td className={tdClass}><SeverityTag severity={item.severity} variant="pill" /></td>
                          <td className={`${tdClass} text-right`}>
                            <button
                              type="button"
                              aria-label={`Edit ${item.cve}`}
                              className={`${secondaryButtonClass} h-8`}
                              onClick={() => openVuln(item.original, true)}
                            >
                              Edit
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </OverviewCard>

            <OverviewCard
              title="Most vulnerable packages"
              subtitle="Vulnerabilities per package"
              aside={<SeeAllButton label="See all packages" onClick={() => setTab('packages')} />}
              className="overflow-hidden"
            >
              <div className="mt-4 overflow-x-auto">
                <table className="w-full min-w-[520px] border-collapse text-[14px] text-neutral-100">
                  <thead className="bg-slate-700">
                    <tr>
                      <th scope="col" className={`${thClass} w-12`}>#</th>
                      <th scope="col" className={thClass}>Package</th>
                      <th scope="col" className={thClass}>Version</th>
                      <th scope="col" className={thClass}>Vulnerabilities</th>
                      <th scope="col" className={thClass}>Highest</th>
                    </tr>
                  </thead>
                  <tbody>
                    {topVulnerablePackages.length === 0 && (
                      <tr><td colSpan={5} className="px-5 py-8 text-center text-neutral-400">No vulnerable packages.</td></tr>
                    )}
                    {topVulnerablePackages.map(pkg => (
                      <tr key={pkg.name} data-testid="top-package-row" className="h-[52px] border-t border-white/[0.06] hover:bg-white/[0.03]">
                        <td className={`${tdClass} tabular-nums text-neutral-300`}>{pkg.id}</td>
                        <td className={`${tdClass} max-w-[200px]`}><span className="block truncate" title={pkg.name}>{pkg.name}</span></td>
                        <td className={`${tdClass} max-w-[140px]`}>
                          <span className="block truncate font-mono text-[12.5px] text-neutral-300" title={pkg.version}>{pkg.version}</span>
                        </td>
                        <td className={`${tdClass} tabular-nums`}>{pkg.count}</td>
                        <td className={tdClass}><SeverityTag severity={pkg.highest} variant="pill" /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </OverviewCard>

          </div>{/* end tables section */}

        {/* === MODAL === */}
        {modalVuln && (
          <VulnModal
            vuln={modalVuln}
            detailsLoading={modalVuln.details_loaded === false && !detailsError}
            detailsError={detailsError}
            isEditing={isEditing}
            onClose={() => {
              setModalVuln(undefined);
              setModalVulnIndex(undefined);
              setIsEditing(false);
            }}
            appendAssessment={appendAssessment}
            appendCVSS={appendCVSS}
            patchVuln={handlePatchVuln}
            vulnerabilities={TopVulns.map(item => item.original)}
            currentIndex={modalVulnIndex}
            onNavigate={handleModalNavigation}
            projectId={projectId}
            variantId={variantId}
            comparisonScope={comparisonScope}
            includeOutdated={includeOutdated}
          />
        )}
        </div>
      );

        }

        export default Metrics;
