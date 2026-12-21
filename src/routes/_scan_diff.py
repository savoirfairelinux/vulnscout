# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Diff computation logic for the scan history list view and detail modal.

Contains the algorithms that compare consecutive scans, compute global
results (SBOM ∪ tool scans), and serialise the list-view response with
diff badges.
"""

from ..controllers.scans import ScanController
from ..models.scan import Scan
from ..models.observation import Observation
from ..models.finding import Finding
from ..models.sbom_document import SBOMDocument
from ..models.sbom_package import SBOMPackage
from ..models.package import Package
from ..extensions import db

import uuid
import threading
from collections import Counter
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from ._scan_queries import (
    _packages_by_scan_ids,
    _package_rows,
    _variant_info,
    _assessments_by_scan,
    _TOOL_SOURCE_LABELS,
    ObsDict,
    UpgradedFinding,
)


# ---------------------------------------------------------------------------
# Package-change classification
# ---------------------------------------------------------------------------

def _dependency_changes(scan: Scan, previous: Optional[Scan], *, include_details: bool = True) -> dict:
    """Compare frozen package pairs against the existing history predecessor.

    Different document inventories are not comparable. Do not skip an
    unrecorded predecessor to find an older, apparently usable baseline.
    List responses need only counts, without endpoint lookups or serialisation.
    """
    result: dict = {
        "status": "no_previous_import",
        "added": None, "removed": None,
        "added_count": None, "removed_count": None,
    }
    if (scan.scan_type or "sbom") != "sbom":
        result["status"] = "not_applicable"
        return result
    if previous is None:
        return result
    current_docs = scan.sbom_documents
    previous_docs = previous.sbom_documents
    if (scan.variant_id != previous.variant_id
            or Counter((d.source_name, d.format) for d in current_docs)
            != Counter((d.source_name, d.format) for d in previous_docs)
            or not current_docs):
        result["status"] = "incomparable_scope"
        return result
    documents = [*current_docs, *previous_docs]
    if any(not d.dependencies_recorded for d in documents):
        result["status"] = "not_recorded"
        return result

    # Project only this pair's graphs; assigning JSON to ORM documents would
    # retain every visited graph for the lifetime of a history list request.
    pairs: dict[uuid.UUID, set[tuple[str, ...]]] = {scan.id: set(), previous.id: set()}
    snapshots = db.session.execute(
        db.select(SBOMDocument.scan_id, SBOMDocument.dependency_snapshot)
        .where(SBOMDocument.scan_id.in_([scan.id, previous.id]))
    ).all()
    if len(snapshots) != len(documents) or any(snapshot is None for _, snapshot in snapshots):
        result["status"] = "not_recorded"
        return result
    for scan_id, snapshot in snapshots:
        pairs[scan_id].update(tuple(edge) for edge in snapshot)
    current, before = pairs[scan.id], pairs[previous.id]
    added, removed = current - before, before - current
    result.update(status="available", added_count=len(added), removed_count=len(removed))
    if not include_details:
        return result
    package_ids = {uuid.UUID(pid) for edge in added | removed for pid in edge}
    packages = _package_rows(package_ids)

    def serialize(edges: set[tuple[str, ...]]) -> list[dict]:
        def endpoint(pid: str) -> dict:
            pkg = packages.get(uuid.UUID(pid))
            return {
                "package_id": pid,
                "package_name": pkg.name if pkg else "unknown",
                "package_version": (pkg.version or "") if pkg else "",
            }

        rows = [{"dependent": endpoint(source), "dependency": endpoint(target)} for source, target in edges]
        return sorted(rows, key=lambda row: (
            row["dependent"]["package_name"], row["dependent"]["package_version"],
            row["dependency"]["package_name"], row["dependency"]["package_version"],
            row["dependent"]["package_id"], row["dependency"]["package_id"],
        ))

    return {
        "status": "available",
        "added": serialize(added), "removed": serialize(removed),
        "added_count": len(added), "removed_count": len(removed),
    }


def _classify_package_changes(
    added_pkg_ids: set[uuid.UUID],
    removed_pkg_ids: set[uuid.UUID],
    pkg_lookup: Dict[uuid.UUID, Package],
) -> Tuple[set[uuid.UUID], set[uuid.UUID], List[Tuple[Package, Package]]]:
    """Classify package changes into truly-added, truly-removed, and upgraded.

    A package is "upgraded" when the same package name appears in both the
    added and removed sets with different versions.

    Returns (truly_added_ids, truly_removed_ids, upgraded_pairs) where
    upgraded_pairs is a list of (old_pkg, new_pkg) Package dicts.
    """
    added_by_name: Dict[str, List[Package]] = {}
    for pid in added_pkg_ids:
        pkg = pkg_lookup.get(pid)
        if pkg:
            added_by_name.setdefault(pkg.name or "unknown", []).append(pkg)

    removed_by_name: Dict[str, List[Package]] = {}
    for pid in removed_pkg_ids:
        pkg = pkg_lookup.get(pid)
        if pkg:
            removed_by_name.setdefault(pkg.name or "unknown", []).append(pkg)

    upgraded_pairs: List[Tuple[Package, Package]] = []
    matched_added_ids: set[uuid.UUID] = set()
    matched_removed_ids: set[uuid.UUID] = set()

    for name in set(added_by_name) & set(removed_by_name):
        new_pkgs = list(added_by_name[name])
        old_pkgs = list(removed_by_name[name])
        # Pair highest versions first so the closest predecessor matches
        new_pkgs.sort(key=lambda p: p.version or "", reverse=True)
        old_pkgs.sort(key=lambda p: p.version or "", reverse=True)
        for i in range(min(len(new_pkgs), len(old_pkgs))):
            upgraded_pairs.append((old_pkgs[i], new_pkgs[i]))
            matched_added_ids.add(new_pkgs[i].id)
            matched_removed_ids.add(old_pkgs[i].id)

    truly_added_ids = added_pkg_ids - matched_added_ids
    truly_removed_ids = removed_pkg_ids - matched_removed_ids
    return truly_added_ids, truly_removed_ids, upgraded_pairs


# ---------------------------------------------------------------------------
# Finding-change classification
# ---------------------------------------------------------------------------

def _classify_finding_changes(
    findings_added: List[ObsDict],
    findings_removed: List[ObsDict],
    upgraded_pairs: List[Tuple[Package, Package]],
) -> Tuple[List[ObsDict], List[ObsDict], List[UpgradedFinding], set[Tuple[str, str]]]:
    """Separate findings into truly-added, truly-removed, and upgraded.

    A finding is "upgraded" when the same vulnerability_id appears in both
    added and removed sets, and the package_id changed between an upgraded
    package pair.

    Args:
        findings_added: list of obs dicts (from _obs_to_dict) that were added
        findings_removed: list of obs dicts that were removed
        upgraded_pairs: list of (old_pkg, new_pkg) Package objects

    Returns (truly_added, truly_removed, upgraded_findings, upgraded_keys) where
    upgraded_findings is a list of dicts with vuln_id, pkg_name, old_version, new_version,
    and upgraded_keys is a set of (vuln_id, old_pkg_id_str) pairs that were matched.
    """
    # Build set of (old_pkg_id, new_pkg_id) from upgraded pairs
    upgraded_pkg_map = {}  # old_pkg_id -> new_pkg Package
    new_to_old_pkg = {}    # new_pkg_id -> old_pkg Package
    for old_pkg, new_pkg in upgraded_pairs:
        upgraded_pkg_map[str(old_pkg.id)] = new_pkg
        new_to_old_pkg[str(new_pkg.id)] = old_pkg

    # Index removed findings by (vuln_id, old_pkg_id) for matching
    removed_by_key: dict[tuple[str, str], list[ObsDict]] = {}
    for f in findings_removed:
        key = (f["vulnerability_id"], f["package_id"])
        removed_by_key.setdefault(key, []).append(f)

    upgraded_findings: List[UpgradedFinding] = []
    matched_added_ids = set()
    matched_removed_ids = set()
    matched_upgraded_keys: set[Tuple[str, str]] = set()  # (vuln_id, old_pkg_id_str)

    for f_added in findings_added:
        pkg_id = f_added["package_id"]
        vuln_id = f_added["vulnerability_id"]
        if pkg_id not in new_to_old_pkg:
            continue
        old_pkg = new_to_old_pkg[pkg_id]
        old_pkg_id_str = str(old_pkg.id)
        key = (vuln_id, old_pkg_id_str)
        candidates = removed_by_key.get(key, [])
        for f_removed in candidates:
            if f_removed["finding_id"] in matched_removed_ids:
                continue
            # Match found
            upgraded_findings.append({
                "vulnerability_id": vuln_id,
                "package_name": f_added["package_name"],
                "old_version": old_pkg.version or "",
                "new_version": f_added["package_version"],
            })
            matched_added_ids.add(f_added["finding_id"])
            matched_removed_ids.add(f_removed["finding_id"])
            matched_upgraded_keys.add(key)
            break

    truly_added = [f for f in findings_added if f["finding_id"] not in matched_added_ids]
    truly_removed = [f for f in findings_removed if f["finding_id"] not in matched_removed_ids]
    return truly_added, truly_removed, upgraded_findings, matched_upgraded_keys


# ---------------------------------------------------------------------------
# Scan ordering
# ---------------------------------------------------------------------------

def _prev_scan_map(scans: list[Scan]) -> Dict[uuid.UUID, Optional[Scan]]:
    """Return {scan.id: previous_scan_or_None} grouped by (variant, scan_type, scan_source), ordered by timestamp.

    Tool scans are further grouped by scan_source so that Grype scans only
    compare against previous Grype scans, NVD against NVD, etc.
    SBOM scans are only compared against previous SBOM scans.
    """
    by_key: Dict[Tuple[uuid.UUID, str, Optional[str]], List[Scan]] = {}
    for s in scans:
        stype = s.scan_type or "sbom"
        source = s.scan_source if stype == "tool" else None
        key = (s.variant_id, stype, source)
        by_key.setdefault(key, []).append(s)
    mapping: Dict[uuid.UUID, Optional[Scan]] = {}
    for group_scans in by_key.values():
        for i, s in enumerate(group_scans):
            mapping[s.id] = group_scans[i - 1] if i > 0 else None
    return mapping


# ---------------------------------------------------------------------------
# SBOM baseline helpers
# ---------------------------------------------------------------------------

def _sbom_scans_by_variant(scans: list[Scan]) -> Dict[uuid.UUID, List[Scan]]:
    """Return {variant_id: [sbom_scan, …]} ordered by timestamp ascending.

    Used to look up which SBOM scan was active at any point in time.
    """
    by_variant: Dict[uuid.UUID, List[Scan]] = {}
    for s in scans:
        if (s.scan_type or "sbom") != "sbom":
            continue
        by_variant.setdefault(s.variant_id, []).append(s)
    # Scans are already chronological, but preserve the UUID tie-breaker.
    for v in by_variant.values():
        v.sort(key=lambda s: (s.timestamp, s.id))
    return by_variant


def _sbom_active_at(sbom_list: List[Scan], timestamp: datetime) -> Optional[Scan]:
    """Return the most recent SBOM scan whose timestamp <= *timestamp*.

    *sbom_list* must be sorted ascending by timestamp.
    """
    result = None
    for s in sbom_list:
        if s.timestamp <= timestamp:
            result = s
        else:
            break
    return result


# ---------------------------------------------------------------------------
# Global result — contributing scans at a point in time
# ---------------------------------------------------------------------------

def _contributing_scans_at(scan: Scan, all_variant_scans: list[Scan]) -> Tuple[Optional[Scan], Dict[str, Scan]]:
    """Determine the scans that contribute to the global result at *scan*.

    Returns ``(sbom_scan_or_None, tool_scan_dict)`` where *tool_scan_dict*
    is ``{scan_source: Scan}`` — the latest tool scan per source at
    *scan.timestamp* (with *scan* itself replacing any earlier same-source).
    """
    scan_type = scan.scan_type or "sbom"
    is_tool = scan_type == "tool"

    sbom_scans = [
        s for s in all_variant_scans
        if (s.scan_type or "sbom") == "sbom"
    ]
    sbom_scans.sort(key=lambda s: (s.timestamp, s.id))

    if is_tool:
        sbom_scan = _sbom_active_at(sbom_scans, scan.timestamp)
    else:
        sbom_scan = scan  # the scan IS the SBOM

    # Latest tool scan per source at scan's timestamp
    latest_tool: Dict[str, Scan] = {}  # source -> Scan
    for s in all_variant_scans:
        if (s.scan_type or "sbom") != "tool":
            continue
        if s.timestamp > scan.timestamp:
            continue
        src = s.scan_source or ""
        prev = latest_tool.get(src)
        if prev is None or (s.timestamp, s.id) > (prev.timestamp, prev.id):
            latest_tool[src] = s
    # The current scan (if tool) replaces same-source
    if is_tool:
        latest_tool[scan.scan_source or ""] = scan

    return sbom_scan, latest_tool


def _observation_rows_by_scan(
    scan_ids: List[uuid.UUID],
) -> Dict[uuid.UUID, List[Tuple[uuid.UUID, uuid.UUID, str]]]:
    """Pre-fetch ``{scan_id: [(finding_id, package_id, vulnerability_id), …]}``.

    A single JOIN query over all scans so that the per-scan global-result
    helper can compute its finding/vuln sets in memory instead of issuing
    one query per contributing-scan set.
    """
    result: Dict[uuid.UUID, List[Tuple[uuid.UUID, uuid.UUID, str]]] = {}
    if not scan_ids:
        return result
    rows = db.session.execute(
        db.select(
            Observation.scan_id,
            Observation.finding_id,
            Finding.package_id,
            Finding.vulnerability_id,
        )
        .join(Finding, Finding.id == Observation.finding_id)
        .where(Observation.scan_id.in_(scan_ids))
    ).all()
    for sid, fid, pkg_id, vid in rows:
        result.setdefault(sid, []).append((fid, pkg_id, vid))
    return result


def _global_assessment_rows_by_scan(
    scan_ids: List[uuid.UUID],
) -> Dict[uuid.UUID, List[Tuple[uuid.UUID, uuid.UUID]]]:
    """Pre-fetch ``{scan_id: [(assessment_id, package_id), …]}`` for all scans.

    Mirrors the per-set query in :func:`_global_assessment_ids_for` but runs
    once for the whole scan list.  Custom (manually-created) and pending-AI
    assessments are excluded, matching the per-set query.
    """
    from ..models.assessment import Assessment
    from ..models.assessment_target import AssessmentTarget

    result: Dict[uuid.UUID, List[Tuple[uuid.UUID, uuid.UUID]]] = {}
    if not scan_ids:
        return result
    rows = db.session.execute(
        db.select(Assessment.id, Observation.scan_id, Finding.package_id)
        .select_from(Observation)
        .join(Finding, Finding.id == Observation.finding_id)
        .join(AssessmentTarget, AssessmentTarget.finding_id == Finding.id)
        .join(Assessment, Assessment.id == AssessmentTarget.assessment_id)
        .join(Scan, Scan.id == Observation.scan_id)
        .where(
            Observation.scan_id.in_(scan_ids),
            AssessmentTarget.variant_id == Scan.variant_id,
            db.or_(Assessment.origin.is_(None), Assessment.origin.notin_(("custom", "ai"))),
        )
    ).all()
    for aid, sid, pkg_id in rows:
        result.setdefault(sid, []).append((aid, pkg_id))
    return result


def _global_result_id_sets(
    sbom_scan: Optional[Scan],
    tool_scans: Dict[str, Scan],
    *,
    filter_tool_by_sbom_pkgs: bool = False,
    _cache: Optional[dict] = None,
    _obs_prefetch: Optional[Dict[uuid.UUID, list]] = None,
    _pkg_prefetch: Optional[Dict[uuid.UUID, set]] = None,
) -> Tuple[set[uuid.UUID], set[str], set[uuid.UUID]]:
    """Return ``(finding_ids, vuln_ids, package_ids)`` for a global result.

    *sbom_scan* is the SBOM scan (or ``None``), *tool_scans* is
    ``{source: Scan}`` — the contributing tool scans.

    Uses a single batch DB query with a JOIN so that vulnerability IDs
    are always accurate (no secondary lookup required).

    When *filter_tool_by_sbom_pkgs* is ``True``, tool-scan findings are
    only included if their package is present in the active SBOM.  This
    prevents cross-variant contamination when the Grype export includes
    packages from all variants, and also ensures that findings for
    packages removed between two SBOMs are correctly classified as
    "removed" rather than "unchanged".

    All call sites should pass ``True``; the default remains ``False``
    only for backward compatibility.
    """
    if sbom_scan is None:
        return set(), set(), set()

    contributing_ids = [sbom_scan.id] + [
        s.id for s in tool_scans.values()
    ]
    contributing_ids = list(dict.fromkeys(contributing_ids))

    cache_key = None
    if _cache is not None:
        cache_key = (frozenset(contributing_ids), filter_tool_by_sbom_pkgs)
        cached = _cache.get(cache_key)
        if cached is not None:
            return cached

    sbom_pkg_ids = _packages_by_scan_ids([sbom_scan.id]).get(
        sbom_scan.id, set()
    ) if _pkg_prefetch is None else _pkg_prefetch.get(sbom_scan.id, set())

    if filter_tool_by_sbom_pkgs:
        tool_scan_ids: set[uuid.UUID] = {s.id for s in tool_scans.values()}
    else:
        tool_scan_ids = set()  # empty → no filtering

    global_fids: set[uuid.UUID] = set()
    global_vids: set[str] = set()

    if _obs_prefetch is not None:
        for sid in contributing_ids:
            for fid, pkg_id, vid in _obs_prefetch.get(sid, ()):
                if sid in tool_scan_ids and pkg_id not in sbom_pkg_ids:
                    continue
                global_fids.add(fid)
                global_vids.add(vid)
    else:
        finding_rows = db.session.execute(
            db.select(
                Observation.scan_id,
                Observation.finding_id,
                Finding.package_id,
                Finding.vulnerability_id,
            )
            .join(Finding, Finding.id == Observation.finding_id)
            .where(Observation.scan_id.in_(contributing_ids))
        ).all()
        for sid, fid, pkg_id, vid in finding_rows:
            # When filtering is enabled, skip tool-scan findings whose
            # package is not in the active SBOM.
            if sid in tool_scan_ids and pkg_id not in sbom_pkg_ids:
                continue
            global_fids.add(fid)
            global_vids.add(vid)

    result = (global_fids, global_vids, sbom_pkg_ids)
    if _cache is not None:
        _cache[cache_key] = result
    return result


def _global_assessment_ids_for(
    sbom_scan: Optional[Scan],
    latest_tool: Dict[str, Scan],
    _cache: Optional[dict] = None,
    _obs_prefetch: Optional[Dict[uuid.UUID, list]] = None,
    _pkg_prefetch: Optional[Dict[uuid.UUID, set]] = None,
) -> set[uuid.UUID]:
    """Return the set of unique Assessment IDs visible in the global result.

    Applies the same SBOM-package filter as ``_global_result_id_sets``:
    tool-scan assessments are only included if their finding's package
    is present in the active SBOM.
    """
    from ..models.assessment import Assessment
    from ..models.assessment_target import AssessmentTarget

    contributing_ids = [sbom_scan.id] if sbom_scan else []
    contributing_ids += [s.id for s in latest_tool.values()]
    contributing_ids = list(dict.fromkeys(contributing_ids))
    if not contributing_ids:
        return set()

    cache_key = None
    if _cache is not None:
        cache_key = frozenset(contributing_ids)
        cached = _cache.get(cache_key)
        if cached is not None:
            return cached

    tool_scan_ids: set[uuid.UUID] = {s.id for s in latest_tool.values()}
    if _pkg_prefetch is not None:
        sbom_pkg_ids = _pkg_prefetch.get(sbom_scan.id, set()) if sbom_scan else set()
    else:
        sbom_pkg_ids = _packages_by_scan_ids([sbom_scan.id]).get(
            sbom_scan.id, set()
        ) if sbom_scan else set()

    result: set[uuid.UUID] = set()
    if _obs_prefetch is not None:
        for sid in contributing_ids:
            for aid, pkg_id in _obs_prefetch.get(sid, ()):
                if sid in tool_scan_ids and pkg_id not in sbom_pkg_ids:
                    continue
                result.add(aid)
    else:
        rows = db.session.execute(
            db.select(Assessment.id, Observation.scan_id, Finding.package_id)
            .select_from(Observation)
            .join(Finding, Finding.id == Observation.finding_id)
            .join(AssessmentTarget, AssessmentTarget.finding_id == Finding.id)
            .join(Assessment, Assessment.id == AssessmentTarget.assessment_id)
            .join(Scan, Scan.id == Observation.scan_id)
            .where(
                Observation.scan_id.in_(contributing_ids),
                AssessmentTarget.variant_id == Scan.variant_id,
                db.or_(Assessment.origin.is_(None), Assessment.origin.notin_(("custom", "ai"))),
            )
        ).all()
        for aid, sid, pkg_id in rows:
            # Skip tool-scan assessments whose finding's package is not in SBOM
            if sid in tool_scan_ids and pkg_id not in sbom_pkg_ids:
                continue
            result.add(aid)
    if _cache is not None:
        _cache[cache_key] = result
    return result


def _global_assessment_count(
    scan: Scan,
    all_variant_scans: list[Scan],
) -> int:
    """Count unique assessments visible in the global result at *scan*."""
    sbom_scan, latest_tool = _contributing_scans_at(scan, all_variant_scans)
    return len(_global_assessment_ids_for(sbom_scan, latest_tool))


def _contributing_scans_before(
    scan: Scan,
    all_variant_scans: list[Scan],
) -> Tuple[Optional[Scan], Dict[str, Scan]]:
    """Like ``_contributing_scans_at`` but for the state **before** *scan*.

    For a tool scan this means: same SBOM, same other-source tool scans,
    but the *previous* same-source tool scan (if any) instead of *scan*.
    """
    scan_type = scan.scan_type or "sbom"
    is_tool = scan_type == "tool"

    sbom_scans = [
        s for s in all_variant_scans
        if (s.scan_type or "sbom") == "sbom"
    ]
    sbom_scans.sort(key=lambda s: s.timestamp)

    if is_tool:
        sbom_scan = _sbom_active_at(sbom_scans, scan.timestamp)
    else:
        sbom_scan = scan

    # Latest tool scan per source, *excluding* the current scan.
    latest_tool: Dict[str, Scan] = {}
    for s in all_variant_scans:
        if (s.scan_type or "sbom") != "tool":
            continue
        if s.id == scan.id:
            continue
        if s.timestamp > scan.timestamp:
            continue
        src = s.scan_source or ""
        prev = latest_tool.get(src)
        if prev is None or s.timestamp > prev.timestamp:
            latest_tool[src] = s

    return sbom_scan, latest_tool


def _global_result_full(
    scan: Scan,
    all_variant_scans: list[Scan],
) -> dict:
    """Compute the full global result (packages, findings, vulns with
    sources) for the Scan Result detail modal.

    Returns a dict ready for ``jsonify()``.
    """
    sbom_scan, latest_tool = _contributing_scans_at(scan, all_variant_scans)
    if sbom_scan is None:
        return {
            "scan_id": str(scan.id),
            "scan_type": scan.scan_type or "sbom",
            "packages": [], "findings": [], "vulnerabilities": [], "assessments": [],
            "package_count": 0, "finding_count": 0, "vuln_count": 0, "assessment_count": 0,
        }

    contributing_ids = [sbom_scan.id] + [
        s.id for s in latest_tool.values()
    ]
    contributing_ids = list(dict.fromkeys(contributing_ids))

    # IDs of tool scans — used to filter out findings for packages not
    # present in this variant's SBOM (prevents cross-variant leaks when
    # the Grype export includes packages from all variants).
    tool_scan_ids: set[uuid.UUID] = {s.id for s in latest_tool.values()}

    # --- Packages (from SBOM only) ---
    pkg_rows = db.session.execute(
        db.select(
            Package.id, Package.name, Package.version, Package.supplier,
            SBOMDocument.source_name, SBOMDocument.format,
        )
        .join(SBOMPackage, SBOMPackage.package_id == Package.id)
        .join(SBOMDocument, SBOMDocument.id == SBOMPackage.sbom_document_id)
        .where(SBOMDocument.scan_id == sbom_scan.id)
    ).all()
    pkg_map: dict = {}
    sbom_pkg_ids: set[uuid.UUID] = set()
    for pid, pname, pversion, psupplier, src_name, src_fmt in pkg_rows:
        sbom_pkg_ids.add(pid)
        source_label = f"{src_name} ({src_fmt})" if src_fmt else src_name
        if pid not in pkg_map:
            pkg_map[pid] = {
                "package_id": str(pid),
                "package_name": pname or "unknown",
                "package_version": pversion or "",
                "package_supplier": psupplier or "",
                "sources": [source_label],
            }
        else:
            if source_label not in pkg_map[pid]["sources"]:
                pkg_map[pid]["sources"].append(source_label)
    packages = sorted(
        pkg_map.values(),
        key=lambda p: (p["package_name"], p["package_version"]),
    )

    scan_source_labels: dict = {}
    for tool_scan in latest_tool.values():
        scan_source_labels[tool_scan.id] = _TOOL_SOURCE_LABELS.get(
            tool_scan.scan_source or "", "Vulnerability Scan"
        )
    # --- Findings & vulns (batch query) ---
    obs_rows = db.session.execute(
        db.select(
            Observation.scan_id, Observation.finding_id,
            Finding.package_id, Finding.vulnerability_id,
            Package.name, Package.version, Package.supplier,
        )
        .join(Finding, Finding.id == Observation.finding_id)
        .join(Package, Package.id == Finding.package_id)
        .where(Observation.scan_id.in_(contributing_ids))
    ).all()

    finding_map: dict = {}
    vuln_set: Dict[str, set[str]] = {}
    for sid, fid, pkg_id, vid, pname, pversion, psupplier in obs_rows:
        # Skip tool-scan findings whose package is not in the SBOM
        if sid in tool_scan_ids and pkg_id not in sbom_pkg_ids:
            continue
        # A scan can contain thousands of documents. Repeating every document
        # on every finding makes the payload grow as findings * documents.
        sources = (
            pkg_map.get(pkg_id, {}).get("sources", ["SBOM Scan"])
            if sid == sbom_scan.id else [scan_source_labels.get(sid, "Unknown")]
        )
        if fid not in finding_map:
            finding_map[fid] = {
                "finding_id": str(fid),
                "package_name": pname or "unknown",
                "package_version": pversion or "",
                "package_supplier": psupplier or "",
                "package_id": str(pkg_id),
                "vulnerability_id": vid,
                "sources": list(sources),
            }
        else:
            for source_label in sources:
                if source_label not in finding_map[fid]["sources"]:
                    finding_map[fid]["sources"].append(source_label)
        vuln_set.setdefault(vid, set()).update(sources)

    findings = sorted(
        finding_map.values(),
        key=lambda f: (f["vulnerability_id"], f["package_name"]),
    )
    vulnerabilities = [
        {"vulnerability_id": vid, "sources": sorted(srcs)}
        for vid, srcs in sorted(vuln_set.items())
    ]

    # --- Assessments for active findings in this variant ---
    # Use the same proven JOIN pattern as _assessment_rows_for_scans
    # (Observation → Finding → Assessment + Scan for variant match).
    # Only include assessments whose timestamp is BEFORE the next scan
    # for this variant — this ensures the global result is a true snapshot
    # of the state at the time of this scan, excluding assessments added
    # by later scans.
    from ..models.assessment import Assessment
    from ..models.assessment_target import AssessmentTarget

    # Compute the next scan's timestamp for the same variant (upper bound)
    next_scan_ts = None
    for s in sorted(all_variant_scans, key=lambda s: s.timestamp):
        if s.timestamp > scan.timestamp:
            next_scan_ts = s.timestamp
            break

    assessments_by_id: dict[uuid.UUID, dict] = {}
    assess_q = (
        db.select(
            Assessment.id,
            Finding.vulnerability_id,
            Assessment.status,
            Assessment.simplified_status,
            Assessment.justification,
            Assessment.impact_statement,
            Assessment.status_notes,
            Observation.scan_id,
            Finding.package_id,
        )
        .select_from(Observation)
        .join(Finding, Finding.id == Observation.finding_id)
        .join(AssessmentTarget, AssessmentTarget.finding_id == Finding.id)
        .join(Assessment, Assessment.id == AssessmentTarget.assessment_id)
        .join(Scan, Scan.id == Observation.scan_id)
        .where(
            Observation.scan_id.in_(contributing_ids),
            AssessmentTarget.variant_id == Scan.variant_id,
            db.or_(Assessment.origin.is_(None), Assessment.origin.notin_(("custom", "ai"))),
        )
    )
    if next_scan_ts is not None:
        assess_q = assess_q.where(
            db.or_(Assessment.timestamp.is_(None), Assessment.timestamp < next_scan_ts)
        )
    assess_rows = db.session.execute(assess_q).all()

    for aid, vid, status, simp_status, justification, impact, notes, sid, pkg_id in assess_rows:
        # Skip tool-scan assessments whose finding's package is not in SBOM
        if sid in tool_scan_ids and pkg_id not in sbom_pkg_ids:
            continue
        package = pkg_map.get(pkg_id, {})
        target = {
            "package_name": package.get("package_name", ""),
            "package_version": package.get("package_version", ""),
            "package_supplier": package.get("package_supplier", ""),
        }
        assessment = assessments_by_id.setdefault(aid, {
            "vulnerability_id": vid,
            "status": status or "under_investigation",
            "simplified_status": simp_status or "Pending Assessment",
            "justification": justification or "",
            "impact_statement": impact or "",
            "status_notes": notes or "",
            # Keep scalar package fields for backward-compatible consumers.
            **target,
            "targets": [],
        })
        if target not in assessment["targets"]:
            assessment["targets"].append(target)

    assessments = list(assessments_by_id.values())
    for assessment in assessments:
        assessment["targets"].sort(key=lambda target: (
            target["package_name"], target["package_version"],
            target["package_supplier"],
        ))
    assessments.sort(key=lambda a: a["vulnerability_id"])

    return {
        "scan_id": str(scan.id),
        "scan_type": scan.scan_type or "sbom",
        "packages": packages,
        "findings": findings,
        "vulnerabilities": vulnerabilities,
        "assessments": assessments,
        "package_count": len(packages),
        "finding_count": len(findings),
        "vuln_count": len(vulnerabilities),
        "assessment_count": len(assessments),
    }


# ---------------------------------------------------------------------------
# List-view serialisation with diff badges
# ---------------------------------------------------------------------------

# In-memory cache of the (expensive) serialised scan-history list, keyed by
# request scope ("all", "project:<id>", "variant:<id>").
_LIST_CACHE_LOCK = threading.Lock()
_LIST_CACHE: Dict[str, Tuple[frozenset, List[dict]]] = {}


def _scan_list_fingerprint(
    scans: list[Scan], observation_counts: Optional[Dict[uuid.UUID, int]] = None,
    dependency_counts: Optional[Dict[uuid.UUID, int]] = None,
) -> frozenset:
    """Capture metadata, observations and completed dependency snapshots."""
    observation_counts = observation_counts or {}
    dependency_counts = dependency_counts or {}
    return frozenset(
        (s.id, s.description, s.timestamp, observation_counts.get(s.id, 0),
         dependency_counts.get(s.id, 0)) for s in scans
    )


def serialize_list_with_diff_cached(scope_key: str, scans: list[Scan]) -> List[dict]:
    """Return the serialised scan-history list for *scans*, cached per *scope_key*.

    The heavy diff computation runs once and its result is reused for later
    requests until scan metadata, observation counts or completed dependency
    snapshot counts change, including when a separate CLI process commits
    results to an already-persisted scan.
    """
    observation_counts: Dict[uuid.UUID, int] = {scan_id: count for scan_id, count in db.session.execute(
        db.select(Observation.scan_id, db.func.count(Observation.id))
        .where(Observation.scan_id.in_([s.id for s in scans]))
        .group_by(Observation.scan_id)
    ).all()} if scans else {}
    dependency_counts: Dict[uuid.UUID, int] = {scan_id: count for scan_id, count in db.session.execute(
        db.select(SBOMDocument.scan_id, db.func.count(SBOMDocument.id))
        .where(
            SBOMDocument.scan_id.in_([s.id for s in scans]),
            SBOMDocument.dependencies_recorded.is_(True),
            SBOMDocument.dependency_snapshot.is_not(None),
        )
        .group_by(SBOMDocument.scan_id)
    ).all()} if scans else {}
    fingerprint = _scan_list_fingerprint(scans, observation_counts, dependency_counts)
    with _LIST_CACHE_LOCK:
        entry = _LIST_CACHE.get(scope_key)
        if entry is not None and entry[0] == fingerprint:
            return entry[1]
    payload = _serialize_list_with_diff(scans)
    with _LIST_CACHE_LOCK:
        _LIST_CACHE[scope_key] = (fingerprint, payload)
    return payload


def invalidate_scan_list_cache() -> None:
    """Drop every cached scan-history list.

    The cache fingerprint tracks scan metadata and observation counts,
    so it does NOT notice changes to the per-scan assessment counts shown in the
    list view.  Those counts include automated (non-custom) assessments, so when
    a non-custom assessment is edited or deleted its scan's counts change while
    the fingerprint stays the same.  Callers must invalidate the cache in that
    case.  Custom (manually-created) assessments are excluded from the view and
    therefore never require invalidation.
    """
    with _LIST_CACHE_LOCK:
        _LIST_CACHE.clear()


def _serialize_list_with_diff(scans: list[Scan]) -> list[dict]:
    if not scans:
        return []

    scan_ids = [s.id for s in scans]
    # One combined observation query supplies per-scan findings, vulns and the
    # (finding, package, vuln) rows consumed by the global-result helper below,
    # replacing three separate Observation scans.
    _obs_prefetch = _observation_rows_by_scan(scan_ids)
    findings_map: Dict[uuid.UUID, set[uuid.UUID]] = {
        sid: {r[0] for r in rows} for sid, rows in _obs_prefetch.items()
    }
    vulns_map: Dict[uuid.UUID, set[str]] = {
        sid: {r[2] for r in rows} for sid, rows in _obs_prefetch.items()
    }
    packages_map = _packages_by_scan_ids(scan_ids)
    # Assessment rows (per scan) for the global-assessment helper.
    _assess_prefetch = _global_assessment_rows_by_scan(scan_ids)
    prev_map = _prev_scan_map(scans)
    variant_map = _variant_info(list({s.variant_id for s in scans}))
    assessments_map = _assessments_by_scan(scans)

    # For tool scans: determine the SBOM baseline that was active at the
    # time of each tool scan.  This ensures that historical tool scan
    # entries show the "newly detected" counts as they were at scan time,
    # not re-calculated against a later SBOM import.
    _sbom_scans_by_variant(scans)  # pre-warm; used internally by helpers
    # We may need findings/vulns for SBOM scans that aren't already in our maps
    # (they already are because all scans in the list are fetched).

    # First pass: compute package diffs and collect all finding IDs that need
    # package-level info for upgrade classification.
    scan_data: List[dict] = []
    all_fids_needing_lookup: set[uuid.UUID] = set()
    all_pkg_ids_needing_lookup: set[uuid.UUID] = set()

    for scan in scans:
        curr_f = findings_map.get(scan.id, set())
        curr_p = packages_map.get(scan.id, set())
        curr_v = vulns_map.get(scan.id, set())
        prev = prev_map.get(scan.id)
        is_tool_scan = (scan.scan_type or "sbom") == "tool"

        entry: dict = {
            "scan": scan,
            "curr_f": curr_f, "curr_p": curr_p, "curr_v": curr_v,
            "prev": prev,
            "upgraded_pairs": [],
            "raw_added_f": set(), "raw_removed_f": set(),
        }

        # Skip package-level diff for tool scans (e.g. Grype) since they only
        # report the subset of packages that have vulnerabilities.
        if prev is not None and not is_tool_scan:
            prev_p = packages_map.get(prev.id, set())
            raw_added_p = curr_p - prev_p
            raw_removed_p = prev_p - curr_p
            if raw_added_p or raw_removed_p:
                entry["_raw_added_p"] = raw_added_p
                entry["_raw_removed_p"] = raw_removed_p
                all_pkg_ids_needing_lookup |= raw_added_p | raw_removed_p

        scan_data.append(entry)

    # Single batch query: package_id -> Package for all changed packages
    all_pkg_lookup = _package_rows(all_pkg_ids_needing_lookup)

    # Second mini-pass: classify packages and collect finding IDs
    for entry in scan_data:
        raw_added_p = entry.pop("_raw_added_p", None)
        if raw_added_p is None:
            continue
        raw_removed_p = entry.pop("_raw_removed_p", set())
        truly_added, truly_removed, upgraded = _classify_package_changes(
            raw_added_p, raw_removed_p, all_pkg_lookup
        )
        entry["truly_added_p"] = len(truly_added)
        entry["truly_removed_p"] = len(truly_removed)
        entry["truly_removed_ids"] = truly_removed
        entry["upgraded_pairs"] = upgraded

        if upgraded:
            scan = entry["scan"]
            prev = entry["prev"]
            if prev is None:
                continue
            curr_f = entry["curr_f"]
            prev_f = findings_map.get(prev.id, set())
            raw_added_f = curr_f - prev_f
            raw_removed_f = prev_f - curr_f
            entry["raw_added_f"] = raw_added_f
            entry["raw_removed_f"] = raw_removed_f
            all_fids_needing_lookup |= raw_added_f | raw_removed_f

    # Single batch query: finding_id -> (package_id, vulnerability_id)
    # Include all tool-scan finding IDs so we can check which ones belong
    # to removed packages when computing SBOM diff counts.
    tool_scan_fids: set[uuid.UUID] = set()
    for scan in scans:
        if (scan.scan_type or "sbom") == "tool":
            tool_scan_fids |= findings_map.get(scan.id, set())
    all_fids_needing_lookup |= tool_scan_fids

    fid_to_info: Dict[uuid.UUID, Tuple[uuid.UUID, str]] = {}
    if all_fids_needing_lookup:
        rows = db.session.execute(
            db.select(Finding.id, Finding.package_id, Finding.vulnerability_id)
            .where(Finding.id.in_(all_fids_needing_lookup))
        ).all()
        fid_to_info = {r[0]: (r[1], r[2]) for r in rows}

    # Pre-build per-variant scan lists so that contributing-scan helpers
    # only see scans from the same variant (avoids cross-variant leaks).
    _scans_by_variant: Dict[uuid.UUID, List[Scan]] = {}  # variant_id -> [Scan, …]
    for s in scans:
        _scans_by_variant.setdefault(s.variant_id, []).append(s)

    # Second pass: build result dicts
    # Track latest tool-scan findings/vulns per (variant, source) as we
    # iterate in chronological order so we can compute the "global" result
    # (SBOM ∪ all latest sources) at each point in time.
    # Also track the SBOM baseline that was active at each tool scan's
    # timestamp so historical counts stay stable.
    running_src_findings: Dict[Tuple[uuid.UUID, Optional[str]], set[uuid.UUID]] = {}  # (variant_id, source) -> set
    # Request-scoped memoization: consecutive scans share the same
    # contributing-scan sets, so cache the expensive global-result and
    # assessment JOIN queries keyed on the contributing scan-id set.
    _grs_cache: Dict = {}
    _assess_cache: Dict = {}
    # scan_id -> (tool scans before it, SBOM and tool scans at it)
    tool_contexts: Dict[uuid.UUID, Tuple[Dict[str, Scan], Optional[Scan], Dict[str, Scan]]] = {}
    result = []
    for entry in scan_data:
        scan = entry["scan"]
        base = ScanController.serialize(scan)
        variant_name, project_name = variant_map.get(scan.variant_id, (None, None))
        base["variant_name"] = variant_name
        base["project_name"] = project_name
        curr_f = entry["curr_f"]
        curr_v = entry["curr_v"]
        prev = entry["prev"]

        base["finding_count"] = len(curr_f)
        base["package_count"] = len(entry["curr_p"])
        base["vuln_count"] = len(curr_v)
        dependency_changes = _dependency_changes(scan, prev, include_details=False)
        base["dependencies_added"] = dependency_changes["added_count"]
        base["dependencies_removed"] = dependency_changes["removed_count"]

        # Assessment counts
        assess_info = assessments_map.get(scan.id, {"total": 0, "added": 0, "unchanged": 0, "removed": 0})
        base["assessment_count"] = assess_info["total"]
        base["assessments_added"] = assess_info["added"]
        base["assessments_unchanged"] = assess_info["unchanged"]
        base["assessments_removed"] = assess_info["removed"]

        is_tool_scan = (scan.scan_type or "sbom") == "tool"

        if is_tool_scan:
            # ---- Tool scan: diff against the GLOBAL state ----
            # Compute the global result BEFORE and AFTER this scan using
            # shared helpers that do a proper DB-level JOIN, so vuln/
            # finding counts are always accurate.
            variant_scans = _scans_by_variant.get(scan.variant_id, [])
            sbom_before, tools_before = _contributing_scans_before(scan, variant_scans)
            sbom_after, tools_after = _contributing_scans_at(scan, variant_scans)

            before_fids, before_vids, _ = _global_result_id_sets(
                sbom_before, tools_before,
                filter_tool_by_sbom_pkgs=True, _cache=_grs_cache,
                _obs_prefetch=_obs_prefetch, _pkg_prefetch=packages_map)
            after_fids, after_vids, after_pkg_ids = _global_result_id_sets(
                sbom_after, tools_after,
                filter_tool_by_sbom_pkgs=True, _cache=_grs_cache,
                _obs_prefetch=_obs_prefetch, _pkg_prefetch=packages_map)

            # Update running tracker (still needed by the SBOM branch)
            src_key = (scan.variant_id, scan.scan_source)
            running_src_findings[src_key] = curr_f

            base["is_first"] = (prev is None)
            base["packages_added"] = 0
            base["packages_removed"] = 0
            base["packages_upgraded"] = 0
            base["packages_unchanged"] = 0
            base["findings_upgraded"] = 0
            base["findings_unchanged"] = 0
            base["findings_added"] = len(after_fids - before_fids)
            base["findings_removed"] = len(before_fids - after_fids)
            base["vulns_added"] = len(after_vids - before_vids)
            base["vulns_removed"] = len(before_vids - after_vids)
            base["vulns_unchanged"] = 0

            # "Newly detected" ≡ net additions to the global result so
            # that  prev Scan Result + newly_detected == Scan Result.
            base["newly_detected_vulns"] = len(after_vids - before_vids)
            base["newly_detected_findings"] = len(after_fids - before_fids)

            # Assessments: before/after global sets
            before_assess = _global_assessment_ids_for(
                sbom_before, tools_before, _cache=_assess_cache,
                _obs_prefetch=_assess_prefetch, _pkg_prefetch=packages_map)
            after_assess = _global_assessment_ids_for(
                sbom_after, tools_after, _cache=_assess_cache,
                _obs_prefetch=_assess_prefetch, _pkg_prefetch=packages_map)
            base["newly_detected_assessments"] = len(after_assess - before_assess)
            tool_contexts[scan.id] = (tools_before, sbom_after, tools_after)

            # Branch result = SBOM ∪ THIS tool scan only (one source)
            branch_fids, branch_vids, branch_pkg_ids = _global_result_id_sets(
                sbom_after, {scan.scan_source or "": scan},
                filter_tool_by_sbom_pkgs=True, _cache=_grs_cache,
                _obs_prefetch=_obs_prefetch, _pkg_prefetch=packages_map)
            base["branch_finding_count"] = len(branch_fids)
            base["branch_vuln_count"] = len(branch_vids)
            base["branch_package_count"] = len(branch_pkg_ids)

            # Global result = SBOM ∪ ALL tool sources (same helper)
            base["global_finding_count"] = len(after_fids)
            base["global_vuln_count"] = len(after_vids)
            base["global_package_count"] = len(after_pkg_ids)
            base["global_assessment_count"] = len(after_assess)

            base["formats"] = []
        elif prev is None:
            base["is_first"] = True
            base["findings_added"] = None
            base["findings_removed"] = None
            base["findings_upgraded"] = None
            base["findings_unchanged"] = None
            base["packages_added"] = None
            base["packages_removed"] = None
            base["packages_upgraded"] = None
            base["packages_unchanged"] = None
            base["vulns_added"] = None
            base["vulns_removed"] = None
            base["vulns_unchanged"] = None
        else:
            base["is_first"] = False

            upgraded_pairs = entry["upgraded_pairs"]
            prev_pkgs = packages_map.get(prev.id, set())
            base["packages_added"] = entry.get("truly_added_p", len(entry["curr_p"] - prev_pkgs))
            base["packages_removed"] = entry.get("truly_removed_p", len(prev_pkgs - entry["curr_p"]))
            base["packages_upgraded"] = len(upgraded_pairs)

            # --- Compute scan-result sets via the shared helper ---
            # Enable SBOM-package filtering so that tool findings for
            # packages removed between the two SBOMs are correctly
            # classified as "removed" rather than "unchanged".
            variant_scans = _scans_by_variant.get(scan.variant_id, [])
            _, latest_tool = _contributing_scans_at(scan, variant_scans)
            curr_scan_result_f, curr_scan_result_v, _ = (
                _global_result_id_sets(
                    scan, latest_tool,
                    filter_tool_by_sbom_pkgs=True, _cache=_grs_cache,
                    _obs_prefetch=_obs_prefetch, _pkg_prefetch=packages_map))
            prev_sr_f, prev_sr_v, _ = (
                _global_result_id_sets(
                    prev, latest_tool,
                    filter_tool_by_sbom_pkgs=True, _cache=_grs_cache,
                    _obs_prefetch=_obs_prefetch, _pkg_prefetch=packages_map))

            # --- Classify findings using scan result diffs ---
            # new + upgraded + unchanged = current scan result
            # removed + upgraded + unchanged = previous scan result
            sr_new_f = curr_scan_result_f - prev_sr_f
            sr_gone_f = prev_sr_f - curr_scan_result_f
            sr_unchanged_f = prev_sr_f & curr_scan_result_f

            upgraded_old_ids_set: set[uuid.UUID] = {old_pkg.id for old_pkg, _ in upgraded_pairs}
            upgraded_new_ids_set: set[uuid.UUID] = {new_pkg.id for _, new_pkg in upgraded_pairs}

            # Group gone findings on upgraded-old packages by vuln
            _rem_by_vuln: Dict[str, List[uuid.UUID]] = {}
            for fid in sr_gone_f:
                info = fid_to_info.get(fid)
                if info and info[0] in upgraded_old_ids_set:
                    _rem_by_vuln.setdefault(info[1], []).append(fid)
            # Match new findings on upgraded-new packages 1:1
            sr_upgraded_count = 0
            for fid in sr_new_f:
                info = fid_to_info.get(fid)
                if info and info[0] in upgraded_new_ids_set:
                    candidates = _rem_by_vuln.get(info[1], [])
                    if candidates:
                        candidates.pop(0)
                        sr_upgraded_count += 1

            base["findings_added"] = len(sr_new_f) - sr_upgraded_count
            base["findings_removed"] = len(sr_gone_f) - sr_upgraded_count
            base["findings_upgraded"] = sr_upgraded_count
            base["findings_unchanged"] = len(sr_unchanged_f)

            # --- vulns: all from scan result ---
            base["vulns_added"] = len(curr_scan_result_v - prev_sr_v)
            base["vulns_removed"] = len(prev_sr_v - curr_scan_result_v)
            base["vulns_unchanged"] = len(prev_sr_v & curr_scan_result_v)

            # Unchanged packages = intersection minus upgraded (old+new) IDs
            unchanged_pkg_ids = entry["curr_p"] & prev_pkgs
            for old_pkg, new_pkg in upgraded_pairs:
                unchanged_pkg_ids.discard(old_pkg.id)
                unchanged_pkg_ids.discard(new_pkg.id)
            base["packages_unchanged"] = len(unchanged_pkg_ids)

        # ---- Non-tool (SBOM) scans: set tool-only fields to None ----
        if not is_tool_scan:
            base["newly_detected_findings"] = None
            base["newly_detected_vulns"] = None
            base["newly_detected_assessments"] = None
            base["branch_finding_count"] = None
            base["branch_vuln_count"] = None
            base["branch_package_count"] = None

            # Scan Result — shared helper (SBOM ∪ filtered tool findings)
            has_tool_scans = any(
                vid == scan.variant_id for (vid, _src) in running_src_findings
            )
            if has_tool_scans:
                variant_scans = _scans_by_variant.get(scan.variant_id, [])
                sbom_scan, latest_tool = _contributing_scans_at(scan, variant_scans)
                fids, vids, pkg_ids = _global_result_id_sets(
                    sbom_scan, latest_tool, filter_tool_by_sbom_pkgs=True)
                g_f, g_v, g_p = len(fids), len(vids), len(pkg_ids)
                base["global_finding_count"] = g_f
                base["global_vuln_count"] = g_v
                base["global_package_count"] = g_p
                global_assess = _global_assessment_count(scan, variant_scans)
                base["global_assessment_count"] = global_assess
                # Tool-scan contributions that already existed are added to
                # "unchanged" only — "detected" stays at what the SBOM found.
                if global_assess > base["assessment_count"]:
                    base["assessments_unchanged"] += global_assess - base["assessment_count"]
            else:
                base["global_finding_count"] = None
                base["global_vuln_count"] = None
                base["global_package_count"] = None
                base["global_assessment_count"] = None

            doc_formats = set()
            for doc in (scan.sbom_documents or []):
                if doc.format:
                    doc_formats.add(doc.format)
            base["formats"] = sorted(doc_formats)
        result.append(base)
    _attach_run_summaries(
        result, scans, tool_contexts, _obs_prefetch, _assess_prefetch,
        packages_map, _grs_cache, _assess_cache,
    )
    return result


def _attach_run_summaries(
    result: List[dict],
    scans: list[Scan],
    tool_contexts: Dict[uuid.UUID, Tuple[Dict[str, Scan], Optional[Scan], Dict[str, Scan]]],
    observation_rows: Dict[uuid.UUID, List[Tuple[uuid.UUID, uuid.UUID, str]]],
    assessment_rows: Dict[uuid.UUID, List[Tuple[uuid.UUID, uuid.UUID]]],
    packages_map: Dict[uuid.UUID, set[uuid.UUID]],
    grs_cache: Dict,
    assess_cache: Dict,
) -> None:
    """Set ``run`` on every tool scan sharing its run with another scan of its variant.

    Every figure uses the SBOM active at the run's last step, like the latest
    scan result: totals only count findings on that SBOM's packages, and
    "newly detected" compares the tool scans after the run with those before
    it on that same SBOM, so an SBOM import landing between two steps is not
    credited to the scanners. A vulnerability reported by several scanners
    is counted once.
    """
    groups: Dict[Tuple[str, uuid.UUID], List[Scan]] = {}
    for scan in scans:
        if scan.run_id and scan.id in tool_contexts:
            groups.setdefault((scan.run_id, scan.variant_id), []).append(scan)

    summaries: Dict[str, dict] = {}
    for (run_id, _variant_id), members in groups.items():
        if len(members) < 2:
            continue
        tools_before = tool_contexts[members[0].id][0]
        _, sbom, tools_after = tool_contexts[members[-1].id]
        sbom_pkg_ids = packages_map.get(sbom.id, set()) if sbom else set()

        before_f, before_v, _ = _global_result_id_sets(
            sbom, tools_before, filter_tool_by_sbom_pkgs=True, _cache=grs_cache,
            _obs_prefetch=observation_rows, _pkg_prefetch=packages_map)
        after_f, after_v, _ = _global_result_id_sets(
            sbom, tools_after, filter_tool_by_sbom_pkgs=True, _cache=grs_cache,
            _obs_prefetch=observation_rows, _pkg_prefetch=packages_map)
        before_a = _global_assessment_ids_for(
            sbom, tools_before, _cache=assess_cache,
            _obs_prefetch=assessment_rows, _pkg_prefetch=packages_map)
        after_a = _global_assessment_ids_for(
            sbom, tools_after, _cache=assess_cache,
            _obs_prefetch=assessment_rows, _pkg_prefetch=packages_map)

        run_findings = {
            (fid, vid)
            for member in members
            for fid, pkg_id, vid in observation_rows.get(member.id, ())
            if pkg_id in sbom_pkg_ids
        }
        run_assessments = {
            aid
            for member in members
            for aid, pkg_id in assessment_rows.get(member.id, ())
            if pkg_id in sbom_pkg_ids
        }
        summary = {
            "id": run_id,
            "scan_ids": [str(member.id) for member in members],
            "sources": [member.scan_source for member in members],
            "vuln_count": len({vid for _, vid in run_findings}),
            "finding_count": len({fid for fid, _ in run_findings}),
            "assessment_count": len(run_assessments),
            "newly_detected_vulns": len(after_v - before_v),
            "newly_detected_findings": len(after_f - before_f),
            "newly_detected_assessments": len(after_a - before_a),
        }
        for member in members:
            summaries[str(member.id)] = summary

    for entry in result:
        entry["run"] = summaries.get(entry["id"])
