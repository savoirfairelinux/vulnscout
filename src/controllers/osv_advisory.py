# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Persist OSV advisories and their exact scan and package provenance."""

import re
import uuid
from datetime import datetime, timezone

from packageurl import PackageURL

from ..extensions import db
from ..models.finding import Finding
from ..models.osv_evidence import OSVEvidence
from ..models.package import Package
from ..models.scan import Scan
from ..models.vulnerability import Vulnerability
from ..routes._scan_helpers import create_observation_and_assessment


def _ecosystem_matches(query: PackageURL, package: dict) -> bool:
    ecosystem, name = package.get("ecosystem"), package.get("name")
    if not isinstance(name, str):
        return False
    if ecosystem == "PyPI" and query.type == "pypi" and not query.namespace:
        return re.sub(r"[-_.]+", "-", name).lower() == re.sub(r"[-_.]+", "-", query.name).lower()
    if ecosystem == "npm" and query.type == "npm":
        return name == (f"{query.namespace}/{query.name}" if query.namespace else query.name)
    if ecosystem == "crates.io" and query.type == "cargo" and not query.namespace:
        return name == query.name
    if ecosystem == "Maven" and query.type == "maven" and query.namespace:
        return name == f"{query.namespace}:{query.name}"
    if ecosystem == "Go" and query.type == "golang":
        return name == (f"{query.namespace}/{query.name}" if query.namespace else query.name)
    return False


def _matched_indices(purl: str, affected: list[dict]) -> list[int]:
    try:
        query = PackageURL.from_string(purl)
    except ValueError:
        return []
    matched = []
    for index, entry in enumerate(affected):
        package = entry.get("package")
        if not isinstance(package, dict):
            continue
        if package.get("purl"):
            try:
                candidate = PackageURL.from_string(package["purl"])
            except (TypeError, ValueError):
                continue
            if (candidate.type, candidate.namespace, candidate.name, candidate.qualifiers, candidate.subpath) != (
                query.type, query.namespace, query.name, query.qualifiers, query.subpath
            ) or (candidate.version and candidate.version != query.version):
                continue
            if ("ecosystem" in package or "name" in package) and not _ecosystem_matches(query, package):
                continue
            matched.append(index)
        elif not query.qualifiers and not query.subpath and _ecosystem_matches(query, package):
            matched.append(index)
    return matched


def persist_osv_advisory(
    advisory: dict, packages: list[Package], purl: str, scan: Scan, variant_id: uuid.UUID,
    observation_pairs: set, assessed_findings: set,
) -> str | None:
    """Record an advisory and CVE aliases; retain unmatched affected entries."""
    identifier = advisory.get("id")
    if not isinstance(identifier, str) or not identifier:
        return None
    aliases = advisory.get("aliases", [])
    affected = advisory.get("affected", [])
    if not isinstance(aliases, list) or not all(isinstance(alias, str) for alias in aliases):
        raise ValueError(f"Invalid aliases in OSV advisory {identifier}")
    if not isinstance(affected, list) or not all(isinstance(entry, dict) for entry in affected):
        raise ValueError(f"Invalid affected entries in OSV advisory {identifier}")
    indices = _matched_indices(purl, affected)
    description = advisory.get("summary") or advisory.get("details")
    links = [ref.get("url") for ref in advisory.get("references", []) if ref.get("url")] or None
    now = datetime.now(timezone.utc)
    for vid in dict.fromkeys([identifier.upper()] + [alias.upper() for alias in aliases if alias.startswith("CVE-")]):
        existing = db.session.get(Vulnerability, vid)
        if existing is None:
            existing = Vulnerability.create_record(id=vid, description=description, links=links)
        existing.add_found_by("osv")
        if not existing.description and description:
            existing.update_record(description=description, commit=False)
        for package in packages:
            finding = Finding.get_or_create(package.id, vid)
            create_observation_and_assessment(
                finding, scan, variant_id, "osv", observation_pairs, assessed_findings,
            )
            exists = db.session.scalar(db.select(OSVEvidence.id).where(
                OSVEvidence.scan_id == scan.id, OSVEvidence.finding_id == finding.id,
                OSVEvidence.queried_purl == purl, OSVEvidence.advisory_id == identifier,
            ))
            if exists is None:
                db.session.add(OSVEvidence(
                    scan_id=scan.id, finding_id=finding.id, queried_purl=purl,
                    advisory_id=identifier, retrieved_at=now, aliases=aliases, affected=affected,
                    matched_affected_indices=indices,
                ))
    return identifier
