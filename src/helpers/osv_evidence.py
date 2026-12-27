# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Read retained OSV evidence for exact assessment targets."""

from uuid import UUID

from sqlalchemy import tuple_
from sqlalchemy.orm import contains_eager

from ..extensions import db
from ..models.osv_evidence import OSVEvidence
from ..models.scan import Scan

_SQL_VARIABLE_LIMIT = 300


def latest_osv_evidence(
    targets: list[tuple[UUID, UUID]],
) -> dict[tuple[UUID, UUID], list[OSVEvidence]]:
    """Return the newest completed observation per target, PURL and advisory.

    Scan start time and then scan ID break ties. Missing later observations do
    not invalidate retained records. Inputs are exact (variant, finding) pairs.
    """
    result: dict[tuple[UUID, UUID], list[OSVEvidence]] = {pair: [] for pair in targets}
    pairs = list(result)
    seen: set[tuple[UUID, UUID, str, str]] = set()
    # Stay below SQLite's variable limit even when many targets are requested.
    for start in range(0, len(pairs), _SQL_VARIABLE_LIMIT):
        query = (
            db.select(Scan.variant_id, OSVEvidence)
            .join(Scan, Scan.id == OSVEvidence.scan_id)
            .options(contains_eager(OSVEvidence.scan))
            .where(
                Scan.in_progress.is_(False),
                tuple_(Scan.variant_id, OSVEvidence.finding_id).in_(pairs[start:start + _SQL_VARIABLE_LIMIT]),
            )
            .order_by(Scan.timestamp.desc(), Scan.id.desc(), OSVEvidence.queried_purl, OSVEvidence.advisory_id)
        )
        for variant_id, evidence in db.session.execute(query):
            pair = (variant_id, evidence.finding_id)
            key = (*pair, evidence.queried_purl, evidence.advisory_id)
            if key not in seen:
                seen.add(key)
                result[pair].append(evidence)
    return result
