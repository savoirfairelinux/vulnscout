# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Retained OSV advisory data for a finding observed in one scan."""

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, DateTime, ForeignKey, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..extensions import Base

if TYPE_CHECKING:
    from .finding import Finding
    from .scan import Scan


class OSVEvidence(Base):
    """Preserve advisory entries and their identity without interpreting ranges.

    ``matched_affected_indices`` identifies entries matched to the queried PURL;
    None means matching was not established, and an empty list means no match.
    """

    __tablename__ = "osv_evidence"
    __table_args__ = (
        UniqueConstraint(
            "scan_id", "finding_id", "queried_purl", "advisory_id",
            name="uq_osv_evidence_scan_finding_purl_advisory",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    queried_purl: Mapped[str] = mapped_column(Text)
    advisory_id: Mapped[str] = mapped_column(Text)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    aliases: Mapped[list[str]] = mapped_column(JSON)
    affected: Mapped[list[dict]] = mapped_column(JSON)
    matched_affected_indices: Mapped[list[int] | None] = mapped_column(JSON(none_as_null=True))

    scan: Mapped["Scan"] = relationship(back_populates="osv_evidence")
    finding: Mapped["Finding"] = relationship(back_populates="osv_evidence")
