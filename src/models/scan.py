# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

import typing
import uuid
from datetime import datetime, timezone

from ..extensions import db, Base, write_lock
from ..helpers.datetime_utils import ensure_utc_iso
from .variant import Variant, lock_scan_membership

from sqlalchemy import ForeignKey, Text, DateTime, false, or_
from sqlalchemy.orm import Mapped, mapped_column, relationship

if typing.TYPE_CHECKING:
    # avoid circular imports, https://stackoverflow.com/a/79601366
    from .sbom_document import SBOMDocument
    from .observation import Observation
    from .osv_evidence import OSVEvidence


class Scan(Base):
    """Represents a single scan run associated with a variant."""

    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    description: Mapped[str | None] = mapped_column(Text)
    scan_type: Mapped[str | None] = mapped_column(default="sbom")  # 'sbom' or 'tool'
    scan_source: Mapped[str | None] = mapped_column()  # 'grype', 'nvd', 'osv', or None
    # Operation queue id shared by every tool scan launched in the same batch.
    run_id: Mapped[str | None] = mapped_column()
    in_progress: Mapped[bool] = mapped_column(default=False, server_default=false())
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )
    variant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("variants.id"), index=True)

    # Flask-SQLAlchemy has typing issues, see https://github.com/pallets-eco/flask-sqlalchemy/issues/1318
    variant: Mapped[Variant] = relationship(
        back_populates="scans"
    )
    sbom_documents: Mapped[list["SBOMDocument"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan"
    )
    observations: Mapped[list["Observation"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan"
    )
    osv_evidence: Mapped[list["OSVEvidence"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Scan id={self.id} timestamp={self.timestamp}>"

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "description": self.description,
            "timestamp": ensure_utc_iso(self.timestamp),
            "variant": {
                "id": str(self.variant.id),
                "name": self.variant.name,
                "project": {
                    "id": str(self.variant.project.id),
                    "name": self.variant.project.name,
                }
            }
        }

    # ------------------------------------------------------------------
    # CRUD helpers
    # ------------------------------------------------------------------

    @staticmethod
    def create(description: str, variant_id: uuid.UUID, scan_type: str = "sbom",
               scan_source: str | None = None, run_id: str | None = None, *,
               in_progress: bool = False) -> "Scan":
        """Create a new scan with the given *description* under *variant_id*, persist it and return it."""
        lock_scan_membership([variant_id])
        scan = Scan(description=description, variant_id=variant_id,
                    scan_type=scan_type, scan_source=scan_source, run_id=run_id, in_progress=in_progress)
        db.session.add(scan)
        db.session.commit()
        return scan

    @staticmethod
    def get_by_id(scan_id: uuid.UUID) -> "Scan | None":
        """Return the scan matching *scan_id*, or ``None`` if not found."""
        return db.session.get(Scan, scan_id)

    @staticmethod
    def get_all() -> list["Scan"]:
        """Return all scans ordered by timestamp."""
        return list(db.session.execute(
            db.select(Scan).order_by(Scan.timestamp, Scan.id)
        ).scalars().all())

    @staticmethod
    def get_by_project(project_id: uuid.UUID) -> list["Scan"]:
        """Return all scans belonging to *project_id* (across all its variants), ordered by timestamp."""
        return list(db.session.execute(
            db.select(Scan)
            .join(Variant, Scan.variant_id == Variant.id)
            .where(Variant.project_id == project_id)
            .order_by(Scan.timestamp, Scan.id)
        ).scalars().all())

    @staticmethod
    def get_by_variant_id(variant_id: uuid.UUID) -> list["Scan"]:
        """Return all scans belonging to *variant_id*, ordered by timestamp."""
        return list(db.session.execute(
            db.select(Scan).where(Scan.variant_id == variant_id).order_by(Scan.timestamp, Scan.id)
        ).scalars().all())

    @staticmethod
    def get_by_variant_ids(variant_ids: list[uuid.UUID]) -> list["Scan"]:
        """Return scans belonging to any selected variant."""
        if not variant_ids:
            return []
        return list(db.session.execute(
            db.select(Scan)
            .where(Scan.variant_id.in_(variant_ids))
            .order_by(Scan.timestamp, Scan.id)
        ).scalars().all())

    @staticmethod
    def get_latest() -> "Scan | None":
        """Return the most recently created scan, or ``None`` if no scans exist."""
        result = db.session.execute(
            db.select(Scan).order_by(Scan.timestamp.desc(), Scan.id.desc()).limit(1)
        ).scalars().first()
        return result

    def update(self, description: str) -> "Scan":
        """Update the scan's *description* in place, persist the change and return ``self``."""
        self.description = description
        db.session.commit()
        return self

    def delete(self) -> None:
        """Delete this scan (and its related SBOM documents via cascade) from the database."""
        from .assessment import Assessment
        from .assessment_target import AssessmentTarget
        from .observation import Observation

        with write_lock():
            lock_scan_membership([self.variant_id])
            # Explicit history deletion preserves assessments, including those
            # established by this scan while another producer is still running.
            observed = db.select(Observation.finding_id).where(Observation.scan_id == self.id)
            assessment_ids = db.select(AssessmentTarget.assessment_id).where(
                AssessmentTarget.variant_id == self.variant_id,
                AssessmentTarget.finding_id.in_(observed),
            )
            db.session.execute(
                db.update(Assessment).where(
                    Assessment.provisional_scan_id.is_not(None),
                    or_(
                        Assessment.provisional_scan_id == self.id,
                        Assessment.id.in_(assessment_ids),
                    ),
                ).values(provisional_scan_id=None).execution_options(synchronize_session=False)
            )
            db.session.delete(self)
            db.session.commit()
