# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

import uuid
from typing import Optional, TYPE_CHECKING

from sqlalchemy import ForeignKey, String, UniqueConstraint, event
from sqlalchemy.orm import Mapped, relationship, mapped_column

from ..extensions import db, Base
from ..helpers.verbose import verbose
from .package import Package

if TYPE_CHECKING:
    from sqlalchemy.engine import Connection
    from sqlalchemy.orm import Mapper

    from ..models import TimeEstimate, Vulnerability, Observation
    from .assessment_target import AssessmentTarget
    from .osv_evidence import OSVEvidence


class Finding(Base):
    """Links a :class:`Package` to a :class:`Vulnerability`."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    package_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("packages.id"), index=True)
    vulnerability_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("vulnerabilities.id"), index=True
    )

    __table_args__ = (
        UniqueConstraint("package_id", "vulnerability_id", name="uq_finding_package_vulnerability"),
    )

    package: Mapped["Package"] = relationship()
    vulnerability: Mapped["Vulnerability"] = relationship(back_populates="findings")
    observations: Mapped[list["Observation"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan")
    osv_evidence: Mapped[list["OSVEvidence"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan")
    assessment_targets: Mapped[list["AssessmentTarget"]] = relationship(
        back_populates="finding",
        # finding_id is part of AssessmentTarget's primary key, so the ORM's
        # default "blank out the child's foreign key" raises rather than
        # cleaning up, and delete-orphan can't cascade-null it either.
        # ``passive_deletes="all"`` hands the job to the ``before_delete``
        # reaper below, which clears the rows on every deletion path.
        passive_deletes="all",
    )
    time_estimates: Mapped[list["TimeEstimate"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return (
            f"<Finding id={self.id} package_id={self.package_id}"
            f" vulnerability_id={self.vulnerability_id!r}>"
        )

    # ------------------------------------------------------------------
    # CRUD helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _resolve_package_id(package_id: "uuid.UUID | str") -> uuid.UUID:
        """
        Accept a UUID, a UUID string, or a ``"name@version"`` package string-id,
        and return the corresponding UUID primary key.
        """
        if isinstance(package_id, uuid.UUID):
            return package_id
        if isinstance(package_id, str):
            # Try parsing as UUID first
            try:
                return uuid.UUID(package_id)
            except ValueError:
                pass
            # Fall back to "name@version" lookup
            pkg = Package.get_by_string_id(package_id)
            if pkg is not None:
                return pkg.id
            raise ValueError(f"Cannot resolve package_id {package_id!r}: no matching package found")
        raise TypeError(f"Expected UUID or str, got {type(package_id)!r}")

    @staticmethod
    def create(package_id: "uuid.UUID | str", vulnerability_id: str, commit: bool = True) -> "Finding":
        """Create a new finding, persist it and return it.

        Args:
            package_id: UUID or string identifier of the package
            vulnerability_id: Vulnerability ID string
            commit: If True (default), commit immediately. Set False for bulk operations.
        """
        package_id = Finding._resolve_package_id(package_id)
        finding = Finding(package_id=package_id, vulnerability_id=vulnerability_id.upper())
        db.session.add(finding)
        if commit:
            db.session.commit()
        else:
            db.session.flush()  # Make PKs available without committing
        return finding

    @staticmethod
    def get_by_id(finding_id: uuid.UUID | str) -> Optional["Finding"]:
        """Return the finding matching *finding_id*, or ``None``."""
        if isinstance(finding_id, str):
            finding_id = uuid.UUID(finding_id)
        return db.session.get(Finding, finding_id)

    @staticmethod
    def get_by_package(package_id: uuid.UUID | str) -> list["Finding"]:
        """Return all findings for the given package."""
        package_id = Finding._resolve_package_id(package_id)
        return list(db.session.execute(
            db.select(Finding).where(Finding.package_id == package_id)
        ).scalars().all())

    @staticmethod
    def get_all() -> list["Finding"]:
        """Return all findings in the database."""
        return list(db.session.execute(db.select(Finding)).scalars().all())

    @staticmethod
    def get_by_vulnerability(vulnerability_id: str) -> list["Finding"]:
        """Return all findings for the given vulnerability id."""
        return list(db.session.execute(
            db.select(Finding).where(Finding.vulnerability_id == vulnerability_id.upper())
        ).scalars().all())

    @staticmethod
    def get_by_package_and_vulnerability(
        package_id: uuid.UUID | str, vulnerability_id: str
    ) -> Optional["Finding"]:
        """Return the finding for the given package + vulnerability pair, or ``None``."""
        package_id = Finding._resolve_package_id(package_id)
        return db.session.execute(
            db.select(Finding).where(
                Finding.package_id == package_id,
                Finding.vulnerability_id == vulnerability_id.upper(),
            )
        ).scalar_one_or_none()

    @staticmethod
    def get_observed_by_variant(
        package_id: uuid.UUID | str,
        vulnerability_id: str,
        variant_id: uuid.UUID | str,
        *,
        published_only: bool = False,
    ) -> Optional["Finding"]:
        """Return a finding only when a scan observed it for *variant_id*.

        Historical observations remain valid: assessment targets may refer to
        package versions no longer present in the latest scan, but may not
        invent a finding/variant relationship that no scan ever produced.
        """
        from .observation import Observation
        from .scan import Scan

        package_id = Finding._resolve_package_id(package_id)
        if isinstance(variant_id, str):
            variant_id = uuid.UUID(variant_id)
        query = (
            db.select(Finding)
            .join(Observation, Observation.finding_id == Finding.id)
            .join(Scan, Scan.id == Observation.scan_id)
            .where(
                Finding.package_id == package_id,
                Finding.vulnerability_id == vulnerability_id.upper(),
                Scan.variant_id == variant_id,
            )
        )
        if published_only:
            query = query.where(Scan.in_progress.is_(False))
        return db.session.execute(query.distinct()).scalar_one_or_none()

    @staticmethod
    def get_or_create(package_id: uuid.UUID | str, vulnerability_id: str) -> "Finding":
        """Return an existing finding or create a new one."""
        existing = Finding.get_by_package_and_vulnerability(package_id, vulnerability_id)
        if existing is None:
            try:
                with db.session.begin_nested():
                    existing = Finding.create(package_id, vulnerability_id, commit=False)
            except Exception as e:
                verbose(f"[Finding.get_or_create race {vulnerability_id!r}] {e}")
                existing = Finding.get_by_package_and_vulnerability(package_id, vulnerability_id)
        return existing  # type: ignore[return-value]

    def delete(self) -> None:
        """Delete this finding from the database."""
        db.session.delete(self)
        db.session.commit()


@event.listens_for(Finding, "before_delete")
def _reap_assessment_targets(
    mapper: "Mapper[Finding]", connection: "Connection", finding: "Finding",
) -> None:
    """Drop the assessment targets pointing at a finding being deleted.

    Registered as a mapper event rather than written into :meth:`delete` so it
    also fires when a finding is removed through the ORM cascade from its
    package or its vulnerability -- those parents reach the same hazard.
    """
    from .assessment_target import AssessmentTarget, reap_targets
    from .assessment_review import AssessmentReview, reap_reviews

    reap_targets(connection, AssessmentTarget.finding_id == finding.id)
    reap_reviews(connection, AssessmentReview.finding_id == finding.id)
