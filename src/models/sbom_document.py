# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

import typing
import uuid

from sqlalchemy.orm import Mapped, relationship, mapped_column
from sqlalchemy import JSON, Text, ForeignKey, false

from ..extensions import db, Base
from . import Variant, Scan

if typing.TYPE_CHECKING:
    from . import SBOMPackage, SBOMObservation, PackageDependency, SBOMFile, SBOMBuild


class SBOMDocument(Base):
    """Represents an SBOM document file linked to a scan."""

    __tablename__ = "sbom_documents"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    path: Mapped[str] = mapped_column(Text)
    source_name: Mapped[str]
    format: Mapped[str | None]  # e.g. 'spdx', 'cdx', 'openvex', 'yocto_cve_check'
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), index=True)
    # False until parsed with dependency support, so missing relationships are not reported as zero.
    dependencies_recorded: Mapped[bool] = mapped_column(default=False, server_default=false())
    # Older registrations can still point to mutable CLI inputs, but cannot supply new historical evidence.
    dependency_snapshot_eligible: Mapped[bool] = mapped_column(default=False, server_default=false())
    # Immutable import evidence, independent of subsequent edits to the live graph.
    dependency_snapshot: Mapped[list[list[str]] | None] = mapped_column(JSON(none_as_null=True), deferred=True)
    jsonld_groups: Mapped[list[dict] | None] = mapped_column(JSON)
    files: Mapped[list["SBOMFile"]] = relationship(back_populates="sbom_document", cascade="all, delete-orphan")
    builds: Mapped[list["SBOMBuild"]] = relationship(back_populates="sbom_document", cascade="all, delete-orphan")
    build_targets: Mapped[list[dict] | None] = mapped_column(JSON)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="sbom_documents")
    sbom_packages: Mapped[list["SBOMPackage"]] = relationship(
        back_populates="sbom_document",
        cascade="all, delete-orphan",
    )
    sbom_observations: Mapped[list["SBOMObservation"]] = relationship(
        back_populates="sbom_document",
        cascade="all, delete-orphan",
    )
    package_dependencies: Mapped[list["PackageDependency"]] = relationship(
        "PackageDependency",
        primaryjoin="SBOMDocument.id == foreign(PackageDependency.sbom_document_id)",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<SBOMDocument id={self.id} source_name={self.source_name!r} format={self.format!r}>"

    # ------------------------------------------------------------------
    # CRUD helpers
    # ------------------------------------------------------------------

    @staticmethod
    def create(path: str, source_name: str, scan_id: uuid.UUID, format: str | None = None) -> "SBOMDocument":
        """Create a new SBOM document with the given path, source_name and optional format
        under scan_id, persist it and return it.
        """
        sbomdocument = SBOMDocument(
            path=path, source_name=source_name, format=format, scan_id=scan_id, dependency_snapshot_eligible=True,
        )
        db.session.add(sbomdocument)
        db.session.commit()
        return sbomdocument

    @staticmethod
    def get_by_id(document_id: uuid.UUID) -> "SBOMDocument | None":
        """Return the SBOM document matching *document_id*, or ``None`` if not found."""
        return db.session.get(SBOMDocument, document_id)

    @staticmethod
    def get_by_path(path: str) -> "SBOMDocument | None":
        """Return the most-recently-created SBOM document matching *path*, or ``None``."""
        results = list(db.session.execute(
            db.select(SBOMDocument).where(SBOMDocument.path == path)
        ).scalars().all())
        return results[-1] if results else None

    @staticmethod
    def get_all() -> list["SBOMDocument"]:
        """Return all SBOM documents ordered by path."""
        return list(db.session.execute(
            db.select(SBOMDocument).order_by(SBOMDocument.path)
        ).scalars().all())

    @staticmethod
    def get_by_scan(scan_id: uuid.UUID) -> list["SBOMDocument"]:
        """Return all SBOM documents belonging to *scan_id*, ordered by path."""
        return list(db.session.execute(
            db.select(SBOMDocument)
            .where(SBOMDocument.scan_id == scan_id)
            .order_by(SBOMDocument.path)
        ).scalars().all())

    @staticmethod
    def get_by_variant(variant_id: uuid.UUID) -> list["SBOMDocument"]:
        """Return all SBOM documents belonging to *variant_id* (across all its scans), ordered by path."""
        return list(db.session.execute(
            db.select(SBOMDocument)
            .join(Scan)
            .where(Scan.variant_id == variant_id)
            .order_by(SBOMDocument.path)
        ).scalars().all())

    @staticmethod
    def get_by_project(project_id: uuid.UUID) -> list["SBOMDocument"]:
        """Return all SBOM documents belonging to *project_id* (across all its variants and scans), ordered by path."""
        return list(db.session.execute(
            db.select(SBOMDocument)
            .join(Scan)
            .join(Variant, Scan.variant_id == Variant.id)
            .where(Variant.project_id == project_id)
            .order_by(SBOMDocument.path)
        ).scalars().all())

    def update(self, path: str, source_name: str, format: str | None = None) -> "SBOMDocument":
        """Update path, source_name and optional format in place, persist the change and return ``self``."""
        self.path = path
        self.source_name = source_name
        self.format = format
        db.session.commit()
        return self

    def delete(self) -> None:
        """Delete a document and invalidate its companions' recorded build evidence."""
        from .sbom_package import SBOMPackage

        companion_ids = db.select(SBOMDocument.id).where(SBOMDocument.scan_id == self.scan_id)
        db.session.execute(db.update(SBOMPackage).where(
            SBOMPackage.sbom_document_id.in_(companion_ids),
            SBOMPackage.compiled_sources_complete.is_not(None),
        ).values(compiled_sources_complete=False))
        db.session.delete(self)
        db.session.commit()
