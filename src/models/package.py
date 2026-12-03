# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

import uuid
import re
import hashlib
import typing
import semver
from typing import Any, Optional

from sqlalchemy import JSON
from sqlalchemy.orm import Mapped, relationship, mapped_column
from packageurl import PackageURL

from ..extensions import db, Base
from ..helpers.package_versions import PackageVersionInfo, git_revision_from_url, package_version_info
from ..helpers.repository_urls import normalize_repository
from .sbom_file import has_compilation_evidence


if typing.TYPE_CHECKING:
    from ..models import SBOMObservation, SBOMPackage, Finding
    from .package_health import PackageRepository
    from .sbom_package import PackageType
    from .sbom_file import SourceFileEvidence


def _normalize_supplier(value: str | None) -> str:
    """Normalize supplier values and drop OpenEmbedded/OpenEmnedded."""
    supplier = (value or "").strip()
    if re.search(r"openem[bn]edded", supplier, flags=re.IGNORECASE):
        return ""
    return supplier


def _purl_to_string(purl: PackageURL) -> str:
    """Serialize *purl*, percent-encoding any "/" inside its name."""
    text = purl.to_string()
    if "/" not in (purl.name or ""):
        return text
    # packageurl-python leaves "/" unescaped, so the name would re-parse as namespace + last segment.
    head = PackageURL(purl.type, purl.namespace, "_").to_string()[:-1]
    tail = PackageURL(purl.type, None, "_", purl.version, purl.qualifiers, purl.subpath).to_string()
    tail = tail[len(PackageURL(purl.type, None, "_").to_string()):]
    return head + text[len(head):len(text) - len(tail)].replace("/", "%2F") + tail


def _normalize_purl(purl: str) -> str:
    """Normalize PURL to a canonical form.

    Handles two normalizations for ``deb`` and ``rpm`` type PURLs:
    - URL-decodes percent-encoded characters in the version (e.g. ``2%3A`` → ``2:``)
    - Moves ``epoch=N`` qualifier into the version field as ``N:version``

    ``epoch`` is the only qualifier that requires this special treatment per the PURL spec.
    All other standard normalizations (qualifier ordering, component encoding) are handled
    transparently by the ``packageurl-python`` library during parse and re-serialisation.

    Falls back to the original string if parsing fails.
    """
    try:
        p = PackageURL.from_string(purl)
        if p.type in ("deb", "rpm") and p.qualifiers and "epoch" in p.qualifiers and p.version is not None:
            epoch = p.qualifiers["epoch"]
            new_qualifiers = {k: v for k, v in p.qualifiers.items() if k != "epoch"}
            new_version = f"{epoch}:{p.version}"
            p = PackageURL(
                type=p.type, namespace=p.namespace, name=p.name,
                version=new_version, qualifiers=new_qualifiers or None, subpath=p.subpath
            )
        return _purl_to_string(p)
    except Exception:
        return purl


class Package(Base):
    """
    Represents a software package stored in the ``packages`` DB table.

    The class is also a drop-in replacement for the old in-memory Package DTO
    so that parsers and output-writers can continue to use the same API.
    """

    __tablename__ = "packages"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str | None]  # Nullable, really? TODO investigate
    version: Mapped[str | None]
    # TODO: Spin-off CPE and PURL into separate tables
    cpe: Mapped[list | None] = mapped_column(JSON)
    purl: Mapped[list | None] = mapped_column(JSON)
    source_revisions: Mapped[list | None] = mapped_column(JSON)
    licences: Mapped[str | None]
    supplier: Mapped[str] = mapped_column(default="")
    # Pre-scope evidence cannot be attributed safely; retained only for recovery.
    _legacy_source_urls: Mapped[list | None] = mapped_column("legacy_source_urls", JSON)

    __table_args__ = (
        db.Index('ix_packages_name_version_supplier', 'name', 'version', 'supplier'),
    )

    sbom_packages: Mapped[list["SBOMPackage"]] = relationship(
        back_populates="package",
        cascade="all, delete-orphan",
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="package",
        cascade="all, delete-orphan",
    )
    sbom_observations: Mapped[list["SBOMObservation"]] = relationship(
        back_populates="package",
        cascade="all, delete-orphan",
    )
    upstream_repository: Mapped[list["PackageRepository"]] = relationship(cascade="all, delete-orphan")

    # ------------------------------------------------------------------
    # Constructor with support for legacy arg calls
    #   Package(name, version, cpe_list, purl_list, licences)
    # ------------------------------------------------------------------

    def __init__(
        self,
        name: str = "",
        version: str = "",
        cpe: Optional[list[str]] = None,
        purl: Optional[list[str]] = None,
        licences: str = "",
        supplier: str = "",
        source_urls: Optional[list[str]] = None,
        source_revisions: Optional[list[str]] = None,
        component_types: Optional[list["PackageType"]] = None,
        source_files: Optional[list["SourceFileEvidence"]] = None,
        compiled_sources_complete: bool = False,
        source_file_count: int | None = None,
        compiled_source_file_count: int = 0,
        **kwargs: Any,
    ):
        version = str(version).strip().split("+git")[0]

        cpes: list = list(cpe or [])
        purls: list = list(purl or [])
        # 1`Handle "vendor:package" format
        if len(name.split(":")) == 2:
            vendor, bare_name = name.split(":", 1)
            name = bare_name
            cpes.append(f"cpe:2.3:a:{vendor}:{bare_name}:{version}:*:*:*:*:*:*:*")
            purls.append(f"pkg:generic/{vendor}/{bare_name}@{version}")

        super().__init__(**kwargs)
        self.name = name
        self.version = version
        self.cpe = []
        self.purl = []
        self.licences = licences or ""
        self.supplier = _normalize_supplier(supplier)
        self.source_urls = []
        self.source_revisions = list(source_revisions or [])
        self._component_types = list(component_types or ["normal"])
        self._source_files = source_files
        self._compiled_sources_complete = compiled_sources_complete
        self._source_file_count = source_file_count
        self._compiled_source_file_count = compiled_source_file_count
        for url in source_urls or []:
            self.add_source_url(url)
        for c in cpes:
            self.add_cpe(c)
        for p in purls:
            self.add_purl(p)

    # ------------------------------------------------------------------
    # string_id returns the human-readable "name@version" identifier
    # ------------------------------------------------------------------

    @property
    def string_id(self) -> str:
        """Return the human-readable identifier, including supplier when present."""
        if self.supplier:
            return f"{self.name}@{self.version}::{self.supplier}"
        return f"{self.name}@{self.version}"

    # TODO: Remove in-memory logic in parsers to use DB directly. The following are concerned

    def add_cpe(self, cpe: str) -> None:
        if not cpe:
            return
        current = list(self.cpe or [])
        if cpe not in current:
            current.append(cpe)
            self.cpe = current

    def add_purl(self, purl: str) -> None:
        if not purl:
            return
        purl = _normalize_purl(purl)
        current = list(self.purl or [])
        if purl not in current:
            current.append(purl)
            self.purl = current

    def add_source_url(self, url: str) -> None:
        """Retain explicitly revision-pinned Git source provenance."""
        if git_revision_from_url(url) is None:
            return
        current = list(self.source_urls or [])
        if url not in current:
            self.source_urls = [*current, url]

    @property
    def source_urls(self) -> list[str]:
        """Transient source evidence for parser objects and explicitly scoped snapshots."""
        return getattr(self, "_source_urls", [])

    @source_urls.setter
    def source_urls(self, values: list[str]) -> None:
        self._source_urls = list(values)

    def add_upstream_url(self, url: object) -> None:
        """Retain a download, homepage or VCS URL only when it identifies an upstream repository."""
        if normalize_repository(url) is None:
            return
        value = str(url).strip()
        if value not in self.upstream_urls:
            self.upstream_urls = [*self.upstream_urls, value]

    @property
    def upstream_urls(self) -> list[str]:
        """Transient repository evidence read from the current SBOM document."""
        return getattr(self, "_upstream_urls", [])

    @upstream_urls.setter
    def upstream_urls(self, values: list[str]) -> None:
        self._upstream_urls = list(values)

    @property
    def component_types(self) -> list["PackageType"]:
        """Classifications from selected SBOM associations, never a global package attribute."""
        return getattr(self, "_component_types", ["normal"])

    @property
    def source_files(self) -> list["SourceFileEvidence"] | None:
        return getattr(self, "_source_files", None)

    @property
    def compiled_sources(self) -> set[str]:
        if not getattr(self, "_compiled_sources_complete", False):
            return set()
        return {file["path"] for file in self.source_files or [] if has_compilation_evidence(file["builds"])}

    @property
    def source_file_count(self) -> int | None:
        return len(self.source_files) if self.source_files is not None else getattr(self, "_source_file_count", None)

    @property
    def compiled_source_file_count(self) -> int:
        if self.source_files is None:
            return getattr(self, "_compiled_source_file_count", 0)
        return len({file["path"] for file in self.source_files if has_compilation_evidence(file["builds"])})

    def with_sbom_evidence(self, cpe: list[str] | None = None, purl: list[str] | None = None,
                           source_urls: list[str] | None = None,
                           source_revisions: list[str] | None = None,
                           component_types: list["PackageType"] | None = None,
                           source_files: list["SourceFileEvidence"] | None = None,
                           compiled_sources_complete: bool = False,
                           source_file_count: int | None = None, compiled_source_file_count: int = 0) -> "Package":
        """Build a detached display/scan/export snapshot without mutating the shared DB row."""
        selected_purls = list(dict.fromkeys(
            [value for value in self.purl or [] if value in (purl or [])] + list(purl or []),
        ))
        selected_cpes = list(dict.fromkeys(
            [value for value in self.cpe or [] if value in (cpe or [])] + list(cpe or []),
        ))
        return Package(
            self.name or "", self.version or "", selected_cpes, selected_purls,
            self.licences or "", self.supplier, source_urls=source_urls,
            source_revisions=source_revisions, component_types=component_types, id=self.id,
            source_files=source_files, compiled_sources_complete=compiled_sources_complete,
            source_file_count=source_file_count, compiled_source_file_count=compiled_source_file_count,
        )

    def generate_generic_cpe(self) -> str:
        """Build a generic cpe string for the package, add it to the cpe list and return it."""
        item = f"cpe:2.3:a:*:{self.name or '*'}:{self.version or '*'}:*:*:*:*:*:*:*"
        self.add_cpe(item)
        return item

    def generate_generic_purl(self) -> str:
        """Build a generic purl string for the package, add it to the purl list and return it."""
        slug = ""
        if self.supplier:
            name_part = re.sub(r'^[^:]+:\s*', '', self.supplier)   # strip "Organization: "
            name_part = re.sub(r'\s*\(.*\)$', '', name_part).strip()  # strip email
            slug = re.sub(r'[^\w]+', '-', name_part).strip('-').lower()
            if not slug:
                slug = "supplier-" + hashlib.sha1(self.supplier.encode()).hexdigest()[:8]
        if self.name:
            item = _purl_to_string(PackageURL("generic", slug or None, self.name, self.version or None))
        else:
            item = f"pkg:generic/{slug + '/' if slug else ''}{self.name}@{self.version}"
        self.add_purl(item)
        return _normalize_purl(item)

    def add_fallback_identifiers(self) -> None:
        """Add generic CPE and PURL only when the package declares neither identifier."""
        if not self.cpe and not self.purl:
            self.generate_generic_cpe()
            self.generate_generic_purl()

    def merge(self, other: "Package") -> bool:
        """Merge CPE/PURL identifiers from *other* into *self* if they represent the same package."""
        if self == other:
            for c in (other.cpe or []):
                self.add_cpe(c)
            for p in (other.purl or []):
                self.add_purl(p)
            for url in other.source_urls or []:
                self.add_source_url(url)
            for url in other.upstream_urls:
                self.add_upstream_url(url)
            self.source_revisions = sorted(set(self.source_revisions or []) | set(other.source_revisions or []))
            return True
        return False

    # ------------------------------------------------------------------
    # Comparison operators
    # ------------------------------------------------------------------

    def _parse_version(self) -> semver.Version:
        assert self.version is not None
        return semver.Version.parse(self.version, optional_minor_and_patch=True)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Package):
            return NotImplemented
        try:
            return (self.name == other.name
                    and self._parse_version() == other._parse_version()
                    and (self.supplier) == (other.supplier))
        except Exception:
            return (self.name == other.name
                    and self.version == other.version
                    and (self.supplier) == (other.supplier))

    def __hash__(self) -> int:
        return hash((self.name, self.version, self.supplier))

    def __str__(self) -> str:
        return self.string_id

    def __repr__(self) -> str:
        return f"<Package id={self.id} string_id={self.string_id!r}>"

    def __lt__(self, other: "Package") -> bool:
        if (self.name or "") != (other.name or ""):
            return (self.name or "") < (other.name or "")
        try:
            if self._parse_version() != other._parse_version():
                return self._parse_version() < other._parse_version()
        except Exception:
            if (self.version or "") != (other.version or ""):
                return (self.version or "") < (other.version or "")
        return (self.supplier or "") < (other.supplier or "")

    def __gt__(self, other: "Package") -> bool:
        if (self.name or "") != (other.name or ""):
            return (self.name or "") > (other.name or "")
        try:
            if self._parse_version() != other._parse_version():
                return self._parse_version() > other._parse_version()
        except Exception:
            if (self.version or "") != (other.version or ""):
                return (self.version or "") > (other.version or "")
        return (self.supplier or "") > (other.supplier or "")

    def __le__(self, other: "Package") -> bool:
        return self < other or self == other

    def __ge__(self, other: "Package") -> bool:
        return self > other or self == other

    def __ne__(self, other: object) -> bool:
        return not self == other

    def __contains__(self, item: "Package | str") -> bool:
        if isinstance(item, Package):
            return item.string_id == self.string_id
        if isinstance(item, str):
            return (
                item == self.string_id
                or item in (self.cpe or [])
                or item in (self.purl or [])
                or item in (self.licences or "")
            )
        return False

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------

    @property
    def version_info(self) -> PackageVersionInfo:
        return package_version_info(self.version, list(self.purl or []), list(self.cpe or []),
                                    list(self.source_urls or []), list(self.source_revisions or []))

    def to_dict(self) -> dict:
        return {
            "id": self.string_id,
            "package_id": str(self.id) if self.id is not None else None,
            "name": self.name,
            "version": self.version,
            "cpe": list(self.cpe or []),
            "purl": list(self.purl or []),
            "licences": self.licences or "",
            "supplier": self.supplier,
            "source_urls": list(self.source_urls or []),
            "source_revisions": list(self.source_revisions or []),
            "component_types": list(self.component_types),
            "source_file_count": self.source_file_count,
            "compiled_source_file_count": self.compiled_source_file_count,
            "compiled_sources_complete": getattr(self, "_compiled_sources_complete", False),
            **self.version_info,
        }

    @staticmethod
    def from_dict(data: dict) -> "Package":
        return Package(
            name=data["name"],
            version=data["version"],
            cpe=data.get("cpe", []),
            purl=data.get("purl", []),
            licences=data.get("licences", ""),
            supplier=data.get("supplier", ""),
            source_urls=data.get("source_urls", []),
            source_revisions=data.get("source_revisions", []),
            component_types=data.get("component_types"),
        )

    # ------------------------------------------------------------------
    # CRUD helpers
    # ------------------------------------------------------------------

    @staticmethod
    def create(
        name: str,
        version: str,
        cpe: Optional[list] = None,
        purl: Optional[list] = None,
        licences: str = "",
        source_urls: Optional[list[str]] = None,
    ) -> "Package":
        """Create a new package, persist it and return it."""
        pkg = Package(name=name, version=version, cpe=cpe or [], purl=purl or [], licences=licences,
                      source_urls=source_urls)
        db.session.add(pkg)
        db.session.commit()
        return pkg

    @staticmethod
    def find_or_create(
        name: str | None,
        version: str | None,
        cpe: Optional[list] = None,
        purl: Optional[list] = None,
        licences: str = "",
        supplier: str = "",
        source_urls: Optional[list[str]] = None,
    ) -> "Package":
        """Return an existing Package for (name, version, supplier) or create a new one."""
        supplier = _normalize_supplier(supplier)
        existing = db.session.execute(
            db.select(Package).where(
                Package.name == name,
                Package.version == version,
                Package.supplier == (supplier or ""),
            )
        ).scalar_one_or_none()

        if existing is None:
            existing = Package(
                name=name or "", version=version or "",
                cpe=cpe or [], purl=purl or [],
                licences=licences, supplier=supplier or "",
                source_urls=source_urls,
            )
            db.session.add(existing)
            db.session.flush()
        else:
            changed = False
            for c in (cpe or []):
                if c not in (existing.cpe or []):
                    existing.add_cpe(c)
                    changed = True
            for p in (purl or []):
                if p not in (existing.purl or []):
                    existing.add_purl(p)
                    changed = True
            for url in source_urls or []:
                if url not in (existing.source_urls or []) and git_revision_from_url(url) is not None:
                    existing.add_source_url(url)
                    changed = True
            if changed:
                db.session.flush()

        return existing

    @staticmethod
    def bulk_find_or_create(
        items: list[dict],
    ) -> dict[str, "Package"]:
        """Resolve many packages in two queries instead of N.

        *items* is a list of dicts with keys ``name``, ``version`` and
        optionally ``cpe``, ``purl``, ``licences``, ``supplier``, ``source_urls``.

        Returns a ``{string_id: Package}`` mapping.
        """
        from sqlalchemy import tuple_

        if not items:
            return {}

        triples = [(d["name"], d["version"], _normalize_supplier(d.get("supplier", ""))) for d in items]

        existing_rows = list(
            db.session.execute(
                db.select(Package).where(
                    tuple_(Package.name, Package.version, Package.supplier).in_(triples)
                )
            ).scalars().all()
        )
        by_key: dict[tuple, Package] = {
            (p.name, p.version, p.supplier): p for p in existing_rows
        }

        result: dict[str, Package] = {}
        for d in items:
            key = (d["name"], d["version"], _normalize_supplier(d.get("supplier", "")))
            pkg = by_key.get(key)
            if pkg is None:
                pkg = Package(
                    name=d["name"],
                    version=d["version"],
                    cpe=d.get("cpe", []),
                    purl=d.get("purl", []),
                    licences=d.get("licences", ""),
                    supplier=_normalize_supplier(d.get("supplier", "")),
                    source_urls=d.get("source_urls", []),
                )
                db.session.add(pkg)
                by_key[key] = pkg
            else:
                for c in (d.get("cpe") or []):
                    if c not in (pkg.cpe or []):
                        pkg.add_cpe(c)
                for p in (d.get("purl") or []):
                    if p not in (pkg.purl or []):
                        pkg.add_purl(p)
                for url in d.get("source_urls") or []:
                    pkg.add_source_url(url)
            result[pkg.string_id] = pkg

        db.session.flush()
        return result

    @staticmethod
    def exists(name: str, version: str, supplier: str = "") -> bool:
        """Check whether a package with (name, version, supplier) exists."""
        supplier = _normalize_supplier(supplier)
        return db.session.query(
            db.session.query(Package).filter(
                Package.name == name,
                Package.version == version,
                Package.supplier == (supplier or ""),
            ).exists()
        ).scalar()

    @staticmethod
    def get_by_string_id(string_id: str) -> Optional["Package"]:
        """Return a package by string_id (``'name@version'`` or ``'name@version::supplier'``)."""
        if "@" not in string_id:
            return None
        supplier = ""
        if "::" in string_id:
            string_id, supplier = string_id.split("::", 1)
        supplier = _normalize_supplier(supplier)
        name, version = string_id.split("@", 1)
        return db.session.execute(
            db.select(Package).where(
                Package.name == name,
                Package.version == version,
                Package.supplier == supplier,
            )
        ).scalar_one_or_none()

    @staticmethod
    def get_all() -> list["Package"]:
        """Return all packages ordered by name."""
        return list(db.session.execute(
            db.select(Package).order_by(Package.name)
        ).scalars().all())

    def delete(self) -> None:
        """Delete this package from the database."""
        from .package_dependency import PackageDependency

        # SQLite foreign keys stay off, so edges on either side are removed explicitly.
        db.session.execute(db.delete(PackageDependency).where(db.or_(
            PackageDependency.package_id == self.id, PackageDependency.dependency_id == self.id,
        )))
        db.session.delete(self)
        db.session.commit()
