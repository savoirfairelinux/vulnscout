# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Exercise the consolidated evidence migration through real Alembic upgrades."""

import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from alembic.script import ScriptDirectory
import pytest
from sqlalchemy import JSON, DateTime, String, Uuid, column, inspect, table, text

from src.bin.webapp import create_app
from src.controllers.packages import PackagesController
from src.extensions import db
from src.models import (
    Assessment, Finding, Package, PackageRepository, Project, RepositoryScorecard, SBOMDocument, SBOMPackage,
    Scan, Variant, Vulnerability,
)
from src.models.variant_context import ContextFile, VariantContext


HEAD_REVISION = ScriptDirectory(
    str(Path(__file__).resolve().parents[2] / "src" / "migrations"),
).get_current_head()


@pytest.fixture()
def app(monkeypatch):
    monkeypatch.setenv("FLASK_SQLALCHEMY_DATABASE_URI", "sqlite:///:memory:")
    monkeypatch.setenv("SCAN_FILE", "/dev/null")
    # Alembic must not replace pytest's logging configuration.
    monkeypatch.setattr("logging.config.fileConfig", lambda _filename: None)
    application = create_app()
    application.config["TESTING"] = True
    with application.app_context():
        yield application
        db.session.remove()
        db.drop_all()
        db.engine.dispose()


def _upgrade(app, revision="head"):
    result = app.test_cli_runner().invoke(args=["db", "upgrade", revision])
    assert result.exit_code == 0, result.output


def test_directory_removal_outdates_only_affected_context_and_preserves_files(app, tmp_path, monkeypatch):
    monkeypatch.setenv("VULNSCOUT_CACHE_DIR", str(tmp_path))
    scan_status = tmp_path / "status.txt"
    scan_status.write_text("__END_OF_SCAN_SCRIPT__")
    app.config["SCAN_FILE"] = scan_status
    _upgrade(app, "e42bb263ae51")
    with db.engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=ON")
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
    project = Project.create("demo")
    variant = Variant.create("default", project.id)
    context = VariantContext.upsert(variant.id, environment="Linux")
    notes = tmp_path / "notes.txt"
    notes.write_text("uploaded notes")
    attachment = ContextFile.create(context.id, notes.name, str(notes))
    directory = tmp_path / "context-demo-default"
    directory.mkdir()
    source = directory / "source.c"
    source.write_text("existing user file")
    legacy_context = table("variant_context", column("id", Uuid), column("codebase_directory", String))
    db.session.execute(
        legacy_context.update().where(legacy_context.c.id == context.id).values(codebase_directory=directory.name),
    )
    db.session.commit()
    unaffected = Variant.create("unaffected", project.id)
    unaffected_context = VariantContext.upsert(unaffected.id, environment="Linux")
    package = Package.create("lib", "1.0")
    vulnerability = Vulnerability(id="CVE-2026-1234")
    db.session.add(vulnerability)
    db.session.flush()
    finding = Finding.create(package.id, vulnerability.id)
    for target in (variant, unaffected):
        Assessment.create("affected", targets=[(target.id, finding.id)], origin="ai")

    client = app.test_client()

    def review_flags():
        response = client.get("/api/assessments/review/ai")
        assert response.status_code == 200
        return {row["targets"][0]["variant_id"]: row["context_outdated"] for row in response.json}

    affected_id, unaffected_id = str(variant.id), str(unaffected.id)
    context_id, attachment_id, updated_at = context.id, attachment.id, context.updated_at
    unaffected_context_id, unaffected_updated_at = unaffected_context.id, unaffected_context.updated_at
    assert review_flags() == {affected_id: False, unaffected_id: False}
    db.session.remove()

    _upgrade(app)
    inspector = inspect(db.engine)
    assert "codebase_directory" not in {col["name"] for col in inspector.get_columns("variant_context")}
    assert "uq_variant_context_codebase_directory" not in {
        index["name"] for index in inspector.get_indexes("variant_context")
    }
    migrated = db.session.get(VariantContext, context_id)
    assert migrated.environment == "Linux"
    assert migrated.updated_at > updated_at
    assert db.session.get(VariantContext, unaffected_context_id).updated_at == unaffected_updated_at
    assert review_flags() == {affected_id: True, unaffected_id: False}
    assert db.session.get(ContextFile, attachment_id).variant_context_id == context_id
    upload = client.get(f"/api/variants/{affected_id}/context/files/{attachment_id}/source",
                        query_string={"operation": "read", "path": notes.name})
    assert upload.status_code == 200
    assert upload.json["content"] == "uploaded notes"
    assert source.read_text() == "existing user file"

    db.session.remove()
    result = app.test_cli_runner().invoke(args=["db", "downgrade", "e42bb263ae51"])
    assert result.exit_code == 0, result.output
    assert db.session.execute(text("SELECT codebase_directory FROM variant_context")).scalars().all() == [None, None]
    assert "uq_variant_context_codebase_directory" in {
        index["name"] for index in inspect(db.engine).get_indexes("variant_context")
    }
    assert db.session.get(ContextFile, attachment_id).variant_context_id == context_id


def test_fresh_database_reaches_the_evidence_schema_and_can_use_its_links(app):
    _upgrade(app)
    assert db.session.execute(text("SELECT version_num FROM alembic_version")).scalar() == HEAD_REVISION
    inspector = inspect(db.engine)
    for table in ("packages", "sbom_packages", "variant_context", "context_files"):
        assert {column["name"] for column in inspector.get_columns(table)} == set(
            db.metadata.tables[table].columns.keys()
        )

    project = Project.create("fresh-schema")
    variant = Variant.create("default", project.id)
    scan = Scan.create("SBOM", variant.id)
    document = SBOMDocument.create("lib.json", "lib", scan.id)
    url = f"git+https://example.org/lib@{'a' * 40}"
    ctrl = PackagesController()
    ctrl.current_sbom_document = document
    package = ctrl.add(Package("lib", "1.0", purl=["pkg:generic/lib@1.0"], source_urls=[url]))
    ctrl.flush_spdx_sources()
    db.session.commit()
    document_id, package_id = document.id, package.id
    db.session.remove()

    _upgrade(app)
    link = SBOMPackage.get(document_id, package_id)
    assert link.purl == ["pkg:generic/lib@1.0"]
    assert link.source_urls == [url]
    assert link.type == "normal"
    assert link.source_revisions is None
    assert db.session.get(Package, package_id)._legacy_source_urls is None


def test_populated_pre_pr_database_upgrades_without_inventing_document_evidence(app, tmp_path, monkeypatch):
    _upgrade(app, "cc5359c88dd2")
    project = Project.create("old-schema")
    variant = Variant.create("default", project.id)
    scan_id, variant_id = uuid4(), variant.id
    document_id, package_id = uuid4(), uuid4()
    cpe = "cpe:2.3:a:vendor:lib:1.0:*:*:*:*:*:*:*"
    purl = "pkg:generic/lib@1.0"
    db.session.remove()
    scans = table(
        "scans", column("id", Uuid), column("description", String), column("scan_type", String),
        column("timestamp", DateTime(timezone=True)), column("variant_id", Uuid),
    )
    documents = table(
        "sbom_documents", column("id", Uuid), column("path", String),
        column("source_name", String), column("scan_id", Uuid), column("format", String),
    )
    packages = table(
        "packages", column("id", Uuid), column("name", String), column("version", String),
        column("supplier", String), column("licences", String), column("cpe", JSON), column("purl", JSON),
    )
    links = table(
        "sbom_packages", column("sbom_document_id", Uuid), column("package_id", Uuid),
    )
    original = tmp_path / "lib.cdx.json"
    with db.engine.begin() as connection:
        connection.execute(scans.insert().values(
            id=scan_id, description="SBOM", scan_type="sbom",
            timestamp=datetime.now(timezone.utc), variant_id=variant_id,
        ))
        connection.execute(documents.insert().values(
            id=document_id, path=str(original), source_name="lib", scan_id=scan_id, format="cdx",
        ))
        connection.execute(packages.insert().values(
            id=package_id, name="lib", version="1.0", supplier="", licences="", cpe=[cpe], purl=[purl],
        ))
        connection.execute(links.insert().values(
            sbom_document_id=document_id, package_id=package_id,
        ))

    _upgrade(app)
    assert db.session.get(Scan, scan_id).in_progress is False
    package = db.session.get(Package, package_id)
    assert (package.name, package.version, package.cpe, package.purl) == ("lib", "1.0", [cpe], [purl])
    assert package._legacy_source_urls is None
    link = SBOMPackage.get(document_id, package_id)
    assert (link.cpe, link.purl, link.source_urls) == (None, None, None)
    assert link.type == "normal"
    assert link.source_revisions is None
    assert db.session.get(SBOMDocument, document_id).jsonld_groups is None
    assert SBOMPackage.evidence_for_documents({document_id})[package_id] == {
        "cpe": [], "purl": [], "source_urls": [],
    }
    from unittest.mock import Mock
    from src.bin.cmd_process import read_inputs
    from src.bin.cmd_vuln_scan import _resolve_active_packages
    from src.controllers import ControllersCache
    from src.controllers.job_context import JobContext, OperationError
    from src.controllers.scan_jobs import _active_packages

    engine = Mock()
    nvd = Mock()
    osv = Mock()
    monkeypatch.setattr("src.bin.cmd_vuln_scan.get_engine", engine)
    monkeypatch.setattr("src.controllers.scc_engine.get_engine", engine)
    monkeypatch.setattr("src.bin.cmd_vuln_scan.NVD_DB", nvd)
    monkeypatch.setattr("src.bin.cmd_vuln_scan.OSVClient", lambda: osv)
    for command in (
        ["nvd-scan", "--mode", "api"], ["nvd-scan"], ["osv-scan"], ["sbom-cve-check-scan"],
    ):
        result = app.test_cli_runner().invoke(args=[*command, "--project", "old-schema", "--variant", "default"])
        assert result.exit_code != 0
        assert "Reimport the variant's original SBOM files before scanning" in result.output
    engine.assert_not_called()
    nvd.assert_not_called()
    osv.query_by_purl.assert_not_called()
    with pytest.raises(OperationError, match="Reimport"):
        _active_packages(JobContext("legacy-scan", {"variant_id": str(variant_id)}))
    assert len(Scan.get_all()) == 1

    original.write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [{"type": "library", "name": "lib", "version": "1.0", "purl": purl, "cpe": cpe}],
    }))
    read_inputs(ControllersCache(), scan_id)
    for snapshots in (
        _resolve_active_packages(variant_id),
        _active_packages(JobContext("reimported-scan", {"variant_id": str(variant_id)})),
    ):
        assert len(snapshots) == 1
        assert snapshots[0].id == package_id
        assert purl in snapshots[0].purl
        assert cpe in snapshots[0].cpe


def test_repository_evidence_migration_invalidates_unscoped_mappings_but_keeps_scores(app):
    _upgrade(app, "de1339f8135e")
    package = Package.find_or_create("shared", "1")
    package_id = package.id
    repository = "github.com/acme/shared"
    db.session.add(RepositoryScorecard(repository=repository, status="scored", score=8,
                                      fetched_at=datetime.now(timezone.utc)))
    db.session.commit()
    mappings = table(
        "package_repositories", column("package_id", Uuid), column("repository", String),
        column("source", String), column("resolved_at", DateTime),
    )
    db.session.remove()
    with db.engine.begin() as connection:
        connection.execute(mappings.insert().values(
            package_id=package_id, repository=repository, source="sbom", resolved_at=datetime.now(timezone.utc),
        ))

    _upgrade(app)
    assert db.session.get(Package, package_id).name == "shared"
    assert db.session.scalars(db.select(PackageRepository)).all() == []
    assert db.session.get(RepositoryScorecard, repository).score == 8
    assert inspect(db.engine).get_pk_constraint("package_repositories")["constrained_columns"] == [
        "package_id", "evidence_key",
    ]
    for evidence_key in ("a" * 64, "b" * 64):
        db.session.add(PackageRepository(
            package_id=package_id, evidence_key=evidence_key, repository=repository, source="sbom",
            resolved_at=datetime.now(timezone.utc),
        ))
    db.session.commit()
    assert len(db.session.scalars(db.select(PackageRepository)).all()) == 2
    db.session.remove()

    result = app.test_cli_runner().invoke(args=["db", "downgrade", "de1339f8135e"])
    assert result.exit_code == 0, result.output
    assert inspect(db.engine).get_pk_constraint("package_repositories")["constrained_columns"] == ["package_id"]
    assert db.session.get(RepositoryScorecard, repository).score == 8
    db.session.remove()
    _upgrade(app)
    assert db.session.scalars(db.select(PackageRepository)).all() == []
    assert db.session.get(RepositoryScorecard, repository).score == 8


def test_package_health_migration_redacts_cached_sbom_proof(app):
    _upgrade(app, "48ae9207bc61")
    package_id = Package.find_or_create("shared", "1").id
    db.session.remove()
    with db.engine.begin() as connection:
        mappings = table(
            "package_repositories", column("package_id", Uuid), column("evidence_key", String),
            column("repository", String), column("source", String), column("evidence", String),
            column("resolved_at", DateTime),
        )
        connection.execute(mappings.insert(), [
            {"package_id": package_id, "evidence_key": "a" * 64, "source": "sbom",
             "repository": "github.com/acme/shared", "evidence": "https://user:example@github.com/acme/shared?k=v#frag",
             "resolved_at": datetime.now(timezone.utc)},
            {"package_id": package_id, "evidence_key": "b" * 64, "source": "osv",
             "repository": "github.com/acme/shared", "evidence": "CVE-2026-0123",
             "resolved_at": datetime.now(timezone.utc)},
        ])

    _upgrade(app)
    assert db.session.get(PackageRepository, (package_id, "a" * 64)).evidence == "github.com/acme/shared"
    assert db.session.get(PackageRepository, (package_id, "b" * 64)).evidence == "CVE-2026-0123"


def test_empty_evidence_schema_can_downgrade_to_an_older_schema_and_upgrade_again(app):
    _upgrade(app)
    expected_columns = {
        table: {column["name"] for column in inspect(db.engine).get_columns(table)}
        for table in inspect(db.engine).get_table_names()
    }
    result = app.test_cli_runner().invoke(args=["db", "downgrade", "c8748f805850"])
    assert result.exit_code == 0, result.output
    assert db.session.execute(text("SELECT version_num FROM alembic_version")).scalar() == "c8748f805850"
    assert {"source_urls", "cpe", "purl", "source_revisions", "type"}.isdisjoint(
        column["name"] for column in inspect(db.engine).get_columns("sbom_packages")
    )
    assert "legacy_source_urls" not in {
        column["name"] for column in inspect(db.engine).get_columns("packages")
    }
    db.session.remove()

    _upgrade(app)
    assert {
        table: {column["name"] for column in inspect(db.engine).get_columns(table)}
        for table in inspect(db.engine).get_table_names()
    } == expected_columns
    assert db.session.execute(text("SELECT version_num FROM alembic_version")).scalar() == HEAD_REVISION
