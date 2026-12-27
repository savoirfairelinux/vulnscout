# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the ``flask nvd-scan`` and ``flask osv-scan`` CLI commands."""

import json
import os
import sqlite3
import uuid
import pytest
from unittest.mock import patch, MagicMock

from src.bin.webapp import create_app
from src.controllers.nvd_db import NVD_DB as _RealNvdDb
from src.extensions import db as _db
from src.models.scan import Scan
from src.routes._scan_diff import invalidate_scan_list_cache


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _build_db(app):
    """DB with packages carrying CPE and PURL identifiers."""
    from src.models.project import Project
    from src.models.variant import Variant
    from src.models.scan import Scan
    from src.models.sbom_document import SBOMDocument
    from src.models.sbom_package import SBOMPackage
    from src.models.package import Package

    with app.app_context():
        _db.drop_all()
        _db.create_all()

        project = Project.create("CLIProject")
        variant = Variant.create("CLIVariant", project.id)
        scan = Scan.create("base scan", variant.id, scan_type="sbom")

        pkg_cpe = Package.find_or_create(
            "openssl", "1.1.1",
            cpe=["cpe:2.3:a:openssl:openssl:1.1.1:*:*:*:*:*:*:*"],
            purl=["pkg:pypi/openssl@1.1.1"],
        )
        pkg_purl = Package.find_or_create(
            "requests", "2.28.0",
            cpe=[],
            purl=["pkg:pypi/requests@2.28.0"],
        )
        _db.session.commit()

        doc = SBOMDocument.create("/sbom.json", "sbom.json", scan.id, format="spdx")
        for package in (pkg_cpe, pkg_purl):
            link = SBOMPackage.create(doc.id, package.id)
            link.cpe = package.cpe
            link.purl = package.purl
        _db.session.commit()

        from src.models.observation import Observation
        from src.models.vulnerability import Vulnerability
        from src.models.finding import Finding

        vuln = Vulnerability.create_record(id="CVE-EXISTING-1", description="existing")
        finding = Finding.get_or_create(pkg_cpe.id, vuln.id)
        _db.session.commit()
        Observation.create(finding_id=finding.id, scan_id=scan.id)

        # Bare vuln (no description) used by enrichment-branch coverage tests
        bare_vuln = Vulnerability.create_record(id="CVE-BARE-001", description=None)
        Finding.get_or_create(pkg_cpe.id, bare_vuln.id)
        _db.session.commit()

        return {
            "project_name": "CLIProject",
            "variant_name": "CLIVariant",
            "variant_id": str(variant.id),
        }


@pytest.fixture()
def app(tmp_path, request):
    scan_file = tmp_path / "scan_status.txt"
    scan_file.write_text("__END_OF_SCAN_SCRIPT__")
    database_uri = (
        f"sqlite:///{tmp_path / 'scans.db'}"
        if getattr(request, "param", None) == "wal" else "sqlite:///:memory:"
    )
    os.environ["FLASK_SQLALCHEMY_DATABASE_URI"] = database_uri
    try:
        application = create_app()
        application.config.update({
            "TESTING": True, "SCAN_FILE": str(scan_file),
        })
        ids = _build_db(application)
        application._test_ids = ids
        yield application
    finally:
        os.environ.pop("FLASK_SQLALCHEMY_DATABASE_URI", None)


@pytest.fixture()
def ids(app):
    return app._test_ids


def _scan_args(ids, *args):
    return ["--project", ids["project_name"], "--variant", ids["variant_name"], *args]


@pytest.mark.parametrize("command,options", [
    ("nvd-scan", ["--mode", "api"]),
    ("nvd-scan", []),
    ("osv-scan", []),
    ("sbom-cve-check-scan", []),
])
@pytest.mark.parametrize("run_id", [None, "q-cli-batch"])
def test_tool_commands_persist_run_ids(app, ids, command, options, run_id):
    engine = MagicMock()
    engine.applicable_vulns.return_value = []
    with patch("src.bin.cmd_vuln_scan.NVD_DB") as nvd, \
            patch("src.bin.cmd_vuln_scan.OSVClient") as osv, \
            patch("src.controllers.scc_engine.get_engine", return_value=engine), \
            patch("src.bin.cmd_vuln_scan.get_engine", return_value=engine):
        nvd.return_value.api_get_cves_by_cpe.return_value = []
        osv.return_value.query_by_purl.return_value = []
        runner = app.test_cli_runner()
        arguments = [command, *_scan_args(ids, *options)]
        if run_id:
            arguments += ["--run-id", run_id]
        for _ in range(2):
            result = runner.invoke(args=arguments)
            assert result.exit_code == 0, result.output

    with app.app_context():
        scans = _db.session.execute(_db.select(Scan).where(Scan.scan_type == "tool")).scalars().all()
        assert len(scans) == 2
        assert all(scan.run_id for scan in scans)
        if run_id:
            assert {scan.run_id for scan in scans} == {run_id}
        else:
            assert len({scan.run_id for scan in scans}) == 2


def test_cli_run_is_grouped_by_scan_api_with_deduplicated_counts(app, ids):
    runner = app.test_cli_runner()
    run_id = runner.invoke(args=["new-scan-run-id"]).output.strip()
    assert run_id.startswith("q-")
    assert run_id != runner.invoke(args=["new-scan-run-id"]).output.strip()
    with patch("src.bin.cmd_vuln_scan.NVD_DB") as nvd, \
            patch("src.bin.cmd_vuln_scan.OSVClient") as osv:
        nvd.extract_cve_details = _RealNvdDb.extract_cve_details
        nvd.return_value.api_get_cves_by_cpe.return_value = [{"cve": {"id": "CVE-2026-1234"}}]
        osv.return_value.query_by_purl.return_value = [{"id": "CVE-2026-1234"}]
        for command, options in [("nvd-scan", ["--mode", "api"]), ("osv-scan", [])]:
            result = runner.invoke(args=[
                command, *_scan_args(ids, *options, "--run-id", run_id),
            ])
            assert result.exit_code == 0, result.output

    invalidate_scan_list_cache()
    try:
        response = app.test_client().get(f"/api/variants/{ids['variant_id']}/scans")
        assert response.status_code == 200
        steps = [scan for scan in response.json if scan["run_id"] == run_id]
        assert len(steps) == 2
        assert steps[0]["run"] == steps[1]["run"]
        summary = steps[0]["run"]
        assert summary["sources"] == ["nvd", "osv"]
        assert summary["vuln_count"] == 1
        assert summary["finding_count"] == 2  # OSV also matches requests.
        assert set(summary["scan_ids"]) == {step["id"] for step in steps}
        assert all(scan["run"] is None for scan in response.json if scan["scan_type"] == "sbom")
    finally:
        invalidate_scan_list_cache()


@pytest.mark.parametrize("command,options", [
    ("nvd-scan", ["--mode", "api"]),
    ("nvd-scan", []),
    ("osv-scan", []),
    ("sbom-cve-check-scan", []),
])
@pytest.mark.parametrize("error", [RuntimeError("write failed"), KeyboardInterrupt()])
def test_failed_cli_step_is_removed_without_removing_completed_steps(app, ids, command, options, error):
    with app.app_context():
        completed = Scan.create("completed", uuid.UUID(ids["variant_id"]),
                                scan_type="tool", scan_source="grype", run_id="q-partial")
        completed_id = completed.id
    engine = MagicMock()
    engine.applicable_vulns.return_value = []
    with patch("src.bin.cmd_vuln_scan.NVD_DB") as nvd, \
            patch("src.bin.cmd_vuln_scan.OSVClient") as osv, \
            patch("src.controllers.scc_engine.get_engine", return_value=engine), \
            patch("src.bin.cmd_vuln_scan.get_engine", return_value=engine), \
            patch("src.bin.cmd_vuln_scan._SccBulkWriter.flush", side_effect=error), \
            patch("src.controllers.osv_ingest.create_observation_and_assessment", side_effect=error), \
            patch("src.bin.cmd_vuln_scan._persist_finding", side_effect=error):
        nvd.extract_cve_details = _RealNvdDb.extract_cve_details
        nvd.return_value.api_get_cves_by_cpe.return_value = [{"cve": {"id": "CVE-2026-1234"}}]
        osv.return_value.query_by_purl.return_value = [{"id": "CVE-2026-1234"}]
        result = app.test_cli_runner().invoke(args=[
            command, *_scan_args(ids, *options, "--run-id", "q-partial"),
        ])
        assert result.exit_code != 0

    with app.app_context():
        scans = _db.session.execute(_db.select(Scan).where(Scan.run_id == "q-partial")).scalars().all()
        assert [scan.id for scan in scans] == [completed_id]


@pytest.mark.parametrize("command", ["nvd-scan", "sbom-cve-check-scan"])
@pytest.mark.parametrize("error", [RuntimeError("after chunk"), KeyboardInterrupt()])
@pytest.mark.parametrize("failure_point", ["chunk", "completion"])
def test_failed_local_scan_rolls_back_flushed_assessments(app, ids, command, error, failure_point):
    import click
    from src.bin.cmd_vuln_scan import _SccBulkWriter
    from src.models.assessment import Assessment
    from src.models.assessment_target import AssessmentTarget
    from src.models.finding import Finding
    from tests.webapp_tests.test_scc_bulk_writer import _Computed

    with app.app_context():
        existing = Finding.get_by_vulnerability("CVE-EXISTING-1")[0]
        Assessment.create(
            status="not_affected", origin="custom",
            targets=[(uuid.UUID(ids["variant_id"]), existing.id)],
        )
        original_findings = set(_db.session.scalars(_db.select(Finding.id)))
        original_assessments = set(_db.session.scalars(_db.select(Assessment.id)))
        original_targets = _db.session.execute(_db.select(
            AssessmentTarget.assessment_id, AssessmentTarget.variant_id, AssessmentTarget.finding_id,
        )).all()
    endpoint = "/api/vulnerabilities/CVE-BARE-001/assessments"
    before = app.test_client().get(endpoint)
    assert before.status_code == 200
    engine = MagicMock()
    engine.applicable_vulns.return_value = [
        (_Computed(cve), "affected")
        for cve in ("CVE-EXISTING-1", "CVE-BARE-001", "CVE-2026-1234")
    ]
    real_flush = _SccBulkWriter.flush
    real_echo = click.echo

    def fail_after_chunk(writer):
        real_flush(writer)
        if failure_point == "chunk":
            raise error

    def echo(message=None, *args, **kwargs):
        if failure_point == "completion" and str(message).startswith("✓ Scan complete"):
            raise error
        return real_echo(message, *args, **kwargs)

    with patch("src.bin.cmd_vuln_scan.get_engine", return_value=engine), \
            patch("src.controllers.scc_engine.get_engine", return_value=engine), \
            patch.object(_SccBulkWriter, "FLUSH_THRESHOLD", 1), \
            patch.object(_SccBulkWriter, "flush", fail_after_chunk), \
            patch("src.bin.cmd_vuln_scan.click.echo", side_effect=echo):
        result = app.test_cli_runner().invoke(args=[command, *_scan_args(ids)])
    assert result.exit_code != 0
    with app.app_context():
        assert set(_db.session.scalars(_db.select(Finding.id))) == original_findings
        assert set(_db.session.scalars(_db.select(Assessment.id))) == original_assessments
        assert _db.session.execute(_db.select(
            AssessmentTarget.assessment_id, AssessmentTarget.variant_id, AssessmentTarget.finding_id,
        )).all() == original_targets
        assert all(scan.scan_type == "sbom" for scan in Scan.get_all())
    assert app.test_client().get(endpoint).json == before.json


@pytest.mark.parametrize("app", ["wal"], indirect=True)
@pytest.mark.parametrize("command", ["nvd-scan", "sbom-cve-check-scan"])
@pytest.mark.parametrize("fail_after_flush", [False, True])
def test_local_scan_releases_sqlite_writer_after_each_chunk(app, ids, command, fail_after_flush):
    from src.bin.cmd_vuln_scan import _SccBulkWriter
    from src.models.assessment import Assessment
    from src.models.finding import Finding
    from tests.webapp_tests.test_scc_bulk_writer import _Computed

    with app.app_context():
        database = _db.engine.url.database
        original_findings = set(_db.session.scalars(_db.select(Finding.id)))
        original_assessments = set(_db.session.scalars(_db.select(Assessment.id)))
        with sqlite3.connect(database) as connection:
            assert connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"

    engine = MagicMock()
    engine.applicable_vulns.return_value = [(_Computed("CVE-2026-1234"), "affected")]
    real_flush = _SccBulkWriter.flush
    concurrent_writes = []

    def flush_and_write(writer):
        real_flush(writer)
        with sqlite3.connect(database, timeout=0.1) as connection:
            connection.execute(
                "UPDATE scans SET description = 'concurrent write' WHERE scan_type = 'sbom'"
            )
        concurrent_writes.append(True)
        if fail_after_flush:
            raise RuntimeError("after concurrent write")

    with patch("src.bin.cmd_vuln_scan.get_engine", return_value=engine), \
            patch("src.controllers.scc_engine.get_engine", return_value=engine), \
            patch.object(_SccBulkWriter, "FLUSH_THRESHOLD", 1), \
            patch.object(_SccBulkWriter, "flush", flush_and_write):
        result = app.test_cli_runner().invoke(args=[command, *_scan_args(ids)])

    if fail_after_flush:
        assert isinstance(result.exception, RuntimeError), (result.output, result.exception)
        assert str(result.exception) == "after concurrent write"
        assert len(concurrent_writes) == 1
    else:
        assert result.exit_code == 0, (result.output, result.exception)
        assert len(concurrent_writes) >= 2
    with app.app_context():
        if fail_after_flush:
            assert set(_db.session.scalars(_db.select(Finding.id))) == original_findings
            assert set(_db.session.scalars(_db.select(Assessment.id))) == original_assessments
            assert not _db.session.scalars(_db.select(Scan).where(Scan.scan_type == "tool")).all()
        assert _db.session.scalar(
            _db.select(Scan.description).where(Scan.scan_type == "sbom")
        ) == "concurrent write"


@pytest.mark.parametrize("command", ["nvd-scan", "sbom-cve-check-scan"])
def test_local_engine_load_precedes_scan_creation(app, ids, command):
    def load_engine(**kwargs):
        assert not _db.session.scalars(_db.select(Scan).where(Scan.scan_type == "tool")).all()
        engine = MagicMock()
        engine.applicable_vulns.return_value = []
        return engine

    with patch("src.bin.cmd_vuln_scan.get_engine", side_effect=load_engine), \
            patch("src.controllers.scc_engine.get_engine", side_effect=load_engine):
        result = app.test_cli_runner().invoke(args=[command, *_scan_args(ids)])
    assert result.exit_code == 0, result.output


def test_history_cache_notices_observations_committed_by_another_process(app, ids):
    from src.models.finding import Finding
    from src.models.observation import Observation
    from src.routes._scan_diff import serialize_list_with_diff_cached

    invalidate_scan_list_cache()
    try:
        with app.app_context():
            scan = Scan.create("in progress", uuid.UUID(ids["variant_id"]),
                               scan_type="tool", scan_source="scc")
            scans = Scan.get_all()
            before = serialize_list_with_diff_cached("cli-progress", scans)
            assert next(item for item in before if item["id"] == str(scan.id))["finding_count"] == 0
            finding = Finding.get_by_vulnerability("CVE-EXISTING-1")[0]
            # A direct commit bypasses this process's cache invalidation hooks,
            # just like a separate CLI process writing to the shared database.
            Observation.create(finding_id=finding.id, scan_id=scan.id)
            after = serialize_list_with_diff_cached("cli-progress", scans)
            assert next(item for item in after if item["id"] == str(scan.id))["finding_count"] == 1
    finally:
        invalidate_scan_list_cache()


def test_vulnerability_refresh_does_not_create_scan_steps(app, ids):
    from src.helpers.refresh_runs import capture_source, finish_source, target_result

    def complete_refresh(ctx):
        source = ctx.op_id.rsplit(":", 1)[1]
        with capture_source(ctx.queue_id, source):
            for identifier in ctx.options["ids"]:
                target_result(source, identifier)
            _db.session.commit()
        finish_source(ctx.queue_id, source)

    jobs = {source: complete_refresh for source in ("nvd", "epss", "ghsa", "euvd")}
    with patch.dict("src.controllers.refresh_jobs.REFRESH_JOBS", jobs):
        result = app.test_cli_runner().invoke(args=[
            "refresh-vulnerability-data", *_scan_args(ids),
        ])
    assert result.exit_code == 0, result.output
    with app.app_context():
        scans = Scan.get_all()
        assert len(scans) == 1
        assert scans[0].scan_type == "sbom"
        assert scans[0].run_id is None


def test_standalone_grype_imports_get_separate_run_ids(app, ids, tmp_path):
    grype = tmp_path / "scan.grype.json"
    grype.write_text('{"matches": []}')
    for _ in range(2):
        result = app.test_cli_runner().invoke(args=[
            "merge", *_scan_args(ids, "--grype", str(grype)),
        ])
        assert result.exit_code == 0, result.output
    with app.app_context():
        scans = _db.session.execute(_db.select(Scan).where(Scan.scan_type == "tool")).scalars().all()
        assert len(scans) == 2
        assert all(scan.scan_source == "grype" and scan.run_id for scan in scans)
        assert scans[0].run_id != scans[1].run_id


@pytest.mark.parametrize("error", [RuntimeError("chunk failed"), KeyboardInterrupt()])
def test_failed_step_removes_committed_observations(app, ids, error):
    from src.helpers.scan_runs import tool_scan
    from src.models.finding import Finding
    from src.models.observation import Observation

    with app.app_context():
        finding = _db.session.execute(_db.select(Finding)).scalars().first()
        finding_id = finding.id
        with pytest.raises(type(error)):
            with tool_scan(uuid.UUID(ids["variant_id"]), "nvd", "q-failed-chunk") as scan:
                scan_id = scan.id
                Observation.create(finding_id=finding_id, scan_id=scan_id)
                _db.session.commit()
                raise error
        assert _db.session.get(Scan, scan_id) is None
        assert _db.session.execute(
            _db.select(Observation).where(Observation.scan_id == scan_id)
        ).first() is None
        assert _db.session.get(Finding, finding_id) is not None


# ---------------------------------------------------------------------------
# NVD scan CLI tests
# ---------------------------------------------------------------------------

class TestNvdScanCLI:
    """flask nvd-scan CLI command."""

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_creates_findings(self, MockNvdDb, app, ids):
        """NVD scan via CLI creates findings and a tool scan."""
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.return_value = [
            {
                "cve": {
                    "id": "CVE-2023-0001",
                    "descriptions": [
                        {"lang": "en", "value": "test vuln"}
                    ],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                "baseScore": 9.8,
                            },
                            "exploitabilityScore": 3.9,
                            "impactScore": 5.9,
                        }],
                    },
                    "references": [{"url": "https://example.com"}],
                    "weaknesses": [{"description": [{"value": "CWE-79"}]}],
                    "published": "2023-01-01T00:00:00.000",
                    "lastModified": "2023-06-01T00:00:00.000",
                    "vulnStatus": "Analyzed",
                    "configurations": [{"nodes": [{"cpeMatch": [{
                        "criteria": "cpe:2.3:a:vendor:example:*:*:*:*:*:*:*:*",
                        "vulnerable": True, "versionEndIncluding": "1.2",
                    }]}]}],
                }
            }
        ]
        MockNvdDb.extract_cve_details = _RealNvdDb.extract_cve_details

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
            "--mode", "api",
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output
        assert "CVE-2023-0001" in result.output

        # Verify scan was created in DB
        with app.app_context():
            from src.models.scan import Scan
            scans = _db.session.execute(
                _db.select(Scan).where(Scan.scan_source == "nvd")
            ).scalars().all()
            assert len(scans) >= 1
            from src.models.vulnerability import Vulnerability
            vuln = _db.session.get(Vulnerability, "CVE-2023-0001")
            assert vuln.versions_data == {
                "example (nvd-cpe-match)": {"fix": [">? 1.2"], "affected": ["<= 1.2"]}
            }
            assert vuln.nvd_versions_fetched_at is not None

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_enriches_existing_vuln(self, MockNvdDb, app, ids):
        """NVD scan enriches an existing bare CVE with description/links."""
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.return_value = [
            {
                "cve": {
                    "id": "CVE-EXISTING-1",
                    "descriptions": [
                        {"lang": "en", "value": "enriched description"}
                    ],
                    "metrics": {},
                    "references": [{"url": "https://nvd.nist.gov"}],
                    "weaknesses": [],
                }
            }
        ]
        MockNvdDb.extract_cve_details = _RealNvdDb.extract_cve_details

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
            "--mode", "api",
        ])
        assert result.exit_code == 0, result.output
        assert "CVE-EXISTING-1" in result.output

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_handles_api_error(self, MockNvdDb, app, ids):
        """NVD scan continues when API call raises an exception."""
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.side_effect = RuntimeError("API timeout")
        MockNvdDb.extract_cve_details = _RealNvdDb.extract_cve_details

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
            "--mode", "api",
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output
        assert "0 unique CVEs" in result.output

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_no_cpe_packages(self, MockNvdDb, app):
        """NVD scan on a project with no CPE packages fails gracefully."""
        from src.models.project import Project
        from src.models.variant import Variant
        from src.models.scan import Scan
        from src.models.sbom_document import SBOMDocument
        from src.models.sbom_package import SBOMPackage
        from src.models.package import Package

        with app.app_context():
            project = Project.create("NoCPE")
            variant = Variant.create("NoCPEVar", project.id)
            scan = Scan.create("scan", variant.id, scan_type="sbom")
            pkg = Package.find_or_create("nocpe-pkg", "1.0", cpe=[], purl=[])
            _db.session.commit()
            doc = SBOMDocument.create("/no.json", "no.json", scan.id)
            link = SBOMPackage.create(doc.id, pkg.id)
            link.cpe = []
            link.purl = []
            _db.session.commit()

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan", "--project", "NoCPE", "--variant", "NoCPEVar",
            "--mode", "api",
        ])
        assert result.exit_code != 0
        assert "CPE" in result.output

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_default_variant(self, MockNvdDb, app, ids):
        """NVD scan uses default variant when --variant is omitted."""
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.return_value = []
        MockNvdDb.extract_cve_details = _RealNvdDb.extract_cve_details

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan", "--project", ids["project_name"],
            "--mode", "api",
        ])
        assert result.exit_code != 0
        assert "No scans found" in result.output

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_no_cves_returned(self, MockNvdDb, app, ids):
        """NVD scan with zero results still completes successfully."""
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.return_value = []
        MockNvdDb.extract_cve_details = _RealNvdDb.extract_cve_details

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
            "--mode", "api",
        ])
        assert result.exit_code == 0, result.output
        assert "no CVEs" in result.output
        assert "Scan complete" in result.output


# ---------------------------------------------------------------------------
# OSV scan CLI tests
# ---------------------------------------------------------------------------

class TestOsvScanCLI:
    """flask osv-scan CLI command."""

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_creates_findings(self, MockOsvClient, app, ids):
        """OSV scan via CLI creates findings and a tool scan."""
        mock_instance = MockOsvClient.return_value
        mock_instance.query_by_purl.return_value = [
            {
                "id": "GHSA-test-0001",
                "summary": "test osv vuln",
                "aliases": ["CVE-2023-9999"],
                "references": [{"url": "https://example.com"}],
                "affected": [{"package": {"ecosystem": "PyPI", "name": "example"},
                              "ranges": [{"type": "GIT", "events": [{"fixed": "abcdef"}]}]}],
            }
        ]

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output

        # Verify scan was created in DB
        with app.app_context():
            from src.models.scan import Scan
            scans = _db.session.execute(
                _db.select(Scan).where(Scan.scan_source == "osv")
            ).scalars().all()
            assert len(scans) >= 1
            from src.models.osv_evidence import OSVEvidence
            evidence = _db.session.scalars(_db.select(OSVEvidence)).all()
            assert evidence
            assert {row.finding.vulnerability_id for row in evidence} == {"GHSA-TEST-0001", "CVE-2023-9999"}
            assert all(row.affected[0]["ranges"][0]["events"] == [{"fixed": "abcdef"}] for row in evidence)

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_enriches_existing_vuln(self, MockOsvClient, app, ids):
        """OSV scan enriches an existing bare CVE with description."""
        mock_instance = MockOsvClient.return_value
        # Return a vuln whose alias matches CVE-EXISTING-1 (already in DB)
        mock_instance.query_by_purl.return_value = [
            {
                "id": "GHSA-enrich-001",
                "summary": "enriched from osv",
                "aliases": ["CVE-EXISTING-1"],
                "references": [{"url": "https://osv.dev"}],
            }
        ]

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_handles_api_error(self, MockOsvClient, app, ids):
        """OSV scan continues when API call raises an exception."""
        mock_instance = MockOsvClient.return_value
        mock_instance.query_by_purl.side_effect = RuntimeError("network error")

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output
        assert "0 unique vulnerabilities" in result.output

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_failed_ingestion_removes_committed_scan_evidence(self, client, app, ids):
        from src.models.osv_evidence import OSVEvidence

        client.return_value.query_by_purl.return_value = [
            {"id": "GHSA-first", "aliases": ["CVE-2026-1111"], "affected": []},
            {"id": "GHSA-invalid", "affected": "invalid"},
        ]
        result = app.test_cli_runner().invoke(args=[
            "osv-scan", "--project", ids["project_name"], "--variant", ids["variant_name"],
        ])
        assert result.exit_code != 0
        with app.app_context():
            assert _db.session.scalars(_db.select(OSVEvidence)).all() == []
            assert _db.session.scalars(_db.select(Scan).where(Scan.scan_source == "osv")).all() == []

    @pytest.mark.parametrize("global_purls", [[], ["pkg:pypi/nopurl-pkg@1.0"]])
    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_no_purl_packages(self, MockOsvClient, app, global_purls):
        """OSV scan on a project with no PURL packages fails gracefully."""
        from src.models.project import Project
        from src.models.variant import Variant
        from src.models.scan import Scan
        from src.models.sbom_document import SBOMDocument
        from src.models.sbom_package import SBOMPackage
        from src.models.package import Package

        with app.app_context():
            project = Project.create("NoPURL")
            variant = Variant.create("NoPURLVar", project.id)
            scan = Scan.create("scan", variant.id, scan_type="sbom")
            pkg = Package.find_or_create("nopurl-pkg", "1.0", cpe=[], purl=global_purls)
            _db.session.commit()
            doc = SBOMDocument.create("/no.json", "no2.json", scan.id)
            link = SBOMPackage.create(doc.id, pkg.id)
            link.cpe = []
            link.purl = []
            _db.session.commit()

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan", "--project", "NoPURL", "--variant", "NoPURLVar",
        ])
        assert result.exit_code != 0
        assert "PURL" in result.output
        MockOsvClient.return_value.query_by_purl.assert_not_called()

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_excluded_scope_supersedes_previous_scan(self, client, app, ids, monkeypatch):
        from src.helpers.active_scans import active_scan_ids_for_variant
        from src.models.package import Package
        from src.models.observation import Observation

        variant_id = uuid.UUID(ids["variant_id"])
        with app.app_context():
            previous = Scan.create("previous OSV", variant_id, scan_type="tool", scan_source="osv")
            previous_id = previous.id
            for pkg in Package.get_all():
                pkg.name += "-native"
            _db.session.commit()
        monkeypatch.setattr("src.bin.cmd_vuln_scan.read_scan_configuration", lambda _: {"exclude_native": True})
        result = app.test_cli_runner().invoke(args=[
            "osv-scan", "--project", ids["project_name"], "--variant", ids["variant_name"], "--run-id", "empty",
        ])
        assert result.exit_code == 0, result.output
        client.return_value.query_by_purl.assert_not_called()
        with app.app_context():
            scan = _db.session.execute(_db.select(Scan).where(Scan.run_id == "empty")).scalar_one()
            assert scan.scan_source == "osv" and not scan.in_progress
            active = active_scan_ids_for_variant(variant_id)
            assert scan.id in active and previous_id not in active
            assert not _db.session.scalars(_db.select(Observation).where(Observation.scan_id == scan.id)).first()

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_default_variant(self, MockOsvClient, app, ids):
        """OSV scan uses default variant when --variant is omitted."""
        mock_instance = MockOsvClient.return_value
        mock_instance.query_by_purl.return_value = []

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan", "--project", ids["project_name"],
        ])
        # Default variant won't have scans → error
        assert result.exit_code != 0
        assert "No scans found" in result.output

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_no_vulns_returned(self, MockOsvClient, app, ids):
        """OSV scan with zero results still completes successfully."""
        mock_instance = MockOsvClient.return_value
        mock_instance.query_by_purl.return_value = []

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "no vulnerabilities" in result.output
        assert "Scan complete" in result.output


# ===========================================================================
# Additional nvd-scan branches not covered by TestNvdScanCLI
# (cmd_vuln_scan.py lines 58, 70, 148, 170, 172, 174, 176, 180, 211-212)
# ===========================================================================

class TestNvdScanCoverage:
    """Additional nvd-scan branches not covered by TestNvdScanCLI."""

    def _add_tool_scan(self, app, ids):
        """Add a 'tool' scan so the len(seen_types)>=2 early-break is triggered."""
        with app.app_context():
            from src.models.scan import Scan
            from src.models.variant import Variant
            variant = _db.session.execute(
                _db.select(Variant).where(Variant.name == ids["variant_name"])
            ).scalar_one()
            Scan.create("tool scan", variant.id, scan_type="tool")
            _db.session.commit()

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_two_scan_types_triggers_early_break(self, MockNvdDb, app, ids):
        """Having sbom+tool scans causes len(seen_types)>=2 break (line 58)."""
        self._add_tool_scan(app, ids)
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.return_value = []
        MockNvdDb.extract_cve_details = _RealNvdDb.extract_cve_details

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
            "--mode", "api",
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_no_packages_in_variant(self, MockNvdDb, app):
        """Variant with a scan but no SBOMPackages raises 'No packages' (line 70)."""
        from src.models.project import Project
        from src.models.variant import Variant
        from src.models.scan import Scan

        with app.app_context():
            project = Project.create("EmptyNVDProj")
            variant = Variant.create("EmptyNVDVar", project.id)
            Scan.create("empty scan", variant.id, scan_type="sbom")
            _db.session.commit()

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan", "--project", "EmptyNVDProj", "--variant", "EmptyNVDVar",
        ])
        assert result.exit_code != 0
        assert "No packages" in result.output

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_vuln_entry_without_id_is_skipped(self, MockNvdDb, app, ids):
        """NVD entry with no 'id' key hits the continue statement (line 148)."""
        _safe_details = {
            "description": "test vuln",
            "status": None,
            "base_score": None,
            "attack_vector": None,
            "cvss_version": None,
            "cvss_vector": None,
            "cvss_exploitability": None,
            "cvss_impact": None,
            "links": ["https://nvd.nist.gov/vuln/detail/CVE-2099-9001"],
            "publish_date": None,
            "weaknesses": None,
            "nvd_last_modified": None,
        }
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.return_value = [
            {"cve": {}},                       # no 'id' → hits continue (line 148)
            {"cve": {"id": "CVE-2099-9001"}},  # valid entry processed after
        ]
        MockNvdDb.extract_cve_details = staticmethod(lambda cve: _safe_details)

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
            "--mode", "api",
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_enriches_bare_vuln_all_fields(self, MockNvdDb, app, ids):
        """NVD scan fills description/status/publish_date/attack_vector/weaknesses
        on an existing bare vuln (lines 170, 172, 174, 176, 180)."""
        import datetime
        _details = {
            "description": "freshly described",
            "status": "Analyzed",
            "base_score": None,
            "attack_vector": "NETWORK",
            "cvss_version": None,
            "cvss_vector": None,
            "cvss_exploitability": None,
            "cvss_impact": None,
            "links": ["https://example.com"],
            "publish_date": datetime.date(2024, 1, 1),
            "weaknesses": ["CWE-79"],
            "nvd_last_modified": None,
        }
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.return_value = [
            {"cve": {"id": "CVE-BARE-001"}},
        ]
        MockNvdDb.extract_cve_details = staticmethod(lambda cve: _details)

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "nvd-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
            "--mode", "api",
        ])
        assert result.exit_code == 0, result.output

        with app.app_context():
            from src.models.vulnerability import Vulnerability
            vuln = _db.session.get(Vulnerability, "CVE-BARE-001")
            assert vuln.description == "freshly described"

    @patch("src.bin.cmd_vuln_scan.NVD_DB")
    def test_nvd_scan_metrics_exception_swallowed(self, MockNvdDb, app, ids):
        """MetricsModel.from_cvss failure is silently swallowed (lines 211-212)."""
        _details_with_score = {
            "description": "metric test",
            "status": None,
            "base_score": 9.8,
            "attack_vector": None,
            "cvss_version": "3.1",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_exploitability": 3.9,
            "cvss_impact": 5.9,
            "links": [],
            "publish_date": None,
            "weaknesses": None,
            "nvd_last_modified": None,
        }
        mock_instance = MockNvdDb.return_value
        mock_instance.api_get_cves_by_cpe.return_value = [
            {"cve": {"id": "CVE-2099-METRICS"}},
        ]
        MockNvdDb.extract_cve_details = staticmethod(lambda cve: _details_with_score)

        with patch("src.models.metrics.Metrics.from_cvss", side_effect=ValueError("bad cvss")):
            runner = app.test_cli_runner()
            result = runner.invoke(args=[
                "nvd-scan",
                "--project", ids["project_name"],
                "--variant", ids["variant_name"],
                "--mode", "api",
            ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output


# ===========================================================================
# Additional osv-scan branches not covered by TestOsvScanCLI
# (cmd_vuln_scan.py lines 286, 298, 363, 388)
# ===========================================================================

class TestOsvScanCoverage:
    """Additional osv-scan branches not covered by TestOsvScanCLI."""

    def _add_tool_scan(self, app, ids):
        with app.app_context():
            from src.models.scan import Scan
            from src.models.variant import Variant
            variant = _db.session.execute(
                _db.select(Variant).where(Variant.name == ids["variant_name"])
            ).scalar_one()
            Scan.create("tool scan", variant.id, scan_type="tool")
            _db.session.commit()

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_two_scan_types_triggers_early_break(self, MockOsvClient, app, ids):
        """Having sbom+tool scans causes len(seen_types)>=2 break (line 286)."""
        self._add_tool_scan(app, ids)
        mock_instance = MockOsvClient.return_value
        mock_instance.query_by_purl.return_value = []

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_no_packages_in_variant(self, MockOsvClient, app):
        """Variant with a scan but no SBOMPackages raises 'No packages' (line 298)."""
        from src.models.project import Project
        from src.models.variant import Variant
        from src.models.scan import Scan

        with app.app_context():
            project = Project.create("EmptyOSVProj")
            variant = Variant.create("EmptyOSVVar", project.id)
            Scan.create("empty scan", variant.id, scan_type="sbom")
            _db.session.commit()

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan", "--project", "EmptyOSVProj", "--variant", "EmptyOSVVar",
        ])
        assert result.exit_code != 0
        assert "No packages" in result.output

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_vuln_entry_without_id_is_skipped(self, MockOsvClient, app, ids):
        """OSV entry with empty/absent 'id' hits the continue statement (line 363)."""
        mock_instance = MockOsvClient.return_value
        mock_instance.query_by_purl.return_value = [
            {},  # no 'id' → hits continue
            {"id": "GHSA-valid-0001", "summary": "valid vuln", "aliases": [], "references": []},
        ]

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output

    @patch("src.bin.cmd_vuln_scan.OSVClient")
    def test_osv_scan_enriches_existing_vuln_without_description(self, MockOsvClient, app, ids):
        """OSV scan updates an existing vuln that has no description (line 388)."""
        mock_instance = MockOsvClient.return_value
        # CVE-BARE-001 is in DB with description=None; return it as alias
        mock_instance.query_by_purl.return_value = [
            {
                "id": "GHSA-enrich-bare-osv",
                "summary": "enriched from osv scan",
                "aliases": ["CVE-BARE-001"],
                "references": [],
            }
        ]

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "osv-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output

        with app.app_context():
            from src.models.vulnerability import Vulnerability
            updated = _db.session.get(Vulnerability, "CVE-BARE-001")
            assert updated.description == "enriched from osv scan"


# ---------------------------------------------------------------------------
# sbom-cve-check scan CLI tests
# ---------------------------------------------------------------------------

class TestSccScanCLI:
    """flask sbom-cve-check-scan CLI command (engine is fully mocked)."""

    @patch("src.controllers.scc_engine.get_engine")
    def test_scc_scan_creates_findings(self, mock_get_engine, app, ids):
        """sbom-cve-check-scan records findings and assessments via the bulk writer."""
        from src.bin.cmd_vuln_scan import _SccBulkWriter
        from unittest.mock import MagicMock

        class _FakeComputed:
            _id = "CVE-2024-SCC-001"
            description = "scc vuln"
            date_published = None
            date_modified = None
            external_refs = []
            cvss_metrics = []

            class _FakeAssessment:
                status_notes = "engine note"

            vex_assessment = _FakeAssessment()

            @property
            def identifier(self):
                return self._id

        fake_engine = MagicMock()
        fake_engine.applicable_vulns.return_value = [
            (_FakeComputed(), "affected")
        ]
        mock_get_engine.return_value = fake_engine

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "sbom-cve-check-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "Scan complete" in result.output

        with app.app_context():
            from src.models.scan import Scan
            scans = _db.session.execute(
                _db.select(Scan).where(Scan.scan_source == "scc")
            ).scalars().all()
            assert len(scans) >= 1

    @patch("src.controllers.scc_engine.get_engine")
    def test_scc_scan_no_vulns(self, mock_get_engine, app, ids):
        """sbom-cve-check-scan with an engine that returns nothing completes without error."""
        fake_engine = MagicMock()
        fake_engine.applicable_vulns.return_value = []
        mock_get_engine.return_value = fake_engine

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "sbom-cve-check-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "0 unique vulnerabilities" in result.output

    @patch("src.controllers.scc_engine.get_engine")
    def test_scc_scan_engine_exception_per_package(self, mock_get_engine, app, ids):
        """Exception from applicable_vulns for one package is logged and scan continues."""
        fake_engine = MagicMock()
        fake_engine.applicable_vulns.side_effect = RuntimeError("engine exploded")
        mock_get_engine.return_value = fake_engine

        runner = app.test_cli_runner()
        result = runner.invoke(args=[
            "sbom-cve-check-scan",
            "--project", ids["project_name"],
            "--variant", ids["variant_name"],
        ])
        assert result.exit_code == 0, result.output
        assert "ERROR" in result.output


# ---------------------------------------------------------------------------
# Export scope helper tests
# ---------------------------------------------------------------------------

class TestExportScope:
    """Cover helpers/export_scope.py (lines 49, 58-73)."""

    def test_as_uuid_with_uuid_object(self, app):
        import uuid
        with app.app_context():
            from src.helpers.export_scope import _as_uuid
            uid = uuid.uuid4()
            assert _as_uuid(uid) is uid

    def test_as_uuid_with_string(self, app):
        import uuid
        with app.app_context():
            from src.helpers.export_scope import _as_uuid
            uid = uuid.uuid4()
            result = _as_uuid(str(uid))
            assert result == uid
            assert isinstance(result, uuid.UUID)

    def test_compute_export_scope_neither_returns_none(self, app):
        with app.app_context():
            from src.helpers.export_scope import compute_export_scope
            assert compute_export_scope() is None

    def test_compute_export_scope_by_variant(self, app):
        from src.models.project import Project
        from src.models.variant import Variant
        with app.app_context():
            project = Project.create("ScopeProj")
            variant = Variant.create("ScopeVar", project.id)
            _db.session.commit()

            from src.helpers.export_scope import compute_export_scope, ExportScope
            scope = compute_export_scope(variant_id=variant.id)
            assert isinstance(scope, ExportScope)
            assert variant.id in scope.variant_ids

    def test_compute_export_scope_by_project(self, app):
        from src.models.project import Project
        from src.models.variant import Variant
        with app.app_context():
            project = Project.create("ScopeProjP")
            variant = Variant.create("ScopeVarP", project.id)
            _db.session.commit()

            from src.helpers.export_scope import compute_export_scope, ExportScope
            scope = compute_export_scope(project_id=project.id)
            assert isinstance(scope, ExportScope)
            assert variant.id in scope.variant_ids
