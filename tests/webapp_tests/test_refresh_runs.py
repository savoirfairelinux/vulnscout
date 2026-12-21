# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only
"""Refresh artifacts are exact, immutable, scoped, and honest about coverage."""

import csv
import io
import json
import os
import threading
import time
import urllib.error
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import ANY, patch

import pytest
from sqlalchemy import event, text

from src.bin.webapp import create_app
from src.controllers.job_context import CancelledError, JobContext
from src.controllers.refresh_jobs import run_epss_refresh, run_nvd_refresh
from src.extensions import db
from src.helpers.refresh_runs import capture_source, create_run, finish_source, source_statuses, target_result
from src.models import (
    Finding, Observation, Package, Project, Scan, SBOMDocument, SBOMObservation, SBOMPackage, Variant, Vulnerability,
)
from src.models.metrics import Metrics
from src.models.refresh_run import RefreshChange, RefreshRun, RefreshRunSource, RefreshTarget
from src.models.time_estimate import TimeEstimate
from src.models.vulnerability_history import VulnerabilityHistory
from sqlalchemy.orm import Session
from . import setup_demo_db

CVE = "CVE-2020-35492"
PROJECT = "11111111-1111-1111-1111-111111111111"
VARIANT = "22222222-2222-2222-2222-222222222222"


@pytest.fixture()
def app(monkeypatch, tmp_path):
    (tmp_path / "status").write_text("__END_OF_SCAN_SCRIPT__")
    monkeypatch.setenv("FLASK_SQLALCHEMY_DATABASE_URI", os.getenv(
        "VULNSCOUT_TEST_POSTGRES_URI", f"sqlite:///{tmp_path / 'database.db'}",
    ))
    monkeypatch.setenv("FLASK_TESTING", "true")
    monkeypatch.setenv("FLASK_SCAN_FILE", str(tmp_path / "status"))
    application = create_app()
    setup_demo_db(application)
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


def _change(run_id, score, *, source="epss"):
    with capture_source(run_id, source):
        record = db.session.get(Vulnerability, CVE)
        record.epss_score = score
        target_result(source, CVE)
        db.session.commit()


@pytest.mark.parametrize("length", [39, 128])
def test_caller_run_id_fits_history_and_preserves_changes_on_postgresql(postgres_app, length):
    with postgres_app.app_context():
        Vulnerability.create_record(id=CVE, epss_score=0.1)
        invalid_id = "x" * length
        with pytest.raises(ValueError, match="up to 38"):
            create_run({"epss": [CVE]}, run_id=invalid_id)
        assert db.session.get(RefreshRun, invalid_id) is None

        run = create_run({"epss": [CVE]}, run_id="caller-" + "x" * 31)
        _change(run, 0.8)
        finish_source(run, "epss")
        db.session.expire_all()
        assert float(db.session.get(Vulnerability, CVE).epss_score) == pytest.approx(0.8)
        history = db.session.scalar(db.select(VulnerabilityHistory).where(
            VulnerabilityHistory.queue_id == run, VulnerabilityHistory.field == "epss_score",
        ))
        assert history.old_value == pytest.approx(0.1)
        change = db.session.scalar(db.select(RefreshChange).where(RefreshChange.run_id == run))
        assert change.snapshot["before"] == pytest.approx(0.1)
        assert change.snapshot["after"] == pytest.approx(0.8)


def _wait_for_postgres_overlap(engine, pid, source_updated=None):
    deadline = time.monotonic() + 10
    with engine.connect() as connection:
        while time.monotonic() < deadline:
            if source_updated is not None and source_updated.is_set():
                return False
            if connection.scalar(text("SELECT cardinality(pg_blocking_pids(:pid)) > 0"), {"pid": pid}):
                return True
            time.sleep(0.01)
    raise AssertionError("The second connection neither updated its source nor waited for the first writer")


@pytest.mark.parametrize("metric", [False, True])
def test_overlapping_postgresql_refreshes_capture_the_locked_predecessor(postgres_app, metric):
    with postgres_app.app_context():
        Vulnerability.create_record(id=CVE, epss_score=0.1)
        metric_record = Metrics.create(vulnerability_id=CVE, version="3.1", author="provider", score=5)
        model, identifier, field = (Metrics, metric_record.id, "score") if metric else (Vulnerability, CVE, "epss_score")
        source = "nvd" if metric else "epss"
        first_value, second_value = (6, 7) if metric else (0.2, 0.3)
        first_run = create_run({source: [CVE]}, run_id="overlap-first")
        second_run = create_run({source: [CVE]}, run_id="overlap-second")
        engine = db.engine
        loaded = threading.Event()
        write = threading.Event()
        second_pid = []
        errors = []

        def second_writer():
            try:
                with Session(engine) as session:
                    record = session.get(model, identifier)
                    second_pid.append(session.scalar(text("SELECT pg_backend_pid()")))
                    loaded.set()
                    assert write.wait(10)
                    with capture_source(second_run, source):
                        setattr(record, field, second_value)
                        session.commit()
            except BaseException as exc:
                errors.append(exc)

        with Session(engine) as first:
            record = first.get(model, identifier)
            worker = threading.Thread(target=second_writer)
            worker.start()
            try:
                assert loaded.wait(10)
                with capture_source(first_run, source):
                    setattr(record, field, first_value)
                    first.flush()
                    write.set()
                    assert _wait_for_postgres_overlap(engine, second_pid[0])
                    first.commit()
            finally:
                write.set()
                first.rollback()
                worker.join(15)
        assert not worker.is_alive()
        assert not errors
        changes = db.session.scalars(db.select(RefreshChange).where(
            RefreshChange.run_id == second_run,
        )).all()
        assert len(changes) == 1
        before, after = changes[0].snapshot["before"], changes[0].snapshot["after"]
        if metric:
            before, after = before["score"], after["score"]
        assert (before, after) == pytest.approx((first_value, second_value))


def test_concurrent_postgresql_cancellations_finish_the_parent_run(postgres_app):
    with postgres_app.app_context():
        Vulnerability.create_record(id=CVE, epss_score=0.1)
        run = create_run({"nvd": [CVE], "epss": [CVE]}, run_id="cancel-overlap")
        engine = db.engine
        source_updated = [threading.Event(), threading.Event()]
        second_connected = threading.Event()
        release = threading.Event()
        decisions = threading.Barrier(2)
        concurrent_sources = [False]
        second_pid = []
        errors = []

        def pause_after_source_write(_connection, _cursor, statement, _parameters, _context, _executemany):
            name = threading.current_thread().name
            if name not in ("refresh-cancel-0", "refresh-cancel-1"):
                return
            index = int(name[-1])
            if statement.startswith("UPDATE refresh_run_sources"):
                source_updated[index].set()
                assert release.wait(10)
            elif statement.startswith("UPDATE refresh_runs SET finished_at") and concurrent_sources[0]:
                decisions.wait(10)

        def cancel(index, source):
            try:
                with postgres_app.app_context():
                    pid = db.session.scalar(text("SELECT pg_backend_pid()"))
                    if index == 1:
                        second_pid.append(pid)
                        second_connected.set()
                    finish_source(run, source, "cancelled", "Cancelled before start")
            except BaseException as exc:
                errors.append(exc)

        workers = [threading.Thread(target=cancel, args=(index, source), name=f"refresh-cancel-{index}")
                   for index, source in enumerate(("nvd", "epss"))]
        event.listen(engine, "after_cursor_execute", pause_after_source_write)
        try:
            workers[0].start()
            assert source_updated[0].wait(10)
            workers[1].start()
            assert second_connected.wait(10)
            blocked = _wait_for_postgres_overlap(engine, second_pid[0], source_updated[1])
            concurrent_sources[0] = not blocked
            release.set()
            for worker in workers:
                worker.join(15)
        finally:
            release.set()
            decisions.abort()
            for worker in workers:
                if worker.ident is not None:
                    worker.join(15)
            event.remove(engine, "after_cursor_execute", pause_after_source_write)
        assert all(not worker.is_alive() for worker in workers)
        assert not errors
        db.session.expire_all()
        assert source_statuses(run) == {"nvd": "incomplete", "epss": "incomplete"}
        assert db.session.get(RefreshRun, run).finished_at is not None


@pytest.mark.parametrize("scope", [{}, {"project_id": PROJECT}, {"variant_id": VARIANT}])
def test_latest_without_refresh_history_is_a_successful_empty_result(client, scope):
    latest = client.get("/api/refresh-runs/latest", query_string=scope)
    assert latest.status_code == 200
    assert latest.get_json() is None
    listing = client.get("/api/refresh-runs", query_string=scope)
    assert listing.status_code == 200
    assert listing.get_json()["runs"] == []
    assert listing.get_json()["total"] == 0
    assert client.get("/api/refresh-runs/missing", query_string=scope).status_code == 404
    assert client.get("/api/refresh-runs/missing/export", query_string=scope).status_code == 404


def test_exact_run_is_immutable_and_latest_uses_coverage_even_unchanged(app, client):
    with app.app_context():
        first = create_run({"epss": [CVE]}, run_id="first")
        _change(first, 0.4)
        finish_source(first, "epss")
    frozen = client.get("/api/refresh-runs/first").get_json()
    with app.app_context():
        second = create_run({"epss": [CVE]}, run_id="second")
        _change(second, 0.4)
        finish_source(second, "epss")
        record = db.session.get(Vulnerability, CVE)
        record.epss_score = 0.99
        db.session.commit()
    assert client.get("/api/refresh-runs/first").get_json() == frozen
    latest = client.get("/api/refresh-runs/latest", query_string={"vuln_id": CVE, "project_id": PROJECT}).get_json()
    assert latest["run_id"] == second
    assert latest["status"] == "complete"
    assert latest["changes"] == []
    assert latest["coverage"][0]["status"] == "complete"
    assert frozen["changes"][0]["before"] == pytest.approx(0.31132)
    assert frozen["changes"][0]["after"] == 0.4
    assert client.get("/api/refresh-runs/missing").status_code == 404


def test_interleaved_runs_attribute_each_transaction_not_global_baseline(app, client):
    with app.app_context():
        a = create_run({"epss": [CVE]}, run_id="a")
        b = create_run({"nvd": [CVE]}, run_id="b")
        with capture_source(a, "epss"):
            record = db.session.get(Vulnerability, CVE)
            record.epss_score = 0.5
            db.session.commit()
            with capture_source(b, "nvd"):
                record.description = "interleaved"
                target_result("nvd", CVE)
                db.session.commit()
            record.epss_score = 0.6
            target_result("epss", CVE)
            db.session.commit()
        finish_source(a, "epss")
        finish_source(b, "nvd")
    a_rows = client.get("/api/refresh-runs/a").get_json()["changes"]
    b_rows = client.get("/api/refresh-runs/b").get_json()["changes"]
    assert [row["field"] for row in a_rows] == ["epss_score", "epss_score"]
    assert [row["source"] for row in a_rows] == ["epss", "epss"]
    assert [(row["field"], row["source"], row["after"]) for row in b_rows] == [
        ("description", "nvd", "interleaved"),
    ]


@pytest.mark.parametrize("queued", [False, True])
def test_captured_refresh_remains_available_in_last_refresh_history_export(app, client, queued):
    with app.app_context():
        run = create_run({"epss": [CVE]})
        if queued:
            with patch("src.controllers.refresh_jobs.EPSS_DB") as api:
                api.return_value.api_get_epss_batch.return_value = {CVE: {"score": 0.8}}
                run_epss_refresh(JobContext("cli-refresh:epss", {"ids": [CVE]}, run))
        else:
            _change(run, 0.8)
            finish_source(run, "epss")
    response = client.get("/api/vulnerabilities/history/export",
                          query_string={"last_refresh": "true", "vuln_id": CVE})
    assert response.status_code == 200
    rows = response.get_json()["history"]
    assert [(row["field"], row["value"]) for row in rows] == [("epss_score", 0.8)]


def test_shared_cve_visibility_is_captured_and_package_links_are_scope_filtered(app, client):
    with app.app_context():
        project = Project(id=uuid.uuid4(), name="other")
        variant = Variant(id=uuid.uuid4(), name="other", project_id=project.id)
        scan = Scan(id=uuid.uuid4(), variant_id=variant.id, scan_type="sbom")
        finding = db.session.scalar(db.select(Finding).where(Finding.vulnerability_id == CVE))
        db.session.add_all([project, variant, scan])
        db.session.flush()
        db.session.add(Observation(finding_id=finding.id, scan_id=scan.id))
        db.session.commit()
        other_id = str(project.id)
        run = create_run({"epss": [CVE]})
        _change(run, 0.7)
        finish_source(run, "epss")
        scoped = create_run({"epss": [CVE]}, scope={"project_id": PROJECT, "variant_id": None})
        _change(scoped, 0.6)
        finish_source(scoped, "epss")
        # Removing the live association must not change the retained artifact.
        db.session.delete(scan)
        db.session.commit()
    data = client.get(f"/api/refresh-runs/{run}", query_string={"project_id": other_id}).get_json()
    assert data["summary"]["refreshed_vulnerabilities"] == 1
    assert data["changes"][0]["packages"][0]["project_id"] == other_id
    assert all(package["project_id"] == other_id for package in data["coverage"][0]["packages"])
    assert client.get(f"/api/refresh-runs/{run}", query_string={"project_id": str(uuid.uuid4())}).status_code == 404
    assert client.get("/api/refresh-runs/latest", query_string={"project_id": other_id}).get_json()["run_id"] == run
    # A run started from another project is not listed even when it shares a CVE.
    listed = client.get("/api/refresh-runs", query_string={"project_id": other_id}).get_json()["runs"]
    assert [item["run_id"] for item in listed] == [run]
    assert client.get(f"/api/refresh-runs/{scoped}", query_string={"project_id": other_id}).status_code == 404
    assert client.get(f"/api/refresh-runs/{scoped}/metadata",
                      query_string={"project_id": other_id}).status_code == 404
    listed = client.get("/api/refresh-runs", query_string={"project_id": PROJECT}).get_json()["runs"]
    assert {item["run_id"] for item in listed} == {run, scoped}


@pytest.mark.parametrize("deferred", [False, True])
def test_comparison_history_excludes_newer_run_and_provider_from_unselected_sibling(app, client, deferred):
    with app.app_context():
        finding = db.session.scalar(db.select(Finding).where(Finding.vulnerability_id == CVE))
        variants = [Variant(id=uuid.uuid4(), name=name, project_id=uuid.UUID(PROJECT))
                    for name in ("selected sibling", "unselected sibling")]
        db.session.add_all(variants)
        db.session.flush()
        for variant in variants:
            scan = Scan(id=uuid.uuid4(), variant_id=variant.id, scan_type="sbom")
            db.session.add(scan)
            db.session.flush()
            db.session.add(Observation(finding_id=finding.id, scan_id=scan.id))
        db.session.commit()
        selected, unselected = (str(variant.id) for variant in variants)
        sibling_scope = {"project_id": PROJECT, "variant_id": unselected}
        older = create_run({"epss": [CVE], "nvd": [CVE]}, scope={
            "source_scopes": {"epss": {"project_id": PROJECT, "variant_id": VARIANT}, "nvd": sibling_scope},
        })
        _change(older, 0.7)
        finish_source(older, "epss")
        with capture_source(older, "nvd"):
            db.session.add(Metrics(vulnerability_id=CVE, version="3.1", author="provider",
                                   score=9.8, vector="CVSS:3.1/AV:N"))
            target_result("nvd", CVE)
            db.session.commit()
        finish_source(older, "nvd")
        newer = create_run({"epss": [CVE]}, scope=(
            {"project_id": PROJECT, "variant_id": None, "variants": [sibling_scope]} if deferred else sibling_scope
        ))
        _change(newer, 0.6)
        finish_source(newer, "epss")

    project = {"project_id": PROJECT, "vuln_id": CVE}
    assert client.get("/api/refresh-runs/latest", query_string=project).get_json()["run_id"] == newer
    scope = {**project, "variant_ids": f"{VARIANT},{selected}"}
    latest = client.get("/api/refresh-runs/latest", query_string=scope).get_json()
    assert latest["run_id"] == older
    assert latest["source_status"] == {"epss": "complete"}
    assert latest["total"] == 1
    for rows in (latest["changes"], latest["coverage"]):
        assert [row["source"] for row in rows] == ["epss"]
        assert {package["variant_id"] for package in rows[0]["packages"]} == {VARIANT, selected}
    assert client.get(f"/api/refresh-runs/{newer}", query_string=scope).status_code == 404
    assert [run["run_id"] for run in client.get("/api/refresh-runs", query_string=scope).get_json()["runs"]] == [older]


@pytest.mark.parametrize("scope", [{"variant_ids": ""}, {"variant_ids": VARIANT, "variant_id": VARIANT}])
def test_invalid_refresh_run_variant_scope_does_not_fall_back_to_broader_view(client, scope):
    assert client.get("/api/refresh-runs/latest", query_string=scope).status_code == 400


def test_mixed_batch_sources_are_visible_only_in_their_initiating_project(app, client):
    with app.app_context():
        project = Project(id=uuid.uuid4(), name="other")
        variant = Variant(id=uuid.uuid4(), name="other", project_id=project.id)
        scan = Scan(id=uuid.uuid4(), variant_id=variant.id, scan_type="sbom")
        finding = db.session.scalar(db.select(Finding).where(Finding.vulnerability_id == CVE))
        db.session.add_all([project, variant, scan])
        db.session.flush()
        db.session.add(Observation(finding_id=finding.id, scan_id=scan.id))
        db.session.commit()
        other_id = str(project.id)
        scope = {"project_id": None, "variant_id": None, "variants": [], "source_scopes": {
            "euvd": {"project_id": PROJECT, "variant_id": None},
            "epss": {"project_id": other_id, "variant_id": None},
        }}
        run = create_run({"euvd": [CVE], "epss": [CVE]}, scope=scope)
        for source in ("euvd", "epss"):
            with capture_source(run, source):
                target_result(source, CVE)
            finish_source(run, source)
    for project_id, source in ((PROJECT, "euvd"), (other_id, "epss")):
        listed = client.get("/api/refresh-runs", query_string={"project_id": project_id}).get_json()["runs"]
        assert [item["run_id"] for item in listed] == [run]
        data = client.get(f"/api/refresh-runs/{run}", query_string={"project_id": project_id}).get_json()
        assert [entry["source"] for entry in data["coverage"]] == [source]
        assert client.get(f"/api/refresh-runs/{run}/export",
                          query_string={"project_id": project_id}).status_code == 200
    assert client.get("/api/refresh-runs", query_string={"project_id": str(uuid.uuid4())}).get_json()["runs"] == []
    unscoped = client.get(f"/api/refresh-runs/{run}").get_json()
    assert set(unscoped["source_status"]) == {"euvd", "epss"}


def test_mixed_batch_metadata_and_status_follow_the_initiating_provider(app, client):
    with app.app_context():
        other_id = str(uuid.uuid4())
        scope = {"project_id": None, "variant_id": None, "variants": [], "source_scopes": {
            "euvd": {"project_id": PROJECT, "variant_id": None},
            "epss": {"project_id": other_id, "variant_id": None},
        }}
        run = create_run({"euvd": [CVE], "epss": [CVE]}, scope=scope)
        with capture_source(run, "euvd"):
            target_result("euvd", CVE)
        finish_source(run, "euvd")
    pending = client.get(f"/api/refresh-runs/{run}", query_string={"project_id": PROJECT}).get_json()
    assert (pending["status"], pending["finished_at"]) == ("running", None)
    assert pending["source_status"] == {"euvd": "complete"}
    with app.app_context():
        with capture_source(run, "epss"):
            target_result("epss", CVE, "failed", "HTTP 500")
        finish_source(run, "epss", "failed", "HTTP 500")
    listed = client.get("/api/refresh-runs", query_string={"project_id": PROJECT}).get_json()["runs"][0]
    detail = client.get(f"/api/refresh-runs/{run}", query_string={"project_id": PROJECT}).get_json()
    exported = client.get(f"/api/refresh-runs/{run}/export", query_string={"project_id": PROJECT}).get_json()
    for data in (listed, detail, exported):
        assert data["sources"] == ["euvd"]
        assert data["source_status"] == {"euvd": "complete"}
        assert data["scope"]["source_scopes"] == {"euvd": {"project_id": PROJECT, "variant_id": None}}
        assert other_id not in json.dumps(data)
    assert detail["status"] == "complete"
    assert client.get(f"/api/refresh-runs/{run}").get_json()["status"] == "incomplete"


def test_first_enrichment_cvss_identity_and_pagination_filters(app, client):
    with app.app_context():
        record = db.session.get(Vulnerability, CVE)
        record.epss_score = None
        db.session.commit()
        run = create_run({"epss": [CVE], "nvd": [CVE]})
        _change(run, 0)
        finish_source(run, "epss")
        with capture_source(run, "nvd"):
            db.session.add(Metrics(vulnerability_id=CVE, version="3.1", author="provider",
                                   score=9.8, vector="CVSS:3.1/AV:N"))
            target_result("nvd", CVE)
            db.session.commit()
        finish_source(run, "nvd")
    data = client.get(f"/api/refresh-runs/{run}", query_string={"limit": 1}).get_json()
    assert data["total"] == 2 and len(data["changes"]) == 1
    assert data["summary"]["changed_vulnerabilities"] == 1
    assert data["summary"]["refreshed_vulnerabilities"] == 1
    assert data["summary"]["first_enrichments"] == 2
    metric = client.get(f"/api/refresh-runs/{run}", query_string={"offset": 1}).get_json()["changes"][0]
    assert metric["field"].startswith("cvss:3.1:provider:")
    assert metric["after"] == {"score": 9.8, "vector": "CVSS:3.1/AV:N"}
    params = {"source": "nvd", "kind": "first_enrichment", "change_type": "addition"}
    assert client.get(f"/api/refresh-runs/{run}", query_string=params).get_json()["total"] == 1
    assert len(data["coverage"]) == 2


def _add_refresh_scope_ids(app, identifiers):
    with app.app_context():
        original = db.session.scalar(db.select(Finding).where(Finding.vulnerability_id == CVE))
        observation = db.session.scalar(db.select(Observation).where(Observation.finding_id == original.id))
        package_id, scan_id = original.package_id, observation.scan_id
        for identifier in identifiers:
            Vulnerability.create_record(id=identifier)
            finding = Finding.get_or_create(package_id, identifier)
            db.session.add(Observation(finding_id=finding.id, scan_id=scan_id))
        db.session.commit()


@pytest.mark.parametrize("scenario", ["mixed", "missing", "missing-and-failed", "unsupported-only", "deferred"])
def test_queued_provider_applicability_keeps_skips_and_real_gaps(app, client, monkeypatch, request, scenario):
    from src.controllers import refresh_jobs as jobs
    from src.controllers.operation_queue import _Job, queue
    from src.controllers.operation_registry import registry

    registry.clear()
    request.addfinalizer(registry.clear)
    unsupported = "GHSA-ABCD-1234-5678"
    baseline = "GHSA-ABCD-1234-9999"
    missing = ["CVE-2099-1111", "CVE-2099-1112", "CVE-2099-1113"]
    has_missing = scenario in ("missing", "missing-and-failed")
    applicable = missing if has_missing else ([] if scenario == "unsupported-only" else [CVE])
    _add_refresh_scope_ids(app, [unsupported, baseline, *(missing if has_missing else [])])

    submitted = []
    monkeypatch.setattr(type(queue), "submit", lambda self, **kwargs: submitted.append(_Job(**kwargs)))
    scope = {"project_id": PROJECT, "variant_id": VARIANT}
    if scenario == "deferred":
        targets = {"variant_ids": [VARIANT], "exclude_ids": [baseline.lower()]}
    else:
        targets = {"ids": [*applicable, unsupported]}
    payload = [{"kind": "refresh", "source": source, **targets, "options": scope} for source in ("nvd", "epss")]
    if has_missing:
        payload.append({"kind": "refresh", "source": "euvd", "ids": applicable, "options": scope})
    response = client.post("/api/operations", json={"jobs": payload})
    assert response.status_code == 202
    run = response.get_json()["queue_id"]
    url = f"/api/refresh-runs/{run}"
    queued = client.get(url, query_string=scope).get_json()
    assert queued["status"] == "running"
    expected_queued_ids = set() if scenario == "deferred" else {*applicable, unsupported}
    for source in ("nvd", "epss"):
        assert {row["vuln_id"] for row in queued["coverage"] if row["source"] == source} == expected_queued_ids

    with patch.object(jobs, "_get_scc_engine") as engine, \
            patch.object(jobs, "_refresh_nvd_record", side_effect=lambda cve, *_: cve == CVE) as nvd, \
            patch.object(jobs, "EPSS_DB") as epss, patch.object(jobs, "EUVD_DB") as euvd:
        epss.return_value.api_get_epss_batch.return_value = {CVE: {"score": 0.8}} if CVE in applicable else {}
        if scenario == "missing-and-failed":
            monkeypatch.setattr(jobs, "EPSS_BATCH_SIZE", 2)
            epss.return_value.api_get_epss_batch.side_effect = [{}, OSError("DNS lookup failed")]
        euvd.return_value.get_full_mapping.return_value = {CVE: "EUVD-2099-1111"}
        euvd.return_value.get_mapping.return_value = {}
        for job in submitted:
            queue._run_body(job)
            assert registry.get(job.op_id)["status"] == "done"
        assert [call.args[0] for call in nvd.call_args_list] == applicable
        if scenario == "missing-and-failed":
            assert [call.args[0] for call in epss.return_value.api_get_epss_batch.call_args_list] == [
                missing[:2], missing[2:],
            ]
        elif applicable:
            epss.return_value.api_get_epss_batch.assert_called_once_with(applicable, check_cancelled=ANY)
        else:
            engine.assert_not_called()
            epss.assert_not_called()

    data = client.get(url, query_string=scope).get_json()
    status = "incomplete" if scenario == "missing-and-failed" else "complete"
    assert data["status"] == status
    expected_sources = {"nvd": "complete", "epss": status}
    if has_missing:
        expected_sources["euvd"] = "complete"
        assert {row["vuln_id"] for row in data["coverage"] if row["source"] == "euvd"
                and row["status"] == "complete"} == set(missing)
        assert data["summary"]["total_changes"] == 0
    assert data["source_status"] == expected_sources
    assert data["summary"]["refreshed_vulnerabilities"] == len(applicable)
    assert data["summary"]["no_record_vulnerabilities"] == (len(missing) if has_missing else 0)
    with patch("src.routes.refresh_runs.artifact", side_effect=AssertionError("Artifact must not be loaded")):
        metadata = client.get(f"{url}/metadata", query_string=scope)
    assert metadata.status_code == 200
    assert metadata.get_json() == {
        key: value for key, value in data.items() if key not in {"coverage", "changes", "total", "limit", "offset"}
    }
    for source in ("nvd", "epss"):
        outcomes = {(row["vuln_id"], row["status"], row["error"])
                    for row in data["coverage"] if row["source"] == source}
        expected = {(unsupported, "skipped", "Provider requires a CVE identifier")}
        if has_missing:
            expected.update((identifier, "no_record", None) for identifier in missing)
            if source == "epss" and scenario == "missing-and-failed":
                expected.remove((missing[-1], "no_record", None))
                expected.add((missing[-1], "failed", "DNS lookup failed"))
        elif applicable:
            expected.add((CVE, "complete", None))
        assert outcomes == expected


@pytest.mark.parametrize("other_outcome", [
    "legacy-summary", "legacy-unavailable", "unknown-skip", "source-interruption",
])
def test_only_explicit_inapplicability_can_correct_coverage(app, client, other_outcome):
    unsupported = "GHSA-ABCD-1234-5678"
    with app.app_context():
        run = create_run({"nvd": [CVE, unsupported]})
        with capture_source(run, "nvd"):
            target_result("nvd", unsupported, "skipped", "Provider requires a CVE identifier")
            if other_outcome == "legacy-unavailable":
                target_result("nvd", CVE, "skipped", "Provider record unavailable")
            else:
                target_result("nvd", CVE, "skipped" if other_outcome == "unknown-skip" else "complete")
        finish_source(run, "nvd", error="Source refresh failed" if other_outcome == "source-interruption" else None)
        if other_outcome == "legacy-summary":
            db.session.get(RefreshRunSource, (run, "nvd")).status = "incomplete"
            db.session.commit()

    status = "complete" if other_outcome == "legacy-summary" else "incomplete"
    listing = client.get("/api/refresh-runs").get_json()["runs"][0]
    assert listing["status"] == status
    assert listing["source_status"] == {"nvd": status}
    export = client.get(f"/api/refresh-runs/{run}/export?format=json").get_json()
    assert export["status"] == status
    assert export["coverage"][1]["status"] == "skipped"


@pytest.mark.parametrize("valid", [True, False])
def test_partial_epss_responses_distinguish_omission_from_invalid_payload(app, client, valid):
    missing = "CVE-2099-1111"
    with app.app_context():
        Vulnerability.create_record(id=missing, epss_score=0.1)
        run = create_run({"epss": [CVE, missing]})
        with patch("src.controllers.epss_db.urllib.request.urlopen") as request:
            response = request.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = json.dumps({
                "status": "OK" if valid else "ERROR",
                "data": [{"cve": CVE, "epss": "0.8", "percentile": "0.9"}],
            }).encode()
            run_epss_refresh(JobContext("test", {"ids": [CVE, missing]}, run))
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["status"] == ("complete" if valid else "incomplete")
    assert [entry["status"] for entry in data["coverage"]] == (["complete", "no_record"] if valid else ["failed"] * 2)
    assert [row["vuln_id"] for row in data["changes"]] == ([CVE] if valid else [])
    with app.app_context():
        assert float(db.session.get(Vulnerability, missing).epss_score) == 0.1


@pytest.mark.parametrize("error_response", [(503, {}), (200, {})])
def test_nvd_error_is_incomplete_even_with_successful_omission(app, client, error_response):
    missing = "CVE-2099-1111"
    with app.app_context():
        Vulnerability.create_record(id=missing, description="Stored NVD description")
        run = create_run({"nvd": [missing, CVE]})
        with patch("src.controllers.refresh_jobs.NVD_DB") as api, patch("src.controllers.refresh_jobs.time.sleep"):
            api.return_value.api_get_cve.side_effect = [(200, {"vulnerabilities": [], "totalResults": 0}), error_response]
            run_nvd_refresh(JobContext("test", {"ids": [missing, CVE], "mode": "api"}, run))
        assert db.session.get(Vulnerability, missing).description == "Stored NVD description"

    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["status"] == "incomplete"
    assert data["source_status"] == {"nvd": "incomplete"}
    assert {row["vuln_id"]: row["status"] for row in data["coverage"]} == {missing: "no_record", CVE: "failed"}
    assert data["changes"] == []


def test_provider_completion_preserves_one_pending_batch_and_no_record_outcomes(app, client):
    missing = "CVE-2099-1111"
    with app.app_context():
        Vulnerability.create_record(id=missing, epss_score=0.1)
        run = create_run({"epss": [CVE, missing], "euvd": [CVE, missing]})
        with patch("src.controllers.refresh_jobs.EPSS_DB") as api:
            api.return_value.api_get_epss_batch.return_value = {CVE: {"score": 0.8}}
            run_epss_refresh(JobContext("test", {"ids": [CVE, missing]}, run))
    partial = client.get(f"/api/refresh-runs/{run}").get_json()
    assert partial["status"] == "running"
    assert partial["finished_at"] is None
    assert partial["source_status"] == {"epss": "complete", "euvd": "pending"}
    assert client.get("/api/refresh-runs").get_json()["total"] == 1

    with app.app_context():
        with capture_source(run, "euvd"):
            target_result("euvd", CVE)
            target_result("euvd", missing)
        finish_source(run, "euvd")
    finished = client.get(f"/api/refresh-runs/{run}").get_json()
    assert finished["status"] == "complete"
    assert finished["finished_at"] is not None
    assert finished["source_status"] == {"epss": "complete", "euvd": "complete"}
    assert any(row["source"] == "epss" and row["status"] == "no_record" for row in finished["coverage"])
    listing = client.get("/api/refresh-runs").get_json()
    assert listing["total"] == 1
    assert listing["runs"][0]["run_id"] == run


def test_cancelled_targets_have_explicit_coverage(app, client):
    with app.app_context():
        run = create_run({"epss": [CVE]})
        ctx = JobContext("test", {"ids": [CVE]}, run)
        ctx.request_cancel()
        with pytest.raises(CancelledError):
            run_epss_refresh(ctx)
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["status"] == "incomplete"
    assert data["coverage"][0]["status"] == "cancelled"


@pytest.mark.parametrize("error", [
    urllib.error.HTTPError("https://api.first.org/data/v1/epss", 503, "Unavailable", None, None),
    urllib.error.URLError("connection refused"),
    TimeoutError("timed out"),
])
def test_failed_provider_is_incomplete_not_success(app, client, error):
    with app.app_context():
        run = create_run({"epss": [CVE]})
        with patch("src.controllers.epss_db.urllib.request.urlopen", side_effect=error):
            run_epss_refresh(JobContext("test", {"ids": [CVE]}, run))
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["coverage"][0]["status"] == "failed"
    assert str(error) in data["coverage"][0]["error"]
    assert data["status"] == "incomplete"
    assert data["changes"] == []


def test_invalid_epss_response_is_failed_not_missing(app, client):
    with app.app_context():
        run = create_run({"epss": [CVE]})
        with patch("src.controllers.epss_db.urllib.request.urlopen") as request:
            response = request.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b"not json"
            run_epss_refresh(JobContext("test", {"ids": [CVE]}, run))
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["coverage"][0]["status"] == "failed"
    assert data["status"] == "incomplete"
    assert data["changes"] == []


def test_consecutive_epss_failures_release_the_transaction_before_the_next_request(app, client, monkeypatch):
    from src import extensions
    from src.controllers import refresh_jobs as jobs
    states = []
    with app.app_context():
        ids = [CVE, "CVE-2099-1111", "CVE-2099-1112"]
        for identifier in ids[1:]:
            Vulnerability.create_record(id=identifier, epss_score=0.1)
        run = create_run({"epss": ids})
        monkeypatch.setattr(jobs, "EPSS_BATCH_SIZE", 1)

        def unavailable(_request, timeout):
            states.append((db.session().in_transaction(), getattr(extensions._write_lock_state, "held", False)))
            raise urllib.error.URLError("EPSS unavailable")

        with patch("src.controllers.epss_db.urllib.request.urlopen", side_effect=unavailable):
            run_epss_refresh(JobContext("test", {"ids": ids}, run))
    assert states[1:] == [(False, False), (False, False)]
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert [row["status"] for row in data["coverage"]] == ["failed", "failed", "failed"]


def test_expired_exact_run_never_substitutes_latest_and_can_be_pruned(app, client):
    with app.app_context():
        if db.engine.dialect.name == "sqlite":
            assert db.session.execute(db.text("PRAGMA foreign_keys")).scalar() == 0
        expired = create_run({"epss": [CVE]}, run_id="expired")
        _change(expired, 0.5)
        db.session.get(RefreshRun, expired).started_at = datetime.now(timezone.utc) - timedelta(days=91)
        db.session.commit()
        create_run({"epss": [CVE]}, run_id="newest")
        _change("newest", 0.6)
        for model in (RefreshChange, RefreshTarget):
            assert db.session.scalar(db.select(db.func.count()).select_from(model).where(
                model.run_id == expired,
            )) == 1
    assert client.get("/api/refresh-runs/expired").status_code == 404
    assert client.get("/api/refresh-runs/expired/export").status_code == 404
    assert client.get("/api/refresh-runs/expired/metadata").status_code == 404
    result = app.test_cli_runner().invoke(args=["export-refresh-changes", "--run-id", expired])
    assert result.exit_code != 0 and "expired" in result.output
    result = app.test_cli_runner().invoke(args=["prune-refresh-runs"])
    assert result.exit_code == 0
    assert result.output == "Removed 1 expired refresh runs.\n"
    with app.app_context():
        assert db.session.get(RefreshRun, expired) is None
        assert db.session.get(RefreshRun, "newest") is not None
        for model in (RefreshChange, RefreshTarget):
            assert db.session.scalar(db.select(db.func.count()).select_from(model).where(
                model.run_id == expired,
            )) == 0
            assert db.session.scalar(db.select(db.func.count()).select_from(model).where(
                model.run_id == "newest",
            )) == 1
    result = app.test_cli_runner().invoke(args=["prune-refresh-runs"])
    assert result.exit_code == 0
    assert result.output == "Removed 0 expired refresh runs.\n"


def test_json_csv_consistency_nested_multiline_formula_strings_and_zero_changes(app, client):
    with app.app_context():
        run = create_run({"nvd": [CVE]})
        with capture_source(run, "nvd"):
            record = db.session.get(Vulnerability, CVE)
            record.description = '=HYPERLINK("https://example.invalid")\nsecond line, "quoted"'
            record.links = ["https://example.invalid/a,b", "https://example.invalid/\nnext"]
            target_result("nvd", CVE)
            db.session.commit()
        finish_source(run, "nvd")
    exported = client.get(f"/api/refresh-runs/{run}/export?format=json").get_json()
    response = client.get(f"/api/refresh-runs/{run}/export?format=csv")
    rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
    assert json.loads(rows[0]["metadata"])["coverage"] == exported["coverage"]
    csv_changes = rows[1:]
    assert len(csv_changes) == len(exported["changes"])
    for row, original in zip(csv_changes, exported["changes"]):
        assert json.loads(row["before"]) == original["before"]
        assert json.loads(row["after"]) == original["after"]
        assert not row["after"].startswith(("=", "+", "-", "@"))
    with app.app_context():
        empty = create_run({"epss": []})
        finish_source(empty, "epss")
    assert client.get(f"/api/refresh-runs/{empty}").get_json()["status"] == "complete"
    assert len(list(csv.DictReader(io.StringIO(
        client.get(f"/api/refresh-runs/{empty}/export?format=csv").get_data(as_text=True))
    ))) == 1


def test_single_refresh_exposes_exact_identity_and_scope_rejects_outside(app, client):
    with patch("src.routes.vulnerabilities.EPSS_DB") as api:
        api.return_value.api_get_epss.return_value = {"score": 0.5}
        response = client.post(f"/api/vulnerabilities/{CVE}/epss-refresh?project_id={PROJECT}")
    assert response.status_code == 200
    run = response.headers["X-Refresh-Run-ID"]
    assert client.get(f"/api/refresh-runs/{run}").get_json()["changes"][0]["after"] == 0.5
    assert client.post(f"/api/vulnerabilities/{CVE}/epss-refresh?project_id={uuid.uuid4()}").status_code == 404


def test_individual_no_record_preserves_stored_enrichment(app, client):
    with app.app_context():
        record = db.session.get(Vulnerability, CVE)
        record.description = "Stored NVD description"
        record.epss_score = 0.1
        db.session.commit()

    with patch("src.routes.vulnerabilities.NVD_DB") as nvd, \
         patch("src.routes.vulnerabilities.EPSS_DB") as epss, \
         patch("src.routes.vulnerabilities.EUVD_DB") as euvd:
        nvd.return_value.api_get_cve.return_value = (200, {"vulnerabilities": [], "totalResults": 0})
        epss.return_value.api_get_epss.return_value = None
        euvd.return_value.get_full_mapping.return_value = {"dummy": {}}
        euvd.return_value.get_mapping.return_value = {"dummy": {}}
        response = client.post(f"/api/vulnerabilities/{CVE}/refresh", json={"mode": "api"})
        epss.return_value.api_get_epss.assert_called_once_with(CVE, strict=True)

    run = client.get(f"/api/refresh-runs/{response.headers['X-Refresh-Run-ID']}").get_json()
    assert run["status"] == "complete"
    for source in ("nvd", "epss"):
        assert response.get_json()["results"][source] == {
            "status": 200, "body": {"vulnerabilities": [], "outcome": "no_record"},
        }
    assert {row["source"]: row["status"] for row in run["coverage"]} == {
        "nvd": "no_record", "epss": "no_record", "euvd": "complete",
    }
    assert not [change for change in run["changes"] if change["source"] in ("nvd", "epss")]
    with app.app_context():
        record = db.session.get(Vulnerability, CVE)
        assert record.description == "Stored NVD description"
        assert float(record.epss_score) == 0.1


@pytest.mark.parametrize("changed", [False, True])
def test_individual_refresh_groups_sources_and_exports_history(app, client, changed):
    with app.app_context():
        record = db.session.get(Vulnerability, CVE)
        record.epss_score = 0.1
        db.session.commit()

    def nvd_update(record, details, now):
        if changed:
            record.description = "Updated description"

    def euvd_update(identifier, full, kev, now):
        if changed:
            db.session.get(Vulnerability, identifier).euvd_known_exploited = True

    with patch("src.routes.vulnerabilities.NVD_DB") as nvd, \
         patch("src.routes.vulnerabilities.EPSS_DB") as epss, \
         patch("src.routes.vulnerabilities.EUVD_DB") as euvd, \
         patch("src.routes.vulnerabilities.apply_nvd_update", side_effect=nvd_update), \
         patch("src.routes.vulnerabilities._apply_euvd", side_effect=euvd_update):
        nvd.return_value.api_get_cve.return_value = (200, {"vulnerabilities": [{"cve": {"id": CVE}}]})
        nvd.extract_cve_details.return_value = {}
        epss.return_value.api_get_epss.return_value = {"score": 0.5 if changed else 0.1}
        euvd.return_value.get_full_mapping.return_value = {"dummy": {}}
        euvd.return_value.get_mapping.return_value = {"dummy": {}}
        response = client.post(f"/api/vulnerabilities/{CVE}/refresh", json={"mode": "api"})

    assert response.status_code == 200
    run_id = response.headers["X-Refresh-Run-ID"]
    result = client.get(f"/api/refresh-runs/{run_id}").get_json()
    assert result["refresh_type"] == "individual"
    assert result["sources"] == ["nvd", "epss", "euvd"]
    assert result["status"] == "complete"
    assert result["summary"]["refreshed_vulnerabilities"] == 1
    assert result["summary"]["changed_vulnerabilities"] == int(changed)
    assert result["summary"]["total_changes"] == (3 if changed else 0)
    assert len(client.get("/api/refresh-runs").get_json()["runs"]) == 1
    assert client.get("/api/refresh-runs?hide_individual=true").get_json()["total"] == 0
    exported = client.get(f"/api/refresh-runs/{run_id}/export?format=json").get_json()
    csv_rows = list(csv.DictReader(io.StringIO(
        client.get(f"/api/refresh-runs/{run_id}/export?format=csv").get_data(as_text=True))))
    assert json.loads(csv_rows[0]["metadata"])["refresh_type"] == exported["refresh_type"]
    assert json.loads(csv_rows[0]["metadata"])["summary"] == result["summary"]
    if changed:
        history = client.get("/api/vulnerabilities/history/export?last_refresh=true&format=json").get_json()
        assert {entry["source"] for entry in history["history"] if entry["vuln_id"] == CVE} == {
            "nvd", "epss", "euvd",
        }


@pytest.mark.parametrize("identifier", [CVE, "GHSA-ABCD-1234-ABCD"])
@pytest.mark.parametrize("scope_kind", ["project", "variant", "both"])
def test_individual_refresh_payloads_exclude_other_scopes(app, client, identifier, scope_kind):
    with app.app_context():
        if identifier != CVE:
            Vulnerability.create_record(id=identifier, description="Shared advisory", status="unknown")
        else:
            db.session.get(Vulnerability, identifier).status = "unknown"
        base_variant = db.session.get(Variant, uuid.UUID(VARIANT))
        other_project = Project(id=uuid.uuid4(), name="other-project")
        sibling = Variant(id=uuid.uuid4(), name="sibling", project_id=base_variant.project_id)
        other_variant = Variant(id=uuid.uuid4(), name="other", project_id=other_project.id)
        db.session.add_all([other_project, sibling, other_variant])
        db.session.flush()
        Metrics.create(vulnerability_id=identifier, version="3.1", author="provider", score=4)
        expected_packages, expected_texts, expected_authors = set(), set(), {"provider"}
        for index, variant in enumerate([base_variant, sibling, other_variant], start=1):
            package = Package.find_or_create(f"scope-{index}", "1")
            finding = Finding.get_or_create(package.id, identifier)
            scan = Scan(id=uuid.uuid4(), variant_id=variant.id, scan_type="sbom")
            document = SBOMDocument(id=uuid.uuid4(), path=f"/scope-{index}.json",
                                    source_name=f"scope-{index}.json", format="cdx", scan_id=scan.id)
            db.session.add_all([scan, document])
            db.session.flush()
            db.session.add_all([
                Observation(finding_id=finding.id, scan_id=scan.id),
                SBOMPackage(sbom_document_id=document.id, package_id=package.id),
                SBOMObservation(key="scope", description=f"scope-{index}-text",
                                vulnerability_id=identifier, package_id=package.id, sbom_document_id=document.id),
                Metrics(vulnerability_id=identifier, version="3.1", author=f"scope-{index}-author",
                        origin="custom", score=4 + index, variant_id=variant.id),
                TimeEstimate(finding_id=finding.id, variant_id=variant.id,
                             optimistic=index, likely=index, pessimistic=index),
            ])
            if index == 1 or (index == 2 and scope_kind == "project"):
                expected_packages.add(package.string_id)
                expected_texts.add(f"scope-{index}-text")
                expected_authors.add(f"scope-{index}-author")
        db.session.commit()
    scope = {}
    if scope_kind in ("project", "both"):
        scope["project_id"] = PROJECT
    if scope_kind in ("variant", "both"):
        scope["variant_id"] = VARIANT
    with patch("src.routes.vulnerabilities.NVD_DB") as nvd, \
         patch("src.routes.vulnerabilities.EPSS_DB") as epss, \
         patch("src.routes.vulnerabilities.EUVD_DB") as euvd, \
         patch("src.routes.vulnerabilities.apply_nvd_update"), \
         patch("src.routes.vulnerabilities._apply_euvd"), \
         patch("src.routes.vulnerabilities.VulnerabilitiesController._fetch_ghsa_published",
               return_value="2025-01-01T00:00:00Z"):
        nvd.return_value.api_get_cve.return_value = (200, {"vulnerabilities": [{"cve": {"id": identifier}}]})
        nvd.extract_cve_details.return_value = {}
        epss.return_value.api_get_epss.return_value = {"score": 0.5, "percentile": 0.9}
        euvd.return_value.get_full_mapping.return_value = {"dummy": {}}
        euvd.return_value.get_mapping.return_value = {"dummy": {}}
        response = client.post(f"/api/vulnerabilities/{identifier}/refresh",
                               query_string=scope, json={"mode": "api"})
    assert response.status_code == 200
    for source, result in response.get_json()["results"].items():
        assert result["status"] == 200
        payload = result["body"]["vulnerabilities"][0]
        assert set(payload["packages"]) == expected_packages
        assert {metric["author"] for metric in payload["severity"]["cvss"]} == expected_authors
        assert payload["severity"]["min_score"] == 4
        assert payload["severity"]["max_score"] == (6 if scope_kind == "project" else 5)
        assert {text["content"] for text in payload["texts"] if text["title"] == "scope"} == expected_texts
        expected_effort = {"PT1H", "PT2H"} if scope_kind == "project" else {"PT1H"}
        assert set(payload["effort"].values()) <= expected_effort
        if source in ("epss", "euvd"):
            assert payload["epss"]["score"] == 0.5
        if source == "epss":
            assert payload["epss"]["percentile"] == 0.9


def test_individual_refresh_records_provider_failure_and_rejects_outside_scope(app, client):
    with patch("src.routes.vulnerabilities.NVD_DB") as nvd, \
         patch("src.routes.vulnerabilities.EPSS_DB") as epss, \
         patch("src.routes.vulnerabilities.EUVD_DB") as euvd:
        nvd.return_value.api_get_cve.return_value = (429, {})
        epss.return_value.api_get_epss.return_value = {"score": 0.5}
        euvd.return_value.get_full_mapping.side_effect = RuntimeError("unavailable")
        response = client.post(f"/api/vulnerabilities/{CVE}/refresh", json={"mode": "api"})
    assert response.get_json()["results"]["nvd"]["body"]["error_code"] == "rate_limited"
    result = client.get(f"/api/refresh-runs/{response.headers['X-Refresh-Run-ID']}").get_json()
    assert result["status"] == "incomplete"
    assert result["source_status"] == {"nvd": "incomplete", "epss": "complete", "euvd": "incomplete"}
    assert result["summary"]["refreshed_vulnerabilities"] == 1
    assert client.post(f"/api/vulnerabilities/{CVE}/refresh?project_id={uuid.uuid4()}").status_code == 404
    assert client.get("/api/refresh-runs").get_json()["total"] == 1


def test_legacy_refresh_type_remains_unknown_and_visible(app, client):
    with app.app_context():
        run_id = create_run({"epss": []})
        record = db.session.get(RefreshRun, run_id)
        record.scope = {"project_id": None, "variant_id": None}
        db.session.commit()
        finish_source(run_id, "epss")
    result = client.get("/api/refresh-runs?hide_individual=true").get_json()
    assert result["runs"][0]["refresh_type"] == "unknown"


def test_individual_ghsa_and_standalone_euvd_are_tracked(app, client):
    ghsa = "GHSA-abcd-1234-abcd"
    with app.app_context():
        Vulnerability.create_record(id=ghsa.upper())
    with patch("src.routes.vulnerabilities.VulnerabilitiesController._fetch_ghsa_published",
               return_value="2025-01-01T00:00:00Z"):
        response = client.post(f"/api/vulnerabilities/{ghsa}/refresh", json={"mode": "api"})
    assert response.status_code == 200
    result = client.get(f"/api/refresh-runs/{response.headers['X-Refresh-Run-ID']}").get_json()
    assert result["sources"] == ["ghsa"]
    assert result["refresh_type"] == "individual"
    assert result["summary"]["refreshed_vulnerabilities"] == 1

    with patch("src.routes.vulnerabilities.EUVD_DB") as euvd, \
         patch("src.routes.vulnerabilities._apply_euvd"):
        euvd.return_value.get_full_mapping.return_value = {"dummy": {}}
        euvd.return_value.get_mapping.return_value = {"dummy": {}}
        response = client.post(f"/api/vulnerabilities/{CVE}/euvd-refresh")
    assert response.status_code == 200
    result = client.get(f"/api/refresh-runs/{response.headers['X-Refresh-Run-ID']}").get_json()
    assert result["sources"] == ["euvd"]
    assert result["refresh_type"] == "individual"


def test_duplicate_identity_and_invalid_pagination_fail_explicitly(app, client):
    with app.app_context():
        create_run({"epss": []}, run_id="duplicate")
        with pytest.raises(ValueError, match="already exists"):
            create_run({"epss": []}, run_id="duplicate")
    assert client.get("/api/refresh-runs/duplicate?limit=no").status_code == 400
    assert client.get("/api/refresh-runs/duplicate/export?format=pdf").status_code == 400


def test_stale_loaded_instance_records_actual_committed_predecessor(app, client):
    with app.app_context():
        run = create_run({"epss": [CVE]})
        with Session(db.engine) as stale:
            record = stale.get(Vulnerability, CVE)
            fresh = db.session.get(Vulnerability, CVE)
            fresh.epss_score = 0.6
            db.session.commit()
            with capture_source(run, "epss"):
                record.epss_score = 0.7
                stale.commit()
        with capture_source(run, "epss"):
            target_result("epss", CVE)
            db.session.commit()
        finish_source(run, "epss")
    row = client.get(f"/api/refresh-runs/{run}").get_json()["changes"][0]
    assert (row["before"], row["after"]) == (0.6, 0.7)


@pytest.mark.parametrize("failed_commit", [1, 2])
def test_artifact_rolls_back_with_failed_write_and_records_incomplete(app, client, monkeypatch, failed_commit):
    with app.app_context():
        run = create_run({"epss": [CVE]})
        commit = db.session.commit
        calls = []

        def fail_once():
            calls.append(1)
            if len(calls) == failed_commit:
                raise RuntimeError("write rejected")
            return commit()

        with patch("src.controllers.refresh_jobs.EPSS_DB") as api:
            api.return_value.api_get_epss_batch.return_value = {CVE: {"score": 0.9}}
            monkeypatch.setattr(db.session, "commit", fail_once)
            with pytest.raises(RuntimeError, match="write rejected"):
                run_epss_refresh(JobContext("test", {"ids": [CVE]}, run))
            assert float(db.session.get(Vulnerability, CVE).epss_score) == pytest.approx(0.31132)
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["status"] == "incomplete"
    assert data["changes"] == []
    assert data["coverage"][0]["status"] == "failed"


def test_cancel_after_committed_chunk_preserves_partial_artifact(app, client, monkeypatch):
    from src.controllers import refresh_jobs as jobs
    with app.app_context():
        other = "CVE-2099-1112"
        Vulnerability.create_record(id=other, epss_score=0.1)
        run = create_run({"epss": [CVE, other]})
        ctx = JobContext("test", {"ids": [CVE, other]}, run)
        original_apply = jobs._apply_epss_score

        def apply_then_cancel(*args):
            original_apply(*args)
            ctx.request_cancel()

        monkeypatch.setattr(jobs, "EPSS_BATCH_SIZE", 1)
        monkeypatch.setattr(jobs, "_apply_epss_score", apply_then_cancel)
        with patch("src.controllers.refresh_jobs.EPSS_DB") as api:
            api.return_value.api_get_epss_batch.return_value = {CVE: {"score": 0.8}}
            with pytest.raises(CancelledError):
                run_epss_refresh(ctx)
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["status"] == "incomplete"
    assert [entry["status"] for entry in data["coverage"]] == ["complete", "cancelled"]
    assert [entry["vuln_id"] for entry in data["changes"]] == [CVE]


def test_zero_target_initiating_scope_and_skipped_deferred_source_are_visible(app, client):
    from src.controllers import refresh_jobs as jobs
    from src.helpers.refresh_runs import tracked_refresh
    with app.app_context():
        run = create_run({"epss": []}, scope={"project_id": PROJECT, "variant_id": VARIANT})
        ctx = JobContext("refresh:epss", {"ids": [], "source": "epss", "variant_ids": [VARIANT]}, run)
        with patch.object(jobs.registry, "get", return_value={"queue_id": run, "position": 2}), \
                patch.object(jobs.registry, "snapshot", return_value=[
                    {"queue_id": run, "kind": "scan", "position": 1, "status": "error"},
                ]):
            tracked_refresh("epss")(jobs.run_deferred_refresh)(ctx)
    data = client.get("/api/refresh-runs/latest", query_string={"project_id": PROJECT}).get_json()
    assert data["run_id"] == run and data["status"] == "incomplete"
    assert data["source_status"] == {"epss": "incomplete"}
    assert data["coverage"] == []
    for params in ({}, {"project_id": PROJECT}, {"project_id": PROJECT, "variant_id": VARIANT}):
        response = client.get("/api/refresh-runs", query_string=params)
        assert response.status_code == 200
        listing = response.get_json()
        assert listing["total"] == 1
        assert [entry["run_id"] for entry in listing["runs"]] == [run]
        assert "changes" not in listing["runs"][0]
    assert client.get(f"/api/refresh-runs/{run}?project_id={uuid.uuid4()}").status_code == 404


@pytest.mark.parametrize("individual", [False, True])
def test_grouped_queue_keeps_exact_run_and_initiating_scope(app, client, monkeypatch, individual):
    from src.controllers import refresh_jobs as jobs
    from src.controllers.operation_queue import queue
    from src.controllers.operation_registry import registry
    registry.clear()
    submitted = []
    monkeypatch.setattr(type(queue), "submit", lambda self, **kwargs: submitted.append(kwargs))
    payload = {"jobs": [
        {"kind": "refresh", "source": source, "ids": [CVE],
         "options": {"project_id": PROJECT, "variant_id": VARIANT,
                     **({"refresh_type": "individual"} if individual else {})}}
        for source in ("nvd", "epss")
    ]}
    response = client.post("/api/operations", json=payload)
    assert response.status_code == 202
    queued = response.get_json()
    assert all(operation["cancellable"] for operation in queued["operations"])
    run = queued["queue_id"]
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["status"] == "running"
    assert data["scope"] == {"project_id": PROJECT, "variant_id": VARIANT}
    assert data["refresh_type"] == ("individual" if individual else "full")
    visible = client.get("/api/refresh-runs?hide_individual=true").get_json()["runs"]
    assert any(item["run_id"] == run for item in visible) == (not individual)
    with app.app_context(), patch.object(jobs, "_get_scc_engine"), \
            patch.object(jobs, "_refresh_nvd_record", return_value=True), \
            patch.object(jobs, "EPSS_DB") as api:
        api.return_value.api_get_epss_batch.return_value = {CVE: {"score": 0.8}}
        for job in submitted:
            job["runner"](job["ctx"])
    data = client.get(f"/api/refresh-runs/{run}").get_json()
    assert data["status"] == "complete"
    assert data["sources"] == ["nvd", "epss"]
    assert len(data["coverage"]) == 2 and data["total"] == 1
    registry.clear()


@pytest.mark.parametrize("source", ["nvd", "epss"])
@pytest.mark.parametrize("scope, location", [
    ({"project_id": PROJECT}, "absent"),
    ({"project_id": PROJECT}, "other-project"),
    ({"variant_id": VARIANT}, "absent"),
    ({"variant_id": VARIANT}, "other-variant"),
    ({"variant_id": VARIANT}, "older-scan"),
])
def test_queued_refresh_requires_active_findings_in_scope(app, client, source, scope, location):
    identifier = "GHSA-ABCD-1234-5678"
    if location != "absent":
        with app.app_context():
            variant_id = uuid.UUID(VARIANT)
            if location != "older-scan":
                variant_id = uuid.uuid4()
                project_id = uuid.UUID(PROJECT)
                if location == "other-project":
                    project_id = uuid.uuid4()
                    db.session.add(Project(id=project_id, name="other"))
                db.session.add(Variant(id=variant_id, name="other", project_id=project_id))
            scan = Scan(id=uuid.uuid4(), variant_id=variant_id, scan_type="sbom",
                        timestamp=datetime(2000, 1, 1, tzinfo=timezone.utc))
            db.session.add(scan)
            db.session.flush()
            Vulnerability.create_record(id=identifier)
            package_id = db.session.scalar(db.select(Finding.package_id).where(Finding.vulnerability_id == CVE))
            finding = Finding.get_or_create(package_id, identifier)
            db.session.add(Observation(finding_id=finding.id, scan_id=scan.id))
            db.session.commit()
    with patch("src.routes.operations.known_vulnerability_ids") as global_lookup, \
            patch("src.routes.operations._enqueue") as enqueue:
        response = client.post("/api/operations", json={"jobs": [
            {"kind": "refresh", "source": source, "ids": [CVE, identifier], "options": scope},
        ]})
    global_lookup.assert_not_called()
    enqueue.assert_not_called()
    assert response.status_code == 400
    assert response.get_json() == {"error": "Refresh identifiers are outside the selected scope"}


@pytest.mark.parametrize("deferred", [False, True])
@pytest.mark.parametrize("over_limit", [False, True])
def test_nvd_api_target_limit_counts_only_applicable_cves(app, client, monkeypatch, request, deferred, over_limit):
    from src.controllers import refresh_jobs as jobs
    from src.controllers.operation_queue import _Job, queue
    from src.controllers.operation_registry import registry
    from src.routes import operations

    unsupported = "GHSA-ABCD-1234-5678"
    extra_cves = ["CVE-2099-1112"] if over_limit else []
    _add_refresh_scope_ids(app, [unsupported, *extra_cves])
    registry.clear()
    request.addfinalizer(registry.clear)
    submitted = []
    monkeypatch.setattr(type(queue), "submit", lambda self, **kwargs: submitted.append(_Job(**kwargs)))
    monkeypatch.setattr(jobs, "MAX_CVE_IDS", 1)
    monkeypatch.setattr(operations, "MAX_CVE_IDS", 1)
    targets = {"variant_ids": [VARIANT]} if deferred else {"ids": [CVE, unsupported, *extra_cves]}
    scope = {"mode": "api", "project_id": PROJECT, "variant_id": VARIANT}
    response = client.post("/api/operations", json={"jobs": [
        {"kind": "refresh", "source": "nvd", **targets, "options": scope},
    ]})
    if over_limit and not deferred:
        assert response.status_code == 400
        assert "at most 1 CVE identifiers" in response.get_json()["error"]
        assert not submitted
        return
    assert response.status_code == 202
    job, = submitted
    with patch.object(jobs, "NVD_DB") as provider:
        lookup = provider.return_value.api_get_cve
        lookup.return_value = (200, {"vulnerabilities": [], "totalResults": 0})
        queue._run_body(job)
    operation = registry.get(job.op_id)
    run_id = response.get_json()["queue_id"]
    run = client.get(f"/api/refresh-runs/{run_id}").get_json()
    if over_limit:
        assert operation["status"] == "error"
        assert "at most 1 CVE identifiers" in operation["error"]
        assert run["status"] == "incomplete"
        lookup.assert_not_called()
    else:
        assert operation["status"] == "done"
        assert run["status"] == "complete"
        assert {(row["vuln_id"], row["status"]) for row in run["coverage"]} == {
            (CVE, "no_record"), (unsupported, "skipped"),
        }
        lookup.assert_called_once_with(CVE, max_retries=2)


@pytest.mark.parametrize("source", ["nvd", "epss"])
@pytest.mark.parametrize("cancel_after_batch", [True, False])
def test_cancel_unsupported_refresh_keeps_committed_skip_batch(
    app, client, monkeypatch, request, source, cancel_after_batch,
):
    from src.controllers import refresh_jobs as jobs
    from src.controllers.operation_queue import _Job, queue
    from src.controllers.operation_registry import registry

    ids = ["OSV-SYNTHETIC-1", "OSV-SYNTHETIC-2"]
    if cancel_after_batch:
        ids.append("OSV-SYNTHETIC-3")
    _add_refresh_scope_ids(app, ids)
    registry.clear()
    request.addfinalizer(registry.clear)
    submitted = []
    monkeypatch.setattr(type(queue), "submit", lambda self, **kwargs: submitted.append(_Job(**kwargs)))
    monkeypatch.setattr(jobs, "SKIP_BATCH_SIZE", 2)
    response = client.post("/api/operations", json={"jobs": [{
        "kind": "refresh", "source": source, "ids": ids, "options": {"variant_id": VARIANT},
    }]})
    assert response.status_code == 202
    job, = submitted
    updates = []

    def record_skip_update(_conn, _cursor, statement, _parameters, context, _executemany):
        if (statement.startswith("UPDATE refresh_run_targets")
                and context.compiled_parameters[0].get("status") == "skipped"):
            updates.append(statement)

    if cancel_after_batch:
        commit = jobs._safe_commit

        def commit_then_cancel(label):
            commit(label)
            job.ctx.request_cancel()

        monkeypatch.setattr(jobs, "_safe_commit", commit_then_cancel)
    else:
        monkeypatch.setattr(job.ctx, "report", lambda *_: job.ctx.request_cancel())

    with app.app_context():
        engine = db.engine
    event.listen(engine, "before_cursor_execute", record_skip_update)
    try:
        with patch.object(jobs, "_get_scc_engine") as nvd, patch.object(jobs, "EPSS_DB") as epss:
            queue._run_body(job)
        nvd.assert_not_called()
        epss.assert_not_called()
    finally:
        event.remove(engine, "before_cursor_execute", record_skip_update)

    assert len(updates) == 1
    assert registry.get(job.op_id)["status"] == "cancelled"
    run_id = response.get_json()["queue_id"]
    run = client.get(f"/api/refresh-runs/{run_id}").get_json()
    assert run["status"] == "incomplete"
    assert run["source_status"] == {source: "incomplete"}
    assert run["summary"]["refreshed_vulnerabilities"] == 0
    assert {row["vuln_id"]: row["status"] for row in run["coverage"]} == {
        identifier: "skipped" if index < 2 else "cancelled" for index, identifier in enumerate(ids)
    }


def test_dead_owner_is_incomplete_but_concurrent_live_owner_is_not(app, client):
    with app.app_context():
        interrupted = create_run({"epss": [CVE]}, run_id="interrupted")
        live = create_run({"epss": [CVE]}, run_id="live")
        run = db.session.get(RefreshRun, interrupted)
        run.owner = {**run.owner, "process_start": "previous-process-incarnation"}
        db.session.commit()
    data = client.get(f"/api/refresh-runs/{interrupted}").get_json()
    assert data["status"] == "incomplete"
    assert data["coverage"][0]["status"] == "failed"
    assert client.get(f"/api/refresh-runs/{live}").get_json()["status"] == "running"


def test_cli_refresh_partial_run_is_nonzero_but_exports_remain_available(app):
    from src.controllers import refresh_jobs as jobs
    with patch.object(jobs, "_get_scc_engine", side_effect=RuntimeError("unavailable")), \
            patch.object(jobs, "EPSS_DB") as epss, patch.object(jobs, "EUVD_DB") as euvd:
        epss.return_value.api_get_epss_batch.return_value = {CVE: {"score": 0.8}}
        euvd.return_value.get_full_mapping.return_value = {}
        result = app.test_cli_runner().invoke(args=[
            "refresh-vulnerability-data", "--project", "demo", "--run-id", "cli-partial",
        ])
    assert result.exit_code == 1
    assert "Refresh run: cli-partial" in result.output
    export = app.test_cli_runner().invoke(args=["export-refresh-changes", "--run-id", "cli-partial"])
    assert export.exit_code == 0
    data = json.loads(export.output)
    assert data["status"] == "incomplete" and data["changes"]
    duplicate = app.test_cli_runner().invoke(args=["refresh-vulnerability-data", "--run-id", "cli-partial"])
    assert duplicate.exit_code == 1 and "already exists" in duplicate.output

def test_queued_cancellation_waits_and_never_overwrites_concurrently_committed_outcomes(monkeypatch, tmp_path):
    """Cancelling EPSS while NVD holds an uncommitted write must keep NVD's outcome."""
    import threading
    import time
    from src import extensions
    (tmp_path / "status").write_text("__END_OF_SCAN_SCRIPT__")
    monkeypatch.setenv("FLASK_SQLALCHEMY_DATABASE_URI", f"sqlite:///{tmp_path / 'refresh.db'}")
    monkeypatch.setenv("FLASK_TESTING", "true")
    monkeypatch.setenv("FLASK_SCAN_FILE", str(tmp_path / "status"))
    application = create_app()
    setup_demo_db(application)
    with application.app_context():
        run = create_run({"nvd": [CVE], "epss": [CVE]}, run_id="concurrent")
        errors = []

        def cancel_epss():
            try:
                with application.app_context():
                    finish_source(run, "epss", "cancelled", "Cancelled before start")
            except Exception as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        with capture_source(run, "nvd"):
            target_result("nvd", CVE)
            canceller = threading.Thread(target=cancel_epss)
            canceller.start()
            deadline = time.monotonic() + 5
            while not extensions._db_write_lock._waiters and time.monotonic() < deadline:
                time.sleep(0.01)
            db.session.commit()
        canceller.join(10)
        assert not canceller.is_alive() and not errors
        finish_source(run, "nvd")
    data = application.test_client().get(f"/api/refresh-runs/{run}").get_json()
    assert [(entry["source"], entry["status"]) for entry in data["coverage"]] == [
        ("nvd", "complete"), ("epss", "cancelled"),
    ]
    assert data["source_status"] == {"nvd": "complete", "epss": "incomplete"}
    assert data["status"] == "incomplete" and data["finished_at"]


def test_target_result_updates_one_row_without_rewriting_the_run(app):
    from sqlalchemy import event as sa_event
    with app.app_context():
        others = [f"CVE-2099-2{index:03d}" for index in range(5)]
        for identifier in others:
            Vulnerability.create_record(id=identifier, epss_score=0.1)
        run = create_run({"epss": [CVE, *others]})
        statements = []

        def record(_conn, _cursor, statement, parameters, _context, _executemany):
            statements.append((statement, parameters))

        sa_event.listen(db.engine, "before_cursor_execute", record)
        try:
            with capture_source(run, "epss"):
                for identifier in [CVE, *others]:
                    target_result("epss", identifier)
                db.session.commit()
        finally:
            sa_event.remove(db.engine, "before_cursor_execute", record)
    writes = [statement for statement, _ in statements if statement.lstrip().upper().startswith(("UPDATE", "INSERT"))]
    assert len([statement for statement in writes if "refresh_run_targets" in statement]) == 6
    assert not [statement for statement in writes if "UPDATE refresh_runs" in statement]


def test_run_list_is_paginated_in_the_database_without_loading_change_bodies(app, client):
    from sqlalchemy import event as sa_event
    with app.app_context():
        for index in range(4):
            run = create_run({"epss": [CVE]}, run_id=f"listed-{index}")
            _change(run, 0.5 + index / 10)
            finish_source(run, "epss")
        other = str(uuid.uuid4())
        create_run({"epss": []}, run_id="elsewhere", scope={"project_id": other, "variant_id": None})
        statements = []

        def record(_conn, _cursor, statement, *_args):
            statements.append(statement)

        sa_event.listen(db.engine, "before_cursor_execute", record)
    try:
        page = client.get("/api/refresh-runs", query_string={"project_id": PROJECT, "limit": 2, "offset": 1})
    finally:
        with app.app_context():
            sa_event.remove(db.engine, "before_cursor_execute", record)
    data = page.get_json()
    assert data["total"] == 4
    assert [item["run_id"] for item in data["runs"]] == ["listed-2", "listed-1"]
    assert all("coverage" not in item and "changes" not in item for item in data["runs"])
    assert data["runs"][0]["summary"] == {
        "total_changes": 1, "changed_vulnerabilities": 1, "first_enrichments": 0, "refreshed_vulnerabilities": 1,
        "no_record_vulnerabilities": 0,
    }
    assert data["runs"][0]["status"] == "complete"
    assert not [statement for statement in statements if "snapshot" in statement]
    assert not [statement for statement in statements if "refresh_run_target_links.name" in statement]
    assert client.get("/api/refresh-runs", query_string={"project_id": other}).get_json()["total"] == 1


@pytest.mark.parametrize("args, message", [
    (["--project", ""], "--project must not be empty"),
    (["--project", "  "], "--project must not be empty"),
    (["--project", "demo", "--variant", ""], "--variant must not be empty"),
])
def test_export_rejects_supplied_empty_scope_instead_of_broadening(app, args, message):
    with app.app_context():
        create_run({"epss": [CVE]}, run_id="scoped-export")
    result = app.test_cli_runner().invoke(args=["export-refresh-changes", "--run-id", "scoped-export", *args])
    assert result.exit_code == 2
    assert message in result.output


def test_reserved_latest_identity_is_rejected_so_exact_urls_never_resolve_another_run(app, client):
    with app.app_context():
        with pytest.raises(ValueError, match="reserved"):
            create_run({"epss": [CVE]}, run_id="latest")
    result = app.test_cli_runner().invoke(args=["refresh-vulnerability-data", "--run-id", "latest"])
    assert result.exit_code == 1 and "reserved" in result.output
    with app.app_context():
        assert db.session.get(RefreshRun, "latest") is None
@pytest.mark.parametrize("length", [38, 39, 128])
def test_caller_run_identity_matches_history_column_capacity(app, length):
    with app.app_context():
        if length > 38:
            with pytest.raises(ValueError, match="38"):
                create_run({"epss": [CVE]}, run_id="x" * length)
        else:
            run = create_run({"epss": [CVE]}, run_id="x" * length)
            _change(run, 0.6)
            finish_source(run, "epss")


def test_list_pages_before_loading_changes_and_aggregates_filtered_summaries(app, client):
    with app.app_context():
        for index in range(5):
            run = create_run({"epss": [CVE]}, run_id=f"page-{index}")
            _change(run, 0.4 + index / 10)
            finish_source(run, "epss")
        queries = []

        def record(_connection, _cursor, statement, _params, _context, _many):
            queries.append(statement)

        event.listen(db.engine, "before_cursor_execute", record)
        try:
            response = client.get("/api/refresh-runs", query_string={
                "limit": 1, "offset": 1, "project_id": PROJECT, "vuln_id": CVE,
                "source": "epss", "change_type": "modification",
            })
            assert response.status_code == 200
            data = response.get_json()
            assert data["total"] == 5
            assert [run["run_id"] for run in data["runs"]] == ["page-3"]
            assert data["runs"][0]["summary"] == {
                "total_changes": 1, "changed_vulnerabilities": 1, "first_enrichments": 0,
                "refreshed_vulnerabilities": 1, "no_record_vulnerabilities": 0,
            }
            change_queries = [statement for statement in queries if "FROM refresh_changes" in statement]
            assert len(change_queries) == 1
            assert "count(" in change_queries[0].lower()
            assert "refresh_changes.snapshot \n" not in change_queries[0]
            empty = client.get("/api/refresh-runs", query_string={"project_id": str(uuid.uuid4())}).get_json()
            assert empty["total"] == 0 and empty["runs"] == []
        finally:
            event.remove(db.engine, "before_cursor_execute", record)


def test_queued_provider_cancellation_cannot_overwrite_executing_provider(app, client):
    with app.app_context():
        run_id = create_run({"epss": [CVE], "nvd": [CVE]})
    worker_loaded = threading.Event()
    cancelled = threading.Event()
    errors = []

    def worker():
        try:
            with app.app_context():
                run = db.session.get(RefreshRun, run_id)
                from src.models.refresh_run import RefreshTarget
                assert db.session.scalar(db.select(db.func.count()).select_from(RefreshTarget).where(
                    RefreshTarget.run_id == run_id,
                )) == 2
                worker_loaded.set()
                assert cancelled.wait(5)
                _change(run_id, 0.8)
                finish_source(run_id, "epss")
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    try:
        assert worker_loaded.wait(5)
        with app.app_context():
            finish_source(run_id, "nvd", "cancelled", "Cancelled while queued")
    finally:
        cancelled.set()
        thread.join(10)
    assert not thread.is_alive()
    assert not errors
    data = client.get(f"/api/refresh-runs/{run_id}").get_json()
    assert data["status"] == "incomplete" and data["finished_at"] is not None
    assert data["source_status"] == {"epss": "complete", "nvd": "incomplete"}
    assert [(entry["source"], entry["status"]) for entry in data["coverage"]] == [
        ("epss", "complete"), ("nvd", "cancelled"),
    ]
    assert data["changes"][0]["after"] == 0.8


def test_target_reporting_updates_only_indexed_target_rows(app):
    from src.models.refresh_run import RefreshTarget
    with app.app_context():
        ids = [f"CVE-2099-{index:04d}" for index in range(1000)]
        run = create_run({"epss": ids})
        queries = []

        def record(_connection, _cursor, statement, _params, _context, _many):
            queries.append(statement)

        event.listen(db.engine, "before_cursor_execute", record)
        try:
            with capture_source(run, "epss"):
                for identifier in ids[:5]:
                    target_result("epss", identifier)
                db.session.commit()
        finally:
            event.remove(db.engine, "before_cursor_execute", record)
        assert not any("refresh_run_target_links" in sql and "UPDATE" in sql
                       for sql in queries)
        assert len([sql for sql in queries if sql.startswith("UPDATE refresh_run_targets")]) == 5
        assert db.session.scalar(db.select(db.func.count()).select_from(RefreshTarget).where(
            RefreshTarget.run_id == run, RefreshTarget.status == "complete",
        )) == 5


@pytest.mark.skipif(not os.getenv("VULNSCOUT_TEST_POSTGRES_URI"), reason="Requires isolated PostgreSQL test database")
@pytest.mark.parametrize("field", ["epss_score", "cvss_score"])
def test_independent_concurrent_sessions_capture_locked_predecessor(postgres_app, field):
    with postgres_app.app_context():
        Vulnerability.create_record(id=CVE, epss_score=0.1)
        if field == "epss_score":
            model, identifier, attribute = Vulnerability, CVE, "epss_score"
            record = db.session.get(model, identifier)
            record.epss_score = 0.1
        else:
            record = Metrics(vulnerability_id=CVE, version="3.1", author="concurrent",
                             score=0.1, vector="CVSS:3.1/AV:N")
            db.session.add(record)
            db.session.flush()
            model, identifier, attribute = Metrics, record.id, "score"
        db.session.commit()
        first = create_run({"epss": [CVE]}, run_id="writer-first")
        second = create_run({"epss": [CVE]}, run_id="writer-second")
        engine = db.engine
    loaded = threading.Barrier(2)
    predecessor_read = threading.Event()
    release_first = threading.Event()
    second_started = threading.Event()
    second_finished = threading.Event()
    errors = []

    def hold_first(_connection, _cursor, statement, _params, _context, _many):
        if (threading.current_thread().name == "writer-first" and statement.startswith("SELECT ")
                and ("vulnerabilities.epss_score" in statement or "metrics.score" in statement)
                and ("FOR UPDATE" in statement or "FOR NO KEY UPDATE" in statement)):
            predecessor_read.set()
            assert release_first.wait(10)

    def write(run_id, score):
        try:
            with postgres_app.app_context(), Session(engine) as session:
                record = session.get(model, identifier)
                loaded.wait(10)
                if run_id == second:
                    assert predecessor_read.wait(10)
                    second_started.set()
                with capture_source(run_id, "epss"):
                    setattr(record, attribute, score)
                    session.commit()
        except BaseException as exc:
            errors.append(exc)
        finally:
            if run_id == second:
                second_finished.set()

    event.listen(engine, "after_cursor_execute", hold_first)
    threads = [threading.Thread(target=write, name=run, args=(run, score))
               for run, score in [(first, 0.2), (second, 0.3)]]
    try:
        for thread in threads:
            thread.start()
        assert predecessor_read.wait(10)
        assert second_started.wait(10)
        assert not second_finished.wait(0.3), "Second writer bypassed the predecessor row lock"
    finally:
        release_first.set()
        for thread in threads:
            thread.join(15)
        event.remove(engine, "after_cursor_execute", hold_first)
    assert all(not thread.is_alive() for thread in threads)
    assert not errors
    with postgres_app.app_context():
        db.session.expire_all()
        first_row = db.session.scalar(
            db.select(RefreshChange).where(RefreshChange.run_id == first)
        ).snapshot
        second_row = db.session.scalar(
            db.select(RefreshChange).where(RefreshChange.run_id == second)
        ).snapshot

    def value(row, key):
        return row[key] if field == "epss_score" else row[key]["score"]

    assert (value(first_row, "before"), value(first_row, "after")) == (0.1, 0.2)
    assert (value(second_row, "before"), value(second_row, "after")) == (0.2, 0.3)


@pytest.mark.parametrize("mode", ["api", "local"])
def test_shared_nvd_refresh_preserves_patch_and_fix_enrichment(app, mode):
    from src.controllers import refresh_jobs as jobs
    cve = {
        "id": CVE, "references": [{"url": "https://example.invalid/new-patch", "tags": ["Patch"]}],
        "configurations": [{"nodes": [{"cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:vendor:package:*:*:*:*:*:*:*:*",
            "versionEndExcluding": "2.0",
        }]}]}],
    }
    with app.app_context():
        record = db.session.get(Vulnerability, CVE)
        record.patch_url = ["https://example.invalid/old-patch"]
        record.versions_data = {"old": {"fix": ["1.0"], "affected": []}}
        db.session.commit()
        with patch.object(jobs, "_get_scc_engine") as engine, patch.object(jobs, "NVD_DB") as api:
            api.return_value.api_get_cve.return_value = (200, {"vulnerabilities": [{"cve": cve}]})
            engine.return_value.nvd_snapshot_lookup.return_value.return_value = cve
            run = create_run({"nvd": [CVE]})
            jobs.run_nvd_refresh(JobContext("test:nvd", {"ids": [CVE], "mode": mode}, run))
        record = db.session.get(Vulnerability, CVE)
        assert record.patch_url == ["https://example.invalid/new-patch"]
        assert record.versions_data["package (nvd-cpe-match)"]["fix"] == [">=? 2.0"]


def test_processing_refresh_preserves_caller_identity(app):
    from src.bin import cmd_process
    from src.controllers import ControllersCache
    with app.app_context(), patch.object(cmd_process, "_refresh_source", return_value=True):
        cmd_process.refresh_vulnerability_sources(ControllersCache(), [CVE], run_id="process-exact")
        assert db.session.get(RefreshRun, "process-exact") is not None
    with patch.object(cmd_process, "_run_main") as process:
        result = app.test_cli_runner().invoke(args=[
            "process", "--refresh-vulnerability-data", "--refresh-run-id", "process-forwarded",
        ])
        assert result.exit_code == 0, result.output
        assert process.call_args.kwargs["refresh_run_id"] == "process-forwarded"


@pytest.mark.parametrize("existing_nvd", [False, True])
def test_shared_nvd_refresh_preserves_other_authors_cvss(app, existing_nvd):
    from src.controllers import refresh_jobs as jobs
    with app.app_context():
        db.session.query(Metrics).filter_by(vulnerability_id=CVE).delete()
        vendor = Metrics(vulnerability_id=CVE, version="3.1", author="scanner",
                         score=4.2, vector="scanner-vector")
        db.session.add(vendor)
        if existing_nvd:
            db.session.add(Metrics(vulnerability_id=CVE, version="3.1", author="nvd",
                                   score=5.0, vector="old-nvd-vector"))
        db.session.commit()
        run = create_run({"nvd": [CVE]})
        with patch.object(jobs, "_get_scc_engine") as engine, \
                patch.object(jobs, "extract_cve_details", return_value={
                    "base_score": 9.8, "cvss_version": "3.1", "cvss_vector": "new-nvd-vector",
                }):
            engine.return_value.nvd_snapshot_lookup.return_value.return_value = {"id": CVE}
            jobs.run_nvd_refresh(JobContext("test:nvd", {"ids": [CVE], "mode": "local"}, run))
        metrics = db.session.scalars(db.select(Metrics).where(
            Metrics.vulnerability_id == CVE, Metrics.version == "3.1",
        )).all()
        assert {metric.author: (float(metric.score), metric.vector) for metric in metrics} == {
            "scanner": (4.2, "scanner-vector"), "nvd": (9.8, "new-nvd-vector"),
        }
        assert len(metrics) == 2


@pytest.mark.parametrize("paused_call", [1, 2])
def test_queued_cancellation_during_actual_nvd_provider_calls(app, client, paused_call):
    from src.controllers import refresh_jobs as jobs
    second = "CVE-2099-1111"
    with app.app_context():
        Vulnerability.create_record(id=second)
        run_id = create_run({"nvd": [CVE, second], "epss": [CVE]})
    provider_waiting = threading.Event()
    release_provider = threading.Event()
    cancelled = threading.Event()
    errors = []
    transactions = []
    calls = []

    def fetch(identifier, **_kwargs):
        calls.append(identifier)
        transactions.append(db.session().in_transaction())
        if len(calls) == paused_call:
            provider_waiting.set()
            assert release_provider.wait(10)
        return 200, {"vulnerabilities": [{"cve": {
            "id": identifier, "descriptions": [{"lang": "en", "value": "Refreshed by NVD"}],
        }}]}

    def worker():
        try:
            with app.app_context():
                jobs.run_nvd_refresh(JobContext(
                    "test:nvd", {"ids": [CVE, second], "mode": "api"}, run_id,
                ))
        except BaseException as exc:
            errors.append(exc)

    def cancel():
        try:
            with app.app_context():
                finish_source(run_id, "epss", "cancelled", "Cancelled while queued")
            cancelled.set()
        except BaseException as exc:
            errors.append(exc)

    with patch.object(jobs, "NVD_DB") as api, patch.object(jobs, "_nvd_sleep_interval", return_value=0):
        api.return_value.api_get_cve.side_effect = fetch
        thread = threading.Thread(target=worker)
        canceller = threading.Thread(target=cancel)
        thread.start()
        try:
            assert provider_waiting.wait(5), errors
            canceller.start()
            assert cancelled.wait(3), "Queued cancellation blocked behind a provider network call"
            if paused_call == 2:
                data = client.get(f"/api/refresh-runs/{run_id}").get_json()
                assert any(row["field"] == "description" and row["after"] == "Refreshed by NVD"
                           for row in data["changes"])
                assert next(row for row in data["coverage"]
                            if row["source"] == "nvd" and row["vuln_id"] == CVE)["status"] == "complete"
        finally:
            release_provider.set()
            thread.join(15)
            if canceller.ident is not None:
                canceller.join(15)
    assert not thread.is_alive() and not canceller.is_alive()
    assert not errors
    assert transactions == [False, False]
    data = client.get(f"/api/refresh-runs/{run_id}").get_json()
    assert data["source_status"] == {"nvd": "complete", "epss": "incomplete"}
    assert next(row for row in data["coverage"] if row["source"] == "epss")["status"] == "cancelled"
