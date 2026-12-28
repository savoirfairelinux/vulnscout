# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from flask import Flask
import pytest
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError

from src.extensions import db
from src.helpers.osv_evidence import latest_osv_evidence
from src.helpers.scan_runs import tool_scan
from src.models import Finding, OSVEvidence, Package, Project, Scan, Variant, Vulnerability


START = datetime(2026, 1, 1, tzinfo=timezone.utc)
PURL = "pkg:pypi/example@1.2.0"
AFFECTED = [{
    "package": {"ecosystem": "PyPI", "name": "example"},
    "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abcdef"}]}],
    "database_specific": {"detail": "retained"},
}]


@pytest.fixture
def database():
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    db.init_app(app)
    with app.app_context():
        db.create_all()
        project = Project.create("evidence")
        variants = [Variant.create(name, project.id) for name in ("alpha", "beta")]
        package = Package.find_or_create("example", "1.2.0")
        other_package = Package.find_or_create("other", "1.0")
        Vulnerability.create_record(id="CVE-2026-1234")
        findings = [
            Finding.get_or_create(pkg.id, "CVE-2026-1234")
            for pkg in (package, other_package)
        ]
        yield variants, findings
        db.session.remove()
        db.drop_all()


def _scan(variant, minute, *, in_progress=False):
    scan = Scan.create(
        description="OSV",
        variant_id=variant.id,
        scan_type="tool",
        scan_source="osv",
        in_progress=in_progress,
    )
    scan.timestamp = START + timedelta(minutes=minute)
    db.session.commit()
    return scan


def _evidence(scan, finding, advisory="GHSA-example", purl=PURL, matched=None):
    evidence = OSVEvidence(
        scan_id=scan.id, finding_id=finding.id, queried_purl=purl,
        advisory_id=advisory, retrieved_at=START, aliases=["CVE-2026-1234"],
        affected=AFFECTED, matched_affected_indices=matched,
    )
    db.session.add(evidence)
    db.session.flush()
    return evidence


def test_unique_per_scan_finding_purl_and_advisory(database):
    variants, findings = database
    alpha_variant = variants[0]
    example_finding = findings[0]
    other_finding = findings[1]
    scan = _scan(variant=alpha_variant, minute=1)
    original = _evidence(scan=scan, finding=example_finding, matched=[0])
    _evidence(scan=scan, finding=example_finding, advisory="GHSA-other")
    _evidence(
        scan=scan,
        finding=example_finding,
        purl="pkg:pypi/example@1.2.0?arch=arm",
    )
    _evidence(scan=scan, finding=other_finding)
    db.session.commit()
    evidence_id = original.id

    with pytest.raises(IntegrityError):
        _evidence(scan=scan, finding=example_finding)
    db.session.rollback()
    saved = db.session.get(OSVEvidence, evidence_id)
    assert saved.affected == AFFECTED
    assert saved.aliases == ["CVE-2026-1234"]
    assert saved.matched_affected_indices == [0]
    assert db.session.query(OSVEvidence).count() == 4


def test_batched_read_isolates_sparse_targets_and_keeps_latest_observations(database):
    variants, findings = database
    alpha_variant = variants[0]
    beta_variant = variants[1]
    example_finding = findings[0]
    other_finding = findings[1]
    old = _scan(variant=alpha_variant, minute=1)
    new = _scan(variant=alpha_variant, minute=2)
    unfinished = _scan(variant=alpha_variant, minute=3, in_progress=True)
    other_variant = _scan(variant=beta_variant, minute=4)
    old_id = _evidence(scan=old, finding=example_finding).id
    retained_id = _evidence(
        scan=old,
        finding=example_finding,
        advisory="GHSA-retained",
    ).id
    new_id = _evidence(scan=new, finding=example_finding).id
    other_purl_id = _evidence(
        scan=new,
        finding=example_finding,
        purl="pkg:generic/example@1.2.0",
    ).id
    _evidence(scan=unfinished, finding=example_finding)
    other_variant_id = _evidence(
        scan=other_variant,
        finding=example_finding,
    ).id
    _evidence(scan=old, finding=other_finding)
    db.session.commit()

    pair = (alpha_variant.id, example_finding.id)
    absent = (beta_variant.id, other_finding.id)
    other_pair = (beta_variant.id, example_finding.id)
    queries = []

    def count_select(_conn, _cursor, statement, _parameters, _context, _executemany):
        if statement.lstrip().upper().startswith("SELECT"):
            queries.append(statement)

    event.listen(db.engine, "before_cursor_execute", count_select)
    try:
        result = latest_osv_evidence([pair, absent, other_pair, pair])
        assert latest_osv_evidence([]) == {}
    finally:
        event.remove(db.engine, "before_cursor_execute", count_select)

    assert len(queries) == 1
    assert [row.id for row in result[pair]] == [other_purl_id, new_id, retained_id]
    assert old_id not in {row.id for row in result[pair]}
    assert result[absent] == []
    assert [row.id for row in result[other_pair]] == [other_variant_id]


def test_same_timestamp_uses_scan_id_as_tiebreaker(database):
    variants, findings = database
    alpha_variant = variants[0]
    example_finding = findings[0]
    first = _scan(variant=alpha_variant, minute=1)
    second = _scan(variant=alpha_variant, minute=1)
    first_id = _evidence(scan=first, finding=example_finding).id
    second_id = _evidence(scan=second, finding=example_finding).id
    db.session.commit()
    expected = first_id if first.id > second.id else second_id
    pair = (alpha_variant.id, example_finding.id)
    result = latest_osv_evidence([pair])
    assert [row.id for row in result[pair]] == [expected]


def test_batched_read_chunks_large_target_sets(database):
    variants, findings = database
    alpha_variant = variants[0]
    example_finding = findings[0]
    scan = _scan(variant=alpha_variant, minute=1)
    evidence_id = _evidence(scan=scan, finding=example_finding).id
    db.session.commit()
    pair = (alpha_variant.id, example_finding.id)
    pairs = [(uuid4(), uuid4()) for _ in range(300)] + [pair]
    result = latest_osv_evidence(pairs)
    assert len(result) == 301
    assert [row.id for row in result[pair]] == [evidence_id]
    assert all(not result[target] for target in pairs[:-1])


def test_scan_failure_and_deletion_cleanup_only_owned_evidence(database):
    variants, findings = database
    alpha_variant = variants[0]
    beta_variant = variants[1]
    example_finding = findings[0]
    kept_scan = _scan(variant=alpha_variant, minute=1)
    kept_id = _evidence(scan=kept_scan, finding=example_finding).id
    db.session.commit()

    with pytest.raises(RuntimeError, match="failed scan"):
        with tool_scan(variant_id=alpha_variant.id, source="osv") as failed:
            failed_id = _evidence(scan=failed, finding=example_finding).id
            db.session.commit()
            assert db.session.get(OSVEvidence, failed_id)
            raise RuntimeError("failed scan")
    assert db.session.get(OSVEvidence, failed_id) is None
    assert db.session.get(OSVEvidence, kept_id) is not None

    deleted_scan = _scan(variant=beta_variant, minute=2)
    deleted_id = _evidence(scan=deleted_scan, finding=example_finding).id
    db.session.commit()
    deleted_scan.delete()
    assert db.session.get(OSVEvidence, deleted_id) is None
    assert db.session.get(OSVEvidence, kept_id) is not None

    db.session.delete(example_finding)
    db.session.commit()
    assert db.session.get(OSVEvidence, kept_id) is None


@pytest.mark.parametrize(("purl", "package", "expected"), [
    ("pkg:pypi/Foo_Bar@1", {"ecosystem": "PyPI", "name": "foo-bar"}, [0]),
    ("pkg:pypi/foo@1?arch=arm", {"ecosystem": "PyPI", "name": "foo"}, []),
    ("pkg:npm/%40scope/foo@1", {"ecosystem": "npm", "name": "@scope/foo"}, [0]),
    ("pkg:npm/%40scope/foo@1", {"ecosystem": "npm", "name": "@other/foo"}, []),
    ("pkg:maven/org.example/foo@1", {"ecosystem": "Maven", "name": "org.example:foo"}, [0]),
    ("pkg:generic/foo@1", {"ecosystem": "PyPI", "name": "foo"}, []),
    ("pkg:pypi/foo@1?arch=arm", {"purl": "pkg:pypi/foo?arch=arm"}, [0]),
    ("pkg:pypi/foo@1?arch=arm", {"purl": "pkg:pypi/foo?arch=arm",
                                 "ecosystem": "PyPI", "name": "foo"}, [0]),
    ("pkg:pypi/foo@1", {"purl": "pkg:pypi/foo", "ecosystem": "npm", "name": "foo"}, []),
    ("pkg:pypi/foo@1", {"purl": "pkg:pypi/foo", "ecosystem": "PyPI", "name": "bar"}, []),
    ("pkg:pypi/foo@1?arch=arm", {"purl": "pkg:pypi/foo?arch=x86"}, []),
    ("pkg:cargo/foo@1", {"ecosystem": "crates.io", "name": "foo"}, [0]),
    ("pkg:golang/example.org/foo@1", {"ecosystem": "Go", "name": "example.org/foo"}, [0]),
    ("pkg:pypi/foo@1", {"purl": "invalid"}, []),
    ("pkg:pypi/foo@1", {"ecosystem": "PyPI", "name": None}, []),
    ("invalid", {"ecosystem": "PyPI", "name": "foo"}, []),
])
def test_conservative_osv_package_matching(purl, package, expected):
    from src.controllers.osv_advisory import _matched_indices
    assert _matched_indices(purl, [{"package": package}]) == expected


def test_missing_osv_package_is_unmatched():
    from src.controllers.osv_advisory import _matched_indices
    assert _matched_indices("pkg:pypi/foo@1", [{"package": None}]) == []


def test_invalid_osv_aliases_fail_before_recording(database):
    from src.controllers.osv_advisory import persist_osv_advisory
    variants, findings = database
    scan = _scan(variants[0], 1)
    with pytest.raises(ValueError, match="Invalid aliases"):
        persist_osv_advisory(
            {"id": "GHSA-example", "aliases": [None]}, [findings[0].package],
            PURL, scan, variants[0].id, set(), set(),
        )
    assert db.session.scalars(db.select(OSVEvidence)).all() == []


def test_ingestion_retains_aliases_and_unmatched_entries_without_duplicates(database):
    from src.controllers.osv_advisory import persist_osv_advisory

    variants, findings = database
    scan = _scan(variants[0], 1)
    advisory = {
        "id": "GHSA-example", "aliases": ["CVE-2026-1234", "GHSA-other"],
        "affected": AFFECTED + [{"package": {"ecosystem": "PyPI", "name": "different"}, "ranges": []}],
    }
    pairs, assessments = set(), set()
    for _ in range(2):
        persist_osv_advisory(advisory, [findings[0].package], PURL, scan, variants[0].id, pairs, assessments)
    db.session.commit()
    rows = db.session.scalars(db.select(OSVEvidence).where(OSVEvidence.scan_id == scan.id)).all()
    assert len(rows) == 2
    assert {row.finding.vulnerability_id for row in rows} == {"GHSA-example".upper(), "CVE-2026-1234"}
    assert all(row.aliases == advisory["aliases"] and row.affected == advisory["affected"] for row in rows)
    assert all(row.matched_affected_indices == [0] for row in rows)
