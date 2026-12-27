# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

import importlib
import os
import shutil
import uuid
from datetime import datetime

from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
import pytest
import sqlalchemy as sa


migration = importlib.import_module("src.migrations.versions.1f0e2d3c4b5a_add_osv_evidence")


def _exercise_migration(connection):
    metadata = sa.MetaData()
    scans = sa.Table("scans", metadata, sa.Column("id", sa.Uuid(), primary_key=True))
    findings = sa.Table("findings", metadata, sa.Column("id", sa.Uuid(), primary_key=True))
    refresh = sa.Table(
        "vuln_refresh", metadata, sa.Column("vuln_id", sa.String(50), primary_key=True),
        sa.Column("nvd_fetched_at", sa.DateTime()),
    )
    metadata.create_all(connection)
    scan_id, finding_id = uuid.uuid4(), uuid.uuid4()
    connection.execute(scans.insert().values(id=scan_id))
    connection.execute(findings.insert().values(id=finding_id))
    connection.execute(refresh.insert().values(vuln_id="CVE-2026-1234"))
    with Operations.context(MigrationContext.configure(connection)):
        migration.upgrade()
        inspector = sa.inspect(connection)
        assert "nvd_versions_fetched_at" in {c["name"] for c in inspector.get_columns("vuln_refresh")}
        assert connection.execute(sa.text("SELECT nvd_versions_fetched_at FROM vuln_refresh")).scalar_one() is None
        evidence = sa.table(
            "osv_evidence", sa.column("id", sa.Uuid()), sa.column("scan_id", sa.Uuid()),
            sa.column("finding_id", sa.Uuid()), sa.column("queried_purl", sa.Text()),
            sa.column("advisory_id", sa.Text()), sa.column("retrieved_at", sa.DateTime(timezone=True)),
            sa.column("aliases", sa.JSON()), sa.column("affected", sa.JSON()),
        )
        connection.execute(evidence.insert().values(
            id=uuid.uuid4(), scan_id=scan_id, finding_id=finding_id,
            queried_purl="pkg:pypi/example@1", advisory_id="GHSA-example",
            retrieved_at=datetime(2026, 1, 1),
            aliases=["CVE-2026-1234"], affected=[{"ranges": [{"events": [{"fixed": "2"}]}]}],
        ))
        assert connection.scalar(sa.select(sa.func.count()).select_from(evidence)) == 1
        connection.execute(findings.delete().where(findings.c.id == finding_id))
        assert connection.scalar(sa.select(sa.func.count()).select_from(evidence)) == 0
        migration.downgrade()
        assert "osv_evidence" not in sa.inspect(connection).get_table_names()
        assert "nvd_versions_fetched_at" not in {
            c["name"] for c in sa.inspect(connection).get_columns("vuln_refresh")
        }
        assert connection.scalar(sa.select(refresh.c.vuln_id)) == "CVE-2026-1234"
        assert connection.scalar(sa.select(scans.c.id)) == scan_id


def test_upgrade_and_downgrade_sqlite():
    engine = sa.create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            _exercise_migration(connection)
    finally:
        engine.dispose()


def test_alembic_upgrade_preserves_legacy_nvd_data(monkeypatch):
    from src.bin.webapp import create_app
    from src.extensions import db
    from src.models import Vulnerability

    monkeypatch.setenv("FLASK_SQLALCHEMY_DATABASE_URI", "sqlite:///:memory:")
    monkeypatch.setenv("SCAN_FILE", "/dev/null")
    monkeypatch.setattr("logging.config.fileConfig", lambda _filename: None)
    app = create_app()
    app.config["TESTING"] = True
    with app.app_context():
        runner = app.test_cli_runner()
        result = runner.invoke(args=["db", "upgrade", migration.down_revision])
        assert result.exit_code == 0, result.output
        db.session.execute(sa.text(
            """INSERT INTO vulnerabilities (id, versions_data)
               VALUES ('CVE-2026-1234', '{"example":{"fix":[">=? 2"],"affected":["< 2"]}}')"""
        ))
        db.session.execute(sa.text(
            """INSERT INTO vuln_refresh (vuln_id, nvd_fetched_at)
               VALUES ('CVE-2026-1234', '2026-01-01 00:00:00')"""
        ))
        db.session.commit()
        result = runner.invoke(args=["db", "upgrade"])
        assert result.exit_code == 0, result.output
        record = db.session.get(Vulnerability, "CVE-2026-1234")
        assert record.versions_data["example"]["fix"] == [">=? 2"]
        assert record.refresh.nvd_fetched_at is not None
        assert record.refresh.nvd_versions_fetched_at is None
        db.session.remove()
        result = runner.invoke(args=["db", "downgrade", migration.down_revision])
        assert result.exit_code == 0, result.output
        assert db.session.execute(sa.text(
            "SELECT versions_data FROM vulnerabilities WHERE id = 'CVE-2026-1234'"
        )).scalar_one() is not None
        db.session.remove()
        db.engine.dispose()


@pytest.mark.skipif(
    not os.getenv("VULNSCOUT_TEST_POSTGRES_URI") and (os.geteuid() == 0 or not shutil.which("pg_config")),
    reason="PostgreSQL test requires a configured URI or local server binaries and a non-root user",
)
def test_upgrade_and_downgrade_postgresql(postgres_uri):
    engine = sa.create_engine(postgres_uri)
    schema = f"osv_evidence_{uuid.uuid4().hex}"
    try:
        with engine.connect() as connection:
            connection.execute(sa.text(f'CREATE SCHEMA "{schema}"'))
            connection.execute(sa.text(f'SET search_path TO "{schema}"'))
            try:
                _exercise_migration(connection)
            finally:
                connection.rollback()
                connection.execute(sa.text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
                connection.commit()
    finally:
        engine.dispose()
