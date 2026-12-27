# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Store scan-specific OSV evidence and an NVD versions refresh timestamp."""

from alembic import op
import sqlalchemy as sa

revision = "1f0e2d3c4b5a"
down_revision = "f58c3d1a9e27"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("vuln_refresh", sa.Column("nvd_versions_fetched_at", sa.DateTime(), nullable=True))
    op.create_table(
        "osv_evidence",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("scan_id", sa.Uuid(), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.Uuid(), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("queried_purl", sa.Text(), nullable=False),
        sa.Column("advisory_id", sa.Text(), nullable=False),
        sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("aliases", sa.JSON(), nullable=False),
        sa.Column("affected", sa.JSON(), nullable=False),
        sa.Column("matched_affected_indices", sa.JSON(none_as_null=True), nullable=True),
        sa.UniqueConstraint(
            "scan_id", "finding_id", "queried_purl", "advisory_id",
            name="uq_osv_evidence_scan_finding_purl_advisory",
        ),
    )
    op.create_index("ix_osv_evidence_scan_id", "osv_evidence", ["scan_id"])
    op.create_index("ix_osv_evidence_finding_id", "osv_evidence", ["finding_id"])


def downgrade():
    op.drop_index("ix_osv_evidence_finding_id", table_name="osv_evidence")
    op.drop_index("ix_osv_evidence_scan_id", table_name="osv_evidence")
    op.drop_table("osv_evidence")
    op.drop_column("vuln_refresh", "nvd_versions_fetched_at")
