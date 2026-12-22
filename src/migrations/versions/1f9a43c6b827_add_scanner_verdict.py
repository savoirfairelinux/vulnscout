# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Store local engine verdicts on scan observations, not assessments."""

from alembic import op
import sqlalchemy as sa

revision = "1f9a43c6b827"
down_revision = "f58c3d1a9e27"
branch_labels = None
depends_on = None


def upgrade():
    if "scanner_verdict" not in {col["name"] for col in sa.inspect(op.get_bind()).get_columns("observations")}:
        op.add_column("observations", sa.Column("scanner_verdict", sa.String(32), nullable=True))


def downgrade():
    op.drop_column("observations", "scanner_verdict")
