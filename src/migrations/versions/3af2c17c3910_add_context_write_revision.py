"""Add independent project and variant context PUT revisions."""

import sqlalchemy as sa
from alembic import op

revision = "3af2c17c3910"
down_revision = "f58c3d1a9e27"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("project_context", "variant_context"):
        op.add_column(table, sa.Column("write_revision", sa.Uuid(), nullable=True))


def downgrade():
    for table in ("variant_context", "project_context"):
        op.drop_column(table, "write_revision")
