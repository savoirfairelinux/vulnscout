"""Redact cached SBOM repository evidence and track retryable registry lookups."""

import sqlalchemy as sa
from alembic import op

revision = '71f2e9320a7d'
down_revision = '48ae9207bc61'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('package_repositories', sa.Column(
        'depsdev_pending', sa.Boolean(), nullable=False, server_default=sa.false(),
    ))
    mappings = sa.table(
        'package_repositories', sa.column('source'), sa.column('repository'), sa.column('evidence'),
        sa.column('deprecated'), sa.column('depsdev_pending', sa.Boolean()),
    )
    op.execute(mappings.update().where(mappings.c.source == 'sbom').values(evidence=mappings.c.repository))
    op.execute(mappings.update().where(mappings.c.deprecated.is_(None)).values(depsdev_pending=True))


def downgrade():
    with op.batch_alter_table('package_repositories') as batch_op:
        batch_op.drop_column('depsdev_pending')
