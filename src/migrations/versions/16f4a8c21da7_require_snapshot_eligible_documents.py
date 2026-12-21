"""Only new document registrations can capture dependency snapshots.

Revision ID: 16f4a8c21da7
Revises: b4e6f8a0c2d4
"""
from alembic import op
import sqlalchemy as sa


revision = '16f4a8c21da7'
down_revision = 'b4e6f8a0c2d4'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('sbom_documents', sa.Column(
        'dependency_snapshot_eligible', sa.Boolean(), server_default=sa.false(), nullable=False,
    ))


def downgrade():
    with op.batch_alter_table('sbom_documents') as batch_op:
        batch_op.drop_column('dependency_snapshot_eligible')
