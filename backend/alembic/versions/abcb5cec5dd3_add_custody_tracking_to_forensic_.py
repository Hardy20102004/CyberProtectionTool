"""add custody tracking to forensic_artifacts

Revision ID: abcb5cec5dd3
Revises: 
Create Date: 2026-07-22 12:07:30.280621

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'abcb5cec5dd3'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    for stmt in [
        'ALTER TABLE forensic_artifacts ADD COLUMN custodian_id CHAR(32)',
        'ALTER TABLE forensic_artifacts ADD COLUMN custody_transfer_at DATETIME',
        "ALTER TABLE forensic_artifacts ADD COLUMN certificate_status VARCHAR(50) DEFAULT 'not_started'",
        'ALTER TABLE forensic_artifacts ADD COLUMN party_certificate_signed_by CHAR(32)',
        'ALTER TABLE forensic_artifacts ADD COLUMN expert_certificate_signed_by CHAR(32)'
    ]:
        try:
            op.execute(stmt)
        except Exception as e:
            if 'duplicate column name' in str(e).lower():
                pass
            else:
                raise e


def downgrade() -> None:
    """Downgrade schema."""
    pass
